//! Every engine against the flaw made for it in `examples/juice-shop`, and against its safe twin.
//!
//! `just juice` starts the lab; `just juice-test` runs these tests and the Juice Shop ones.

use std::collections::BTreeSet;
use std::time::Duration;

use policy::ScopePolicy;
use proxy::active::{ActiveAuditConfig, AuditReport, AuditRequest, CheckId, run_active_audit};
use proxy::intruder::AttackControl;
use proxy::{ReplayRequest, Upstream};

use super::juice_shop_e2e::{
    TestResult, Workspace, authority, get, headers, juice, proxy_get, via_proxy, wait_for,
};

macro_rules! lab_or_skip {
    ($label:literal) => {
        match juice() {
            Some(base) => Workspace::new(&base, $label)?,
            None => {
                eprintln!("PENTA_JUICE unset; skipping");
                return Ok(());
            }
        }
    };
}

pub(super) const FORM: (&str, &str) = ("Content-Type", "application/x-www-form-urlencoded");
pub(super) const JSON: (&str, &str) = ("Content-Type", "application/json");
/// A TLS port of the lab.
const LAB_TLS: &str = "127.0.0.1:3444";
/// The name the lab's container has for the machine the tests run on.
pub(super) const HOST_FROM_LAB: &str = "host.docker.internal";

fn audit(
    ws: &Workspace,
    method: &str,
    path: &str,
    content: &[(&str, &str)],
    body: &str,
) -> AuditRequest {
    AuditRequest {
        method: method.to_string(),
        url: ws.url(path),
        headers: headers(content),
        body: body.as_bytes().to_vec(),
    }
}

pub(super) fn post(
    ws: &Workspace,
    path: &str,
    content: &[(&str, &str)],
    body: &str,
) -> ReplayRequest {
    ReplayRequest {
        method: "POST".to_string(),
        url: ws.url(path),
        headers: headers(content),
        body: body.as_bytes().to_vec(),
    }
}

/// The login form of a lab user (`alice`, `bob` or `admin`), filled in.
pub(super) fn login_body(user: &str) -> String {
    format!("user={user}&password=lab-{user}")
}

/// The session cookie of a lab user.
pub(super) async fn lab_login(
    ws: &Workspace,
    user: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    let resp = ws
        .send(&post(ws, "/lab/login", &[FORM], &login_body(user)))
        .await?;
    let cookie = resp
        .headers
        .get("set-cookie")
        .and_then(|v| v.split(';').next())
        .ok_or("login set no cookie")?;
    Ok(cookie.to_string())
}

// ---------------------------------------------------------------- The issue catalogue

/// Rule ids Penta raises when every weak page is browsed through the proxy.
async fn passive_ids(ws: &Workspace) -> Result<BTreeSet<String>, Box<dyn std::error::Error>> {
    let base = ws.url("");
    let proxy = ws.start_proxy().await?;
    for path in [
        "/lab/passive/headers",
        "/lab/passive/csp",
        "/lab/passive/cookies",
        "/lab/passive/redirect",
        "/lab/passive/banner",
        "/lab/passive/trace",
        "/lab/passive/jwt",
        "/lab/passive/jwt-redirect",
        "/lab/passive/libraries",
        "/lab/leaks/secrets",
        "/lab/leaks/personal",
        "/lab/api/cors/wildcard",
        "/lab/api/cors/wildcard-credentials",
        "/lab/api/cors/null",
    ] {
        via_proxy(proxy.addr, &proxy_get(&base, path, "")).await?;
    }
    let origin = "Origin: https://evil.invalid\r\n";
    via_proxy(
        proxy.addr,
        &proxy_get(&base, "/lab/api/cors/reflected", origin),
    )
    .await?;
    let redirect = ws
        .send(&get(ws.url("/lab/passive/jwt-redirect"), &[]))
        .await?;
    let next = redirect
        .headers
        .get("location")
        .ok_or("no Location")?
        .to_string();
    via_proxy(proxy.addr, &proxy_get(&base, &next, "")).await?;
    browse_over_tls(proxy.addr, LAB_TLS).await?;

    let ids = || -> Option<BTreeSet<String>> {
        let alerts = ws.store.list_passive_alerts(1_000).ok()?;
        Some(alerts.into_iter().map(|a| a.rule_id).collect())
    };
    // The TLS page is browsed last, so its alert means the others are in.
    wait_for(
        || ids()?.contains("PASSIVE-HDR-HSTS").then_some(()),
        "passive alerts",
    )
    .await?;
    proxy.shutdown().await;
    ids().ok_or_else(|| "no alerts".into())
}

/// One request to `target` through a TLS tunnel of the proxy.
async fn browse_over_tls(
    proxy: std::net::SocketAddr,
    target: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let client = reqwest::Client::builder()
        .no_proxy()
        .proxy(reqwest::Proxy::all(format!("http://{proxy}"))?)
        .danger_accept_invalid_certs(true)
        .timeout(Duration::from_secs(10))
        .build()?;
    let answer = client
        .get(format!("https://{target}/lab/login"))
        .send()
        .await?;
    assert_eq!(answer.status(), 200);
    answer.bytes().await?;
    Ok(())
}

/// Rule ids of an API scan over `requests`.
async fn api_ids(ws: &Workspace, requests: &[AuditRequest]) -> BTreeSet<String> {
    use proxy::api_scan::{ApiScanEvent, ApiScanOptions, run_api_scan};
    let mut ids = BTreeSet::new();
    let options = ApiScanOptions::default();
    let report = run_api_scan(
        requests,
        options,
        ws.ctx(),
        &AttackControl::default(),
        |e| {
            if let ApiScanEvent::Finding { finding } = e {
                ids.insert(finding.rule_id);
            }
        },
    )
    .await;
    assert_eq!(report.error, None);
    assert_eq!(report.not_sent, 0);
    ids
}

async fn all_api_ids(ws: &Workspace) -> Result<BTreeSet<String>, Box<dyn std::error::Error>> {
    let cookie = lab_login(ws, "alice").await?;
    let deep = format!(
        "{{ user {}{{ id }}{} }}",
        "{ friends ".repeat(9),
        "}".repeat(9)
    );
    let aliases: String = (0..20)
        .map(|i| format!("u{i}: user(id: {i}) {{ email }} "))
        .collect();
    let batch = [r#"{"query":"{ user(id: 1) { email } }"}"#; 12].join(",");
    let graphql = |query: &str| {
        let body = serde_json::json!({ "query": query }).to_string();
        audit(ws, "POST", "/lab/graphql", &[JSON], &body)
    };
    let mut ids = api_ids(
        ws,
        &[
            audit(
                ws,
                "GET",
                "/lab/api/cors/reflected",
                &[("Origin", "https://evil.invalid")],
                "",
            ),
            audit(ws, "GET", "/lab/api/cors/null", &[], ""),
            audit(ws, "GET", "/lab/api/cors/wildcard-credentials", &[], ""),
            audit(
                ws,
                "GET",
                "/lab/api/v1/invoices/2",
                &[("Cookie", &cookie)],
                "",
            ),
            audit(ws, "GET", "/lab/api/v1/users", &[], ""),
            audit(
                ws,
                "POST",
                "/lab/api/v1/users",
                &[JSON],
                r#"{"email":"a@shop.invalid","role":"admin"}"#,
            ),
            audit(ws, "GET", "/lab/api/v1/session?access_token=abc", &[], ""),
            audit(ws, "GET", "/lab/api/v1/orders?id=x", &[], ""),
            audit(ws, "GET", "/lab/api/admin/users", &[], ""),
            audit(
                ws,
                "GET",
                "/lab/api/v1/reports",
                &[("X-Original-URL", "/lab/api/admin/users")],
                "",
            ),
            audit(ws, "GET", "/lab/api/openapi.json", &[], ""),
            graphql(&deep),
            graphql(&format!("{{ {aliases} }}")),
            graphql("{ user { ...A } } fragment A on User { ...B } fragment B on User { ...A }"),
            graphql("{ user(id: 1) { emial } }"),
            graphql("{ __schema { types { name } } }"),
            audit(ws, "POST", "/lab/graphql", &[JSON], &format!("[{batch}]")),
        ],
    )
    .await;
    // The active CORS probe goes to the first GET of an origin only, so its other outcome needs
    // a scan of its own.
    let wildcard = audit(ws, "GET", "/lab/api/cors/wildcard-credentials", &[], "");
    ids.extend(api_ids(ws, &[wildcard]).await);
    Ok(ids)
}

/// `(check, request)` for every active check, each on the page made for it.
fn active_targets(ws: &Workspace) -> Vec<(CheckId, AuditRequest)> {
    let get = |path: &str| audit(ws, "GET", path, &[], "");
    vec![
        (CheckId::SqlError, get("/lab/sql/error?title=Dune")),
        (
            CheckId::SqlBoolean,
            get("/lab/sql/boolean?category=fiction"),
        ),
        (
            CheckId::SqlTime,
            get("/lab/sql/time?email=alice@shop.invalid"),
        ),
        (CheckId::XssReflected, get("/lab/xss/body?q=lamp")),
        (CheckId::PathTraversal, get("/lab/file?name=terms.txt")),
        (
            CheckId::CommandInjection,
            get("/lab/ping?host=shop.invalid"),
        ),
        (CheckId::TemplateInjection, get("/lab/template?name=Alice")),
        (CheckId::OpenRedirect, get("/lab/redirect?url=/lab/")),
        (CheckId::HeaderInjection, get("/lab/header?lang=en")),
        (
            CheckId::XxeFile,
            audit(
                ws,
                "POST",
                "/lab/xml",
                &[("Content-Type", "application/xml")],
                "<order><item>lamp</item></order>",
            ),
        ),
        (CheckId::CachePoisoning, get("/lab/cache")),
    ]
}

async fn run_checks(
    ws: &Workspace,
    requests: &[AuditRequest],
    checks: Vec<CheckId>,
    oast_callback_base: Option<String>,
) -> AuditReport {
    let config = ActiveAuditConfig {
        checks,
        oast_callback_base,
        time_delay_secs: 2,
        ..ActiveAuditConfig::default()
    };
    run_active_audit(
        requests,
        &config,
        ws.ctx(),
        &AttackControl::default(),
        |_| {},
    )
    .await
}

#[tokio::test]
#[ignore = "needs the lab (just juice)"]
async fn every_catalogued_issue_has_a_page_that_raises_it() -> TestResult {
    let mut ws = lab_or_skip!("catalogue");
    let scope = vec![authority(&ws.url("")), LAB_TLS.to_string()];
    ws.policy = ScopePolicy::new(scope, vec![], true);
    let mut raised = passive_ids(&ws).await?;
    raised.extend(all_api_ids(&ws).await?);
    for (check, request) in active_targets(&ws) {
        let report = run_checks(&ws, &[request], vec![check], None).await;
        raised.extend(report.issues.iter().map(|i| i.check.slug().to_string()));
    }
    raised.extend(out_of_band_ids(&ws).await?);
    let missing: Vec<&str> = proxy::issue_defs::catalog()
        .iter()
        .map(|d| d.id)
        .filter(|id| !raised.contains(*id))
        .collect();
    assert!(missing.is_empty(), "no page raises {missing:?}");
    Ok(())
}

// ---------------------------------------------------------------- Collaborator

/// The out-of-band check with a catcher the container can reach.
async fn out_of_band_ids(ws: &Workspace) -> Result<BTreeSet<String>, Box<dyn std::error::Error>> {
    let mut catcher = lab_catcher(ws).await?;
    let base = format!("http://{HOST_FROM_LAB}:{}/cb", catcher.listen_addr.port());
    let request = audit(ws, "GET", "/lab/fetch?url=http://shop.invalid/", &[], "");
    let report = run_checks(ws, &[request], vec![CheckId::OutOfBand], Some(base)).await;
    catcher.shutdown().await;
    Ok(report
        .issues
        .iter()
        .map(|i| i.check.slug().to_string())
        .collect())
}

/// A callback catcher on every interface: the container does not see the host's loopback.
pub(super) async fn lab_catcher(ws: &Workspace) -> Result<proxy::RunningOastCatcher, String> {
    proxy::start_oast_catcher("0.0.0.0:0", true, ws.store.clone(), ws.bus.clone()).await
}

// ---------------------------------------------------------------- TLS and cryptography

#[tokio::test]
#[ignore = "needs the lab (just juice)"]
async fn tls_assessment_names_each_certificate_problem() -> TestResult {
    use proxy::tls_assess::{assess_tls, findings};
    let ws = lab_or_skip!("tls");
    let now = i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_secs(),
    )?;
    for (port, wanted) in [
        (
            3443,
            &[
                "tls-cert-expired",
                "tls-weak-signature",
                "tls-name-mismatch",
                "tls-cert-untrusted",
                "tls-no-tls13",
                "tls-no-ocsp-staple",
            ][..],
        ),
        (
            3444,
            &[
                "tls-cert-not-yet-valid",
                "tls-cert-untrusted",
                "tls-no-ocsp-staple",
            ][..],
        ),
        (
            3445,
            &[
                "tls-cert-expiring-soon",
                "tls-cert-untrusted",
                "tls-no-ocsp-staple",
            ][..],
        ),
        (
            3446,
            &[
                "tls-weak-rsa-key",
                "tls-weak-signature",
                "tls-cert-untrusted",
                "tls-no-tls13",
                "tls-no-ocsp-staple",
            ][..],
        ),
    ] {
        let policy = ScopePolicy::new(vec![format!("localhost:{port}")], vec![], true);
        let assessment =
            assess_tls("localhost", port, &policy, &Upstream::direct(), &ws.pacer).await?;
        let ids: BTreeSet<String> = findings(&assessment, now)
            .into_iter()
            .map(|f| f.id)
            .collect();
        let wanted: BTreeSet<String> = wanted.iter().map(ToString::to_string).collect();
        assert_eq!(ids, wanted, "port {port}");
    }
    Ok(())
}

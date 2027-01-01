//! Every engine against the flaw made for it in `examples/juice-shop`, and against its safe twin.
//!
//! `just juice` starts the lab; `just juice-test` runs these tests and the Juice Shop ones.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use policy::ScopePolicy;
use proxy::active::{ActiveAuditConfig, AuditReport, AuditRequest, CheckId, run_active_audit};
use proxy::intruder::AttackControl;
use proxy::scan_report::ScanEnding;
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

#[tokio::test]
#[ignore = "needs the lab (just juice)"]
async fn active_scan_names_only_the_flaw_of_each_page() -> TestResult {
    let ws = lab_or_skip!("active-exact");
    for (check, request) in active_targets(&ws) {
        let report = run_checks(&ws, &[request], vec![], None).await;
        assert_eq!(report.ending, ScanEnding::Completed);
        let found: BTreeSet<&str> = report.issues.iter().map(|i| i.check.slug()).collect();
        assert!(found.contains(check.slug()), "{}: {found:?}", check.slug());
        // A SQL injection is rightly seen by more than one of the SQL checks.
        let others: Vec<_> = found
            .iter()
            .filter(|s| **s != check.slug())
            .filter(|s| !(s.starts_with("sql_") && check.slug().starts_with("sql_")))
            .collect();
        assert!(
            others.is_empty(),
            "{} page also raised {others:?}",
            check.slug()
        );
    }
    let safe = audit(&ws, "GET", "/lab/xss/safe?q=lamp", &[], "");
    let report = run_checks(&ws, &[safe], vec![], None).await;
    assert!(report.issues.is_empty(), "{:?}", report.issues);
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

#[tokio::test]
#[ignore = "needs the lab (just juice)"]
async fn collaborator_hears_the_mail_the_lab_sends() -> TestResult {
    use proxy::oast_smtp::{SmtpLimits, start_smtp_catcher};
    let ws = lab_or_skip!("collaborator");
    let mut smtp = start_smtp_catcher(
        "0.0.0.0:2525",
        true,
        SmtpLimits::default(),
        ws.store.clone(),
        ws.bus.clone(),
    )
    .await?;

    let mailed = ws
        .send(&post(
            &ws,
            "/lab/mail",
            &[FORM],
            "to=mail7probe%40oast.invalid",
        ))
        .await?;
    assert!(mailed.body_utf8.contains("true"), "{}", mailed.body_utf8);
    let heard = || {
        ws.store
            .list_oast_callbacks(20)
            .is_ok_and(|all| all.iter().any(|c| format!("{c:?}").contains("mail7probe")))
    };
    wait_for(|| heard().then_some(()), "the mail").await?;
    smtp.shutdown().await;
    Ok(())
}

// ---------------------------------------------------------------- JWT

#[tokio::test]
#[ignore = "needs the lab (just juice)"]
async fn each_jwt_flaw_accepts_only_its_own_forgery() -> TestResult {
    use proxy::jwt_attack::{JwtForgeOptions, forge_jwt_variants, run_jwt_attack};
    let ws = lab_or_skip!("jwt");
    let mut catcher = lab_catcher(&ws).await?;
    let port = catcher.listen_addr.port();
    let public_key = ws
        .send(&get(ws.url("/lab/jwt/public.pem"), &[]))
        .await?
        .body_utf8;
    let none = [
        "alg-none-none",
        "alg-none-None",
        "alg-none-NONE",
        "alg-none-nOnE",
    ];
    let expected: [(&str, &[&str]); 11] = [
        ("none", &none),
        ("stripped", &["signature-stripped"]),
        ("cached", &["original-signature"]),
        ("confusion", &["key-confusion", "key-confusion-newline"]),
        ("weak", &["weak-secret-resigned"]),
        ("kid-file", &["kid-path-traversal"]),
        ("kid-sql", &["kid-sql-injection"]),
        ("jwk", &["embedded-jwk"]),
        ("jku", &[]),
        ("x5u", &[]),
        ("safe", &[]),
    ];
    for (name, wanted) in expected {
        let token = ws
            .send(&get(ws.url(&format!("/lab/jwt/{name}/token")), &[]))
            .await?
            .body_utf8;
        let forged = forge_jwt_variants(
            &token,
            &JwtForgeOptions {
                public_key_pem: Some(public_key.clone()),
                claim_overrides: serde_json::from_str(r#"{"role":"admin"}"#)?,
                callback_url: Some(format!("http://{HOST_FROM_LAB}:{port}/cb/{name}")),
                ..JwtForgeOptions::default()
            },
        )?;
        let request = AuditRequest {
            method: "GET".to_string(),
            url: ws.url(&format!("/lab/jwt/{name}")),
            headers: headers(&[("Authorization", &format!("Bearer {token}"))]),
            body: Vec::new(),
        };
        let report = run_jwt_attack(
            &request,
            &token,
            &forged.variants,
            ws.ctx(),
            &AttackControl::default(),
        )
        .await;
        assert_eq!(report.error, None);
        assert!(!report.inconclusive, "{name}");
        let accepted: Vec<&str> = report
            .results
            .iter()
            .filter(|r| r.accepted)
            .map(|r| r.id.as_str())
            .collect();
        assert_eq!(accepted, wanted, "{name}");
    }
    let called: BTreeSet<String> = ws
        .store
        .list_oast_callbacks(50)?
        .into_iter()
        .map(|c| c.token)
        .collect();
    catcher.shutdown().await;
    assert_eq!(
        called,
        BTreeSet::from(["jku".to_string(), "x5u".to_string()])
    );
    Ok(())
}

// ---------------------------------------------------------------- Request smuggling

#[tokio::test]
#[ignore = "needs the lab (just juice)"]
async fn desync_scan_tells_the_three_variants_apart() -> TestResult {
    use proxy::desync::{DesyncEvent, DesyncOptions, run_desync_scan};
    let ws = lab_or_skip!("desync-lab");
    let paths = ["cl-te", "te-cl", "cl-0", "safe"].map(|v| format!("/lab/smuggle/{v}"));
    let targets = paths.each_ref().map(|p| get(ws.url(p), &[]));
    let mut found = BTreeSet::new();
    let options = DesyncOptions {
        timeout_ms: 2_000,
        ..DesyncOptions::default()
    };
    let report = run_desync_scan(
        &targets,
        options,
        ws.ctx(),
        &AttackControl::default(),
        |e| {
            if let DesyncEvent::Finding { finding } = e {
                found.insert(format!(
                    "{} {}",
                    finding.url.replace(&ws.url(""), ""),
                    finding.rule_id
                ));
            }
        },
    )
    .await;
    assert_eq!((report.items_done, report.skipped), (4, 0));
    let expected = ["cl-te", "te-cl", "cl-0"].map(|v| format!("/lab/smuggle/{v} desync-{v}"));
    assert_eq!(found, BTreeSet::from(expected));
    Ok(())
}

// ---------------------------------------------------------------- Race, workflow, abuse control

#[tokio::test]
#[ignore = "needs the lab (just juice)"]
async fn a_race_spends_the_open_voucher_twice() -> TestResult {
    use proxy::race::{run_last_byte_race, run_race_burst};
    let ws = lab_or_skip!("race");
    for (path, open) in [("/lab/voucher", true), ("/lab/voucher-safe", false)] {
        let code = |kind: &str| format!("code={kind}-{}", proxy::generate_oast_identifier());
        let request = post(&ws, path, &[FORM], &code("burst"));
        let burst =
            run_race_burst(&request, 8, &ws.policy, &ws.store, Some(&ws.blobs), None).await?;
        assert_eq!(burst.success_2xx_count == 1, !open, "{path}: {burst:?}");
        assert!(burst.success_2xx_count > 0, "{path}: {burst:?}");

        let request = post(&ws, path, &[FORM], &code("last-byte"));
        let race = run_last_byte_race(
            &vec![request; 8],
            &ws.policy,
            &ws.store,
            &proxy::ReplayOptions {
                blobs: Some(&ws.blobs),
                ..proxy::ReplayOptions::default()
            },
            Duration::from_secs(5),
        )
        .await?;
        let won = race.status_histogram.get(&200).copied().unwrap_or_default();
        assert_eq!(won == 1, !open, "{path}: {race:?}");
        assert!(won > 0, "{path}: {race:?}");
    }
    Ok(())
}

#[tokio::test]
#[ignore = "needs the lab (just juice)"]
async fn the_last_checkout_step_can_be_reached_first() -> TestResult {
    use proxy::race::{AppFlowJourney, AppFlowStep, probe_workflow_step_skip};
    let ws = lab_or_skip!("steps");
    for (last, bypassed) in [("ship", true), ("ship-safe", false)] {
        let steps = ["start", "pay", last]
            .iter()
            .enumerate()
            .map(|(step_index, step)| AppFlowStep {
                step_index,
                label: (*step).to_string(),
                request: post(
                    &ws,
                    &format!("/lab/checkout/{step}"),
                    &[FORM],
                    "cart=never-started",
                ),
                expected_baseline_status: 200,
            })
            .collect();
        let journey = AppFlowJourney {
            name: "checkout".to_string(),
            steps,
        };
        let outcome =
            probe_workflow_step_skip(&journey, 2, &ws.policy, &ws.store, None, None).await?;
        assert_eq!(outcome.potential_workflow_bypass, bypassed, "{last}");
    }
    Ok(())
}

#[tokio::test]
#[ignore = "needs the lab (just juice)"]
async fn abuse_control_tells_open_endpoints_from_guarded_ones() -> TestResult {
    use proxy::abuse_control::{AceConfig, AceScenarioKind, run_abuse_control_test_with_pacer};
    let ws = lab_or_skip!("abuse");
    let unique = proxy::generate_oast_identifier();
    let login = format!("user=nobody-{unique}&password=wrong-{{{{seq}}}}");
    let transfer = format!("to=bob&amount=1&note={unique}");
    let (limited, scraped) = (
        format!("/lab/limit/guarded?client=rate-{unique}"),
        format!("/lab/limit/guarded?client=scrape-{unique}"),
    );
    let cases = [
        (
            AceScenarioKind::RateLimit,
            "GET",
            "/lab/limit/open",
            limited.as_str(),
            None,
        ),
        (
            AceScenarioKind::AntiScraping,
            "GET",
            "/lab/api/v1/users",
            scraped.as_str(),
            None,
        ),
        (
            AceScenarioKind::CredentialLockout,
            "POST",
            "/lab/login",
            "/lab/login-guarded",
            Some(login),
        ),
        (
            AceScenarioKind::BusinessLogicReplay,
            "POST",
            "/lab/transfer",
            "/lab/transfer-safe",
            Some(transfer),
        ),
    ];
    for (scenario, method, open, guarded, body) in cases {
        for (path, effective) in [(open, false), (guarded, true)] {
            let config = AceConfig {
                method: method.to_string(),
                headers: headers(&[FORM]),
                body_template: body.clone(),
                max_requests: 15,
                ..AceConfig::new(scenario, ws.url(path))
            };
            let report = run_abuse_control_test_with_pacer(
                &config, &ws.policy, &ws.pacer, &ws.store, None, None,
            )
            .await?;
            assert_eq!(
                report.control_effective, effective,
                "{path}: {}",
                report.summary
            );
        }
    }
    Ok(())
}

// ---------------------------------------------------------------- Authorization

#[tokio::test]
#[ignore = "needs the lab (just juice)"]
async fn authorization_check_finds_the_idor_and_not_the_guarded_invoice() -> TestResult {
    use proxy::authz::{
        AuthzConfig, AuthzIdentity, AuthzOriginal, AuthzSessions, AuthzVerdict, check_authorization,
    };
    let ws = lab_or_skip!("authz-lab");
    let alice = lab_login(&ws, "alice").await?;
    let bob = lab_login(&ws, "bob").await?;
    let identities = vec![AuthzIdentity {
        name: "bob".to_string(),
        headers: BTreeMap::from([("Cookie".to_string(), bob)]),
    }];
    let config = AuthzConfig {
        identities: identities.clone(),
        ..AuthzConfig::default()
    };
    // Invoice 1 is alice's.
    for (path, bypassed) in [
        ("/lab/api/v1/invoices/1", true),
        ("/lab/api/v2/invoices/1", false),
    ] {
        let request = get(ws.url(path), &[("Cookie", &alice)]);
        let original = ws.send(&request).await?;
        assert_eq!(original.status_code, 200);
        let result = check_authorization(
            AuthzOriginal {
                request: &request,
                status: original.status_code,
                body: &original.body,
                traffic_id: Some(original.traffic_id),
            },
            &identities,
            None,
            &AuthzSessions::default(),
            &config,
            ws.ctx(),
            &AttackControl::default(),
            proxy::authz::AccountUse {
                caller: proxy::Caller::Operator,
                sign_in: proxy::SignInMode::May,
            },
        )
        .await?
        .ok_or("no authz result")?;
        for variant in &result.variants {
            let expected = bypassed && variant.identity == "bob";
            let got = variant.verdict == AuthzVerdict::Bypassed;
            assert_eq!(got, expected, "{path} as {}", variant.identity);
        }
    }
    Ok(())
}

// ---------------------------------------------------------------- Privacy

#[tokio::test]
#[ignore = "needs the lab (just juice)"]
async fn erasure_check_finds_the_backup_that_was_kept() -> TestResult {
    use proxy::privacy_audit::{DsarVerdict, DsarVerifyConfig, verify_dsar_erasure};
    let ws = lab_or_skip!("dsar");
    for (query, verdict) in [
        ("", DsarVerdict::RetainedPii),
        ("?everywhere=1", DsarVerdict::Erased),
    ] {
        let canary = "dsar-7q2m@shop.invalid";
        let body = "name=carol&email=dsar-7q2m%40shop.invalid";
        ws.send(&post(&ws, "/lab/privacy/people", &[FORM], body))
            .await?;
        let config: DsarVerifyConfig = serde_json::from_value(serde_json::json!({
            "subject_id": "carol",
            "canary_marker": canary,
            "erasure_method": "DELETE",
            "erasure_url": ws.url(&format!("/lab/privacy/people/carol{query}")),
            "verify_urls": [ws.url("/lab/privacy/people/carol"), ws.url("/lab/privacy/backup/carol")],
        }))?;
        let report = verify_dsar_erasure(&config, &ws.policy, &ws.store, None, None).await?;
        assert_eq!(report.verdict, verdict);
    }
    Ok(())
}

#[tokio::test]
#[ignore = "needs the lab (just juice)"]
async fn the_shop_page_tracks_before_consent() -> TestResult {
    use proxy::browser::{Browser, BrowserCrawlConfig, browser_crawl, find_chromium};
    use proxy::privacy_audit::{
        PreConsentExchange, PrivacyFindingCategory as Category, audit_pre_consent_traffic,
    };
    let ws = lab_or_skip!("consent");
    let Some(chrome) = find_chromium() else {
        eprintln!("no Chromium-family browser installed; skipping");
        return Ok(());
    };
    let profile = tempfile::tempdir()?;
    let browser = Browser::launch(&chrome, profile.path(), &[]).await?;
    let config = BrowserCrawlConfig {
        max_depth: 0,
        dom_hooks: false,
        ..BrowserCrawlConfig::default()
    };
    let seeds = [ws.url("/lab/privacy/shop")];
    let control = AttackControl::default();
    let report = browser_crawl(&browser, &seeds, &config, ws.ctx(), &control, |_| {}).await?;
    browser.close().await;
    let exchanges: Vec<PreConsentExchange> = report
        .script_requests
        .iter()
        .map(|r| PreConsentExchange {
            method: r.method.clone(),
            url: r.url.clone(),
            request_body: r.body.clone(),
            ..PreConsentExchange::default()
        })
        .collect();
    let found: BTreeSet<Category> = audit_pre_consent_traffic(&exchanges)
        .findings
        .iter()
        .map(|f| f.category)
        .collect();
    for wanted in [
        Category::UrlQueryPiiLeak,
        Category::FingerprintingTelemetry,
        Category::QuasiIdentifierReidentification,
    ] {
        assert!(found.contains(&wanted), "{wanted:?} not in {found:?}");
    }
    Ok(())
}

// ---------------------------------------------------------------- Browser crawl

#[tokio::test]
#[ignore = "needs the lab (just juice)"]
async fn browser_crawl_finds_dom_xss_and_script_only_pages() -> TestResult {
    use proxy::browser::{Browser, BrowserCrawlConfig, browser_crawl, find_chromium};
    let ws = lab_or_skip!("browser");
    let Some(chrome) = find_chromium() else {
        eprintln!("no Chromium-family browser installed; skipping");
        return Ok(());
    };
    let profile = tempfile::tempdir()?;
    let browser = Browser::launch(&chrome, profile.path(), &[]).await?;
    let config = BrowserCrawlConfig {
        max_depth: 1,
        ..BrowserCrawlConfig::default()
    };
    let seeds = [ws.url("/lab/dom?name=guest"), ws.url("/lab/app")];
    let control = AttackControl::default();
    let report = browser_crawl(&browser, &seeds, &config, ws.ctx(), &control, |_| {}).await?;
    browser.close().await;
    let sources: BTreeSet<&str> = report.dom_hits.iter().map(|h| h.source.as_str()).collect();
    for wanted in ["URL query", "URL fragment", "postMessage"] {
        assert!(sources.contains(wanted), "{wanted} not in {sources:?}");
    }
    assert!(
        report
            .pages
            .iter()
            .any(|p| p.url.ends_with("/lab/app/late"))
    );
    assert!(
        report
            .script_requests
            .iter()
            .any(|r| r.url.ends_with("/lab/api/admin/users"))
    );
    assert!(
        report
            .forms
            .iter()
            .any(|f| f.fields.contains(&"note".to_string()))
    );
    Ok(())
}

// ---------------------------------------------------------------- WebSocket

#[tokio::test]
#[ignore = "needs the lab (just juice)"]
async fn websocket_audit_flags_the_support_and_export_sockets() -> TestResult {
    use proxy::ws_workbench::{WsReplayRequest, execute_ws_replay};
    let ws = lab_or_skip!("ws-lab");
    let cookie = lab_login(&ws, "alice").await?;
    let socket = |path: &str| format!("ws://{}{path}", authority(&ws.url("")));

    let request = WsReplayRequest {
        headers: headers(&[("Cookie", &cookie)]),
        origin: Some("https://evil.invalid".to_string()),
        ..WsReplayRequest::text(socket("/lab/ws/support?token=abc"), "{broken")
    };
    let support = execute_ws_replay(&request, &ws.policy, &Upstream::direct()).await?;
    let rules: BTreeSet<&str> = support
        .security_findings
        .iter()
        .map(|f| f.rule_id.as_str())
        .collect();
    for wanted in [
        "WS-CSWSH-ORIGIN-BYPASS",
        "WS-TOKEN-IN-QUERY",
        "WS-SERVER-DEBUG-LEAKAGE",
        "WS-SERVER-SENSITIVE-JSON-KEYS",
    ] {
        assert!(rules.contains(wanted), "{wanted} not in {rules:?}");
    }

    let request = WsReplayRequest {
        headers: headers(&[("Sec-WebSocket-Extensions", "permessage-deflate")]),
        ..WsReplayRequest::text(socket("/lab/ws/export"), "go")
    };
    let export = execute_ws_replay(&request, &ws.policy, &Upstream::direct()).await?;
    let rules: BTreeSet<&str> = export
        .security_findings
        .iter()
        .map(|f| f.rule_id.as_str())
        .collect();
    for wanted in ["WS-DEFLATE-UNBOUNDED-WINDOW", "WS-DEFLATE-EXPANSION-RATIO"] {
        assert!(rules.contains(wanted), "{wanted} not in {rules:?}");
    }

    let from = |origin: String| WsReplayRequest {
        origin: Some(origin),
        ..WsReplayRequest::text(socket("/lab/ws/safe"), "hi")
    };
    execute_ws_replay(&from(ws.url("")), &ws.policy, &Upstream::direct()).await?;
    let refused = execute_ws_replay(
        &from("https://evil.invalid".to_string()),
        &ws.policy,
        &Upstream::direct(),
    )
    .await;
    let refused = refused
        .err()
        .ok_or("another origin was let in")?
        .to_string();
    assert!(refused.contains("403"), "{refused}");
    Ok(())
}

// ---------------------------------------------------------------- Sequencer, param miner, discovery

#[tokio::test]
#[ignore = "needs the lab (just juice)"]
async fn sequencer_grades_the_counter_below_the_random_token() -> TestResult {
    let ws = lab_or_skip!("tokens");
    let mut bits = Vec::new();
    for name in ["weak", "strong"] {
        let mut samples = Vec::new();
        for _ in 0..100 {
            let resp = ws
                .send(&get(ws.url(&format!("/lab/token/{name}")), &[]))
                .await?;
            let cookie = resp.headers.get("set-cookie").ok_or("no cookie")?;
            let value = cookie.split(['=', ';']).nth(1).ok_or("no value")?;
            samples.push(value.to_string());
        }
        let report = proxy::analyze_token_samples(&samples);
        eprintln!(
            "{name}: {} {} {:.1} bits",
            report.grade, report.verdict, report.effective_bits
        );
        bits.push(report.effective_bits);
    }
    assert!(bits[0] < 32.0 && bits[1] > 64.0, "{bits:?}");
    Ok(())
}

#[tokio::test]
#[ignore = "needs the lab (just juice)"]
async fn param_miner_finds_the_hidden_names_and_nothing_else() -> TestResult {
    use proxy::param_miner::{ParamMinerConfig, run_param_miner};
    let ws = lab_or_skip!("hidden");
    let requests = [
        audit(&ws, "GET", "/lab/hidden", &[], ""),
        audit(&ws, "POST", "/lab/hidden", &[FORM], "name=lamp"),
        audit(&ws, "POST", "/lab/hidden", &[JSON], r#"{"name":"lamp"}"#),
    ];
    let config = ParamMinerConfig {
        confirmed: true,
        ..ParamMinerConfig::default()
    };
    let report = run_param_miner(
        &requests,
        &config,
        ws.ctx(),
        &AttackControl::default(),
        |_| {},
    )
    .await;
    assert_eq!(report.ending, ScanEnding::Completed);
    let found: BTreeSet<String> = report
        .discovered
        .iter()
        .map(|p| format!("{:?} {}", p.location, p.name))
        .collect();
    let expected = ["Query debug", "Header X-Debug", "Form role", "Json role"];
    assert_eq!(found, BTreeSet::from(expected.map(str::to_string)));
    Ok(())
}

#[tokio::test]
#[ignore = "needs the lab (just juice)"]
async fn content_discovery_finds_every_exposed_file() -> TestResult {
    use proxy::discovery::{DiscoveryConfig, run_content_discovery};
    let ws = lab_or_skip!("files");
    let config: DiscoveryConfig =
        serde_json::from_value(serde_json::json!({ "base_url": ws.url("/lab/files/") }))?;
    let report = run_content_discovery(&config, ws.ctx(), &AttackControl::default(), |_| {}).await;
    assert_eq!(report.error, None);
    let found: BTreeSet<String> = report
        .found
        .iter()
        .map(|f| f.url.replace(&ws.url("/lab/files/"), ""))
        .collect();
    let expected = [
        ".env",
        ".git/HEAD",
        ".git/config",
        "dump.sql",
        "phpinfo.php",
        "server-status",
    ];
    assert_eq!(found, BTreeSet::from(expected.map(str::to_string)));
    Ok(())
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

#[tokio::test]
#[ignore = "needs the lab (just juice)"]
async fn crypto_audit_flags_the_lab_logins_and_legacy_headers() -> TestResult {
    use base64::Engine;
    use proxy::crypto_audit::{
        OAuthFlowSample, audit_oauth_oidc_flow, audit_saml_assertion, observe_exchange_crypto,
    };
    let ws = lab_or_skip!("crypto");
    let send = |path: &str| {
        let request = get(ws.url(path), &[]);
        let ws = &ws;
        async move { ws.send(&request).await }
    };

    // The lab goes along with a login that has no state, no PKCE and a look-alike redirect host.
    let lookalike = "http://127.0.0.1.evil.invalid/cb";
    let path = format!("/lab/oauth/authorize?response_type=token&redirect_uri={lookalike}");
    let answer = send(&path).await?;
    let location = answer.headers.get("location").ok_or("no Location")?;
    assert!(location.starts_with(lookalike), "{location}");
    let id_token = location.split("id_token=").nth(1).ok_or("no id_token")?;
    let flow = OAuthFlowSample {
        response_type: Some("token".to_string()),
        redirect_uri: Some(lookalike.to_string()),
        registered_redirect_uris: vec![ws.url("/lab/oauth/callback")],
        jwt_token: Some(id_token.to_string()),
        ..OAuthFlowSample::default()
    };
    let ids: BTreeSet<String> = audit_oauth_oidc_flow(&flow)
        .into_iter()
        .map(|f| f.id)
        .collect();
    let wanted = [
        "oauth-implicit-flow",
        "oauth-jwt-alg-none",
        "oauth-missing-state",
        "oauth-redirect-insecure-http",
        "oauth-redirect-uri-mismatch",
    ];
    assert_eq!(ids, BTreeSet::from(wanted.map(str::to_string)));

    let page = send("/lab/saml/login").await?.body_utf8;
    let encoded = page
        .split("value=\"")
        .nth(1)
        .and_then(|s| s.split('"').next());
    let xml = base64::engine::general_purpose::STANDARD.decode(encoded.ok_or("no form value")?)?;
    let ids: BTreeSet<String> = audit_saml_assertion(std::str::from_utf8(&xml)?)?
        .into_iter()
        .map(|f| f.id)
        .collect();
    let wanted = [
        "saml-missing-inresponseto",
        "saml-missing-notonorafter",
        "saml-missing-signature",
    ];
    assert_eq!(ids, BTreeSet::from(wanted.map(str::to_string)));

    let legacy = send("/lab/legacy/download").await?;
    let pairs: Vec<(String, String)> = legacy
        .headers
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    let weak: BTreeSet<String> = observe_exchange_crypto(&[], &pairs, &[], &legacy.body)
        .into_iter()
        .filter(|o| o.weak.is_some())
        .map(|o| o.name)
        .collect();
    assert!(weak.iter().any(|n| n.contains("MD5")), "{weak:?}");
    assert!(
        weak.iter()
            .any(|n| n.contains("SHA-1") || n.contains("SHA1")),
        "{weak:?}"
    );
    Ok(())
}

#[tokio::test]
#[ignore = "needs the lab (just juice)"]
async fn repeater_reads_every_encoding_and_an_event_stream() -> TestResult {
    let ws = lab_or_skip!("encodings");
    for name in ["gzip", "br", "deflate"] {
        let resp = ws
            .send(&get(ws.url(&format!("/lab/encoded/{name}")), &[]))
            .await?;
        let wanted = format!(r#""encoding":"{name}""#);
        assert!(
            resp.body_utf8.contains(&wanted),
            "{name}: {:.80}",
            resp.body_utf8
        );
    }
    let events = ws.send(&get(ws.url("/lab/events"), &[])).await?;
    assert_eq!(events.body_utf8.matches("data: ").count(), 3);
    Ok(())
}

//! Crawl and scan as an account: what the locked cases leave to the builder.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex, PoisonError};

use domain::{HeaderList, ParamRef, TryReason, Verdict, WorkspaceStore};
use policy::{EgressPacer, NoiseProfile, ScopePolicy};
use proxy::active::{ActiveAuditConfig, AuditAccount, AuditRequest, CheckId, run_active_audit};
use proxy::crawler::{CrawlAccount, CrawlConfig, CrawlOptions, Crawler};
use proxy::intruder::{AttackContext, AttackControl};
use proxy::scan_report::UntestedReason;
use proxy::session_rules::{SessionRule, save_session_rules};
use proxy::{LoginBudget, SessionRegistry, Upstream};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// Every request seen. `/cached` keeps `X-Forwarded-Host` out of its cache key.
async fn lab(seen: Arc<Mutex<Vec<String>>>) -> std::io::Result<SocketAddr> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let cache = Arc::new(Mutex::new(std::collections::HashMap::new()));
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let mut buf = vec![0_u8; 16 * 1024];
            let read = sock.read(&mut buf).await.unwrap_or(0);
            let raw = String::from_utf8_lossy(&buf[..read]).into_owned();
            let target = raw
                .split_whitespace()
                .nth(1)
                .unwrap_or_default()
                .to_string();
            let signed_in = raw.contains("sid=live");
            let (status, extra, body) = if target == "/login" {
                ("200 OK", "set-cookie: sid=live; Path=/\r\n", String::new())
            } else if target == "/me" && !signed_in {
                ("401 Unauthorized", "", String::new())
            } else if target == "/me" {
                ("200 OK", "", "signed in".to_string())
            } else if target == "/token" {
                (
                    "200 OK",
                    "content-type: application/json\r\nset-cookie: extra=OtherCookie71; Path=/\r\n",
                    r#"{"access_token":"FreshToken71Value"}"#.to_string(),
                )
            } else {
                let host = raw.lines().find_map(|l| {
                    l.to_ascii_lowercase()
                        .strip_prefix("x-forwarded-host: ")
                        .map(str::to_string)
                });
                let mut cache = cache.lock().unwrap_or_else(PoisonError::into_inner);
                if let Some(host) = &host {
                    cache.insert(target.clone(), host.clone());
                }
                let held: String = cache.get(&target).cloned().unwrap_or_default();
                (
                    "200 OK",
                    "content-type: text/html\r\n",
                    format!("<a>{held}</a>"),
                )
            };
            seen.lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(raw);
            let answer = format!(
                "HTTP/1.1 {status}\r\n{extra}content-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(answer.as_bytes()).await;
        }
    });
    Ok(addr)
}

/// The session rule of the login "alice", which signs in to the lab.
fn rule_of(addr: SocketAddr) -> serde_json::Value {
    json!({
        "id": "r-own",
        "name": "own login",
        "enabled": true,
        "tools": ["scanner"],
        "url_scope": "",
        "actions": [{
            "kind": "login_macro",
            "steps": [{
                "method": "POST",
                "url": format!("http://{addr}/login"),
                "headers": [],
                "body": "user=alice",
                "extractor": { "kind": "set_cookie_only" }
            }],
            "check": { "invalid_statuses": [401], "invalid_body_regex": "",
                       "sign_in_redirect": true,
                       "page": { "url": format!("http://{addr}/me"), "holds": "signed in" } },
            "account": "alice",
            "hosts": [format!("http://{addr}")]
        }]
    })
}

/// A workspace that has that login.
fn signing_in(addr: SocketAddr) -> Result<WorkspaceStore, Box<dyn std::error::Error>> {
    let store = WorkspaceStore::open_in_memory()?;
    let rule: SessionRule = serde_json::from_value(rule_of(addr))?;
    save_session_rules(&store, &[rule])?;
    Ok(store)
}

#[tokio::test]
async fn the_visitor_beside_an_account_carries_nobodys_captured_session() -> TestResult {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let addr = lab(Arc::clone(&seen)).await?;
    let store = signing_in(addr)?;
    let policy = ScopePolicy::new(vec![addr.to_string()], vec![], true);
    let pacer = EgressPacer::from_profile(NoiseProfile::Off);
    let sessions = SessionRegistry::new();
    let ctx = AttackContext {
        policy: &policy,
        pacer: &pacer,
        store: &store,
        blobs: None,
        bus: None,
        sessions: Some(&sessions),
    };
    let request = AuditRequest {
        method: "GET".to_string(),
        url: format!("http://{addr}/cached"),
        headers: [
            ("Authorization", "Bearer CapturedBearer71"),
            ("Cookie", "sid=CapturedSid71"),
        ]
        .into_iter()
        .collect(),
        body: String::new(),
    };
    let cfg = ActiveAuditConfig {
        checks: vec![CheckId::CachePoisoning],
        test_headers: Vec::new(),
        account: Some(AuditAccount {
            name: "alice".to_string(),
            budget: Arc::new(LoginBudget::default()),
        }),
        ..ActiveAuditConfig::default()
    };

    run_active_audit(&[request], &cfg, ctx, &AttackControl::default(), |_| {}).await;

    let seen = seen.lock().unwrap_or_else(PoisonError::into_inner);
    let visitor = seen
        .iter()
        .filter(|raw| raw.starts_with("GET /cached") && !raw.contains("sid="))
        .count();
    assert!(visitor > 0, "{seen:?}");
    for raw in seen.iter() {
        assert!(!raw.contains("Captured"), "{raw}");
    }
    Ok(())
}

#[tokio::test]
async fn a_secret_the_account_is_answered_is_not_kept() -> TestResult {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let addr = lab(seen).await?;
    let store = signing_in(addr)?;
    let options = CrawlOptions {
        account: Some(CrawlAccount {
            name: "alice".to_string(),
            store: store.clone(),
            sessions: Arc::new(SessionRegistry::new()),
            blobs: None,
            bus: None,
            budget: Arc::new(LoginBudget::default()),
            vault_broker: None,
        }),
        ..CrawlOptions::default()
    };
    let policy = ScopePolicy::new(vec![addr.to_string()], vec![], true);

    Crawler::with_options(policy, CrawlConfig::default(), options)
        .crawl([format!("http://{addr}/token")], &Upstream::direct())
        .await?;

    let rows = store.list_traffic(100)?;
    assert!(rows.iter().any(|row| row.path == "/token"));
    for row in rows {
        let kept = format!("{row:?}");
        for secret in ["FreshToken71Value", "OtherCookie71"] {
            assert!(!kept.contains(secret), "{secret} kept in {kept}");
        }
    }
    Ok(())
}

/// A lab whose session ends on the first request that asks for a delay, so that probe is signed
/// in again and sent twice. Every other path wants the session.
async fn sleepy_lab(seen: Arc<Mutex<Vec<String>>>) -> std::io::Result<SocketAddr> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        let (mut ended, mut live) = (false, false);
        while let Ok((mut sock, _)) = listener.accept().await {
            let mut buf = vec![0_u8; 16 * 1024];
            let read = sock.read(&mut buf).await.unwrap_or(0);
            let raw = String::from_utf8_lossy(&buf[..read]).into_owned();
            let target = raw
                .split_whitespace()
                .nth(1)
                .unwrap_or_default()
                .to_string();
            let (status, extra) = if target == "/login" {
                live = true;
                ("200 OK", "set-cookie: sid=live; Path=/\r\n")
            } else if !ended && target.to_ascii_lowercase().contains("sleep") {
                (ended, live) = (true, false);
                ("401 Unauthorized", "")
            } else if live && raw.contains("sid=live") {
                ("200 OK", "")
            } else {
                ("401 Unauthorized", "")
            };
            seen.lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(raw);
            let answer = format!(
                "HTTP/1.1 {status}\r\n{extra}content-length: 9\r\nconnection: close\r\n\r\nsigned in"
            );
            let _ = sock.write_all(answer.as_bytes()).await;
        }
    });
    Ok(addr)
}

/// Audit `GET /item?id=1` with `check` as "alice".
async fn audit_as_alice(
    store: &WorkspaceStore,
    addr: SocketAddr,
    check: CheckId,
) -> proxy::active::AuditReport {
    let policy = ScopePolicy::new(vec![addr.to_string()], vec![], true);
    let pacer = EgressPacer::from_profile(NoiseProfile::Off);
    let sessions = SessionRegistry::new();
    let ctx = AttackContext {
        policy: &policy,
        pacer: &pacer,
        store,
        blobs: None,
        bus: None,
        sessions: Some(&sessions),
    };
    let request = AuditRequest {
        method: "GET".to_string(),
        url: format!("http://{addr}/item?id=1"),
        headers: HeaderList::new(),
        body: String::new(),
    };
    let cfg = ActiveAuditConfig {
        checks: vec![check],
        test_headers: Vec::new(),
        time_delay_secs: 2,
        account: Some(AuditAccount {
            name: "alice".to_string(),
            budget: Arc::new(LoginBudget::default()),
        }),
        ..ActiveAuditConfig::default()
    };
    run_active_audit(&[request], &cfg, ctx, &AttackControl::default(), |_| {}).await
}

#[tokio::test]
async fn a_time_check_that_signed_in_again_is_not_clean() -> TestResult {
    // One check for each of the two places that compare times.
    for check in [CheckId::SqlTime, CheckId::CommandInjection] {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let addr = sleepy_lab(seen).await?;
        let store = signing_in(addr)?;

        audit_as_alice(&store, addr, check).await;

        let tries = store.tries()?;
        assert!(
            tries.iter().any(|t| {
                matches!(&t.param, ParamRef::Named { name, .. } if name == "id")
                    && t.check.as_ref().is_some_and(|c| c.name == check.slug())
                    && t.verdict == Verdict::Unclear(TryReason::UnstableResponse)
            }),
            "{check:?}: {tries:?}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn a_login_that_needs_the_vault_sends_no_step_without_one() -> TestResult {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let addr = sleepy_lab(Arc::clone(&seen)).await?;
    let store = WorkspaceStore::open_in_memory()?;
    let mut rule = rule_of(addr);
    rule["actions"][0]["steps"] = json!([
        { "method": "GET", "url": format!("http://{addr}/prepare"), "headers": [], "body": "",
          "extractor": { "kind": "set_cookie_only" } },
        { "method": "POST", "url": format!("http://{addr}/login"), "headers": [],
          "body": "password={{vault:lab_password}}",
          "extractor": { "kind": "set_cookie_only" } }
    ]);
    save_session_rules(&store, &[serde_json::from_value(rule)?])?;

    let report = audit_as_alice(&store, addr, CheckId::XssReflected).await;

    let seen = seen.lock().unwrap_or_else(PoisonError::into_inner);
    assert!(
        !seen
            .iter()
            .any(|raw| raw.contains("/prepare") || raw.contains("/login")),
        "{seen:?}"
    );
    assert!(
        report.untested.count(UntestedReason::SignInFailed) > 0,
        "{report:?}"
    );
    Ok(())
}

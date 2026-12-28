//! Stay signed in: what the locked cases do not reach — where a password may go, vault handles
//! in steps, and the senders that sign in for nobody.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use domain::{AuthMacroRecord, HeaderList, WorkspaceStore};
use policy::ScopePolicy;
use protect::{AccessBundle, AgentVaultBroker};
use proxy::session_rules::{SessionRule, save_session_rules};
use proxy::{LoginContext, SessionRegistry, SignInWhy, TestReport, replay_request, test_login};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use crate::login_app::{App, PASSWORD};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn rule(url: &str, body: &str, hosts: &str) -> Result<SessionRule, serde_json::Error> {
    let step: Value = json!({
        "method": "POST",
        "url": url,
        "headers": [["Content-Type", "application/x-www-form-urlencoded"]],
        "body": body,
        "extractor": {"kind": "set_cookie_only"}
    });
    serde_json::from_value(json!({
        "id": "r-more",
        "name": "More",
        "enabled": true,
        "tools": ["scanner", "intruder", "repeater", "sequencer"],
        "url_scope": "",
        "actions": [{
            "kind": "login_macro",
            "steps": [step],
            "check": {"invalid_statuses": [401], "invalid_body_regex": "", "sign_in_redirect": false},
            "account": "alice",
            "hosts": [hosts]
        }]
    }))
}

async fn signs_in(
    policy: &ScopePolicy,
    store: &WorkspaceStore,
    vault_broker: Option<&AgentVaultBroker>,
) -> TestReport {
    let ctx = LoginContext {
        policy,
        store,
        blobs: None,
        bus: None,
        vault_broker,
    };
    test_login(&ctx, &SessionRegistry::new(), "r-more").await
}

/// An HTTPS server with a certificate it signed itself; `seen` holds what reached it.
async fn self_signed() -> Result<(SocketAddr, Arc<Mutex<Vec<String>>>), Box<dyn std::error::Error>>
{
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])?;
    let key = rustls::pki_types::PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(
        certified.key_pair.serialize_der(),
    ));
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_no_client_auth()
    .with_single_cert(vec![certified.cert.der().clone()], key)?;
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&seen);
    tokio::spawn(async move {
        while let Ok((sock, _)) = listener.accept().await {
            let (acceptor, log) = (acceptor.clone(), Arc::clone(&log));
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(sock).await else {
                    return;
                };
                let mut buf = vec![0_u8; 8192];
                while let Ok(read @ 1..) = tls.read(&mut buf).await {
                    if let Ok(mut log) = log.lock() {
                        log.push(String::from_utf8_lossy(&buf[..read]).into_owned());
                    }
                    let _ = tls
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                        .await;
                }
            });
        }
    });
    Ok((addr, seen))
}

#[tokio::test]
async fn a_password_never_goes_to_a_certificate_that_does_not_verify() -> TestResult {
    let (addr, seen) = self_signed().await?;
    let host = format!("localhost:{}", addr.port());
    let store = WorkspaceStore::open_in_memory()?;
    let policy = ScopePolicy::new(vec![host.clone()], vec![], true);
    save_session_rules(
        &store,
        &[rule(
            &format!("https://{host}/login"),
            &format!("user=alice&password={PASSWORD}"),
            &format!("https://{host}"),
        )?],
    )?;

    let report = signs_in(&policy, &store, None).await;

    assert!(report.outcome.is_err(), "{report:?}");
    let seen = seen.lock().map_err(|e| e.to_string())?;
    assert!(seen.is_empty(), "{seen:?}");
    Ok(())
}

#[tokio::test]
async fn a_step_takes_a_vault_handle_only_with_the_operators_broker() -> TestResult {
    let app = App::start().await?;
    let host = app.addr.to_string();
    let broker = AgentVaultBroker::ephemeral();
    broker.put_secret(
        "operator",
        "env",
        "",
        "alice",
        PASSWORD,
        AccessBundle::for_http(vec![host.clone()], vec!["POST".into()], vec![]),
    )?;
    let store = WorkspaceStore::open_in_memory()?;
    let policy = ScopePolicy::new(vec![host], vec![], true);
    save_session_rules(
        &store,
        &[rule(
            &app.url("/login"),
            "user=alice&password={{vault:env/alice}}&csrf=none",
            &app.origin(),
        )?],
    )?;

    let without = signs_in(&policy, &store, None).await;
    assert_eq!(without.outcome, Err(SignInWhy::Policy));
    assert_eq!(app.requests("POST", "/login").len(), 0);

    let _ = signs_in(&policy, &store, Some(&broker)).await;
    let sent = app.requests("POST", "/login");
    assert!(
        sent.first().is_some_and(|seen| seen.raw.contains(PASSWORD)),
        "the handle is filled on the wire"
    );
    Ok(())
}

#[tokio::test]
async fn senders_that_say_nothing_sign_in_for_nobody() -> TestResult {
    let app = App::start().await?;
    let store = WorkspaceStore::open_in_memory()?;
    let policy = ScopePolicy::new(vec![app.addr.to_string()], vec![], true);
    save_session_rules(
        &store,
        &[rule(
            &app.url("/login"),
            &format!("user=alice&password={PASSWORD}"),
            &app.origin(),
        )?],
    )?;
    let request = proxy::ReplayRequest {
        method: "GET".into(),
        url: app.url("/public"),
        headers: HeaderList::from_iter([("Cookie".to_string(), "sid=[SESSION:More]".to_string())]),
        body: Vec::new(),
    };

    replay_request(&request, &policy, &store, None, None).await?;
    let record = AuthMacroRecord {
        id: "m".into(),
        name: "m".into(),
        login_method: "GET".into(),
        login_url: app.url("/public"),
        login_body: String::new(),
        extract_kind: "json".into(),
        extract_pattern: "/token".into(),
        inject_header: "Authorization".into(),
        inject_prefix: "Bearer ".into(),
        enabled: true,
        updated_at_ms: 1,
    };
    let _ = proxy::execute_auth_macro(&record, &policy, &store, None, None).await;

    assert_eq!(app.logins(), 0);
    assert_eq!(app.requests("POST", "/login").len(), 0);
    for seen in app.seen() {
        assert!(!seen.raw.contains("SESSION"), "{}", seen.raw);
    }
    Ok(())
}

#[tokio::test]
async fn the_auth_macro_keeps_the_jar_cookies_it_logged_in_with() -> TestResult {
    let app = App::start().await?;
    let store = WorkspaceStore::open_in_memory()?;
    let policy = ScopePolicy::new(vec![app.addr.to_string()], vec![], true);
    let mut jar = serde_json::to_value(rule(&app.url("/login"), "a=1", &app.origin())?)?;
    jar["actions"] = json!([{"kind": "set_cookie", "name": "csrf", "value": "FromTheRule"}]);
    save_session_rules(&store, &[serde_json::from_value(jar)?])?;
    let record = AuthMacroRecord {
        id: "m".into(),
        name: "m".into(),
        login_method: "GET".into(),
        login_url: app.url("/public"),
        login_body: String::new(),
        extract_kind: "json".into(),
        extract_pattern: "/token".into(),
        inject_header: "Authorization".into(),
        inject_prefix: "Bearer ".into(),
        enabled: true,
        updated_at_ms: 1,
    };

    let _ = proxy::execute_auth_macro(&record, &policy, &store, None, None).await;

    let seen = app.requests("GET", "/public");
    let sent = seen.first().ok_or("not sent")?;
    assert_eq!(sent.cookie("csrf"), Some("FromTheRule"));
    Ok(())
}

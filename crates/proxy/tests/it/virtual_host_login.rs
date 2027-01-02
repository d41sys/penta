//! A virtual host found at an address is another site: a scan of it takes nothing along that is
//! kept for the address, and names the site in the TLS handshake.

use std::sync::{Arc, Mutex};

use domain::{HeaderList, WorkspaceStore};
use policy::{EgressPacer, NoiseProfile, ScopePolicy};
use proxy::active::{ActiveAuditConfig, AuditRequest, CheckId, run_active_audit};
use proxy::intruder::{AttackContext, AttackControl};
use proxy::session_rules::{SessionRule, save_session_rules};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const GUESSED: &str = "admin.shop.test";

/// A server that keeps the first bytes of every connection and answers 200.
async fn lab() -> Result<(std::net::SocketAddr, Arc<Mutex<Vec<String>>>), std::io::Error> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let seen = Arc::new(Mutex::new(Vec::new()));
    let kept = Arc::clone(&seen);
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut first = vec![0; 8192];
            let read = stream.read(&mut first).await.unwrap_or(0);
            if let Ok(mut kept) = kept.lock() {
                kept.push(String::from_utf8_lossy(&first[..read]).into_owned());
            }
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await;
        }
    });
    Ok((addr, seen))
}

/// Audit `url` under the name `host`, with a rule that signs every scan request.
async fn audit(url: String, host: &str) -> TestResult {
    let store = WorkspaceStore::open_in_memory()?;
    let rule: SessionRule = serde_json::from_value(serde_json::json!({
        "id": "r1",
        "name": "sign",
        "tools": ["scanner"],
        "actions": [{"kind": "set_header", "name": "X-Login", "value": "kept-for-the-address"}]
    }))?;
    save_session_rules(&store, &[rule])?;
    let policy = ScopePolicy::new(Vec::new(), Vec::new(), true);
    let pacer = EgressPacer::from_profile(NoiseProfile::Off);
    let ctx = AttackContext {
        policy: &policy,
        pacer: &pacer,
        store: &store,
        blobs: None,
        bus: None,
        sessions: None,
    };
    let requests = [AuditRequest {
        method: "GET".into(),
        url,
        headers: HeaderList::from_iter([("Host", host)]),
        body: Vec::new(),
    }];
    let cfg = ActiveAuditConfig {
        checks: vec![CheckId::XssReflected],
        test_headers: Vec::new(),
        ..ActiveAuditConfig::default()
    };
    run_active_audit(&requests, &cfg, ctx, &AttackControl::default(), |_| {}).await;
    Ok(())
}

#[tokio::test]
async fn a_session_rule_of_the_address_does_not_go_to_another_site_on_it() -> TestResult {
    let (addr, seen) = lab().await?;
    audit(format!("http://{addr}/?q=1"), GUESSED).await?;
    let seen = seen.lock().map_err(|_| "lock")?;
    assert!(!seen.is_empty());
    for request in seen.iter() {
        assert!(request.contains(GUESSED), "{request}");
        assert!(!request.contains("kept-for-the-address"), "{request}");
    }
    Ok(())
}

#[tokio::test]
async fn the_rule_still_signs_the_addresss_own_site() -> TestResult {
    let (addr, seen) = lab().await?;
    audit(format!("http://{addr}/?q=1"), &addr.to_string()).await?;
    let seen = seen.lock().map_err(|_| "lock")?;
    assert!(
        seen.iter().any(|r| r.contains("kept-for-the-address")),
        "{seen:?}"
    );
    Ok(())
}

#[tokio::test]
async fn another_site_on_an_address_is_named_in_the_tls_handshake() -> TestResult {
    let (addr, seen) = lab().await?;
    // The lab speaks no TLS: the handshake fails, after the client has named what it wants.
    audit(format!("https://{addr}/?q=1"), GUESSED).await?;
    let seen = seen.lock().map_err(|_| "lock")?;
    assert!(seen.iter().any(|hello| hello.contains(GUESSED)), "{seen:?}");
    Ok(())
}

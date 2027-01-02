//! A PoC replayed through a proxy pins the proxy and the target before anything is sent.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use agent::{PocRequest, SendVia, VerifyError, send_once};
use policy::ScopePolicy;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn get(url: &str) -> PocRequest {
    PocRequest {
        account: None,
        method: "GET".to_string(),
        url: url.to_string(),
        headers: BTreeMap::new(),
        body: None,
    }
}

#[tokio::test]
async fn a_forbidden_proxy_or_target_is_refused_before_a_dial()
-> Result<(), Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let proxy = format!("http://{}", listener.local_addr()?);
    let hits = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&hits);
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            seen.fetch_add(1, Ordering::SeqCst);
            let mut buf = [0_u8; 1024];
            let _ = sock.read(&mut buf).await;
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await;
        }
    });
    let policy = ScopePolicy::new(
        vec!["93.184.216.34".to_string(), "10.0.0.1".to_string()],
        vec![],
        false,
    );
    for (url, proxy) in [
        // A private proxy address.
        ("http://93.184.216.34/", "http://10.255.255.1:3128"),
        // A private target, which the proxy would otherwise be asked to reach.
        ("http://10.0.0.1/", proxy.as_str()),
    ] {
        let sent = send_once(&policy, &get(url), SendVia::Proxy(proxy, None)).await;
        assert!(
            matches!(sent, Err(VerifyError::PolicyDenied(_))),
            "{url} via {proxy}: {:?}",
            sent.map(|o| o.status)
        );
    }
    assert_eq!(hits.load(Ordering::SeqCst), 0);

    // Penta's own loopback listener is still used, with the loopback lab off.
    let seen = send_once(
        &policy,
        &get("http://93.184.216.34/"),
        SendVia::Proxy(&proxy, None),
    )
    .await?;
    assert_eq!(seen.body, b"ok");
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    Ok(())
}

#[tokio::test]
async fn a_session_marker_is_never_handed_to_a_proxy() -> Result<(), Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let proxy = format!("http://{}", listener.local_addr()?);
    let policy = ScopePolicy::new(vec!["93.184.216.34".to_string()], vec![], false);
    let mut request = get("http://93.184.216.34/");
    request
        .headers
        .insert("Cookie".to_string(), "sid=[SESSION:alice]".to_string());

    let sent = send_once(&policy, &request, SendVia::Proxy(&proxy, None)).await;

    assert!(
        matches!(&sent, Err(VerifyError::PolicyDenied(why)) if why.contains("SESSION")),
        "{:?}",
        sent.map(|o| o.status)
    );
    Ok(())
}

#[tokio::test]
async fn a_proxy_that_is_not_pentas_is_not_asked_for_an_overridden_host()
-> Result<(), Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let proxy = format!("http://{}", listener.local_addr()?);
    let policy = ScopePolicy::new(
        vec!["app.penta.test".to_string(), "127.0.0.1".to_string()],
        vec![],
        true,
    );
    let settings = proxy::ListenerSettings {
        host_overrides: vec![proxy::HostOverrideSetting {
            id: "host-1".to_string(),
            enabled: true,
            host: "app.penta.test".to_string(),
            address: "127.0.0.1".to_string(),
        }],
        ..proxy::ListenerSettings::default()
    };
    let store = domain::WorkspaceStore::open_in_memory()?;
    let saved = settings.save(&store, proxy::SecretChanges::default())?;

    let request = get("http://app.penta.test/");
    let sent = send_once(&policy, &request, SendVia::Proxy(&proxy, Some(&saved))).await;

    assert!(
        matches!(&sent, Err(VerifyError::PolicyDenied(why)) if why.contains("the host override")),
        "{:?}",
        sent.map(|o| o.status)
    );
    let asked = tokio::time::timeout(std::time::Duration::from_millis(100), listener.accept());
    assert!(asked.await.is_err(), "the proxy was asked");
    Ok(())
}

#[tokio::test]
async fn a_proxy_that_is_not_pentas_is_not_asked_for_a_blocked_host()
-> Result<(), Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let proxy = format!("http://{}", listener.local_addr()?);
    let policy = ScopePolicy::new(vec!["93.184.216.34".to_string()], vec![], false);
    let store = domain::WorkspaceStore::open_in_memory()?;
    store.upsert_asset_intercept_rule(&domain::AssetInterceptRuleRecord {
        id: "r".to_string(),
        name: "r".to_string(),
        enabled: true,
        match_kind: "cidr".to_string(),
        pattern: "93.184.216.0/24".to_string(),
        action: "block".to_string(),
        created_at_ms: 1,
    })?;
    let saved = proxy::Upstream::load(&store)?;

    let request = get("http://93.184.216.34/");
    let sent = send_once(&policy, &request, SendVia::Proxy(&proxy, Some(&saved))).await;

    assert!(
        matches!(sent, Err(VerifyError::PolicyDenied(_))),
        "{:?}",
        sent.map(|o| o.status)
    );
    Ok(())
}

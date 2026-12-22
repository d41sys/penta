//! Browser-proxy passthrough: out-of-scope traffic is relayed untouched and never recorded.

use std::error::Error;

use domain::{BlobStore, EventBus, WorkspaceStore};
use policy::ScopePolicy;
use proxy::{
    HostPattern, ListenerRouting, ProxyConfig, ProxyStartOptions, UpstreamHop, UpstreamProxy,
    UpstreamProxyKind, UpstreamRule, start_proxy_with_options,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// Upstream that answers each connection with its first request line.
async fn spawn_echo_upstream() -> Result<std::net::SocketAddr, std::io::Error> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0_u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let head = String::from_utf8_lossy(&buf[..n]);
                let line = head.lines().next().unwrap_or_default().to_string();
                let body = format!("SAW {line}");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });
    Ok(addr)
}

#[tokio::test]
async fn out_of_scope_http_and_connect_pass_through_unrecorded() -> Result<(), Box<dyn Error>> {
    let upstream = spawn_echo_upstream().await?;
    let dir = std::env::temp_dir().join(format!("penta-passthrough-{}", std::process::id()));
    let store = WorkspaceStore::open_in_memory()?;
    let running = start_proxy_with_options(
        ProxyConfig {
            listen_addr: "127.0.0.1:0".to_string(),
            ..ProxyConfig::default()
        },
        // The lab switch lets the loopback upstream stand in for a public host.
        ScopePolicy::new(vec!["in-scope.test".to_string()], vec![], true).for_operator(),
        store.clone(),
        BlobStore::open(dir.join("blobs"))?,
        EventBus::new(),
        "passthrough",
        ProxyStartOptions::default().with_passthrough_out_of_scope(true),
    )
    .await?;
    running.intercept.set_enabled(true);

    // Plain HTTP: relayed with origin-form target, not paused by intercept.
    let mut client = TcpStream::connect(running.addr).await?;
    client
        .write_all(
            format!("GET http://{upstream}/plain?q=1 HTTP/1.1\r\nHost: {upstream}\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )
        .await?;
    let mut out = String::new();
    client.read_to_string(&mut out).await?;
    assert!(out.contains("SAW GET /plain?q=1 HTTP/1.1"), "{out}");

    // CONNECT: blind tunnel, the upstream sees the client's bytes verbatim.
    let mut client = TcpStream::connect(running.addr).await?;
    client
        .write_all(format!("CONNECT {upstream} HTTP/1.1\r\nHost: {upstream}\r\n\r\n").as_bytes())
        .await?;
    let mut head = [0_u8; 256];
    let n = client.read(&mut head).await?;
    assert!(String::from_utf8_lossy(&head[..n]).starts_with("HTTP/1.1 200"));
    client.write_all(b"RAW-BYTES-NOT-HTTP\r\n").await?;
    let mut out = String::new();
    client.read_to_string(&mut out).await?;
    assert!(out.contains("SAW RAW-BYTES-NOT-HTTP"), "{out}");

    assert!(running.intercept.list_pending().is_empty());
    assert!(store.list_traffic(10)?.is_empty());
    running.shutdown();
    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn denylisted_host_is_refused_without_contacting_upstream() -> Result<(), Box<dyn Error>> {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let upstream = listener.local_addr()?;
    let contacted = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&contacted);
    tokio::spawn(async move {
        while listener.accept().await.is_ok() {
            counter.fetch_add(1, Ordering::SeqCst);
        }
    });

    let dir = std::env::temp_dir().join(format!("penta-passthrough-deny-{}", std::process::id()));
    let store = WorkspaceStore::open_in_memory()?;
    let running = start_proxy_with_options(
        ProxyConfig {
            listen_addr: "127.0.0.1:0".to_string(),
            ..ProxyConfig::default()
        },
        ScopePolicy::new(vec![], vec![upstream.to_string()], false).for_operator(),
        store.clone(),
        BlobStore::open(dir.join("blobs"))?,
        EventBus::new(),
        "passthrough-deny",
        ProxyStartOptions::default().with_passthrough_out_of_scope(true),
    )
    .await?;

    for request in [
        format!(
            "GET http://{upstream}/x HTTP/1.1\r\nHost: {upstream}\r\nConnection: close\r\n\r\n"
        ),
        format!("CONNECT {upstream} HTTP/1.1\r\nHost: {upstream}\r\nConnection: close\r\n\r\n"),
    ] {
        let mut client = TcpStream::connect(running.addr).await?;
        client.write_all(request.as_bytes()).await?;
        let mut out = String::new();
        client.read_to_string(&mut out).await?;
        assert!(out.starts_with("HTTP/1.1 403"), "{out}");
        assert!(out.contains("denylist"), "{out}");
    }

    assert_eq!(contacted.load(Ordering::SeqCst), 0);
    assert!(store.list_traffic(10)?.is_empty());
    running.shutdown();
    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn path_rules_decide_recording_on_in_scope_hosts() -> Result<(), Box<dyn Error>> {
    use policy::{ScopeProtocol, ScopeRule, ScopeRuleKind, ScopeRuleSpec};

    let upstream = spawn_echo_upstream().await?;
    let dir = std::env::temp_dir().join(format!("penta-passthrough-path-{}", std::process::id()));
    let store = WorkspaceStore::open_in_memory()?;
    let exclude_static = ScopeRule::try_from(ScopeRuleSpec {
        kind: ScopeRuleKind::Exclude,
        enabled: true,
        protocol: ScopeProtocol::Any,
        host: "127.0.0.1".to_string(),
        host_regex: false,
        port: None,
        path: "/static/".to_string(),
    })?;
    let running = start_proxy_with_options(
        ProxyConfig {
            listen_addr: "127.0.0.1:0".to_string(),
            ..ProxyConfig::default()
        },
        ScopePolicy::new(vec![upstream.to_string()], vec![], false)
            .for_operator()
            .with_rules(vec![exclude_static]),
        store.clone(),
        BlobStore::open(dir.join("blobs"))?,
        EventBus::new(),
        "passthrough-path",
        ProxyStartOptions::default().with_passthrough_out_of_scope(true),
    )
    .await?;

    for path in ["/static/app.js", "/api/users"] {
        let mut client = TcpStream::connect(running.addr).await?;
        client
            .write_all(
                format!("GET http://{upstream}{path} HTTP/1.1\r\nHost: {upstream}\r\nConnection: close\r\n\r\n")
                    .as_bytes(),
            )
            .await?;
        let mut out = String::new();
        client.read_to_string(&mut out).await?;
        assert!(out.contains(&format!("SAW GET {path} HTTP/1.1")), "{out}");
    }

    let recorded: Vec<String> = store
        .list_traffic(10)?
        .into_iter()
        .map(|t| t.path)
        .collect();
    assert_eq!(recorded, vec!["/api/users".to_string()]);
    // Only the recorded exchange's response body reaches disk; the unrecorded one leaves no
    // body behind and nothing waiting for removal.
    let body_path = |body: &str| {
        let hash = blake3::hash(body.as_bytes()).to_hex().to_string();
        dir.join("blobs").join(&hash[..2]).join(hash)
    };
    assert!(body_path("SAW GET /api/users HTTP/1.1").exists());
    assert!(!body_path("SAW GET /static/app.js HTTP/1.1").exists());
    assert!(store.queued_blob_removals()?.is_empty());
    running.shutdown();
    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn out_of_scope_browsing_never_reaches_loopback_private_or_metadata()
-> Result<(), Box<dyn Error>> {
    let upstream = spawn_echo_upstream().await?;
    let port = upstream.port();
    let dir = std::env::temp_dir().join(format!("penta-passthrough-ssrf-{}", std::process::id()));
    let store = WorkspaceStore::open_in_memory()?;
    let running = start_proxy_with_options(
        ProxyConfig {
            listen_addr: "127.0.0.1:0".to_string(),
            ..ProxyConfig::default()
        },
        ScopePolicy::new(vec!["in-scope.test".to_string()], vec![], false).for_operator(),
        store.clone(),
        BlobStore::open(dir.join("blobs"))?,
        EventBus::new(),
        "passthrough",
        ProxyStartOptions::default().with_passthrough_out_of_scope(true),
    )
    .await?;
    for authority in [
        format!("127.0.0.1:{port}"),
        format!("localhost:{port}"),
        "169.254.169.254:80".to_string(),
        "10.0.0.1:80".to_string(),
        "metadata.google.internal:80".to_string(),
    ] {
        for request in [
            format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n"),
            format!("GET http://{authority}/ HTTP/1.1\r\nHost: {authority}\r\n\r\n"),
        ] {
            let mut client = TcpStream::connect(running.addr).await?;
            client.write_all(request.as_bytes()).await?;
            let mut head = [0_u8; 256];
            let n = client.read(&mut head).await?;
            let head = String::from_utf8_lossy(&head[..n]).into_owned();
            assert!(head.starts_with("HTTP/1.1 403"), "{request}: {head}");
        }
    }
    running.shutdown();
    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn any_configured_upstream_proxy_refuses_out_of_scope_traffic() -> Result<(), Box<dyn Error>>
{
    let upstream = spawn_echo_upstream().await?;
    let dir = std::env::temp_dir().join(format!("penta-passthrough-routed-{}", std::process::id()));
    // The rule is for another host: out-of-scope traffic is still not sent around it.
    let routing = ListenerRouting {
        upstream_rules: vec![UpstreamRule {
            destination: HostPattern::parse("*.corp.test")?,
            hop: UpstreamHop::Proxy(UpstreamProxy::new(UpstreamProxyKind::Http, "127.0.0.1", 9)?),
        }],
        ..ListenerRouting::default()
    };
    let running = start_proxy_with_options(
        ProxyConfig {
            listen_addr: "127.0.0.1:0".to_string(),
            ..ProxyConfig::default()
        },
        ScopePolicy::new(vec!["in-scope.test".to_string()], vec![], true).for_operator(),
        WorkspaceStore::open_in_memory()?,
        BlobStore::open(dir.join("blobs"))?,
        EventBus::new(),
        "passthrough",
        ProxyStartOptions::default()
            .with_passthrough_out_of_scope(true)
            .with_routing(routing),
    )
    .await?;
    let mut client = TcpStream::connect(running.addr).await?;
    client
        .write_all(format!("CONNECT {upstream} HTTP/1.1\r\nHost: {upstream}\r\n\r\n").as_bytes())
        .await?;
    let mut head = [0_u8; 512];
    let n = client.read(&mut head).await?;
    let head = String::from_utf8_lossy(&head[..n]).into_owned();
    assert!(head.starts_with("HTTP/1.1 403"), "{head}");
    running.shutdown();
    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

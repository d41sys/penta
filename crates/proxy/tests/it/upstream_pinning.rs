//! Upstream proxy hops are resolved and pinned under the SSRF rules before any dial.

use std::error::Error;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::in_folder::ProxyInFolder;
use domain::{BlobStore, EventBus, HeaderList, WorkspaceStore};
use policy::{EgressPacer, NoiseProfile, ScopePolicy};
use proxy::desync::{DesyncOptions, run_desync_scan};
use proxy::intruder::{AttackContext, AttackControl};
use proxy::replay::{
    RedirectMode, ReplayInput, ReplayOptions, ReplayRequest, replay_following_redirects,
};
use proxy::{
    HostPattern, ListenerRouting, ProxyConfig, ProxyPipelineControls, ProxyStartOptions,
    UpstreamHop, UpstreamProxy, UpstreamProxyKind, UpstreamRule, start_proxy_with_options,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

type TestResult = Result<(), Box<dyn Error>>;

/// A public address no test ever reaches: every case is refused before a dial.
const TARGET: &str = "93.184.216.34";

/// A stand-in upstream proxy that counts the connections it gets.
async fn counting_proxy() -> std::io::Result<(SocketAddr, Arc<AtomicUsize>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let hits = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&hits);
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            seen.fetch_add(1, Ordering::SeqCst);
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await;
        }
    });
    Ok((addr, hits))
}

fn via(host: &str, port: u16) -> Result<ListenerRouting, String> {
    Ok(ListenerRouting {
        upstream_rules: vec![UpstreamRule {
            destination: HostPattern::parse("*")?,
            hop: UpstreamHop::Proxy(UpstreamProxy::new(UpstreamProxyKind::Http, host, port)?),
        }],
        ..ListenerRouting::default()
    })
}

async fn listener(
    policy: ScopePolicy,
    routing: ListenerRouting,
) -> Result<ProxyInFolder, Box<dyn Error>> {
    let dir = tempfile::tempdir()?;
    let running = start_proxy_with_options(
        ProxyConfig {
            listen_addr: "127.0.0.1:0".to_string(),
            ..ProxyConfig::default()
        },
        policy,
        WorkspaceStore::open_in_memory()?,
        BlobStore::open(dir.path())?,
        EventBus::new(),
        "pinning",
        ProxyStartOptions::default().with_upstream(proxy::Upstream::new(routing)),
    )
    .await?;
    Ok(ProxyInFolder::new(running, dir))
}

/// The first response head the listener answers `request` with.
async fn ask(proxy: SocketAddr, request: &str) -> Result<String, Box<dyn Error>> {
    let mut client = TcpStream::connect(proxy).await?;
    client.write_all(request.as_bytes()).await?;
    let mut buf = vec![0_u8; 4096];
    let n = client.read(&mut buf).await?;
    Ok(String::from_utf8_lossy(&buf[..n]).into_owned())
}

/// Refusals for every kind of upstream proxy the policy forbids: a link-local address, a
/// metadata address, and a denylisted proxy host.
fn forbidden_hops(local: u16) -> [(ScopePolicy, &'static str, u16); 3] {
    let scope = |lab: bool, deny: &[&str]| {
        ScopePolicy::new(
            vec![TARGET.to_string()],
            deny.iter().map(ToString::to_string).collect(),
            lab,
        )
    };
    [
        (scope(false, &[]), "169.254.7.7", 3128),
        (scope(false, &[]), "100.100.100.200", 3128),
        (scope(true, &["localhost"]), "localhost", local),
    ]
}

#[tokio::test]
async fn listener_refuses_a_routed_proxy_the_policy_forbids() -> TestResult {
    let (local, hits) = counting_proxy().await?;
    for (policy, host, port) in forbidden_hops(local.port()) {
        let running = listener(policy, via(host, port)?).await?;
        let plain = format!("GET http://{TARGET}/ HTTP/1.1\r\nHost: {TARGET}\r\n\r\n");
        let upgrade = format!(
            "GET http://{TARGET}/ws HTTP/1.1\r\nHost: {TARGET}\r\nConnection: Upgrade\r\n\
             Upgrade: websocket\r\nSec-WebSocket-Version: 13\r\n\
             Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
        );
        for request in [plain, upgrade] {
            let head = ask(running.addr, &request).await?;
            assert!(head.starts_with("HTTP/1.1 403"), "{host}: {head}");
        }
        running.shutdown().await;
    }
    assert_eq!(hits.load(Ordering::SeqCst), 0);
    Ok(())
}

#[tokio::test]
async fn in_scope_tls_passthrough_refuses_a_routed_proxy_the_policy_forbids() -> TestResult {
    let (local, hits) = counting_proxy().await?;
    for (policy, host, port) in forbidden_hops(local.port()) {
        let mut routing = via(host, port)?;
        routing.tls_passthrough = vec![HostPattern::parse(TARGET)?];
        let running = listener(policy, routing).await?;
        let head = ask(
            running.addr,
            &format!("CONNECT {TARGET}:443 HTTP/1.1\r\nHost: {TARGET}:443\r\n\r\n"),
        )
        .await?;
        assert!(head.starts_with("HTTP/1.1 403"), "{host}: {head}");
        running.shutdown().await;
    }
    assert_eq!(hits.load(Ordering::SeqCst), 0);
    Ok(())
}

/// The upstream proxy resolves a routed name itself, so the target is checked here first.
#[tokio::test]
async fn in_scope_tls_passthrough_refuses_a_name_resolving_to_a_denied_address() -> TestResult {
    let (local, hits) = counting_proxy().await?;
    let policy = ScopePolicy::new(
        vec!["localhost".to_string()],
        vec!["127.0.0.1".to_string()],
        true,
    );
    // The proxy hop is the other loopback address, which the denylist leaves open.
    let mut routing = via("::1", local.port())?;
    routing.upstream_rules[0].destination = HostPattern::parse("localhost")?;
    routing.tls_passthrough = vec![HostPattern::parse("localhost")?];
    let running = listener(policy, routing).await?;
    let head = ask(
        running.addr,
        "CONNECT localhost:443 HTTP/1.1\r\nHost: localhost:443\r\n\r\n",
    )
    .await?;
    assert!(head.starts_with("HTTP/1.1 403"), "{head}");
    assert_eq!(hits.load(Ordering::SeqCst), 0);
    running.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn repeater_sends_refuse_a_routed_proxy_the_policy_forbids() -> TestResult {
    let (local, hits) = counting_proxy().await?;
    let request = ReplayRequest {
        method: "GET".to_string(),
        url: format!("http://{TARGET}/"),
        headers: HeaderList::new(),
        body: Vec::new(),
    };
    let raw = format!("GET / HTTP/1.1\r\nHost: {TARGET}\r\n\r\n");
    for (policy, host, port) in forbidden_hops(local.port()) {
        let upstream = proxy::Upstream::new(via(host, port)?);
        let store = WorkspaceStore::open_in_memory()?;
        for input in [
            ReplayInput::Framed(&request),
            ReplayInput::Verbatim {
                url: &request.url,
                raw: raw.as_bytes(),
            },
        ] {
            let sent = replay_following_redirects(
                input,
                &policy,
                &store,
                ReplayOptions {
                    upstream: Some(&upstream),
                    ..ReplayOptions::default()
                },
                RedirectMode::Never,
                1,
            )
            .await;
            let err = sent.err().ok_or("the send went through")?.to_string();
            assert!(err.contains("upstream proxy"), "{host}: {err}");
            assert!(err.contains("denied"), "{host}: {err}");
        }
    }
    assert_eq!(hits.load(Ordering::SeqCst), 0);
    Ok(())
}

/// An origin that answers every request `429` with a long `Retry-After`.
async fn throttling_origin() -> std::io::Result<SocketAddr> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let mut buf = [0_u8; 4096];
            let _ = sock.read(&mut buf).await;
            let _ = sock
                .write_all(
                    b"HTTP/1.1 429 Too Many Requests\r\nRetry-After: 30\r\n\
                      Content-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
        }
    });
    Ok(addr)
}

#[tokio::test]
async fn retry_after_from_an_upstream_reaches_the_pacer() -> TestResult {
    let origin = throttling_origin().await?;
    let policy = ScopePolicy::new(vec![origin.to_string()], vec![], true);
    let store = WorkspaceStore::open_in_memory()?;
    let host_port = origin.to_string();
    let balanced = || Arc::new(EgressPacer::from_profile(NoiseProfile::Balanced));

    let through_listener = balanced();
    let running = listener(policy.clone(), ListenerRouting::default()).await?;
    running.update_pipeline(
        ProxyPipelineControls::default().with_pacer(Arc::clone(&through_listener)),
    );
    let head = ask(
        running.addr,
        &format!("GET http://{origin}/ HTTP/1.1\r\nHost: {origin}\r\n\r\n"),
    )
    .await?;
    assert!(head.starts_with("HTTP/1.1 429"), "{head}");

    let through_repeater = balanced();
    let pipeline = ProxyPipelineControls::default().with_pacer(Arc::clone(&through_repeater));
    let request = ReplayRequest {
        method: "GET".to_string(),
        url: format!("http://{origin}/"),
        headers: HeaderList::new(),
        body: Vec::new(),
    };
    proxy::replay_with_pipeline(&request, &policy, &store, None, None, &pipeline).await?;

    let through_upgrade = balanced();
    let upgrading = listener(policy.clone(), ListenerRouting::default()).await?;
    upgrading
        .update_pipeline(ProxyPipelineControls::default().with_pacer(Arc::clone(&through_upgrade)));
    let head = ask(
        upgrading.addr,
        &format!(
            "GET http://{origin}/ws HTTP/1.1\r\nHost: {origin}\r\nConnection: Upgrade\r\n\
             Upgrade: websocket\r\nSec-WebSocket-Version: 13\r\n\
             Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
        ),
    )
    .await?;
    assert!(head.starts_with("HTTP/1.1 429"), "{head}");
    upgrading.shutdown().await;

    // Well past the profile's own backoff, well short of what the server asked.
    tokio::time::pause();
    tokio::time::advance(std::time::Duration::from_secs(20)).await;
    assert!(!through_listener.try_acquire(&host_port), "listener");
    assert!(!through_repeater.try_acquire(&host_port), "repeater");
    assert!(
        !through_upgrade.try_acquire(&host_port),
        "websocket upgrade"
    );
    tokio::time::advance(std::time::Duration::from_secs(11)).await;
    assert!(through_listener.try_acquire(&host_port));
    assert!(through_repeater.try_acquire(&host_port));
    running.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn retry_after_seen_by_the_desync_scan_reaches_the_pacer() -> TestResult {
    let origin = throttling_origin().await?;
    let policy = ScopePolicy::new(vec![origin.to_string()], vec![], true);
    let store = WorkspaceStore::open_in_memory()?;
    let pacer = EgressPacer::from_profile(NoiseProfile::Balanced);
    let request = ReplayRequest {
        method: "GET".to_string(),
        url: format!("http://{origin}/"),
        headers: HeaderList::new(),
        body: Vec::new(),
    };
    // Once held back the scan waits; it is dropped there.
    let _ = tokio::time::timeout(
        std::time::Duration::from_secs(3),
        run_desync_scan(
            std::slice::from_ref(&request),
            DesyncOptions {
                timeout_ms: 500,
                ..DesyncOptions::default()
            },
            AttackContext {
                policy: &policy,
                pacer: &pacer,
                store: &store,
                blobs: None,
                bus: None,
                sessions: None,
            },
            &AttackControl::default(),
            |_| {},
        ),
    )
    .await;
    tokio::time::pause();
    tokio::time::advance(std::time::Duration::from_secs(20)).await;
    assert!(!pacer.try_acquire(&origin.ip().to_string()));
    Ok(())
}

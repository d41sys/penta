use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use domain::{
    BlobStore, EventBus, EventKind, HeaderList, SessionCookieRecord, TrafficState, WorkspaceStore,
};
use policy::{
    AssessmentIdentity, AssetInterceptAction, AssetInterceptRule, AssetMatchKind, EgressPacer,
    PaceConfig, ScopePolicy, StatefulLeaseRegistry,
};
use proxy::{
    HookHttpRequest, HookHttpResponse, HostPattern, InterceptResolution, ListenerRouting,
    ProxyConfig, ProxyPipelineControls, ProxyStartOptions, ReplayError, ReplayOptions,
    ReplayRequest, RequestResponseHook, SessionJarStore, SiteMapTree, SuiteLogFilter, SuiteLogger,
    ToolSource, Upstream, UpstreamHop, UpstreamProxy, UpstreamProxyKind, UpstreamRule,
    analyze_response, replay_with_options, replay_with_pipeline, start_proxy,
    start_proxy_with_options, start_proxy_with_pipeline,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;

async fn read_until(client: &mut TcpStream, needle: &str) -> std::io::Result<String> {
    let mut seen = Vec::new();
    let mut chunk = [0_u8; 1024];
    while !String::from_utf8_lossy(&seen).contains(needle) {
        let read = tokio::time::timeout(Duration::from_secs(5), client.read(&mut chunk)).await??;
        if read == 0 {
            break;
        }
        seen.extend_from_slice(&chunk[..read]);
    }
    Ok(String::from_utf8_lossy(&seen).into_owned())
}

async fn send_raw_http_via_proxy(
    proxy_addr: SocketAddr,
    raw_req: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    let mut client = TcpStream::connect(proxy_addr).await?;
    client.write_all(raw_req.as_bytes()).await?;
    let mut buf = Vec::new();
    client.read_to_end(&mut buf).await?;
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

#[tokio::test]
async fn running_proxy_applies_scope_updates_and_rechecks_paused_requests()
-> Result<(), Box<dyn std::error::Error>> {
    let upstream = TcpListener::bind("127.0.0.1:0").await?;
    let upstream_addr = upstream.local_addr()?;
    let server = tokio::spawn(async move {
        let (mut socket, _) = upstream.accept().await?;
        let mut buf = [0; 1024];
        let _request_len = socket.read(&mut buf).await?;
        socket
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            .await
    });

    let dir = tempfile::tempdir()?;
    let bus = EventBus::new();
    let running = start_proxy(
        ProxyConfig {
            listen_addr: "127.0.0.1:0".to_string(),
            ..ProxyConfig::default()
        },
        ScopePolicy::default(),
        WorkspaceStore::open_in_memory()?,
        BlobStore::open(dir.path().join("blobs"))?,
        bus.clone(),
        "live-scope",
    )
    .await?;
    let addr = running.addr;
    let request = format!(
        "GET http://{upstream_addr}/ HTTP/1.1\r\nHost: {upstream_addr}\r\nConnection: close\r\n\r\n"
    );
    let send = || {
        tokio::time::timeout(
            Duration::from_secs(3),
            send_raw_http_via_proxy(addr, &request),
        )
    };

    assert!(send().await??.starts_with("HTTP/1.1 403"));
    let allowed = ScopePolicy::new(vec![upstream_addr.to_string()], vec![], true);
    running.update_scope(allowed.clone());
    assert!(send().await??.starts_with("HTTP/1.1 200"));
    server.await??;

    for revoked in [
        ScopePolicy::default(),
        ScopePolicy::new(vec![upstream_addr.to_string()], vec![], false),
    ] {
        running.update_scope(allowed.clone());
        running.intercept.set_enabled(true);
        let mut events = bus.subscribe();
        let pending_request = send();
        tokio::pin!(pending_request);
        tokio::select! {
            response = &mut pending_request => panic!("request did not pause: {response:?}"),
            event = events.recv() => assert_eq!(event?.kind, EventKind::TrafficExchangeStarted),
        }
        assert_eq!(events.recv().await?.kind, EventKind::TrafficInterceptPaused);

        running.update_scope(revoked);
        let pending = running.intercept.list_pending();
        running
            .intercept
            .resolve(pending[0].id, InterceptResolution::FORWARD)?;
        assert!(pending_request.await??.starts_with("HTTP/1.1 403"));

        running.intercept.set_enabled(false);
        assert!(send().await??.starts_with("HTTP/1.1 403"));
        assert_eq!(running.addr, addr);
    }

    running.shutdown().await;
    Ok(())
}

/// The dates of a signed scope hold where the traffic leaves: the running proxy forwards to a host
/// of the scope only between them, and nothing once the record was changed.
#[tokio::test]
async fn running_proxy_sends_only_between_the_dates_of_a_signed_scope()
-> Result<(), Box<dyn std::error::Error>> {
    const HOUR: i64 = 3_600_000;
    let upstream = TcpListener::bind("127.0.0.1:0").await?;
    let upstream_addr = upstream.local_addr()?;
    let reached = Arc::new(AtomicUsize::new(0));
    let hits = Arc::clone(&reached);
    let server = tokio::spawn(async move {
        while let Ok((mut socket, _)) = upstream.accept().await {
            hits.fetch_add(1, Ordering::SeqCst);
            let mut buf = [0; 1024];
            let _request_len = socket.read(&mut buf).await;
            let _sent = socket
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await;
        }
    });

    let key = policy::SigningKeyPair::generate();
    let now = i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_millis(),
    )?;
    let signed = |from: i64, until: i64| {
        policy::sign_engagement_scope(
            policy::EngagementScopeSpec {
                engagement_id: "ENG-1".to_string(),
                issuer: "Shop".to_string(),
                not_before_ms: now + from * HOUR,
                not_after_ms: now + until * HOUR,
                allow_hosts: vec![upstream_addr.to_string()],
                deny_hosts: Vec::new(),
                allow_loopback_lab: true,
                passive_only_lock: false,
            },
            &key,
        )
    };
    let current = signed(-1, 1)?;
    policy::trust_scope_signer(&current)?;
    let hosts = ScopePolicy::new(vec![upstream_addr.to_string()], vec![], true);
    let dir = tempfile::tempdir()?;
    // Each in a workspace of its own: one that holds a signed scope refuses any other.
    let held = |what: &str, record: String| {
        hosts
            .clone()
            .with_signed_scope(&dir.path().join(what), Ok::<_, String>(Some(record)))
    };

    let running = start_proxy(
        ProxyConfig {
            listen_addr: "127.0.0.1:0".to_string(),
            ..ProxyConfig::default()
        },
        ScopePolicy::default(),
        WorkspaceStore::open_in_memory()?,
        BlobStore::open(dir.path().join("blobs"))?,
        EventBus::new(),
        "signed-scope",
    )
    .await?;
    let addr = running.addr;
    let request = format!(
        "GET http://{upstream_addr}/ HTTP/1.1\r\nHost: {upstream_addr}\r\nConnection: close\r\n\r\n"
    );
    let record = current.to_json()?;
    let widened = record.replace(
        &current.spec.not_after_ms.to_string(),
        &i64::MAX.to_string(),
    );
    assert_ne!(widened, record);
    for (what, record, sent) in [
        ("before the start", signed(1, 2)?.to_json()?, 0),
        ("between", record, 1),
        ("after the end", signed(-2, -1)?.to_json()?, 1),
        ("changed", widened, 1),
    ] {
        running.update_scope(held(what, record));
        let answer = send_raw_http_via_proxy(addr, &request).await?;
        let status = if what == "between" { "200" } else { "403" };
        assert!(
            answer.starts_with(&format!("HTTP/1.1 {status}")),
            "{what}: {answer}"
        );
        assert_eq!(reached.load(Ordering::SeqCst), sent, "{what}");
    }

    running.shutdown().await;
    server.abort();
    Ok(())
}

/// A WebSocket opened before the end of a signed scope is closed at the end, both ways.
#[tokio::test]
async fn an_open_websocket_is_closed_when_the_signed_scope_ends()
-> Result<(), Box<dyn std::error::Error>> {
    let upstream = TcpListener::bind("127.0.0.1:0").await?;
    let upstream_addr = upstream.local_addr()?;
    let server = tokio::spawn(async move {
        let (mut socket, _) = upstream.accept().await?;
        read_until(&mut socket, "\r\n\r\n").await?;
        socket
            .write_all(
                b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\
                  Connection: Upgrade\r\n\r\n",
            )
            .await?;
        // Ends when the proxy closes its side.
        let mut rest = Vec::new();
        socket.read_to_end(&mut rest).await
    });

    let now = i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_millis(),
    )?;
    let dir = tempfile::tempdir()?;
    // Held to a scope that started two hours ago and lasts this long.
    let held = |hours: i64| -> Result<ScopePolicy, Box<dyn std::error::Error>> {
        let start = now - 2 * 3_600_000;
        let signed = policy::sign_engagement_scope(
            policy::EngagementScopeSpec {
                engagement_id: "ENG-2".to_string(),
                issuer: "Shop".to_string(),
                not_before_ms: start,
                not_after_ms: start + hours * 3_600_000,
                allow_hosts: vec![upstream_addr.to_string()],
                deny_hosts: Vec::new(),
                allow_loopback_lab: true,
                passive_only_lock: false,
            },
            &policy::SigningKeyPair::generate(),
        )?;
        policy::trust_scope_signer(&signed)?;
        Ok(
            ScopePolicy::new(vec![upstream_addr.to_string()], vec![], true).with_signed_scope(
                &dir.path().join(hours.to_string()),
                Ok::<_, String>(Some(signed.to_json()?)),
            ),
        )
    };
    let running = start_proxy(
        ProxyConfig {
            listen_addr: "127.0.0.1:0".to_string(),
            ..ProxyConfig::default()
        },
        held(1000)?,
        WorkspaceStore::open_in_memory()?,
        BlobStore::open(dir.path().join("blobs"))?,
        EventBus::new(),
        "signed-scope-websocket",
    )
    .await?;

    let mut client = TcpStream::connect(running.addr).await?;
    client
        .write_all(
            format!(
                "GET http://{upstream_addr}/live HTTP/1.1\r\nHost: {upstream_addr}\r\n\
                 Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\n\
                 Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
            )
            .as_bytes(),
        )
        .await?;
    let answer = read_until(&mut client, "\r\n\r\n").await?;
    assert!(answer.starts_with("HTTP/1.1 101"), "{answer}");

    // The same connection, once the dates are over.
    running.update_scope(held(1)?);
    let closed = async {
        let mut rest = Vec::new();
        client.read_to_end(&mut rest).await?;
        server.await?
    };
    tokio::time::timeout(Duration::from_secs(20), closed)
        .await
        .map_err(|_| "the connection stayed open after the end")??;
    running.shutdown().await;
    Ok(())
}

#[derive(Debug)]
struct HeaderTamperHook;

impl RequestResponseHook for HeaderTamperHook {
    fn on_request(&self, req: &mut HookHttpRequest) -> Result<(), String> {
        req.headers
            .push("X-Hook-Request".to_string(), "injected-by-hook".to_string());
        Ok(())
    }

    fn on_response(&self, resp: &mut HookHttpResponse) -> Result<(), String> {
        resp.headers.push(
            "X-Hook-Response".to_string(),
            "tampered-by-hook".to_string(),
        );
        Ok(())
    }
}

#[tokio::test]
async fn asset_intercept_rules_block_before_upstream_dial_in_proxy_and_replay()
-> Result<(), Box<dyn std::error::Error>> {
    let upstream_hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&upstream_hits);
    let upstream = TcpListener::bind("127.0.0.1:0").await?;
    let upstream_addr = upstream.local_addr()?;

    let server_handle = tokio::spawn(async move {
        if let Ok((mut sock, _)) = upstream.accept().await {
            hits_clone.fetch_add(1, Ordering::SeqCst);
            let mut buf = [0_u8; 1024];
            let _ = sock.read(&mut buf).await;
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await;
        }
    });

    let dir = tempfile::tempdir()?;
    let blobs = BlobStore::open(dir.path().join("blobs"))?;
    let store = WorkspaceStore::open_in_memory()?;
    let bus = EventBus::new();
    let policy = ScopePolicy::new(vec![upstream_addr.to_string()], vec![], true);

    let pipeline =
        ProxyPipelineControls::default().with_intercept_rules(vec![AssetInterceptRule {
            id: "blk-loopback".to_string(),
            name: "Block Loopback CIDR".to_string(),
            enabled: true,
            match_kind: AssetMatchKind::Cidr,
            pattern: "127.0.0.0/8".to_string(),
            action: AssetInterceptAction::Block,
        }]);

    let running = start_proxy_with_pipeline(
        ProxyConfig {
            listen_addr: "127.0.0.1:0".to_string(),
            record_bodies: true,
            max_body_bytes: 1024 * 1024,
        },
        policy.clone(),
        store.clone(),
        blobs.clone(),
        bus.clone(),
        "intercept-test",
        pipeline.clone(),
    )
    .await?;

    let raw_req = format!(
        "GET http://{upstream_addr}/secret HTTP/1.1\r\nHost: {upstream_addr}\r\nConnection: close\r\n\r\n"
    );
    let proxy_resp = send_raw_http_via_proxy(running.addr, &raw_req).await?;
    assert!(proxy_resp.contains("403 Forbidden"));
    assert!(proxy_resp.contains("Block Loopback CIDR"));

    let replay_req = ReplayRequest {
        method: "GET".to_string(),
        url: format!("http://{upstream_addr}/secret"),
        headers: HeaderList::new(),
        body: Vec::new(),
    };
    let replay_err = replay_with_pipeline(
        &replay_req,
        &policy,
        &store,
        Some(&blobs),
        Some(&bus),
        &pipeline,
    )
    .await;
    assert!(matches!(replay_err, Err(ReplayError::PolicyDenied(_))));

    // Ask rules must also fail-closed before outbound dial
    let ask_pipeline =
        ProxyPipelineControls::default().with_intercept_rules(vec![AssetInterceptRule {
            id: "ask-host".to_string(),
            name: "Ask Before Localhost".to_string(),
            enabled: true,
            match_kind: AssetMatchKind::Host,
            pattern: "127.0.0.1".to_string(),
            action: AssetInterceptAction::Ask,
        }]);
    let ask_err = replay_with_pipeline(
        &replay_req,
        &policy,
        &store,
        Some(&blobs),
        Some(&bus),
        &ask_pipeline,
    )
    .await;
    assert!(matches!(ask_err, Err(ReplayError::PolicyDenied(_))));

    assert_eq!(
        upstream_hits.load(Ordering::SeqCst),
        0,
        "upstream server must never be dialed when blocked by AssetInterceptRule"
    );

    running.shutdown().await;
    server_handle.abort();
    Ok(())
}

#[tokio::test]
async fn pacer_and_stateful_leases_track_enforce_and_release_via_raii()
-> Result<(), Box<dyn std::error::Error>> {
    let entered = Arc::new(Notify::new());
    let release_server = Arc::new(Notify::new());
    let entered_srv = Arc::clone(&entered);
    let release_srv = Arc::clone(&release_server);

    let upstream = TcpListener::bind("127.0.0.1:0").await?;
    let upstream_addr = upstream.local_addr()?;
    tokio::spawn(async move {
        if let Ok((mut sock, _)) = upstream.accept().await {
            let mut buf = [0_u8; 1024];
            let _ = sock.read(&mut buf).await;
            entered_srv.notify_one();
            release_srv.notified().await;
            let _ = sock
                .write_all(b"HTTP/1.1 429 Too Many Requests\r\nContent-Length: 4\r\n\r\nslow")
                .await;
        }
    });

    // Reserve an immediately-closed port to verify RAII lease release on connection error
    let dead_listener = TcpListener::bind("127.0.0.1:0").await?;
    let dead_addr = dead_listener.local_addr()?;
    drop(dead_listener);

    let dir = tempfile::tempdir()?;
    let blobs = BlobStore::open(dir.path().join("blobs"))?;
    let store = WorkspaceStore::open_in_memory()?;
    let bus = EventBus::new();
    let policy = ScopePolicy::new(
        vec![upstream_addr.to_string(), dead_addr.to_string()],
        vec![],
        true,
    );

    let pacer = Arc::new(EgressPacer::new(PaceConfig {
        requests_per_second: 50.0,
        burst: 10.0,
    }));
    let leases = Arc::new(StatefulLeaseRegistry::new());
    let pipeline = ProxyPipelineControls::default()
        .with_pacer(Arc::clone(&pacer))
        .with_leases(Arc::clone(&leases));

    let running = start_proxy_with_pipeline(
        ProxyConfig {
            listen_addr: "127.0.0.1:0".to_string(),
            record_bodies: true,
            max_body_bytes: 1024 * 1024,
        },
        policy.clone(),
        store.clone(),
        blobs.clone(),
        bus.clone(),
        "pacer-lease-test",
        pipeline.clone(),
    )
    .await?;

    // 1. Pre-held foreign lease blocks proxy with 423 Locked and replay with PolicyDenied
    let host_key = upstream_addr.to_string();
    assert!(leases.acquire(&host_key, "foreign-worker", Duration::from_secs(30)));
    let raw_req = format!(
        "POST http://{upstream_addr}/paced HTTP/1.1\r\nHost: {upstream_addr}\r\nConnection: close\r\n\r\n"
    );
    let locked_resp = send_raw_http_via_proxy(running.addr, &raw_req).await?;
    assert!(locked_resp.contains("423 Locked"));
    leases.release(&host_key, "foreign-worker");

    // 2. While request is in-flight, lease is active; once complete, lease releases & 429 triggers backoff
    let proxy_addr = running.addr;
    let raw_req_clone = raw_req.clone();
    let inflight = tokio::spawn(async move {
        send_raw_http_via_proxy(proxy_addr, &raw_req_clone)
            .await
            .ok()
    });
    entered.notified().await;
    let normalized_host = upstream_addr.ip().to_string();
    let active_during = leases.active_leases();
    assert_eq!(active_during.len(), 1);
    assert_eq!(active_during[0].host, normalized_host);

    release_server.notify_one();
    let resp_429 = inflight.await?.ok_or("in-flight proxy request failed")?;
    assert!(resp_429.contains("429 Too Many Requests"));
    assert!(
        leases.active_leases().is_empty(),
        "lease must be released automatically once exchange completes"
    );

    let stats = pacer.host_stats();
    let host_stat = stats
        .iter()
        .find(|s| s.host == normalized_host)
        .ok_or("expected pacer stats for upstream host")?;
    assert_eq!(host_stat.requests_total, 1);
    assert_eq!(host_stat.throttle_events, 1);
    assert!(host_stat.backoff_active);

    // 3. Even on transport error (dead port), RAII guard releases lease cleanly
    let dead_req = ReplayRequest {
        // Only a request that may change something takes a lease.
        method: "POST".to_string(),
        url: format!("http://{dead_addr}/unreachable"),
        headers: HeaderList::new(),
        body: Vec::new(),
    };
    let err = replay_with_pipeline(
        &dead_req,
        &policy,
        &store,
        Some(&blobs),
        Some(&bus),
        &pipeline,
    )
    .await;
    assert!(matches!(err, Err(ReplayError::Transport(_))));
    assert!(
        leases.active_leases().is_empty(),
        "lease must be released on transport error via Drop"
    );

    running.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn assessment_identity_ua_injects_only_on_matching_origin()
-> Result<(), Box<dyn std::error::Error>> {
    let srv_a = TcpListener::bind("127.0.0.1:0").await?;
    let addr_a = srv_a.local_addr()?;
    let srv_b = TcpListener::bind("127.0.0.1:0").await?;
    let addr_b = srv_b.local_addr()?;

    for listener in [srv_a, srv_b] {
        tokio::spawn(async move {
            for _ in 0..2 {
                if let Ok((mut sock, _)) = listener.accept().await {
                    let mut buf = [0_u8; 2048];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req_text = String::from_utf8_lossy(&buf[..n]).into_owned();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{req_text}",
                        req_text.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                }
            }
        });
    }

    let dir = tempfile::tempdir()?;
    let blobs = BlobStore::open(dir.path().join("blobs"))?;
    let store = WorkspaceStore::open_in_memory()?;
    let bus = EventBus::new();
    let policy = ScopePolicy::new(vec![addr_a.to_string(), addr_b.to_string()], vec![], true);

    let pipeline = ProxyPipelineControls::default().with_identity_rules(vec![AssessmentIdentity {
        enabled: true,
        engagement_ref: "ENG-WAVE9".to_string(),
        allowed_origins: vec![format!("http://{addr_a}")],
    }]);

    let running = start_proxy_with_pipeline(
        ProxyConfig {
            listen_addr: "127.0.0.1:0".to_string(),
            record_bodies: true,
            max_body_bytes: 1024 * 1024,
        },
        policy.clone(),
        store.clone(),
        blobs.clone(),
        bus.clone(),
        "identity-ua-test",
        pipeline.clone(),
    )
    .await?;

    // Origin A matches -> receives Assessment Identity User-Agent
    let req_a = format!(
        "GET http://{addr_a}/probe HTTP/1.1\r\nHost: {addr_a}\r\nUser-Agent: OriginalClient/1.0\r\nConnection: close\r\n\r\n"
    );
    let resp_a = send_raw_http_via_proxy(running.addr, &req_a).await?;
    assert!(resp_a.contains("Penta-Assessment/1.0 (engagement=ENG-WAVE9)"));
    assert!(!resp_a.contains("OriginalClient/1.0"));

    // Origin B does NOT match -> keeps OriginalClient/1.0
    let req_b = format!(
        "GET http://{addr_b}/probe HTTP/1.1\r\nHost: {addr_b}\r\nUser-Agent: OriginalClient/1.0\r\nConnection: close\r\n\r\n"
    );
    let resp_b = send_raw_http_via_proxy(running.addr, &req_b).await?;
    assert!(resp_b.contains("OriginalClient/1.0"));
    assert!(!resp_b.contains("Penta-Assessment/1.0"));

    // Replay also scopes UA to Origin A only
    let mut hdrs = HeaderList::new();
    hdrs.push("User-Agent".to_string(), "ReplayClient/1.0".to_string());
    let rep_a = replay_with_pipeline(
        &ReplayRequest {
            method: "GET".to_string(),
            url: format!("http://{addr_a}/probe"),
            headers: hdrs.clone(),
            body: Vec::new(),
        },
        &policy,
        &store,
        Some(&blobs),
        Some(&bus),
        &pipeline,
    )
    .await?;
    assert!(
        rep_a
            .body_utf8
            .contains("Penta-Assessment/1.0 (engagement=ENG-WAVE9)")
    );

    let rep_b = replay_with_pipeline(
        &ReplayRequest {
            method: "GET".to_string(),
            url: format!("http://{addr_b}/probe"),
            headers: hdrs,
            body: Vec::new(),
        },
        &policy,
        &store,
        Some(&blobs),
        Some(&bus),
        &pipeline,
    )
    .await?;
    assert!(rep_b.body_utf8.contains("ReplayClient/1.0"));
    assert!(!rep_b.body_utf8.contains("Penta-Assessment/1.0"));

    running.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn session_jar_ingests_set_cookie_injects_on_same_origin_and_never_leaks_cross_host()
-> Result<(), Box<dyn std::error::Error>> {
    let upstream = TcpListener::bind("127.0.0.1:0").await?;
    let upstream_addr = upstream.local_addr()?;

    tokio::spawn(async move {
        for _ in 0..3 {
            if let Ok((mut sock, _)) = upstream.accept().await {
                let mut buf = [0_u8; 2048];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req_str = String::from_utf8_lossy(&buf[..n]).into_owned();
                let resp = if req_str.starts_with("GET /login ") {
                    concat!(
                        "HTTP/1.1 200 OK\r\n",
                        "Set-Cookie: sid=live-session-99; Path=/; HttpOnly; SameSite=Lax\r\n",
                        "Content-Length: 9\r\n\r\n",
                        "logged-in"
                    )
                    .to_string()
                } else {
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{req_str}",
                        req_str.len()
                    )
                };
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        }
    });

    let dir = tempfile::tempdir()?;
    let blobs = BlobStore::open(dir.path().join("blobs"))?;
    let store = WorkspaceStore::open_in_memory()?;
    let bus = EventBus::new();
    let localhost_host_port = format!("localhost:{}", upstream_addr.port());
    let policy = ScopePolicy::new(
        vec![upstream_addr.to_string(), localhost_host_port.clone()],
        vec![],
        true,
    );

    let jar = Arc::new(SessionJarStore::new());
    let pipeline = ProxyPipelineControls::default().with_session_jar(Arc::clone(&jar));

    let running = start_proxy_with_pipeline(
        ProxyConfig {
            listen_addr: "127.0.0.1:0".to_string(),
            record_bodies: true,
            max_body_bytes: 1024 * 1024,
        },
        policy,
        store,
        blobs,
        bus,
        "session-jar-test",
        pipeline,
    )
    .await?;

    // Request 1 to 127.0.0.1 sets `sid=live-session-99`
    let login_req = format!(
        "GET http://{upstream_addr}/login HTTP/1.1\r\nHost: {upstream_addr}\r\nConnection: close\r\n\r\n"
    );
    let login_resp = send_raw_http_via_proxy(running.addr, &login_req).await?;
    assert!(login_resp.contains("logged-in"));
    assert_eq!(jar.snapshot().len(), 1);

    // Request 2 to same host (127.0.0.1) automatically receives `Cookie: ... sid=live-session-99`
    // while preserving any explicit client cookie without clobbering it
    let me_req = format!(
        "GET http://{upstream_addr}/me HTTP/1.1\r\nHost: {upstream_addr}\r\nCookie: client_flag=1\r\nConnection: close\r\n\r\n"
    );
    let me_resp = send_raw_http_via_proxy(running.addr, &me_req).await?;
    assert!(me_resp.contains("sid=live-session-99"));
    assert!(me_resp.contains("client_flag=1"));

    // Request 3 to a different hostname (`localhost:<port>`) must NOT receive `127.0.0.1`'s cookie
    let other_host_req = format!(
        "GET http://{localhost_host_port}/me HTTP/1.1\r\nHost: {localhost_host_port}\r\nConnection: close\r\n\r\n"
    );
    let other_resp = send_raw_http_via_proxy(running.addr, &other_host_req).await?;
    assert!(
        !other_resp.contains("sid=live-session-99"),
        "session cookie scoped to 127.0.0.1 must never leak to another hostname"
    );

    running.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn request_response_hooks_and_suite_logger_sitemap_wire_live()
-> Result<(), Box<dyn std::error::Error>> {
    let upstream = TcpListener::bind("127.0.0.1:0").await?;
    let upstream_addr = upstream.local_addr()?;

    tokio::spawn(async move {
        for _ in 0..2 {
            if let Ok((mut sock, _)) = upstream.accept().await {
                let mut buf = [0_u8; 2048];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req_str = String::from_utf8_lossy(&buf[..n]).into_owned();
                let body = format!(
                    r#"{{"echo":{}}}"#,
                    serde_json::to_string(&req_str).unwrap_or_default()
                );
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        }
    });

    let dir = tempfile::tempdir()?;
    let blobs = BlobStore::open(dir.path().join("blobs"))?;
    let store = WorkspaceStore::open_in_memory()?;
    let bus = EventBus::new();
    let policy = ScopePolicy::new(vec![upstream_addr.to_string()], vec![], true);

    let suite_logger = Arc::new(Mutex::new(SuiteLogger::default()));
    let site_map = Arc::new(Mutex::new(SiteMapTree::new()));
    let pipeline = ProxyPipelineControls::default()
        .with_hooks(Arc::new(HeaderTamperHook))
        .with_suite_logger(Arc::clone(&suite_logger))
        .with_site_map(Arc::clone(&site_map));

    let running = start_proxy_with_pipeline(
        ProxyConfig {
            listen_addr: "127.0.0.1:0".to_string(),
            record_bodies: true,
            max_body_bytes: 1024 * 1024,
        },
        policy.clone(),
        store.clone(),
        blobs.clone(),
        bus.clone(),
        "hooks-suite-test",
        pipeline.clone(),
    )
    .await?;

    // 1. Live proxy request
    let raw_req = format!(
        "GET http://{upstream_addr}/api/v1/items?page=1 HTTP/1.1\r\nHost: {upstream_addr}\r\nConnection: close\r\n\r\n"
    );
    let proxy_resp = send_raw_http_via_proxy(running.addr, &raw_req).await?;
    assert!(proxy_resp.contains("injected-by-hook"));
    assert!(
        proxy_resp
            .to_ascii_lowercase()
            .contains("x-hook-response: tampered-by-hook")
    );

    // 2. Live repeater request
    let replay_resp = replay_with_pipeline(
        &ReplayRequest {
            method: "POST".to_string(),
            url: format!("http://{upstream_addr}/api/v1/orders"),
            headers: HeaderList::new(),
            body: br#"{"sku":"abc"}"#.to_vec(),
        },
        &policy,
        &store,
        Some(&blobs),
        Some(&bus),
        &pipeline,
    )
    .await?;
    assert!(replay_resp.body_utf8.contains("injected-by-hook"));
    assert_eq!(
        replay_resp.headers.get("X-Hook-Response"),
        Some("tampered-by-hook")
    );

    running.shutdown().await;

    // 3. Verify SuiteLogger captured both Proxy and Repeater entries with accurate tags
    let logger_guard = suite_logger.lock().map_err(|_| "suite logger poisoned")?;
    assert_eq!(logger_guard.len(), 2);
    let proxy_entries = logger_guard.filter(&SuiteLogFilter {
        tool: Some(ToolSource::Proxy),
        ..SuiteLogFilter::default()
    });
    assert_eq!(proxy_entries.len(), 1);
    assert_eq!(proxy_entries[0].path, "/api/v1/items?page=1");

    let repeater_entries = logger_guard.filter(&SuiteLogFilter {
        tool: Some(ToolSource::Repeater),
        ..SuiteLogFilter::default()
    });
    assert_eq!(repeater_entries.len(), 1);
    assert_eq!(repeater_entries[0].path, "/api/v1/orders");
    drop(logger_guard);

    // 4. Verify SiteMapTree captured origin and both endpoints
    let map_guard = site_map.lock().map_err(|_| "site map poisoned")?;
    let origins = map_guard.in_scope_origins();
    assert_eq!(origins.len(), 1);
    assert_eq!(origins[0].total_requests, 2);
    assert!(origins[0].find_node("/api/v1/items").is_some());
    assert!(origins[0].find_node("/api/v1/orders").is_some());
    Ok(())
}

#[tokio::test]
async fn an_endless_event_stream_passes_through_is_recorded_in_bounds_and_stops()
-> Result<(), Box<dyn std::error::Error>> {
    let upstream = TcpListener::bind("127.0.0.1:0").await?;
    let upstream_addr = upstream.local_addr()?;

    // Infinite SSE server: sends 2 chunked SSE events, flushes, and sleeps forever without closing.
    let sse_server = tokio::spawn(async move {
        for _ in 0..2 {
            if let Ok((mut sock, _)) = upstream.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0_u8; 1024];
                    let _ = sock.read(&mut buf).await;
                    let head = concat!(
                        "HTTP/1.1 200 OK\r\n",
                        "Content-Type: text/event-stream\r\n",
                        "Transfer-Encoding: chunked\r\n",
                        "\r\n"
                    );
                    let _ = sock.write_all(head.as_bytes()).await;

                    let chunk1 = "event: token\nid: 1\ndata: {\"chunk\":\"alpha\"}\n\n";
                    let frame1 = format!("{:x}\r\n{chunk1}\r\n", chunk1.len());
                    let _ = sock.write_all(frame1.as_bytes()).await;
                    let _ = sock.flush().await;

                    tokio::time::sleep(Duration::from_millis(40)).await;
                    let chunk2 = "event: token\nid: 2\ndata: {\"chunk\":\"beta\"}\n\n";
                    let frame2 = format!("{:x}\r\n{chunk2}\r\n", chunk2.len());
                    let _ = sock.write_all(frame2.as_bytes()).await;
                    let _ = sock.flush().await;

                    // Deliberately never close the stream (no terminating 0\r\n\r\n chunk)
                    tokio::time::sleep(Duration::from_secs(60)).await;
                });
            }
        }
    });

    let dir = tempfile::tempdir()?;
    let blobs = BlobStore::open(dir.path().join("blobs"))?;
    let store = WorkspaceStore::open_in_memory()?;
    let bus = EventBus::new();
    let policy = ScopePolicy::new(vec![upstream_addr.to_string()], vec![], true);

    let pipeline =
        ProxyPipelineControls::default().with_sse_limits(64 * 1024, Duration::from_millis(300));

    let running = start_proxy_with_pipeline(
        ProxyConfig {
            listen_addr: "127.0.0.1:0".to_string(),
            record_bodies: true,
            max_body_bytes: 1024 * 1024,
        },
        policy.clone(),
        store.clone(),
        blobs.clone(),
        bus.clone(),
        "sse-test",
        pipeline.clone(),
    )
    .await?;

    // 1. The browser gets each event as it arrives, and the stream stays open.
    let raw_req = format!(
        "GET http://{upstream_addr}/events HTTP/1.1\r\nHost: {upstream_addr}\r\nConnection: close\r\n\r\n"
    );
    let mut client = TcpStream::connect(running.addr).await?;
    client.write_all(raw_req.as_bytes()).await?;
    let mut seen = read_until(&mut client, "beta").await?;
    assert!(seen.contains("alpha"), "{seen}");
    // Past the capture window the row is complete and the client is still being served.
    tokio::time::sleep(Duration::from_millis(500)).await;
    let row = store.list_traffic(1)?.remove(0);
    assert_eq!(row.state, TrafficState::Complete);
    assert_eq!(
        row.state_reason,
        "response body cut in History: event stream: what arrived later is not recorded"
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(100), client.read(&mut [0; 16]))
            .await
            .is_err(),
        "the stream is not ended by the capture"
    );
    // Stop all ends it, without the final chunk that would say it arrived whole.
    policy::stop::stop_all(Duration::from_secs(5)).await;
    tokio::time::timeout(Duration::from_secs(5), client.read_to_string(&mut seen)).await??;
    assert!(!seen.ends_with("0\r\n\r\n"), "{seen}");

    // 2. Live replay SSE capture also returns cleanly within bounded time
    let t1 = Instant::now();
    let replay_resp = replay_with_pipeline(
        &ReplayRequest {
            method: "GET".to_string(),
            url: format!("http://{upstream_addr}/events"),
            headers: HeaderList::new(),
            body: Vec::new(),
        },
        &policy,
        &store,
        Some(&blobs),
        Some(&bus),
        &pipeline,
    )
    .await?;
    assert!(
        t1.elapsed() < Duration::from_secs(20),
        "replay SSE capture must complete within bounded window, elapsed={:?}",
        t1.elapsed()
    );
    assert!(replay_resp.body_utf8.contains("alpha"));
    assert!(replay_resp.body_utf8.contains("beta"));

    // SSE events were extracted and persisted into SQLite
    let persisted_sse = store.list_sse_events(20)?;
    assert!(persisted_sse.len() >= 4);

    running.shutdown().await;
    sse_server.abort();
    Ok(())
}

#[test]
fn passive_scanner_flags_missing_and_unsafe_referrer_policy_and_allows_safe_policies() {
    // 1. Missing Referrer-Policy on HTML -> flagged
    let mut html_missing = HeaderList::new();
    html_missing.push(
        "Content-Type".to_string(),
        "text/html; charset=utf-8".to_string(),
    );
    let alerts_missing = analyze_response(Some(1), "app.local", "/home", &html_missing, "", 1000);
    assert!(
        alerts_missing
            .iter()
            .any(|a| a.rule_id == "PASSIVE-HDR-REFERRER-POLICY")
    );

    // 2. Missing Referrer-Policy on JSON -> flagged
    let mut json_missing = HeaderList::new();
    json_missing.push("Content-Type".to_string(), "application/json".to_string());
    let alerts_json_missing =
        analyze_response(Some(2), "app.local", "/api/me", &json_missing, "{}", 1000);
    assert!(
        alerts_json_missing
            .iter()
            .any(|a| a.rule_id == "PASSIVE-HDR-REFERRER-POLICY")
    );

    // 3. `unsafe-url` on HTML -> flagged
    let mut html_unsafe = html_missing.clone();
    html_unsafe.push("Referrer-Policy".to_string(), "unsafe-url".to_string());
    let alerts_unsafe = analyze_response(Some(3), "app.local", "/home", &html_unsafe, "", 1000);
    assert!(
        alerts_unsafe.iter().any(
            |a| a.rule_id == "PASSIVE-HDR-REFERRER-POLICY" && a.evidence.contains("unsafe-url")
        )
    );

    // 4. `strict-origin-when-cross-origin` -> silent
    let mut html_strict = html_missing.clone();
    html_strict.push(
        "Referrer-Policy".to_string(),
        "strict-origin-when-cross-origin".to_string(),
    );
    let alerts_strict = analyze_response(Some(4), "app.local", "/home", &html_strict, "", 1000);
    assert!(
        !alerts_strict
            .iter()
            .any(|a| a.rule_id == "PASSIVE-HDR-REFERRER-POLICY")
    );

    // 5. `no-referrer` -> silent
    let mut json_no_ref = json_missing;
    json_no_ref.push("Referrer-Policy".to_string(), "no-referrer".to_string());
    let alerts_no_ref = analyze_response(Some(5), "app.local", "/api/me", &json_no_ref, "{}", 1000);
    assert!(
        !alerts_no_ref
            .iter()
            .any(|a| a.rule_id == "PASSIVE-HDR-REFERRER-POLICY")
    );

    // 6. Static asset (image/png) without Referrer-Policy -> skipped (no false positive)
    let mut static_asset = HeaderList::new();
    static_asset.push("Content-Type".to_string(), "image/png".to_string());
    let alerts_static =
        analyze_response(Some(6), "app.local", "/logo.png", &static_asset, "", 1000);
    assert!(
        !alerts_static
            .iter()
            .any(|a| a.rule_id == "PASSIVE-HDR-REFERRER-POLICY")
    );
}

#[derive(Debug)]
struct MethodEscalationHook {
    target_method: &'static str,
}

impl RequestResponseHook for MethodEscalationHook {
    fn on_request(&self, req: &mut HookHttpRequest) -> Result<(), String> {
        req.method = self.target_method.to_string();
        Ok(())
    }

    fn on_response(&self, _resp: &mut HookHttpResponse) -> Result<(), String> {
        Ok(())
    }
}

#[derive(Debug)]
struct MaliciousPathHook {
    bad_path: &'static str,
}

impl RequestResponseHook for MaliciousPathHook {
    fn on_request(&self, req: &mut HookHttpRequest) -> Result<(), String> {
        req.path = self.bad_path.to_string();
        Ok(())
    }

    fn on_response(&self, _resp: &mut HookHttpResponse) -> Result<(), String> {
        Ok(())
    }
}

#[derive(Debug)]
struct CrlfHeaderHook {
    on_req: bool,
}

impl RequestResponseHook for CrlfHeaderHook {
    fn on_request(&self, req: &mut HookHttpRequest) -> Result<(), String> {
        if self.on_req {
            req.headers
                .push("X-Evil".to_string(), "ok\r\nX-Smuggled: 1".to_string());
        }
        Ok(())
    }

    fn on_response(&self, resp: &mut HookHttpResponse) -> Result<(), String> {
        if !self.on_req {
            resp.headers
                .push("X-Evil".to_string(), "ok\r\nX-Smuggled: 1".to_string());
        }
        Ok(())
    }
}

#[tokio::test]
async fn an_asset_rule_on_the_upstream_proxy_blocks_the_send_before_dialing()
-> Result<(), Box<dyn std::error::Error>> {
    // Live proxy and replay enforce AssetInterceptRule against upstream proxy before dialing
    let proxy_hits = Arc::new(AtomicUsize::new(0));
    let proxy_hits_srv = Arc::clone(&proxy_hits);
    let upstream_proxy_listener = TcpListener::bind("127.0.0.1:0").await?;
    let upstream_proxy_addr = upstream_proxy_listener.local_addr()?;
    let srv_handle = tokio::spawn(async move {
        if let Ok((mut sock, _)) = upstream_proxy_listener.accept().await {
            proxy_hits_srv.fetch_add(1, Ordering::SeqCst);
            let mut buf = [0_u8; 1024];
            let _ = sock.read(&mut buf).await;
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await;
        }
    });

    let target_listener = TcpListener::bind("127.0.0.1:0").await?;
    let target_addr = target_listener.local_addr()?;
    let localhost_target = format!("localhost:{}", target_addr.port());
    let policy = ScopePolicy::new(vec![localhost_target.clone()], vec![], true);

    // Target is `localhost:<port>`, upstream proxy is `127.0.0.1:<proxy_port>`;
    // AssetInterceptRule blocks `127.0.0.1` via Host rule (only matches the upstream proxy host).
    let upstream = Upstream::new(ListenerRouting {
        upstream_rules: vec![UpstreamRule {
            destination: HostPattern::parse("*")?,
            hop: UpstreamHop::Proxy(UpstreamProxy::new(
                UpstreamProxyKind::Http,
                "127.0.0.1",
                upstream_proxy_addr.port(),
            )?),
        }],
        ..ListenerRouting::default()
    });
    let pipeline =
        ProxyPipelineControls::default().with_intercept_rules(vec![AssetInterceptRule {
            id: "blk-proxy-host".to_string(),
            name: "Block Proxy Host".to_string(),
            enabled: true,
            match_kind: AssetMatchKind::Host,
            pattern: "127.0.0.1".to_string(),
            action: AssetInterceptAction::Block,
        }]);

    let dir = tempfile::tempdir()?;
    let blobs = BlobStore::open(dir.path().join("blobs"))?;
    let store = WorkspaceStore::open_in_memory()?;
    let bus = EventBus::new();

    let running = start_proxy_with_options(
        ProxyConfig {
            listen_addr: "127.0.0.1:0".to_string(),
            record_bodies: true,
            max_body_bytes: 1024 * 1024,
        },
        policy.clone(),
        store.clone(),
        blobs.clone(),
        bus.clone(),
        "ssrf-proxy-test",
        ProxyStartOptions::default()
            .with_pipeline(pipeline.clone())
            .with_upstream(upstream.clone()),
    )
    .await?;

    let raw_req = format!(
        "GET http://{localhost_target}/check HTTP/1.1\r\nHost: {localhost_target}\r\nConnection: close\r\n\r\n"
    );
    let proxy_resp = send_raw_http_via_proxy(running.addr, &raw_req).await?;
    assert!(proxy_resp.contains("403 Forbidden"));

    let replay_err = replay_with_options(
        &ReplayRequest {
            method: "GET".to_string(),
            url: format!("http://{localhost_target}/check"),
            headers: HeaderList::new(),
            body: Vec::new(),
        },
        &policy,
        &store,
        ReplayOptions {
            blobs: Some(&blobs),
            bus: Some(&bus),
            pipeline: Some(&pipeline),
            upstream: Some(&upstream),
            ..ReplayOptions::default()
        },
    )
    .await;
    assert!(matches!(replay_err, Err(ReplayError::PolicyDenied(_))));

    assert_eq!(
        proxy_hits.load(Ordering::SeqCst),
        0,
        "blocked upstream proxy must never be dialed"
    );

    running.shutdown().await;
    srv_handle.abort();
    drop(target_listener);
    Ok(())
}

#[tokio::test]
async fn adversarial_request_hook_cannot_bypass_passive_only_lock_or_confuse_authority()
-> Result<(), Box<dyn std::error::Error>> {
    let upstream_hits = Arc::new(AtomicUsize::new(0));
    let hits_srv = Arc::clone(&upstream_hits);
    let upstream = TcpListener::bind("127.0.0.1:0").await?;
    let upstream_addr = upstream.local_addr()?;

    let srv_handle = tokio::spawn(async move {
        loop {
            if let Ok((mut sock, _)) = upstream.accept().await {
                hits_srv.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0_u8; 1024];
                let _ = sock.read(&mut buf).await;
                let _ = sock
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                    .await;
            }
        }
    });

    let dir = tempfile::tempdir()?;
    let blobs = BlobStore::open(dir.path().join("blobs"))?;
    let store = WorkspaceStore::open_in_memory()?;
    let bus = EventBus::new();

    // 1. passive_only_lock MUST block GET -> POST / DELETE escalation mutated by on_request hook
    let passive_policy = ScopePolicy::new(vec![upstream_addr.to_string()], vec![], true)
        .with_passive_only_lock(true);
    let escalate_pipeline =
        ProxyPipelineControls::default().with_hooks(Arc::new(MethodEscalationHook {
            target_method: "DELETE",
        }));
    let running_passive = start_proxy_with_pipeline(
        ProxyConfig {
            listen_addr: "127.0.0.1:0".to_string(),
            record_bodies: true,
            max_body_bytes: 1024 * 1024,
        },
        passive_policy.clone(),
        store.clone(),
        blobs.clone(),
        bus.clone(),
        "passive-hook-test",
        escalate_pipeline.clone(),
    )
    .await?;

    let get_req = format!(
        "GET http://{upstream_addr}/items/1 HTTP/1.1\r\nHost: {upstream_addr}\r\nConnection: close\r\n\r\n"
    );
    let escalated_resp = send_raw_http_via_proxy(running_passive.addr, &get_req).await?;
    assert!(
        escalated_resp.contains("403 Forbidden"),
        "hook mutating GET -> DELETE must be denied by passive_only_lock; got: {escalated_resp}"
    );
    let escalated_replay = replay_with_pipeline(
        &ReplayRequest {
            method: "GET".to_string(),
            url: format!("http://{upstream_addr}/items/1"),
            headers: HeaderList::new(),
            body: Vec::new(),
        },
        &passive_policy,
        &store,
        Some(&blobs),
        Some(&bus),
        &escalate_pipeline,
    )
    .await;
    assert!(matches!(
        escalated_replay,
        Err(ReplayError::PolicyDenied(_))
    ));
    running_passive.shutdown().await;

    // 2. Hook mutating req.path to authority confusion (`@evil.example:80/steal`), absolute URI
    //    (`http://evil.example/pwn`), or CRLF smuggling MUST be rejected before dial
    let normal_policy = ScopePolicy::new(vec![upstream_addr.to_string()], vec![], true);
    for bad_path in [
        "@evil.example:80/steal",
        "http://evil.example/pwn",
        "/ok\r\nX-Smuggled: 1",
        "/bad space",
    ] {
        let bad_path_pipeline =
            ProxyPipelineControls::default().with_hooks(Arc::new(MaliciousPathHook { bad_path }));
        let running = start_proxy_with_pipeline(
            ProxyConfig {
                listen_addr: "127.0.0.1:0".to_string(),
                record_bodies: true,
                max_body_bytes: 1024 * 1024,
            },
            normal_policy.clone(),
            store.clone(),
            blobs.clone(),
            bus.clone(),
            "bad-path-test",
            bad_path_pipeline.clone(),
        )
        .await?;

        let proxy_resp = send_raw_http_via_proxy(running.addr, &get_req).await?;
        assert!(
            proxy_resp.contains("502 Bad Gateway"),
            "malicious hook path '{bad_path}' must be rejected; got: {proxy_resp}"
        );
        let replay_err = replay_with_pipeline(
            &ReplayRequest {
                method: "GET".to_string(),
                url: format!("http://{upstream_addr}/items/1"),
                headers: HeaderList::new(),
                body: Vec::new(),
            },
            &normal_policy,
            &store,
            Some(&blobs),
            Some(&bus),
            &bad_path_pipeline,
        )
        .await;
        assert!(
            replay_err.is_err(),
            "replay must reject malicious hook path '{bad_path}'"
        );
        running.shutdown().await;
    }

    // 3. Hook injecting CRLF in request header MUST be rejected before dial
    let crlf_req_pipeline =
        ProxyPipelineControls::default().with_hooks(Arc::new(CrlfHeaderHook { on_req: true }));
    let running_crlf = start_proxy_with_pipeline(
        ProxyConfig {
            listen_addr: "127.0.0.1:0".to_string(),
            record_bodies: true,
            max_body_bytes: 1024 * 1024,
        },
        normal_policy.clone(),
        store.clone(),
        blobs.clone(),
        bus.clone(),
        "crlf-req-test",
        crlf_req_pipeline.clone(),
    )
    .await?;
    let crlf_resp = send_raw_http_via_proxy(running_crlf.addr, &get_req).await?;
    assert!(crlf_resp.contains("502 Bad Gateway"));
    running_crlf.shutdown().await;

    assert_eq!(
        upstream_hits.load(Ordering::SeqCst),
        0,
        "upstream server must never be reached by blocked hook escalations or malformed paths/headers"
    );

    // 4. Hook injecting CRLF in response header MUST also be rejected
    let crlf_resp_pipeline =
        ProxyPipelineControls::default().with_hooks(Arc::new(CrlfHeaderHook { on_req: false }));
    let resp_err = replay_with_pipeline(
        &ReplayRequest {
            method: "GET".to_string(),
            url: format!("http://{upstream_addr}/items/1"),
            headers: HeaderList::new(),
            body: Vec::new(),
        },
        &normal_policy,
        &store,
        Some(&blobs),
        Some(&bus),
        &crlf_resp_pipeline,
    )
    .await;
    assert!(resp_err.is_err());

    srv_handle.abort();
    Ok(())
}

#[test]
fn adversarial_session_jar_enforces_rfc6265_domain_matching_and_rejects_crlf() {
    let jar = SessionJarStore::new();

    // 1. IP origin setting Domain=1 MUST NOT be ingested or leaked to 10.0.0.1
    let mut ip_attack = HeaderList::new();
    ip_attack.push(
        "Set-Cookie".to_string(),
        "sid=ip-leak; Domain=1; Path=/".to_string(),
    );
    assert_eq!(
        jar.ingest_set_cookie_headers("127.0.0.1:8080", &ip_attack, 1000),
        0
    );
    assert_eq!(jar.cookie_header_for_url("http://10.0.0.1/"), None);

    // 2. Host setting single-label TLD Domain=com MUST NOT be ingested or leaked to victim.com
    let mut tld_attack = HeaderList::new();
    tld_attack.push(
        "Set-Cookie".to_string(),
        "sid=tld-leak; Domain=com; Path=/".to_string(),
    );
    assert_eq!(
        jar.ingest_set_cookie_headers("attacker.com", &tld_attack, 1000),
        0
    );
    assert_eq!(jar.cookie_header_for_url("https://victim.com/"), None);

    // 3. CRLF / NUL in Set-Cookie or direct upsert MUST be rejected
    let mut crlf_attack = HeaderList::new();
    crlf_attack.push(
        "Set-Cookie".to_string(),
        "sid=good\rX-Evil: 1; Path=/\nbad\0name=val; Path=/".to_string(),
    );
    assert_eq!(
        jar.ingest_set_cookie_headers("app.example.com", &crlf_attack, 1000),
        0
    );
    jar.upsert(SessionCookieRecord {
        id: "forged".to_string(),
        domain: "app.example.com".to_string(),
        path: "/".to_string(),
        name: "sid".to_string(),
        value: "v\r\nX-Injected: 1".to_string(),
        secure: false,
        http_only: false,
        updated_at_ms: 1000,
    });
    assert!(jar.snapshot().is_empty());

    // 4. Even pre-seeded forged single-label/IP cookies cannot match cross-host on lookup
    let preseeded = SessionJarStore::with_cookies(vec![
        SessionCookieRecord {
            id: "1:/:leak".to_string(),
            domain: "1".to_string(),
            path: "/".to_string(),
            name: "leak".to_string(),
            value: "1".to_string(),
            secure: false,
            http_only: false,
            updated_at_ms: 1000,
        },
        SessionCookieRecord {
            id: "com:/:tld".to_string(),
            domain: "com".to_string(),
            path: "/".to_string(),
            name: "tld".to_string(),
            value: "1".to_string(),
            secure: false,
            http_only: false,
            updated_at_ms: 1000,
        },
    ]);
    assert_eq!(preseeded.cookie_header_for_url("http://10.0.0.1/"), None);
    assert_eq!(preseeded.cookie_header_for_url("https://victim.com/"), None);

    // 5. Legitimate multi-label parent domain still works for subdomains only
    let mut valid_parent = HeaderList::new();
    valid_parent.push(
        "Set-Cookie".to_string(),
        "sid=sub-ok; Domain=example.com; Path=/".to_string(),
    );
    assert_eq!(
        jar.ingest_set_cookie_headers("app.example.com", &valid_parent, 1000),
        1
    );
    assert_eq!(
        jar.cookie_header_for_url("https://api.example.com/v1"),
        Some("sid=sub-ok".to_string())
    );
    assert_eq!(
        jar.cookie_header_for_url("https://evil-example.com/v1"),
        None
    );
}

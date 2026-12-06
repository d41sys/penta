use std::collections::BTreeMap;
use std::fs;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use penta_core::{BlobStore, EventBus, WorkspaceStore};
use penta_policy::{
    AssessmentIdentity, AssetInterceptAction, AssetInterceptRule, AssetMatchKind, EgressPacer,
    PaceConfig, ScopePolicy, StatefulLeaseRegistry,
};
use penta_proxy::{
    HookHttpRequest, HookHttpResponse, ProxyConfig, ProxyPipelineControls, ReplayError,
    ReplayRequest, RequestResponseHook, SessionJarStore, SiteMapTree, SuiteLogFilter, SuiteLogger,
    ToolSource, UpstreamProxyEntry, UpstreamProxySelector, analyze_response, replay_with_pipeline,
    start_proxy_with_pipeline,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;

fn unique_temp_dir(label: &str) -> std::path::PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    std::env::temp_dir().join(format!("penta-117-{label}-{nanos}"))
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

#[derive(Debug)]
struct HeaderTamperHook;

impl RequestResponseHook for HeaderTamperHook {
    fn on_request(&self, req: &mut HookHttpRequest) -> Result<(), String> {
        req.headers
            .insert("X-Hook-Request".to_string(), "injected-by-hook".to_string());
        Ok(())
    }

    fn on_response(&self, resp: &mut HookHttpResponse) -> Result<(), String> {
        resp.headers.insert(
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

    let dir = unique_temp_dir("asset-intercept");
    let blobs = BlobStore::open(dir.join("blobs"))?;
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
        headers: BTreeMap::new(),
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

    running.shutdown();
    server_handle.abort();
    let _ = fs::remove_dir_all(&dir);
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

    let dir = unique_temp_dir("pacer-leases");
    let blobs = BlobStore::open(dir.join("blobs"))?;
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
        "GET http://{upstream_addr}/paced HTTP/1.1\r\nHost: {upstream_addr}\r\nConnection: close\r\n\r\n"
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
    let active_during = leases.active_leases();
    assert_eq!(active_during.len(), 1);
    assert_eq!(active_during[0].host, host_key);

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
        .find(|s| s.host == host_key)
        .ok_or("expected pacer stats for upstream host")?;
    assert_eq!(host_stat.requests_total, 1);
    assert_eq!(host_stat.throttle_events, 1);
    assert!(host_stat.backoff_active);

    // 3. Even on transport error (dead port), RAII guard releases lease cleanly
    let dead_req = ReplayRequest {
        method: "GET".to_string(),
        url: format!("http://{dead_addr}/unreachable"),
        headers: BTreeMap::new(),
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

    running.shutdown();
    let _ = fs::remove_dir_all(&dir);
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

    let dir = unique_temp_dir("identity-ua");
    let blobs = BlobStore::open(dir.join("blobs"))?;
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
    let mut hdrs = BTreeMap::new();
    hdrs.insert("User-Agent".to_string(), "ReplayClient/1.0".to_string());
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

    running.shutdown();
    let _ = fs::remove_dir_all(&dir);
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

    let dir = unique_temp_dir("session-jar");
    let blobs = BlobStore::open(dir.join("blobs"))?;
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

    running.shutdown();
    let _ = fs::remove_dir_all(&dir);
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

    let dir = unique_temp_dir("hooks-suite");
    let blobs = BlobStore::open(dir.join("blobs"))?;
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
            headers: BTreeMap::new(),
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
        replay_resp
            .headers
            .get("X-Hook-Response")
            .map(String::as_str),
        Some("tampered-by-hook")
    );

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

    running.shutdown();
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn streaming_sse_never_closing_server_returns_bounded_frames_without_hanging()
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

    let dir = unique_temp_dir("sse-bounded");
    let blobs = BlobStore::open(dir.join("blobs"))?;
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

    // 1. Live proxy SSE capture returns cleanly within bounded time
    let t0 = Instant::now();
    let raw_req = format!(
        "GET http://{upstream_addr}/events HTTP/1.1\r\nHost: {upstream_addr}\r\nConnection: close\r\n\r\n"
    );
    let proxy_resp = send_raw_http_via_proxy(running.addr, &raw_req).await?;
    assert!(
        t0.elapsed() < Duration::from_secs(2),
        "proxy SSE capture must complete within bounded window, elapsed={:?}",
        t0.elapsed()
    );
    assert!(proxy_resp.contains("alpha"));
    assert!(proxy_resp.contains("beta"));

    // 2. Live replay SSE capture also returns cleanly within bounded time
    let t1 = Instant::now();
    let replay_resp = replay_with_pipeline(
        &ReplayRequest {
            method: "GET".to_string(),
            url: format!("http://{upstream_addr}/events"),
            headers: BTreeMap::new(),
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
        t1.elapsed() < Duration::from_secs(2),
        "replay SSE capture must complete within bounded window, elapsed={:?}",
        t1.elapsed()
    );
    assert!(replay_resp.body_utf8.contains("alpha"));
    assert!(replay_resp.body_utf8.contains("beta"));

    // SSE events were extracted and persisted into SQLite
    let persisted_sse = store.list_sse_events(20)?;
    assert!(persisted_sse.len() >= 4);

    running.shutdown();
    sse_server.abort();
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn upstream_proxy_selector_routes_http_and_masks_credentials()
-> Result<(), Box<dyn std::error::Error>> {
    let fake_upstream_proxy = TcpListener::bind("127.0.0.1:0").await?;
    let proxy_pool_addr = fake_upstream_proxy.local_addr()?;

    let seen_req = Arc::new(Mutex::new(String::new()));
    let seen_clone = Arc::clone(&seen_req);
    tokio::spawn(async move {
        if let Ok((mut sock, _)) = fake_upstream_proxy.accept().await {
            let mut buf = [0_u8; 2048];
            let n = sock.read(&mut buf).await.unwrap_or(0);
            let req_text = String::from_utf8_lossy(&buf[..n]).into_owned();
            if let Ok(mut guard) = seen_clone.lock() {
                *guard = req_text;
            }
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\n\r\nvia-upstream")
                .await;
        }
    });

    // Reserve a valid loopback target port (traffic will be routed through upstream proxy instead)
    let target_listener = TcpListener::bind("127.0.0.1:0").await?;
    let target_addr = target_listener.local_addr()?;

    let entry = UpstreamProxyEntry::new(
        "corp-egress",
        &format!("http://op:secretpass@{proxy_pool_addr}"),
        true,
    )?;
    assert!(!format!("{entry:?}").contains("secretpass"));
    let selector = Arc::new(UpstreamProxySelector::new(vec![entry]));

    let store = WorkspaceStore::open_in_memory()?;
    let policy = ScopePolicy::new(vec![target_addr.to_string()], vec![], true);
    let pipeline = ProxyPipelineControls::default().with_upstream_proxies(selector);

    let resp = replay_with_pipeline(
        &ReplayRequest {
            method: "GET".to_string(),
            url: format!("http://{target_addr}/via-pool"),
            headers: BTreeMap::new(),
            body: Vec::new(),
        },
        &policy,
        &store,
        None,
        None,
        &pipeline,
    )
    .await?;
    assert_eq!(resp.status_code, 200);
    assert_eq!(resp.body_utf8, "via-upstream");

    let forwarded = seen_req.lock().map_err(|_| "seen_req poisoned")?.clone();
    assert!(forwarded.contains(&format!("GET http://{target_addr}/via-pool")));
    assert!(
        forwarded
            .to_ascii_lowercase()
            .contains("proxy-authorization: basic ")
    );

    drop(target_listener);
    Ok(())
}

#[test]
fn passive_scanner_flags_missing_and_unsafe_referrer_policy_and_allows_safe_policies() {
    // 1. Missing Referrer-Policy on HTML -> flagged
    let mut html_missing = BTreeMap::new();
    html_missing.insert(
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
    let mut json_missing = BTreeMap::new();
    json_missing.insert("Content-Type".to_string(), "application/json".to_string());
    let alerts_json_missing =
        analyze_response(Some(2), "app.local", "/api/me", &json_missing, "{}", 1000);
    assert!(
        alerts_json_missing
            .iter()
            .any(|a| a.rule_id == "PASSIVE-HDR-REFERRER-POLICY")
    );

    // 3. `unsafe-url` on HTML -> flagged
    let mut html_unsafe = html_missing.clone();
    html_unsafe.insert("Referrer-Policy".to_string(), "unsafe-url".to_string());
    let alerts_unsafe = analyze_response(Some(3), "app.local", "/home", &html_unsafe, "", 1000);
    assert!(
        alerts_unsafe.iter().any(
            |a| a.rule_id == "PASSIVE-HDR-REFERRER-POLICY" && a.evidence.contains("unsafe-url")
        )
    );

    // 4. `strict-origin-when-cross-origin` -> silent
    let mut html_strict = html_missing.clone();
    html_strict.insert(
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
    json_no_ref.insert("Referrer-Policy".to_string(), "no-referrer".to_string());
    let alerts_no_ref = analyze_response(Some(5), "app.local", "/api/me", &json_no_ref, "{}", 1000);
    assert!(
        !alerts_no_ref
            .iter()
            .any(|a| a.rule_id == "PASSIVE-HDR-REFERRER-POLICY")
    );

    // 6. Static asset (image/png) without Referrer-Policy -> skipped (no false positive)
    let mut static_asset = BTreeMap::new();
    static_asset.insert("Content-Type".to_string(), "image/png".to_string());
    let alerts_static =
        analyze_response(Some(6), "app.local", "/logo.png", &static_asset, "", 1000);
    assert!(
        !alerts_static
            .iter()
            .any(|a| a.rule_id == "PASSIVE-HDR-REFERRER-POLICY")
    );
}

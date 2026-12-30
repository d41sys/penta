//! Every way this crate sends is work a Global Stop drops and reports.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use crate::alone::alone;
use bytes::Bytes;
use domain::{BlobStore, EventBus, TrafficState, WorkspaceStore};
use http_body_util::{BodyExt, Full};
use hyper::Request;
use hyper_util::rt::{TokioExecutor, TokioIo};
use policy::stop::{self, WorkKind};
use policy::{EgressPacer, PaceConfig, PinnedResolver, ScopePolicy};
use proxy::abuse_control::{AceConfig, AceScenarioKind, run_abuse_control_test_with_pacer};
use proxy::active::{ActiveAuditConfig, AuditRequest, run_active_audit};
use proxy::api_scan::{ApiScanOptions, run_api_scan};
use proxy::crawler::{CrawlConfig, CrawlOptions, crawl_targets};
use proxy::desync::{DesyncOptions, run_desync_scan};
use proxy::discovery::run_content_discovery;
use proxy::intruder::{AttackContext, AttackControl};
use proxy::jwt_attack::{JwtForgeOptions, forge_jwt_variants, run_jwt_attack};
use proxy::param_miner::{ParamMinerConfig, run_param_miner};
use proxy::race::{RaceConfig, run_last_byte_race, run_race_burst_with_config};
use proxy::replay::{ReplayRequest, replay_request};
use proxy::ws_workbench::{WsRepeaterRecorder, WsRepeaterTarget, open_ws_repeater};
use proxy::{
    ProxyPipelineControls, ProxyStartOptions, RewriteAction, RewriteMatcher, RewritePhase,
    RewriteRule,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::mitm_client::{H1, connect, listener, origin, read_request};

type Outcome = Result<(), Box<dyn std::error::Error>>;

/// A loopback server that counts connections. With `answer`, it answers each one at once;
/// without, it holds them open and says nothing.
async fn server(answer: bool) -> std::io::Result<(std::net::SocketAddr, Arc<AtomicUsize>)> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let hits = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&hits);
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((mut stream, _)) = listener.accept().await {
            count.fetch_add(1, Ordering::SeqCst);
            if answer {
                let mut buf = [0; 4096];
                let _ = stream.read(&mut buf).await;
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .await;
            } else {
                held.push(stream);
            }
        }
    });
    Ok((addr, hits))
}

fn request(addr: std::net::SocketAddr) -> ReplayRequest {
    ReplayRequest {
        method: "GET".to_string(),
        url: format!("http://{addr}/"),
        headers: Default::default(),
        body: Vec::new(),
    }
}

fn scope(addr: std::net::SocketAddr) -> ScopePolicy {
    ScopePolicy::new(vec![addr.to_string()], vec![], true)
}

/// Run `send` against a server that says nothing, stop once it has connected, and expect it
/// to end at once and be reported.
async fn stops<F, T>(
    send: impl FnOnce(std::net::SocketAddr) -> F,
    hits_to_wait_for: usize,
) -> Outcome
where
    F: Future<Output = T> + Send + 'static,
    T: Send + 'static,
{
    stops_as(WorkKind::Request, send, hits_to_wait_for).await
}

/// [`stops`], for work reported as `kind`.
async fn stops_as<F, T>(
    kind: WorkKind,
    send: impl FnOnce(std::net::SocketAddr) -> F,
    hits_to_wait_for: usize,
) -> Outcome
where
    F: Future<Output = T> + Send + 'static,
    T: Send + 'static,
{
    if !alone()? {
        return Ok(());
    }
    let (addr, hits) = server(false).await?;
    let run = tokio::spawn(send(addr));
    for _ in 0..400 {
        if hits.load(Ordering::SeqCst) >= hits_to_wait_for {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        hits.load(Ordering::SeqCst) >= hits_to_wait_for,
        "nothing sent"
    );

    let report = stop::stop_all(Duration::from_secs(3)).await;

    assert!(report.stopped.contains_key(&kind), "{report:?}");
    assert!(report.running.is_empty(), "{report:?}");
    tokio::time::timeout(Duration::from_secs(1), run).await??;
    Ok(())
}

#[tokio::test]
async fn a_replay_in_flight_is_stopped() -> Outcome {
    stops(
        |addr| async move {
            let store = WorkspaceStore::open_in_memory().ok()?;
            replay_request(&request(addr), &scope(addr), &store, None, None)
                .await
                .ok()
        },
        1,
    )
    .await
}

#[tokio::test]
async fn a_race_burst_is_stopped() -> Outcome {
    stops(
        |addr| async move {
            let store = WorkspaceStore::open_in_memory().ok()?;
            let config = RaceConfig::default();
            run_race_burst_with_config(&request(addr), 2, &config, &scope(addr), &store, None, None)
                .await
                .ok()
        },
        2,
    )
    .await
}

#[tokio::test]
async fn a_last_byte_race_is_stopped() -> Outcome {
    stops(
        |addr| async move {
            let store = WorkspaceStore::open_in_memory().ok()?;
            run_last_byte_race(
                &[request(addr), request(addr)],
                &scope(addr),
                &store,
                &proxy::ReplayOptions::default(),
                Duration::from_secs(30),
            )
            .await
            .ok()
        },
        2,
    )
    .await
}

#[tokio::test]
async fn a_websocket_connect_is_stopped() -> Outcome {
    let dir = tempfile::tempdir()?;
    let blobs = BlobStore::open(dir.path().join("blobs"))?;
    stops(
        |addr| async move {
            let store = WorkspaceStore::open_in_memory().ok()?;
            let resolver = PinnedResolver::from_system().ok()?;
            let target = WsRepeaterTarget {
                url: format!("ws://{addr}/"),
                headers: Default::default(),
                connect_timeout_ms: 30_000,
            };
            let recorder = WsRepeaterRecorder {
                store,
                blobs,
                bus: EventBus::new(),
                source_connection_id: None,
            };
            open_ws_repeater(&target, &scope(addr), &resolver, recorder)
                .await
                .err()
                .map(|e| e.to_string())
        },
        1,
    )
    .await?;
    Ok(())
}

#[tokio::test]
async fn an_abuse_control_run_sends_nothing_after_a_stop() -> Outcome {
    if !alone()? {
        return Ok(());
    }
    let (addr, hits) = server(true).await?;
    let config = AceConfig {
        target_url: format!("http://{addr}/"),
        method: "GET".to_string(),
        headers: Default::default(),
        body_template: None,
        scenario: AceScenarioKind::BusinessLogicReplay,
        max_requests: 20,
        min_delay_ms: 200,
        block_statuses: vec![429],
        block_body_markers: Vec::new(),
        stop_on_first_block: true,
    };
    let policy = scope(addr);
    let run = tokio::spawn(async move {
        let store = WorkspaceStore::open_in_memory().ok()?;
        let pacer = EgressPacer::new(policy::PaceConfig::default());
        run_abuse_control_test_with_pacer(&config, &policy, &pacer, &store, None, None)
            .await
            .err()
            .map(|e| e.to_string())
    });
    for _ in 0..400 {
        if hits.load(Ordering::SeqCst) >= 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let report = stop::stop_all(Duration::from_secs(3)).await;
    let at_stop = hits.load(Ordering::SeqCst);

    assert!(report.stopped.contains_key(&WorkKind::Scan), "{report:?}");
    let said = tokio::time::timeout(Duration::from_secs(1), run).await??;
    assert!(said.is_some_and(|said| said.contains("Stopped by Stop all.")));
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(hits.load(Ordering::SeqCst), at_stop);
    Ok(())
}

/// Run an attack engine, on a runtime of its own since its future is not `Send`, and expect a
/// stop to end it and report it.
async fn stops_engine(
    kind: WorkKind,
    run: impl AsyncFnOnce(std::net::SocketAddr, AttackContext<'_>) + Send + 'static,
) -> Outcome {
    stops_as(
        kind,
        |addr| {
            tokio::task::spawn_blocking(move || {
                let store = WorkspaceStore::open_in_memory()?;
                let policy = scope(addr);
                let pacer = EgressPacer::new(policy::PaceConfig::default());
                let ctx = AttackContext {
                    policy: &policy,
                    pacer: &pacer,
                    store: &store,
                    blobs: None,
                    bus: None,
                    sessions: None,
                };
                tokio::runtime::Handle::current().block_on(run(addr, ctx));
                Ok::<_, domain::StoreError>(())
            })
        },
        1,
    )
    .await
}

fn audit(addr: std::net::SocketAddr) -> AuditRequest {
    AuditRequest {
        method: "GET".to_string(),
        url: format!("http://{addr}/?q=1"),
        headers: Default::default(),
        body: String::new(),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_api_scan_is_stopped_and_reported() -> Outcome {
    stops_engine(WorkKind::Scan, async |addr, ctx| {
        let control = AttackControl::default();
        run_api_scan(
            &[audit(addr)],
            ApiScanOptions::default(),
            ctx,
            &control,
            |_| {},
        )
        .await;
    })
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn a_desync_scan_is_stopped_and_reported() -> Outcome {
    stops_engine(WorkKind::Scan, async |addr, ctx| {
        let control = AttackControl::default();
        run_desync_scan(
            &[request(addr)],
            DesyncOptions::default(),
            ctx,
            &control,
            |_| {},
        )
        .await;
    })
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn a_jwt_attack_is_stopped_and_reported() -> Outcome {
    stops_engine(WorkKind::Scan, async |addr, ctx| {
        // {"alg":"HS256"} . {"sub":"alice"}
        let token = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9.c2ln";
        let Ok(forged) = forge_jwt_variants(token, &JwtForgeOptions::default()) else {
            return;
        };
        let mut request = audit(addr);
        request
            .headers
            .set("Authorization", format!("Bearer {token}"));
        let control = AttackControl::default();
        run_jwt_attack(&request, token, &forged.variants, ctx, &control).await;
    })
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn parameter_mining_is_stopped_and_reported() -> Outcome {
    stops_engine(WorkKind::Scan, async |addr, ctx| {
        let control = AttackControl::default();
        run_param_miner(
            &[audit(addr)],
            &ParamMinerConfig::default(),
            ctx,
            &control,
            |_| {},
        )
        .await;
    })
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn an_active_audit_is_stopped_and_reported() -> Outcome {
    stops_engine(WorkKind::Scan, async |addr, ctx| {
        let control = AttackControl::default();
        let config = ActiveAuditConfig::default();
        run_active_audit(&[audit(addr)], &config, ctx, &control, |_| {}).await;
    })
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn content_discovery_is_stopped_and_reported() -> Outcome {
    stops_engine(WorkKind::Crawl, async |addr, ctx| {
        let Ok(config) =
            serde_json::from_value(serde_json::json!({ "base_url": format!("http://{addr}/") }))
        else {
            return;
        };
        let control = AttackControl::default();
        run_content_discovery(&config, ctx, &control, |_| {}).await;
    })
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn a_crawl_is_stopped_and_reported() -> Outcome {
    stops_as(
        WorkKind::Crawl,
        |addr| async move {
            let seeds = [format!("http://{addr}/")];
            crawl_targets(
                &seeds,
                &scope(addr),
                &proxy::Upstream::direct(),
                &CrawlConfig::default(),
                &CrawlOptions::default().with_control(Arc::new(AttackControl::default())),
            )
            .await
        },
        1,
    )
    .await
}

/// Every address hangs after the deletion; a stop must not move the check on to the next one.
#[tokio::test]
async fn an_erasure_check_sends_nothing_after_a_stop() -> Outcome {
    if !alone()? {
        return Ok(());
    }
    let (erases, _) = server(true).await?;
    let (hangs, hits) = server(false).await?;
    let config = proxy::DsarVerifyConfig {
        subject_id: "CASE-1".to_string(),
        canary_marker: "made-up-marker".to_string(),
        extra_canary_markers: Vec::new(),
        erasure_method: "DELETE".to_string(),
        erasure_url: format!("http://{erases}/"),
        erasure_headers: Default::default(),
        erasure_body: Vec::new(),
        verify_headers: Default::default(),
        verify_urls: (0..3).map(|i| format!("http://{hangs}/{i}")).collect(),
        run_pre_check: false,
        case_insensitive_match: true,
    };
    let policy = ScopePolicy::new(vec![erases.to_string(), hangs.to_string()], vec![], true);
    let run = tokio::spawn(async move {
        let store = WorkspaceStore::open_in_memory().ok()?;
        proxy::verify_dsar_erasure(&config, &policy, &store, None, None)
            .await
            .err()
            .map(|e| e.to_string())
    });
    for _ in 0..400 {
        if hits.load(Ordering::SeqCst) >= 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let report = stop::stop_all(Duration::from_secs(3)).await;

    assert!(report.stopped.contains_key(&WorkKind::Scan), "{report:?}");
    let said = tokio::time::timeout(Duration::from_secs(3), run).await??;
    assert!(said.is_some_and(|e| e.contains("Stop")));
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    Ok(())
}

/// A request through the listener whose server says `said` and then nothing.
async fn a_proxied_request_stops(said: &'static [u8]) -> Outcome {
    let (reached, mut waits) = tokio::sync::mpsc::unbounded_channel();
    let (addr, _) = origin(b"http/1.1", move |mut stream, _| {
        let reached = reached.clone();
        async move {
            let _ = read_request(&mut stream).await;
            let _ = stream.write_all(said).await;
            let _ = stream.flush().await;
            let _ = reached.send(());
            std::future::pending::<()>().await;
        }
    })
    .await?;
    let store = WorkspaceStore::open_in_memory()?;
    let (proxy, _) = listener("stop", &store, 1 << 20, ProxyStartOptions::default()).await?;
    // A body rule has the listener read the whole response before it passes it on.
    proxy.rewrite.upsert_rule(RewriteRule {
        id: "swap".to_string(),
        name: "Swap".to_string(),
        enabled: true,
        priority: 1,
        phase: RewritePhase::Response,
        matcher: RewriteMatcher::default(),
        actions: vec![RewriteAction::ReplaceBodyRegex {
            pattern: "a".to_string(),
            replacement: "b".to_string(),
            literal: false,
        }],
    })?;
    let mut client = H1::open(&proxy, addr.port()).await?;
    let (answer, report) = tokio::join!(client.get("/"), async {
        waits.recv().await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        stop::stop_all(Duration::from_secs(3)).await
    });

    assert_eq!(
        report.stopped.get(&WorkKind::Request),
        Some(&1),
        "{report:?}"
    );
    assert!(report.running.is_empty(), "{report:?}");
    let (status, body) = answer?;
    assert_eq!(status, 502);
    assert!(String::from_utf8_lossy(&body).contains("Stop all"));
    let row = store.list_traffic(1)?.pop().ok_or("no row")?;
    assert!(
        row.state_reason.contains("Stop all"),
        "{}",
        row.state_reason
    );
    proxy.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn a_proxied_request_the_server_has_not_answered_is_stopped() -> Outcome {
    if !alone()? {
        return Ok(());
    }
    tokio::time::timeout(Duration::from_secs(20), a_proxied_request_stops(b"")).await?
}

#[tokio::test]
async fn a_proxied_response_being_read_whole_is_stopped() -> Outcome {
    if !alone()? {
        return Ok(());
    }
    let start = b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\nstart";
    tokio::time::timeout(Duration::from_secs(20), a_proxied_request_stops(start)).await?
}

/// The server sent all of it; a client that does not read is no work of Penta's to wait for.
#[tokio::test]
async fn an_unread_end_of_a_download_does_not_hold_up_a_stop() -> Outcome {
    // One byte fills the client's window, the next waits for it, sixteen are queued behind that,
    // and the last has no place in the queue.
    const LENGTH: usize = 19;
    if !alone()? {
        return Ok(());
    }
    let (addr, _) = origin(b"http/1.1", |mut stream, _| async move {
        if read_request(&mut stream).await.is_some() {
            let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {LENGTH}\r\n\r\n");
            let _ = stream.write_all(head.as_bytes()).await;
            for _ in 0..LENGTH {
                let _ = stream.write_all(b"a").await;
                let _ = stream.flush().await;
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            std::future::pending::<()>().await;
        }
    })
    .await?;
    let store = WorkspaceStore::open_in_memory()?;
    let (proxy, _) = listener("unread", &store, 1 << 20, ProxyStartOptions::default()).await?;
    let tls = connect(&proxy, addr.port(), b"h2").await?;
    let (mut sender, conn) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
        .initial_stream_window_size(1)
        .handshake(TokioIo::new(tls))
        .await?;
    tokio::spawn(conn);
    let request = Request::get(format!("https://localhost:{}/", addr.port()))
        .body(Full::new(Bytes::new()))?;
    let response = sender.send_request(request).await?;
    // The row is finished once the server is done.
    tokio::time::timeout(Duration::from_secs(10), async {
        while store
            .list_traffic(1)?
            .first()
            .is_none_or(|row| row.state != TrafficState::Complete)
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        Ok::<_, domain::StoreError>(())
    })
    .await??;

    let report = stop::stop_all(Duration::from_secs(1)).await;

    assert!(report.running.is_empty(), "{report:?}");
    let body =
        tokio::time::timeout(Duration::from_secs(10), response.into_body().collect()).await??;
    assert_eq!(
        body.to_bytes().len(),
        LENGTH,
        "the client still gets all of it"
    );
    proxy.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn a_proxied_request_waiting_its_turn_is_not_sent_after_a_stop() -> Outcome {
    if !alone()? {
        return Ok(());
    }
    let sent = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&sent);
    let (addr, _) = origin(b"http/1.1", move |mut stream, _| {
        let count = Arc::clone(&count);
        async move {
            while read_request(&mut stream).await.is_some() {
                count.fetch_add(1, Ordering::SeqCst);
                let _ = stream
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                    .await;
            }
        }
    })
    .await?;
    let slow = EgressPacer::new(PaceConfig {
        requests_per_second: 0.2,
        burst: 1.0,
    });
    let options = ProxyStartOptions::default()
        .with_pipeline(ProxyPipelineControls::default().with_pacer(slow.into()));
    let store = WorkspaceStore::open_in_memory()?;
    let (proxy, _) = listener("pace", &store, 1 << 20, options).await?;
    let mut client = H1::open(&proxy, addr.port()).await?;
    assert_eq!(client.get("/1").await?.0, 200);
    let (answer, report) = tokio::join!(client.get("/2"), async {
        tokio::time::sleep(Duration::from_millis(500)).await;
        stop::stop_all(Duration::from_secs(1)).await
    });

    assert!(report.running.is_empty(), "{report:?}");
    assert_eq!(answer?.0, 502);
    assert_eq!(sent.load(Ordering::SeqCst), 1);
    proxy.shutdown().await;
    Ok(())
}

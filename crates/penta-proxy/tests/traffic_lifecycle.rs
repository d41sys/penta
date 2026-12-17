//! History rows follow a live proxy exchange: written pending when the request goes upstream,
//! completed in place when the response arrives, failed when the upstream or the client goes
//! away. The captured event fires once per completed row; a started event announces the pending
//! row and a failed event its failure.

use std::net::SocketAddr;
use std::time::Duration;

use penta_core::{
    BlobStore, EventBus, EventKind, TrafficRecord, TrafficState, WorkspaceEvent, WorkspaceStore,
};
use penta_policy::ScopePolicy;
use penta_proxy::{ProxyConfig, ProxyPipelineControls, RunningProxy, start_proxy_with_pipeline};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const STEP: Duration = Duration::from_secs(5);

/// Reads one request head, waits for `release`, then answers `200 slow`.
async fn delayed_upstream(release: std::sync::Arc<Notify>) -> std::io::Result<SocketAddr> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let release = release.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    match socket.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    }
                }
                release.notified().await;
                let _ = socket
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 4\r\nConnection: close\r\n\r\nslow",
                    )
                    .await;
                let _ = socket.shutdown().await;
            });
        }
    });
    Ok(addr)
}

/// Reads one request head and closes the connection without answering.
async fn hangup_upstream() -> std::io::Result<SocketAddr> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
            while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                match socket.read(&mut chunk).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => buf.extend_from_slice(&chunk[..n]),
                }
            }
            drop(socket);
        }
    });
    Ok(addr)
}

async fn proxy_for(
    upstream: SocketAddr,
    store: &WorkspaceStore,
    bus: &EventBus,
    tag: &str,
) -> Result<RunningProxy, Box<dyn std::error::Error>> {
    let dir = std::env::temp_dir().join(format!(
        "penta-traffic-lifecycle-{tag}-{}-{}",
        upstream.port(),
        std::process::id()
    ));
    Ok(start_proxy_with_pipeline(
        ProxyConfig {
            listen_addr: "127.0.0.1:0".to_string(),
            record_bodies: true,
            max_body_bytes: 1024 * 1024,
        },
        ScopePolicy::new(vec![upstream.to_string()], vec![], true),
        store.clone(),
        BlobStore::open(dir.join("blobs"))?,
        bus.clone(),
        "traffic-lifecycle",
        ProxyPipelineControls::default(),
    )
    .await?)
}

fn get(upstream: SocketAddr, path: &str) -> String {
    format!("GET http://{upstream}{path} HTTP/1.1\r\nHost: {upstream}\r\nConnection: close\r\n\r\n")
}

async fn send(proxy: SocketAddr, raw: String) -> std::io::Result<String> {
    let mut client = TcpStream::connect(proxy).await?;
    client.write_all(raw.as_bytes()).await?;
    let mut out = Vec::new();
    client.read_to_end(&mut out).await?;
    Ok(String::from_utf8_lossy(&out).into_owned())
}

/// The row for `path` once `done` accepts it.
async fn row_when(
    store: &WorkspaceStore,
    path: &str,
    done: impl Fn(&TrafficRecord) -> bool,
) -> Result<TrafficRecord, String> {
    tokio::time::timeout(STEP, async {
        loop {
            if let Some(row) = store
                .list_traffic(50)
                .ok()
                .and_then(|rows| rows.into_iter().find(|r| r.path == path))
                && done(&row)
            {
                return row;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .map_err(|_| format!("{path}: no row in the expected state"))
}

fn events_for(events: &[WorkspaceEvent], kind: EventKind, id: i64) -> usize {
    events
        .iter()
        .filter(|e| e.kind == kind && e.payload["traffic_id"].as_i64() == Some(id))
        .count()
}

#[tokio::test]
async fn a_slow_exchange_is_pending_in_history_then_completed_in_place() -> TestResult {
    let release = std::sync::Arc::new(Notify::new());
    let up = delayed_upstream(release.clone()).await?;
    let store = WorkspaceStore::open_in_memory()?;
    let bus = EventBus::new();
    let proxy = proxy_for(up, &store, &bus, "slow").await?;

    let client = tokio::spawn(send(proxy.addr, get(up, "/slow")));
    let pending = row_when(&store, "/slow", |_| true).await?;
    assert_eq!(pending.state, TrafficState::Pending);
    assert_eq!(pending.status_code, 0);
    assert_eq!(pending.http_version, "HTTP/1.1");
    assert!(pending.response_blob_hash.is_none());
    assert!(
        !client.is_finished(),
        "the response has not been released yet"
    );

    release.notify_one();
    let resp = tokio::time::timeout(STEP, client).await???;
    assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
    let done = row_when(&store, "/slow", |r| r.state != TrafficState::Pending).await?;
    assert_eq!(
        done.id, pending.id,
        "the pending row is completed, not duplicated"
    );
    assert_eq!(done.state, TrafficState::Complete);
    assert_eq!(done.status_code, 200);
    assert_eq!(done.timestamp_ms, pending.timestamp_ms);
    assert!(done.response_blob_hash.is_some());
    assert_eq!(store.list_traffic(50)?.len(), 1);
    let hits = store.search_traffic_fts("slow", 10)?;
    assert_eq!(hits.len(), 1, "one FTS row per exchange, with the response");

    let events = bus.snapshot();
    assert_eq!(
        events_for(&events, EventKind::TrafficExchangeStarted, done.id),
        1
    );
    assert_eq!(
        events_for(&events, EventKind::TrafficExchangeCaptured, done.id),
        1,
        "captured fires exactly once, on completion"
    );
    assert_eq!(
        events_for(&events, EventKind::TrafficExchangeFailed, done.id),
        0
    );
    let started = events
        .iter()
        .position(|e| e.kind == EventKind::TrafficExchangeStarted)
        .ok_or("no started event")?;
    let captured = events
        .iter()
        .position(|e| e.kind == EventKind::TrafficExchangeCaptured)
        .ok_or("no captured event")?;
    assert!(started < captured);
    proxy.shutdown();
    Ok(())
}

#[tokio::test]
async fn an_upstream_that_hangs_up_fails_the_row() -> TestResult {
    let up = hangup_upstream().await?;
    let store = WorkspaceStore::open_in_memory()?;
    let bus = EventBus::new();
    let proxy = proxy_for(up, &store, &bus, "hangup").await?;

    let resp = tokio::time::timeout(STEP, send(proxy.addr, get(up, "/gone"))).await??;
    assert!(resp.starts_with("HTTP/1.1 502"), "{resp}");
    let row = row_when(&store, "/gone", |r| r.state != TrafficState::Pending).await?;
    assert_eq!(row.state, TrafficState::Failed);
    assert!(
        row.state_reason.starts_with("502 Bad Gateway: upstream"),
        "{row:?}"
    );
    assert_eq!(row.status_code, 0);

    let events = bus.snapshot();
    assert_eq!(
        events_for(&events, EventKind::TrafficExchangeFailed, row.id),
        1
    );
    assert_eq!(
        events_for(&events, EventKind::TrafficExchangeCaptured, row.id),
        0,
        "a failed exchange is not a capture: scanners never see it"
    );
    proxy.shutdown();
    Ok(())
}

#[tokio::test]
async fn a_pending_exchange_deleted_before_its_response_queues_the_response_body_for_removal()
-> TestResult {
    let release = std::sync::Arc::new(Notify::new());
    let up = delayed_upstream(release.clone()).await?;
    let store = WorkspaceStore::open_in_memory()?;
    let bus = EventBus::new();
    let proxy = proxy_for(up, &store, &bus, "deleted-pending").await?;

    let client = tokio::spawn(send(proxy.addr, get(up, "/deleted")));
    let pending = row_when(&store, "/deleted", |_| true).await?;
    let elsewhere = std::env::temp_dir().join(format!(
        "penta-traffic-lifecycle-deleted-elsewhere-{}",
        std::process::id()
    ));
    let gone = store.delete_traffic(&[pending.id], &BlobStore::open(&elsewhere)?)?;
    assert_eq!(gone.deleted, 1);

    release.notify_one();
    let resp = tokio::time::timeout(STEP, client).await???;
    assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
    // The response body was written for a row that no longer exists: it waits for removal
    // (just written, so within the grace) instead of staying on disk unreferenced.
    let body = blake3::hash(b"slow").to_hex().to_string();
    tokio::time::timeout(STEP, async {
        while !store
            .queued_blob_removals()
            .is_ok_and(|queued| queued.contains(&body))
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .map_err(|_| "the response body was never queued for removal")?;
    assert!(store.list_traffic(50)?.is_empty(), "no row comes back");
    proxy.shutdown();
    let _ = std::fs::remove_dir_all(&elsewhere);
    Ok(())
}

#[tokio::test]
async fn a_client_that_goes_away_fails_the_row() -> TestResult {
    let release = std::sync::Arc::new(Notify::new());
    let up = delayed_upstream(release.clone()).await?;
    let store = WorkspaceStore::open_in_memory()?;
    let bus = EventBus::new();
    let proxy = proxy_for(up, &store, &bus, "client-gone").await?;

    let mut client = TcpStream::connect(proxy.addr).await?;
    client.write_all(get(up, "/abandoned").as_bytes()).await?;
    row_when(&store, "/abandoned", |r| r.state == TrafficState::Pending).await?;
    drop(client);

    let row = row_when(&store, "/abandoned", |r| r.state != TrafficState::Pending).await?;
    assert_eq!(row.state, TrafficState::Failed);
    assert!(row.state_reason.contains("client disconnected"), "{row:?}");
    release.notify_one();
    proxy.shutdown();
    Ok(())
}

#[tokio::test]
async fn a_proxy_start_interrupts_left_over_rows_but_a_live_exchange_still_completes() -> TestResult
{
    let release = std::sync::Arc::new(Notify::new());
    let up = delayed_upstream(release.clone()).await?;
    let store = WorkspaceStore::open_in_memory()?;
    let bus = EventBus::new();
    let first = proxy_for(up, &store, &bus, "first").await?;

    let client = tokio::spawn(send(first.addr, get(up, "/live")));
    let pending = row_when(&store, "/live", |r| r.state == TrafficState::Pending).await?;

    // A second proxy on the same workspace takes every pending row for a leftover.
    let second = proxy_for(up, &store, &EventBus::new(), "second").await?;
    let swept = row_when(&store, "/live", |_| true).await?;
    assert_eq!(swept.state, TrafficState::Interrupted);
    assert!(!client.is_finished());

    // The exchange that is really still running finishes its own row.
    release.notify_one();
    let resp = tokio::time::timeout(STEP, client).await???;
    assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
    let done = row_when(&store, "/live", |r| r.state == TrafficState::Complete).await?;
    assert_eq!(done.id, pending.id);
    assert_eq!(done.status_code, 200);
    assert_eq!(done.state_reason, "");
    assert!(done.response_blob_hash.is_some());
    assert_eq!(
        events_for(&bus.snapshot(), EventKind::TrafficExchangeCaptured, done.id),
        1
    );
    first.shutdown();
    second.shutdown();
    Ok(())
}

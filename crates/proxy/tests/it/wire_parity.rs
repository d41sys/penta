//! What a person types in Repeater or Intruder reaches the server as typed, and scope judges
//! that same target.

use domain::{BlobStore, EventBus, HeaderList, TrafficState, WorkspaceStore};
use flate2::{Compression, write::GzEncoder};
use policy::{EgressPacer, PaceConfig, ScopePolicy};
use proxy::intruder::{
    AttackContext, AttackControl, GrepSettings, IntruderAttack, IntruderConfig, IntruderMode,
    ResourcePool, preview_intruder_attack, run_intruder_attack,
};
use proxy::payloads::{PayloadSet, PayloadSource};
use proxy::{
    ProxyConfig, ReplayError, ReplayOptions, ReplayRequest, ReplayResponse, RewriteAction,
    RewriteMatcher, RewritePhase, RewriteRule, replay_with_options, start_proxy,
};
use std::io::Write as _;
use std::net::SocketAddr;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// Answers every request with 200 and reports its request line.
async fn request_lines() -> std::io::Result<(SocketAddr, mpsc::UnboundedReceiver<String>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let (tx, rx) = mpsc::unbounded_channel();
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
            let line = buf.split(|&b| b == b'\r').next().unwrap_or_default();
            let _ = tx.send(String::from_utf8_lossy(line).into_owned());
            let _ = socket
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await;
        }
    });
    Ok((addr, rx))
}

async fn send(
    addr: SocketAddr,
    path: &str,
    policy: &ScopePolicy,
    store: &WorkspaceStore,
) -> Result<ReplayResponse, ReplayError> {
    let request = ReplayRequest {
        method: "GET".to_string(),
        url: format!("http://{addr}{path}"),
        headers: HeaderList::new(),
        body: Vec::new(),
    };
    let options = ReplayOptions {
        typed_target: true,
        ..ReplayOptions::default()
    };
    replay_with_options(&request, policy, store, options).await
}

fn loopback(addr: SocketAddr) -> ScopePolicy {
    ScopePolicy::new(vec![addr.to_string()], vec![], true)
}

#[tokio::test]
async fn a_typed_path_reaches_the_server_byte_for_byte() -> TestResult {
    let (addr, mut lines) = request_lines().await?;
    let store = WorkspaceStore::open_in_memory()?;
    for typed in [
        "/a/%2e%2e/admin",
        "/a/../b/./c",
        "/a\\..\\b?q='1'&r=\"<2>\"",
        "//x///y",
        "/caf\u{e9}?x={1}|^",
        "/page#/../top",
        "/x<y>`z",
    ] {
        let sent = send(addr, typed, &loopback(addr), &store).await?;
        assert_eq!(sent.status_code, 200);
        assert_eq!(sent.body, b"ok");
        assert_eq!(
            lines.recv().await.as_deref(),
            Some(format!("GET {typed} HTTP/1.1").as_str())
        );
        let row = store.get_traffic_by_id(sent.traffic_id)?.ok_or("no row")?;
        assert_eq!(row.path, typed, "History records what was sent");
    }
    Ok(())
}

#[tokio::test]
async fn a_typed_path_never_passes_a_rule_its_other_reading_fails() -> TestResult {
    let (addr, mut lines) = request_lines().await?;
    let store = WorkspaceStore::open_in_memory()?;
    let deny = loopback(addr).with_deny_paths(vec!["/admin".to_string()]);
    let allow = loopback(addr).with_allow_paths(vec!["/public".to_string()]);
    for path in [
        "/public/../admin",
        "/public/%2e%2e/admin",
        "/public/..%2fadmin",
        "/public\\..\\admin",
        "/admin/../public",
        "/public#/../../admin",
        "//admin",
    ] {
        let sent = send(addr, path, &deny, &store).await;
        assert!(
            matches!(sent, Err(ReplayError::PolicyDenied(_))),
            "deny /admin, {path}: {sent:?}"
        );
        if path != "/admin/../public" && path != "//admin" {
            let sent = send(addr, path, &allow, &store).await;
            assert!(
                matches!(sent, Err(ReplayError::PolicyDenied(_))),
                "allow /public, {path}: {sent:?}"
            );
        }
    }
    assert!(lines.try_recv().is_err(), "nothing reached the server");
    Ok(())
}

/// The first connection's bytes, read until `until` is among them.
async fn request_bytes(
    until: &'static str,
) -> std::io::Result<(SocketAddr, mpsc::Receiver<String>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let (tx, rx) = mpsc::channel(1);
    tokio::spawn(async move {
        let Ok((mut socket, _)) = listener.accept().await else {
            return;
        };
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        while !String::from_utf8_lossy(&buf).contains(until) {
            match socket.read(&mut chunk).await {
                Ok(0) | Err(_) => break,
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
            }
        }
        let _ = socket
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .await;
        let _ = tx.send(String::from_utf8_lossy(&buf).into_owned()).await;
    });
    Ok((addr, rx))
}

#[tokio::test]
async fn a_typed_transfer_encoding_frames_the_body_as_typed() -> TestResult {
    let (addr, mut wire) = request_bytes("0\r\n\r\nX").await?;
    let store = WorkspaceStore::open_in_memory()?;
    let request = ReplayRequest {
        method: "POST".to_string(),
        url: format!("http://{addr}/"),
        headers: [("Transfer-Encoding", "chunked"), ("Content-Length", "6")]
            .into_iter()
            .collect(),
        body: b"0\r\n\r\nX".to_vec(),
    };
    let options = ReplayOptions {
        typed_target: true,
        ..ReplayOptions::default()
    };
    replay_with_options(&request, &loopback(addr), &store, options).await?;
    let sent = wire.recv().await.ok_or("nothing sent")?;
    assert_eq!(
        sent,
        format!(
            "POST / HTTP/1.1\r\nHost: {addr}\r\nTransfer-Encoding: chunked\r\nContent-Length: 6\r\n\r\n0\r\n\r\nX"
        ),
        "the body is not chunked a second time"
    );
    Ok(())
}

#[tokio::test]
async fn an_intruder_payload_in_the_path_reaches_the_server_as_written() -> TestResult {
    let (addr, mut lines) = request_lines().await?;
    let payloads = ["../../etc/passwd", "%2e%2e/x", "a b", "<s>#f"];
    let attack = IntruderAttack {
        request: IntruderConfig {
            method: "GET".to_string(),
            url_template: format!("http://{addr}/files/\u{a7}x\u{a7}"),
            headers: HeaderList::new(),
            body_template: String::new(),
            mode: IntruderMode::Sniper,
            payload_lists: vec![payloads.map(String::from).to_vec()],
            max_requests: 10,
        },
        payload_sets: Vec::new(),
        grep: GrepSettings::default(),
        pool: ResourcePool {
            concurrency: 1,
            ..ResourcePool::default()
        },
        send_baseline: false,
    };
    let policy = loopback(addr);
    let pacer = EgressPacer::new(PaceConfig {
        requests_per_second: 1000.0,
        burst: 1000.0,
    });
    let store = WorkspaceStore::open_in_memory()?;
    let ctx = AttackContext {
        policy: &policy,
        pacer: &pacer,
        store: &store,
        blobs: None,
        bus: None,
    };
    let run = run_intruder_attack(&attack, ctx, &AttackControl::default(), |_| {}).await;
    assert_eq!(run.total_sent, payloads.len());
    for wire in ["../../etc/passwd", "%2e%2e/x", "a%20b", "<s>#f"] {
        assert_eq!(
            lines.recv().await.as_deref(),
            Some(format!("GET /files/{wire} HTTP/1.1").as_str())
        );
    }
    Ok(())
}

#[tokio::test]
async fn an_attack_cut_by_its_limit_says_how_many_of_how_many() -> TestResult {
    let (addr, _lines) = request_lines().await?;
    let items = |n: usize| (0..n).map(|i| i.to_string()).collect::<Vec<_>>();
    let mut attack = IntruderAttack {
        request: IntruderConfig {
            method: "GET".to_string(),
            url_template: format!("http://{addr}/\u{a7}a\u{a7}?b=\u{a7}b\u{a7}"),
            headers: HeaderList::new(),
            body_template: String::new(),
            mode: IntruderMode::Sniper,
            payload_lists: Vec::new(),
            max_requests: 5,
        },
        payload_sets: vec![PayloadSet {
            source: PayloadSource::List { items: items(8) },
            processing: Vec::new(),
            url_encode_chars: None,
        }],
        grep: GrepSettings::default(),
        pool: ResourcePool::default(),
        send_baseline: false,
    };
    let preview = preview_intruder_attack(&attack);
    assert_eq!((preview.planned_requests, preview.asked.count), (5, 16));
    assert!(!preview.asked.at_least);
    attack.request.mode = IntruderMode::BatteringRam;
    let preview = preview_intruder_attack(&attack);
    assert_eq!((preview.planned_requests, preview.asked.count), (5, 8));

    let policy = loopback(addr);
    let pacer = EgressPacer::new(PaceConfig {
        requests_per_second: 1000.0,
        burst: 1000.0,
    });
    let store = WorkspaceStore::open_in_memory()?;
    let ctx = AttackContext {
        policy: &policy,
        pacer: &pacer,
        store: &store,
        blobs: None,
        bus: None,
    };
    let run = run_intruder_attack(&attack, ctx, &AttackControl::default(), |_| {}).await;
    assert_eq!((run.total_sent, run.asked.count), (5, 8));
    Ok(())
}

#[tokio::test]
async fn a_body_cut_by_the_server_is_an_error_not_an_empty_answer() -> TestResult {
    let upstream = TcpListener::bind("127.0.0.1:0").await?;
    let addr = upstream.local_addr()?;
    tokio::spawn(async move {
        let Ok((mut socket, _)) = upstream.accept().await else {
            return;
        };
        let _ = socket.read(&mut [0; 4096]).await;
        let _ = socket
            .write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\nConnection: close\r\n\r\npartial",
            )
            .await;
    });
    let store = WorkspaceStore::open_in_memory()?;
    let dir = std::env::temp_dir().join(format!("penta-cut-body-{}", std::process::id()));
    let running = start_proxy(
        ProxyConfig {
            listen_addr: "127.0.0.1:0".to_string(),
            record_bodies: true,
            max_body_bytes: 1024 * 1024,
        },
        loopback(addr),
        store.clone(),
        BlobStore::open(&dir)?,
        EventBus::new(),
        "cut-body",
    )
    .await?;
    let mut client = TcpStream::connect(running.addr).await?;
    client
        .write_all(
            format!("GET http://{addr}/ HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )
        .await?;
    let mut answer = String::new();
    client.read_to_string(&mut answer).await?;
    assert!(answer.starts_with("HTTP/1.1 502"), "{answer}");
    let row = store.list_traffic(1)?.remove(0);
    assert_eq!(row.state, TrafficState::Failed);
    assert!(
        row.state_reason.contains("upstream response body failed"),
        "{}",
        row.state_reason
    );
    running.shutdown();
    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn a_body_rule_reaches_compressed_and_non_utf8_request_bodies() -> TestResult {
    let (addr, mut wire) = request_bytes("tail").await?;
    let dir = std::env::temp_dir().join(format!("penta-body-rule-{}", std::process::id()));
    let running = start_proxy(
        ProxyConfig {
            listen_addr: "127.0.0.1:0".to_string(),
            record_bodies: false,
            max_body_bytes: 1024 * 1024,
        },
        loopback(addr),
        WorkspaceStore::open_in_memory()?,
        BlobStore::open(&dir)?,
        EventBus::new(),
        "body-rule",
    )
    .await?;
    running.rewrite.upsert_rule(RewriteRule {
        id: "r".to_string(),
        name: "swap".to_string(),
        enabled: true,
        priority: 1,
        phase: RewritePhase::Request,
        matcher: RewriteMatcher::default(),
        actions: vec![RewriteAction::ReplaceBodyRegex {
            pattern: "role=user".to_string(),
            replacement: "role=admin".to_string(),
            literal: true,
        }],
    })?;
    // Latin-1 text, compressed.
    let mut gzip = GzEncoder::new(Vec::new(), Compression::default());
    gzip.write_all(b"name=Jos\xe9&role=user&tail")?;
    let body = gzip.finish()?;
    let mut request = format!(
        "POST http://{addr}/ HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    request.extend(body);
    let mut client = TcpStream::connect(running.addr).await?;
    client.write_all(&request).await?;
    let sent = wire.recv().await.ok_or("nothing sent")?;
    assert!(
        !sent.to_ascii_lowercase().contains("content-encoding"),
        "{sent}"
    );
    assert!(sent.ends_with("name=Jos\u{fffd}&role=admin&tail"), "{sent}");
    running.shutdown();
    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

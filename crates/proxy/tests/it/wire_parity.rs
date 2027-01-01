//! What a person types in Repeater or Intruder reaches the server as typed, and scope judges
//! that same target.

use domain::store::{AuthMacroRecord, TrafficPage, TrafficQueryFilter, TrafficSearch, TrafficSort};
use domain::{BlobStore, EventBus, HeaderList, TrafficRecord, TrafficState, WorkspaceStore};
use flate2::{Compression, write::GzEncoder};
use policy::{
    AgentGrants, ApprovalMatchKind, ApprovalRule, ApprovalRuleAction, EgressPacer, PaceConfig,
    ScopePolicy,
};
use protect::{AccessBundle, AgentVaultBroker, SecretVault};
use proxy::active::{ActiveAuditConfig, AuditRequest, run_active_audit};
use proxy::api_scan::{ApiScanOptions, run_api_scan};
use proxy::authz::{AuthzConfig, AuthzOriginal, AuthzSessions, check_authorization};
use proxy::discovery::{DiscoveryConfig, run_content_discovery};
use proxy::group_send::{GroupRequest, GroupSendMode, send_group};
use proxy::intruder::{
    AttackContext, AttackControl, GrepSettings, IntruderAttack, IntruderConfig, IntruderMode,
    ResourcePool, preview_intruder_attack, run_intruder_attack,
};
use proxy::payloads::{PayloadSet, PayloadSource};
use proxy::race::run_last_byte_race;
use proxy::replay::RedirectMode;
use proxy::scan_report::{ScanEnding, UntestedReason};
use proxy::wordlists::WordSource;
use proxy::{
    ForeignHost, ProxyConfig, RaceConfig, ReplayError, ReplayOptions, ReplayRequest,
    ReplayResponse, RewriteAction, RewriteMatcher, RewritePhase, RewriteRule,
    execute_auth_macro_with_headers, replay_with_options, retargeted_host,
    run_race_burst_with_config, start_proxy,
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
        sessions: None,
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
        sessions: None,
    };
    let run = run_intruder_attack(&attack, ctx, &AttackControl::default(), |_| {}).await;
    assert_eq!((run.total_sent, run.asked.count), (5, 8));
    Ok(())
}

/// The proxy's answer and History row for an upstream that sends `response` and closes.
async fn cut_response(
    name: &str,
    response: &'static [u8],
) -> Result<(String, TrafficRecord, WorkspaceStore), Box<dyn std::error::Error>> {
    let upstream = TcpListener::bind("127.0.0.1:0").await?;
    let addr = upstream.local_addr()?;
    tokio::spawn(async move {
        let Ok((mut socket, _)) = upstream.accept().await else {
            return;
        };
        let _ = socket.read(&mut [0; 4096]).await;
        let _ = socket.write_all(response).await;
    });
    let store = WorkspaceStore::open_in_memory()?;
    let dir = tempfile::tempdir()?;
    let running = start_proxy(
        ProxyConfig {
            listen_addr: "127.0.0.1:0".to_string(),
            record_bodies: true,
            max_body_bytes: 1024 * 1024,
        },
        loopback(addr),
        store.clone(),
        BlobStore::open(dir.path())?,
        EventBus::new(),
        name,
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
    let row = store.list_traffic(1)?.remove(0);
    running.shutdown().await;
    assert_eq!(row.state, TrafficState::Failed);
    assert!(
        row.state_reason.contains("upstream response body failed"),
        "{}",
        row.state_reason
    );
    Ok((answer, row, store))
}

#[tokio::test]
async fn a_body_cut_by_the_server_is_an_error_not_an_empty_answer() -> TestResult {
    let (answer, _, _) = cut_response(
        "cut-body",
        b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\nConnection: close\r\n\r\npartial",
    )
    .await?;
    // Passed on as it came: short of the length it named, so the browser sees it broke.
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
    assert!(answer.contains("content-length: 100\r\n"), "{answer}");
    assert!(answer.ends_with("\r\n\r\npartial"), "{answer}");
    Ok(())
}

#[tokio::test]
async fn a_cut_redirect_still_reaches_the_client_with_its_headers() -> TestResult {
    let (answer, row, _) = cut_response(
        "cut-redirect",
        b"HTTP/1.1 302 Found\r\nLocation: /next\r\nSet-Cookie: a=1\r\nETag: \"v1\"\r\nLast-Modified: x\r\nCache-Control: max-age=9\r\nContent-Length: 100\r\n\r\nx",
    )
    .await?;
    let head = answer.to_ascii_lowercase();
    assert!(head.starts_with("http/1.1 302"), "{answer}");
    assert!(head.contains("location: /next"), "{answer}");
    assert!(head.contains("set-cookie: a=1"), "{answer}");
    assert!(head.contains("content-length: 0"), "{answer}");
    assert!(head.contains("cache-control: no-store"), "{answer}");
    for gone in ["etag", "last-modified", "max-age"] {
        assert!(!head.contains(gone), "{answer}");
    }
    assert_eq!(row.status_code, 302);
    Ok(())
}

#[tokio::test]
async fn a_cut_script_is_an_error_that_search_counts_as_unread() -> TestResult {
    let (answer, _, store) = cut_response(
        "cut-script",
        b"HTTP/1.1 200 OK\r\nSet-Cookie: AWSALB=1\r\nCache-Control: max-age=31536000\r\nETag: \"v1\"\r\nContent-Length: 50000\r\n\r\nvar a = 1;",
    )
    .await?;
    let head = answer.to_ascii_lowercase();
    assert!(head.starts_with("http/1.1 200"), "{answer}");
    assert!(head.contains("set-cookie: awsalb=1"), "{answer}");
    assert!(head.contains("content-length: 50000"), "{answer}");
    for negate in [false, true] {
        let filter = TrafficQueryFilter {
            search: Some(TrafficSearch {
                term: "needle".to_string(),
                negate,
                ..TrafficSearch::default()
            }),
            ..TrafficQueryFilter::default()
        };
        let found = store.query_traffic(&filter, TrafficSort::default(), TrafficPage::default())?;
        assert_eq!((found.total, found.unread), (0, 1), "negate {negate}");
    }
    Ok(())
}

#[tokio::test]
async fn a_body_rule_reaches_compressed_and_non_utf8_request_bodies() -> TestResult {
    let (addr, mut wire) = request_bytes("tail").await?;
    let dir = tempfile::tempdir()?;
    let running = start_proxy(
        ProxyConfig {
            listen_addr: "127.0.0.1:0".to_string(),
            record_bodies: false,
            max_body_bytes: 1024 * 1024,
        },
        loopback(addr),
        WorkspaceStore::open_in_memory()?,
        BlobStore::open(dir.path())?,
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
    running.shutdown().await;
    Ok(())
}

const TRAVERSAL: &str = "/a/%2e%2e/admin";
/// A path `Url` would encode. The vault refuses traversal, so its test cannot use one.
const UNENCODED: &str = "/a/{x}?q='1'";

fn get(url: String, headers: &[(&str, &str)]) -> ReplayRequest {
    ReplayRequest {
        method: "GET".to_string(),
        url,
        headers: headers
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect(),
        body: Vec::new(),
    }
}

fn broker(addr: SocketAddr, secret: &str) -> Result<AgentVaultBroker, Box<dyn std::error::Error>> {
    let mut vault = SecretVault::generate_ephemeral();
    vault.put_secret(
        "e",
        "api",
        "key",
        secret,
        AccessBundle::for_http(
            vec![addr.ip().to_string(), addr.to_string()],
            vec!["GET".to_string()],
            vec!["/".to_string()],
        ),
    )?;
    Ok(AgentVaultBroker::new(vault))
}

#[tokio::test]
async fn a_vault_handle_in_a_header_leaves_the_typed_path_alone() -> TestResult {
    let (addr, mut lines) = request_lines().await?;
    let store = WorkspaceStore::open_in_memory()?;
    let broker = broker(addr, "s3cretvalue")?;
    let request = get(
        format!("http://{addr}{UNENCODED}"),
        &[("Authorization", "Bearer {{vault:e/api/key}}")],
    );
    let options = ReplayOptions {
        typed_target: true,
        vault_broker: Some(&broker),
        ..ReplayOptions::default()
    };
    let sent = replay_with_options(&request, &loopback(addr), &store, options).await?;
    assert_eq!(
        lines.recv().await,
        Some(format!("GET {UNENCODED} HTTP/1.1"))
    );
    let row = store.get_traffic_by_id(sent.traffic_id)?.ok_or("no row")?;
    assert_eq!(row.path, UNENCODED);
    Ok(())
}

#[tokio::test]
async fn races_and_groups_record_the_path_they_send() -> TestResult {
    let (addr, mut lines) = request_lines().await?;
    let store = WorkspaceStore::open_in_memory()?;
    let request = get(format!("http://{addr}{TRAVERSAL}"), &[]);
    let policy = loopback(addr);
    let race = run_last_byte_race(
        &[request.clone(), request.clone()],
        &policy,
        &store,
        &proxy::ReplayOptions::default(),
        std::time::Duration::from_secs(5),
    )
    .await?;
    assert!(race.outcomes[0].traffic_id.is_some(), "{race:?}");
    let group = send_group(
        &[GroupRequest {
            request,
            redirect: RedirectMode::Never,
            redirect_cookies: false,
        }],
        GroupSendMode::SingleConnection,
        &policy,
        &store,
        ReplayOptions::default(),
    )
    .await;
    assert_eq!(group[0].status_code(), Some(200), "{group:?}");
    for _ in 0..3 {
        assert_eq!(
            lines.recv().await,
            Some(format!("GET {TRAVERSAL} HTTP/1.1"))
        );
    }
    let rows = store.list_traffic(10)?;
    let paths: Vec<&str> = rows.iter().map(|r| r.path.as_str()).collect();
    assert_eq!(paths, [TRAVERSAL; 3]);
    Ok(())
}

#[test]
fn a_host_without_the_default_port_follows_a_target_that_names_it() {
    for (value, old, new, expected) in [
        (
            "prod.example",
            "https://prod.example:443",
            "https://staging.example",
            "staging.example",
        ),
        (
            "Prod.Example:80",
            "http://prod.example",
            "http://staging.example:80",
            "staging.example",
        ),
        (
            "a.test:8443",
            "https://a.test:8443",
            "https://b.test:8443",
            "b.test:8443",
        ),
    ] {
        assert_eq!(
            retargeted_host(value, old, new).as_deref(),
            Some(expected),
            "{value} {old}"
        );
    }
    assert_eq!(
        retargeted_host("evil.example", "https://prod.example", "https://b.test"),
        None
    );
}

#[tokio::test]
async fn a_host_header_never_writes_the_http2_path() -> TestResult {
    let (addr, mut lines) = request_lines().await?;
    let store = WorkspaceStore::open_in_memory()?;
    let request = get(
        format!("http://{addr}/real"),
        &[("Host", &format!("{addr}/admin?x="))],
    );
    let options = ReplayOptions {
        typed_target: true,
        http2: true,
        ..ReplayOptions::default()
    };
    let sent = replay_with_options(&request, &loopback(addr), &store, options).await;
    assert!(matches!(sent, Err(ReplayError::InvalidUrl(..))), "{sent:?}");
    // Cleartext HTTP/2 opens with its preface; no request follows it.
    while let Ok(line) = lines.try_recv() {
        assert_eq!(line, "PRI * HTTP/2.0");
    }
    Ok(())
}

#[tokio::test]
async fn only_the_operator_may_name_another_host() -> TestResult {
    let (addr, mut lines) = request_lines().await?;
    let store = WorkspaceStore::open_in_memory()?;
    let request = get(format!("http://{addr}/"), &[("Host", "internal.example")]);
    let automated =
        replay_with_options(&request, &loopback(addr), &store, ReplayOptions::default()).await;
    assert!(
        matches!(automated, Err(ReplayError::PolicyDenied(_))),
        "{automated:?}"
    );
    assert!(lines.try_recv().is_err(), "nothing reached the server");
    let operator = ReplayOptions {
        typed_target: true,
        ..ReplayOptions::default()
    };
    let sent = replay_with_options(&request, &loopback(addr), &store, operator).await?;
    assert_eq!(sent.status_code, 200);
    Ok(())
}

#[tokio::test]
async fn a_group_refuses_a_header_that_would_split_the_request() -> TestResult {
    let (addr, mut lines) = request_lines().await?;
    let store = WorkspaceStore::open_in_memory()?;
    let request = get(format!("http://{addr}/"), &[("X-A", "1\r\nX-Injected: 2")]);
    let out = send_group(
        &[GroupRequest {
            request,
            redirect: RedirectMode::Never,
            redirect_cookies: false,
        }],
        GroupSendMode::SingleConnection,
        &loopback(addr),
        &store,
        ReplayOptions::default(),
    )
    .await;
    assert_eq!(out[0].status_code(), None, "{out:?}");
    assert!(lines.try_recv().is_err(), "nothing reached the server");
    Ok(())
}

#[tokio::test]
async fn a_send_error_never_shows_a_filled_in_secret() -> TestResult {
    let (addr, _lines) = request_lines().await?;
    let store = WorkspaceStore::open_in_memory()?;
    let broker = broker(addr, "s3cretvalue\n")?;
    let request = get(
        format!("http://{addr}/a?k={{{{vault:e/api/key}}}}&z=1"),
        &[],
    );
    let out = send_group(
        &[GroupRequest {
            request,
            redirect: RedirectMode::Never,
            redirect_cookies: false,
        }],
        GroupSendMode::SingleConnection,
        &loopback(addr),
        &store,
        ReplayOptions {
            vault_broker: Some(&broker),
            ..ReplayOptions::default()
        },
    )
    .await;
    let shown = format!("{out:?}");
    assert!(shown.contains("control characters"), "{shown}");
    assert!(!shown.contains("s3cretvalue"), "{shown}");
    Ok(())
}

/// An agent's send is judged by what its secrets make of it, and the refusal shows none.
#[tokio::test]
async fn an_agents_send_is_judged_with_its_secrets_filled_in() -> TestResult {
    let (addr, mut lines) = request_lines().await?;
    let store = WorkspaceStore::open_in_memory()?;
    let policy =
        loopback(addr).with_agent_gate("send_http", Vec::new().into(), AgentGrants::default());
    for (secret, sent) in [("DELETE", false), ("GET", true)] {
        let broker = broker(addr, secret)?;
        let request = get(
            format!("http://{addr}/a?_method={{{{vault:e/api/key}}}}"),
            &[],
        );
        let options = ReplayOptions {
            vault_broker: Some(&broker),
            ..ReplayOptions::default()
        };
        let out = replay_with_options(&request, &policy, &store, options).await;
        if sent {
            out?;
            lines.try_recv()?;
        } else {
            let refusal = out.err().map(|e| e.to_string()).unwrap_or_default();
            assert!(refusal.contains("--allow-destroy"), "{refusal}");
            assert!(!refusal.contains(secret), "{refusal}");
            assert!(lines.try_recv().is_err(), "nothing reached the server");
        }
    }
    Ok(())
}

#[tokio::test]
async fn a_deny_rule_holds_for_the_url_a_secret_makes() -> TestResult {
    let (addr, mut lines) = request_lines().await?;
    let store = WorkspaceStore::open_in_memory()?;
    // As written, with a space, and as sent, with its dots resolved.
    for (denied, secret, sent) in [
        ("closed door", "closed door", false),
        ("shut", "../shut", false),
        ("shut", "open", true),
    ] {
        let rule = ApprovalRule {
            id: "r".to_string(),
            name: "r".to_string(),
            enabled: true,
            match_kind: ApprovalMatchKind::String,
            pattern: format!("http://{addr}/{denied}"),
            action: ApprovalRuleAction::Deny,
        };
        let policy =
            loopback(addr).with_agent_gate("send_http", vec![rule].into(), AgentGrants::default());
        let broker = broker(addr, secret)?;
        let request = get(format!("http://{addr}/{{{{vault:e/api/key}}}}"), &[]);
        let options = ReplayOptions {
            vault_broker: Some(&broker),
            ..ReplayOptions::default()
        };
        let out = replay_with_options(&request, &policy, &store, options).await;
        assert_eq!(out.is_ok(), sent, "{secret}: {out:?}");
        assert_eq!(lines.try_recv().is_ok(), sent, "{secret}");
    }
    Ok(())
}

/// Answers 200 and reports the `Host` of every request, one connection each or kept open.
async fn hosts() -> std::io::Result<(SocketAddr, mpsc::UnboundedReceiver<String>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let (tx, rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let tx = tx.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    match socket.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    }
                }
                let request = String::from_utf8_lossy(&buf).to_ascii_lowercase();
                let host = request
                    .lines()
                    .find_map(|l| l.strip_prefix("host: "))
                    .unwrap_or_default();
                let _ = tx.send(host.to_string());
                let _ = socket
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .await;
            });
        }
    });
    Ok((addr, rx))
}

/// Scope with the loopback server and, on its port, `also.example`.
fn two_hosts(addr: SocketAddr) -> ScopePolicy {
    ScopePolicy::new(
        vec![addr.to_string(), format!("also.example:{}", addr.port())],
        vec![],
        true,
    )
}

fn seen(rx: &mut mpsc::UnboundedReceiver<String>) -> Vec<String> {
    std::iter::from_fn(|| rx.try_recv().ok()).collect()
}

#[tokio::test]
async fn an_automated_send_names_another_host_only_when_scope_allows_it() -> TestResult {
    let (addr, mut wire) = hosts().await?;
    let store = WorkspaceStore::open_in_memory()?;
    let policy = two_hosts(addr);
    for (host, foreign_host, sent) in [
        ("also.example", ForeignHost::IfInScope, true),
        ("evil.example", ForeignHost::IfInScope, false),
        // The agent and MCP send with the default, which allows neither.
        ("also.example", ForeignHost::Refused, false),
        ("evil.example", ForeignHost::Typed, true),
    ] {
        let request = get(format!("http://{addr}/"), &[("Host", host)]);
        let options = ReplayOptions {
            foreign_host,
            ..ReplayOptions::default()
        };
        let outcome = replay_with_options(&request, &policy, &store, options).await;
        assert_eq!(
            outcome.is_ok(),
            sent,
            "{host} {foreign_host:?}: {outcome:?}"
        );
        let expected: &[&str] = if sent { &[host] } else { &[] };
        assert_eq!(seen(&mut wire), expected, "{host} {foreign_host:?}");
    }
    Ok(())
}

#[tokio::test]
async fn a_workflow_race_sends_the_host_a_person_typed() -> TestResult {
    let (addr, mut wire) = hosts().await?;
    let store = WorkspaceStore::open_in_memory()?;
    let request = get(format!("http://{addr}/"), &[("Host", "internal.example")]);
    let config = RaceConfig {
        foreign_host: ForeignHost::Typed,
        ..RaceConfig::default()
    };
    let report =
        run_race_burst_with_config(&request, 2, &config, &loopback(addr), &store, None, None)
            .await?;
    assert_eq!(report.attempts.len(), 2);
    assert_eq!(seen(&mut wire), ["internal.example"; 2]);
    Ok(())
}

#[tokio::test]
async fn a_scan_and_an_authz_test_name_the_host_they_refuse() -> TestResult {
    let (addr, mut wire) = hosts().await?;
    let store = WorkspaceStore::open_in_memory()?;
    let policy = two_hosts(addr);
    let pacer = fast();
    let ctx = AttackContext {
        policy: &policy,
        pacer: &pacer,
        store: &store,
        blobs: None,
        bus: None,
        sessions: None,
    };
    let control = AttackControl::default();
    let audit = |host: &str| AuditRequest {
        method: "GET".to_string(),
        url: format!("http://{addr}/?q=1"),
        headers: HeaderList::from_iter([("Host", host)]),
        body: Vec::new(),
    };
    let config = ActiveAuditConfig {
        max_requests: 4,
        ..ActiveAuditConfig::default()
    };
    let allowed = run_active_audit(&[audit("also.example")], &config, ctx, &control, |_| {}).await;
    assert_eq!(allowed.ending.error(), None);
    assert!(seen(&mut wire).iter().any(|h| h == "also.example"));
    let refused = run_active_audit(&[audit("evil.example")], &config, ctx, &control, |_| {}).await;
    assert_eq!(refused.ending, ScanEnding::Completed);
    assert_eq!(refused.items_done, 0);
    assert!(refused.untested.count(UntestedReason::NotSent) > 0);
    let why = refused.warning.ok_or("the scan says nothing")?;
    assert!(
        why.contains("Host header names a host outside scope"),
        "{why}"
    );
    assert!(seen(&mut wire).is_empty());

    let request = get(format!("http://{addr}/"), &[("Host", "evil.example")]);
    let result = check_authorization(
        AuthzOriginal {
            request: &request,
            status: 200,
            body: b"ok",
            traffic_id: None,
        },
        &[],
        None,
        &AuthzSessions::default(),
        &AuthzConfig::default(),
        ctx,
        &control,
        proxy::authz::AccountUse {
            caller: proxy::Caller::Operator,
            sign_in: proxy::SignInMode::May,
        },
    )
    .await?
    .ok_or("no result")?;
    let note = result.variants[0].note.clone().unwrap_or_default();
    assert!(note.contains("Host header"), "{note}");
    assert!(seen(&mut wire).is_empty());
    Ok(())
}

#[tokio::test]
async fn a_login_macro_names_another_host_only_when_scope_allows_it() -> TestResult {
    let (addr, mut wire) = hosts().await?;
    let store = WorkspaceStore::open_in_memory()?;
    let policy = two_hosts(addr);
    let login = AuthMacroRecord {
        id: "m".to_string(),
        name: "m".to_string(),
        login_method: "GET".to_string(),
        login_url: format!("http://{addr}/login"),
        login_body: String::new(),
        extract_kind: "regex".to_string(),
        extract_pattern: "(ok)".to_string(),
        inject_header: "X-Token".to_string(),
        inject_prefix: String::new(),
        enabled: true,
        updated_at_ms: 0,
    };
    for (host, sent) in [("also.example", true), ("evil.example", false)] {
        let headers = HeaderList::from_iter([("Host", host)]);
        let outcome =
            execute_auth_macro_with_headers(&login, &headers, &policy, &store, None, None).await;
        assert_eq!(!seen(&mut wire).is_empty(), sent, "{host}: {outcome:?}");
    }
    Ok(())
}

#[tokio::test]
async fn a_url_handle_is_recorded_as_it_was_sent() -> TestResult {
    let (addr, mut lines) = request_lines().await?;
    let store = WorkspaceStore::open_in_memory()?;
    let broker = broker(addr, "s3cretvalue")?;
    let request = get(
        format!("http://{addr}/a/{{x}}?k={{{{vault:e/api/key}}}}"),
        &[],
    );
    let options = ReplayOptions {
        typed_target: true,
        vault_broker: Some(&broker),
        ..ReplayOptions::default()
    };
    let sent = replay_with_options(&request, &loopback(addr), &store, options).await?;
    assert_eq!(
        lines.recv().await.as_deref(),
        Some("GET /a/%7Bx%7D?k=s3cretvalue HTTP/1.1")
    );
    let row = store.get_traffic_by_id(sent.traffic_id)?.ok_or("no row")?;
    assert_eq!(row.path, "/a/%7Bx%7D?k={{vault:e/api/key}}");
    Ok(())
}

fn fast() -> EgressPacer {
    EgressPacer::new(PaceConfig {
        requests_per_second: 10_000.0,
        burst: 10_000.0,
    })
}

#[tokio::test]
async fn a_port_in_the_host_header_is_judged_too() -> TestResult {
    let (addr, mut wire) = hosts().await?;
    let store = WorkspaceStore::open_in_memory()?;
    let policy = ScopePolicy::new(
        vec!["127.0.0.1".to_string(), "b.test".to_string()],
        vec!["b.test:8443".to_string(), "127.0.0.1:9200".to_string()],
        true,
    );
    let own = addr.to_string();
    for (host, foreign_host, sent) in [
        // Denied at the port it names, allowed at the one connected to.
        ("b.test:8443", ForeignHost::IfInScope, false),
        ("b.test:8444", ForeignHost::IfInScope, true),
        // The same name at another port is another host.
        ("127.0.0.1:9200", ForeignHost::IfInScope, false),
        ("127.0.0.1:9200", ForeignHost::Refused, false),
        ("127.0.0.1:9201", ForeignHost::Refused, false),
        ("127.0.0.1:9201", ForeignHost::IfInScope, true),
        // The port connected to, spelled out or left out.
        (own.as_str(), ForeignHost::Refused, true),
        ("127.0.0.1", ForeignHost::Refused, true),
    ] {
        let request = get(format!("http://{addr}/"), &[("Host", host)]);
        let options = ReplayOptions {
            foreign_host,
            ..ReplayOptions::default()
        };
        let outcome = replay_with_options(&request, &policy, &store, options).await;
        assert_eq!(
            outcome.is_ok(),
            sent,
            "{host} {foreign_host:?}: {outcome:?}"
        );
        let expected: &[&str] = if sent { &[host] } else { &[] };
        assert_eq!(seen(&mut wire), expected, "{host} {foreign_host:?}");
    }
    Ok(())
}

#[tokio::test]
async fn one_excluded_path_warns_and_does_not_fail_a_scan() -> TestResult {
    let (addr, mut wire) = hosts().await?;
    let store = WorkspaceStore::open_in_memory()?;
    let policy = ScopePolicy::new(vec![addr.to_string()], vec![], true)
        .with_deny_paths(vec!["/logout".to_string()]);
    let pacer = fast();
    let ctx = AttackContext {
        policy: &policy,
        pacer: &pacer,
        store: &store,
        blobs: None,
        bus: None,
        sessions: None,
    };
    let control = AttackControl::default();
    let requests = ["/logout", "/?q=1"].map(|path| AuditRequest {
        method: "GET".to_string(),
        url: format!("http://{addr}{path}"),
        headers: HeaderList::default(),
        body: Vec::new(),
    });
    let config = ActiveAuditConfig::default();
    let audit = run_active_audit(&requests, &config, ctx, &control, |_| {}).await;
    assert_eq!(audit.ending, ScanEnding::Completed);
    assert_eq!(audit.items_done, 1, "only the request that was sent");
    assert!(audit.untested.count(UntestedReason::NotSent) > 0);
    let why = audit.warning.ok_or("the audit says nothing")?;
    assert!(why.starts_with("1 request(s) were not sent"), "{why}");

    let options = ApiScanOptions {
        probe_cors: false,
        probe_graphql: false,
    };
    let api = run_api_scan(&requests, options, ctx, &control, |_| {}).await;
    assert_eq!(api.error, None);
    assert_eq!(api.not_sent, 1);
    let why = api.warning.ok_or("the API scan says nothing")?;
    assert!(why.starts_with("1 request(s) were not sent"), "{why}");

    let discovery = DiscoveryConfig {
        base_url: format!("http://{addr}/"),
        wordlist: WordSource::Words(vec!["logout".to_string()]),
        max_depth: 0,
        max_requests: 10,
        concurrency: 1,
        ..DiscoveryConfig::default()
    };
    let found = run_content_discovery(&discovery, ctx, &control, |_| {}).await;
    assert_eq!(found.error, None);
    let why = found.warning.ok_or("discovery says nothing")?;
    assert!(why.starts_with("1 request(s) were not sent"), "{why}");
    seen(&mut wire);
    Ok(())
}

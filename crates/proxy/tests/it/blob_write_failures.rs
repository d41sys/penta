//! Capture and replay say so when a body cannot be written to the blob store.

#![cfg(unix)]

use std::fs;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use domain::{BlobStore, EventBus, HeaderList, TrafficState, WorkspaceStore};
use policy::{EgressPacer, PaceConfig, ScopePolicy};
use proxy::active::{ActiveAuditConfig, AuditRequest, run_active_audit};
use proxy::api_scan::{ApiScanOptions, run_api_scan};
use proxy::authz::{AuthzConfig, AuthzIdentity, AuthzOriginal, AuthzSessions, check_authorization};
use proxy::desync::{DesyncOptions, run_desync_scan};
use proxy::discovery::{DiscoveryConfig, run_content_discovery};
use proxy::group_send::{GroupRequest, GroupSendMode, send_group};
use proxy::intruder::{AttackContext, AttackControl};
use proxy::jwt_attack::run_jwt_attack;
use proxy::param_miner::{ParamMinerConfig, run_param_miner};
use proxy::race::run_last_byte_race;
use proxy::replay::{RedirectMode, ReplayOptions, ReplayRequest, replay_request};
use proxy::wordlists::WordSource;
use proxy::{
    GrepSettings, IntruderAttack, IntruderConfig, IntruderMode, ProxyConfig, ResourcePool,
    run_intruder_attack, run_race_burst, start_proxy,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

type TestResult = Result<(), Box<dyn std::error::Error>>;

async fn server() -> std::io::Result<SocketAddr> {
    Ok(counting_server().await?.0)
}

/// Answers every request with `200 hello` and counts them.
async fn counting_server() -> std::io::Result<(SocketAddr, Arc<AtomicUsize>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&hits);
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let counter = Arc::clone(&counter);
            tokio::spawn(async move {
                let mut request = Vec::new();
                let mut buf = [0_u8; 4096];
                while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                    match socket.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => request.extend_from_slice(&buf[..n]),
                    }
                }
                counter.fetch_add(1, Ordering::SeqCst);
                let _ = socket
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello",
                    )
                    .await;
            });
        }
    });
    Ok((addr, hits))
}

/// A folder whose blob directory refuses writes until it is removed.
struct ReadOnlyBlobs(tempfile::TempDir);

impl Drop for ReadOnlyBlobs {
    fn drop(&mut self) {
        let blobs = self.0.path().join("blobs");
        let _ = fs::set_permissions(blobs, fs::Permissions::from_mode(0o700));
    }
}

/// A store whose blob directory refuses writes.
fn read_only_workspace(
    tag: &str,
) -> Result<(ReadOnlyBlobs, WorkspaceStore, BlobStore), Box<dyn std::error::Error>> {
    let dir = tempfile::Builder::new().prefix(tag).tempdir()?;
    let store = WorkspaceStore::open(dir.path().join("workspace.sqlite"))?;
    let blobs = BlobStore::open(dir.path().join("blobs"))?;
    fs::set_permissions(dir.path().join("blobs"), fs::Permissions::from_mode(0o500))?;
    Ok((ReadOnlyBlobs(dir), store, blobs))
}

fn get(addr: SocketAddr, path: &str) -> ReplayRequest {
    ReplayRequest {
        method: "GET".to_string(),
        url: format!("http://{addr}{path}"),
        headers: HeaderList::new(),
        body: Vec::new(),
    }
}

fn audit_get(addr: SocketAddr, path: &str) -> AuditRequest {
    AuditRequest {
        method: "GET".to_string(),
        url: format!("http://{addr}{path}"),
        headers: HeaderList::new(),
        body: Vec::new(),
    }
}

/// A server, a workspace that cannot store bodies, and what a scan engine needs.
struct Lab {
    addr: SocketAddr,
    hits: Arc<AtomicUsize>,
    dir: ReadOnlyBlobs,
    store: WorkspaceStore,
    blobs: BlobStore,
    policy: ScopePolicy,
    pacer: EgressPacer,
}

impl Lab {
    async fn start(tag: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let (addr, hits) = counting_server().await?;
        let (dir, store, blobs) = read_only_workspace(tag)?;
        Ok(Self {
            addr,
            hits,
            dir,
            store,
            blobs,
            policy: ScopePolicy::new(vec![addr.to_string()], vec![], true),
            pacer: EgressPacer::new(PaceConfig {
                requests_per_second: 10_000.0,
                burst: 10_000.0,
            }),
        })
    }

    fn ctx(&self) -> AttackContext<'_> {
        AttackContext {
            policy: &self.policy,
            pacer: &self.pacer,
            store: &self.store,
            blobs: Some(&self.blobs),
            bus: None,
            sessions: None,
        }
    }

    fn hits(&self) -> usize {
        self.hits.load(Ordering::SeqCst)
    }

    /// Every request that reached the server has a history row saying why it is incomplete.
    fn assert_rows_marked(&self) -> TestResult {
        let rows = self.store.list_traffic(1_000)?;
        assert_eq!(rows.len(), self.hits(), "one row per sent request");
        for row in rows {
            assert_eq!(row.state, TrafficState::Failed);
            assert!(
                row.state_reason.contains("response body not stored"),
                "{}",
                row.state_reason
            );
        }
        Ok(())
    }
}

const UNSTORED: &str = "response body not stored";

#[tokio::test]
async fn replay_keeps_a_failed_row_for_a_body_it_cannot_store() -> TestResult {
    let lab = Lab::start("replay").await?;
    let request = get(lab.addr, "/");
    let result = replay_request(&request, &lab.policy, &lab.store, Some(&lab.blobs), None).await;
    let err = result
        .err()
        .ok_or("the replay succeeded without its body")?
        .to_string();
    assert!(err.contains("was sent") && err.contains(UNSTORED), "{err}");
    assert_eq!(lab.hits(), 1);
    lab.assert_rows_marked()?;
    Ok(())
}

#[tokio::test]
async fn replay_says_a_request_was_sent_when_history_refuses_the_row() -> TestResult {
    let lab = Lab::start("norow").await?;
    let reader = WorkspaceStore::open_read_only(lab.dir.0.path().join("workspace.sqlite"))?;
    let result = replay_request(&get(lab.addr, "/"), &lab.policy, &reader, None, None).await;
    let err = result.err().ok_or("the replay succeeded")?.to_string();
    assert!(err.contains("was sent"), "{err}");
    assert_eq!(lab.hits(), 1);
    Ok(())
}

#[tokio::test]
async fn last_byte_race_reports_bodies_it_cannot_store() -> TestResult {
    let lab = Lab::start("lastbyte").await?;
    let report = run_last_byte_race(
        &[get(lab.addr, "/a"), get(lab.addr, "/b")],
        &lab.policy,
        &lab.store,
        &proxy::ReplayOptions {
            blobs: Some(&lab.blobs),
            ..proxy::ReplayOptions::default()
        },
        Duration::from_secs(5),
    )
    .await?;
    for outcome in &report.outcomes {
        assert_eq!(outcome.status_code, Some(200));
        assert!(outcome.traffic_id.is_some(), "{outcome:?}");
        assert!(
            outcome
                .error
                .as_deref()
                .is_some_and(|e| e.contains(UNSTORED)),
            "{outcome:?}"
        );
    }
    lab.assert_rows_marked()?;
    Ok(())
}

#[tokio::test]
async fn group_sends_report_bodies_they_cannot_store() -> TestResult {
    for mode in [GroupSendMode::Parallel, GroupSendMode::SingleConnection] {
        let lab = Lab::start(&format!("group-{mode:?}")).await?;
        let group = [get(lab.addr, "/a"), get(lab.addr, "/b")].map(|request| GroupRequest {
            request,
            redirect: RedirectMode::Never,
            redirect_cookies: true,
        });
        let options = ReplayOptions {
            blobs: Some(&lab.blobs),
            ..ReplayOptions::default()
        };
        let outcomes = send_group(&group, mode, &lab.policy, &lab.store, options).await;
        // The single connection closes after the first answer, so only that one is sent.
        let first = format!("{:?}", outcomes.first());
        assert!(first.contains(UNSTORED), "{mode:?}: {first}");
        assert!(outcomes.iter().all(|o| o.error.is_some()), "{outcomes:?}");
        lab.assert_rows_marked()?;
    }
    Ok(())
}

#[tokio::test]
async fn race_burst_reports_bodies_it_cannot_store() -> TestResult {
    let lab = Lab::start("burst").await?;
    let report = run_race_burst(
        &get(lab.addr, "/"),
        3,
        &lab.policy,
        &lab.store,
        Some(&lab.blobs),
        None,
    )
    .await?;
    assert_eq!(report.error_count, 3);
    for attempt in &report.attempts {
        assert_eq!(attempt.status_code, 200, "{attempt:?}");
        assert!(attempt.traffic_id > 0, "{attempt:?}");
    }
    lab.assert_rows_marked()?;
    Ok(())
}

#[tokio::test]
async fn api_scan_stops_and_says_history_failed() -> TestResult {
    let lab = Lab::start("apiscan").await?;
    let report = run_api_scan(
        &[audit_get(lab.addr, "/a"), audit_get(lab.addr, "/b")],
        ApiScanOptions::default(),
        lab.ctx(),
        &AttackControl::default(),
        |_| {},
    )
    .await;
    assert_eq!(report.not_sent, 0, "{report:?}");
    assert!(format!("{report:?}").contains(UNSTORED), "{report:?}");
    assert_eq!(lab.hits(), 1);
    lab.assert_rows_marked()?;
    Ok(())
}

#[tokio::test]
async fn active_audit_stops_and_says_history_failed() -> TestResult {
    let lab = Lab::start("active").await?;
    let report = run_active_audit(
        &[audit_get(lab.addr, "/?q=1"), audit_get(lab.addr, "/?r=2")],
        &ActiveAuditConfig::default(),
        lab.ctx(),
        &AttackControl::default(),
        |_| {},
    )
    .await;
    assert!(
        report.ending.error().is_some_and(|e| e.contains(UNSTORED)),
        "{report:?}"
    );
    assert_eq!(lab.hits(), 1);
    lab.assert_rows_marked()?;
    Ok(())
}

#[tokio::test]
async fn parameter_mining_and_jwt_attack_say_history_failed() -> TestResult {
    let lab = Lab::start("params").await?;
    let report = run_param_miner(
        &[audit_get(lab.addr, "/a"), audit_get(lab.addr, "/b")],
        &ParamMinerConfig::default(),
        lab.ctx(),
        &AttackControl::default(),
        |_| {},
    )
    .await;
    assert!(
        report.ending.error().is_some_and(|e| e.contains(UNSTORED)),
        "{report:?}"
    );
    assert_eq!(lab.hits(), 1);

    let token = "eyJhbGciOiJIUzI1NiJ9.eyJhIjoxfQ.c2ln";
    let mut request = audit_get(lab.addr, "/jwt");
    request
        .headers
        .push("Authorization", format!("Bearer {token}"));
    let report = run_jwt_attack(&request, token, &[], lab.ctx(), &AttackControl::default()).await;
    assert!(
        report
            .error
            .as_deref()
            .is_some_and(|e| e.contains(UNSTORED)),
        "{report:?}"
    );
    lab.assert_rows_marked()?;
    Ok(())
}

#[tokio::test]
async fn content_discovery_stops_and_says_history_failed() -> TestResult {
    let lab = Lab::start("discovery").await?;
    let report = run_content_discovery(
        &DiscoveryConfig {
            base_url: format!("http://{}/", lab.addr),
            wordlist: WordSource::Words(vec!["admin".into(), "login".into()]),
            max_depth: 1,
            max_requests: 20,
            concurrency: 1,
            ..DiscoveryConfig::default()
        },
        lab.ctx(),
        &AttackControl::default(),
        |_| {},
    )
    .await;
    assert!(
        report
            .error
            .as_deref()
            .is_some_and(|e| e.contains(UNSTORED)),
        "{report:?}"
    );
    assert_eq!(lab.hits(), 1);
    lab.assert_rows_marked()?;
    Ok(())
}

#[tokio::test]
async fn desync_scan_stops_and_says_history_failed() -> TestResult {
    let lab = Lab::start("desync").await?;
    let report = run_desync_scan(
        &[get(lab.addr, "/a"), get(lab.addr, "/b")],
        DesyncOptions {
            timeout_ms: 1_000,
            ..DesyncOptions::default()
        },
        lab.ctx(),
        &AttackControl::default(),
        |_| {},
    )
    .await;
    assert!(format!("{report:?}").contains(UNSTORED), "{report:?}");
    assert_eq!(report.skipped, 0, "{report:?}");
    assert_eq!(lab.hits(), 1);
    lab.assert_rows_marked()?;
    Ok(())
}

#[tokio::test]
async fn authorization_check_says_history_failed() -> TestResult {
    let lab = Lab::start("authz").await?;
    let request = get(lab.addr, "/");
    let result = check_authorization(
        AuthzOriginal {
            request: &request,
            status: 200,
            body: b"hello",
            traffic_id: None,
        },
        &[AuthzIdentity {
            name: "bob".into(),
            headers: [("Cookie".to_string(), "sid=bob".to_string())].into(),
        }],
        None,
        &AuthzSessions::default(),
        &AuthzConfig::default(),
        lab.ctx(),
        &AttackControl::default(),
        proxy::authz::AccountUse {
            caller: proxy::Caller::Operator,
            sign_in: proxy::SignInMode::May,
        },
    )
    .await;
    assert!(format!("{result:?}").contains(UNSTORED), "{result:?}");
    assert_eq!(lab.hits(), 1);
    lab.assert_rows_marked()?;
    Ok(())
}

#[tokio::test]
async fn intruder_does_not_resend_what_it_could_not_record() -> TestResult {
    let lab = Lab::start("intruder").await?;
    let attack = IntruderAttack {
        request: IntruderConfig {
            method: "GET".to_string(),
            url_template: format!("http://{}/u/§n§", lab.addr),
            headers: HeaderList::new(),
            body_template: String::new(),
            mode: IntruderMode::Sniper,
            payload_lists: vec![vec!["a".to_string(), "b".to_string()]],
            max_requests: 10,
        },
        payload_sets: Vec::new(),
        grep: GrepSettings::default(),
        pool: ResourcePool {
            retries: 2,
            ..ResourcePool::default()
        },
        send_baseline: false,
    };
    let result = run_intruder_attack(&attack, lab.ctx(), &AttackControl::default(), |_| {}).await;
    assert_eq!(lab.hits(), 2, "no retry of a sent request");
    for row in &result.rows {
        assert_eq!(row.status_code, Some(200), "{row:?}");
        assert!(row.traffic_id.is_some(), "{row:?}");
        assert!(
            row.error.as_deref().is_some_and(|e| e.contains(UNSTORED)),
            "{row:?}"
        );
    }
    lab.assert_rows_marked()?;
    Ok(())
}

#[tokio::test]
async fn capture_marks_an_exchange_whose_bodies_it_cannot_store() -> TestResult {
    let addr = server().await?;
    let (_dir, store, blobs) = read_only_workspace("capture")?;
    let proxy = start_proxy(
        ProxyConfig {
            listen_addr: "127.0.0.1:0".to_string(),
            ..ProxyConfig::default()
        },
        ScopePolicy::new(vec![addr.to_string()], vec![], true),
        store.clone(),
        blobs,
        EventBus::new(),
        "blobfail",
    )
    .await?;
    let mut client = TcpStream::connect(proxy.addr).await?;
    client
        .write_all(
            format!("GET http://{addr}/ HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )
        .await?;
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), client.read_to_end(&mut response)).await??;
    // The client still gets its response.
    assert!(response.ends_with(b"hello"));
    let row = store.list_traffic(10)?.pop().ok_or("no history row")?;
    assert_eq!(row.state, TrafficState::Failed);
    assert_eq!(row.status_code, 200);
    assert!(row.request_blob_hash.is_none() && row.response_blob_hash.is_none());
    assert!(
        row.state_reason.contains("response body not stored"),
        "{}",
        row.state_reason
    );
    proxy.shutdown().await;
    Ok(())
}

/// Over the blob store's former 16 MiB default, under what the proxy accepts.
const BIG: usize = 17 * 1024 * 1024;

/// Answers `/big.bin` with `size` bytes and everything else with `404`.
async fn file_server(size: usize) -> std::io::Result<SocketAddr> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut request = Vec::new();
                let mut buf = [0_u8; 4096];
                while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                    match socket.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => request.extend_from_slice(&buf[..n]),
                    }
                }
                let (status, body) = if request.starts_with(b"GET /big.bin ") {
                    ("200 OK", vec![b'a'; size])
                } else {
                    ("404 Not Found", b"none".to_vec())
                };
                let head = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                if socket.write_all(head.as_bytes()).await.is_ok() {
                    let _ = socket.write_all(&body).await;
                }
            });
        }
    });
    Ok(addr)
}

/// A writable workspace beside a [`file_server`] serving `size` bytes.
async fn file_lab(tag: &str, size: usize) -> Result<Lab, Box<dyn std::error::Error>> {
    let (dir, store, blobs) = read_only_workspace(tag)?;
    fs::set_permissions(
        dir.0.path().join("blobs"),
        fs::Permissions::from_mode(0o700),
    )?;
    let addr = file_server(size).await?;
    Ok(Lab {
        addr,
        hits: Arc::new(AtomicUsize::new(0)),
        dir,
        store,
        blobs,
        policy: ScopePolicy::new(vec![addr.to_string()], vec![], true),
        pacer: EgressPacer::new(PaceConfig {
            requests_per_second: 10_000.0,
            burst: 10_000.0,
        }),
    })
}

#[tokio::test]
async fn replay_stores_a_response_over_16_mib() -> TestResult {
    let lab = file_lab("bigreplay", BIG).await?;
    let request = get(lab.addr, "/big.bin");
    let response =
        replay_request(&request, &lab.policy, &lab.store, Some(&lab.blobs), None).await?;
    assert_eq!(response.body.len(), BIG);
    let row = lab.store.list_traffic(1)?.pop().ok_or("no history row")?;
    let hash = row.response_blob_hash.ok_or("body not stored")?;
    assert_eq!(lab.blobs.get(&hash)?.len(), BIG);
    Ok(())
}

#[tokio::test]
async fn replay_keeps_a_response_too_large_to_store() -> TestResult {
    let mut lab = file_lab("overreplay", 64).await?;
    lab.blobs = lab.blobs.clone().with_max_bytes(16);
    let request = get(lab.addr, "/big.bin");
    let response =
        replay_request(&request, &lab.policy, &lab.store, Some(&lab.blobs), None).await?;
    assert_eq!(response.body.len(), 64);
    let row = lab.store.list_traffic(1)?.pop().ok_or("no history row")?;
    assert_eq!(row.state, TrafficState::Complete);
    assert!(row.response_blob_hash.is_none());
    assert!(row.state_reason.contains(UNSTORED), "{}", row.state_reason);
    Ok(())
}

/// Discovers `big.bin`, then `later`, with `lab`'s blob store.
async fn discover(lab: &Lab) -> proxy::discovery::DiscoveryReport {
    run_content_discovery(
        &DiscoveryConfig {
            base_url: format!("http://{}/", lab.addr),
            wordlist: WordSource::Words(vec!["big.bin".into(), "later".into()]),
            max_depth: 0,
            max_requests: 20,
            concurrency: 1,
            ..DiscoveryConfig::default()
        },
        lab.ctx(),
        &AttackControl::default(),
        |_| {},
    )
    .await
}

#[tokio::test]
async fn content_discovery_goes_on_past_a_file_over_16_mib() -> TestResult {
    let lab = file_lab("bigdiscovery", BIG).await?;
    let report = discover(&lab).await;
    assert_eq!(report.error, None);
    assert_eq!(report.requests_sent, 4, "{report:?}");
    let found = report.found.first().ok_or("big.bin not found")?;
    let row = lab
        .store
        .get_traffic_by_id(found.traffic_id)?
        .ok_or("no history row")?;
    let hash = row.response_blob_hash.ok_or("body not stored")?;
    assert_eq!(lab.blobs.get(&hash)?.len(), BIG);
    Ok(())
}

#[tokio::test]
async fn content_discovery_goes_on_past_a_file_too_large_to_store() -> TestResult {
    let mut lab = file_lab("overdiscovery", 64).await?;
    lab.blobs = lab.blobs.clone().with_max_bytes(16);
    let report = discover(&lab).await;
    assert_eq!(report.error, None);
    assert_eq!(report.requests_sent, 4, "{report:?}");
    assert_eq!(report.found.len(), 1);
    Ok(())
}

#[tokio::test]
async fn capture_keeps_the_start_of_a_body_over_its_limit_and_says_it_is_cut() -> TestResult {
    let lab = file_lab("overcapture", 64).await?;
    let proxy = start_proxy(
        ProxyConfig {
            listen_addr: "127.0.0.1:0".to_string(),
            max_body_bytes: 16,
            ..ProxyConfig::default()
        },
        lab.policy.clone(),
        lab.store.clone(),
        lab.blobs.clone(),
        EventBus::new(),
        "overcap",
    )
    .await?;
    let addr = lab.addr;
    let mut client = TcpStream::connect(proxy.addr).await?;
    client
        .write_all(
            format!(
                "GET http://{addr}/big.bin HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .await?;
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), client.read_to_end(&mut response)).await??;
    assert!(response.ends_with(&[b'a'; 64]));
    let row = lab.store.list_traffic(10)?.pop().ok_or("no history row")?;
    assert_eq!(row.state, TrafficState::Complete);
    let kept = row.response_blob_hash.ok_or("no part kept")?;
    assert_eq!(lab.blobs.get(&kept)?, [b'a'; 16]);
    assert!(
        row.state_reason.contains(domain::CAPTURE_CUT_REASON),
        "{}",
        row.state_reason
    );
    proxy.shutdown().await;
    Ok(())
}

/// Make every `change` to the History table fail as a full disk does, from a second connection.
fn fill_the_disk(dir: &std::path::Path, change: &str) -> Result<(), rusqlite::Error> {
    rusqlite::Connection::open(dir.join("workspace.sqlite"))?.execute_batch(&format!(
        "CREATE TRIGGER disk_full BEFORE {change} ON traffic_exchanges
         BEGIN SELECT RAISE(ABORT, 'database or disk is full'); END;"
    ))
}

fn free_the_disk(dir: &std::path::Path) -> Result<(), rusqlite::Error> {
    rusqlite::Connection::open(dir.join("workspace.sqlite"))?
        .execute_batch("DROP TRIGGER disk_full")
}

async fn fetch(proxy: SocketAddr, addr: SocketAddr) -> Result<String, Box<dyn std::error::Error>> {
    let mut client = TcpStream::connect(proxy).await?;
    client
        .write_all(
            format!("GET http://{addr}/ HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )
        .await?;
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), client.read_to_end(&mut response)).await??;
    Ok(String::from_utf8_lossy(&response).into_owned())
}

#[tokio::test]
async fn the_proxy_sends_nothing_it_cannot_record_and_resumes_by_itself() -> TestResult {
    let (addr, served) = counting_server().await?;
    let dir = std::env::temp_dir().join(format!("penta-proxyfail-full-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir)?;
    let store = WorkspaceStore::open(dir.join("workspace.sqlite"))?;
    let proxy = start_proxy(
        ProxyConfig {
            listen_addr: "127.0.0.1:0".to_string(),
            ..ProxyConfig::default()
        },
        ScopePolicy::new(vec![addr.to_string()], vec![], true),
        store.clone(),
        BlobStore::open(dir.join("blobs"))?,
        EventBus::new(),
        "full",
    )
    .await?;

    fill_the_disk(&dir, "INSERT")?;
    let refused = fetch(proxy.addr, addr).await?;
    assert!(refused.starts_with("HTTP/1.1 503"), "{refused}");
    assert!(refused.contains("cannot record"), "{refused}");
    assert_eq!(served.load(Ordering::SeqCst), 0);
    let status = store.recording_status();
    assert_eq!((status.refused, status.lost), (1, 0));
    assert!(status.fault.is_some_and(|why| why.contains("disk is full")));

    free_the_disk(&dir)?;
    assert!(fetch(proxy.addr, addr).await?.starts_with("HTTP/1.1 200"));
    assert_eq!(store.recording_status().fault, None);

    // Full only once the request is out: the answer is delivered and counted as lost.
    fill_the_disk(&dir, "UPDATE")?;
    assert!(fetch(proxy.addr, addr).await?.starts_with("HTTP/1.1 200"));
    assert_eq!(store.recording_status().lost, 1);

    proxy.shutdown().await;
    fs::remove_dir_all(&dir)?;
    Ok(())
}

/// The row of a response that takes seconds is written while it arrives and again at its end.
#[tokio::test]
async fn a_slow_response_that_cannot_be_recorded_is_one_loss() -> TestResult {
    let origin = TcpListener::bind("127.0.0.1:0").await?;
    let addr = origin.local_addr()?;
    tokio::spawn(async move {
        let (mut socket, _) = origin.accept().await?;
        let _ = socket.read(&mut [0_u8; 4096]).await?;
        socket
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\nfirst")
            .await?;
        tokio::time::sleep(Duration::from_secs(3)).await;
        socket.write_all(b", last").await
    });
    let (dir, store, blobs) = read_only_workspace("slow-loss")?;
    let proxy = start_proxy(
        ProxyConfig {
            listen_addr: "127.0.0.1:0".to_string(),
            ..ProxyConfig::default()
        },
        ScopePolicy::new(vec![addr.to_string()], vec![], true),
        store.clone(),
        blobs,
        EventBus::new(),
        "slowloss",
    )
    .await?;
    fill_the_disk(dir.0.path(), "UPDATE")?;
    let answer = fetch(proxy.addr, addr).await?;
    assert!(answer.ends_with("first, last"), "{answer}");
    let status = store.recording_status();
    assert_eq!((status.lost, status.lost_bodies), (1, 1));
    proxy.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn a_request_whose_body_cannot_be_stored_is_not_sent() -> TestResult {
    let (addr, served) = counting_server().await?;
    let (_dir, store, blobs) = read_only_workspace("refuse-body")?;
    let proxy = start_proxy(
        ProxyConfig {
            listen_addr: "127.0.0.1:0".to_string(),
            ..ProxyConfig::default()
        },
        ScopePolicy::new(vec![addr.to_string()], vec![], true),
        store.clone(),
        blobs,
        EventBus::new(),
        "refusebody",
    )
    .await?;
    let mut client = TcpStream::connect(proxy.addr).await?;
    client
        .write_all(
            format!("POST http://{addr}/ HTTP/1.1\r\nHost: {addr}\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbody")
                .as_bytes(),
        )
        .await?;
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), client.read_to_end(&mut response)).await??;
    let response = String::from_utf8_lossy(&response);
    assert!(response.starts_with("HTTP/1.1 503"), "{response}");
    assert_eq!(served.load(Ordering::SeqCst), 0);
    let status = store.recording_status();
    assert_eq!((status.refused, status.lost_bodies), (1, 0));
    proxy.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn a_websocket_upgrade_that_cannot_be_recorded_is_not_sent() -> TestResult {
    let (addr, served) = counting_server().await?;
    let dir = std::env::temp_dir().join(format!("penta-proxyfail-ws-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir)?;
    let store = WorkspaceStore::open(dir.join("workspace.sqlite"))?;
    let proxy = start_proxy(
        ProxyConfig {
            listen_addr: "127.0.0.1:0".to_string(),
            ..ProxyConfig::default()
        },
        ScopePolicy::new(vec![addr.to_string()], vec![], true),
        store.clone(),
        BlobStore::open(dir.join("blobs"))?,
        EventBus::new(),
        "wsfull",
    )
    .await?;
    fill_the_disk(&dir, "INSERT")?;
    let mut client = TcpStream::connect(proxy.addr).await?;
    client
        .write_all(
            format!("GET http://{addr}/ws HTTP/1.1\r\nHost: {addr}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n")
                .as_bytes(),
        )
        .await?;
    let mut response = [0_u8; 32];
    tokio::time::timeout(Duration::from_secs(5), client.read_exact(&mut response)).await??;
    assert!(response.starts_with(b"HTTP/1.1 503"));
    assert_eq!(served.load(Ordering::SeqCst), 0);
    proxy.shutdown().await;
    fs::remove_dir_all(&dir)?;
    Ok(())
}

#[test]
fn a_websocket_payload_that_cannot_be_stored_is_counted() -> TestResult {
    let (_dir, store, blobs) = read_only_workspace("ws-payload")?;
    proxy::record_ws_frame(
        &store,
        &blobs,
        &EventBus::new(),
        proxy::WsFrameOwner {
            connection_id: None,
            traffic_id: None,
        },
        proxy::WsDirection::ClientToServer,
        1,
        b"hello",
        None,
        false,
    );
    assert_eq!(store.recording_status().lost_bodies, 1);
    Ok(())
}

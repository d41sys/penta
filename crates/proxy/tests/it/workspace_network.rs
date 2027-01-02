//! What a workspace says about reaching its targets: the address a name is sent to, the TLS
//! versions offered and how long a target may take. `app.penta.test` resolves nowhere, so
//! whatever arrives for it came by the override.

use std::error::Error;
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use domain::store::{TrafficPage, TrafficQueryFilter, TrafficSort};
use domain::{
    BlobStore, CUT_BODY_REASON, EventBus, EventKind, HeaderList, TrafficState, WorkspaceStore,
};
use policy::{ActionRisk, EgressPacer, NoiseProfile, PinnedResolver, ScopePolicy};
use proxy::abuse_control::{AceConfig, AceScenarioKind};
use proxy::active::{ActiveAuditConfig, AuditRequest, CheckId, run_active_audit};
use proxy::api_scan::{ApiScanOptions, requests_from_spec, run_api_scan};
use proxy::desync::{DesyncOptions, run_desync_scan};
use proxy::group_send::{GroupRequest, GroupSendMode, send_group};
use proxy::intruder::{
    AttackContext, AttackControl, GrepSettings, IntruderAttack, IntruderConfig, IntruderMode,
    ResourcePool, run_intruder_attack, run_intruder_batch,
};
use proxy::payloads::{PayloadSet, PayloadSource, RecursiveGrep};
use proxy::race::run_last_byte_race;
use proxy::replay::{
    ConnectionSlot, Cut, RedirectMode, ReplayInput, ReplayOptions, ReplayRequest,
    replay_following_redirects, replay_with_options,
};
use proxy::scan_report::UntestedReason;
use proxy::{
    CrawlConfig, CrawlOptions, HostOverrideSetting, InterceptPhase, ListenerSettings, ProxyConfig,
    ProxyStartOptions, SecretChanges, TargetTimeouts, TlsVersions, Upstream, UpstreamKind,
    UpstreamRuleSetting, WsRepeaterRecorder, WsRepeaterTarget, WsReplayRequest,
};
use rustls::ProtocolVersion;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::in_folder::ProxyInFolder;
use crate::mitm_client::{H1, listener, origin, read_request};

type TestResult = Result<(), Box<dyn Error>>;
type Log = Arc<Mutex<Vec<String>>>;

const NAME: &str = "app.penta.test";
const OK: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
/// Above the limit of 1 s the tests set, and below every sender's own.
const SOON: Duration = Duration::from_secs(5);

fn scope() -> ScopePolicy {
    let hosts = [NAME, "127.0.0.1", "::1", "localhost"];
    ScopePolicy::new(hosts.map(str::to_string).to_vec(), vec![], true).for_operator()
}

fn overridden(to: &str) -> ListenerSettings {
    ListenerSettings {
        host_overrides: vec![HostOverrideSetting {
            id: "host-1".to_string(),
            enabled: true,
            host: "*.penta.test".to_string(),
            address: to.to_string(),
        }],
        ..ListenerSettings::default()
    }
}

fn saved(
    settings: &ListenerSettings,
) -> Result<(WorkspaceStore, Upstream), Box<dyn std::error::Error>> {
    let store = WorkspaceStore::open_in_memory()?;
    let upstream = settings.save(&store, SecretChanges::default())?;
    Ok((store, upstream))
}

fn get(url: String) -> ReplayRequest {
    ReplayRequest {
        method: "GET".to_string(),
        url,
        headers: HeaderList::new(),
        body: Vec::new(),
    }
}

fn logged(log: &Log) -> Vec<String> {
    log.lock().map(|l| l.clone()).unwrap_or_default()
}

async fn head(sock: &mut TcpStream) -> std::io::Result<String> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(sock.read_u8().await?);
    }
    Ok(String::from_utf8_lossy(&head).into_owned())
}

/// A plain HTTP server on `at` that logs each request head and answers `answer`, or accepts a
/// WebSocket, and then stays silent with the connection open.
async fn plain_at(at: &str, answer: &'static [u8]) -> std::io::Result<(SocketAddr, Log)> {
    let listener = TcpListener::bind(at).await?;
    let addr = listener.local_addr()?;
    let log: Log = Arc::default();
    let seen = Arc::clone(&log);
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let seen = Arc::clone(&seen);
            tokio::spawn(async move {
                while let Ok(head) = head(&mut sock).await {
                    let key = head.lines().find_map(|l| {
                        let (name, value) = l.split_once(':')?;
                        name.eq_ignore_ascii_case("sec-websocket-key")
                            .then(|| value.trim().to_string())
                    });
                    if let Ok(mut seen) = seen.lock() {
                        seen.push(head);
                    }
                    let sent = match key {
                        Some(key) => {
                            let accept = proxy::compute_ws_accept_key(&key);
                            let accepted = format!(
                                "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\n\
                                 Upgrade: websocket\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
                            );
                            sock.write_all(accepted.as_bytes()).await
                        }
                        None => sock.write_all(answer).await,
                    };
                    if sent.is_err() {
                        break;
                    }
                }
            });
        }
    });
    Ok((addr, log))
}

async fn plain(answer: &'static [u8]) -> std::io::Result<(SocketAddr, Log)> {
    plain_at("127.0.0.1:0", answer).await
}

async fn proxy_with(
    store: &WorkspaceStore,
    policy: ScopePolicy,
    options: ProxyStartOptions,
) -> Result<ProxyInFolder, Box<dyn Error>> {
    proxy_telling(EventBus::new(), store, policy, options).await
}

/// [`proxy_with`] on a bus the test reads.
async fn proxy_telling(
    bus: EventBus,
    store: &WorkspaceStore,
    policy: ScopePolicy,
    options: ProxyStartOptions,
) -> Result<ProxyInFolder, Box<dyn Error>> {
    let dir = tempfile::tempdir()?;
    let running = proxy::start_proxy_with_options(
        ProxyConfig {
            listen_addr: "127.0.0.1:0".to_string(),
            ..ProxyConfig::default()
        },
        policy,
        store.clone(),
        BlobStore::open(dir.path().join("blobs"))?,
        bus,
        "workspace-network",
        options,
    )
    .await?;
    Ok(ProxyInFolder::new(running, dir))
}

/// Everything that answers `raw` at `at`, until the end or a second of silence.
async fn ask(at: SocketAddr, raw: &str) -> std::io::Result<String> {
    let mut client = TcpStream::connect(at).await?;
    client.write_all(raw.as_bytes()).await?;
    let mut out = Vec::new();
    let mut part = [0_u8; 4096];
    while let Ok(Ok(n)) = tokio::time::timeout(Duration::from_secs(1), client.read(&mut part)).await
    {
        if n == 0 {
            break;
        }
        out.extend_from_slice(&part[..n]);
    }
    Ok(String::from_utf8_lossy(&out).into_owned())
}

fn websocket(authority: &str) -> String {
    format!(
        "GET http://{authority}/ws HTTP/1.1\r\nHost: {authority}\r\nConnection: Upgrade\r\n\
         Upgrade: websocket\r\nSec-WebSocket-Version: 13\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
    )
}

/// Ask the SOCKS5 listener at `at` for `name:port`; its reply and the connection.
async fn socks(at: SocketAddr, name: &str, port: u16) -> std::io::Result<(u8, TcpStream)> {
    let mut client = TcpStream::connect(at).await?;
    client.write_all(&[5, 1, 0]).await?;
    client.read_exact(&mut [0_u8; 2]).await?;
    let mut connect = vec![5, 1, 0, 3, u8::try_from(name.len()).unwrap_or(0)];
    connect.extend_from_slice(name.as_bytes());
    connect.extend_from_slice(&port.to_be_bytes());
    client.write_all(&connect).await?;
    let mut reply = [0_u8; 10];
    client.read_exact(&mut reply).await?;
    Ok((reply[1], client))
}

const SENDERS: &[&str] = &[
    "replay",
    "verbatim",
    "group",
    "race burst",
    "last byte race",
    "listener http",
    "listener websocket",
    "listener passthrough",
    "websocket repeater",
    "websocket replay",
    "socks5 listener",
    "crawler",
    "api probes",
];

/// The senders built on the plain HTTP client, which cannot ask a proxy for an address.
const PLAIN_CLIENT: &[&str] = &["crawler", "api probes"];

/// Make `sender` ask for `name:port`.
async fn send(
    sender: &str,
    name: &str,
    port: u16,
    store: &WorkspaceStore,
    upstream: Upstream,
) -> TestResult {
    let policy = scope();
    let authority = format!("{name}:{port}");
    let http = format!("http://{authority}/x");
    let ws = format!("ws://{authority}/ws");
    let request = get(http.clone());
    match sender {
        "replay" => {
            let _ = replay_with_options(&request, &policy, store, ReplayOptions::default()).await;
        }
        "verbatim" => {
            let raw = format!("GET /x HTTP/1.1\r\nHost: {authority}\r\n\r\n");
            let _ = replay_following_redirects(
                ReplayInput::Verbatim {
                    url: &http,
                    raw: raw.as_bytes(),
                },
                &policy,
                store,
                ReplayOptions::default(),
                RedirectMode::Never,
                0,
            )
            .await;
        }
        "group" => {
            let one = GroupRequest {
                request,
                redirect: RedirectMode::Never,
                redirect_cookies: false,
            };
            send_group(
                &[one.clone(), one],
                GroupSendMode::SingleConnection,
                &policy,
                store,
                ReplayOptions::default(),
            )
            .await;
        }
        "race burst" => {
            let _ = proxy::run_race_burst(&request, 2, &policy, store, None, None).await;
        }
        "last byte race" => {
            let _ = run_last_byte_race(
                &[request.clone(), request],
                &policy,
                store,
                &ReplayOptions::default(),
                Duration::from_secs(2),
            )
            .await;
        }
        "listener http" | "listener websocket" | "listener passthrough" => {
            if sender == "listener passthrough" {
                let mut settings = ListenerSettings::load(store)?;
                settings.tls_passthrough = vec![name.to_string()];
                settings.save(store, SecretChanges::default())?;
            }
            let running = proxy_with(store, policy, ProxyStartOptions::default()).await?;
            let asked = match sender {
                "listener http" => {
                    format!("GET {http} HTTP/1.1\r\nHost: {authority}\r\n\r\n")
                }
                "listener websocket" => websocket(&authority),
                // The bytes after the head go through the tunnel as they are.
                _ => format!(
                    "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n\
                     GET /x HTTP/1.1\r\nHost: {authority}\r\n\r\n"
                ),
            };
            ask(running.addr, &asked).await?;
            running.shutdown().await;
        }
        "websocket repeater" => {
            let dir = tempfile::tempdir()?;
            let _ = proxy::open_ws_repeater(
                &WsRepeaterTarget {
                    url: ws,
                    headers: HeaderList::new(),
                    connect_timeout_ms: 2_000,
                },
                &policy,
                &PinnedResolver::from_system()?,
                WsRepeaterRecorder {
                    store: store.clone(),
                    blobs: BlobStore::open(dir.path().join("blobs"))?,
                    bus: EventBus::new(),
                    source_connection_id: None,
                },
            )
            .await;
        }
        "websocket replay" => {
            let mut ping = WsReplayRequest::text(&ws, "ping");
            ping.timeout_ms = 500;
            let _ = proxy::execute_ws_replay(&ping, &policy, &upstream).await;
        }
        "socks5 listener" => {
            let mut running = proxy::start_socks5_proxy(
                "127.0.0.1:0",
                Arc::new(policy),
                upstream,
                EventBus::new(),
            )
            .await?;
            let (_, mut client) = socks(running.listen_addr, name, port).await?;
            let asked = format!("GET /x HTTP/1.1\r\nHost: {authority}\r\n\r\n");
            client.write_all(asked.as_bytes()).await?;
            let mut answer = [0_u8; 1];
            let _ = tokio::time::timeout(SOON, client.read(&mut answer)).await;
            running.shutdown().await;
        }
        "crawler" => {
            let _ = proxy::crawl_targets(
                &[http],
                &policy,
                &upstream,
                &CrawlConfig::default(),
                &CrawlOptions::default(),
            )
            .await;
        }
        "api probes" => {
            let _ =
                proxy::run_api_active_probes(&http, &policy, &upstream, &Default::default()).await;
        }
        other => return Err(format!("no such sender: {other}").into()),
    }
    Ok(())
}

#[tokio::test]
async fn every_sender_reaches_the_overridden_address_and_keeps_the_name() -> TestResult {
    let mut wrong = Vec::new();
    for sender in SENDERS {
        let (addr, log) = plain(OK).await?;
        let (store, upstream) = saved(&overridden("127.0.0.1"))?;
        send(sender, NAME, addr.port(), &store, upstream).await?;
        let host = format!("host: {NAME}:{}", addr.port());
        let heads = logged(&log);
        if heads.is_empty()
            || heads
                .iter()
                .any(|h| !h.lines().any(|l| l.eq_ignore_ascii_case(&host)))
        {
            wrong.push(format!("{sender}: {heads:?}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
    Ok(())
}

/// `settings` saved in a workspace whose folder was then copied to another place, where nothing
/// of it has been allowed.
fn moved(
    settings: &ListenerSettings,
) -> Result<(tempfile::TempDir, WorkspaceStore), Box<dyn Error>> {
    let dir = tempfile::tempdir()?;
    let (from, to) = (dir.path().join("author"), dir.path().join("copy"));
    std::fs::create_dir_all(&from)?;
    std::fs::create_dir_all(&to)?;
    let store = WorkspaceStore::open(from.join("workspace.sqlite"))?;
    settings.save(&store, SecretChanges::default())?;
    drop(store);
    for file in std::fs::read_dir(&from)? {
        let file = file?;
        if file.file_type()?.is_file() {
            std::fs::copy(file.path(), to.join(file.file_name()))?;
        }
    }
    let store = WorkspaceStore::open(to.join("workspace.sqlite"))?;
    Ok((dir, store))
}

/// An override for `localhost`, which DNS sends to the very server these cases listen on.
fn localhost_elsewhere() -> ListenerSettings {
    let mut settings = overridden("10.20.0.5");
    settings.host_overrides[0].host = "LocalHost".to_string();
    settings
}

#[tokio::test]
async fn no_sender_falls_back_to_dns_while_an_override_waits_to_be_allowed() -> TestResult {
    let mut wrong = Vec::new();
    for sender in SENDERS {
        for waits in [false, true] {
            let mut settings = localhost_elsewhere();
            settings.host_overrides[0].enabled = waits;
            let (_dir, store) = moved(&settings)?;
            let (addr, log) = plain(OK).await?;
            let upstream = Upstream::load(&store)?;
            send(sender, "localhost", addr.port(), &store, upstream).await?;
            // One that is off changes nothing, which also shows that the sender gets there.
            if logged(&log).is_empty() != waits {
                wrong.push(format!("{sender}, waiting {waits}: {:?}", logged(&log)));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
    Ok(())
}

#[tokio::test]
async fn a_waiting_override_says_where_to_allow_it_and_holds_back_only_its_name() -> TestResult {
    let (addr, log) = plain(OK).await?;
    let mut settings = localhost_elsewhere();
    let mut named = overridden("127.0.0.1").host_overrides.remove(0);
    named.id = "host-2".to_string();
    settings.host_overrides.push(named);
    let (_dir, store) = moved(&settings)?;
    let get = |name: &str| get(format!("http://{name}:{}/", addr.port()));
    let options = ReplayOptions::default;

    let refused = replay_with_options(&get("localhost"), &scope(), &store, options()).await;
    let why = refused.err().ok_or("sent")?.to_string();
    assert!(why.contains("Settings > Agents"), "{why}");
    let running = proxy_with(&store, scope(), ProxyStartOptions::default()).await?;
    let asked = format!(
        "GET http://localhost:{0}/ HTTP/1.1\r\nHost: localhost:{0}\r\n\r\n",
        addr.port()
    );
    let answer = ask(running.addr, &asked).await?;
    running.shutdown().await;
    assert!(!answer.starts_with("HTTP/1.1 200"), "{answer}");
    assert!(
        answer.contains("Settings > Agents") || answer.contains("Settings &gt; Agents"),
        "{answer}"
    );
    assert!(logged(&log).is_empty());
    replay_with_options(&get("127.0.0.1"), &scope(), &store, options()).await?;
    assert_eq!(logged(&log).len(), 1);

    // Saving something else does not let it through.
    let mut other = ListenerSettings::load(&store)?;
    other.timeouts.idle = Some(90);
    let upstream = other.save(&store, SecretChanges::default())?;
    send("crawler", "localhost", addr.port(), &store, upstream).await?;
    assert_eq!(logged(&log).len(), 1);

    // The list a person sees holds none of them; one added to it would drop them.
    let mut third = overridden("127.0.0.2").host_overrides.remove(0);
    third.id = "host-3".to_string();
    third.host = "third.penta.test".to_string();
    let add = || {
        let mut settings = ListenerSettings::load(&store)?;
        settings.host_overrides.push(third.clone());
        settings.save(&store, SecretChanges::default())
    };
    let why = add().err().ok_or("saved over what waits")?;
    assert!(why.contains("another cannot be added"), "{why}");
    for name in ["localhost", NAME] {
        let again = replay_with_options(&get(name), &scope(), &store, options()).await;
        assert!(again.is_err(), "{name}");
    }
    assert_eq!(logged(&log).len(), 1);

    // Allowed between the read and the save of something else, they are not written away.
    let mut stale = ListenerSettings::load(&store)?;
    stale.timeouts.idle = Some(91);
    for grant in store.inactive_grants()? {
        store.accept_grant(&grant.digest)?;
    }
    assert!(stale.save(&store, SecretChanges::default()).is_err());
    assert_eq!(ListenerSettings::load(&store)?.host_overrides.len(), 2);
    replay_with_options(&get(NAME), &scope(), &store, options()).await?;
    assert_eq!(logged(&log).len(), 2);
    add()?;
    let mut settings = ListenerSettings::load(&store)?;
    assert_eq!(settings.host_overrides.len(), 3);
    settings.host_overrides.remove(0);
    settings.save(&store, SecretChanges::default())?;
    replay_with_options(&get("localhost"), &scope(), &store, options()).await?;
    assert_eq!(logged(&log).len(), 3);
    Ok(())
}

#[tokio::test]
async fn a_broken_override_says_how_to_get_rid_of_it() -> TestResult {
    let broken = |host: &str, address: &str| {
        let store = WorkspaceStore::open_in_memory()?;
        let mut settings = overridden(address);
        settings.host_overrides[0].host = host.to_string();
        store.set_kv("proxy_listener_json", &serde_json::to_string(&settings)?, 1)?;
        Ok::<_, Box<dyn Error>>(store)
    };
    // Without a name nobody can tell what to refuse, so all is, and Reset is offered.
    let store = broken("not a name", "127.0.0.1")?;
    let why = Upstream::load(&store).err().ok_or("loaded")?;
    assert!(why.contains("Settings > Proxy and TLS > Reset"), "{why}");
    ListenerSettings::reset(&store)?;
    Upstream::load(&store)?;

    // Without an address only its name is refused, and it can be removed.
    let (addr, log) = plain(OK).await?;
    let store = broken("localhost", "nowhere")?;
    let url = |name: &str| get(format!("http://{name}:{}/", addr.port()));
    let options = ReplayOptions::default;
    let refused = replay_with_options(&url("localhost"), &scope(), &store, options()).await;
    let why = refused.err().ok_or("sent")?.to_string();
    assert!(
        why.contains("remove it in Settings > Proxy and TLS"),
        "{why}"
    );
    replay_with_options(&url("127.0.0.1"), &scope(), &store, options()).await?;
    let mut settings = ListenerSettings::load(&store)?;
    settings.host_overrides.clear();
    settings.save(&store, SecretChanges::default())?;
    replay_with_options(&url("localhost"), &scope(), &store, options()).await?;
    assert_eq!(logged(&log).len(), 2);
    Ok(())
}

#[tokio::test]
async fn two_addresses_for_one_name_are_not_saved_and_never_picked_from() -> TestResult {
    let (addr, log) = plain(OK).await?;
    let entry = |id: &str, host: &str, address: &str| HostOverrideSetting {
        id: id.to_string(),
        enabled: true,
        host: host.to_string(),
        address: address.to_string(),
    };
    let store = WorkspaceStore::open_in_memory()?;
    let save = |s: &ListenerSettings| s.save(&store, SecretChanges::default());
    let with = |more: HostOverrideSetting| {
        let mut settings = overridden("127.0.0.1");
        settings.host_overrides.push(more);
        settings
    };
    save(&overridden("127.0.0.1"))?;
    for host in ["*.penta.test", " *.PENTA.Test "] {
        let why = save(&with(entry("host-2", host, "127.0.0.2"))).err();
        assert!(why.is_some_and(|w| w.contains("127.0.0.1")), "{host}");
    }
    // Written in a way a request never names it, so it is no name at all.
    for host in ["*.penta.test.", "*.bücher.example"] {
        assert!(
            save(&with(entry("host-2", host, "127.0.0.2"))).is_err(),
            "{host}"
        );
    }
    // Off, for one port, or for one name of the domain, it contradicts nothing.
    let mut off = entry("host-2", "*.penta.test", "127.0.0.2");
    off.enabled = false;
    for fine in [
        off,
        entry("host-2", "*.penta.test:8443", "127.0.0.2"),
        entry("host-2", "app2.penta.test", "127.0.0.2"),
    ] {
        save(&with(fine))?;
    }

    // As a workspace saved before this was refused, or an imported one, holds it.
    let mut both = with(entry("host-2", "*.Penta.test", "127.0.0.2"));
    store.set_kv("proxy_listener_json", &serde_json::to_string(&both)?, 1)?;
    let url = format!("http://{NAME}:{}/", addr.port());
    let replay = || async {
        replay_with_options(
            &get(url.clone()),
            &scope(),
            &store,
            ReplayOptions::default(),
        )
        .await
    };
    let why = replay().await.err().ok_or("sent")?.to_string();
    assert!(why.contains("two host overrides"), "{why}");
    let direct = format!("http://127.0.0.1:{}/", addr.port());
    replay_with_options(&get(direct), &scope(), &store, ReplayOptions::default()).await?;
    assert_eq!(logged(&log).len(), 1);
    // Another change is still saved, and taking one away settles it.
    both.timeouts.idle = Some(90);
    save(&both)?;
    assert!(replay().await.is_err());
    both.host_overrides.pop();
    save(&both)?;
    replay().await?;
    assert_eq!(logged(&log).len(), 2);
    Ok(())
}

/// An HTTP and SOCKS5 proxy that logs what it is asked for and answers a tunnel, then hangs up.
async fn upstream_proxy() -> std::io::Result<(SocketAddr, Log)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let log: Log = Arc::default();
    let seen = Arc::clone(&log);
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let seen = Arc::clone(&seen);
            tokio::spawn(async move {
                let asked = asked_of_proxy(&mut sock).await?;
                if let Ok(mut seen) = seen.lock() {
                    seen.push(asked);
                }
                std::io::Result::Ok(())
            });
        }
    });
    Ok((addr, log))
}

async fn asked_of_proxy(sock: &mut TcpStream) -> std::io::Result<String> {
    let mut first = [0_u8; 1];
    sock.peek(&mut first).await?;
    if first[0] != 5 {
        let asked = head(sock).await?;
        sock.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await?;
        return Ok(asked.lines().next().unwrap_or_default().to_string());
    }
    let mut hello = [0_u8; 2];
    sock.read_exact(&mut hello).await?;
    let mut methods = vec![0_u8; usize::from(hello[1])];
    sock.read_exact(&mut methods).await?;
    sock.write_all(&[5, 0]).await?;
    let mut request = [0_u8; 4];
    sock.read_exact(&mut request).await?;
    let host = if request[3] == 1 {
        let mut ip = [0_u8; 4];
        sock.read_exact(&mut ip).await?;
        std::net::Ipv4Addr::from(ip).to_string()
    } else {
        let mut name = vec![0_u8; usize::from(sock.read_u8().await?)];
        sock.read_exact(&mut name).await?;
        String::from_utf8_lossy(&name).into_owned()
    };
    let port = sock.read_u16().await?;
    sock.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0]).await?;
    Ok(format!("CONNECT {host}:{port} HTTP/1.1"))
}

#[tokio::test]
async fn an_upstream_proxy_is_asked_for_the_address_and_never_for_the_name() -> TestResult {
    let mut wrong = Vec::new();
    for kind in [UpstreamKind::Http, UpstreamKind::Socks5] {
        for sender in SENDERS {
            let (target, direct) = plain(OK).await?;
            let (via, log) = upstream_proxy().await?;
            let mut settings = overridden("127.0.0.1");
            settings.upstream_rules = vec![UpstreamRuleSetting {
                id: "corp".to_string(),
                enabled: true,
                // The rule is still chosen by the name.
                destination: NAME.to_string(),
                kind,
                proxy_host: "127.0.0.1".to_string(),
                proxy_port: via.port(),
                username: String::new(),
                proxy_ca: String::new(),
            }];
            let (store, upstream) = saved(&settings)?;
            send(sender, NAME, target.port(), &store, upstream).await?;
            tokio::time::sleep(Duration::from_millis(50)).await;
            let asked = logged(&log);
            let tunnel = format!("CONNECT 127.0.0.1:{} HTTP/1.1", target.port());
            let right = asked.iter().all(|line| *line == tunnel)
                && asked.is_empty() == PLAIN_CLIENT.contains(sender)
                && logged(&direct).is_empty();
            if !right {
                wrong.push(format!("{kind:?} {sender}: {asked:?}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
    Ok(())
}

#[tokio::test]
async fn sni_keeps_the_name_and_history_shows_the_address() -> TestResult {
    let names: Log = Arc::default();
    let seen = Arc::clone(&names);
    let (addr, _) = origin(b"http/1.1", move |mut stream, _| {
        let seen = Arc::clone(&seen);
        async move {
            let sni = stream.get_ref().1.server_name().unwrap_or("").to_string();
            if let Ok(mut seen) = seen.lock() {
                seen.push(sni);
            }
            while read_request(&mut stream).await.is_some() {
                let _ = stream.write_all(OK).await;
            }
        }
    })
    .await?;
    let (store, _) = saved(&overridden("127.0.0.1"))?;
    let url = format!("https://{NAME}:{}/", addr.port());
    replay_with_options(&get(url), &scope(), &store, ReplayOptions::default()).await?;
    let (plain_addr, _) = plain(OK).await?;
    let running = proxy_with(&store, scope(), ProxyStartOptions::default()).await?;
    let authority = format!("{NAME}:{}", plain_addr.port());
    ask(
        running.addr,
        &format!("GET http://{authority}/ HTTP/1.1\r\nHost: {authority}\r\n\r\n"),
    )
    .await?;
    ask(running.addr, &websocket(&authority)).await?;
    running.shutdown().await;

    assert_eq!(logged(&names), [NAME]);
    let rows = store.query_traffic(
        &TrafficQueryFilter::default(),
        TrafficSort::default(),
        TrafficPage {
            offset: 0,
            limit: 10,
        },
    )?;
    assert_eq!(rows.rows.len(), 3);
    for row in rows.rows {
        let name = row.record.host.split(':').next();
        assert_eq!(name, Some(NAME), "{}", row.record.path);
        assert_eq!(row.remote_ip, "127.0.0.1", "{}", row.record.path);
    }
    Ok(())
}

#[tokio::test]
async fn an_override_needs_what_a_request_to_its_address_needs() -> TestResult {
    let (addr, log) = plain(OK).await?;
    let url = format!("http://{NAME}:{}/", addr.port());
    let named = |more: &[&str], lab| {
        let hosts = [&[NAME], more].concat();
        ScopePolicy::new(
            hosts.iter().map(|h| (*h).to_string()).collect(),
            vec![],
            lab,
        )
    };
    let metadata = "it is a cloud metadata address";
    let refused = "the host override to";
    for (to, why, policy) in [
        ("127.0.0.1", refused, named(&[], true).for_operator()),
        ("127.0.0.1", refused, named(&["127.0.0.1"], false)),
        ("10.0.0.5", refused, named(&[], true).for_operator()),
        (
            "10.0.0.5",
            refused,
            named(&["10.0.0.5"], true).for_automatic(),
        ),
        (
            "169.254.169.254",
            metadata,
            named(&["169.254.169.254"], true),
        ),
        // Nor for a person, who may send to any private address of an empty scope.
        (
            "169.254.169.254",
            metadata,
            ScopePolicy::new(vec![], vec![], true).for_operator(),
        ),
        (
            "203.0.114.9",
            refused,
            ScopePolicy::new(
                vec![NAME.to_string()],
                vec!["203.0.114.9".to_string()],
                true,
            ),
        ),
        // The name itself is out of scope, whatever the address.
        (
            "127.0.0.1",
            NAME,
            ScopePolicy::new(vec!["127.0.0.1".to_string()], vec![], true),
        ),
    ] {
        let (store, _) = saved(&overridden(to))?;
        let sent =
            replay_with_options(&get(url.clone()), &policy, &store, ReplayOptions::default()).await;
        let said = sent.err().ok_or("sent")?.to_string();
        assert!(said.contains(why), "{to}: {said}");
    }
    assert!(logged(&log).is_empty());
    Ok(())
}

#[tokio::test]
async fn only_the_workspaces_own_listener_is_handed_an_overridden_name() -> TestResult {
    let dir = tempfile::tempdir()?;
    let store = WorkspaceStore::open(dir.path().join("workspace.db"))?;
    let upstream = overridden("127.0.0.1").save(&store, SecretChanges::default())?;
    let options = ProxyStartOptions::default().with_announce_in(dir.path().to_path_buf());
    let running = proxy_with(&store, scope(), options).await?;
    let other = TcpListener::bind("127.0.0.1:0").await?;
    let resolver = PinnedResolver::from_system()?;
    let behind = async |at: SocketAddr| {
        let url = format!("http://{at}");
        let risk = ActionRisk::Passive;
        proxy::pin_target_behind(&scope(), &resolver, &upstream, &url, NAME, 8080, risk).await
    };
    assert_eq!(behind(running.addr).await?, ["127.0.0.1:8080".parse()?]);
    let refused = behind(other.local_addr()?).await;
    let why = refused.err().ok_or("handed over")?.to_string();
    assert!(why.contains("not this workspace's own"), "{why}");
    running.shutdown().await;
    Ok(())
}

/// An upstream proxy that answers a tunnel, and then every request on any connection. Each
/// entry of its log starts with the number of the connection.
async fn answering_proxy() -> std::io::Result<(SocketAddr, Log)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let log: Log = Arc::default();
    let seen = Arc::clone(&log);
    tokio::spawn(async move {
        let mut number = 0;
        while let Ok((mut sock, _)) = listener.accept().await {
            number += 1;
            let seen = Arc::clone(&seen);
            tokio::spawn(async move {
                while let Ok(head) = head(&mut sock).await {
                    let answer: &[u8] = if head.starts_with("CONNECT ") {
                        b"HTTP/1.1 200 Connection Established\r\n\r\n"
                    } else {
                        OK
                    };
                    if let Ok(mut seen) = seen.lock() {
                        seen.push(format!("{number} {head}"));
                    }
                    if sock.write_all(answer).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    Ok((addr, log))
}

#[tokio::test]
async fn a_tunnel_made_for_an_override_never_carries_the_proxys_own_sign_in() -> TestResult {
    for sender in ["repeater", "listener"] {
        let (via, log) = answering_proxy().await?;
        let mut settings = overridden("127.0.0.1");
        settings.upstream_rules = vec![UpstreamRuleSetting {
            id: "corp".to_string(),
            enabled: true,
            destination: "*".to_string(),
            kind: UpstreamKind::Http,
            proxy_host: "127.0.0.1".to_string(),
            proxy_port: via.port(),
            username: "me".to_string(),
            proxy_ca: String::new(),
        }];
        let dir = tempfile::tempdir()?;
        let store = WorkspaceStore::open(dir.path().join("workspace.db"))?;
        let password = SecretChanges {
            passwords: [("corp".to_string(), "not-for-targets".to_string())].into(),
            ..SecretChanges::default()
        };
        settings.save(&store, password)?;
        let running = proxy_with(&store, scope(), ProxyStartOptions::default()).await?;
        let slot = ConnectionSlot::default();
        let mut client = TcpStream::connect(running.addr).await?;
        for on in [true, false] {
            settings.host_overrides[0].enabled = on;
            running.update_upstream(settings.save(&store, SecretChanges::default())?)?;
            if sender == "repeater" {
                let options = ReplayOptions {
                    connection: Some(&slot),
                    ..ReplayOptions::default()
                };
                let url = format!("http://{NAME}:8080/");
                replay_with_options(&get(url), &scope(), &store, options).await?;
            } else {
                let asked =
                    format!("GET http://{NAME}:8080/ HTTP/1.1\r\nHost: {NAME}:8080\r\n\r\n");
                client.write_all(asked.as_bytes()).await?;
                assert!(head(&mut client).await?.starts_with("HTTP/1.1 200"));
                client.read_exact(&mut [0_u8; 2]).await?;
            }
        }
        let seen = logged(&log);
        assert_eq!(seen.len(), 3, "{sender}: {seen:#?}");
        assert!(
            seen[0].starts_with("1 CONNECT 127.0.0.1:8080 "),
            "{seen:#?}"
        );
        assert!(seen[1].starts_with("1 GET / "), "{sender}: {seen:#?}");
        let in_tunnel = seen[1].to_ascii_lowercase();
        assert!(!in_tunnel.contains("proxy-authorization"), "{seen:#?}");
        let named = format!("2 GET http://{NAME}:8080/ ");
        assert!(seen[2].starts_with(&named), "{sender}: {seen:#?}");
        running.shutdown().await;
    }
    Ok(())
}

#[tokio::test]
async fn a_crawl_says_why_it_read_nothing() -> TestResult {
    let (silent, _) = plain(b"").await?;
    let mut refusing = overridden("127.0.0.1");
    refusing.upstream_rules = vec![UpstreamRuleSetting {
        id: "corp".to_string(),
        enabled: true,
        destination: "*".to_string(),
        kind: UpstreamKind::Http,
        proxy_host: "127.0.0.1".to_string(),
        proxy_port: 9,
        username: String::new(),
        proxy_ca: String::new(),
    }];
    let slow = limits(|t| t.first_byte = Some(1));
    for (settings, why) in [(slow, "longer than the time limit"), (refusing, "override")] {
        let (_, upstream) = saved(&settings)?;
        let config = CrawlConfig {
            respect_robots_txt: false,
            parse_sitemap_xml: false,
            ..CrawlConfig::default()
        };
        let report = proxy::crawl_targets(
            &[format!("http://{NAME}:{}/", silent.port())],
            &scope(),
            &upstream,
            &config,
            &CrawlOptions::default(),
        )
        .await?;
        assert_eq!(report.pages_crawled, 0);
        let said: Vec<&str> = report.not_visited.iter().map(|n| n.why.as_str()).collect();
        assert!(
            matches!(said.as_slice(), [one] if one.contains(why)),
            "{why}: {said:?}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn an_override_does_not_reach_pentas_own_listener_or_metadata_through_the_proxy() -> TestResult
{
    let (store, _) = saved(&overridden("127.0.0.1"))?;
    let running = proxy_with(&store, scope(), ProxyStartOptions::default()).await?;
    let authority = format!("{NAME}:{}", running.addr.port());
    let own = ask(
        running.addr,
        &format!("GET http://{authority}/ HTTP/1.1\r\nHost: {authority}\r\n\r\n"),
    )
    .await?;
    assert!(own.starts_with("HTTP/1.1 403"), "{own}");
    assert!(own.contains("Penta's own proxy"), "{own}");

    // Out of scope and passed through: the address is still checked.
    let (store, _) = saved(&overridden("169.254.169.254"))?;
    let elsewhere = ScopePolicy::new(vec!["example.test".to_string()], vec![], true);
    let options = ProxyStartOptions::default().with_passthrough_out_of_scope(true);
    let running = proxy_with(&store, elsewhere, options).await?;
    let tunnel = format!("CONNECT {NAME}:80 HTTP/1.1\r\nHost: {NAME}:80\r\n\r\n");
    let refused = ask(running.addr, &tunnel).await?;
    assert!(refused.starts_with("HTTP/1.1 403"), "{refused}");
    Ok(())
}

// ---- Time limits --------------------------------------------------------------------------

fn limits(change: impl FnOnce(&mut TargetTimeouts)) -> ListenerSettings {
    let mut settings = overridden("127.0.0.1");
    change(&mut settings.timeouts);
    settings
}

#[tokio::test]
async fn the_connection_limit_ends_a_handshake_nobody_answers() -> TestResult {
    let silent = TcpListener::bind("127.0.0.1:0").await?;
    let port = silent.local_addr()?.port();
    let (store, _) = saved(&limits(|t| t.connect = Some(1)))?;
    let started = Instant::now();
    let sent = replay_with_options(
        &get(format!("https://{NAME}:{port}/")),
        &scope(),
        &store,
        ReplayOptions::default(),
    )
    .await;
    assert!(started.elapsed() < SOON, "{:?}", started.elapsed());
    let why = sent.err().ok_or("sent")?.to_string();
    assert!(why.contains("no TLS handshake within 1 s"), "{why}");

    let (proxy, _) = listener("silent", &store, 1 << 20, ProxyStartOptions::default()).await?;
    let started = Instant::now();
    let (status, _) = H1::open(&proxy, port).await?.get("/").await?;
    assert_eq!(status, 502);
    assert!(started.elapsed() < SOON, "{:?}", started.elapsed());
    proxy.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn an_api_audit_lists_a_request_the_limit_ended_as_unanswered() -> TestResult {
    let (addr, log) = plain(b"").await?;
    let (store, _) = saved(&limits(|t| t.first_byte = Some(1)))?;
    let base = format!("http://127.0.0.1:{}", addr.port());
    let spec = r#"{"openapi":"3.0.0","info":{"title":"t","version":"1"},
        "paths":{"/users/1":{"get":{}}}}"#;
    let requests = requests_from_spec(spec, &base, &HeaderList::new())?.requests;
    let pacer = EgressPacer::from_profile(NoiseProfile::Off);
    let policy = ScopePolicy::new(vec![addr.to_string()], vec![], true);
    let report = run_api_scan(
        &requests,
        ApiScanOptions::default(),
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
    )
    .await;
    assert!(!logged(&log).is_empty(), "the request left");
    assert_eq!(report.untested.count(UntestedReason::NoAnswer), 1);
    assert_eq!(report.untested.count(UntestedReason::NotSent), 0);
    Ok(())
}

#[tokio::test]
async fn a_desync_check_lists_an_endpoint_that_stays_silent_as_unanswered() -> TestResult {
    let (addr, log) = plain(b"").await?;
    let store = WorkspaceStore::open_in_memory()?;
    let pacer = EgressPacer::from_profile(NoiseProfile::Off);
    let policy = ScopePolicy::new(vec![addr.to_string()], vec![], true);
    let report = run_desync_scan(
        &[get(format!("http://127.0.0.1:{}/", addr.port()))],
        DesyncOptions {
            timeout_ms: 1_000,
            probe_cl_te: true,
            probe_te_cl: true,
            probe_cl_0: true,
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
    )
    .await;
    assert!(!logged(&log).is_empty(), "the request left");
    assert_eq!(report.untested.count(UntestedReason::NoAnswer), 1);
    assert_eq!(report.untested.total(), 1);
    Ok(())
}

#[tokio::test]
async fn the_first_answer_limit_ends_a_request_nobody_answers() -> TestResult {
    let (addr, log) = plain(b"").await?;
    let (store, _) = saved(&limits(|t| t.first_byte = Some(1)))?;
    for sender in ["replay", "verbatim", "group"] {
        let started = Instant::now();
        send(sender, NAME, addr.port(), &store, Upstream::direct()).await?;
        assert!(
            started.elapsed() < SOON,
            "{sender}: {:?}",
            started.elapsed()
        );
    }
    // A group on one connection ends with it.
    assert_eq!(logged(&log).len(), 3, "each was sent once");

    let running = proxy_with(&store, scope(), ProxyStartOptions::default()).await?;
    let authority = format!("{NAME}:{}", addr.port());
    let mut client = TcpStream::connect(running.addr).await?;
    client
        .write_all(
            format!("GET http://{authority}/ HTTP/1.1\r\nHost: {authority}\r\n\r\n").as_bytes(),
        )
        .await?;
    let answer = tokio::time::timeout(SOON, head(&mut client)).await??;
    assert!(
        answer.starts_with("HTTP/1.1 502") || answer.starts_with("HTTP/1.1 504"),
        "{answer}"
    );
    Ok(())
}

#[tokio::test]
async fn the_silence_limit_ends_a_body_that_stops() -> TestResult {
    let (addr, _) = plain(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nhalf").await?;
    let (store, _) = saved(&limits(|t| t.idle = Some(1)))?;
    for sender in ["replay", "verbatim"] {
        let started = Instant::now();
        send(sender, NAME, addr.port(), &store, Upstream::direct()).await?;
        let took = started.elapsed();
        assert!(took < SOON, "{sender}: {took:?}");
        assert!(took > Duration::from_millis(900), "{sender}: {took:?}");
    }
    let running = proxy_with(&store, scope(), ProxyStartOptions::default()).await?;
    let authority = format!("{NAME}:{}", addr.port());
    let mut client = TcpStream::connect(running.addr).await?;
    client
        .write_all(
            format!("GET http://{authority}/ HTTP/1.1\r\nHost: {authority}\r\n\r\n").as_bytes(),
        )
        .await?;
    let mut answer = Vec::new();
    let _ = tokio::time::timeout(SOON, client.read_to_end(&mut answer)).await?;
    Ok(())
}

#[tokio::test]
async fn an_answer_that_broke_off_is_never_recorded_as_whole() -> TestResult {
    // No length: only the close would end it, and it never comes.
    let (addr, _) = plain(b"HTTP/1.1 200 OK\r\n\r\nhalf").await?;
    for sender in ["replay", "verbatim", "last byte race", "listener http"] {
        let (store, _) = saved(&limits(|t| t.idle = Some(1)))?;
        send(sender, NAME, addr.port(), &store, Upstream::direct()).await?;
        let rows = store.list_traffic(10)?;
        assert!(!rows.is_empty(), "{sender}");
        for row in rows {
            assert_ne!(row.state, TrafficState::Complete, "{sender}");
            if matches!(sender, "verbatim" | "last byte race") {
                assert!(
                    row.state_reason.starts_with(CUT_BODY_REASON),
                    "{sender}: {}",
                    row.state_reason
                );
            }
        }
    }
    Ok(())
}

/// A server that echoes the request line: whole when it holds `whole`, and broken off before
/// the echo otherwise.
async fn breaking(whole: &'static str) -> std::io::Result<SocketAddr> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let Ok(head) = head(&mut sock).await else {
                    return;
                };
                let line = head.lines().next().unwrap_or_default();
                let page = format!("data: you asked for {line}\n\n");
                let sent = if line.contains(whole) {
                    page.as_str()
                } else {
                    "data: you asked"
                };
                let answer = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\
                     Content-Length: {}\r\nConnection: close\r\n\r\n{sent}",
                    page.len()
                );
                let _ = sock.write_all(answer.as_bytes()).await;
            });
        }
    });
    Ok(addr)
}

#[tokio::test]
async fn a_scan_leaves_an_input_untested_when_the_answer_to_its_probe_broke_off() -> TestResult {
    let addr = breaking("q=shoes ").await?;
    let store = WorkspaceStore::open_in_memory()?;
    let pacer = EgressPacer::from_profile(NoiseProfile::Off);
    let policy = ScopePolicy::new(vec![addr.to_string()], vec![], true);
    let report = run_active_audit(
        &[AuditRequest {
            method: "GET".to_string(),
            url: format!("http://{addr}/search?q=shoes"),
            headers: HeaderList::new(),
            body: Vec::new(),
        }],
        &ActiveAuditConfig {
            checks: vec![CheckId::XssReflected],
            test_headers: Vec::new(),
            ..ActiveAuditConfig::default()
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
    )
    .await;
    assert_eq!(report.items_done, 0, "not clean");
    let listed = report.untested.listed();
    assert!(
        listed.iter().any(|input| {
            input.reason == UntestedReason::NoAnswer
                && input.input.as_ref().is_some_and(|(_, name)| name == "q")
        }),
        "{listed:?}"
    );
    Ok(())
}

#[tokio::test]
async fn intruder_keeps_a_cut_answer_and_compares_nothing_with_it() -> TestResult {
    let addr = breaking("/whole").await?;
    let store = WorkspaceStore::open_in_memory()?;
    let pacer = EgressPacer::from_profile(NoiseProfile::Off);
    let policy = ScopePolicy::new(vec![addr.to_string()], vec![], true);
    let result = run_intruder_batch(
        &IntruderConfig {
            method: "GET".to_string(),
            url_template: format!("http://{addr}/§n§"),
            headers: HeaderList::new(),
            body_template: String::new(),
            mode: IntruderMode::Sniper,
            payload_lists: vec![vec!["part".to_string(), "whole".to_string()]],
            max_requests: 10,
            tags: false,
        },
        &policy,
        &pacer,
        &store,
        None,
        None,
    )
    .await;
    let [part, whole] = result.rows.as_slice() else {
        return Err(format!("{:?}", result.rows).into());
    };
    assert_eq!(part.status_code, Some(200));
    assert!(part.traffic_id.is_some());
    assert!(
        part.error
            .as_deref()
            .is_some_and(|why| why.starts_with(CUT_BODY_REASON)),
        "{part:?}"
    );
    assert_eq!(whole.error, None);
    Ok(())
}

#[tokio::test]
async fn an_extraction_chain_takes_no_payload_from_a_cut_answer() -> TestResult {
    let addr = breaking("/whole").await?;
    let store = WorkspaceStore::open_in_memory()?;
    let pacer = EgressPacer::from_profile(NoiseProfile::Off);
    let policy = ScopePolicy::new(vec![addr.to_string()], vec![], true);
    let attack = IntruderAttack {
        request: IntruderConfig {
            method: "GET".to_string(),
            url_template: format!("http://{addr}/§n§"),
            headers: HeaderList::new(),
            body_template: String::new(),
            mode: IntruderMode::Sniper,
            payload_lists: Vec::new(),
            max_requests: 5,
            tags: false,
        },
        payload_sets: vec![PayloadSet {
            source: PayloadSource::RecursiveGrep(RecursiveGrep {
                initial: "first".to_string(),
                start_after: "you ".to_string(),
                end_at: String::new(),
                regex: String::new(),
                stop_on_duplicate: false,
                exclude_headers: true,
            }),
            processing: Vec::new(),
            url_encode_chars: None,
        }],
        grep: GrepSettings::default(),
        pool: ResourcePool::default(),
        send_baseline: false,
    };
    let ctx = AttackContext {
        policy: &policy,
        pacer: &pacer,
        store: &store,
        blobs: None,
        bus: None,
        sessions: None,
    };
    let result = run_intruder_attack(&attack, ctx, &AttackControl::default(), |_| {}).await;
    let [only] = result.rows.as_slice() else {
        return Err(format!("{:?}", result.rows).into());
    };
    let why = only.chain_stop.as_deref().unwrap_or_default();
    assert!(why.contains("only the start of the response came"), "{why}");
    Ok(())
}

#[tokio::test]
async fn a_race_burst_says_that_an_answer_was_cut() -> TestResult {
    let addr = breaking("/whole").await?;
    let store = WorkspaceStore::open_in_memory()?;
    let policy = ScopePolicy::new(vec![addr.to_string()], vec![], true);
    for (path, cut) in [("part", true), ("whole", false)] {
        let request = get(format!("http://{addr}/{path}"));
        let report = proxy::run_race_burst(&request, 2, &policy, &store, None, None).await?;
        for attempt in &report.attempts {
            assert_eq!(attempt.status_code, 200);
            assert_eq!(attempt.cut, cut, "{attempt:?}");
            assert_eq!(attempt.error.is_some(), cut, "{attempt:?}");
        }
    }
    Ok(())
}

#[tokio::test]
async fn a_cut_answer_with_a_blocking_status_is_a_block() -> TestResult {
    let (addr, _) = plain(
        b"HTTP/1.1 429 Too Many Requests\r\nContent-Type: text/event-stream\r\n\
          Content-Length: 900\r\n\r\ndata: wait",
    )
    .await?;
    let (store, _) = saved(&limits(|t| t.idle = Some(1)))?;
    let report = proxy::abuse_control::run_abuse_control_test(
        &AceConfig::new(AceScenarioKind::RateLimit, format!("http://{addr}/")),
        &scope(),
        &store,
        None,
        None,
    )
    .await?;
    assert_eq!(report.first_block_status, Some(429));
    assert_eq!(store.list_traffic(10)?[0].state, TrafficState::Failed);
    Ok(())
}

#[tokio::test]
async fn an_answer_longer_than_is_read_is_judged_on_its_start() -> TestResult {
    let mut long = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 3000000\r\n\
        Connection: close\r\n\r\n"
        .to_vec();
    long.resize(long.len() + 3_000_000, b'a');
    let (addr, _) = plain(long.leak()).await?;
    let store = WorkspaceStore::open_in_memory()?;
    let pacer = EgressPacer::from_profile(NoiseProfile::Off);
    let policy = ScopePolicy::new(vec![addr.to_string()], vec![], true);
    // A backtick in the query makes Penta write the request itself, which reads 2 MiB at most.
    let url = format!("http://{addr}/a?t=`&q=shoes");
    let sent =
        replay_with_options(&get(url.clone()), &policy, &store, ReplayOptions::default()).await?;
    assert!(matches!(sent.cut, Some(Cut::TooLong { .. })));
    let row = store
        .get_traffic_by_id(sent.traffic_id)?
        .ok_or("not recorded")?;
    assert_eq!(row.state, TrafficState::Complete);
    assert!(row.response_body_cut(), "{}", row.state_reason);

    let report = run_active_audit(
        &[AuditRequest {
            method: "GET".to_string(),
            url,
            headers: HeaderList::new(),
            body: Vec::new(),
        }],
        &ActiveAuditConfig {
            checks: vec![CheckId::XssReflected],
            test_headers: Vec::new(),
            ..ActiveAuditConfig::default()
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
    )
    .await;
    assert!(report.requests_sent > 0);
    // The probe that replaces `t` holds no backtick and is read whole.
    let mut probes = store.list_traffic(1000)?;
    probes.retain(|row| row.id != sent.traffic_id && row.path.contains('`'));
    assert!(!probes.is_empty());
    assert!(probes.iter().all(|row| row.response_body_cut()));
    assert_eq!(report.untested.count(UntestedReason::NoAnswer), 0);
    Ok(())
}

#[tokio::test]
async fn the_start_of_a_long_compressed_answer_is_read() -> TestResult {
    // Not made smaller, so that it is over the limit on the wire.
    let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::none());
    std::io::Write::write_all(&mut gzip, b"<h1>shoes</h1>")?;
    std::io::Write::write_all(&mut gzip, &vec![b'a'; 3_000_000])?;
    let body = gzip.finish()?;
    let mut answer = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Encoding: gzip\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    answer.extend(body);
    let (addr, _) = plain(answer.leak()).await?;
    let store = WorkspaceStore::open_in_memory()?;
    let policy = ScopePolicy::new(vec![addr.to_string()], vec![], true);
    let sent = replay_with_options(
        &get(format!("http://{addr}/a?t=`")),
        &policy,
        &store,
        ReplayOptions::default(),
    )
    .await?;
    assert!(matches!(sent.cut, Some(Cut::TooLong { .. })));
    assert!(sent.body_utf8.starts_with("<h1>shoes</h1>aaa"));
    Ok(())
}

#[tokio::test]
async fn a_group_keeps_the_status_and_history_of_a_cut_answer() -> TestResult {
    let (addr, _) = plain(b"HTTP/1.1 200 OK\r\n\r\nhalf").await?;
    for mode in [GroupSendMode::SingleConnection, GroupSendMode::Parallel] {
        let (store, _) = saved(&limits(|t| t.idle = Some(1)))?;
        let one = GroupRequest {
            request: get(format!("http://{NAME}:{}/x", addr.port())),
            redirect: RedirectMode::Never,
            redirect_cookies: false,
        };
        let sent = send_group(
            &[one.clone(), one],
            mode,
            &scope(),
            &store,
            ReplayOptions::default(),
        )
        .await;
        let hop = sent
            .first()
            .and_then(|outcome| outcome.hops.first())
            .ok_or_else(|| format!("{mode:?}: {sent:?}"))?;
        assert_eq!(hop.status_code, 200, "{mode:?}");
        assert!(
            hop.cut
                .as_deref()
                .is_some_and(|why| why.starts_with(CUT_BODY_REASON)),
            "{mode:?}: {hop:?}"
        );
        assert!(store.get_traffic_by_id(hop.traffic_id)?.is_some());
    }
    Ok(())
}

#[tokio::test]
async fn a_crawl_lists_the_addresses_it_gave_up_on() -> TestResult {
    let (silent, _) = plain(b"").await?;
    let report = proxy::crawl_targets(
        &[1, 2, 3].map(|n| format!("http://{silent}/{n}")),
        &scope(),
        &Upstream::direct(),
        &CrawlConfig {
            request_timeout_ms: 150,
            max_consecutive_timeouts_per_host: 1,
            respect_robots_txt: false,
            parse_sitemap_xml: false,
            ..CrawlConfig::default()
        },
        &CrawlOptions::default(),
    )
    .await?;
    assert_eq!(report.not_visited_count, 3);
    let given_up = report
        .not_visited
        .iter()
        .filter(|n| n.why.contains("did not answer in time too often"))
        .count();
    assert_eq!(given_up, 2, "{:?}", report.not_visited);
    Ok(())
}

/// The messages of the one WebSocket connection in `store`, once it is closed.
async fn closed_websocket(store: &WorkspaceStore) -> Result<Vec<(String, String)>, Box<dyn Error>> {
    let deadline = Instant::now() + SOON;
    while Instant::now() < deadline {
        let connections = store.list_ws_connections(10)?;
        if let Some(one) = connections.iter().find(|c| c.closed_ms.is_some()) {
            return Ok(store
                .list_ws_connection_frames(one.id, None, 100)?
                .into_iter()
                .map(|f| (f.opcode, f.payload_preview))
                .collect());
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    Err("the WebSocket stays open".into())
}

#[tokio::test]
async fn a_held_message_is_no_silence_and_a_close_by_the_limit_is_said() -> TestResult {
    let (addr, _) = plain(OK).await?;
    let authority = format!("{NAME}:{}", addr.port());
    let closed_by_penta = |frame: Option<&(String, String)>| {
        frame.is_some_and(|(opcode, text)| {
            opcode == "notice" && text.starts_with("Penta closed this connection")
        })
    };

    let (store, _) = saved(&limits(|t| t.idle = Some(1)))?;
    let running = proxy_with(&store, scope(), ProxyStartOptions::default()).await?;
    running
        .ws
        .set_intercept(proxy::WsDirection::ClientToServer, true);
    let mut client = TcpStream::connect(running.addr).await?;
    client.write_all(websocket(&authority).as_bytes()).await?;
    assert!(head(&mut client).await?.starts_with("HTTP/1.1 101"));
    let message = proxy::encode_ws_frame(true, 0, 1, Some([1, 2, 3, 4]), b"held");
    client.write_all(&message).await?;
    // Longer than the limit, with the message waiting for its owner.
    tokio::time::sleep(Duration::from_millis(2_500)).await;
    let held = running.ws.held();
    assert_eq!(held.len(), 1);
    assert!(running.ws.forward(held[0].id, None));
    let frames = closed_websocket(&store).await?;
    assert_eq!(frames[0], ("text".to_string(), "held".to_string()));
    assert!(closed_by_penta(frames.get(1)), "{frames:?}");
    running.shutdown().await;

    let (store, _) = saved(&limits(|t| t.idle = Some(1)))?;
    let dir = tempfile::tempdir()?;
    let _session = proxy::open_ws_repeater(
        &WsRepeaterTarget {
            url: format!("ws://{authority}/ws"),
            headers: HeaderList::new(),
            connect_timeout_ms: 2_000,
        },
        &scope(),
        &PinnedResolver::from_system()?,
        WsRepeaterRecorder {
            store: store.clone(),
            blobs: BlobStore::open(dir.path().join("blobs"))?,
            bus: EventBus::new(),
            source_connection_id: None,
        },
    )
    .await?;
    let frames = closed_websocket(&store).await?;
    assert!(closed_by_penta(frames.last()), "{frames:?}");
    Ok(())
}

#[tokio::test]
async fn the_silence_limit_closes_tunnels_and_websockets() -> TestResult {
    let (addr, _) = plain(OK).await?;
    let mut settings = limits(|t| t.idle = Some(1));
    settings.tls_passthrough = vec![NAME.to_string()];
    let (store, upstream) = saved(&settings)?;
    let authority = format!("{NAME}:{}", addr.port());
    let running = proxy_with(&store, scope(), ProxyStartOptions::default()).await?;
    let tunnel = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n");
    for (asked, opened) in [
        (tunnel, "HTTP/1.1 200"),
        (websocket(&authority), "HTTP/1.1 101"),
    ] {
        let mut client = TcpStream::connect(running.addr).await?;
        client.write_all(asked.as_bytes()).await?;
        let answer = head(&mut client).await?;
        assert!(answer.starts_with(opened), "{answer}");
        let mut rest = Vec::new();
        let ended = tokio::time::timeout(SOON, client.read_to_end(&mut rest)).await;
        assert!(ended.is_ok(), "{opened} stays open");
    }
    let mut socks_listener =
        proxy::start_socks5_proxy("127.0.0.1:0", Arc::new(scope()), upstream, EventBus::new())
            .await?;
    let (reply, mut client) = socks(socks_listener.listen_addr, NAME, addr.port()).await?;
    assert_eq!(reply, 0);
    let ended = tokio::time::timeout(SOON, client.read(&mut [0_u8; 1])).await;
    assert!(ended.is_ok(), "the SOCKS5 tunnel stays open");
    socks_listener.shutdown().await;
    Ok(())
}

/// The TLS ClientHello of a client that asks for `name`.
fn client_hello(name: &str) -> Result<Vec<u8>, Box<dyn Error>> {
    let crypto = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(crypto)
        .with_safe_default_protocol_versions()?
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
    let name = rustls::pki_types::ServerName::try_from(name.to_string())?;
    let mut client = rustls::ClientConnection::new(Arc::new(config), name)?;
    let mut hello = Vec::new();
    client.write_tls(&mut hello)?;
    Ok(hello)
}

/// [`scope`] after its owner put the name on the denylist.
fn name_denied() -> ScopePolicy {
    let hosts = [NAME, "127.0.0.1"].map(str::to_string).to_vec();
    ScopePolicy::new(hosts, vec![NAME.to_string()], true).for_operator()
}

/// A tunnel, an invisible TLS connection that is passed through and a WebSocket to `authority`,
/// open through the proxy at `at`. The workspace passes the name's TLS through.
async fn open_relays(at: SocketAddr, authority: &str) -> Result<Vec<TcpStream>, Box<dyn Error>> {
    let connect = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n");
    // The server answers the blank line after it, so the tunnel is known to be open.
    let mut invisible = client_hello(NAME)?;
    invisible.extend_from_slice(b"\r\n\r\n");
    let mut clients = Vec::new();
    for (asked, opened) in [
        (connect.into_bytes(), "HTTP/1.1 200"),
        (invisible, "HTTP/1.1 200"),
        (websocket(authority).into_bytes(), "HTTP/1.1 101"),
    ] {
        let mut client = TcpStream::connect(at).await?;
        client.write_all(&asked).await?;
        let answer = head(&mut client).await?;
        assert!(answer.starts_with(opened), "{answer}");
        clients.push(client);
    }
    Ok(clients)
}

/// What is left to read on each of `clients`, which Penta has to end.
async fn all_end(clients: &mut [TcpStream]) -> Vec<Vec<u8>> {
    let mut left = Vec::new();
    for (at, client) in clients.iter_mut().enumerate() {
        let mut rest = Vec::new();
        let ended = tokio::time::timeout(SOON, client.read_to_end(&mut rest)).await;
        assert!(ended.is_ok(), "client {at} stays open");
        left.push(rest);
    }
    left
}

/// For each event that starts with `start`, whether it says `why`.
fn said(bus: &EventBus, start: &str, why: &str) -> Vec<bool> {
    bus.snapshot()
        .iter()
        .filter(|e| e.summary.starts_with(start))
        .map(|e| e.summary.contains(why))
        .collect()
}

#[tokio::test]
async fn what_is_open_ends_with_the_proxy_and_says_so_once() -> TestResult {
    let why = "the proxy was stopped";
    let (addr, _) = plain(OK).await?;
    let authority = format!("{NAME}:{}", addr.port());
    let mut settings = overridden("127.0.0.1");
    settings.tls_passthrough = vec![NAME.to_string()];
    settings.invisible_tls_port = addr.port();
    let (store, upstream) = saved(&settings)?;
    let (bus, socks_bus) = (EventBus::new(), EventBus::new());
    let running = proxy_telling(bus.clone(), &store, scope(), ProxyStartOptions::default()).await?;
    let beside = running.crawler_listener().await?;
    let mut clients = open_relays(running.addr, &authority).await?;
    clients.extend(open_relays(beside.addr, &authority).await?);
    running.shutdown().await;
    all_end(&mut clients).await;
    let tunnel = format!("Closed the connection to {authority}: ");
    assert_eq!(said(&bus, &tunnel, why), [true; 4]);
    assert_eq!(said(&bus, "Penta closed this connection: ", why), [true; 2]);
    let connections = store.list_ws_connections(10)?;
    assert_eq!(connections.len(), 2);
    for one in connections {
        assert!(one.closed_ms.is_some());
        let frames = store.list_ws_connection_frames(one.id, None, 10)?;
        assert_eq!(frames.len(), 1, "{frames:?}");
        assert!(frames[0].payload_preview.contains(why), "{frames:?}");
    }

    let mut listener = proxy::start_socks5_proxy(
        "127.0.0.1:0",
        Arc::new(scope()),
        upstream,
        socks_bus.clone(),
    )
    .await?;
    let (reply, client) = socks(listener.listen_addr, NAME, addr.port()).await?;
    assert_eq!(reply, 0);
    listener.shutdown().await;
    all_end(&mut [client]).await;
    let socks_closed = format!("SOCKS5 closed {authority}: ");
    assert_eq!(said(&socks_bus, &socks_closed, why), [true]);
    Ok(())
}

#[tokio::test]
async fn a_stopped_proxy_answers_the_request_in_hand_and_no_other() -> TestResult {
    let silent = TcpListener::bind("127.0.0.1:0").await?;
    let port = silent.local_addr()?.port();
    let (asked, arrived) = tokio::sync::oneshot::channel();
    let (answer, wanted) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(async move {
        let (mut sock, _) = silent.accept().await?;
        let _ = asked.send(head(&mut sock).await?);
        let _ = wanted.await;
        sock.write_all(OK).await?;
        // Open until the proxy is done with it.
        sock.read(&mut [0_u8; 1]).await
    });
    let (store, _) = saved(&overridden("127.0.0.1"))?;
    let running = proxy_with(&store, scope(), ProxyStartOptions::default()).await?;
    let get =
        |port: u16| format!("GET http://{NAME}:{port}/x HTTP/1.1\r\nHost: {NAME}:{port}\r\n\r\n");
    let mut in_hand = TcpStream::connect(running.addr).await?;
    in_hand.write_all(get(port).as_bytes()).await?;
    arrived.await?;

    // One that had its answer, and one that has not asked yet.
    let (addr, log) = plain(OK).await?;
    let mut idle = TcpStream::connect(running.addr).await?;
    idle.write_all(get(addr.port()).as_bytes()).await?;
    assert!(head(&mut idle).await?.starts_with("HTTP/1.1 200"));
    idle.read_exact(&mut [0_u8; 2]).await?;
    let fresh = TcpStream::connect(running.addr).await?;

    let _folder = tokio::time::timeout(SOON, running.stop()).await?;
    let _ = idle.write_all(get(addr.port()).as_bytes()).await;
    all_end(&mut [idle, fresh]).await;
    assert_eq!(logged(&log).len(), 1, "{:?}", logged(&log));

    assert!(answer.send(()).is_ok());
    assert!(head(&mut in_hand).await?.starts_with("HTTP/1.1 200"));
    assert_eq!(all_end(&mut [in_hand]).await, [b"ok"]);

    // The same inside a decrypted connection.
    let (addr, _) = versioned(b"http/1.1").await?;
    let store = WorkspaceStore::open_in_memory()?;
    let (proxy, _) = listener("stopped", &store, 1 << 20, ProxyStartOptions::default()).await?;
    let mut client = H1::open(&proxy, addr.port()).await?;
    assert_eq!(client.get("/").await?.0, 200);
    proxy.shutdown().await;
    assert!(!matches!(client.get("/").await, Ok((200, _))));
    Ok(())
}

#[tokio::test]
async fn a_stopped_proxy_sends_no_request_that_had_not_gone_out() -> TestResult {
    let why = "the proxy was stopped";
    let (addr, log) = plain(OK).await?;
    let authority = format!("{NAME}:{}", addr.port());
    let (store, _) = saved(&overridden("127.0.0.1"))?;
    let bus = EventBus::new();
    let running = proxy_telling(bus.clone(), &store, scope(), ProxyStartOptions::default()).await?;
    let intercept = running.intercept.clone();
    let held = async |count: usize| {
        let deadline = Instant::now() + SOON;
        while intercept.list_pending().len() < count {
            assert!(Instant::now() < deadline, "{count} are not held");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };

    // An upload that is still on its way: the 100 says the proxy is reading it.
    let mut upload = TcpStream::connect(running.addr).await?;
    let asked = format!(
        "POST http://{authority}/upload HTTP/1.1\r\nHost: {authority}\r\n\
         Content-Length: 4\r\nExpect: 100-continue\r\n\r\n"
    );
    upload.write_all(asked.as_bytes()).await?;
    assert!(head(&mut upload).await?.starts_with("HTTP/1.1 100"));
    upload.write_all(b"ha").await?;

    // A held response, and then a held request.
    intercept.set_enabled(true);
    intercept.set_phase_enabled(InterceptPhase::Request, false);
    intercept.set_phase_enabled(InterceptPhase::Response, true);
    let get =
        |path: &str| format!("GET http://{authority}/{path} HTTP/1.1\r\nHost: {authority}\r\n\r\n");
    let mut answered = TcpStream::connect(running.addr).await?;
    answered.write_all(get("answered").as_bytes()).await?;
    held(1).await;
    intercept.set_phase_enabled(InterceptPhase::Request, true);
    let mut unsent = TcpStream::connect(running.addr).await?;
    unsent.write_all(get("unsent").as_bytes()).await?;
    held(2).await;

    let _folder = tokio::time::timeout(SOON, running.stop()).await?;
    assert!(intercept.list_pending().is_empty());
    upload.write_all(b"lf").await?;
    for client in [&mut upload, &mut unsent] {
        assert!(head(client).await?.starts_with("HTTP/1.1 503"));
    }
    assert!(head(&mut answered).await?.starts_with("HTTP/1.1 200"));
    let bodies = all_end(&mut [upload, unsent, answered]).await;
    assert_eq!(bodies, [why.as_bytes(), why.as_bytes(), b"ok"]);

    let seen = logged(&log);
    assert_eq!(seen.len(), 1, "{seen:?}");
    assert!(seen[0].starts_with("GET /answered "), "{seen:?}");
    let resolved: Vec<String> = bus
        .snapshot()
        .into_iter()
        .filter(|e| e.kind == EventKind::TrafficInterceptResolved)
        .map(|e| e.summary)
        .collect();
    assert_eq!(resolved.len(), 2, "{resolved:?}");
    let refused = resolved.iter().filter(|said| said.contains(why)).count();
    assert_eq!(refused, 1, "{resolved:?}");
    let reasons = intercept.history();
    assert!(
        reasons
            .iter()
            .all(|d| d.automatic_reason.as_deref() == Some("proxy_stopped")),
        "{reasons:?}"
    );
    Ok(())
}

#[tokio::test]
async fn an_open_connection_says_once_why_penta_closed_it() -> TestResult {
    let (addr, _) = plain(OK).await?;
    let authority = format!("{NAME}:{}", addr.port());
    let address_left = ScopePolicy::new(vec![NAME.to_string()], vec![], true).for_operator();
    for (idle, scope_then, why) in [
        (30, Some(name_denied()), "matches workspace denylist"),
        (
            30,
            Some(address_left),
            "the host override to 127.0.0.1 is refused",
        ),
        (1, None, "nothing more arrived within 1 s"),
    ] {
        let mut settings = limits(|t| t.idle = Some(idle));
        settings.tls_passthrough = vec![NAME.to_string()];
        settings.invisible_tls_port = addr.port();
        let (store, upstream) = saved(&settings)?;
        let (bus, socks_bus) = (EventBus::new(), EventBus::new());
        let running =
            proxy_telling(bus.clone(), &store, scope(), ProxyStartOptions::default()).await?;
        let mut socks_listener = proxy::start_socks5_proxy(
            "127.0.0.1:0",
            Arc::new(scope()),
            upstream,
            socks_bus.clone(),
        )
        .await?;

        let mut clients = open_relays(running.addr, &authority).await?;
        let (reply, client) = socks(socks_listener.listen_addr, NAME, addr.port()).await?;
        assert_eq!(reply, 0);
        clients.push(client);

        if let Some(policy) = scope_then {
            running.update_scope(policy.clone());
            socks_listener.update_scope(policy);
        }
        all_end(&mut clients).await;
        let notices: Vec<_> = closed_websocket(&store)
            .await?
            .into_iter()
            .filter(|(opcode, _)| opcode == "notice")
            .collect();
        assert_eq!(notices.len(), 1, "{notices:?}");
        assert!(notices[0].1.contains(why), "{notices:?}");

        let tunnel = format!("Closed the connection to {authority}: ");
        assert_eq!(said(&bus, &tunnel, why), [true, true], "{why}");
        assert_eq!(said(&bus, "Penta closed this connection: ", why), [true]);
        let socks_closed = format!("SOCKS5 closed {authority}: ");
        assert_eq!(said(&socks_bus, &socks_closed, why), [true], "{why}");
        socks_listener.shutdown().await;
        running.shutdown().await;
    }
    Ok(())
}

#[tokio::test]
async fn a_held_message_leaves_the_queue_with_its_connection() -> TestResult {
    let (addr, _) = plain(OK).await?;
    for (stops, why) in [(false, "denylist"), (true, "the proxy was stopped")] {
        let (store, _) = saved(&overridden("127.0.0.1"))?;
        let running = proxy_with(&store, scope(), ProxyStartOptions::default()).await?;
        let ws = running.ws.clone();
        ws.set_intercept(proxy::WsDirection::ClientToServer, true);
        let mut client = TcpStream::connect(running.addr).await?;
        let asked = websocket(&format!("{NAME}:{}", addr.port()));
        client.write_all(asked.as_bytes()).await?;
        assert!(head(&mut client).await?.starts_with("HTTP/1.1 101"));
        let message = proxy::encode_ws_frame(true, 0, 1, Some([1, 2, 3, 4]), b"held");
        client.write_all(&message).await?;
        let deadline = Instant::now() + SOON;
        let id = loop {
            if let Some(held) = ws.held().first() {
                break held.id;
            }
            assert!(Instant::now() < deadline, "the message is not held");
            tokio::time::sleep(Duration::from_millis(20)).await;
        };
        let mut running = Some(running);
        if stops {
            if let Some(running) = running.take() {
                running.shutdown().await;
            }
        } else if let Some(running) = &running {
            running.update_scope(name_denied());
        }
        // A message that was sent would be listed before the notice.
        let frames = closed_websocket(&store).await?;
        assert_eq!(frames.len(), 1, "{frames:?}");
        assert!(frames[0].1.contains(why), "{frames:?}");
        assert!(ws.held().is_empty());
        assert!(!ws.forward(id, None), "nothing is left to send");
        if let Some(running) = running {
            running.shutdown().await;
        }
    }
    Ok(())
}

#[test]
fn a_limit_out_of_bounds_and_a_bad_override_are_not_saved() -> TestResult {
    let store = WorkspaceStore::open_in_memory()?;
    let mut refused = vec![
        limits(|t| t.connect = Some(0)),
        limits(|t| t.first_byte = Some(601)),
        limits(|t| t.idle = Some(3601)),
        overridden("app.example"),
        overridden("127.0.0.1:80"),
    ];
    for host in ["*", "127.0.0.1", "0x7f.1", "a b"] {
        let mut settings = overridden("127.0.0.1");
        settings.host_overrides[0].host = host.to_string();
        refused.push(settings);
    }
    for settings in refused {
        assert!(
            settings.save(&store, SecretChanges::default()).is_err(),
            "{settings:?}"
        );
    }
    Ok(())
}

// ---- TLS versions and reuse ---------------------------------------------------------------

/// A TLS origin that logs the version each connection settled on.
async fn versioned(alpn: &'static [u8]) -> Result<(SocketAddr, Log), Box<dyn Error>> {
    let log: Log = Arc::default();
    let seen = Arc::clone(&log);
    let (addr, _) = origin(alpn, move |mut stream, _| {
        let seen = Arc::clone(&seen);
        async move {
            let version = match stream.get_ref().1.protocol_version() {
                Some(ProtocolVersion::TLSv1_2) => "1.2",
                Some(ProtocolVersion::TLSv1_3) => "1.3",
                _ => "?",
            };
            if let Ok(mut seen) = seen.lock() {
                seen.push(version.to_string());
            }
            while read_request(&mut stream).await.is_some() {
                let _ = stream.write_all(OK).await;
            }
        }
    })
    .await?;
    Ok((addr, log))
}

#[tokio::test]
async fn the_tls_range_holds_for_the_listener_and_repeater_and_ends_reuse() -> TestResult {
    let (addr, log) = versioned(b"http/1.1").await?;
    let store = WorkspaceStore::open_in_memory()?;
    let (proxy, _) = listener("tls-range", &store, 1 << 20, ProxyStartOptions::default()).await?;
    let mut client = H1::open(&proxy, addr.port()).await?;
    let slot = ConnectionSlot::default();
    let url = format!("https://localhost:{}/", addr.port());
    for versions in [TlsVersions::All, TlsVersions::Tls12, TlsVersions::Tls13] {
        let settings = ListenerSettings {
            tls_versions: versions,
            ..ListenerSettings::default()
        };
        proxy.update_upstream(settings.save(&store, SecretChanges::default())?)?;
        for _ in 0..2 {
            assert_eq!(client.get("/").await?.0, 200);
        }
        for _ in 0..2 {
            let options = ReplayOptions {
                connection: Some(&slot),
                ..ReplayOptions::default()
            };
            replay_with_options(&get(url.clone()), &scope(), &store, options).await?;
        }
    }
    assert_eq!(
        logged(&log),
        ["1.3", "1.3", "1.2", "1.2", "1.3", "1.3"],
        "one connection for the listener and one for Repeater under each setting"
    );
    proxy.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn a_kept_connection_is_not_used_after_its_override_or_limits_change() -> TestResult {
    // The same port on both loopback addresses tells where a send went.
    let (addr, seen4, seen6) = loop {
        let (addr, seen4) = plain(OK).await?;
        if let Ok((_, seen6)) = plain_at(&format!("[::1]:{}", addr.port()), OK).await {
            break (addr, seen4, seen6);
        }
    };
    let (store, upstream) = saved(&overridden("127.0.0.1"))?;
    let running = proxy_with(&store, scope(), ProxyStartOptions::default()).await?;
    running.update_upstream(upstream)?;
    let slot = ConnectionSlot::default();
    let mut client = TcpStream::connect(running.addr).await?;
    let authority = format!("{NAME}:{}", addr.port());
    let asked = format!("GET http://{authority}/ HTTP/1.1\r\nHost: {authority}\r\n\r\n");
    for to in ["127.0.0.1", "::1"] {
        let upstream = overridden(to).save(&store, SecretChanges::default())?;
        running.update_upstream(upstream)?;
        client.write_all(asked.as_bytes()).await?;
        assert!(head(&mut client).await?.starts_with("HTTP/1.1 200"));
        client.read_exact(&mut [0_u8; 2]).await?;
        let options = ReplayOptions {
            connection: Some(&slot),
            ..ReplayOptions::default()
        };
        replay_with_options(
            &get(format!("http://{authority}/")),
            &scope(),
            &store,
            options,
        )
        .await?;
    }
    assert_eq!((logged(&seen4).len(), logged(&seen6).len()), (2, 2));
    Ok(())
}

#[tokio::test]
async fn a_changed_limit_opens_a_new_repeater_connection() -> TestResult {
    let (addr, connections) = origin(b"http/1.1", |mut stream, _| async move {
        while read_request(&mut stream).await.is_some() {
            let _ = stream.write_all(OK).await;
        }
    })
    .await?;
    let store = WorkspaceStore::open_in_memory()?;
    let slot = ConnectionSlot::default();
    for (idle, opened) in [(None, 1), (None, 1), (Some(60), 2)] {
        let mut settings = ListenerSettings::default();
        settings.timeouts.idle = idle;
        settings.save(&store, SecretChanges::default())?;
        let options = ReplayOptions {
            connection: Some(&slot),
            ..ReplayOptions::default()
        };
        let url = format!("https://localhost:{}/", addr.port());
        replay_with_options(&get(url), &scope(), &store, options).await?;
        assert_eq!(connections.load(Ordering::SeqCst), opened, "{idle:?}");
    }
    Ok(())
}

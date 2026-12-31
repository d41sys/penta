//! Every sender goes through the workspace's upstream proxy, and the saved settings and secrets
//! refuse a send rather than go direct. The fake proxy records what it is asked to reach and
//! never forwards, so a connection the origin does see was a direct one.

use std::collections::BTreeMap;
use std::error::Error;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::in_folder::ProxyInFolder;
use domain::{AuthMacroRecord, BlobStore, EventBus, HeaderList, WorkspaceStore};
use policy::{ActionRisk, EgressPacer, NoiseProfile, PinnedResolver, ScopePolicy};
use proxy::desync::DesyncOptions;
use proxy::group_send::{GroupRequest, GroupSendMode, send_group};
use proxy::race::run_last_byte_race;
use proxy::replay::{
    RedirectMode, ReplayInput, ReplayOptions, ReplayRequest, replay_following_redirects,
};
use proxy::{
    AttackContext, AttackControl, BrowserTlsProfile, CrawlConfig, CrawlOptions, ListenerSettings,
    ProxyConfig, ProxyStartOptions, SecretChanges, Upstream, UpstreamKind, UpstreamRuleSetting,
    WsRepeaterRecorder, WsRepeaterTarget, WsReplayRequest,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

type TestResult = Result<(), Box<dyn Error>>;
type Log = Arc<Mutex<Vec<String>>>;

async fn origin() -> std::io::Result<(SocketAddr, Arc<AtomicUsize>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let hits = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&hits);
    tokio::spawn(async move {
        while let Ok((sock, _)) = listener.accept().await {
            seen.fetch_add(1, Ordering::SeqCst);
            drop(sock);
        }
    });
    Ok((addr, hits))
}

async fn read_head(sock: &mut TcpStream) -> std::io::Result<String> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(sock.read_u8().await?);
    }
    Ok(String::from_utf8_lossy(&head).into_owned())
}

/// An HTTP proxy that is also a SOCKS5 proxy, by the first byte.
async fn serve(mut sock: TcpStream, log: Log) -> std::io::Result<()> {
    let mut first = [0_u8; 1];
    sock.peek(&mut first).await?;
    let asked = if first[0] == 5 {
        let mut hello = [0_u8; 2];
        sock.read_exact(&mut hello).await?;
        let mut methods = vec![0_u8; usize::from(hello[1])];
        sock.read_exact(&mut methods).await?;
        sock.write_all(&[5, 0]).await?;
        let mut request = [0_u8; 4];
        sock.read_exact(&mut request).await?;
        let host = match request[3] {
            1 => {
                let mut ip = [0_u8; 4];
                sock.read_exact(&mut ip).await?;
                std::net::Ipv4Addr::from(ip).to_string()
            }
            3 => {
                let mut name = vec![0_u8; usize::from(sock.read_u8().await?)];
                sock.read_exact(&mut name).await?;
                String::from_utf8_lossy(&name).into_owned()
            }
            _ => return Ok(()),
        };
        let port = sock.read_u16().await?;
        sock.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0]).await?;
        format!("{host}:{port}")
    } else {
        let head = read_head(&mut sock).await?;
        let line = head.lines().next().unwrap_or_default().to_string();
        let answer: &[u8] = if line.starts_with("CONNECT ") {
            b"HTTP/1.1 200 Connection Established\r\n\r\n"
        } else {
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
        };
        sock.write_all(answer).await?;
        line
    };
    if let Ok(mut log) = log.lock() {
        log.push(asked);
    }
    Ok(())
}

async fn upstream_proxy() -> std::io::Result<(SocketAddr, Log)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let log: Log = Arc::default();
    let seen = Arc::clone(&log);
    tokio::spawn(async move {
        while let Ok((sock, _)) = listener.accept().await {
            tokio::spawn(serve(sock, Arc::clone(&seen)));
        }
    });
    Ok((addr, log))
}

fn logged(log: &Log) -> Vec<String> {
    log.lock().map(|l| l.clone()).unwrap_or_default()
}

fn rule(kind: UpstreamKind, host: &str, port: u16) -> UpstreamRuleSetting {
    UpstreamRuleSetting {
        id: "corp".to_string(),
        enabled: true,
        destination: "*".to_string(),
        kind,
        proxy_host: host.to_string(),
        proxy_port: port,
        username: String::new(),
        proxy_ca: String::new(),
    }
}

fn through(kind: UpstreamKind, host: &str, port: u16) -> ListenerSettings {
    ListenerSettings {
        upstream_rules: vec![rule(kind, host, port)],
        ..ListenerSettings::default()
    }
}

fn get(url: String) -> ReplayRequest {
    ReplayRequest {
        method: "GET".to_string(),
        url,
        headers: HeaderList::new(),
        body: Vec::new(),
    }
}

/// Send `request` to the listener at `proxy` and read its answer.
async fn ask(proxy: SocketAddr, request: &str) -> std::io::Result<String> {
    let mut client = TcpStream::connect(proxy).await?;
    client.write_all(request.as_bytes()).await?;
    let mut answer = vec![0_u8; 4096];
    let n = tokio::time::timeout(Duration::from_secs(5), client.read(&mut answer))
        .await
        .unwrap_or(Ok(0))?;
    Ok(String::from_utf8_lossy(&answer[..n]).into_owned())
}

const SENDERS: &[&str] = &[
    "replay",
    "verbatim",
    "group",
    "race burst",
    "last byte race",
    "desync",
    "listener http",
    "listener websocket",
    "listener passthrough",
    "websocket repeater",
    "websocket replay",
    "tls assess",
    "tls profile",
    "socks5 listener",
    "crawler",
    "api probes",
    "session macro",
    "enrich",
];

/// Make `sender` try to reach `target`. What comes back does not matter here: the fake proxy
/// never forwards.
async fn send(
    sender: &str,
    target: SocketAddr,
    store: &WorkspaceStore,
    upstream: Upstream,
) -> TestResult {
    let policy = ScopePolicy::new(vec![target.to_string()], vec![], true);
    let http = format!("http://{target}/x");
    let ws = format!("ws://{target}/ws");
    let request = get(http.clone());
    let resolver = PinnedResolver::from_system()?;
    let pacer = EgressPacer::from_profile(NoiseProfile::Off);
    let dir = tempfile::tempdir()?;
    let blobs = BlobStore::open(dir.path().join("blobs"))?;
    let bus = EventBus::new();
    match sender {
        "replay" => {
            let _ = proxy::replay_request(&request, &policy, store, None, None).await;
        }
        "verbatim" => {
            let _ = replay_following_redirects(
                ReplayInput::Verbatim {
                    url: &http,
                    raw: b"GET /x HTTP/1.1\r\nHost: x\r\n\r\n",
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
                request: request.clone(),
                redirect: RedirectMode::Never,
                redirect_cookies: false,
            };
            let _ = send_group(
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
                &proxy::ReplayOptions::default(),
                Duration::from_secs(2),
            )
            .await;
        }
        "desync" => {
            let ctx = AttackContext {
                policy: &policy,
                pacer: &pacer,
                store,
                blobs: None,
                bus: None,
                sessions: None,
            };
            let options = DesyncOptions {
                timeout_ms: 500,
                ..DesyncOptions::default()
            };
            proxy::desync::run_desync_scan(
                &[request],
                options,
                ctx,
                &AttackControl::default(),
                |_| {},
            )
            .await;
        }
        "listener http" | "listener websocket" | "listener passthrough" => {
            let mut settings = ListenerSettings::load(store)?;
            if sender == "listener passthrough" {
                settings.tls_passthrough = vec![target.ip().to_string()];
                settings.save(store, SecretChanges::default())?;
            }
            let running = proxy::start_proxy_with_options(
                ProxyConfig {
                    listen_addr: "127.0.0.1:0".to_string(),
                    ..ProxyConfig::default()
                },
                policy,
                store.clone(),
                blobs,
                bus,
                "everywhere",
                ProxyStartOptions::default().with_ca_dir(dir.path().join("ca")),
            )
            .await?;
            let asked = match sender {
                "listener http" => format!("GET {http} HTTP/1.1\r\nHost: {target}\r\n\r\n"),
                "listener websocket" => format!(
                    "GET http://{target}/ws HTTP/1.1\r\nHost: {target}\r\n\
                     Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\n\
                     Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
                ),
                _ => format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n"),
            };
            ask(running.addr, &asked).await?;
            running.shutdown().await;
        }
        "websocket repeater" => {
            let _ = proxy::open_ws_repeater(
                &WsRepeaterTarget {
                    url: ws,
                    headers: HeaderList::new(),
                    connect_timeout_ms: 2_000,
                },
                &policy,
                &resolver,
                WsRepeaterRecorder {
                    store: store.clone(),
                    blobs,
                    bus,
                    source_connection_id: None,
                },
            )
            .await;
        }
        "websocket replay" => {
            let _ =
                proxy::execute_ws_replay(&WsReplayRequest::text(&ws, "ping"), &policy, &upstream)
                    .await;
        }
        "tls assess" => {
            let _ = proxy::assess_tls("127.0.0.1", target.port(), &policy, &upstream, &pacer).await;
        }
        "tls profile" => {
            let connector = BrowserTlsProfile::Default.build_pinned_connector(resolver, &[])?;
            let _ = connector
                .connect(
                    &policy,
                    &upstream,
                    "127.0.0.1",
                    target.port(),
                    ActionRisk::Passive,
                )
                .await;
        }
        "socks5 listener" => {
            let mut socks =
                proxy::start_socks5_proxy("127.0.0.1:0", Arc::new(policy), upstream, bus).await?;
            let mut client = TcpStream::connect(socks.listen_addr).await?;
            client.write_all(&[5, 1, 0]).await?;
            let mut chosen = [0_u8; 2];
            client.read_exact(&mut chosen).await?;
            let mut connect = vec![5, 1, 0, 1, 127, 0, 0, 1];
            connect.extend_from_slice(&target.port().to_be_bytes());
            client.write_all(&connect).await?;
            let mut reply = [0_u8; 10];
            let _ = client.read_exact(&mut reply).await;
            socks.shutdown().await;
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
        "session macro" => {
            let record = AuthMacroRecord {
                id: "login".to_string(),
                name: "login".to_string(),
                login_method: "POST".to_string(),
                login_url: http,
                login_body: "{}".to_string(),
                extract_kind: "json".to_string(),
                extract_pattern: "/token".to_string(),
                inject_header: "Authorization".to_string(),
                inject_prefix: "Bearer ".to_string(),
                enabled: true,
                updated_at_ms: 1,
            };
            let _ = proxy::execute_auth_macro(&record, &policy, store, None, None).await;
        }
        "enrich" => {
            let _ = proxy::enrich_asset_target(&http, &policy, store, None, None).await;
        }
        other => return Err(format!("no such sender: {other}").into()),
    }
    Ok(())
}

#[tokio::test]
async fn every_sender_goes_through_the_upstream_proxy() -> TestResult {
    let mut wrong = Vec::new();
    for kind in [UpstreamKind::Http, UpstreamKind::Socks5] {
        for sender in SENDERS {
            let (target, direct) = origin().await?;
            let (proxy, log) = upstream_proxy().await?;
            let store = WorkspaceStore::open_in_memory()?;
            let upstream =
                through(kind, "127.0.0.1", proxy.port()).save(&store, SecretChanges::default())?;
            send(sender, target, &store, upstream).await?;
            tokio::time::sleep(Duration::from_millis(50)).await;
            let asked = logged(&log);
            let authority = target.to_string();
            if !asked.iter().any(|line| line.contains(&authority))
                || direct.load(Ordering::SeqCst) != 0
            {
                wrong.push(format!(
                    "{sender} via {kind:?}: proxy saw {asked:?}, {} direct connections",
                    direct.load(Ordering::SeqCst)
                ));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
    Ok(())
}

/// A listener that relays what is out of scope, with one proxy rule for `destination`.
async fn relaying(destination: &str, proxy: SocketAddr) -> Result<ProxyInFolder, Box<dyn Error>> {
    let dir = tempfile::tempdir()?;
    let store = WorkspaceStore::open_in_memory()?;
    let mut settings = through(UpstreamKind::Http, "127.0.0.1", proxy.port());
    settings.upstream_rules[0].destination = destination.to_string();
    settings.save(&store, SecretChanges::default())?;
    let running = proxy::start_proxy_with_options(
        ProxyConfig {
            listen_addr: "127.0.0.1:0".to_string(),
            ..ProxyConfig::default()
        },
        ScopePolicy::new(vec!["elsewhere.invalid".to_string()], vec![], true),
        store,
        BlobStore::open(dir.path().join("blobs"))?,
        EventBus::new(),
        "everywhere",
        ProxyStartOptions::default()
            .with_ca_dir(dir.path().join("ca"))
            .with_passthrough_out_of_scope(true),
    )
    .await?;
    Ok(ProxyInFolder::new(running, dir))
}

#[tokio::test]
async fn out_of_scope_traffic_follows_the_rule_that_matches_it() -> TestResult {
    let connect = |to: &str| format!("CONNECT {to} HTTP/1.1\r\nHost: {to}\r\n\r\n");
    for (destination, matches) in [("127.0.0.1", true), ("*.client.example", false)] {
        let (target, direct) = origin().await?;
        let (proxy, log) = upstream_proxy().await?;
        let running = relaying(destination, proxy).await?;
        let answer = ask(running.addr, &connect(&target.to_string())).await?;
        tokio::time::sleep(Duration::from_millis(50)).await;
        running.shutdown().await;
        assert!(
            answer.starts_with("HTTP/1.1 200"),
            "{destination}: {answer}"
        );
        assert_eq!(direct.load(Ordering::SeqCst), usize::from(!matches));
        assert_eq!(
            logged(&log).len(),
            usize::from(matches),
            "{:?}",
            logged(&log)
        );
    }
    // The address rules hold through a proxy too.
    let (proxy, log) = upstream_proxy().await?;
    let running = relaying("*", proxy).await?;
    for refused in ["10.0.0.1:80", "169.254.169.254:80"] {
        let answer = ask(running.addr, &connect(refused)).await?;
        assert!(answer.starts_with("HTTP/1.1 403"), "{refused}: {answer}");
    }
    let unresolved = ask(running.addr, &connect("cdn.invalid:443")).await?;
    assert!(unresolved.starts_with("HTTP/1.1 502"), "{unresolved}");
    running.shutdown().await;
    assert_eq!(logged(&log), Vec::<String>::new());
    Ok(())
}

#[tokio::test]
async fn a_proxy_rule_naming_the_listener_itself_is_refused() -> TestResult {
    let store = WorkspaceStore::open_in_memory()?;
    for host in [
        "localhost",
        "127.0.0.1",
        "127.0.0.2",
        "127.1",
        "::1",
        "::ffff:127.0.0.1",
        "0.0.0.0",
    ] {
        let settings = through(UpstreamKind::Socks5, host, 8788);
        // Refused by the settings or by the proxy entry itself; never saved.
        assert!(
            settings.save(&store, SecretChanges::default()).is_err(),
            "{host} was saved"
        );
    }
    let looped = through(UpstreamKind::Http, "127.0.0.1", 8788);
    let error = looped
        .save(&store, SecretChanges::default())
        .err()
        .ok_or("saved a loop")?;
    assert!(
        error.contains("'*'") && error.contains("Penta itself"),
        "{error}"
    );
    store.set_kv(
        proxy::LISTENER_SETTINGS_KEY,
        &serde_json::to_string(&looped)?,
        1,
    )?;
    assert!(Upstream::load(&store).is_err());

    // The port the listener binds may differ from the saved one.
    let free = TcpListener::bind("127.0.0.1:0").await?.local_addr()?.port();
    let store = WorkspaceStore::open_in_memory()?;
    let upstream =
        through(UpstreamKind::Http, "localhost", free).save(&store, SecretChanges::default())?;
    let dir = tempfile::tempdir()?;
    let dir = dir.path();
    let start = |listen_addr: String, upstream: Upstream| async move {
        proxy::start_proxy_with_options(
            ProxyConfig {
                listen_addr,
                ..ProxyConfig::default()
            },
            ScopePolicy::new(vec![], vec![], true),
            WorkspaceStore::open_in_memory().map_err(std::io::Error::other)?,
            BlobStore::open(dir.join("blobs")).map_err(std::io::Error::other)?,
            EventBus::new(),
            "everywhere",
            ProxyStartOptions::default()
                .with_ca_dir(dir.join("ca"))
                .with_upstream(upstream),
        )
        .await
    };
    let refused = start(format!("127.0.0.1:{free}"), upstream.clone()).await;
    assert!(
        matches!(refused, Err(proxy::ProxyError::Upstream(_))),
        "the listener started as its own proxy"
    );
    let running = start("127.0.0.1:0".to_string(), Upstream::direct()).await?;
    let own = through(UpstreamKind::Http, "127.0.0.1", running.addr.port())
        .save(&WorkspaceStore::open_in_memory()?, SecretChanges::default())?;
    assert!(running.update_upstream(own).is_err());
    assert!(!running.chains_upstream(), "the refused value was applied");
    running.update_upstream(upstream)?;
    assert!(running.chains_upstream());
    running.shutdown().await;

    let mut socks = proxy::start_socks5_proxy(
        "127.0.0.1:0",
        Arc::new(ScopePolicy::new(vec![], vec![], true)),
        Upstream::direct(),
        EventBus::new(),
    )
    .await?;
    let own = through(UpstreamKind::Socks5, "127.0.0.1", socks.listen_addr.port())
        .save(&WorkspaceStore::open_in_memory()?, SecretChanges::default())?;
    assert!(socks.update_upstream(own).is_err());
    socks.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn a_name_only_the_proxy_knows_goes_to_it_and_fails_without_one() -> TestResult {
    let (proxy, log) = upstream_proxy().await?;
    let url = "http://intranet.invalid/x".to_string();
    // No loopback lab switch: a saved proxy on this machine is allowed all the same.
    let policy = ScopePolicy::new(vec!["intranet.invalid".to_string()], vec![], false);
    let store = WorkspaceStore::open_in_memory()?;
    assert!(
        proxy::replay_request(&get(url.clone()), &policy, &store, None, None)
            .await
            .is_err()
    );
    through(UpstreamKind::Http, "127.0.0.1", proxy.port())
        .save(&store, SecretChanges::default())?;
    let answer = proxy::replay_request(&get(url), &policy, &store, None, None).await?;
    assert_eq!(answer.body_utf8, "ok");
    assert!(
        logged(&log)[0].contains("http://intranet.invalid:80/x"),
        "{:?}",
        logged(&log)
    );
    Ok(())
}

#[tokio::test]
async fn a_saved_proxy_may_be_private_but_not_link_local_metadata_or_denied() -> TestResult {
    let resolver = PinnedResolver::from_system()?;
    let policy = ScopePolicy::new(
        vec!["93.184.215.14".to_string()],
        vec!["denied.invalid".to_string(), "10.9.9.9".to_string()],
        false,
    );
    let route = async |host: &str| {
        let upstream = through(UpstreamKind::Http, host, 3128).save(
            &WorkspaceStore::open_in_memory().map_err(|e| e.to_string())?,
            SecretChanges::default(),
        )?;
        proxy::route(
            &policy,
            &resolver,
            None,
            &upstream,
            "93.184.215.14",
            80,
            ActionRisk::Passive,
        )
        .await
        .map(|_| ())
        .map_err(|e| e.to_string())
    };
    for host in ["10.0.0.1", "192.168.1.1", "127.0.0.1", "100.64.0.1"] {
        route(host).await?;
    }
    for host in [
        "169.254.1.1",
        "169.254.169.254",
        "fd00:ec2::254",
        "0.0.0.0",
        "10.9.9.9",
        "denied.invalid",
    ] {
        assert!(route(host).await.is_err(), "{host} was accepted");
    }
    Ok(())
}

/// An error from a send or a load, with the origin never reached.
async fn refused(store: &WorkspaceStore) -> Result<String, Box<dyn Error>> {
    let (target, direct) = origin().await?;
    let policy = ScopePolicy::new(vec![target.to_string()], vec![], true);
    let sent = proxy::replay_request(
        &get(format!("http://{target}/x")),
        &policy,
        store,
        None,
        None,
    )
    .await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(direct.load(Ordering::SeqCst), 0);
    Ok(sent.err().ok_or("the send went through")?.to_string())
}

#[tokio::test]
async fn unreadable_settings_and_missing_secrets_refuse_the_send() -> TestResult {
    let dir = tempfile::tempdir()?;
    let store = WorkspaceStore::open(dir.path().join("workspace.db"))?;

    store.set_kv(proxy::LISTENER_SETTINGS_KEY, "{not json", 1)?;
    assert!(refused(&store).await?.contains("unreadable"));

    let mut settings = through(UpstreamKind::Http, "127.0.0.1", 9);
    settings.upstream_rules[0].username = "operator".to_string();
    store.set_kv(
        proxy::LISTENER_SETTINGS_KEY,
        &serde_json::to_string(&settings)?,
        1,
    )?;
    assert!(refused(&store).await?.contains("password"));

    let settings = ListenerSettings {
        client_certs: vec![proxy::ClientCertSetting {
            id: "gone".to_string(),
            enabled: true,
            destination: "*".to_string(),
            subject: String::new(),
        }],
        ..ListenerSettings::default()
    };
    store.set_kv(
        proxy::LISTENER_SETTINGS_KEY,
        &serde_json::to_string(&settings)?,
        1,
    )?;
    assert!(refused(&store).await?.contains("client certificate"));
    Ok(())
}

#[test]
fn secrets_stay_in_owner_only_files() -> TestResult {
    let dir = tempfile::tempdir()?;
    let store = WorkspaceStore::open(dir.path().join("workspace.db"))?;
    let certified = rcgen::generate_simple_self_signed(vec!["client".to_string()])?;
    let key_pem = certified.key_pair.serialize_pem();
    let key_line = key_pem.lines().nth(1).ok_or("no key body")?.to_string();
    let identity =
        proxy::ClientIdentity::from_pem(certified.cert.pem().as_bytes(), key_pem.as_bytes())?;

    let mut settings = through(UpstreamKind::Http, "127.0.0.1", 9);
    settings.upstream_rules[0].username = "operator".to_string();
    settings.client_certs = vec![proxy::ClientCertSetting {
        id: "lab".to_string(),
        enabled: true,
        destination: "*".to_string(),
        subject: "client".to_string(),
    }];
    let changes = SecretChanges {
        passwords: BTreeMap::from([("corp".to_string(), "hunter2-secret".to_string())]),
        client_certs: BTreeMap::from([("lab".to_string(), identity)]),
    };
    let debug_changes = format!("{changes:?}");
    let saved = settings.save(&store, changes)?;
    let loaded = Upstream::load(&store)?;

    let kv = store
        .get_kv(proxy::LISTENER_SETTINGS_KEY)?
        .ok_or("nothing saved")?;
    for shown in [
        kv,
        debug_changes,
        format!("{saved:?}"),
        format!("{loaded:?}"),
        format!("{settings:?}"),
    ] {
        assert!(!shown.contains("hunter2-secret"), "{shown}");
        assert!(!shown.contains(&key_line), "{shown}");
    }
    assert!(matches!(
        loaded.client_identity_for("any.host", 443),
        Ok(Some(_))
    ));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        for name in [
            ".penta-vault-proxy-auth.json",
            ".penta-vault-client-cert-lab.pem",
        ] {
            let mode = std::fs::metadata(saved_in(dir.path())?.join(name))?
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600, "{name}");
        }
    }

    // A rule with a username whose password was removed refuses.
    let changes = SecretChanges {
        passwords: BTreeMap::from([("corp".to_string(), String::new())]),
        client_certs: BTreeMap::new(),
    };
    let failed = settings
        .save(&store, changes)
        .err()
        .ok_or("saved without")?;
    assert!(!failed.contains("hunter2-secret"), "{failed}");
    Ok(())
}

#[tokio::test]
async fn a_request_held_at_intercept_follows_the_settings_at_forward() -> TestResult {
    let (target, direct) = origin().await?;
    let (proxy, log) = upstream_proxy().await?;
    let dir = tempfile::tempdir()?;
    let running = proxy::start_proxy_with_options(
        ProxyConfig {
            listen_addr: "127.0.0.1:0".to_string(),
            ..ProxyConfig::default()
        },
        ScopePolicy::new(vec![target.to_string()], vec![], true),
        WorkspaceStore::open_in_memory()?,
        BlobStore::open(dir.path().join("blobs"))?,
        EventBus::new(),
        "everywhere",
        ProxyStartOptions::default().with_ca_dir(dir.path().join("ca")),
    )
    .await?;
    running.intercept.set_enabled(true);
    let address = running.addr;
    let client = tokio::spawn(async move {
        ask(
            address,
            &format!("GET http://{target}/held HTTP/1.1\r\nHost: {target}\r\n\r\n"),
        )
        .await
    });
    let held = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Some(held) = running.intercept.list_pending().first() {
                break held.id;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await?;
    let upstream = through(UpstreamKind::Http, "127.0.0.1", proxy.port())
        .save(&WorkspaceStore::open_in_memory()?, SecretChanges::default())?;
    running.update_upstream(upstream)?;
    running.intercept.resolve(
        held,
        proxy::InterceptResolution::Forward {
            intercept_response: false,
        },
    )?;
    let answer = client.await??;
    running.shutdown().await;
    assert_eq!(direct.load(Ordering::SeqCst), 0, "sent direct: {answer}");
    assert_eq!(logged(&log).len(), 1, "{answer}");
    Ok(())
}

#[tokio::test]
async fn a_host_name_cannot_write_into_the_proxy_request() -> TestResult {
    let (proxy, log) = upstream_proxy().await?;
    let upstream = through(UpstreamKind::Http, "127.0.0.1", proxy.port())
        .save(&WorkspaceStore::open_in_memory()?, SecretChanges::default())?;
    let policy = ScopePolicy::new(vec![], vec![], false).for_operator();
    let mut socks =
        proxy::start_socks5_proxy("127.0.0.1:0", Arc::new(policy), upstream, EventBus::new())
            .await?;
    for name in [
        "x HTTP/1.1\r\n\r\nGET http://169.254.169.254/ HTTP/1.1\r\nX: y",
        "169.254.169.254 ",
    ] {
        let mut client = TcpStream::connect(socks.listen_addr).await?;
        client.write_all(&[5, 1, 0]).await?;
        let mut chosen = [0_u8; 2];
        client.read_exact(&mut chosen).await?;
        let mut connect = vec![5, 1, 0, 3, u8::try_from(name.len())?];
        connect.extend_from_slice(name.as_bytes());
        connect.extend_from_slice(&80_u16.to_be_bytes());
        client.write_all(&connect).await?;
        let mut reply = [0_u8; 10];
        let _ = client.read_exact(&mut reply).await;
        assert_ne!(reply[1], 0, "{name:?} was connected");
    }
    socks.shutdown().await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(logged(&log), Vec::<String>::new());
    Ok(())
}

/// A store in its own folder, with a password saved for one proxy rule.
fn with_saved_password()
-> Result<(tempfile::TempDir, WorkspaceStore, ListenerSettings), Box<dyn Error>> {
    let dir = tempfile::tempdir()?;
    let store = WorkspaceStore::open(dir.path().join("workspace.db"))?;
    let mut settings = through(UpstreamKind::Http, "proxy.one.invalid", 3128);
    settings.upstream_rules[0].username = "operator".to_string();
    settings.save(
        &store,
        SecretChanges {
            passwords: BTreeMap::from([("corp".to_string(), "first-secret".to_string())]),
            client_certs: BTreeMap::new(),
        },
    )?;
    Ok((dir, store, settings))
}

#[tokio::test]
async fn a_password_is_only_sent_to_the_proxy_it_was_typed_for() -> TestResult {
    let (dir, store, settings) = with_saved_password()?;
    for (host, port) in [("proxy.two.invalid", 3128), ("proxy.one.invalid", 8080)] {
        let mut moved = settings.clone();
        moved.upstream_rules[0].proxy_host = host.to_string();
        moved.upstream_rules[0].proxy_port = port;
        // Settings that did not come through `save`, as a restored workspace brings them.
        store.set_kv(
            proxy::LISTENER_SETTINGS_KEY,
            &serde_json::to_string(&moved)?,
            1,
        )?;
        let sent = refused(&store).await?;
        assert!(sent.contains("again"), "{sent}");
        store.set_kv(
            proxy::LISTENER_SETTINGS_KEY,
            &serde_json::to_string(&settings)?,
            1,
        )?;
        for enabled in [true, false] {
            moved.upstream_rules[0].enabled = enabled;
            let saved = moved
                .save(&store, SecretChanges::default())
                .err()
                .ok_or("saved")?;
            assert!(saved.contains("again"), "{saved}");
        }
        assert!(
            Upstream::load(&store).is_ok(),
            "the refused save changed something"
        );
    }
    // A password file from before the proxy was recorded with it.
    std::fs::write(
        saved_in(dir.path())?.join(".penta-vault-proxy-auth.json"),
        r#"{"corp":"first-secret"}"#,
    )?;
    let old = refused(&store).await?;
    assert!(
        old.contains("again") && !old.contains("first-secret"),
        "{old}"
    );
    settings.save(
        &store,
        SecretChanges {
            passwords: BTreeMap::from([("corp".to_string(), "second-secret".to_string())]),
            client_certs: BTreeMap::new(),
        },
    )?;
    assert!(Upstream::load(&store).is_ok());
    Ok(())
}

#[test]
fn saving_removes_keys_no_certificate_setting_lists() -> TestResult {
    let (dir, store, settings) = with_saved_password()?;
    let leftovers = [
        ".penta-vault-client-cert-gone.pem",
        ".penta-vault-client-cert-gone.pem.tmp-1-0",
        ".penta-vault-proxy-auth.json.tmp-1-1",
    ];
    for name in leftovers {
        std::fs::write(saved_in(dir.path())?.join(name), "key")?;
    }
    settings.save(&store, SecretChanges::default())?;
    for name in leftovers {
        assert!(!saved_in(dir.path())?.join(name).exists(), "{name} is left");
    }
    assert!(
        saved_in(dir.path())?
            .join(".penta-vault-proxy-auth.json")
            .exists()
    );
    Ok(())
}

#[test]
fn ids_that_differ_only_in_case_are_refused() -> TestResult {
    let mut settings = through(UpstreamKind::Http, "127.0.0.1", 9);
    let mut second = settings.upstream_rules[0].clone();
    second.id = "CORP".to_string();
    settings.upstream_rules.push(second);
    let store = WorkspaceStore::open_in_memory()?;
    assert!(settings.save(&store, SecretChanges::default()).is_err());
    Ok(())
}

/// Send a request to `target` with what the workspace saved; the reason when it is refused.
/// An allowed send that the fake proxy or origin leaves unanswered is `None`.
async fn attempt(store: &WorkspaceStore, target: SocketAddr) -> Option<String> {
    let policy = ScopePolicy::new(vec![target.to_string()], vec![], true);
    let sent = proxy::replay_request(
        &get(format!("http://{target}/x")),
        &policy,
        store,
        None,
        None,
    )
    .await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    sent.err()
        .map(|e| e.to_string())
        .filter(|e| e.contains("again") || e.contains("client certificate"))
}

/// Settings as a workspace restored without its secret files brings them.
fn restored(store: &WorkspaceStore, settings: &ListenerSettings) -> TestResult {
    store.set_kv(
        proxy::LISTENER_SETTINGS_KEY,
        &serde_json::to_string(settings)?,
        1,
    )?;
    Ok(())
}

fn password(id: &str) -> SecretChanges {
    SecretChanges {
        passwords: BTreeMap::from([(id.to_string(), "typed-secret".to_string())]),
        client_certs: BTreeMap::new(),
    }
}

fn signed_in(id: &str, to: SocketAddr, proxy: SocketAddr) -> UpstreamRuleSetting {
    UpstreamRuleSetting {
        id: id.to_string(),
        destination: to.to_string(),
        username: "operator".to_string(),
        proxy_ca: String::new(),
        ..rule(UpstreamKind::Http, "127.0.0.1", proxy.port())
    }
}

#[tokio::test]
async fn a_rule_missing_its_password_refuses_only_its_own_destinations() -> TestResult {
    let dir = tempfile::tempdir()?;
    let store = WorkspaceStore::open(dir.path().join("workspace.db"))?;
    let (proxy, log) = upstream_proxy().await?;
    let (a, a_direct) = origin().await?;
    let (b, b_direct) = origin().await?;
    let (other, other_direct) = origin().await?;
    let settings = ListenerSettings {
        upstream_rules: vec![
            signed_in("a", a, proxy),
            signed_in("b", b, proxy),
            // A later rule must not take over what an incomplete one matches.
            UpstreamRuleSetting {
                id: "rest".to_string(),
                ..rule(UpstreamKind::Direct, "", 0)
            },
        ],
        ..ListenerSettings::default()
    };
    restored(&store, &settings)?;
    for target in [a, b] {
        let reason = attempt(&store, target).await.ok_or("sent")?;
        assert!(reason.contains("again"), "{reason}");
    }
    assert_eq!(attempt(&store, other).await, None);
    assert!(other_direct.load(Ordering::SeqCst) > 0);
    assert_eq!(logged(&log), Vec::<String>::new());

    settings.save(&store, password("a"))?;
    assert_eq!(attempt(&store, a).await, None);
    assert!(!logged(&log).is_empty());
    assert!(attempt(&store, b).await.is_some());

    let mut disabled = settings.clone();
    disabled.upstream_rules[1].enabled = false;
    let mut removed = settings.clone();
    removed.upstream_rules.remove(1);
    let mut reordered = settings.clone();
    reordered.upstream_rules.swap(0, 1);
    for edit in [&reordered, &disabled, &removed] {
        restored(&store, &settings)?;
        edit.save(&store, SecretChanges::default())?;
    }
    // Switching an incomplete rule on, or editing it, needs the password.
    restored(&store, &disabled)?;
    let mut edited = settings.clone();
    edited.upstream_rules[1].username = "someone".to_string();
    for edit in [&settings, &edited] {
        let refused = edit
            .save(&store, SecretChanges::default())
            .err()
            .ok_or("saved")?;
        assert!(refused.contains("again"), "{refused}");
    }
    assert_eq!(
        a_direct.load(Ordering::SeqCst) + b_direct.load(Ordering::SeqCst),
        0
    );
    Ok(())
}

#[tokio::test]
async fn a_certificate_missing_its_key_refuses_only_its_own_destinations() -> TestResult {
    let dir = tempfile::tempdir()?;
    let store = WorkspaceStore::open(dir.path().join("workspace.db"))?;
    let (proxy, log) = upstream_proxy().await?;
    let (a, a_direct) = origin().await?;
    let (b, b_direct) = origin().await?;
    let (other, other_direct) = origin().await?;
    let settings = ListenerSettings {
        upstream_rules: vec![signed_in("a", a, proxy)],
        client_certs: vec![proxy::ClientCertSetting {
            id: "lab".to_string(),
            enabled: true,
            destination: b.to_string(),
            subject: "client".to_string(),
        }],
        ..ListenerSettings::default()
    };
    restored(&store, &settings)?;
    let reason = attempt(&store, a).await.ok_or("sent")?;
    assert!(reason.contains("again"), "{reason}");
    let reason = attempt(&store, b).await.ok_or("sent")?;
    assert!(reason.contains("client certificate"), "{reason}");
    assert_eq!(attempt(&store, other).await, None);
    assert!(other_direct.load(Ordering::SeqCst) > 0);
    assert_eq!(logged(&log), Vec::<String>::new());

    settings.save(&store, password("a"))?;
    assert_eq!(attempt(&store, a).await, None);
    assert!(attempt(&store, b).await.is_some());

    let mut disabled = settings.clone();
    disabled.client_certs[0].enabled = false;
    let mut removed = settings.clone();
    removed.client_certs.clear();
    for edit in [&disabled, &removed] {
        restored(&store, &settings)?;
        edit.save(&store, SecretChanges::default())?;
    }
    restored(&store, &disabled)?;
    let refused = settings
        .save(&store, SecretChanges::default())
        .err()
        .ok_or("saved")?;
    assert!(refused.contains("client certificate"), "{refused}");
    assert_eq!(
        a_direct.load(Ordering::SeqCst) + b_direct.load(Ordering::SeqCst),
        0
    );
    Ok(())
}

#[test]
fn spaces_around_the_listener_address_do_not_hide_it() {
    let bound = SocketAddr::from(([127, 0, 0, 1], 8788));
    for host in [" 127.0.0.1 ", "localhost\t", " [::1] "] {
        let settings = through(UpstreamKind::Http, host, 8788);
        assert!(settings.check_listener(bound).is_err(), "{host:?}");
    }
}

/// The folder the secrets of the workspace in `dir` are saved in.
fn saved_in(dir: &std::path::Path) -> Result<std::path::PathBuf, &'static str> {
    proxy::secret_folder(dir).ok_or("no home")
}

/// The proxy password and client certificate files saved for the workspace in `dir`.
fn secret_files(
    dir: &std::path::Path,
) -> Result<BTreeMap<String, Vec<u8>>, Box<dyn std::error::Error>> {
    Ok(std::fs::read_dir(saved_in(dir)?)?
        .filter_map(Result::ok)
        .map(|e| (e.file_name().to_string_lossy().into_owned(), e.path()))
        .filter(|(name, _)| name.starts_with(".penta-vault-"))
        .map(|(name, path)| Ok((name, std::fs::read(path)?)))
        .collect::<std::io::Result<_>>()?)
}

/// A workspace moved to another folder has its proxy settings off until they are allowed.
#[test]
fn a_save_keeps_the_secrets_of_settings_that_are_off() -> TestResult {
    let key = rcgen::KeyPair::generate()?;
    let cert = rcgen::CertificateParams::new(vec!["client".to_string()])?.self_signed(&key)?;
    let identity =
        proxy::ClientIdentity::from_pem(cert.pem().as_bytes(), key.serialize_pem().as_bytes())?;
    let (old, store, mut settings) = with_saved_password()?;
    settings.client_certs = vec![proxy::ClientCertSetting {
        id: "lab".to_string(),
        enabled: true,
        destination: "*".to_string(),
        subject: "client".to_string(),
    }];
    settings.save(
        &store,
        SecretChanges {
            passwords: BTreeMap::new(),
            client_certs: BTreeMap::from([("lab".to_string(), identity)]),
        },
    )?;
    drop(store);
    let elsewhere = tempfile::tempdir()?;
    let dir = elsewhere.path().join("moved");
    let before = saved_in(old.path())?;
    std::fs::rename(&old, &dir)?;
    // The secrets are put where the moved workspace's are, so that a save has some to keep.
    std::fs::rename(before, saved_in(&dir)?)?;
    let secrets = secret_files(&dir)?;
    // The passwords, the certificate and the destination it was saved for.
    assert_eq!(secrets.len(), 3, "{:?}", secrets.keys());

    let store = WorkspaceStore::open(dir.join("workspace.db"))?;
    let mut shown = ListenerSettings::load(&store)?;
    assert!(shown.upstream_rules.is_empty() && shown.client_certs.is_empty());
    shown.invisible_tls_port = 8443;
    shown.save(&store, SecretChanges::default())?;
    assert!(secret_files(&dir)? == secrets, "after another port");

    let mut added = shown.clone();
    let mut rule = rule(UpstreamKind::Http, "proxy.two.invalid", 8080);
    rule.id = "new".to_string();
    rule.username = "operator".to_string();
    added.upstream_rules.push(rule);
    let refused = added.save(&store, password("new")).err().ok_or("saved")?;
    assert!(refused.contains("allow it first"), "{refused}");
    assert!(secret_files(&dir)? == secrets, "after a refused save");

    for grant in store.inactive_grants()? {
        assert!(store.accept_grant(&grant.digest)?);
    }
    settings.invisible_tls_port = 8443;
    assert_eq!(ListenerSettings::load(&store)?, settings);
    settings.save(&store, SecretChanges::default())?;
    assert!(secret_files(&dir)? == secrets, "after they were allowed");
    Ok(())
}

#[test]
fn a_leftover_that_cannot_be_removed_does_not_fail_a_saved_change() -> TestResult {
    let (dir, store, mut settings) = with_saved_password()?;
    std::fs::create_dir(saved_in(dir.path())?.join(".penta-vault-client-cert-stuck.pem"))?;
    settings.tls_passthrough = vec!["pinned.example".to_string()];
    settings.save(&store, SecretChanges::default())?;
    assert_eq!(ListenerSettings::load(&store)?, settings);
    Ok(())
}

/// Whether the workspace's settings give `host` a certificate.
fn presented(store: &WorkspaceStore, host: &str) -> Result<bool, String> {
    Upstream::load(store)?
        .client_identity_for(host, 443)
        .map(|identity| identity.is_some())
        .map_err(str::to_string)
}

#[test]
fn a_certificate_is_not_presented_to_a_destination_it_was_not_saved_for() -> TestResult {
    let key = rcgen::KeyPair::generate()?;
    let cert = rcgen::CertificateParams::new(vec!["client".to_string()])?.self_signed(&key)?;
    let identity =
        proxy::ClientIdentity::from_pem(cert.pem().as_bytes(), key.serialize_pem().as_bytes())?;
    let dir = tempfile::tempdir()?;
    let store = WorkspaceStore::open(dir.path().join("workspace.db"))?;
    let mut settings = ListenerSettings {
        client_certs: vec![proxy::ClientCertSetting {
            id: "lab".to_string(),
            enabled: true,
            destination: "a.example".to_string(),
            subject: "client".to_string(),
        }],
        ..ListenerSettings::default()
    };
    settings.save(
        &store,
        SecretChanges {
            passwords: BTreeMap::new(),
            client_certs: BTreeMap::from([("lab".to_string(), identity)]),
        },
    )?;
    // Settings that did not come through `save`, as another workspace at this path brings.
    let mut wider = settings.clone();
    wider.client_certs[0].destination = "*".to_string();
    let put = |settings: &ListenerSettings| -> TestResult {
        let json = serde_json::to_string(settings)?;
        Ok(store.set_kv(proxy::LISTENER_SETTINGS_KEY, &json, 1)?)
    };
    put(&wider)?;
    let loaded = Upstream::load(&store)?;
    let refused = loaded
        .client_identity_for("any.host", 443)
        .err()
        .ok_or("presented")?;
    assert!(refused.contains("import it again"), "{refused}");

    // One in the new place with no destination recorded goes nowhere.
    let binding = saved_in(dir.path())?.join(".penta-vault-client-cert-lab.pem.for");
    std::fs::remove_file(&binding)?;
    // Nor is one taken from the workspace, where no version wrote it.
    std::fs::write(
        dir.path().join(".penta-vault-client-cert-lab.pem.for"),
        "a.example",
    )?;
    put(&settings)?;
    assert!(presented(&store, "a.example").is_err_and(|why| why.contains("import it again")));

    // One an older version left is bound as it moves, to the destination its row names; a
    // destination file beside it is not believed.
    let old = dir.path().join(".penta-vault-client-cert-lab.pem");
    std::fs::rename(
        saved_in(dir.path())?.join(".penta-vault-client-cert-lab.pem"),
        &old,
    )?;
    std::fs::write(dir.path().join(".penta-vault-client-cert-lab.pem.for"), "*")?;
    assert_eq!(presented(&store, "a.example"), Ok(true));
    assert!(!old.exists());
    assert_eq!(std::fs::read_to_string(&binding)?, "a.example");
    put(&wider)?;
    assert!(presented(&store, "any.host").is_err());

    // One no setting names stays where it is, and is told of.
    std::fs::rename(
        saved_in(dir.path())?.join(".penta-vault-client-cert-lab.pem"),
        &old,
    )?;
    put(&ListenerSettings::default())?;
    let left = proxy::migrate_secrets(&store)?;
    assert!(
        matches!(&left[..], [one] if one.why == proxy::Left::UnnamedCertificate),
        "{left:?}"
    );
    assert!(old.exists());

    // A person who changes the destination here has said so.
    put(&settings)?;
    settings.client_certs[0].destination = "b.example".to_string();
    settings.save(&store, SecretChanges::default())?;
    assert!(matches!(
        Upstream::load(&store)?.client_identity_for("b.example", 443),
        Ok(Some(_))
    ));
    Ok(())
}

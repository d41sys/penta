//! Upstream proxy rules reached over `https://`: TLS to the proxy first, its certificate always
//! verified, and the sign-in only inside it. Everything runs on loopback.

use std::collections::BTreeMap;
use std::error::Error;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use domain::{HeaderList, WorkspaceStore};
use policy::{ActionRisk, PinnedResolver, ScopePolicy};
use proxy::replay::ReplayRequest;
use proxy::{
    ListenerSettings, SecretChanges, Upstream, UpstreamKind, UpstreamRuleSetting, WorkspaceCa,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;

type TestResult = Result<(), Box<dyn Error>>;
type Log = Arc<Mutex<Vec<String>>>;

/// `alice:s3cret`.
const AUTHORIZATION: &str = "Proxy-Authorization: Basic YWxpY2U6czNjcmV0";

fn logged(log: &Log) -> Vec<String> {
    log.lock().map(|l| l.clone()).unwrap_or_default()
}

fn note(log: &Log, line: String) {
    if let Ok(mut log) = log.lock() {
        log.push(line);
    }
}

fn acceptor(ca: &WorkspaceCa, host: &str) -> Result<TlsAcceptor, Box<dyn Error>> {
    let mut config = (*ca.server_config_for_host(host)?).clone();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(TlsAcceptor::from(Arc::new(config)))
}

async fn read_head<S: AsyncRead + Unpin>(stream: &mut S) -> std::io::Result<String> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(stream.read_u8().await?);
    }
    Ok(String::from_utf8_lossy(&head).into_owned())
}

async fn answer_ok<S: AsyncWrite + Unpin>(stream: &mut S, body: &str) -> std::io::Result<()> {
    let answer = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(answer.as_bytes()).await?;
    stream.shutdown().await
}

/// An HTTPS proxy: tunnels a CONNECT, answers anything else itself. It logs each request head
/// it could read, which is only what arrived inside TLS.
async fn serve(sock: TcpStream, tls: TlsAcceptor, log: Log) -> std::io::Result<()> {
    let mut first = [0_u8; 1];
    sock.peek(&mut first).await?;
    if first[0] != 0x16 {
        note(&log, "plain bytes".to_string());
        return Ok(());
    }
    let mut stream = tls.accept(sock).await?;
    let head = read_head(&mut stream).await?;
    note(&log, head.clone());
    if let Some(rest) = head.strip_prefix("CONNECT ") {
        let authority = rest.split(' ').next().unwrap_or_default();
        let mut origin = TcpStream::connect(authority).await?;
        stream
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await?;
        stream.flush().await?;
        tokio::io::copy_bidirectional(&mut stream, &mut origin).await?;
        return Ok(());
    }
    answer_ok(&mut stream, "from the proxy").await
}

struct HttpsProxy {
    addr: SocketAddr,
    ca: String,
    log: Log,
}

async fn https_proxy(host: &str) -> Result<HttpsProxy, Box<dyn Error>> {
    let ca = WorkspaceCa::generate("upstream proxy")?;
    let tls = acceptor(&ca, host)?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let log: Log = Arc::default();
    let seen = Arc::clone(&log);
    tokio::spawn(async move {
        while let Ok((sock, _)) = listener.accept().await {
            tokio::spawn(serve(sock, tls.clone(), Arc::clone(&seen)));
        }
    });
    Ok(HttpsProxy {
        addr,
        ca: ca.ca_cert_pem().to_string(),
        log,
    })
}

/// An HTTPS origin, signed by `ca`, that logs what reaches it.
async fn https_origin(ca: &WorkspaceCa) -> Result<(SocketAddr, Log), Box<dyn Error>> {
    let tls = acceptor(ca, "127.0.0.1")?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let log: Log = Arc::default();
    let seen = Arc::clone(&log);
    tokio::spawn(async move {
        while let Ok((sock, _)) = listener.accept().await {
            let (tls, seen) = (tls.clone(), Arc::clone(&seen));
            tokio::spawn(async move {
                let mut stream = tls.accept(sock).await?;
                note(&seen, read_head(&mut stream).await?);
                answer_ok(&mut stream, "from the origin").await
            });
        }
    });
    Ok((addr, log))
}

/// One signed-in rule for every destination, through `proxy` named as `host`.
fn saved(
    store: &WorkspaceStore,
    host: &str,
    port: u16,
    ca: &str,
) -> Result<Upstream, Box<dyn Error>> {
    let settings = ListenerSettings {
        upstream_rules: vec![UpstreamRuleSetting {
            id: "corp".to_string(),
            enabled: true,
            destination: "*".to_string(),
            kind: UpstreamKind::Https,
            proxy_host: host.to_string(),
            proxy_port: port,
            username: "alice".to_string(),
            proxy_ca: ca.to_string(),
        }],
        ..ListenerSettings::default()
    };
    let secrets = SecretChanges {
        passwords: BTreeMap::from([("corp".to_string(), "s3cret".to_string())]),
        ..SecretChanges::default()
    };
    Ok(settings.save(store, secrets)?)
}

fn workspace(dir: &tempfile::TempDir) -> Result<WorkspaceStore, Box<dyn Error>> {
    Ok(WorkspaceStore::open(dir.path().join("workspace.db"))?)
}

fn scope(target: &str) -> ScopePolicy {
    ScopePolicy::new(vec![target.to_string()], vec![], true)
}

async fn replayed(url: String, target: &str, store: &WorkspaceStore) -> Result<String, String> {
    let request = ReplayRequest {
        method: "GET".to_string(),
        url,
        headers: HeaderList::new(),
        body: Vec::new(),
    };
    proxy::replay_request(&request, &scope(target), store, None, None)
        .await
        .map(|r| String::from_utf8_lossy(&r.body).into_owned())
        .map_err(|e| e.to_string())
}

async fn client(
    upstream: &Upstream,
    target: SocketAddr,
) -> Result<reqwest::Client, Box<dyn Error>> {
    let route = proxy::route(
        &scope(&target.to_string()),
        &PinnedResolver::from_system()?,
        None,
        upstream,
        "127.0.0.1",
        target.port(),
        ActionRisk::Passive,
    )
    .await?;
    Ok(route.http_client()?.build()?)
}

#[tokio::test]
async fn an_https_target_is_reached_by_connect_inside_tls() -> TestResult {
    let proxy = https_proxy("127.0.0.1").await?;
    let (origin, at_origin) = https_origin(&WorkspaceCa::generate("origin")?).await?;
    let dir = tempfile::tempdir()?;
    let store = workspace(&dir)?;
    saved(&store, "127.0.0.1", proxy.addr.port(), &proxy.ca)?;
    let authority = origin.to_string();
    let body = replayed(format!("https://{origin}/x"), &authority, &store).await?;
    assert_eq!(body, "from the origin");
    let asked = logged(&proxy.log);
    assert_eq!(asked.len(), 1, "{asked:?}");
    assert!(
        asked[0].starts_with(&format!("CONNECT {authority} ")),
        "{asked:?}"
    );
    assert!(asked[0].contains(AUTHORIZATION), "{asked:?}");
    // The sign-in is the proxy's: the target never sees it.
    assert!(!logged(&at_origin)[0].contains("Proxy-Authorization"));
    Ok(())
}

#[tokio::test]
async fn a_plain_http_target_goes_in_absolute_form_inside_tls() -> TestResult {
    let proxy = https_proxy("localhost").await?;
    let dir = tempfile::tempdir()?;
    let store = workspace(&dir)?;
    let upstream = saved(&store, "localhost", proxy.addr.port(), &proxy.ca)?;
    // Nothing listens there: only the proxy can have answered.
    let target: SocketAddr = "127.0.0.1:9".parse()?;
    let url = format!("http://{target}/x");
    let body = replayed(url.clone(), &target.to_string(), &store).await?;
    assert_eq!(body, "from the proxy");
    let answer = client(&upstream, target).await?.get(&url).send().await?;
    assert_eq!(answer.text().await?, "from the proxy");
    let asked = logged(&proxy.log);
    assert_eq!(asked.len(), 2, "{asked:?}");
    for head in &asked {
        assert!(head.starts_with(&format!("GET {url} HTTP/1.1")), "{head}");
        assert!(
            head.to_ascii_lowercase()
                .contains(&AUTHORIZATION.to_ascii_lowercase()),
            "{head}"
        );
    }
    Ok(())
}

/// Traffic only relayed, never recorded, crosses the TLS connection in both directions.
#[tokio::test]
async fn a_relayed_tunnel_crosses_an_https_proxy() -> TestResult {
    let proxy = https_proxy("127.0.0.1").await?;
    let echo = TcpListener::bind("127.0.0.1:0").await?;
    let target = echo.local_addr()?;
    tokio::spawn(async move {
        let (mut sock, _) = echo.accept().await?;
        let (mut from, mut to) = sock.split();
        tokio::io::copy(&mut from, &mut to).await
    });
    let dir = tempfile::tempdir()?;
    let store = workspace(&dir)?;
    saved(&store, "127.0.0.1", proxy.addr.port(), &proxy.ca)?;
    let running = proxy::start_proxy_with_options(
        proxy::ProxyConfig {
            listen_addr: "127.0.0.1:0".to_string(),
            ..proxy::ProxyConfig::default()
        },
        scope("elsewhere.invalid"),
        store,
        domain::BlobStore::open(dir.path().join("blobs"))?,
        domain::EventBus::new(),
        "https upstream",
        proxy::ProxyStartOptions::default()
            .with_ca_dir(dir.path().join("ca"))
            .with_passthrough_out_of_scope(true),
    )
    .await?;
    let mut conn = TcpStream::connect(running.addr).await?;
    conn.write_all(format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n").as_bytes())
        .await?;
    let opened = read_head(&mut conn).await?;
    assert!(opened.starts_with("HTTP/1.1 200"), "{opened}");
    conn.write_all(b"ping").await?;
    let mut back = [0_u8; 4];
    conn.read_exact(&mut back).await?;
    assert_eq!(&back, b"ping");
    running.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn an_unverifiable_proxy_certificate_gets_nothing() -> TestResult {
    let proxy = https_proxy("localhost").await?;
    let other = WorkspaceCa::generate("not the proxy's")?;
    let (origin, at_origin) = https_origin(&other).await?;
    let dir = tempfile::tempdir()?;
    let store = workspace(&dir)?;
    let named = format!("https://localhost:{}", proxy.addr.port());
    // Unknown issuer, with and without a CA of the person's own; the targets' certificates are
    // not verified in this workspace, which changes nothing for the proxy's.
    for ca in ["", other.ca_cert_pem()] {
        let upstream = saved(&store, "localhost", proxy.addr.port(), ca)?;
        for url in [format!("http://{origin}/x"), format!("https://{origin}/x")] {
            let error = replayed(url, &origin.to_string(), &store)
                .await
                .err()
                .ok_or("sent")?;
            assert!(error.contains(&named), "{error}");
            assert!(error.contains("certificate"), "{error}");
        }
        let url = format!("http://{origin}/x");
        assert!(
            client(&upstream, origin)
                .await?
                .get(url)
                .send()
                .await
                .is_err()
        );
    }
    assert_eq!(logged(&proxy.log), Vec::<String>::new());
    assert_eq!(logged(&at_origin), Vec::<String>::new());
    Ok(())
}

/// reqwest shares one TLS config between the proxy and the target: the CA typed for the proxy
/// must not vouch for a target.
#[tokio::test]
async fn the_proxy_ca_does_not_vouch_for_a_target_of_the_http_client() -> TestResult {
    let ca = WorkspaceCa::generate("company")?;
    let (origin, at_origin) = https_origin(&ca).await?;
    let tls = acceptor(&ca, "localhost")?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let log: Log = Arc::default();
    let seen = Arc::clone(&log);
    tokio::spawn(async move {
        while let Ok((sock, _)) = listener.accept().await {
            tokio::spawn(serve(sock, tls.clone(), Arc::clone(&seen)));
        }
    });
    let dir = tempfile::tempdir()?;
    let store = workspace(&dir)?;
    let upstream = saved(&store, "localhost", port, ca.ca_cert_pem())?;
    let sent = client(&upstream, origin)
        .await?
        .get(format!("https://{origin}/x"))
        .send()
        .await;
    assert!(sent.is_err());
    let asked = logged(&log);
    assert!(asked.iter().any(|h| h.starts_with("CONNECT ")), "{asked:?}");
    assert_eq!(logged(&at_origin), Vec::<String>::new());
    Ok(())
}

#[test]
fn https_rules_are_checked_and_older_settings_still_load() -> TestResult {
    let dir = tempfile::tempdir()?;
    let store = workspace(&dir)?;
    // Saved before `proxy_ca` existed.
    store.set_kv(
        proxy::LISTENER_SETTINGS_KEY,
        r#"{"upstream_rules":[{"id":"a","enabled":true,"destination":"*","kind":"http",
            "proxy_host":"127.0.0.1","proxy_port":3128,"username":""}]}"#,
        0,
    )?;
    let old = ListenerSettings::load(&store)?;
    assert_eq!(old.upstream_rules[0].kind, UpstreamKind::Http);
    assert_eq!(old.upstream_rules[0].proxy_ca, "");

    let error = |host: &str, port: u16, ca: &str| {
        saved(&store, host, port, ca)
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default()
    };
    let key = "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n";
    assert!(error("127.0.0.1", 3128, key).contains("private key"));
    assert!(error("127.0.0.1", 3128, "not a certificate").contains("no PEM certificate"));
    // The listener's own port: the rule would call itself.
    assert!(!error("127.0.0.1", 8788, "").is_empty());
    let shown = saved(&store, "proxy.test", 443, "")?
        .proxy_for("a.test", 443)?
        .map(ToString::to_string);
    assert_eq!(shown.as_deref(), Some("https://proxy.test:443"));
    Ok(())
}

#[tokio::test]
async fn a_proxy_ca_is_refused_for_a_target_named_like_the_proxy() -> TestResult {
    let ca = WorkspaceCa::generate("company")?;
    let (origin, at_origin) = https_origin(&ca).await?;
    let dir = tempfile::tempdir()?;
    let store = workspace(&dir)?;
    for host in ["127.0.0.1", "0:0:0:0:0:0:0:1"] {
        let upstream = saved(&store, host, 9, ca.ca_cert_pem())?;
        let target = if host.contains(':') { "::1" } else { host };
        let route = proxy::route(
            &ScopePolicy::new(vec![target.to_string()], vec![], true),
            &PinnedResolver::from_system()?,
            None,
            &upstream,
            target,
            origin.port(),
            ActionRisk::Passive,
        )
        .await?;
        let refused = route.http_client().err().ok_or("refused")?;
        assert!(refused.contains("must not"), "{refused}");
    }
    assert_eq!(logged(&at_origin), Vec::<String>::new());
    Ok(())
}

#[test]
fn a_password_typed_for_https_does_not_go_to_a_plain_proxy() -> TestResult {
    let dir = tempfile::tempdir()?;
    let store = workspace(&dir)?;
    saved(&store, "proxy.test", 443, "")?;
    let mut settings = ListenerSettings::load(&store)?;
    for kind in [UpstreamKind::Http, UpstreamKind::Socks5] {
        settings.upstream_rules[0].kind = kind;
        let refused = settings.save(&store, SecretChanges::default());
        let refused = refused.err().ok_or("refused")?;
        assert!(refused.contains("again"), "{refused}");
    }
    settings.upstream_rules[0].kind = UpstreamKind::Https;
    settings.save(&store, SecretChanges::default())?;
    Ok(())
}

//! A phone's port: who is served, how far, and when it closes. Everything here is on loopback;
//! the phone is a client of 127.0.0.1.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use domain::store::{TrafficPage, TrafficQueryFilter, TrafficSort};
use domain::{BlobStore, EventBus, SessionCookieRecord, WorkspaceStore};
use policy::ScopePolicy;
use protect::{
    AccessBundle, AgentVaultBroker, LeaseBroker, ProtectionAuditLog, SealedState, SecretVault,
};
use proxy::{
    PhoneCapture, PhoneEnded, PhoneError, PhoneOptions, ProxyConfig, ProxyError,
    ProxyPipelineControls, ProxyStartOptions, RewriteAction, RewriteMatcher, RewritePhase,
    RewriteRule, SessionJarStore, start_proxy, start_proxy_with_options,
};
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;

use crate::in_folder::ProxyInFolder;
use crate::mitm_client::{TestResult, origin, read_request, scope};

const LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

async fn proxy(
    policy: ScopePolicy,
    store: &WorkspaceStore,
) -> Result<ProxyInFolder, Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let running = start_proxy_with_options(
        ProxyConfig {
            listen_addr: "127.0.0.1:0".to_string(),
            ..ProxyConfig::default()
        },
        policy,
        store.clone(),
        BlobStore::open(dir.path().join("blobs"))?,
        EventBus::new(),
        "phone",
        ProxyStartOptions::default().with_passthrough_out_of_scope(true),
    )
    .await?;
    Ok(ProxyInFolder::new(running, dir))
}

/// A plain origin on loopback, and what each request to it said.
async fn plain_origin() -> std::io::Result<(SocketAddr, mpsc::UnboundedReceiver<String>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let (seen, heard) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let seen = seen.clone();
            tokio::spawn(async move {
                let mut buf = [0_u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let _ = seen.send(String::from_utf8_lossy(&buf[..n]).into_owned());
                let _ = sock
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .await;
            });
        }
    });
    Ok((addr, heard))
}

/// Everything the port answers to `request`.
async fn ask(at: SocketAddr, request: String) -> std::io::Result<String> {
    let mut stream = TcpStream::connect(at).await?;
    stream.write_all(request.as_bytes()).await?;
    let mut answer = Vec::new();
    // A dropped connection may be reset.
    let _ = stream.read_to_end(&mut answer).await;
    Ok(String::from_utf8_lossy(&answer).into_owned())
}

async fn page(at: SocketAddr, path: &str) -> std::io::Result<String> {
    ask(
        at,
        format!(
            "GET {path} HTTP/1.1\r\nHost: {at}\r\nUser-Agent: TestPhone/1\r\nAccept: text/html\r\n\r\n"
        ),
    )
    .await
}

fn credential(password: &str) -> String {
    let pair = base64::engine::general_purpose::STANDARD.encode(format!("penta:{password}"));
    format!("Proxy-Authorization: Basic {pair}\r\n")
}

fn get(target: &str, headers: &str) -> String {
    let host = target.split('/').next().unwrap_or(target);
    format!("GET http://{target} HTTP/1.1\r\nHost: {host}\r\n{headers}Connection: close\r\n\r\n")
}

fn pairing_path(capture: &PhoneCapture) -> Option<String> {
    let (url, _) = capture.status().pairing?;
    url.find("/pair/").map(|at| url[at..].to_string())
}

fn location(answer: &str) -> Option<&str> {
    answer
        .lines()
        .find_map(|line| line.strip_prefix("location: "))
}

/// Give the code, be allowed as `name`: the device's id, password and setup page.
async fn pair(
    capture: &PhoneCapture,
    name: &str,
) -> Result<(u32, String, String), Box<dyn std::error::Error>> {
    let path = match pairing_path(capture) {
        Some(path) => path,
        None => {
            capture.new_code()?;
            pairing_path(capture).ok_or("no code")?
        }
    };
    let answer = page(capture.addr(), &path).await?;
    let setup = location(&answer).ok_or("no setup page")?.to_string();
    let waiting = capture.status().waiting;
    let phone = waiting.last().ok_or("nothing waits")?;
    assert_eq!((phone.ip, phone.agent.as_str()), (LOOPBACK, "TestPhone/1"));
    capture.allow(phone.id, name)?;
    let device = capture
        .status()
        .devices
        .into_iter()
        .find(|d| d.name == name)
        .ok_or("not paired")?;
    Ok((device.id, device.password, setup))
}

fn rows(store: &WorkspaceStore) -> Result<Vec<(String, String, String)>, domain::StoreError> {
    Ok(store
        .query_traffic(
            &TrafficQueryFilter::default(),
            TrafficSort::default(),
            TrafficPage::default(),
        )?
        .rows
        .into_iter()
        .map(|r| (r.record.path, r.device, r.account))
        .collect())
}

/// `CONNECT` through the port, then TLS trusting the proxy's CA; returns the answer to the
/// `CONNECT` when it is not 200.
async fn tunnel(
    at: SocketAddr,
    ca_pem: &str,
    port: u16,
    headers: &str,
) -> Result<Result<tokio_rustls::client::TlsStream<TcpStream>, String>, Box<dyn std::error::Error>>
{
    let mut tcp = TcpStream::connect(at).await?;
    let target = format!("localhost:{port}");
    tcp.write_all(
        format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n{headers}\r\n").as_bytes(),
    )
    .await?;
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(tcp.read_u8().await?);
    }
    if !head.starts_with(b"HTTP/1.1 200") {
        return Ok(Err(String::from_utf8_lossy(&head).into_owned()));
    }
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from_pem_slice(ca_pem.as_bytes())?)?;
    let config = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_root_certificates(roots)
    .with_no_client_auth();
    let tls = tokio_rustls::TlsConnector::from(std::sync::Arc::new(config))
        .connect(rustls::pki_types::ServerName::try_from("localhost")?, tcp)
        .await?;
    Ok(Ok(tls))
}

/// Whether the other end closed `stream`.
async fn cut(stream: &mut (impl AsyncReadExt + Unpin)) -> bool {
    let mut buf = [0_u8; 64];
    matches!(
        tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf)).await,
        Ok(Ok(0) | Err(_))
    )
}

#[tokio::test]
async fn nothing_but_the_persons_call_opens_a_port_beyond_loopback() -> TestResult {
    let dir = tempfile::tempdir()?;
    let store = WorkspaceStore::open_in_memory()?;
    for address in ["0.0.0.0:0", "[::]:0"] {
        let refused = start_proxy(
            ProxyConfig {
                listen_addr: address.to_string(),
                ..ProxyConfig::default()
            },
            ScopePolicy::default(),
            store.clone(),
            BlobStore::open(dir.path().join("blobs"))?,
            EventBus::new(),
            "open",
        )
        .await;
        assert!(matches!(refused, Err(ProxyError::Listen(_))), "{address}");
    }
    let running = proxy(ScopePolicy::default(), &store).await?;
    for address in ["0.0.0.0", "::", "8.8.8.8", "2001:db8::1", "100.64.0.1"] {
        let refused = running
            .phone_listener(PhoneOptions::new(address.parse()?, 0))
            .await;
        assert!(
            matches!(refused, Err(PhoneError::NotPrivate(_))),
            "{address}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn a_stranger_is_refused_and_nothing_of_it_is_forwarded_or_recorded() -> TestResult {
    let (origin, mut heard) = plain_origin().await?;
    let store = WorkspaceStore::open_in_memory()?;
    let running = proxy(
        ScopePolicy::new(vec![origin.to_string()], vec![], true),
        &store,
    )
    .await?;
    let capture = running
        .phone_listener(PhoneOptions::new(LOOPBACK, 0))
        .await?;
    let at = capture.addr();
    let target = format!("{origin}/stranger");

    // Nothing is paired: no password would help.
    assert!(ask(at, get(&target, "")).await?.starts_with("HTTP/1.1 403"));
    let (_, password, _) = pair(&capture, "Phone").await?;
    // From the paired phone's own address, without its password or with another.
    let answer = ask(at, get(&target, "")).await?;
    assert!(answer.starts_with("HTTP/1.1 407"), "{answer}");
    assert!(answer.contains("proxy-authenticate: Basic"), "{answer}");
    let wrong = ask(at, get(&target, &credential("wrongwrong"))).await?;
    assert!(wrong.starts_with("HTTP/1.1 407"), "{wrong}");
    let refused = tunnel(at, &running.ca_pem, origin.port(), "").await?;
    assert!(refused.is_err_and(|head| head.starts_with("HTTP/1.1 407")));
    // The port's own pages are all a stranger reaches, and the certificate is not one.
    for path in ["/cert", "/phone/nothing/ca", "/"] {
        assert!(page(at, path).await?.starts_with("HTTP/1.1 404"), "{path}");
    }
    let posted = ask(
        at,
        format!("POST /pair/x HTTP/1.1\r\nHost: {at}\r\nContent-Length: 0\r\n\r\n"),
    )
    .await?;
    assert!(posted.starts_with("HTTP/1.1 404"), "{posted}");

    assert!(heard.try_recv().is_err(), "the origin heard a stranger");
    assert_eq!(rows(&store)?, []);
    assert!(!password.is_empty());
    Ok(())
}

#[tokio::test]
async fn an_allowed_phone_is_proxied_and_recorded_under_its_name() -> TestResult {
    let (plain, mut heard) = plain_origin().await?;
    let (secure, _) = origin(b"http/1.1", |mut stream, _| async move {
        while let Some(head) = read_request(&mut stream).await {
            assert!(!head.to_ascii_lowercase().contains("proxy-authorization"));
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await;
        }
    })
    .await?;
    let store = WorkspaceStore::open_in_memory()?;
    let policy = ScopePolicy::new(
        vec![plain.to_string(), "localhost".to_string()],
        vec![],
        true,
    )
    .for_operator();
    let running = proxy(policy, &store).await?;
    let capture = running
        .phone_listener(PhoneOptions::new(LOOPBACK, 0))
        .await?;
    let at = capture.addr();
    let (id, password, _) = pair(&capture, "My phone").await?;
    // The test's origins are on this computer.
    capture.set_reaches_this_computer(id, true);
    let auth = credential(&password);

    let answer = ask(at, get(&format!("{plain}/clear"), &auth)).await?;
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
    let seen = heard.recv().await.ok_or("no request")?;
    assert!(
        !seen.to_ascii_lowercase().contains("proxy-authorization"),
        "the target was told the phone's password: {seen}"
    );

    let mut tls = tunnel(at, &running.ca_pem, secure.port(), &auth)
        .await?
        .map_err(|head| format!("CONNECT refused: {head}"))?;
    // Sent inside the tunnel too, as some clients do: the target is not to see it.
    tls.write_all(
        format!("GET /secret HTTP/1.1\r\nHost: localhost\r\n{auth}Connection: close\r\n\r\n")
            .as_bytes(),
    )
    .await?;
    let mut answer = Vec::new();
    let _ = tls.read_to_end(&mut answer).await;
    assert!(answer.starts_with(b"HTTP/1.1 200"));

    let mut recorded = rows(&store)?;
    recorded.sort();
    assert_eq!(
        recorded,
        [
            ("/clear".to_string(), "My phone".to_string(), String::new()),
            ("/secret".to_string(), "My phone".to_string(), String::new()),
        ]
    );
    assert!(capture.status().devices[0].seen);
    // The main listener records nothing as the phone's.
    ask(running.addr, get(&format!("{plain}/here"), "")).await?;
    assert!(rows(&store)?.contains(&("/here".to_string(), String::new(), String::new())));
    Ok(())
}

#[tokio::test]
async fn a_phone_cannot_reach_this_computer_through_the_proxy() -> TestResult {
    let (origin, mut heard) = plain_origin().await?;
    let store = WorkspaceStore::open_in_memory()?;
    // In scope, by every name: the main listener would send to it.
    let policy = ScopePolicy::new(
        vec![
            "127.0.0.1".to_string(),
            "localhost".to_string(),
            "0.0.0.0".to_string(),
        ],
        vec![],
        true,
    )
    .for_operator();
    let running = proxy(policy, &store).await?;
    let capture = running
        .phone_listener(PhoneOptions::new(LOOPBACK, 0))
        .await?;
    let at = capture.addr();
    let (id, password, _) = pair(&capture, "Phone").await?;
    let auth = credential(&password);
    let port = origin.port();

    for host in [
        "127.0.0.1",
        "localhost",
        "0.0.0.0",
        "[::ffff:127.0.0.1]",
        "[::1]",
    ] {
        let answer = ask(at, get(&format!("{host}:{port}/x"), &auth)).await?;
        assert!(answer.starts_with("HTTP/1.1 403"), "{host}: {answer}");
        let websocket = ask(
            at,
            format!(
                "GET http://{host}:{port}/ws HTTP/1.1\r\nHost: {host}:{port}\r\n{auth}Connection: Upgrade, close\r\nUpgrade: websocket\r\n\r\n"
            ),
        )
        .await?;
        assert!(websocket.starts_with("HTTP/1.1 403"), "{host}: {websocket}");
    }
    // Out of scope traffic passes through untouched, but not to here.
    let (other, mut other_heard) = plain_origin().await?;
    running
        .update_scope(ScopePolicy::new(vec!["app.test".to_string()], vec![], true).for_operator());
    let passed = ask(at, get(&format!("{other}/passed"), &auth)).await?;
    assert!(passed.starts_with("HTTP/1.1 403"), "{passed}");
    let blind = tunnel(at, &running.ca_pem, other.port(), &auth).await;
    assert!(
        blind.is_ok_and(|t| t.is_err_and(|head| head.starts_with("HTTP/1.1 403"))),
        "a blind tunnel to this computer was opened"
    );
    // Nor a response staged for a browser on this computer.
    let staged = ask(at, get("penta-show/anything", &auth)).await?;
    assert!(staged.starts_with("HTTP/1.1 403"), "{staged}");
    assert!(heard.try_recv().is_err() && other_heard.try_recv().is_err());

    // Unless the person lets this device.
    capture.set_reaches_this_computer(id, true);
    let answer = ask(at, get(&format!("{other}/allowed"), &auth)).await?;
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
    // Never Penta's own listeners.
    let looped = ask(at, get(&format!("{}/loop", running.addr), &auth)).await?;
    assert!(looped.starts_with("HTTP/1.1 403"), "{looped}");
    // Nor the phone's port through the main one, though its address is in scope.
    running
        .update_scope(ScopePolicy::new(vec!["127.0.0.1".to_string()], vec![], true).for_operator());
    let back = ask(running.addr, get(&format!("{at}/loop"), "")).await?;
    assert!(
        back.starts_with("HTTP/1.1 403") && back.contains("Penta's own proxy"),
        "{back}"
    );
    Ok(())
}

#[tokio::test]
async fn a_code_works_once_for_a_while_and_not_for_guessing() -> TestResult {
    let store = WorkspaceStore::open_in_memory()?;
    let running = proxy(scope(), &store).await?;
    let capture = running
        .phone_listener(PhoneOptions::new(LOOPBACK, 0))
        .await?;
    let at = capture.addr();

    // Spent by the first phone that gives it.
    let path = pairing_path(&capture).ok_or("no code")?;
    let answer = page(at, &path).await?;
    let setup = location(&answer).ok_or("not taken")?.to_string();
    assert!(capture.status().pairing.is_none());
    assert!(page(at, &path).await?.starts_with("HTTP/1.1 404"));

    // Before the person answers, the page says so and holds no password or certificate.
    let waiting = page(at, &setup).await?;
    assert!(waiting.contains("Waiting for you"), "{waiting}");
    assert!(
        page(at, &format!("{setup}/ca"))
            .await?
            .starts_with("HTTP/1.1 403")
    );
    let id = capture.status().waiting[0].id;
    capture.refuse(id);
    assert!(page(at, &setup).await?.starts_with("HTTP/1.1 403"));
    assert!(matches!(capture.allow(id, "Phone"), Err(PhoneError::Gone)));

    // Allowed: the page holds the password, the fingerprint and the certificate, not the key.
    let (_, password, setup) = pair(&capture, "Phone").await?;
    let allowed = page(at, &setup).await?;
    assert!(allowed.contains(&password), "{allowed}");
    let fingerprint = allowed
        .split("<code>")
        .any(|part| part.matches(':').count() >= 31);
    assert!(fingerprint, "{allowed}");
    let certificate = page(at, &format!("{setup}/ca")).await?;
    assert!(
        certificate.contains("application/x-x509-ca-cert"),
        "{certificate}"
    );
    assert!(!allowed.contains("PRIVATE") && !certificate.contains("PRIVATE"));
    assert!(matches!(
        capture.allow(0, "phone"),
        Err(PhoneError::Name | PhoneError::Gone)
    ));

    // What a page of another site can ask for does not count: a picture, or anything it led to.
    capture.new_code()?;
    let right = pairing_path(&capture).ok_or("no code")?;
    for headers in [
        "Accept: image/*\r\n".to_string(),
        "Accept: text/html\r\nReferer: http://evil.test/\r\n".to_string(),
        "Accept: text/html\r\nSec-Fetch-Dest: image\r\n".to_string(),
        "Accept: text/html\r\nSec-Fetch-Site: cross-site\r\n".to_string(),
    ] {
        for n in 0..5 {
            let asked = format!("GET /pair/guess{n} HTTP/1.1\r\nHost: {at}\r\n{headers}\r\n");
            assert!(ask(at, asked).await?.starts_with("HTTP/1.1 404"));
        }
    }
    assert!(capture.status().pairing.is_some() && !capture.status().withdrawn);

    // Wrong guesses of page loads withdraw it, and that is said.
    for n in 0..10 {
        assert!(
            page(at, &format!("/pair/guess{n}"))
                .await?
                .starts_with("HTTP/1.1 404")
        );
    }
    assert!(capture.status().pairing.is_none() && capture.status().withdrawn);
    assert!(page(at, &right).await?.starts_with("HTTP/1.1 404"));
    capture.new_code()?;
    assert!(!capture.status().withdrawn);

    // A code past its time does nothing.
    let mut options = PhoneOptions::new(LOOPBACK, 0);
    options.code_ttl = Duration::ZERO;
    let expired = running.phone_listener(options).await?;
    assert!(expired.status().pairing.is_none());
    assert!(
        page(expired.addr(), "/pair/any")
            .await?
            .starts_with("HTTP/1.1 404")
    );
    assert!(expired.status().waiting.is_empty());
    Ok(())
}

/// How many of `count` silent connections to `at` are kept open.
async fn held(at: SocketAddr, count: usize) -> std::io::Result<usize> {
    let mut streams = Vec::new();
    for _ in 0..count {
        streams.push(TcpStream::connect(at).await?);
    }
    // Those over the bound are closed as they are accepted.
    let mut held = 0;
    for stream in &mut streams {
        let mut buf = [0_u8; 1];
        let read = tokio::time::timeout(Duration::from_millis(200), stream.read(&mut buf));
        if read.await.is_err() {
            held += 1;
        }
    }
    Ok(held)
}

#[tokio::test]
async fn a_flood_of_connections_and_passwords_is_bounded() -> TestResult {
    let store = WorkspaceStore::open_in_memory()?;
    let running = proxy(scope(), &store).await?;
    let mut options = PhoneOptions::new(LOOPBACK, 0);
    options.open_files = 256;
    let capture = running.phone_listener(options).await?;
    let at = capture.addr();
    // Of one that is not paired, and then of one that waits and of a paired device.
    assert_eq!(held(at, 20).await?, 4);
    let path = pairing_path(&capture).ok_or("no code")?;
    let waiting = location(&page(at, &path).await?)
        .ok_or("not taken")?
        .to_string();
    assert_eq!(held(at, 60).await?, 30);
    assert!(page(at, &waiting).await?.contains("Waiting"));
    capture.allow(capture.status().waiting[0].id, "Waited")?;
    assert_eq!(held(at, 60).await?, 30);
    Ok(())
}

#[tokio::test]
async fn only_new_wrong_passwords_are_guesses_and_pairing_is_never_shut() -> TestResult {
    let store = WorkspaceStore::open_in_memory()?;
    let running = proxy(scope(), &store).await?;
    let capture = running
        .phone_listener(PhoneOptions::new(LOOPBACK, 0))
        .await?;
    let at = capture.addr();
    let asked = |password: &str| ask(at, get("penta-show/x", &credential(password)));

    // With nothing paired no password could be right: none counts.
    for n in 0..40 {
        assert!(
            asked(&format!("early{n}"))
                .await?
                .starts_with("HTTP/1.1 403")
        );
    }
    // A phone paired again still sends the password it had, over and over.
    let (id, old, _) = pair(&capture, "Phone").await?;
    capture.remove(id);
    let (_, new, _) = pair(&capture, "Phone").await?;
    for _ in 0..40 {
        assert!(asked(&old).await?.starts_with("HTTP/1.1 407"));
    }
    assert!(!asked(&new).await?.starts_with("HTTP/1.1 407"));

    // Thirty different wrong ones shut its passwords, not the pairing pages.
    for n in 0..29 {
        assert!(
            asked(&format!("guess{n}"))
                .await?
                .starts_with("HTTP/1.1 407")
        );
    }
    assert!(asked(&new).await?.starts_with("HTTP/1.1 429"));
    let (_, second, _) = pair(&capture, "Other").await?;
    assert!(!asked(&second).await?.starts_with("HTTP/1.1 429"));
    Ok(())
}

#[tokio::test]
async fn a_phone_gets_saved_sessions_and_vault_values_only_when_let() -> TestResult {
    let (origin, mut heard) = plain_origin().await?;
    let mut vault = SecretVault::generate_ephemeral();
    vault.put_secret(
        "e",
        "api",
        "key",
        "s3cretvalue",
        AccessBundle::for_http(
            vec!["127.0.0.1".to_string(), "localhost".to_string()],
            vec!["GET".to_string()],
            vec!["/".to_string()],
        ),
    )?;
    let store = WorkspaceStore::open_in_memory()?;
    vault.save_to_store(&store)?;
    let leases = LeaseBroker::open(SealedState::open(&vault, &store, ProtectionAuditLog::new()))?;
    let (program, secret) = leases.register("runner")?;
    leases.grant(&vault, &program.client_id, "e/api/key", 60)?;
    let jar = SessionJarStore::with_cookies(vec![SessionCookieRecord {
        id: "127.0.0.1:/:sid".to_string(),
        domain: "127.0.0.1".to_string(),
        path: "/".to_string(),
        name: "sid".to_string(),
        value: "operator-saved".to_string(),
        secure: false,
        http_only: true,
        updated_at_ms: 1,
    }]);
    let dir = tempfile::tempdir()?;
    let running = start_proxy_with_options(
        ProxyConfig {
            listen_addr: "127.0.0.1:0".to_string(),
            ..ProxyConfig::default()
        },
        ScopePolicy::new(
            vec![origin.to_string(), "localhost".to_string()],
            vec![],
            true,
        )
        .for_operator(),
        store,
        BlobStore::open(dir.path().join("blobs"))?,
        EventBus::new(),
        "phone",
        ProxyStartOptions::default()
            .with_vault(AgentVaultBroker::new(vault).with_leases(leases))
            .with_pipeline(ProxyPipelineControls::default().with_saved_session_jar(Arc::new(jar))),
    )
    .await?;
    let capture = running
        .phone_listener(PhoneOptions::new(LOOPBACK, 0))
        .await?;
    let at = capture.addr();
    let (id, password, _) = pair(&capture, "Phone").await?;
    capture.set_reaches_this_computer(id, true);
    let auth = credential(&password);
    let target = format!("{origin}/x");

    // No saved cookie.
    assert!(
        ask(at, get(&target, &auth))
            .await?
            .starts_with("HTTP/1.1 200")
    );
    let seen = heard.recv().await.ok_or("no request")?;
    assert!(!seen.contains("operator-saved"), "{seen}");
    // This computer's own requests keep theirs.
    ask(running.addr, get(&target, "")).await?;
    let seen = heard.recv().await.ok_or("no request")?;
    assert!(seen.contains("operator-saved"), "{seen}");

    // A handle the phone or its page writes is never filled.
    let written = format!("{auth}X-Key: {{{{vault:e/api/key}}}}\r\n");
    let refused = ask(at, get(&target, &written)).await?;
    assert!(refused.starts_with("HTTP/1.1 403"), "{refused}");
    // Nor, unless the device is let, one a match-and-replace rule writes.
    running.rewrite.upsert_rule(RewriteRule {
        id: "key".into(),
        name: "key".into(),
        enabled: true,
        priority: 1,
        phase: RewritePhase::Request,
        matcher: RewriteMatcher::default(),
        actions: vec![RewriteAction::SetHeader {
            name: "X-Key".into(),
            value: "{{vault:e/api/key}}".into(),
        }],
    })?;
    let refused = ask(at, get(&target, &auth)).await?;
    assert!(refused.starts_with("HTTP/1.1 403"), "{refused}");
    assert!(refused.contains("use your sessions"), "{refused}");
    assert!(heard.try_recv().is_err(), "a refused request left");

    capture.set_sessions(id, true);
    assert!(
        ask(at, get(&target, &auth))
            .await?
            .starts_with("HTTP/1.1 200")
    );
    let seen = heard.recv().await.ok_or("no request")?;
    assert!(
        seen.contains("operator-saved") && seen.contains("s3cretvalue"),
        "{seen}"
    );
    // Its own text is still not filled.
    assert!(running.rewrite.remove_rule("key"));
    let refused = ask(at, get(&target, &written)).await?;
    assert!(refused.starts_with("HTTP/1.1 403"), "{refused}");
    // Nor inside a tunnel, where it gives this computer's key or a program's lease.
    let key = running.vault_url();
    let key = key
        .strip_prefix("http://")
        .and_then(|url| url.split_once('@'))
        .ok_or("no key")?
        .0;
    let lent = format!("{}:{}", program.client_id, secret.as_str());
    for given in [key, &lent] {
        let given = base64::engine::general_purpose::STANDARD.encode(given);
        let mut tls = tunnel(at, &running.ca_pem, origin.port(), &auth)
            .await?
            .map_err(|head| format!("CONNECT refused: {head}"))?;
        tls.write_all(
            format!(
                "GET /x HTTP/1.1\r\nHost: localhost:{}\r\nProxy-Authorization: Basic {given}\r\n\
                 X-Key: {{{{vault:e/api/key}}}}\r\nConnection: close\r\n\r\n",
                origin.port()
            )
            .as_bytes(),
        )
        .await?;
        let mut answer = Vec::new();
        let _ = tls.read_to_end(&mut answer).await;
        let answer = String::from_utf8_lossy(&answer);
        assert!(answer.starts_with("HTTP/1.1 403"), "{answer}");
    }
    assert!(heard.try_recv().is_err(), "a refused request left");
    running.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn every_way_of_closing_ends_the_connections_too() -> TestResult {
    let (secure, _) = origin(b"http/1.1", |mut stream, _| async move {
        while read_request(&mut stream).await.is_some() {}
    })
    .await?;
    let store = WorkspaceStore::open_in_memory()?;
    let running = proxy(scope(), &store).await?;
    let mut open = Vec::new();
    for name in ["closed", "dropped", "removed", "stopped"] {
        let capture = running
            .phone_listener(PhoneOptions::new(LOOPBACK, 0))
            .await?;
        let (id, password, _) = pair(&capture, name).await?;
        capture.set_reaches_this_computer(id, true);
        let tls = tunnel(
            capture.addr(),
            &running.ca_pem,
            secure.port(),
            &credential(&password),
        )
        .await?
        .map_err(|head| format!("CONNECT refused: {head}"))?;
        open.push((capture, id, tls));
    }
    let mut open = open.into_iter();
    let mut next = || open.next().ok_or("too few");

    let (capture, _, mut tls) = next()?;
    capture.close();
    assert!(cut(&mut tls).await, "close left a tunnel open");
    assert_eq!(capture.status().ended, Some(PhoneEnded::Closed));
    assert!(capture.status().devices.is_empty());

    let (capture, _, mut tls) = next()?;
    let at = capture.addr();
    drop(capture);
    assert!(cut(&mut tls).await, "a dropped handle left a tunnel open");
    // The port is free again.
    tokio::time::timeout(Duration::from_secs(5), async {
        while TcpListener::bind(at).await.is_err() {
            tokio::task::yield_now().await;
        }
    })
    .await?;

    let (capture, id, mut tls) = next()?;
    capture.remove(id);
    assert!(
        cut(&mut tls).await,
        "removing a device left its tunnel open"
    );

    let (capture, _, mut tls) = next()?;
    running.shutdown().await;
    assert!(cut(&mut tls).await, "a stopped proxy left a tunnel open");
    tokio::time::timeout(Duration::from_secs(5), async {
        while capture.status().ended.is_none() {
            tokio::task::yield_now().await;
        }
    })
    .await?;
    assert_eq!(capture.status().ended, Some(PhoneEnded::ProxyStopped));
    Ok(())
}

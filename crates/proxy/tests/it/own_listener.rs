//! A request that would come back to Penta's own listener is refused once, with one History row;
//! another port of the same machine is reached as ever.

use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::sync::Arc;
use std::time::Duration;

use domain::{BlobStore, EventBus, TrafficState, WorkspaceStore};
use policy::ScopePolicy;
use proxy::replay::{ReplayError, ReplayOptions, ReplayRequest, replay_with_options};
use proxy::{ProxyConfig, ProxyStartOptions, Upstream, start_proxy_with_options};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::in_folder::ProxyInFolder;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const STEP: Duration = Duration::from_secs(5);

fn scope(more: &[IpAddr]) -> ScopePolicy {
    let mut hosts = vec![
        "127.0.0.1".to_string(),
        "localhost".to_string(),
        "::1".to_string(),
    ];
    hosts.extend(more.iter().map(ToString::to_string));
    ScopePolicy::new(hosts, vec![], true).for_operator()
}

async fn proxy_at(
    listen: &str,
    scope: ScopePolicy,
    store: &WorkspaceStore,
    options: ProxyStartOptions,
) -> Result<ProxyInFolder, Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let running = start_proxy_with_options(
        ProxyConfig {
            listen_addr: listen.to_string(),
            ..ProxyConfig::default()
        },
        scope,
        store.clone(),
        BlobStore::open(dir.path().join("blobs"))?,
        EventBus::new(),
        "own-listener",
        options,
    )
    .await?;
    Ok(ProxyInFolder::new(running, dir))
}

/// Everything answered to `raw` sent to `proxy`.
async fn ask(proxy: SocketAddr, raw: &str) -> Result<String, Box<dyn std::error::Error>> {
    let answer = tokio::time::timeout(STEP, async {
        let mut client = TcpStream::connect(proxy).await?;
        client.write_all(raw.as_bytes()).await?;
        let mut out = Vec::new();
        client.read_to_end(&mut out).await?;
        std::io::Result::Ok(String::from_utf8_lossy(&out).into_owned())
    })
    .await??;
    Ok(answer)
}

fn get(authority: &str) -> String {
    format!("GET http://{authority}/ HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n\r\n")
}

/// `answer` refused it for coming back, and History holds exactly one row, `rows` in all.
fn refused_once(answer: &str, store: &WorkspaceStore, rows: usize) -> TestResult {
    assert!(answer.starts_with("HTTP/1.1 403"), "{answer}");
    assert!(answer.contains("Penta's own proxy"), "{answer}");
    let recorded = store.list_traffic(50)?;
    assert_eq!(recorded.len(), rows, "{recorded:?}");
    let row = recorded.iter().max_by_key(|row| row.id).ok_or("no row")?;
    assert_eq!(row.state, TrafficState::Failed);
    assert!(
        row.state_reason.contains("Penta's own proxy"),
        "{}",
        row.state_reason
    );
    Ok(())
}

async fn server() -> std::io::Result<SocketAddr> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let mut head = [0_u8; 4096];
            let _ = socket.read(&mut head).await;
            let _ = socket
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nhi")
                .await;
        }
    });
    Ok(addr)
}

#[tokio::test]
async fn a_request_for_the_proxy_itself_is_refused_once() -> TestResult {
    let store = WorkspaceStore::open_in_memory()?;
    let proxy = proxy_at(
        "127.0.0.1:0",
        scope(&[]),
        &store,
        ProxyStartOptions::default(),
    )
    .await?;
    let port = proxy.addr.port();

    let answer = ask(proxy.addr, &get(&format!("127.0.0.1:{port}"))).await?;
    refused_once(&answer, &store, 1)?;
    let answer = ask(proxy.addr, &get(&format!("localhost:{port}"))).await?;
    refused_once(&answer, &store, 2)?;
    // Asked as a web server is, not as a proxy.
    let direct = format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n");
    refused_once(&ask(proxy.addr, &direct).await?, &store, 3)?;

    // Another port of this machine is reached, and so is the certificate page.
    let other = server().await?;
    let answer = ask(proxy.addr, &get(&other.to_string())).await?;
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
    let answer = ask(proxy.addr, &get("penta")).await?;
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
    Ok(())
}

#[tokio::test]
async fn listeners_on_ipv6_and_every_address_know_themselves() -> TestResult {
    let store = WorkspaceStore::open_in_memory()?;
    let v6 = proxy_at("[::1]:0", scope(&[]), &store, ProxyStartOptions::default()).await?;
    let answer = ask(v6.addr, &get(&v6.addr.to_string())).await?;
    refused_once(&answer, &store, 1)?;

    // This machine's address on the network, when it has one. Nothing is sent to find it.
    let lan = UdpSocket::bind("0.0.0.0:0")
        .and_then(|socket| {
            socket.connect("192.0.2.1:9")?;
            socket.local_addr()
        })
        .ok()
        .map(|addr| addr.ip())
        .filter(|ip| !ip.is_loopback() && !ip.is_unspecified());
    let store = WorkspaceStore::open_in_memory()?;
    let lan_hosts: Vec<IpAddr> = lan.into_iter().collect();
    let any = proxy_at(
        "0.0.0.0:0",
        scope(&lan_hosts),
        &store,
        ProxyStartOptions::default(),
    )
    .await?;
    let port = any.addr.port();
    let here = SocketAddr::from(([127, 0, 0, 1], port));
    let answer = ask(here, &get(&here.to_string())).await?;
    refused_once(&answer, &store, 1)?;
    if let Some(ip) = lan {
        let answer = ask(here, &get(&SocketAddr::new(ip, port).to_string())).await?;
        refused_once(&answer, &store, 2)?;
    }
    Ok(())
}

#[tokio::test]
async fn a_tunnel_to_the_proxy_itself_is_refused_once() -> TestResult {
    // Out of scope and passed through: the tunnel itself is refused.
    let store = WorkspaceStore::open_in_memory()?;
    let options = ProxyStartOptions::default().with_passthrough_out_of_scope(true);
    let outside = ScopePolicy::new(vec!["example.test".into()], vec![], true);
    let proxy = proxy_at("127.0.0.1:0", outside, &store, options).await?;
    let authority = proxy.addr.to_string();
    let connect =
        format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n\r\n");
    let answer = ask(proxy.addr, &connect).await?;
    refused_once(&answer, &store, 1)?;

    // In scope and decrypted: the request inside is refused.
    let store = WorkspaceStore::open_in_memory()?;
    let proxy = proxy_at(
        "127.0.0.1:0",
        scope(&[]),
        &store,
        ProxyStartOptions::default(),
    )
    .await?;
    let authority = format!("localhost:{}", proxy.addr.port());
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from_pem_slice(proxy.ca_pem.as_bytes())?)?;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let answer = tokio::time::timeout(STEP, async {
        let mut client = TcpStream::connect(proxy.addr).await?;
        let connect = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n");
        client.write_all(connect.as_bytes()).await?;
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(client.read_u8().await?);
        }
        let name = ServerName::try_from("localhost").map_err(std::io::Error::other)?;
        let mut tls = tokio_rustls::TlsConnector::from(Arc::new(tls))
            .connect(name, client)
            .await?;
        let get = format!("GET / HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n\r\n");
        tls.write_all(get.as_bytes()).await?;
        let mut out = vec![0_u8; 1024];
        let n = tls.read(&mut out).await?;
        std::io::Result::Ok(String::from_utf8_lossy(&out[..n]).into_owned())
    })
    .await??;
    refused_once(&answer, &store, 1)?;
    Ok(())
}

#[tokio::test]
async fn the_socks_listener_and_pentas_own_sends_are_refused_too() -> TestResult {
    let store = WorkspaceStore::open_in_memory()?;
    let socks = proxy::start_socks5_proxy(
        "127.0.0.1:0",
        Arc::new(scope(&[])),
        Upstream::direct(),
        EventBus::new(),
    )
    .await?;
    let [high, low] = socks.listen_addr.port().to_be_bytes();
    let reply = tokio::time::timeout(STEP, async {
        let mut client = TcpStream::connect(socks.listen_addr).await?;
        client.write_all(&[5, 1, 0]).await?;
        let mut chosen = [0_u8; 2];
        client.read_exact(&mut chosen).await?;
        client
            .write_all(&[5, 1, 0, 1, 127, 0, 0, 1, high, low])
            .await?;
        let mut reply = [0_u8; 2];
        client.read_exact(&mut reply).await?;
        std::io::Result::Ok(reply)
    })
    .await??;
    assert_eq!(reply, [5, 2], "not allowed");

    let proxy = proxy_at(
        "127.0.0.1:0",
        scope(&[]),
        &store,
        ProxyStartOptions::default(),
    )
    .await?;
    let send = ReplayRequest {
        method: "GET".into(),
        url: format!("http://{}/", proxy.addr),
        headers: Default::default(),
        body: Vec::new(),
    };
    let sent = replay_with_options(&send, &scope(&[]), &store, ReplayOptions::default()).await;
    assert!(
        matches!(&sent, Err(ReplayError::PolicyDenied(why)) if why.contains("Penta's own proxy")),
        "{sent:?}"
    );
    assert!(store.list_traffic(10)?.is_empty());
    Ok(())
}

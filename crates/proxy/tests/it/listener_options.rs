//! Listener options: TLS pass-through hosts, upstream proxy rules, and CA certificate export.

use std::error::Error;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use base64::Engine as _;
use domain::{BlobStore, EventBus, WorkspaceStore};
use policy::ScopePolicy;
use proxy::{
    CaCertFormat, HostPattern, ListenerRouting, ProxyConfig, ProxyStartOptions, RunningProxy,
    UpstreamHop, UpstreamProxy, UpstreamProxyKind, UpstreamRule, WorkspaceCa,
    start_proxy_with_options,
};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

type TestResult = Result<(), Box<dyn Error>>;

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    std::env::temp_dir().join(format!("penta-{tag}-{}-{nanos}", std::process::id()))
}

async fn start(
    tag: &str,
    store: &WorkspaceStore,
    scope: Vec<String>,
    routing: ListenerRouting,
) -> Result<RunningProxy, Box<dyn Error>> {
    let dir = temp_dir(tag);
    Ok(start_proxy_with_options(
        ProxyConfig {
            listen_addr: "127.0.0.1:0".to_string(),
            ..ProxyConfig::default()
        },
        ScopePolicy::new(scope, vec![], true).for_operator(),
        store.clone(),
        BlobStore::open(dir.join("blobs"))?,
        EventBus::new(),
        tag,
        ProxyStartOptions::default().with_upstream(proxy::Upstream::new(routing)),
    )
    .await?)
}

fn rule(pattern: &str, hop: UpstreamHop) -> Result<UpstreamRule, String> {
    Ok(UpstreamRule {
        destination: HostPattern::parse(pattern)?,
        hop,
    })
}

fn crypto() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

/// TLS origin for `localhost` with its own self-signed certificate; greets every client.
async fn spawn_tls_origin() -> Result<(SocketAddr, CertificateDer<'static>), Box<dyn Error>> {
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])?;
    let cert_der = certified.cert.der().clone();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(certified.key_pair.serialize_der()));
    let config = rustls::ServerConfig::builder_with_provider(crypto())
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(vec![cert_der.clone()], key)?;
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        while let Ok((sock, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                if let Ok(mut tls) = acceptor.accept(sock).await {
                    let _ = tls.write_all(b"ORIGIN-HELLO").await;
                    let _ = tls.shutdown().await;
                }
            });
        }
    });
    Ok((addr, cert_der))
}

async fn read_head<S: AsyncRead + Unpin>(stream: &mut S) -> std::io::Result<String> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(stream.read_u8().await?);
    }
    Ok(String::from_utf8_lossy(&head).into_owned())
}

/// CONNECT through the proxy, then TLS-handshake trusting only `trusted`.
async fn connect_tls_through(
    proxy: SocketAddr,
    target: &str,
    trusted: &CertificateDer<'static>,
) -> Result<(Vec<u8>, String), Box<dyn Error>> {
    let mut tcp = TcpStream::connect(proxy).await?;
    tcp.write_all(format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n").as_bytes())
        .await?;
    let head = read_head(&mut tcp).await?;
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");

    let mut roots = rustls::RootCertStore::empty();
    roots.add(trusted.clone())?;
    let config = rustls::ClientConfig::builder_with_provider(crypto())
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let mut tls = connector
        .connect(ServerName::try_from("localhost")?, tcp)
        .await?;
    let peer = tls
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|chain| chain.first())
        .map(|c| c.as_ref().to_vec())
        .unwrap_or_default();
    let mut body = String::new();
    let _ = tls.read_to_string(&mut body).await;
    Ok((peer, body))
}

#[tokio::test]
async fn tls_passthrough_host_is_tunneled_without_interception() -> TestResult {
    let (origin, origin_cert) = spawn_tls_origin().await?;
    let target = format!("localhost:{}", origin.port());
    let store = WorkspaceStore::open_in_memory()?;
    // In scope, so without the pass-through entry the proxy would intercept this host.
    let running = start(
        "tls-passthrough",
        &store,
        vec!["localhost".to_string()],
        ListenerRouting {
            tls_passthrough: vec![HostPattern::parse("localhost")?],
            upstream_rules: Vec::new(),
            ..ListenerRouting::default()
        },
    )
    .await?;
    running.intercept.set_enabled(true);

    let (peer, body) = connect_tls_through(running.addr, &target, &origin_cert).await?;
    assert_eq!(peer, origin_cert.as_ref().to_vec());
    assert_eq!(body, "ORIGIN-HELLO");
    assert!(running.intercept.list_pending().is_empty());
    assert!(store.list_traffic(10)?.is_empty());

    // Remove the entry: the proxy now presents its own CA-signed leaf, which the origin-only
    // trust store rejects.
    running.update_upstream(proxy::Upstream::direct())?;
    assert!(
        connect_tls_through(running.addr, &target, &origin_cert)
            .await
            .is_err()
    );
    running.shutdown();
    Ok(())
}

#[tokio::test]
async fn a_listener_says_whether_it_forwards_to_an_upstream_proxy() -> TestResult {
    let store = WorkspaceStore::open_in_memory()?;
    let running = start(
        "chains-upstream",
        &store,
        vec!["localhost".to_string()],
        ListenerRouting::default(),
    )
    .await?;
    assert!(!running.chains_upstream());
    running.update_upstream(proxy::Upstream::new(ListenerRouting {
        upstream_rules: vec![rule(
            "localhost",
            UpstreamHop::Proxy(UpstreamProxy::new(UpstreamProxyKind::Http, "127.0.0.1", 9)?),
        )?],
        ..ListenerRouting::default()
    }))?;
    assert!(running.chains_upstream());
    running.shutdown();
    Ok(())
}

/// HTTP proxy that answers every request itself, echoing the request line and credentials.
async fn spawn_http_upstream() -> Result<SocketAddr, std::io::Error> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let Ok(head) = read_head(&mut sock).await else {
                    return;
                };
                let line = head.lines().next().unwrap_or_default();
                let auth = head
                    .lines()
                    .find_map(|l| {
                        l.split_once(':')
                            .filter(|(k, _)| k.eq_ignore_ascii_case("proxy-authorization"))
                            .map(|(_, v)| v.trim().to_string())
                    })
                    .unwrap_or_default();
                let body = format!("UPSTREAM {line} AUTH {auth}");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });
    Ok(addr)
}

/// Origin that answers each connection with its request line.
async fn spawn_echo_origin() -> Result<SocketAddr, std::io::Error> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let Ok(head) = read_head(&mut sock).await else {
                    return;
                };
                let body = format!("ORIGIN {}", head.lines().next().unwrap_or_default());
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });
    Ok(addr)
}

async fn relay<A, B>(mut a: A, mut b: B)
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let _ = tokio::io::copy_bidirectional(&mut a, &mut b).await;
}

/// SOCKS5 proxy requiring `user`/`pass`; counts tunnels it opened.
async fn spawn_socks5(
    user: &'static str,
    pass: &'static str,
) -> Result<(SocketAddr, Arc<AtomicUsize>), std::io::Error> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let tunnels = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&tunnels);
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let counter = Arc::clone(&counter);
            tokio::spawn(async move {
                let result: std::io::Result<()> = async {
                    let mut hello = [0_u8; 2];
                    sock.read_exact(&mut hello).await?;
                    let mut methods = vec![0_u8; usize::from(hello[1])];
                    sock.read_exact(&mut methods).await?;
                    if !methods.contains(&0x02) {
                        sock.write_all(&[0x05, 0xFF]).await?;
                        return Ok(());
                    }
                    sock.write_all(&[0x05, 0x02]).await?;
                    let _version = sock.read_u8().await?;
                    let mut name = vec![0_u8; usize::from(sock.read_u8().await?)];
                    sock.read_exact(&mut name).await?;
                    let mut secret = vec![0_u8; usize::from(sock.read_u8().await?)];
                    sock.read_exact(&mut secret).await?;
                    if name != user.as_bytes() || secret != pass.as_bytes() {
                        sock.write_all(&[0x01, 0x01]).await?;
                        return Ok(());
                    }
                    sock.write_all(&[0x01, 0x00]).await?;
                    let mut req = [0_u8; 4];
                    sock.read_exact(&mut req).await?;
                    let host = match req[3] {
                        0x01 => {
                            let mut ip = [0_u8; 4];
                            sock.read_exact(&mut ip).await?;
                            std::net::Ipv4Addr::from(ip).to_string()
                        }
                        0x03 => {
                            let mut name = vec![0_u8; usize::from(sock.read_u8().await?)];
                            sock.read_exact(&mut name).await?;
                            String::from_utf8_lossy(&name).into_owned()
                        }
                        _ => return Ok(()),
                    };
                    let port = sock.read_u16().await?;
                    let upstream = TcpStream::connect((host.as_str(), port)).await?;
                    counter.fetch_add(1, Ordering::SeqCst);
                    sock.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                        .await?;
                    relay(sock, upstream).await;
                    Ok(())
                }
                .await;
                let _ = result;
            });
        }
    });
    Ok((addr, tunnels))
}

async fn proxied_get(
    proxy: SocketAddr,
    url_authority: &str,
    path: &str,
) -> std::io::Result<String> {
    let mut client = TcpStream::connect(proxy).await?;
    client
        .write_all(
            format!(
                "GET http://{url_authority}{path} HTTP/1.1\r\nHost: {url_authority}\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .await?;
    let mut out = String::new();
    client.read_to_string(&mut out).await?;
    Ok(out)
}

#[tokio::test]
async fn upstream_rules_route_first_match_and_fall_back_to_direct() -> TestResult {
    let http_upstream = spawn_http_upstream().await?;
    let (socks, socks_tunnels) = spawn_socks5("bob", "socks-pw").await?;
    let origin = spawn_echo_origin().await?;
    let direct_origin = spawn_echo_origin().await?;
    // Nothing listens here: a reply can only come from the HTTP upstream.
    let unreachable = TcpListener::bind("127.0.0.1:0").await?.local_addr()?.port();

    let http_hop = UpstreamProxy::new(UpstreamProxyKind::Http, "127.0.0.1", http_upstream.port())?
        .with_credentials("alice", "s3cret")?;
    let socks_hop = UpstreamProxy::new(UpstreamProxyKind::Socks5, "127.0.0.1", socks.port())?
        .with_credentials("bob", "socks-pw")?;
    let store = WorkspaceStore::open_in_memory()?;
    let running = start(
        "upstream-rules",
        &store,
        vec!["localhost".to_string(), "127.0.0.1".to_string()],
        ListenerRouting {
            tls_passthrough: Vec::new(),
            upstream_rules: vec![
                rule("localhost", UpstreamHop::Proxy(http_hop))?,
                rule(
                    &format!("127.0.0.1:{}", origin.port()),
                    UpstreamHop::Proxy(socks_hop),
                )?,
                // Same destination as the SOCKS rule above; the first match must win.
                rule(&format!("127.0.0.1:{}", origin.port()), UpstreamHop::Direct)?,
            ],
            ..ListenerRouting::default()
        },
    )
    .await?;

    let via_http = proxied_get(
        running.addr,
        &format!("localhost:{unreachable}"),
        "/via-rule",
    )
    .await?;
    let basic = base64::engine::general_purpose::STANDARD.encode("alice:s3cret");
    assert!(
        via_http.contains(&format!(
            "UPSTREAM GET http://localhost:{unreachable}/via-rule HTTP/1.1 AUTH Basic {basic}"
        )),
        "{via_http}"
    );

    let via_socks = proxied_get(running.addr, &origin.to_string(), "/socks").await?;
    assert!(
        via_socks.contains("ORIGIN GET /socks HTTP/1.1"),
        "{via_socks}"
    );
    assert_eq!(socks_tunnels.load(Ordering::SeqCst), 1);

    let direct = proxied_get(running.addr, &direct_origin.to_string(), "/direct").await?;
    assert!(direct.contains("ORIGIN GET /direct HTTP/1.1"), "{direct}");
    assert_eq!(socks_tunnels.load(Ordering::SeqCst), 1);

    running.shutdown();
    Ok(())
}

#[test]
fn der_export_is_the_same_certificate_as_pem_and_regeneration_replaces_it() -> TestResult {
    let dir = temp_dir("ca-export");
    let ca = WorkspaceCa::load_or_generate(&dir.join("ca"), "export")?;
    let pem_path = dir.join("ca.pem");
    let der_path = dir.join("ca.der");
    ca.export_certificate(&pem_path, CaCertFormat::Pem)?;
    ca.export_certificate(&der_path, CaCertFormat::Der)?;

    let der = std::fs::read(&der_path)?;
    let from_pem = CertificateDer::from_pem_file(&pem_path)?;
    assert_eq!(der, from_pem.as_ref());
    let parsed = rcgen::CertificateParams::from_ca_cert_der(&CertificateDer::from(der.clone()))?;
    assert!(matches!(parsed.is_ca, rcgen::IsCa::Ca(_)));
    let expected: Vec<String> = Sha256::digest(&der)
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect();
    assert_eq!(ca.fingerprint_sha256(), expected.join(":"));

    let rotated = WorkspaceCa::regenerate(&dir.join("ca"), "export")?;
    assert_ne!(rotated.fingerprint_sha256(), ca.fingerprint_sha256());
    let reloaded = WorkspaceCa::load_or_generate(&dir.join("ca"), "export")?;
    assert_eq!(reloaded.fingerprint_sha256(), rotated.fingerprint_sha256());

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

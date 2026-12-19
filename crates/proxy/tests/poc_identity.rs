//! A PoC run's proxy identity: only a registered per-run secret tags traffic as PoC traffic, on
//! plain HTTP and on HTTPS through the CONNECT that carries the credential; the credential is
//! never forwarded or recorded.

use std::error::Error;
use std::net::SocketAddr;
use std::sync::Arc;

use base64::Engine as _;
use domain::{BlobStore, EventBus, TrafficRecord, TrafficTool, WorkspaceStore};
use policy::ScopePolicy;
use proxy::poc_identity::{POC_PROXY_USER, PocIdentity};
use proxy::{
    ProxyConfig, ProxyStartOptions, RunningProxy, UpstreamTlsConfig, start_proxy_with_options,
};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

type TestResult = Result<(), Box<dyn Error>>;

fn crypto() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

async fn read_head<S: AsyncRead + Unpin>(stream: &mut S) -> std::io::Result<String> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(stream.read_u8().await?);
    }
    Ok(String::from_utf8_lossy(&head).into_owned())
}

fn echo(head: &str) -> String {
    let body = format!("SAW {}", head.replace("\r\n", "|"));
    format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

async fn plain_origin() -> std::io::Result<SocketAddr> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                if let Ok(head) = read_head(&mut sock).await {
                    let _ = sock.write_all(echo(&head).as_bytes()).await;
                }
            });
        }
    });
    Ok(addr)
}

async fn tls_origin() -> Result<(SocketAddr, CertificateDer<'static>), Box<dyn Error>> {
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])?;
    let cert = certified.cert.der().clone();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(certified.key_pair.serialize_der()));
    let config = rustls::ServerConfig::builder_with_provider(crypto())
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(vec![cert.clone()], key)?;
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        while let Ok((sock, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(sock).await else {
                    return;
                };
                if let Ok(head) = read_head(&mut tls).await {
                    let _ = tls.write_all(echo(&head).as_bytes()).await;
                    let _ = tls.shutdown().await;
                }
            });
        }
    });
    Ok((addr, cert))
}

async fn start(
    origin_cert: Option<CertificateDer<'static>>,
) -> Result<(RunningProxy, WorkspaceStore), Box<dyn Error>> {
    let dir = std::env::temp_dir().join(format!("penta-poc-id-proxy-{}", std::process::id()));
    let store = WorkspaceStore::open_in_memory()?;
    let mut options = ProxyStartOptions::default();
    if let Some(cert) = origin_cert {
        options = options.with_upstream_tls(UpstreamTlsConfig {
            client_identity: None,
            extra_root_certs: vec![cert],
        });
    }
    let running = start_proxy_with_options(
        ProxyConfig {
            listen_addr: "127.0.0.1:0".to_string(),
            ..ProxyConfig::default()
        },
        ScopePolicy::new(vec!["127.0.0.1".into(), "localhost".into()], vec![], true).for_operator(),
        store.clone(),
        BlobStore::open(dir.join("blobs"))?,
        EventBus::new(),
        "poc-identity",
        options,
    )
    .await?;
    Ok((running, store))
}

fn basic(scheme: &str, user: &str, pass: &str) -> String {
    format!(
        "{scheme} {}",
        base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"))
    )
}

/// A plain HTTP GET through the proxy with a `Proxy-Authorization` line; the origin's echo.
async fn plain_get(
    proxy: SocketAddr,
    origin: SocketAddr,
    auth: &str,
) -> Result<String, Box<dyn Error>> {
    let mut c = TcpStream::connect(proxy).await?;
    c.write_all(
        format!("GET http://{origin}/p HTTP/1.1\r\nHost: {origin}\r\nProxy-Authorization: {auth}\r\nConnection: close\r\n\r\n")
            .as_bytes(),
    )
    .await?;
    let mut out = String::new();
    c.read_to_string(&mut out).await?;
    Ok(out)
}

/// HTTPS through a CONNECT carrying `auth`, trusting the proxy's CA; the origin's echo.
async fn tls_get(
    proxy: &RunningProxy,
    origin: SocketAddr,
    auth: &str,
) -> Result<String, Box<dyn Error>> {
    let target = format!("localhost:{}", origin.port());
    let mut tcp = TcpStream::connect(proxy.addr).await?;
    tcp.write_all(
        format!(
            "CONNECT {target} HTTP/1.1\r\nHost: {target}\r\nProxy-Authorization: {auth}\r\n\r\n"
        )
        .as_bytes(),
    )
    .await?;
    let head = read_head(&mut tcp).await?;
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from_pem_slice(proxy.ca_pem.as_bytes())?)?;
    let config = rustls::ClientConfig::builder_with_provider(crypto())
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let mut tls = tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(ServerName::try_from("localhost")?, tcp)
        .await?;
    tls.write_all(
        format!("GET /s HTTP/1.1\r\nHost: {target}\r\nConnection: close\r\n\r\n").as_bytes(),
    )
    .await?;
    let mut out = String::new();
    let _ = tls.read_to_string(&mut out).await;
    Ok(out)
}

/// The newest completed exchange, once one newer than `after` exists.
async fn newest(store: &WorkspaceStore, after: &mut i64) -> Result<TrafficRecord, Box<dyn Error>> {
    for _ in 0..50 {
        if let Some(t) = store.list_traffic(1)?.into_iter().next()
            && t.id > *after
            && t.status_code != 0
        {
            *after = t.id;
            return Ok(t);
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    Err("no new exchange recorded".into())
}

fn assert_no_credential(rec: &TrafficRecord, echoed: &str) {
    assert!(
        !rec.request_headers_json
            .to_lowercase()
            .contains("proxy-authorization"),
        "{}",
        rec.request_headers_json
    );
    assert!(
        !echoed.to_lowercase().contains("proxy-authorization"),
        "{echoed}"
    );
}

#[tokio::test]
async fn a_registered_secret_tags_plain_http_as_poc_and_a_forged_one_does_not() -> TestResult {
    let origin = plain_origin().await?;
    let (running, store) = start(None).await?;
    let mut seen = 0;
    let id = PocIdentity::register()?;
    let secret = id
        .proxy_url("http://127.0.0.1:1")
        .split('@')
        .next()
        .and_then(|s| s.rsplit(':').next())
        .map(str::to_string)
        .ok_or("no secret in the URL")?;

    // The scheme name is case-insensitive.
    let echoed = plain_get(
        running.addr,
        origin,
        &basic("bAsIc", POC_PROXY_USER, &secret),
    )
    .await?;
    let rec = newest(&store, &mut seen).await?;
    assert_eq!(rec.tool, TrafficTool::Poc);
    assert_no_credential(&rec, &echoed);

    let echoed = plain_get(
        running.addr,
        origin,
        &basic("Basic", POC_PROXY_USER, "forged"),
    )
    .await?;
    let rec = newest(&store, &mut seen).await?;
    assert_eq!(rec.tool, TrafficTool::Proxy);
    assert_no_credential(&rec, &echoed);

    // Once the run ends its secret identifies nothing.
    drop(id);
    plain_get(
        running.addr,
        origin,
        &basic("Basic", POC_PROXY_USER, &secret),
    )
    .await?;
    assert_eq!(newest(&store, &mut seen).await?.tool, TrafficTool::Proxy);
    running.shutdown();
    Ok(())
}

#[tokio::test]
async fn the_connect_credential_tags_the_requests_inside_the_tunnel() -> TestResult {
    let (origin, cert) = tls_origin().await?;
    let (running, store) = start(Some(cert)).await?;
    let mut seen = 0;
    let id = PocIdentity::register()?;
    let secret = id
        .proxy_url("http://127.0.0.1:1")
        .split('@')
        .next()
        .and_then(|s| s.rsplit(':').next())
        .map(str::to_string)
        .ok_or("no secret in the URL")?;

    let echoed = tls_get(&running, origin, &basic("Basic", POC_PROXY_USER, &secret)).await?;
    assert!(echoed.contains("SAW GET /s"), "{echoed}");
    let rec = newest(&store, &mut seen).await?;
    assert_eq!(rec.tool, TrafficTool::Poc);
    assert_no_credential(&rec, &echoed);

    let echoed = tls_get(&running, origin, &basic("Basic", POC_PROXY_USER, "forged")).await?;
    assert!(echoed.contains("SAW GET /s"), "{echoed}");
    assert_eq!(newest(&store, &mut seen).await?.tool, TrafficTool::Proxy);
    drop(id);
    running.shutdown();
    Ok(())
}

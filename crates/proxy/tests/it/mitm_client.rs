//! A TLS origin for `localhost` and a client that reaches it through the listener's MITM.

use std::error::Error;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use bytes::Bytes;
use domain::{BlobStore, EventBus, WorkspaceStore};
use http_body_util::{BodyExt, Full};
use hyper::client::conn::{http1, http2};
use hyper::{Request, Response};
use hyper_util::rt::{TokioExecutor, TokioIo};
use policy::ScopePolicy;
use proxy::{ProxyConfig, ProxyStartOptions, RunningProxy, start_proxy_with_options};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;

use crate::in_folder::ProxyInFolder;

pub type TestResult = Result<(), Box<dyn Error>>;
pub type ServerStream = tokio_rustls::server::TlsStream<TcpStream>;
pub type ClientStream = tokio_rustls::client::TlsStream<TcpStream>;

fn crypto() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

pub fn scope() -> ScopePolicy {
    ScopePolicy::new(vec!["localhost".to_string()], vec![], true).for_operator()
}

pub async fn listener(
    tag: &str,
    store: &WorkspaceStore,
    max_body_bytes: usize,
    options: ProxyStartOptions,
) -> Result<(ProxyInFolder, BlobStore), Box<dyn Error>> {
    let dir = tempfile::tempdir()?;
    let blobs = BlobStore::open(dir.path().join("blobs"))?;
    let proxy = start_proxy_with_options(
        ProxyConfig {
            listen_addr: "127.0.0.1:0".to_string(),
            record_bodies: true,
            max_body_bytes,
        },
        scope(),
        store.clone(),
        blobs.clone(),
        EventBus::new(),
        tag,
        options,
    )
    .await?;
    Ok((ProxyInFolder::new(proxy, dir), blobs))
}

/// An origin that hands each TLS connection, and its number from 1, to `serve`.
pub async fn origin<F, Fut>(
    alpn: &'static [u8],
    serve: F,
) -> Result<(SocketAddr, Arc<AtomicUsize>), Box<dyn Error>>
where
    F: Fn(ServerStream, usize) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    origin_after(alpn, |_| {}, serve).await
}

/// [`origin`] that runs `before` for each connection ahead of its TLS handshake.
pub async fn origin_after<B, F, Fut>(
    alpn: &'static [u8],
    before: B,
    serve: F,
) -> Result<(SocketAddr, Arc<AtomicUsize>), Box<dyn Error>>
where
    B: Fn(usize) + Send + 'static,
    F: Fn(ServerStream, usize) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])?;
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(certified.key_pair.serialize_der()));
    let mut config = rustls::ServerConfig::builder_with_provider(crypto())
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(vec![certified.cert.der().clone()], key)?;
    config.alpn_protocols = vec![alpn.to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let connections = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&connections);
    let serve = Arc::new(serve);
    tokio::spawn(async move {
        while let Ok((sock, _)) = listener.accept().await {
            let number = counted.fetch_add(1, Ordering::SeqCst) + 1;
            let acceptor = acceptor.clone();
            let serve = Arc::clone(&serve);
            before(number);
            tokio::spawn(async move {
                if let Ok(tls) = acceptor.accept(sock).await {
                    serve(tls, number).await;
                }
            });
        }
    });
    Ok((addr, connections))
}

/// The head of the next request on `stream` and its `Content-Length` body; `None` at the end.
pub async fn read_request(stream: &mut ServerStream) -> Option<String> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(stream.read_u8().await.ok()?);
    }
    let head = String::from_utf8_lossy(&head).into_owned();
    let length = head
        .lines()
        .filter_map(|line| line.split_once(':'))
        .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, value)| value.trim().parse::<usize>().ok())
        .unwrap_or(0);
    let mut body = vec![0; length];
    stream.read_exact(&mut body).await.ok()?;
    Some(head)
}

/// CONNECT to `localhost:port` and TLS-handshake trusting the Penta CA.
pub async fn connect(
    proxy: &RunningProxy,
    port: u16,
    alpn: &[u8],
) -> Result<ClientStream, Box<dyn Error>> {
    connect_at(proxy.addr, &proxy.ca_pem, port, alpn).await
}

/// [`connect`] through the listener at `at`, whose certificates the CA `ca_pem` signs.
pub async fn connect_at(
    at: SocketAddr,
    ca_pem: &str,
    port: u16,
    alpn: &[u8],
) -> Result<ClientStream, Box<dyn Error>> {
    let mut tcp = TcpStream::connect(at).await?;
    let target = format!("localhost:{port}");
    tcp.write_all(format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n").as_bytes())
        .await?;
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(tcp.read_u8().await?);
    }
    assert!(head.starts_with(b"HTTP/1.1 200"));
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from_pem_slice(ca_pem.as_bytes())?)?;
    let mut config = rustls::ClientConfig::builder_with_provider(crypto())
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![alpn.to_vec()];
    Ok(tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(ServerName::try_from("localhost")?, tcp)
        .await?)
}

/// One HTTP/1.1 client connection through the listener.
pub struct H1 {
    sender: http1::SendRequest<Full<Bytes>>,
    port: u16,
}

impl H1 {
    pub async fn open(proxy: &RunningProxy, port: u16) -> Result<Self, Box<dyn Error>> {
        let tls = connect(proxy, port, b"http/1.1").await?;
        let (sender, conn) = http1::handshake(TokioIo::new(tls)).await?;
        tokio::spawn(conn);
        Ok(Self { sender, port })
    }

    pub async fn request(
        &mut self,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
    ) -> Result<Response<hyper::body::Incoming>, Box<dyn Error>> {
        self.send(method, path, headers, Bytes::new()).await
    }

    pub async fn send(
        &mut self,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: Bytes,
    ) -> Result<Response<hyper::body::Incoming>, Box<dyn Error>> {
        let mut req = Request::builder()
            .method(method)
            .uri(path)
            .header("host", format!("localhost:{}", self.port));
        for (name, value) in headers {
            req = req.header(*name, *value);
        }
        self.sender.ready().await?;
        Ok(self.sender.send_request(req.body(Full::new(body))?).await?)
    }

    /// Send and read the whole answer: its status and body.
    pub async fn get(&mut self, path: &str) -> Result<(u16, Bytes), Box<dyn Error>> {
        let resp = self.request("GET", path, &[]).await?;
        let status = resp.status().as_u16();
        Ok((status, resp.into_body().collect().await?.to_bytes()))
    }
}

/// One HTTP/2 client connection through the listener.
pub async fn h2(
    proxy: &RunningProxy,
    port: u16,
) -> Result<http2::SendRequest<Full<Bytes>>, Box<dyn Error>> {
    let tls = connect(proxy, port, b"h2").await?;
    let (sender, conn) = http2::handshake(TokioExecutor::new(), TokioIo::new(tls)).await?;
    tokio::spawn(conn);
    Ok(sender)
}

//! HTTP/2 on both sides of the MITM, WebSocket over HTTP/1 next to it, and invisible TLS
//! proxying (a client that sends TLS straight to the listener, target taken from SNI).

use std::error::Error;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use crate::in_folder::ProxyInFolder;
use bytes::Bytes;
use domain::{BlobStore, EventBus, TrafficRecord, WorkspaceStore};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper::{Request, Response, Version};
use hyper_util::rt::{TokioExecutor, TokioIo};
use policy::ScopePolicy;
use proxy::{
    ListenerRouting, ProxyConfig, ProxyStartOptions, RunningProxy, start_proxy_with_options,
};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

type TestResult = Result<(), Box<dyn Error>>;

fn crypto() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

async fn start(
    tag: &str,
    store: &WorkspaceStore,
    bus: &EventBus,
    routing: ListenerRouting,
) -> Result<ProxyInFolder, Box<dyn Error>> {
    let dir = tempfile::tempdir()?;
    let running = start_proxy_with_options(
        ProxyConfig {
            listen_addr: "127.0.0.1:0".to_string(),
            ..ProxyConfig::default()
        },
        ScopePolicy::new(
            vec!["localhost".to_string(), "other.example".to_string()],
            vec!["denied.example".to_string()],
            true,
        )
        .for_operator(),
        store.clone(),
        BlobStore::open(dir.path().join("blobs"))?,
        bus.clone(),
        tag,
        ProxyStartOptions::default().with_upstream(proxy::Upstream::new(routing)),
    )
    .await?;
    Ok(ProxyInFolder::new(running, dir))
}

fn origin_tls(alpn: &[&[u8]]) -> Result<tokio_rustls::TlsAcceptor, Box<dyn Error>> {
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])?;
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(certified.key_pair.serialize_der()));
    let mut config = rustls::ServerConfig::builder_with_provider(crypto())
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(vec![certified.cert.der().clone()], key)?;
    config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    Ok(tokio_rustls::TlsAcceptor::from(Arc::new(config)))
}

/// Answers `<version> <method> <path> body=<len> host=<Host or :authority>`, followed by
/// ` cookie=<line>|<line>` when the request had `Cookie` lines.
async fn describe(req: Request<Incoming>) -> Result<Response<Full<Bytes>>, hyper::Error> {
    let version = req.version();
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let host = req
        .headers()
        .get(hyper::header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
        .or_else(|| req.uri().authority().map(|a| a.as_str().to_string()))
        .unwrap_or_default();
    let cookies = req
        .headers()
        .get_all(hyper::header::COOKIE)
        .iter()
        .map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned())
        .collect::<Vec<_>>();
    let body = req.into_body().collect().await?.to_bytes();
    let mut answer = format!(
        "{version:?} {method} {path} body={} host={host}",
        body.len()
    );
    if !cookies.is_empty() {
        answer.push_str(&format!(" cookie={}", cookies.join("|")));
    }
    Ok(Response::new(Full::new(Bytes::from(answer))))
}

const H2_ONLY: &[&[u8]] = &[b"h2"];
const H2_AND_H1: &[&[u8]] = &[b"h2", b"http/1.1"];
const H1_ONLY: &[&[u8]] = &[b"http/1.1"];

/// HTTPS origin for `localhost` offering `alpn`; [`H2_ONLY`] serves only HTTP/2, anything
/// else serves whichever version the client speaks.
async fn spawn_origin(alpn: &'static [&'static [u8]]) -> Result<SocketAddr, Box<dyn Error>> {
    let acceptor = origin_tls(alpn)?;
    let h2_only = alpn == H2_ONLY;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        while let Ok((sock, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(sock).await else {
                    return;
                };
                let io = TokioIo::new(tls);
                if h2_only {
                    let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                        .serve_connection(io, service_fn(describe))
                        .await;
                } else {
                    let _ = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new())
                        .serve_connection(io, service_fn(describe))
                        .await;
                }
            });
        }
    });
    Ok(addr)
}

async fn read_head<S: AsyncRead + Unpin>(stream: &mut S) -> std::io::Result<String> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(stream.read_u8().await?);
    }
    Ok(String::from_utf8_lossy(&head).into_owned())
}

fn client_tls(
    proxy: &RunningProxy,
    alpn: &[&[u8]],
) -> Result<tokio_rustls::TlsConnector, Box<dyn Error>> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from_pem_slice(proxy.ca_pem.as_bytes())?)?;
    let mut config = rustls::ClientConfig::builder_with_provider(crypto())
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    Ok(tokio_rustls::TlsConnector::from(Arc::new(config)))
}

/// CONNECT to `localhost:port` through the proxy and TLS-handshake trusting the Penta CA.
async fn connect_mitm(
    proxy: &RunningProxy,
    port: u16,
    alpn: &[&[u8]],
) -> Result<tokio_rustls::client::TlsStream<TcpStream>, Box<dyn Error>> {
    let mut tcp = TcpStream::connect(proxy.addr).await?;
    let target = format!("localhost:{port}");
    tcp.write_all(format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n").as_bytes())
        .await?;
    let head = read_head(&mut tcp).await?;
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    Ok(client_tls(proxy, alpn)?
        .connect(ServerName::try_from("localhost")?, tcp)
        .await?)
}

async fn send<S>(
    io: S,
    h2: bool,
    req: Request<Full<Bytes>>,
) -> Result<(Version, String), Box<dyn Error>>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let resp = if h2 {
        let (mut sender, conn) =
            hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(io)).await?;
        tokio::spawn(conn);
        sender.send_request(req).await?
    } else {
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(io)).await?;
        tokio::spawn(conn);
        sender.send_request(req).await?
    };
    let version = resp.version();
    let body = resp.into_body().collect().await?.to_bytes();
    Ok((version, String::from_utf8_lossy(&body).into_owned()))
}

fn recorded(store: &WorkspaceStore, path: &str) -> Result<TrafficRecord, Box<dyn Error>> {
    store
        .list_traffic(50)?
        .into_iter()
        .find(|r| r.path == path)
        .ok_or_else(|| format!("no History item for {path}").into())
}

#[tokio::test]
async fn h2_and_h1_clients_share_the_listener_and_history_records_the_version() -> TestResult {
    let origin = spawn_origin(H2_AND_H1).await?;
    let store = WorkspaceStore::open_in_memory()?;
    let proxy = start(
        "h2-mitm",
        &store,
        &EventBus::new(),
        ListenerRouting::default(),
    )
    .await?;
    let authority = format!("localhost:{}", origin.port());

    let tls = connect_mitm(&proxy, origin.port(), &[b"h2", b"http/1.1"]).await?;
    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));
    let req = Request::post(format!("https://{authority}/h2"))
        .body(Full::new(Bytes::from_static(b"hello")))?;
    let (version, body) = send(tls, true, req).await?;
    assert_eq!(version, Version::HTTP_2);
    // The upstream was also reached over h2, with the body and the client's :authority.
    assert_eq!(body, format!("HTTP/2.0 POST /h2 body=5 host={authority}"));
    let record = recorded(&store, "/h2")?;
    assert_eq!(record.http_version, "HTTP/2");
    assert_eq!(record.method, "POST");
    assert_eq!(record.host, authority);
    let headers = domain::HeaderList::from_json(&record.request_headers_json)?;
    assert!(!headers.iter().any(|(name, _)| name.starts_with(':')));
    assert!(!headers.contains("content-length"));

    // An HTTP/1.1 client on the same listener still works; its framing reaches the origin.
    let tls = connect_mitm(&proxy, origin.port(), &[b"http/1.1"]).await?;
    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"http/1.1"[..]));
    let req = Request::post("/h1")
        .header(hyper::header::HOST, &authority)
        .header(hyper::header::CONNECTION, "keep-alive")
        .body(Full::new(Bytes::from_static(b"abc")))?;
    let (version, body) = send(tls, false, req).await?;
    assert_eq!(version, Version::HTTP_11);
    assert_eq!(body, format!("HTTP/2.0 POST /h1 body=3 host={authority}"));
    assert_eq!(recorded(&store, "/h1")?.http_version, "HTTP/2");

    proxy.shutdown().await;
    Ok(())
}

/// An HTTP/2 client can ask a server for another site; its row must not read as this one's.
#[tokio::test]
async fn history_names_the_other_host_an_h2_client_asked_for() -> TestResult {
    let origin = spawn_origin(H2_AND_H1).await?;
    let store = WorkspaceStore::open_in_memory()?;
    let proxy = start(
        "h2-foreign",
        &store,
        &EventBus::new(),
        ListenerRouting::default(),
    )
    .await?;
    let own = format!("localhost:{}", origin.port());
    for (path, authority, host_line) in [
        ("/own", own.as_str(), None),
        ("/foreign", "other.example", Some("other.example")),
    ] {
        let tls = connect_mitm(&proxy, origin.port(), &[b"h2"]).await?;
        let req = Request::get(format!("https://{authority}{path}")).body(Full::default())?;
        let (_, body) = send(tls, true, req).await?;
        assert_eq!(body, format!("HTTP/2.0 GET {path} body=0 host={authority}"));
        let record = recorded(&store, path)?;
        assert_eq!(record.host, own);
        let headers = domain::HeaderList::from_json(&record.request_headers_json)?;
        assert_eq!(headers.get("host"), host_line, "{path}");
        assert_eq!(
            proxy::asks_for_host(&headers, "localhost", origin.port()),
            host_line.is_none()
        );
    }
    let tls = connect_mitm(&proxy, origin.port(), &[b"h2"]).await?;
    let req = Request::get("https://denied.example/denied").body(Full::default())?;
    let (_, body) = send(tls, true, req).await?;
    assert!(body.contains("denylist"), "{body}");
    assert!(recorded(&store, "/denied").is_err());

    // The same over HTTP/1.1 in the tunnel.
    let tls = connect_mitm(&proxy, origin.port(), H1_ONLY).await?;
    let req = Request::get("/denied")
        .header(hyper::header::HOST, "denied.example")
        .body(Full::default())?;
    let (status, body) = send_status(tls, req).await?;
    assert_eq!(status, 403, "{body}");

    // A target that names another host is not used once a rule took the `Host` line away.
    proxy.rewrite.upsert_rule(proxy::RewriteRule {
        id: "r".to_string(),
        name: "no host".to_string(),
        enabled: true,
        priority: 1,
        phase: proxy::RewritePhase::Request,
        matcher: proxy::RewriteMatcher::default(),
        actions: vec![proxy::RewriteAction::RemoveHeader {
            name: "Host".to_string(),
        }],
    })?;
    let tls = connect_mitm(&proxy, origin.port(), H1_ONLY).await?;
    let req = Request::get("https://denied.example/bare")
        .header(hyper::header::HOST, &own)
        .body(Full::default())?;
    let (_, body) = send_status(tls, req).await?;
    assert_eq!(body, format!("HTTP/2.0 GET /bare body=0 host={own}"));
    proxy.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn h2_only_upstream_is_reached_from_an_h1_client() -> TestResult {
    let origin = spawn_origin(H2_ONLY).await?;
    let store = WorkspaceStore::open_in_memory()?;
    let proxy = start(
        "h2-only",
        &store,
        &EventBus::new(),
        ListenerRouting::default(),
    )
    .await?;
    let authority = format!("localhost:{}", origin.port());

    let tls = connect_mitm(&proxy, origin.port(), &[]).await?;
    let req = Request::get("/only-h2")
        .header(hyper::header::HOST, &authority)
        .body(Full::new(Bytes::new()))?;
    let (version, body) = send(tls, false, req).await?;
    assert_eq!(version, Version::HTTP_11);
    assert_eq!(
        body,
        format!("HTTP/2.0 GET /only-h2 body=0 host={authority}")
    );
    assert_eq!(recorded(&store, "/only-h2")?.http_version, "HTTP/2");
    proxy.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn websocket_upgrade_over_h1_still_relays_inside_mitm() -> TestResult {
    // Raw TLS origin: answers the handshake with 101, then sends one text frame.
    let acceptor = origin_tls(&[b"h2", b"http/1.1"])?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    tokio::spawn(async move {
        let Ok((sock, _)) = listener.accept().await else {
            return;
        };
        let Ok(mut tls) = acceptor.accept(sock).await else {
            return;
        };
        if read_head(&mut tls).await.is_err() {
            return;
        }
        let _ = tls
            .write_all(
                b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
                  Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n\x81\x05hello",
            )
            .await;
        tokio::time::sleep(Duration::from_secs(2)).await;
    });
    let store = WorkspaceStore::open_in_memory()?;
    let proxy = start(
        "h2-ws",
        &store,
        &EventBus::new(),
        ListenerRouting::default(),
    )
    .await?;

    // Browsers open WebSockets on an HTTP/1.1 connection; extended CONNECT is not offered.
    let mut tls = connect_mitm(&proxy, port, &[b"http/1.1"]).await?;
    tls.write_all(
        format!(
            "GET /ws HTTP/1.1\r\nHost: localhost:{port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
             Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
        )
        .as_bytes(),
    )
    .await?;
    let head = read_head(&mut tls).await?;
    assert!(head.starts_with("HTTP/1.1 101"), "{head}");
    let mut frame = [0_u8; 7];
    tokio::time::timeout(Duration::from_secs(5), tls.read_exact(&mut frame)).await??;
    assert_eq!(&frame, b"\x81\x05hello");
    proxy.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn invisible_tls_client_is_mitmed_by_sni_and_recorded() -> TestResult {
    let origin = spawn_origin(H2_AND_H1).await?;
    let store = WorkspaceStore::open_in_memory()?;
    let proxy = start(
        "invisible-tls",
        &store,
        &EventBus::new(),
        ListenerRouting {
            invisible_tls_port: origin.port(),
            ..ListenerRouting::default()
        },
    )
    .await?;

    // No CONNECT: TLS straight to the listener, as a client whose DNS points at the proxy.
    let tcp = TcpStream::connect(proxy.addr).await?;
    let tls = client_tls(&proxy, &[b"h2", b"http/1.1"])?
        .connect(ServerName::try_from("localhost")?, tcp)
        .await?;
    let h2 = tls.get_ref().1.alpn_protocol() == Some(&b"h2"[..]);
    let req = Request::get("https://localhost/invisible").body(Full::new(Bytes::new()))?;
    let (_, body) = send(tls, h2, req).await?;
    assert!(body.starts_with("HTTP/2.0 GET /invisible body=0"), "{body}");
    let record = recorded(&store, "/invisible")?;
    assert_eq!(record.host, format!("localhost:{}", origin.port()));
    assert_eq!(record.scheme, domain::TrafficScheme::Https);
    proxy.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn invisible_tls_without_sni_is_refused_and_logged() -> TestResult {
    let store = WorkspaceStore::open_in_memory()?;
    let bus = EventBus::new();
    let proxy = start("invisible-no-sni", &store, &bus, ListenerRouting::default()).await?;

    // rustls sends no SNI for an IP address name.
    let tcp = TcpStream::connect(proxy.addr).await?;
    let handshake = client_tls(&proxy, &[])?
        .connect(ServerName::try_from("127.0.0.1")?, tcp)
        .await;
    assert!(handshake.is_err());
    let logged = bus.snapshot().into_iter().any(|event| {
        event.payload["invisible_tls_refused"] == true && event.summary.contains("no SNI")
    });
    assert!(logged, "{:?}", bus.snapshot());
    assert!(store.list_traffic(10)?.is_empty());
    proxy.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn host_that_is_not_an_authority_never_reaches_an_h2_upstream() -> TestResult {
    let origin = spawn_origin(H2_AND_H1).await?;
    let store = WorkspaceStore::open_in_memory()?;
    let proxy = start(
        "h2-bad-host",
        &store,
        &EventBus::new(),
        ListenerRouting::default(),
    )
    .await?;
    let port = origin.port();

    // Spliced into an HTTP/2 URI, these would move :path to /admin or add userinfo, while
    // History, rules, Intercept, scope and vault all saw /real.
    for host in [
        format!("localhost:{port}/admin?"),
        format!("x@localhost:{port}"),
    ] {
        let tls = connect_mitm(&proxy, port, H1_ONLY).await?;
        let req = Request::get("/real")
            .header(hyper::header::HOST, &host)
            .body(Full::new(Bytes::new()))?;
        let (status, body) = send_status(tls, req).await?;
        assert_eq!(status, 400, "{host}: {body}");
        assert!(body.contains("not a host[:port]"), "{body}");
    }

    // A valid Host still reaches the h2 upstream at exactly the recorded path.
    let tls = connect_mitm(&proxy, port, H1_ONLY).await?;
    let req = Request::get("/real?q=1")
        .header(hyper::header::HOST, format!("localhost:{port}"))
        .body(Full::new(Bytes::new()))?;
    let (_, body) = send(tls, false, req).await?;
    assert_eq!(
        body,
        format!("HTTP/2.0 GET /real body=0 host=localhost:{port}")
    );
    assert_eq!(recorded(&store, "/real?q=1")?.http_version, "HTTP/2");
    proxy.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn split_h2_cookies_are_joined_for_an_h1_upstream() -> TestResult {
    let origin = spawn_origin(H1_ONLY).await?;
    let store = WorkspaceStore::open_in_memory()?;
    let proxy = start(
        "h2-cookies",
        &store,
        &EventBus::new(),
        ListenerRouting::default(),
    )
    .await?;
    let authority = format!("localhost:{}", origin.port());

    let tls = connect_mitm(&proxy, origin.port(), H2_AND_H1).await?;
    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));
    let req = Request::get(format!("https://{authority}/cookies"))
        .header(hyper::header::COOKIE, "a=1")
        .header(hyper::header::COOKIE, "b=2")
        .body(Full::new(Bytes::new()))?;
    let (_, body) = send(tls, true, req).await?;
    assert_eq!(
        body,
        format!("HTTP/1.1 GET /cookies body=0 host={authority} cookie=a=1; b=2")
    );
    let record = recorded(&store, "/cookies")?;
    assert_eq!(record.http_version, "HTTP/1.1");
    let headers = domain::HeaderList::from_json(&record.request_headers_json)?;
    assert_eq!(headers.get_all("cookie").collect::<Vec<_>>(), ["a=1; b=2"]);
    proxy.shutdown().await;
    Ok(())
}

/// One HTTP/1.1 request; returns the status and body.
async fn send_status<S>(io: S, req: Request<Full<Bytes>>) -> Result<(u16, String), Box<dyn Error>>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(io)).await?;
    tokio::spawn(conn);
    let resp = sender.send_request(req).await?;
    let status = resp.status().as_u16();
    let body = resp.into_body().collect().await?.to_bytes();
    Ok((status, String::from_utf8_lossy(&body).into_owned()))
}

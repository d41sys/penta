//! Repeater sends through the listener's upstream proxy rules, verbatim sends, and cookies
//! carried across a redirect chain. Every peer is a real local server.

use std::error::Error;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use base64::Engine as _;
use domain::{HeaderList, WorkspaceStore};
use policy::ScopePolicy;
use proxy::replay::{
    RedirectChain, RedirectMode, RedirectStop, ReplayInput, ReplayOptions, ReplayRequest,
    replay_following_redirects,
};
use proxy::{
    HostPattern, ListenerRouting, UpstreamHop, UpstreamProxy, UpstreamProxyKind, UpstreamRule,
};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

type TestResult = Result<(), Box<dyn Error>>;
type Log = Arc<Mutex<Vec<String>>>;

async fn read_head<S: AsyncRead + Unpin>(stream: &mut S) -> std::io::Result<Vec<u8>> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(stream.read_u8().await?);
    }
    Ok(head)
}

fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines().find_map(|line| {
        line.split_once(':')
            .filter(|(k, _)| k.trim().eq_ignore_ascii_case(name))
            .map(|(_, v)| v.trim())
    })
}

fn ok_response(body: &str) -> String {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

/// Plain-HTTP origin that answers with the request line it received.
async fn spawn_echo_origin() -> std::io::Result<SocketAddr> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                if let Ok(head) = read_head(&mut sock).await {
                    let head = String::from_utf8_lossy(&head).into_owned();
                    let line = head.lines().next().unwrap_or_default();
                    let _ = sock
                        .write_all(ok_response(&format!("ORIGIN {line}")).as_bytes())
                        .await;
                }
            });
        }
    });
    Ok(addr)
}

/// HTTPS origin for `localhost` with a self-signed certificate; answers with the request line.
async fn spawn_tls_origin() -> Result<SocketAddr, Box<dyn Error>> {
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])?;
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(certified.key_pair.serialize_der()));
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_no_client_auth()
    .with_single_cert(vec![certified.cert.der().clone()], key)?;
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
                    let head = String::from_utf8_lossy(&head).into_owned();
                    let line = head.lines().next().unwrap_or_default();
                    let _ = tls
                        .write_all(ok_response(&format!("TLS-ORIGIN {line}")).as_bytes())
                        .await;
                    let _ = tls.shutdown().await;
                }
            });
        }
    });
    Ok(addr)
}

/// HTTP proxy: tunnels CONNECT requests, answers absolute-form requests itself. Logs each
/// request line with its `Proxy-Authorization`.
async fn spawn_http_proxy() -> std::io::Result<(SocketAddr, Log)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let log: Log = Arc::default();
    let seen = Arc::clone(&log);
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let seen = Arc::clone(&seen);
            tokio::spawn(async move {
                let Ok(head) = read_head(&mut sock).await else {
                    return;
                };
                let head = String::from_utf8_lossy(&head).into_owned();
                let line = head.lines().next().unwrap_or_default().to_string();
                let auth = header(&head, "proxy-authorization").unwrap_or_default();
                if let Ok(mut log) = seen.lock() {
                    log.push(format!("{line} | {auth}"));
                }
                if let Some(authority) = line
                    .strip_prefix("CONNECT ")
                    .and_then(|rest| rest.split(' ').next())
                {
                    let Ok(mut upstream) = TcpStream::connect(authority).await else {
                        return;
                    };
                    if sock
                        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                        .await
                        .is_ok()
                    {
                        let _ = tokio::io::copy_bidirectional(&mut sock, &mut upstream).await;
                    }
                } else {
                    let _ = sock
                        .write_all(ok_response(&format!("PROXY {line}")).as_bytes())
                        .await;
                }
            });
        }
    });
    Ok((addr, log))
}

/// SOCKS5 proxy without authentication; logs each `host:port` it tunnels to.
async fn spawn_socks5() -> std::io::Result<(SocketAddr, Log)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let log: Log = Arc::default();
    let seen = Arc::clone(&log);
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let seen = Arc::clone(&seen);
            tokio::spawn(async move {
                let result: std::io::Result<()> = async {
                    let mut hello = [0_u8; 2];
                    sock.read_exact(&mut hello).await?;
                    let mut methods = vec![0_u8; usize::from(hello[1])];
                    sock.read_exact(&mut methods).await?;
                    sock.write_all(&[0x05, 0x00]).await?;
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
                    let mut upstream = TcpStream::connect((host.as_str(), port)).await?;
                    if let Ok(mut log) = seen.lock() {
                        log.push(format!("{host}:{port}"));
                    }
                    sock.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                        .await?;
                    let _ = tokio::io::copy_bidirectional(&mut sock, &mut upstream).await;
                    Ok(())
                }
                .await;
                let _ = result;
            });
        }
    });
    Ok((addr, log))
}

/// Origin that keeps the exact bytes of each request (head plus the first `Content-Length`
/// worth of body) and answers `ok`.
async fn spawn_capture_origin() -> std::io::Result<(SocketAddr, Arc<Mutex<Vec<Vec<u8>>>>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let captured: Arc<Mutex<Vec<Vec<u8>>>> = Arc::default();
    let sink = Arc::clone(&captured);
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let sink = Arc::clone(&sink);
            tokio::spawn(async move {
                let Ok(mut bytes) = read_head(&mut sock).await else {
                    return;
                };
                let head = String::from_utf8_lossy(&bytes).into_owned();
                let len = header(&head, "content-length")
                    .and_then(|v| v.parse::<usize>().ok())
                    .unwrap_or(0);
                let mut body = vec![0_u8; len];
                if sock.read_exact(&mut body).await.is_err() {
                    return;
                }
                bytes.extend_from_slice(&body);
                if let Ok(mut all) = sink.lock() {
                    all.push(bytes);
                }
                let _ = sock.write_all(ok_response("ok").as_bytes()).await;
            });
        }
    });
    Ok((addr, captured))
}

fn routing(pattern: &str, proxy: UpstreamProxy) -> Result<ListenerRouting, String> {
    Ok(ListenerRouting {
        tls_passthrough: Vec::new(),
        upstream_rules: vec![UpstreamRule {
            destination: HostPattern::parse(pattern)?,
            hop: UpstreamHop::Proxy(proxy),
        }],
        ..ListenerRouting::default()
    })
}

fn get(url: String) -> ReplayRequest {
    ReplayRequest {
        method: "GET".to_string(),
        url,
        headers: HeaderList::new(),
        body: Vec::new(),
    }
}

async fn send(
    input: ReplayInput<'_>,
    policy: &ScopePolicy,
    store: &WorkspaceStore,
    routing: Option<&ListenerRouting>,
    mode: RedirectMode,
) -> Result<RedirectChain, Box<dyn Error>> {
    let upstream = routing.cloned().map(proxy::Upstream::new);
    Ok(replay_following_redirects(
        input,
        policy,
        store,
        ReplayOptions {
            upstream: upstream.as_ref(),
            ..ReplayOptions::default()
        },
        mode,
        10,
    )
    .await?)
}

fn body(chain: &RedirectChain) -> &str {
    chain
        .hops
        .last()
        .map_or("", |hop| hop.response.body_utf8.as_str())
}

fn logged(log: &Log) -> Vec<String> {
    log.lock().map(|l| l.clone()).unwrap_or_default()
}

#[tokio::test]
async fn https_send_tunnels_through_the_http_connect_rule() -> TestResult {
    let origin = spawn_tls_origin().await?;
    let (proxy, log) = spawn_http_proxy().await?;
    let hop = UpstreamProxy::new(UpstreamProxyKind::Http, "127.0.0.1", proxy.port())?
        .with_credentials("alice", "s3cret")?;
    let routing = routing("localhost", hop)?;
    let authority = format!("localhost:{}", origin.port());
    let policy = ScopePolicy::new(vec![authority.clone()], vec![], true);
    let store = WorkspaceStore::open_in_memory()?;

    let req = get(format!("https://{authority}/secure"));
    let chain = send(
        ReplayInput::Framed(&req),
        &policy,
        &store,
        Some(&routing),
        RedirectMode::Never,
    )
    .await?;

    assert_eq!(body(&chain), "TLS-ORIGIN GET /secure HTTP/1.1");
    let basic = base64::engine::general_purpose::STANDARD.encode("alice:s3cret");
    assert_eq!(
        logged(&log),
        vec![format!("CONNECT {authority} HTTP/1.1 | Basic {basic}")]
    );
    Ok(())
}

#[tokio::test]
async fn plain_http_goes_to_the_http_proxy_in_absolute_form() -> TestResult {
    let origin = spawn_echo_origin().await?;
    let (proxy, log) = spawn_http_proxy().await?;
    let hop = UpstreamProxy::new(UpstreamProxyKind::Http, "127.0.0.1", proxy.port())?;
    let routing = routing("127.0.0.1", hop)?;
    let policy = ScopePolicy::new(vec![origin.to_string()], vec![], true);
    let store = WorkspaceStore::open_in_memory()?;

    let req = get(format!("http://{origin}/plain"));
    let chain = send(
        ReplayInput::Framed(&req),
        &policy,
        &store,
        Some(&routing),
        RedirectMode::Never,
    )
    .await?;
    assert_eq!(
        body(&chain),
        format!("PROXY GET http://{origin}/plain HTTP/1.1")
    );

    // No rule for this destination: a direct dial, the proxy sees nothing more.
    let direct = send(
        ReplayInput::Framed(&req),
        &policy,
        &store,
        Some(&ListenerRouting::default()),
        RedirectMode::Never,
    )
    .await?;
    assert_eq!(body(&direct), "ORIGIN GET /plain HTTP/1.1");
    assert_eq!(logged(&log).len(), 1);
    Ok(())
}

#[tokio::test]
async fn socks5_rule_carries_framed_and_verbatim_sends() -> TestResult {
    let origin = spawn_echo_origin().await?;
    let (socks, log) = spawn_socks5().await?;
    let hop = UpstreamProxy::new(UpstreamProxyKind::Socks5, "127.0.0.1", socks.port())?;
    let routing = routing("*", hop)?;
    let policy = ScopePolicy::new(vec![origin.to_string()], vec![], true);
    let store = WorkspaceStore::open_in_memory()?;
    let url = format!("http://{origin}/a");

    let req = get(url.clone());
    let framed = send(
        ReplayInput::Framed(&req),
        &policy,
        &store,
        Some(&routing),
        RedirectMode::Never,
    )
    .await?;
    assert_eq!(body(&framed), "ORIGIN GET /a HTTP/1.1");

    let raw = format!("GET /b HTTP/1.1\r\nHost: {origin}\r\n\r\n");
    let verbatim = send(
        ReplayInput::Verbatim {
            url: &url,
            raw: raw.as_bytes(),
        },
        &policy,
        &store,
        Some(&routing),
        RedirectMode::Never,
    )
    .await?;
    assert_eq!(body(&verbatim), "ORIGIN GET /b HTTP/1.1");
    assert_eq!(logged(&log), vec![origin.to_string(), origin.to_string()]);
    Ok(())
}

#[tokio::test]
async fn verbatim_send_keeps_the_typed_bytes_on_the_wire() -> TestResult {
    let (origin, captured) = spawn_capture_origin().await?;
    let (proxy, log) = spawn_http_proxy().await?;
    let hop = UpstreamProxy::new(UpstreamProxyKind::Http, "127.0.0.1", proxy.port())?;
    let routing = routing("127.0.0.1", hop)?;
    let policy = ScopePolicy::new(vec![origin.to_string()], vec![], true);
    let store = WorkspaceStore::open_in_memory()?;
    let url = format!("http://{origin}/v");
    let raw = b"POST /v?q=1 HTTP/1.0\r\nhOsT: odd.test\r\nContent-Length: 3\r\ncontent-length: 3\r\nX-Dup: a\r\nTransfer-Encoding: identity\r\nX-Dup: b\r\n\r\nabc";

    let chain = send(
        ReplayInput::Verbatim { url: &url, raw },
        &policy,
        &store,
        Some(&routing),
        RedirectMode::Never,
    )
    .await?;

    assert_eq!(body(&chain), "ok");
    let wire = captured.lock().map(|c| c.clone()).unwrap_or_default();
    assert_eq!(wire, vec![raw.to_vec()], "the server got the typed bytes");
    // Verbatim sends always tunnel, so the request line stays as typed.
    assert_eq!(logged(&log), vec![format!("CONNECT {origin} HTTP/1.1 | ")]);

    let hop = &chain.hops[0];
    assert_eq!(hop.method, "POST");
    assert_eq!(hop.url, format!("http://{origin}/v?q=1"));
    let record = store
        .get_traffic_by_id(hop.response.traffic_id)?
        .ok_or("recorded")?;
    assert_eq!(record.path, "/v?q=1");
    let headers = HeaderList::from_json(&record.request_headers_json)?;
    assert_eq!(headers.get_all("content-length").count(), 2);
    assert_eq!(headers.get("host"), Some("odd.test"));
    assert!(headers.iter().any(|(name, _)| name == "hOsT"));
    Ok(())
}

#[tokio::test]
async fn verbatim_send_is_scope_checked() -> TestResult {
    let (origin, captured) = spawn_capture_origin().await?;
    let policy = ScopePolicy::new(vec!["elsewhere.test".to_string()], vec![], true);
    let store = WorkspaceStore::open_in_memory()?;
    let url = format!("http://{origin}/");
    let result = replay_following_redirects(
        ReplayInput::Verbatim {
            url: &url,
            raw: b"GET / HTTP/1.1\r\n\r\n",
        },
        &policy,
        &store,
        ReplayOptions::default(),
        RedirectMode::Never,
        10,
    )
    .await;
    assert!(result.is_err());
    assert!(captured.lock().map(|c| c.is_empty()).unwrap_or(false));
    assert!(store.list_traffic(5)?.is_empty());
    Ok(())
}

/// `POST /login` sets cookies and redirects to `/dashboard`, which echoes its `Cookie` header.
async fn spawn_login_app() -> std::io::Result<SocketAddr> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let Ok(head) = read_head(&mut sock).await else {
                    return;
                };
                let head = String::from_utf8_lossy(&head).into_owned();
                let len = header(&head, "content-length")
                    .and_then(|v| v.parse::<usize>().ok())
                    .unwrap_or(0);
                let mut body = vec![0_u8; len];
                if sock.read_exact(&mut body).await.is_err() {
                    return;
                }
                let resp = if head.starts_with("POST /login ") {
                    "HTTP/1.1 302 Found\r\nLocation: /dashboard\r\nSet-Cookie: session=abc123; Path=/; HttpOnly\r\nSet-Cookie: theme=dark\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
                } else {
                    ok_response(&format!(
                        "cookie: {}",
                        header(&head, "cookie").unwrap_or("<none>")
                    ))
                };
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });
    Ok(addr)
}

#[tokio::test]
async fn redirect_after_login_sends_the_cookies_it_set() -> TestResult {
    let app = spawn_login_app().await?;
    let policy = ScopePolicy::new(vec![app.to_string()], vec![], true);
    let store = WorkspaceStore::open_in_memory()?;
    let req = ReplayRequest {
        method: "POST".to_string(),
        url: format!("http://{app}/login"),
        headers: [
            ("Content-Type", "application/x-www-form-urlencoded"),
            ("Cookie", "theme=light; tracking=1"),
        ]
        .into_iter()
        .collect(),
        body: b"user=a&pass=b".to_vec(),
    };

    let chain = send(
        ReplayInput::Framed(&req),
        &policy,
        &store,
        None,
        RedirectMode::SameHost,
    )
    .await?;

    let statuses: Vec<u16> = chain.hops.iter().map(|h| h.response.status_code).collect();
    assert_eq!(statuses, vec![302, 200]);
    assert_eq!(chain.stop, RedirectStop::Final);
    assert_eq!(chain.hops[1].method, "GET");
    assert_eq!(
        body(&chain),
        "cookie: theme=dark; tracking=1; session=abc123"
    );
    Ok(())
}

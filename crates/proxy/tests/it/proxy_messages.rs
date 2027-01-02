//! What goes through the proxy arrives as it was meant, and History tells it: unencrypted traffic
//! in a tunnel, edited requests, packed bodies, trailers, refused WebSockets and large headers.

use std::convert::Infallible;
use std::error::Error;
use std::io::Write as _;
use std::net::SocketAddr;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use bytes::Bytes;
use domain::store::{TrafficPage, TrafficQueryFilter, TrafficSort};
use domain::{HeaderList, TrafficState, WorkspaceStore};
use flate2::{Compression, write::GzEncoder};
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::body::{Frame, Incoming};
use hyper::client::conn::http2;
use hyper::header::HeaderValue;
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::{TokioExecutor, TokioIo};
use proxy::{
    InterceptResolution, InterceptResolveError, PendingIntercept, ProxyPipelineControls,
    ProxyStartOptions, RewriteAction, RewriteMatcher, RewritePhase, RewriteRule, RunningProxy,
    compute_ws_accept_key, encode_ws_frame,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;

use crate::large_responses::{finished, start, stored};
use crate::mitm_client::{TestResult, connect, listener, origin};

const WAIT: Duration = Duration::from_secs(20);
const OK: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
const UPGRADE: &str = "Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\n\
                       Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n";

async fn read_head(stream: &mut TcpStream) -> std::io::Result<String> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(stream.read_u8().await?);
    }
    Ok(String::from_utf8_lossy(&head).into_owned())
}

/// A plain server that reports the bytes of each request and answers it with `answer`.
async fn answering(
    answer: Vec<u8>,
) -> std::io::Result<(SocketAddr, mpsc::UnboundedReceiver<Vec<u8>>)> {
    let listening = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listening.local_addr()?;
    let (seen, requests) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listening.accept().await {
            let Ok(head) = read_head(&mut socket).await else {
                continue;
            };
            let length = head
                .lines()
                .filter_map(|line| line.split_once(':'))
                .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
                .and_then(|(_, value)| value.trim().parse().ok())
                .unwrap_or(0);
            let mut body = vec![0; length];
            if socket.read_exact(&mut body).await.is_err() {
                continue;
            }
            let _ = seen.send([head.into_bytes(), body].concat());
            let _ = socket.write_all(&answer).await;
            let _ = socket.shutdown().await;
        }
    });
    Ok((addr, requests))
}

/// The frame a WebSocket client sends; both ways it carries `hi`.
fn hi(mask: Option<[u8; 4]>) -> Vec<u8> {
    encode_ws_frame(true, 0, 0x1, mask, b"hi")
}

/// A WebSocket server that answers the frame `hi` with `hi`.
pub async fn greeting_server() -> std::io::Result<SocketAddr> {
    let listening = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listening.local_addr()?;
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listening.accept().await {
            if read_head(&mut socket).await.is_err() {
                continue;
            }
            let accept = compute_ws_accept_key("dGhlIHNhbXBsZSBub25jZQ==");
            let answer = format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\
                 Connection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
            );
            let _ = socket.write_all(answer.as_bytes()).await;
            let mut frame = hi(Some([0; 4]));
            if socket.read_exact(&mut frame).await.is_ok() {
                let _ = socket.write_all(&hi(None)).await;
                // Open until the client leaves.
                let _ = socket.read(&mut frame).await;
            }
        }
    });
    Ok(addr)
}

/// Ask on `client` for a WebSocket at `target` of `host` and exchange a frame each way.
pub async fn greet(client: &mut TcpStream, target: &str, host: &str) -> TestResult {
    client
        .write_all(format!("GET {target} HTTP/1.1\r\nHost: {host}\r\n{UPGRADE}\r\n").as_bytes())
        .await?;
    let head = tokio::time::timeout(WAIT, read_head(client)).await??;
    assert!(head.starts_with("HTTP/1.1 101"), "{head}");
    client.write_all(&hi(Some([1, 2, 3, 4]))).await?;
    let mut frame = vec![0; hi(None).len()];
    tokio::time::timeout(WAIT, client.read_exact(&mut frame)).await??;
    assert_eq!(frame, hi(None));
    Ok(())
}

/// A tunnel to `localhost:port` with nothing sent in it yet.
async fn tunnel(proxy: &RunningProxy, port: u16) -> Result<TcpStream, Box<dyn Error>> {
    let mut client = TcpStream::connect(proxy.addr).await?;
    let target = format!("localhost:{port}");
    client
        .write_all(format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n").as_bytes())
        .await?;
    let head = read_head(&mut client).await?;
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    Ok(client)
}

/// A whole request to `localhost:port` in absolute form, closing after the answer.
fn request(port: u16, method: &str, path: &str, headers: &str, body: &[u8]) -> Vec<u8> {
    let mut raw = format!(
        "{method} http://localhost:{port}{path} HTTP/1.1\r\nHost: localhost:{port}\r\n{headers}\
         Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    raw.extend_from_slice(body);
    raw
}

/// Send `raw` through the proxy and read what comes until it closes.
async fn send(proxy: SocketAddr, raw: Vec<u8>) -> std::io::Result<Vec<u8>> {
    let mut client = TcpStream::connect(proxy).await?;
    client.write_all(&raw).await?;
    let mut got = Vec::new();
    client.read_to_end(&mut got).await?;
    Ok(got)
}

async fn held(proxy: &RunningProxy) -> Result<PendingIntercept, Box<dyn Error>> {
    Ok(tokio::time::timeout(WAIT, async {
        loop {
            if let Some(held) = proxy.intercept.list_pending().pop() {
                return held;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await?)
}

fn edit(method: Option<&str>, headers: HeaderList, body: Option<&str>) -> InterceptResolution {
    InterceptResolution::Modify {
        method: method.map(str::to_string),
        path: Some("/edited".to_string()),
        status_code: None,
        headers,
        body_b64: body.map(|body| STANDARD.encode(body)),
        intercept_response: false,
    }
}

fn rule(id: &str, phase: RewritePhase, actions: Vec<RewriteAction>) -> RewriteRule {
    RewriteRule {
        id: id.to_string(),
        name: id.to_string(),
        enabled: true,
        priority: 1,
        phase,
        matcher: RewriteMatcher::default(),
        actions,
    }
}

#[tokio::test]
async fn an_unencrypted_websocket_in_a_tunnel_works_and_is_recorded() -> TestResult {
    let port = greeting_server().await?.port();
    let store = WorkspaceStore::open_in_memory()?;
    let (proxy, _) = start("plain-tunnel", &store).await?;
    let mut client = tunnel(&proxy, port).await?;
    greet(&mut client, "/chat", &format!("localhost:{port}")).await?;
    let row = finished(&store).await?;
    assert_eq!((row.status_code, row.path.as_str()), (101, "/chat"));
    assert_eq!(row.host, format!("localhost:{port}"));
    let sockets = store.list_ws_connections(5)?;
    assert_eq!(sockets.len(), 1);
    assert_eq!(sockets[0].url, format!("ws://localhost:{port}/chat"));
    drop(client);
    proxy.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn a_tunnel_penta_cannot_read_is_told_in_history() -> TestResult {
    let (addr, _requests) = answering(OK.to_vec()).await?;
    let store = WorkspaceStore::open_in_memory()?;
    let (proxy, _) = start("unread-tunnel", &store).await?;

    let mut client = tunnel(&proxy, addr.port()).await?;
    client.write_all(b"SSH-2.0-client\r\n").await?;
    let row = finished(&store).await?;
    assert_eq!(
        (row.method.as_str(), row.state),
        ("CONNECT", TrafficState::Failed)
    );
    let why = &row.state_reason;
    assert!(why.contains("neither TLS nor HTTP"), "{why}");
    drop(client);

    let silent = tunnel(&proxy, addr.port()).await?;
    // The clock jumps to the next timer whenever nothing else is to be done.
    tokio::time::pause();
    let second = tokio::time::timeout(Duration::from_secs(600), async {
        loop {
            let rows = store.list_traffic(5)?;
            if let [second, _] = rows.as_slice()
                && second.state != TrafficState::Pending
            {
                return Ok::<_, domain::StoreError>(second.clone());
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await??;
    tokio::time::resume();
    assert_eq!(second.state, TrafficState::Failed);
    let why = &second.state_reason;
    assert!(why.contains("sent nothing within 60 seconds"), "{why}");
    drop(silent);
    proxy.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn a_request_edited_and_then_unanswered_is_recorded_as_edited() -> TestResult {
    for body in ["changed", ""] {
        // Closes without an answer.
        let (addr, mut requests) = answering(Vec::new()).await?;
        let store = WorkspaceStore::open_in_memory()?;
        let (proxy, blobs) = start("edited-failed", &store).await?;
        proxy.intercept.set_enabled(true);
        let raw = request(addr.port(), "POST", "/original", "", b"before");
        let client = tokio::spawn(send(proxy.addr, raw));
        let pending = held(&proxy).await?;
        let mut headers = pending.headers.clone();
        headers.set("X-Edit", "yes");
        proxy
            .intercept
            .resolve(pending.id, edit(Some("PUT"), headers, Some(body)))?;
        let got = tokio::time::timeout(WAIT, client).await???;
        assert!(got.starts_with(b"HTTP/1.1 502"));
        let sent = tokio::time::timeout(WAIT, requests.recv()).await?;
        assert!(sent.ok_or("nothing sent")?.starts_with(b"PUT /edited "));

        let row = finished(&store).await?;
        assert_eq!(row.state, TrafficState::Failed);
        assert_eq!((row.method.as_str(), row.path.as_str()), ("PUT", "/edited"));
        let recorded = HeaderList::from_json(&row.request_headers_json)?;
        assert_eq!(recorded.get("x-edit"), Some("yes"));
        let kept = match &row.request_blob_hash {
            Some(hash) => blobs.get(hash)?,
            None => Vec::new(),
        };
        assert_eq!(kept, body.as_bytes());
        let shown = store.query_traffic(
            &TrafficQueryFilter::default(),
            TrafficSort::default(),
            TrafficPage::default(),
        )?;
        assert!(shown.rows[0].edited, "not marked as edited");
        proxy.shutdown().await;
    }
    Ok(())
}

#[tokio::test]
async fn an_edit_http_cannot_carry_is_told_and_not_sent() -> TestResult {
    let (addr, mut requests) = answering(OK.to_vec()).await?;
    let store = WorkspaceStore::open_in_memory()?;
    let (proxy, _) = start("bad-edit", &store).await?;
    proxy.intercept.set_enabled(true);
    let raw = request(addr.port(), "GET", "/", "", b"");
    let client = tokio::spawn(send(proxy.addr, raw));
    let pending = held(&proxy).await?;

    let mut headers = pending.headers.clone();
    headers.push("X(Y)", "1");
    let refused = proxy
        .intercept
        .resolve(pending.id, edit(None, headers, None));
    assert!(
        matches!(&refused, Err(InterceptResolveError::InvalidHeader { reason, .. }) if reason.contains("X(Y)")),
        "{refused:?}"
    );
    assert_eq!(proxy.intercept.list_pending().len(), 1, "no longer held");

    proxy.intercept.resolve(
        pending.id,
        edit(Some("GE(T"), pending.headers.clone(), None),
    )?;
    let got = tokio::time::timeout(WAIT, client).await???;
    let got = String::from_utf8_lossy(&got);
    assert!(got.starts_with("HTTP/1.1 400"), "{got}");
    assert!(got.contains("GE(T"), "{got}");
    let row = finished(&store).await?;
    assert_eq!(
        (row.method.as_str(), row.state),
        ("GE(T", TrafficState::Failed)
    );
    assert!(requests.try_recv().is_err(), "the request was sent");
    proxy.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn a_rule_with_a_header_name_http_cannot_carry_is_not_saved() -> TestResult {
    let store = WorkspaceStore::open_in_memory()?;
    let (proxy, _) = start("bad-rule", &store).await?;
    let saved = proxy.rewrite.upsert_rule(rule(
        "bad",
        RewritePhase::Request,
        vec![RewriteAction::SetHeader {
            name: "X(Y)".to_string(),
            value: "1".to_string(),
        }],
    ));
    let why = saved.err().ok_or("saved")?.to_string();
    assert!(why.contains("X(Y)"), "{why}");
    proxy.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn a_body_that_cannot_be_unpacked_is_left_alone_by_body_rules() -> TestResult {
    const PACKED: &[u8] = b"\x28\xb5\x2f\xfd\x04\x00packed\xff\xfe";
    let mut answer = format!(
        "HTTP/1.1 200 OK\r\nContent-Encoding: zstd\r\nContent-Length: {}\r\n\
         Connection: close\r\n\r\n",
        PACKED.len()
    )
    .into_bytes();
    answer.extend_from_slice(PACKED);
    let (addr, mut requests) = answering(answer).await?;
    let store = WorkspaceStore::open_in_memory()?;
    let (proxy, blobs) = start("packed", &store).await?;
    for (id, phase) in [
        ("request", RewritePhase::Request),
        ("response", RewritePhase::Response),
    ] {
        proxy.rewrite.upsert_rule(rule(
            id,
            phase,
            vec![
                RewriteAction::ReplaceBodyRegex {
                    pattern: "$".to_string(),
                    replacement: "added".to_string(),
                    literal: false,
                },
                RewriteAction::SetHeader {
                    name: "X-Rule".to_string(),
                    value: id.to_string(),
                },
            ],
        ))?;
    }
    let raw = request(
        addr.port(),
        "POST",
        "/",
        "Content-Encoding: zstd\r\n",
        PACKED,
    );
    let got = tokio::time::timeout(WAIT, send(proxy.addr, raw)).await??;
    let sent = tokio::time::timeout(WAIT, requests.recv())
        .await?
        .ok_or("nothing sent")?;
    for (whose, message) in [("request", &sent), ("response", &got)] {
        let text = String::from_utf8_lossy(message).to_ascii_lowercase();
        assert!(message.ends_with(PACKED), "{whose} body changed: {text}");
        assert!(text.contains(&format!("x-rule: {whose}\r\n")), "{text}");
    }
    let row = finished(&store).await?;
    for whose in ["request", "response"] {
        let note = format!("body rules not applied: the {whose} could not be unpacked");
        assert!(row.state_reason.contains(&note), "{}", row.state_reason);
    }
    assert_eq!(stored(&blobs, &row)?, PACKED);
    proxy.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn request_trailers_reach_an_http2_server() -> TestResult {
    let (addr, _) = origin(b"h2", |stream, _| async move {
        let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
            .serve_connection(
                TokioIo::new(stream),
                service_fn(|req: Request<Incoming>| async move {
                    let body = req.into_body().collect().await?;
                    let sum = body.trailers().and_then(|t| t.get("x-sum")).cloned();
                    let mut answer = Response::new(Full::new(body.to_bytes()));
                    if let Some(sum) = sum {
                        answer.headers_mut().insert("x-sum", sum);
                    }
                    Ok::<_, hyper::Error>(answer)
                }),
            )
            .await;
    })
    .await?;
    let store = WorkspaceStore::open_in_memory()?;
    let (proxy, _) = start("request-trailers-h2", &store).await?;
    let tls = connect(&proxy, addr.port(), b"h2").await?;
    let (mut sender, conn) = http2::handshake(TokioExecutor::new(), TokioIo::new(tls)).await?;
    tokio::spawn(conn);
    let mut trailers = hyper::HeaderMap::new();
    trailers.insert("x-sum", HeaderValue::from_static("9"));
    let frames = [
        Ok::<_, Infallible>(Frame::data(Bytes::from_static(b"body"))),
        Ok(Frame::trailers(trailers)),
    ];
    let req = Request::post(format!("https://localhost:{}/", addr.port()))
        .body(StreamBody::new(futures_util::stream::iter(frames)))?;
    let answer = tokio::time::timeout(WAIT, sender.send_request(req)).await??;
    assert_eq!(
        answer.headers().get("x-sum"),
        Some(&HeaderValue::from_static("9"))
    );
    assert_eq!(answer.into_body().collect().await?.to_bytes(), "body");
    proxy.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn request_trailers_reach_an_http1_server() -> TestResult {
    let (seen, mut requests) = mpsc::unbounded_channel();
    let (addr, _) = origin(b"http/1.1", move |mut stream, _| {
        let seen = seen.clone();
        async move {
            let mut got = Vec::new();
            // The last chunk and what follows it, or a body with a length.
            while !got.ends_with(b"\r\n\r\n") || !got.windows(5).any(|at| at == b"\r\n0\r\n") {
                let Ok(byte) = stream.read_u8().await else {
                    break;
                };
                got.push(byte);
                if got.ends_with(b"\r\n\r\nbody") {
                    break;
                }
            }
            let _ = seen.send(String::from_utf8_lossy(&got).to_ascii_lowercase());
            let _ = stream.write_all(OK).await;
            let _ = stream.shutdown().await;
        }
    })
    .await?;
    let store = WorkspaceStore::open_in_memory()?;
    let (proxy, _) = start("request-trailers-h1", &store).await?;
    let mut client = connect(&proxy, addr.port(), b"http/1.1").await?;
    let raw = format!(
        "POST / HTTP/1.1\r\nHost: localhost:{}\r\nTransfer-Encoding: chunked\r\n\
         Trailer: X-Sum\r\n\r\n4\r\nbody\r\n0\r\nX-Sum: 9\r\n\r\n",
        addr.port()
    );
    client.write_all(raw.as_bytes()).await?;
    let sent = tokio::time::timeout(WAIT, requests.recv())
        .await?
        .ok_or("nothing sent")?;
    assert!(sent.ends_with("0\r\nx-sum: 9\r\n\r\n"), "{sent}");
    assert!(!sent.contains("content-length"), "{sent}");
    drop(client);
    proxy.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn the_reason_a_websocket_was_refused_reaches_the_client_and_history() -> TestResult {
    let (addr, _requests) =
        answering(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 6\r\n\r\ndenied".to_vec()).await?;
    let store = WorkspaceStore::open_in_memory()?;
    let (proxy, blobs) = start("refused-socket", &store).await?;
    let host = format!("localhost:{}", addr.port());
    let mut client = TcpStream::connect(proxy.addr).await?;
    client
        .write_all(
            format!("GET http://{host}/chat HTTP/1.1\r\nHost: {host}\r\n{UPGRADE}\r\n").as_bytes(),
        )
        .await?;
    let head = tokio::time::timeout(WAIT, read_head(&mut client)).await??;
    assert!(head.starts_with("HTTP/1.1 403"), "{head}");
    let lower = head.to_ascii_lowercase();
    assert!(lower.contains("content-length: 6\r\n"), "{head}");
    let mut body = [0; 6];
    tokio::time::timeout(WAIT, client.read_exact(&mut body)).await??;
    assert_eq!(&body, b"denied");
    let row = finished(&store).await?;
    assert_eq!((row.status_code, row.state), (403, TrafficState::Complete));
    assert_eq!(stored(&blobs, &row)?, b"denied");
    drop(client);
    proxy.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn a_packed_event_stream_cut_by_the_limit_can_still_be_read() -> TestResult {
    let mut packer = GzEncoder::new(Vec::new(), Compression::default());
    packer.write_all(b"data: needle\n\n")?;
    packer.flush()?;
    let limit = packer.get_ref().len();
    packer.write_all(b"data: later\n\n")?;
    let mut answer = b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\
        Content-Encoding: gzip\r\nConnection: close\r\n\r\n"
        .to_vec();
    answer.extend_from_slice(&packer.finish()?);
    let (addr, _requests) = answering(answer).await?;
    let store = WorkspaceStore::open_in_memory()?;
    let pipeline = ProxyPipelineControls::default().with_sse_limits(limit, WAIT);
    let options = ProxyStartOptions::default().with_pipeline(pipeline);
    let (proxy, _) = listener("cut-events", &store, 1 << 20, options).await?;
    let raw = request(addr.port(), "GET", "/events", "", b"");
    tokio::time::timeout(WAIT, send(proxy.addr, raw)).await??;
    let row = finished(&store).await?;
    let why = &row.state_reason;
    assert!(
        why.contains(&format!("recorded the first {limit} bytes")),
        "{why}"
    );
    assert_eq!(store.search_traffic_fts("needle", 5)?.len(), 1);
    let events = store.list_sse_events(5)?;
    assert!(
        matches!(events.as_slice(), [event] if event.data_preview.contains("needle")),
        "{events:?}"
    );
    proxy.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn twenty_kilobytes_of_headers_pass_over_http2() -> TestResult {
    const SIZE: usize = 20_000;
    const ROOM: u32 = 64 * 1024;
    let (addr, _) = origin(b"h2", |stream, _| async move {
        let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
            .max_header_list_size(ROOM)
            .serve_connection(
                TokioIo::new(stream),
                service_fn(|req: Request<Incoming>| async move {
                    let mut answer = Response::new(Full::new(Bytes::from_static(b"ok")));
                    if let Some(big) = req.headers().get("x-big") {
                        answer.headers_mut().insert("x-big", big.clone());
                    }
                    Ok::<_, Infallible>(answer)
                }),
            )
            .await;
    })
    .await?;
    let store = WorkspaceStore::open_in_memory()?;
    let (proxy, _) = start("large-headers", &store).await?;
    let tls = connect(&proxy, addr.port(), b"h2").await?;
    let (mut sender, conn) = http2::Builder::new(TokioExecutor::new())
        .max_header_list_size(ROOM)
        .handshake(TokioIo::new(tls))
        .await?;
    tokio::spawn(conn);
    let req = Request::get(format!("https://localhost:{}/", addr.port()))
        .header("x-big", "a".repeat(SIZE))
        .body(Full::new(Bytes::new()))?;
    let answer = tokio::time::timeout(WAIT, sender.send_request(req)).await??;
    assert_eq!(answer.status(), 200);
    assert_eq!(
        answer.headers().get("x-big").map(HeaderValue::len),
        Some(SIZE)
    );
    assert_eq!(answer.into_body().collect().await?.to_bytes(), "ok");
    let row = finished(&store).await?;
    for recorded in [&row.request_headers_json, &row.response_headers_json] {
        let recorded = HeaderList::from_json(recorded)?;
        assert_eq!(recorded.get("x-big").map(str::len), Some(SIZE));
    }
    proxy.shutdown().await;
    Ok(())
}

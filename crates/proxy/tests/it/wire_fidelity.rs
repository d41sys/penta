//! The proxy, Intercept and Repeater carry messages as they crossed the wire: repeated header
//! lines, exact body bytes, correct `Content-Length`, and gzip unpacked where it must be read.

use std::io::Write as _;
use std::net::SocketAddr;
use std::time::Duration;

use crate::in_folder::ProxyInFolder;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use domain::{BlobStore, EventBus, HeaderList, WorkspaceStore};
use flate2::Compression;
use flate2::write::GzEncoder;
use policy::ScopePolicy;
use proxy::{
    InterceptPhase, InterceptResolution, PendingIntercept, ProxyConfig, ReplayRequest,
    RewriteAction, RewriteMatcher, RewritePhase, RewriteRule, RunningProxy, replay_request,
    start_proxy,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const STEP: Duration = Duration::from_secs(5);

/// One HTTP/1.1 message split into its head lines (`name`, `value`) and body.
struct Message {
    start_line: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Message {
    fn values(&self, name: &str) -> Vec<&str> {
        self.headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
            .collect()
    }
}

/// Body offset, start line and header lines of a message head.
type Head = (usize, String, Vec<(String, String)>);

fn split_head(buf: &[u8]) -> Option<Head> {
    let end = buf.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = String::from_utf8_lossy(&buf[..end]).into_owned();
    let mut lines = head.split("\r\n");
    let start_line = lines.next().unwrap_or_default().to_string();
    let headers = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        .collect();
    Some((end + 4, start_line, headers))
}

fn parse_message(buf: &[u8]) -> Result<Message, String> {
    let (body_start, start_line, headers) = split_head(buf).ok_or("no header terminator")?;
    Ok(Message {
        start_line,
        headers,
        body: buf[body_start..].to_vec(),
    })
}

/// Reads one request (head plus `Content-Length` body), reports it, answers with `response`.
async fn upstream(
    response: Vec<u8>,
) -> std::io::Result<(SocketAddr, mpsc::UnboundedReceiver<Message>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let (tx, rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
            let (body_start, start_line, headers) = loop {
                if let Some(parsed) = split_head(&buf) {
                    break parsed;
                }
                match socket.read(&mut chunk).await {
                    Ok(0) | Err(_) => return,
                    Ok(n) => buf.extend_from_slice(&chunk[..n]),
                }
            };
            let len = headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
                .and_then(|(_, v)| v.parse::<usize>().ok())
                .unwrap_or(0);
            while buf.len() < body_start + len {
                match socket.read(&mut chunk).await {
                    Ok(0) | Err(_) => return,
                    Ok(n) => buf.extend_from_slice(&chunk[..n]),
                }
            }
            let body = buf[body_start..body_start + len].to_vec();
            let _ = tx.send(Message {
                start_line,
                headers,
                body,
            });
            let _ = socket.write_all(&response).await;
            let _ = socket.shutdown().await;
        }
    });
    Ok((addr, rx))
}

async fn proxy_for(
    upstream: SocketAddr,
    store: &WorkspaceStore,
) -> Result<ProxyInFolder, Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let running = start_proxy(
        ProxyConfig {
            listen_addr: "127.0.0.1:0".to_string(),
            ..ProxyConfig::default()
        },
        ScopePolicy::new(vec![upstream.to_string()], vec![], true),
        store.clone(),
        BlobStore::open(dir.path().join("blobs"))?,
        EventBus::new(),
        "wire",
    )
    .await?;
    Ok(ProxyInFolder::new(running, dir))
}

async fn send_via_proxy(proxy: SocketAddr, raw: Vec<u8>) -> std::io::Result<Message> {
    let mut client = TcpStream::connect(proxy).await?;
    client.write_all(&raw).await?;
    let mut buf = Vec::new();
    client.read_to_end(&mut buf).await?;
    parse_message(&buf).map_err(std::io::Error::other)
}

async fn held(proxy: &RunningProxy, phase: InterceptPhase) -> Result<PendingIntercept, String> {
    tokio::time::timeout(STEP, async {
        loop {
            if let Some(p) = proxy
                .intercept
                .list_pending()
                .into_iter()
                .find(|p| p.phase == phase)
            {
                return p;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .map_err(|_| "nothing was held".to_string())
}

fn gzip(text: &str) -> std::io::Result<Vec<u8>> {
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(text.as_bytes())?;
    enc.finish()
}

fn gzip_response(text: &str) -> std::io::Result<Vec<u8>> {
    let body = gzip(text)?;
    let mut out = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    out.extend_from_slice(&body);
    Ok(out)
}

fn get(upstream: SocketAddr, path: &str) -> Vec<u8> {
    format!("GET http://{upstream}{path} HTTP/1.1\r\nHost: {upstream}\r\nConnection: close\r\n\r\n")
        .into_bytes()
}

#[tokio::test]
async fn repeated_response_headers_reach_client_and_store_in_order() -> TestResult {
    let (up, _rx) = upstream(
        b"HTTP/1.1 200 OK\r\nVary: Accept\r\nSet-Cookie: a=1; Path=/\r\nVary: Origin\r\nSet-Cookie: b=2; Path=/\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
            .to_vec(),
    )
    .await?;
    let store = WorkspaceStore::open_in_memory()?;
    let proxy = proxy_for(up, &store).await?;

    let resp = tokio::time::timeout(STEP, send_via_proxy(proxy.addr, get(up, "/dup"))).await??;
    assert!(resp.start_line.contains("200"), "{}", resp.start_line);
    assert_eq!(resp.values("vary"), ["Accept", "Origin"]);
    assert_eq!(resp.values("set-cookie"), ["a=1; Path=/", "b=2; Path=/"]);

    let record = tokio::time::timeout(STEP, async {
        loop {
            if let Some(r) = store
                .list_traffic(10)
                .ok()
                .and_then(|rows| rows.into_iter().find(|r| r.path == "/dup"))
            {
                return r;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await?;
    let stored = HeaderList::from_json(&record.response_headers_json)?;
    assert_eq!(
        stored.get_all("vary").collect::<Vec<_>>(),
        ["Accept", "Origin"]
    );
    assert_eq!(
        stored.get_all("set-cookie").collect::<Vec<_>>(),
        ["a=1; Path=/", "b=2; Path=/"]
    );
    proxy.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn header_values_outside_ascii_reach_both_sides() -> TestResult {
    let disposition = "attachment; filename=\"Nguyễn.pdf\"";
    // An event stream is passed on as it arrives, anything else once it is all there.
    for kind in ["text/event-stream", "application/pdf"] {
        let (up, mut rx) = upstream(
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: {kind}\r\nContent-Disposition: {disposition}\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
            )
            .into_bytes(),
        )
        .await?;
        let store = WorkspaceStore::open_in_memory()?;
        let proxy = proxy_for(up, &store).await?;
        let raw = format!(
            "GET http://{up}/file HTTP/1.1\r\nHost: {up}\r\nX-Name: Nguyễn\r\nConnection: close\r\n\r\n"
        );
        let resp =
            tokio::time::timeout(STEP, send_via_proxy(proxy.addr, raw.into_bytes())).await??;
        let said = String::from_utf8_lossy(&resp.body);
        assert!(resp.start_line.contains("200"), "{kind}: {said}");
        assert_eq!(resp.values("content-disposition"), [disposition]);
        // The stream comes in chunks.
        assert!(said.contains("ok"), "{kind}: {said}");
        let sent = tokio::time::timeout(STEP, rx.recv())
            .await?
            .ok_or("upstream saw nothing")?;
        assert_eq!(sent.values("x-name"), ["Nguyễn"]);

        let replayed = ReplayRequest {
            method: "GET".into(),
            url: format!("http://{up}/again"),
            headers: [("X-Name", "Nguyễn")].into_iter().collect(),
            body: Vec::new(),
        };
        replay_request(
            &replayed,
            &ScopePolicy::new(vec![up.to_string()], vec![], true),
            &store,
            None,
            None,
        )
        .await?;
        let sent = tokio::time::timeout(STEP, rx.recv())
            .await?
            .ok_or("upstream saw nothing")?;
        assert_eq!(sent.values("x-name"), ["Nguyễn"]);
        proxy.shutdown().await;
    }
    Ok(())
}

/// The head of the HTTP/1 message that comes on `socket`, byte for byte.
async fn read_head(socket: &mut TcpStream) -> std::io::Result<Vec<u8>> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(socket.read_u8().await?);
    }
    Ok(head)
}

#[tokio::test]
async fn header_bytes_that_are_no_text_pass_as_they_came() -> TestResult {
    const ASKS_UPGRADE: &str = "Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n";
    let has = |head: &[u8], line: &[u8]| {
        let head = head.to_ascii_lowercase();
        head.windows(line.len()).any(|at| at == line)
    };
    // Held until it is whole, passed on as it arrives, an event stream, and a WebSocket that is
    // accepted or refused.
    for (start, upgrade) in [
        ("302 Found\r\nContent-Length: 0", ""),
        (
            "200 OK\r\nContent-Type: application/pdf\r\nContent-Length: 2",
            "",
        ),
        ("200 OK\r\nContent-Type: text/event-stream", ""),
        (
            "101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade",
            ASKS_UPGRADE,
        ),
        ("403 Forbidden\r\nContent-Length: 2", ASKS_UPGRADE),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let up = listener.local_addr()?;
        let site = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await?;
            let asked = read_head(&mut socket).await?;
            let mut answer = format!("HTTP/1.1 {start}\r\nLocation: /caf").into_bytes();
            answer.extend_from_slice(b"\xe9\r\n\r\nok");
            socket.write_all(&answer).await?;
            socket.shutdown().await?;
            Ok::<_, std::io::Error>(asked)
        });
        let store = WorkspaceStore::open_in_memory()?;
        let proxy = proxy_for(up, &store).await?;
        let mut raw =
            format!("GET http://{up}/ HTTP/1.1\r\nHost: {up}\r\n{upgrade}X-Name: caf").into_bytes();
        raw.extend_from_slice(b"\xe9\r\n\r\n");
        let mut client = TcpStream::connect(proxy.addr).await?;
        client.write_all(&raw).await?;
        let got = tokio::time::timeout(STEP, read_head(&mut client)).await??;
        let said = String::from_utf8_lossy(&got);
        assert!(has(&got, b"location: /caf\xe9\r\n"), "{said}");
        let asked = tokio::time::timeout(STEP, site).await???;
        assert!(has(&asked, b"x-name: caf\xe9\r\n"), "{start}: {asked:?}");
        drop(client);
        proxy.shutdown().await;
        let row = store.list_traffic(1)?.pop().ok_or("no row")?;
        assert!(
            row.state_reason
                .contains("request header x-name is not UTF-8"),
            "{start}: {}",
            row.state_reason
        );
    }
    Ok(())
}

#[tokio::test]
async fn request_emptied_at_breakpoint_arrives_without_stale_content_length() -> TestResult {
    let (up, mut rx) =
        upstream(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_vec())
            .await?;
    let store = WorkspaceStore::open_in_memory()?;
    let proxy = proxy_for(up, &store).await?;
    proxy.intercept.set_enabled(true);

    let raw = format!(
        "POST http://{up}/form HTTP/1.1\r\nHost: {up}\r\nContent-Type: text/plain\r\nContent-Length: 3\r\nConnection: close\r\n\r\nabc"
    )
    .into_bytes();
    let client = tokio::spawn(send_via_proxy(proxy.addr, raw));
    let pending = held(&proxy, InterceptPhase::Request).await?;
    assert_eq!(pending.headers.get("content-length"), Some("3"));
    assert_eq!(pending.body_text.as_deref(), Some("abc"));
    proxy.intercept.resolve(
        pending.id,
        InterceptResolution::Modify {
            method: None,
            path: None,
            status_code: None,
            headers: pending.headers.clone(),
            body_b64: Some(String::new()),
            intercept_response: false,
        },
    )?;

    let sent = tokio::time::timeout(STEP, rx.recv())
        .await?
        .ok_or("upstream saw nothing")?;
    assert!(sent.body.is_empty());
    assert_eq!(sent.values("content-length"), ["0"]);
    let resp = tokio::time::timeout(STEP, client).await???;
    assert!(resp.start_line.contains("200"), "{}", resp.start_line);
    proxy.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn gzip_response_is_held_unpacked_and_forwarded_unpacked() -> TestResult {
    let text = "hello gzip world";
    let (up, _rx) = upstream(gzip_response(text)?).await?;
    let store = WorkspaceStore::open_in_memory()?;
    let proxy = proxy_for(up, &store).await?;
    proxy.intercept.set_enabled(true);
    proxy
        .intercept
        .set_phase_enabled(InterceptPhase::Request, false);
    proxy
        .intercept
        .set_phase_enabled(InterceptPhase::Response, true);

    let client = tokio::spawn(send_via_proxy(proxy.addr, get(up, "/gz")));
    let pending = held(&proxy, InterceptPhase::Response).await?;
    assert_eq!(pending.body_text.as_deref(), Some(text));
    assert_eq!(STANDARD.decode(&pending.body_b64)?, text.as_bytes());
    assert!(!pending.headers.contains("content-encoding"));
    proxy
        .intercept
        .resolve(pending.id, InterceptResolution::FORWARD)?;

    let resp = tokio::time::timeout(STEP, client).await???;
    assert_eq!(resp.body, text.as_bytes());
    assert!(resp.values("content-encoding").is_empty());
    assert_eq!(
        resp.values("content-length"),
        [text.len().to_string().as_str()]
    );
    proxy.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn response_body_rule_rewrites_gzip_text() -> TestResult {
    let (up, _rx) = upstream(gzip_response("hello gzip world")?).await?;
    let store = WorkspaceStore::open_in_memory()?;
    let proxy = proxy_for(up, &store).await?;
    proxy.rewrite.upsert_rule(RewriteRule {
        id: "gz".to_string(),
        name: "gz".to_string(),
        enabled: true,
        priority: 100,
        phase: RewritePhase::Response,
        matcher: RewriteMatcher::default(),
        actions: vec![RewriteAction::ReplaceBodyRegex {
            pattern: "gzip".to_string(),
            replacement: "plain".to_string(),
            literal: false,
        }],
    })?;

    let resp = tokio::time::timeout(STEP, send_via_proxy(proxy.addr, get(up, "/gz"))).await??;
    assert_eq!(resp.body, b"hello plain world");
    assert!(resp.values("content-encoding").is_empty());
    assert_eq!(resp.values("content-length"), ["17"]);
    proxy.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn header_only_modify_forwards_exact_binary_body() -> TestResult {
    let (up, mut rx) =
        upstream(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_vec())
            .await?;
    let store = WorkspaceStore::open_in_memory()?;
    let proxy = proxy_for(up, &store).await?;
    proxy.intercept.set_enabled(true);

    let body: Vec<u8> = vec![0x00, 0x9f, 0x92, 0x96, 0xff, 0x01, b'\r', b'\n'];
    let mut raw = format!(
        "POST http://{up}/bin HTTP/1.1\r\nHost: {up}\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    raw.extend_from_slice(&body);
    let client = tokio::spawn(send_via_proxy(proxy.addr, raw));
    let pending = held(&proxy, InterceptPhase::Request).await?;
    assert_eq!(pending.body_text, None);
    assert_eq!(STANDARD.decode(&pending.body_b64)?, body);
    let mut headers = pending.headers.clone();
    headers.push("X-Edited", "yes");
    proxy.intercept.resolve(
        pending.id,
        InterceptResolution::Modify {
            method: None,
            path: None,
            status_code: None,
            headers,
            body_b64: None,
            intercept_response: false,
        },
    )?;

    let sent = tokio::time::timeout(STEP, rx.recv())
        .await?
        .ok_or("upstream saw nothing")?;
    assert_eq!(sent.body, body);
    assert_eq!(sent.values("x-edited"), ["yes"]);
    assert_eq!(
        sent.values("content-length"),
        [body.len().to_string().as_str()]
    );
    tokio::time::timeout(STEP, client).await???;
    proxy.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn repeater_replay_sends_identical_repeated_headers() -> TestResult {
    let (up, mut rx) =
        upstream(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_vec())
            .await?;
    let store = WorkspaceStore::open_in_memory()?;
    let req = ReplayRequest {
        method: "GET".to_string(),
        url: format!("http://{up}/rep"),
        headers: [("X-Dup", "same"), ("X-Dup", "same"), ("Accept", "*/*")]
            .into_iter()
            .collect(),
        body: Vec::new(),
    };
    let policy = ScopePolicy::new(vec![up.to_string()], vec![], true);
    let resp =
        tokio::time::timeout(STEP, replay_request(&req, &policy, &store, None, None)).await??;
    assert_eq!(resp.status_code, 200);
    let sent = tokio::time::timeout(STEP, rx.recv())
        .await?
        .ok_or("upstream saw nothing")?;
    assert_eq!(sent.values("x-dup"), ["same", "same"]);
    Ok(())
}

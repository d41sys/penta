//! WebSocket history, rewrite rules, frame interception and Repeater against a local echo server.

use std::net::SocketAddr;
use std::time::Duration;

use domain::{BlobStore, EventBus, HeaderList, TrafficTool, WorkspaceStore};
use policy::{PinnedResolver, ScopePolicy};
use proxy::{
    ProxyConfig, WsDirection, WsFrameDecoder, WsMatchKind, WsOpcode, WsRepeaterRecorder,
    WsRepeaterTarget, WsRewriteRule, WsRuleDirection, compute_ws_accept_key, encode_ws_frame,
    open_ws_repeater, repeater_headers_from_handshake, start_proxy,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const WAIT: Duration = Duration::from_secs(5);

async fn read_head<S: AsyncRead + Unpin>(stream: &mut S) -> std::io::Result<String> {
    let mut head = Vec::new();
    let mut byte = [0_u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if stream.read(&mut byte).await? == 0 {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        head.push(byte[0]);
    }
    Ok(String::from_utf8_lossy(&head).into_owned())
}

/// Take the upgrade a client asks for on `socket`.
async fn upgrade(socket: &mut TcpStream) -> std::io::Result<()> {
    let head = read_head(socket).await?;
    let key = head
        .lines()
        .find_map(|l| {
            l.split_once(':')
                .filter(|(k, _)| k.eq_ignore_ascii_case("sec-websocket-key"))
                .map(|(_, v)| v.trim().to_string())
        })
        .unwrap_or_default();
    let accept = compute_ws_accept_key(&key);
    let reply = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\
         Connection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
    );
    socket.write_all(reply.as_bytes()).await
}

/// Echo server: replies to every text/binary message with the same payload and reports each
/// payload it received on `seen`.
async fn spawn_echo_server() -> std::io::Result<(SocketAddr, mpsc::UnboundedReceiver<Vec<u8>>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let (seen_tx, seen) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let seen_tx = seen_tx.clone();
            tokio::spawn(async move {
                if upgrade(&mut socket).await.is_err() {
                    return;
                }
                let mut decoder = WsFrameDecoder::new();
                let mut buf = [0_u8; 4096];
                loop {
                    let n = match socket.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => n,
                    };
                    let Ok(frames) = decoder.push_and_drain(&buf[..n]) else {
                        return;
                    };
                    for frame in frames {
                        let echo = encode_ws_frame(true, 0, frame.opcode, None, &frame.payload);
                        if frame.opcode == 0x8 {
                            let _ = socket.write_all(&echo).await;
                            return;
                        }
                        let _ = seen_tx.send(frame.payload);
                        if socket.write_all(&echo).await.is_err() {
                            return;
                        }
                    }
                }
            });
        }
    });
    Ok((addr, seen))
}

struct WsClient {
    stream: TcpStream,
    decoder: WsFrameDecoder,
}

impl WsClient {
    async fn connect_via_proxy(proxy: SocketAddr, target: SocketAddr) -> std::io::Result<Self> {
        Self::connect_asking_for(proxy, target, &target.to_string()).await
    }

    async fn connect_asking_for(
        proxy: SocketAddr,
        target: SocketAddr,
        host: &str,
    ) -> std::io::Result<Self> {
        let mut stream = TcpStream::connect(proxy).await?;
        let request = format!(
            "GET http://{target}/chat?room=1 HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\n\
             Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
             Sec-WebSocket-Version: 13\r\nCookie: session=abc\r\n\r\n"
        );
        stream.write_all(request.as_bytes()).await?;
        let head = read_head(&mut stream).await?;
        assert!(head.starts_with("HTTP/1.1 101"), "upgrade failed: {head}");
        Ok(Self {
            stream,
            decoder: WsFrameDecoder::new(),
        })
    }

    async fn send(&mut self, opcode: u8, payload: &[u8]) -> std::io::Result<()> {
        let frame = encode_ws_frame(true, 0, opcode, Some([0x12, 0x34, 0x56, 0x78]), payload);
        self.stream.write_all(&frame).await
    }

    async fn recv(&mut self) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        let mut buf = [0_u8; 4096];
        loop {
            let n = tokio::time::timeout(WAIT, self.stream.read(&mut buf)).await??;
            if n == 0 {
                return Err("connection closed".into());
            }
            if let Some(frame) = self.decoder.push_and_drain(&buf[..n])?.into_iter().next() {
                return Ok(frame.payload);
            }
        }
    }
}

async fn next_seen(seen: &mut mpsc::UnboundedReceiver<Vec<u8>>) -> Result<Vec<u8>, String> {
    tokio::time::timeout(WAIT, seen.recv())
        .await
        .map_err(|_| "echo server saw nothing".to_string())?
        .ok_or_else(|| "echo server stopped".to_string())
}

async fn eventually<T>(mut probe: impl FnMut() -> Option<T>) -> Result<T, String> {
    let deadline = tokio::time::Instant::now() + WAIT;
    loop {
        if let Some(value) = probe() {
            return Ok(value);
        }
        if tokio::time::Instant::now() > deadline {
            return Err("condition not reached in time".to_string());
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test]
async fn proxied_websocket_is_recorded_rewritten_held_and_repeated() -> TestResult {
    let (echo_addr, mut seen) = spawn_echo_server().await?;
    let blob_dir = tempfile::tempdir()?;
    let store = WorkspaceStore::open_in_memory()?;
    let blobs = BlobStore::open(blob_dir.path())?;
    let bus = EventBus::new();
    let scope = ScopePolicy::new(vec![echo_addr.to_string()], vec![], true);
    let proxy = start_proxy(
        ProxyConfig {
            listen_addr: "127.0.0.1:0".to_string(),
            ..ProxyConfig::default()
        },
        scope.clone(),
        store.clone(),
        blobs.clone(),
        bus.clone(),
        "ws-history",
    )
    .await?;
    proxy.ws.set_rules(vec![WsRewriteRule {
        id: "mask".to_string(),
        enabled: true,
        direction: WsRuleDirection::ClientToServer,
        kind: WsMatchKind::Literal,
        pattern: "secret".to_string(),
        replacement: "REDACTED".to_string(),
        comment: String::new(),
        in_scope_only: false,
    }])?;

    let mut client = WsClient::connect_via_proxy(proxy.addr, echo_addr).await?;

    // A match & replace rule rewrites the outbound frame before the server sees it.
    client.send(0x1, b"hello secret").await?;
    assert_eq!(next_seen(&mut seen).await?, b"hello REDACTED");
    assert_eq!(client.recv().await?, b"hello REDACTED");

    // A held frame edited by the operator reaches the server edited.
    proxy.ws.set_intercept(WsDirection::ClientToServer, true);
    client.send(0x2, &[0xde, 0xad]).await?;
    let held = eventually(|| proxy.ws.held().into_iter().next()).await?;
    assert_eq!(held.payload, vec![0xde, 0xad]);
    assert_eq!(held.opcode, WsOpcode::Binary);
    assert!(proxy.ws.forward(held.id, Some(vec![0xbe, 0xef, 0x01])));
    assert_eq!(next_seen(&mut seen).await?, vec![0xbe, 0xef, 0x01]);
    assert_eq!(client.recv().await?, vec![0xbe, 0xef, 0x01]);

    // A dropped frame never reaches the server; the next one does.
    client.send(0x1, b"dropped").await?;
    let held = eventually(|| proxy.ws.held().into_iter().next()).await?;
    assert!(proxy.ws.drop_frame(held.id));
    proxy.ws.set_intercept(WsDirection::ClientToServer, false);
    client.send(0x1, b"plain").await?;
    assert_eq!(next_seen(&mut seen).await?, b"plain");
    assert_eq!(client.recv().await?, b"plain");

    client.send(0x8, &1000_u16.to_be_bytes()).await?;

    // Frames are recorded under one connection linked to its handshake.
    let connection = eventually(|| {
        store
            .list_ws_connections(10)
            .ok()?
            .into_iter()
            .find(|c| c.closed_ms.is_some())
    })
    .await?;
    assert_eq!(connection.url, format!("ws://{echo_addr}/chat?room=1"));
    assert_eq!(connection.tool, TrafficTool::Proxy);
    let handshake = connection.traffic_id.ok_or("handshake not linked")?;
    assert_eq!(
        store.get_traffic_by_id(handshake)?.map(|t| t.status_code),
        Some(101)
    );
    let frames = store.list_ws_connection_frames(connection.id, None, 100)?;
    let summary: Vec<(&str, &str, bool)> = frames
        .iter()
        .map(|f| (f.direction.as_str(), f.payload_preview.as_str(), f.edited))
        .take(6)
        .collect();
    assert_eq!(
        summary,
        vec![
            ("client_to_server", "hello REDACTED", true),
            ("server_to_client", "hello REDACTED", false),
            ("client_to_server", "\u{fffd}\u{fffd}\u{1}", true),
            ("server_to_client", "\u{fffd}\u{fffd}\u{1}", false),
            ("client_to_server", "plain", false),
            ("server_to_client", "plain", false),
        ]
    );
    let binary = &frames[2];
    assert_eq!(binary.opcode, "binary");
    assert_eq!(binary.payload_len, Some(3));
    let blob = blobs.get(binary.payload_blob_hash.as_deref().ok_or("no blob")?)?;
    assert_eq!(blob, vec![0xbe, 0xef, 0x01]);

    // The Repeater reuses the recorded handshake, sends a frame and records the echo.
    let recorded = HeaderList::from_json(&connection.request_headers_json)?;
    let headers = repeater_headers_from_handshake(&recorded);
    assert_eq!(headers.get("cookie"), Some("session=abc"));
    let session = open_ws_repeater(
        &WsRepeaterTarget {
            url: connection.url.clone(),
            headers,
            connect_timeout_ms: 5_000,
        },
        &scope,
        &PinnedResolver::from_system()?,
        WsRepeaterRecorder {
            store: store.clone(),
            blobs: blobs.clone(),
            bus: bus.clone(),
            source_connection_id: Some(connection.id),
        },
    )
    .await?;
    session
        .send(WsOpcode::Text, b"from repeater".to_vec())
        .await?;
    assert_eq!(next_seen(&mut seen).await?, b"from repeater");
    let repeated = eventually(|| {
        let frames = store
            .list_ws_connection_frames(session.connection_id(), None, 10)
            .ok()?;
        (frames.len() >= 2).then_some(frames)
    })
    .await?;
    assert_eq!(
        repeated
            .iter()
            .map(|f| (f.direction.as_str(), f.payload_preview.as_str()))
            .collect::<Vec<_>>(),
        vec![
            ("client_to_server", "from repeater"),
            ("server_to_client", "from repeater"),
        ]
    );
    let repeater_conn = store
        .get_ws_connection(session.connection_id())?
        .ok_or("repeater connection missing")?;
    assert_eq!(repeater_conn.tool, TrafficTool::Repeater);
    assert_eq!(repeater_conn.source_connection_id, Some(connection.id));

    session.close().await;
    eventually(|| {
        store
            .get_ws_connection(session.connection_id())
            .ok()?
            .and_then(|c| c.closed_ms)
    })
    .await?;

    proxy.shutdown().await;
    Ok(())
}

/// Open a Repeater connection to a server that sends `sends` once it has a message and then, if
/// `resets`, resets the connection. Gives what was recorded from the server by the end.
async fn repeated_to_the_end(
    sends: Vec<u8>,
    resets: bool,
) -> Result<Vec<(String, String)>, Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        let Ok((mut socket, _)) = listener.accept().await else {
            return;
        };
        let mut buf = [0_u8; 1024];
        if upgrade(&mut socket).await.is_err() || socket.read(&mut buf).await.is_err() {
            return;
        }
        let _ = socket.write_all(&sends).await;
        if resets {
            let _ = socket.set_zero_linger();
            return;
        }
        while socket.read(&mut buf).await.is_ok_and(|n| n > 0) {}
    });
    let blob_dir = tempfile::tempdir()?;
    let store = WorkspaceStore::open_in_memory()?;
    let session = open_ws_repeater(
        &WsRepeaterTarget {
            url: format!("ws://{addr}/"),
            headers: HeaderList::new(),
            connect_timeout_ms: 5_000,
        },
        &ScopePolicy::new(vec![addr.to_string()], vec![], true),
        &PinnedResolver::from_system()?,
        WsRepeaterRecorder {
            store: store.clone(),
            blobs: BlobStore::open(blob_dir.path())?,
            bus: EventBus::new(),
            source_connection_id: None,
        },
    )
    .await?;
    session.send(WsOpcode::Text, b"go".to_vec()).await?;
    eventually(|| (!session.is_open()).then_some(())).await?;
    Ok(store
        .list_ws_connection_frames(session.connection_id(), None, 10)?
        .into_iter()
        .filter(|f| f.direction == "server_to_client")
        .map(|f| (f.opcode, f.payload_preview))
        .collect())
}

#[tokio::test]
async fn a_repeater_connection_that_ends_early_says_why() -> TestResult {
    let mut sends = encode_ws_frame(true, 0, 0x1, None, b"small");
    sends.extend(encode_ws_frame(true, 0, 0x1, None, &vec![b'a'; 300_000]));
    let got = repeated_to_the_end(sends, false).await?;
    assert_eq!(got.len(), 2, "{got:?}");
    assert_eq!(got[0], ("text".to_string(), "small".to_string()));
    assert_eq!(got[1].0, proxy::WS_NOTICE_OPCODE);
    assert!(got[1].1.contains("300000 exceeds limit"), "{got:?}");

    let got = repeated_to_the_end(Vec::new(), true).await?;
    assert_eq!(got.len(), 1, "{got:?}");
    assert!(got[0].1.contains("connection was lost"), "{got:?}");
    Ok(())
}

#[test]
fn invalid_rules_are_rejected_and_keep_the_previous_list() -> TestResult {
    let control = proxy::WsInterceptController::new(EventBus::new());
    let rule = |pattern: &str, kind| WsRewriteRule {
        id: "r".to_string(),
        enabled: true,
        direction: WsRuleDirection::Both,
        kind,
        pattern: pattern.to_string(),
        replacement: "<$1>".to_string(),
        comment: String::new(),
        in_scope_only: false,
    };
    control.set_rules(vec![rule(r"id=(\d+)", WsMatchKind::Regex)])?;
    assert!(
        control
            .set_rules(vec![rule("(", WsMatchKind::Regex)])
            .is_err()
    );
    assert!(
        control
            .set_rules(vec![rule("", WsMatchKind::Literal)])
            .is_err()
    );
    assert_eq!(
        control.rewrite(WsDirection::ServerToClient, b"id=42;id=7", true),
        Some(b"<42>;<7>".to_vec())
    );
    assert_eq!(
        control.rewrite(WsDirection::ServerToClient, b"none", true),
        None
    );
    Ok(())
}

#[tokio::test]
async fn excluded_websocket_path_is_relayed_but_not_recorded() -> TestResult {
    use policy::{ScopeProtocol, ScopeRule, ScopeRuleKind, ScopeRuleSpec};
    use proxy::{ProxyStartOptions, start_proxy_with_options};

    let (echo_addr, mut seen) = spawn_echo_server().await?;
    let blob_dir = tempfile::tempdir()?;
    let store = WorkspaceStore::open_in_memory()?;
    let exclude_all_paths = ScopeRule::try_from(ScopeRuleSpec {
        kind: ScopeRuleKind::Exclude,
        enabled: true,
        protocol: ScopeProtocol::Any,
        host: "127.0.0.1".to_string(),
        host_regex: false,
        port: None,
        path: "/".to_string(),
    })?;
    let proxy = start_proxy_with_options(
        ProxyConfig {
            listen_addr: "127.0.0.1:0".to_string(),
            ..ProxyConfig::default()
        },
        ScopePolicy::new(vec![echo_addr.to_string()], vec![], true)
            .with_rules(vec![exclude_all_paths]),
        store.clone(),
        BlobStore::open(blob_dir.path())?,
        EventBus::new(),
        "ws-excluded",
        ProxyStartOptions::default().with_passthrough_out_of_scope(true),
    )
    .await?;

    let mut client = WsClient::connect_via_proxy(proxy.addr, echo_addr).await?;
    client.send(0x1, b"hello").await?;
    assert_eq!(next_seen(&mut seen).await?, b"hello");
    assert_eq!(client.recv().await?, b"hello");

    assert!(store.list_ws_connections(10)?.is_empty());
    assert!(store.list_traffic(10)?.is_empty());
    proxy.shutdown().await;
    Ok(())
}

/// A server in scope can be asked for a site that is not: its frames pass through too.
#[tokio::test]
async fn a_websocket_to_a_site_outside_scope_is_neither_held_nor_recorded() -> TestResult {
    use proxy::{ProxyStartOptions, start_proxy_with_options};

    let (echo_addr, mut seen) = spawn_echo_server().await?;
    let blob_dir = tempfile::tempdir()?;
    let store = WorkspaceStore::open_in_memory()?;
    let proxy = start_proxy_with_options(
        ProxyConfig {
            listen_addr: "127.0.0.1:0".to_string(),
            ..ProxyConfig::default()
        },
        ScopePolicy::new(vec![echo_addr.to_string()], vec![], true),
        store.clone(),
        BlobStore::open(blob_dir.path())?,
        EventBus::new(),
        "ws-asked",
        ProxyStartOptions::default().with_passthrough_out_of_scope(true),
    )
    .await?;
    proxy.ws.set_intercept(WsDirection::ClientToServer, true);

    let mut client = WsClient::connect_asking_for(proxy.addr, echo_addr, "other.example").await?;
    client.send(0x1, b"hello").await?;
    assert_eq!(next_seen(&mut seen).await?, b"hello");
    assert_eq!(client.recv().await?, b"hello");
    assert!(store.list_ws_connections(10)?.is_empty());
    assert!(store.list_traffic(10)?.is_empty());
    proxy.shutdown().await;
    Ok(())
}

/// Nobody answers for a page Penta crawls, so its frames are never held.
#[tokio::test]
async fn a_websocket_of_the_crawl_is_the_crawlers_and_never_held() -> TestResult {
    let (echo_addr, mut seen) = spawn_echo_server().await?;
    let blob_dir = tempfile::tempdir()?;
    let store = WorkspaceStore::open_in_memory()?;
    let proxy = start_proxy(
        ProxyConfig {
            listen_addr: "127.0.0.1:0".to_string(),
            ..ProxyConfig::default()
        },
        ScopePolicy::new(vec![echo_addr.to_string()], vec![], true),
        store.clone(),
        BlobStore::open(blob_dir.path())?,
        EventBus::new(),
        "ws-crawl",
    )
    .await?;
    proxy.ws.set_intercept(WsDirection::ClientToServer, true);
    proxy.ws.set_intercept(WsDirection::ServerToClient, true);
    let listener = proxy.crawler_listener().await?;

    let mut client = WsClient::connect_via_proxy(listener.addr, echo_addr).await?;
    client.send(0x1, b"hello").await?;
    assert_eq!(next_seen(&mut seen).await?, b"hello");
    assert_eq!(client.recv().await?, b"hello");
    assert_eq!(store.list_traffic(10)?[0].tool, TrafficTool::Crawler);
    assert_eq!(store.list_ws_connections(10)?[0].tool, TrafficTool::Crawler);
    proxy.shutdown().await;
    Ok(())
}

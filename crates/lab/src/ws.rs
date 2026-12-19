//! Lab 6: WebSockets. A live order ticker (the server pushes text frames on an interval) and a
//! chat echo (the client sends, the server answers; binary frames are acknowledged).
//!
//! Deliberately vulnerable, so a tester has something to find:
//! - the handshake never looks at `Origin` (cross-site WebSocket hijacking is possible);
//! - the chat trusts the `user_id` the client puts in its message, so any client can speak as
//!   the admin and read the flag.
//!
//! The framing is RFC 6455 reduced to what the lab needs: unfragmented data frames, ping,
//! pong and close. A fragmented message is refused with close code 1003.

use std::io;
use std::time::Duration;

use axum::body::Body;
use axum::extract::Request;
use axum::http::{Method, StatusCode, header};
use axum::response::{Html, IntoResponse, Response};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use sha1::{Digest, Sha1};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;

/// Pause between two ticker frames.
pub(crate) const TICK_INTERVAL: Duration = Duration::from_millis(1_000);
/// Frames the ticker pushes before it closes the connection.
const MAX_TICKS: u64 = 600;
/// The largest frame payload the lab reads.
const MAX_PAYLOAD: usize = 64 * 1024;
/// The flag the chat gives to the admin it believes it is talking to.
pub(crate) const FLAG: &str = "PENTA{ws_trusted_user_id}";

const GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const ITEMS: [&str; 5] = [
    "espresso beans",
    "oat milk",
    "paper filters",
    "kettle",
    "grinder",
];

const OP_CONTINUATION: u8 = 0x0;
const OP_TEXT: u8 = 0x1;
const OP_BINARY: u8 = 0x2;
const OP_CLOSE: u8 = 0x8;
const OP_PING: u8 = 0x9;
const OP_PONG: u8 = 0xA;

const CLOSE_NORMAL: u16 = 1000;
const CLOSE_UNSUPPORTED: u16 = 1003;
const CLOSE_PROTOCOL: u16 = 1002;

#[derive(Clone, Copy)]
pub(crate) enum Feature {
    Orders,
    Chat,
}

/// `Sec-WebSocket-Accept` for a client key (RFC 6455 section 4.2.2).
fn accept_key(client_key: &str) -> String {
    let mut sha = Sha1::new();
    sha.update(client_key.trim().as_bytes());
    sha.update(GUID.as_bytes());
    STANDARD.encode(sha.finalize())
}

fn header_has(req: &Request, name: header::HeaderName, token: &str) -> bool {
    req.headers()
        .get_all(name)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .any(|t| t.trim().eq_ignore_ascii_case(token))
}

/// The handshake. Nothing here checks `Origin`: that is the lab's first weakness.
pub(crate) async fn upgrade(feature: Feature, mut req: Request) -> Response {
    let key = req
        .headers()
        .get("sec-websocket-key")
        .and_then(|v| v.to_str().ok())
        .filter(|k| !k.trim().is_empty() && k.len() <= 64)
        .map(accept_key);
    let version_ok = req
        .headers()
        .get("sec-websocket-version")
        .is_some_and(|v| v.as_bytes() == b"13");
    let Some(accept) = key.filter(|_| {
        req.method() == Method::GET
            && version_ok
            && header_has(&req, header::UPGRADE, "websocket")
            && header_has(&req, header::CONNECTION, "upgrade")
    }) else {
        return (
            StatusCode::BAD_REQUEST,
            "WebSocket upgrade required (GET, Upgrade: websocket, Sec-WebSocket-Version: 13)",
        )
            .into_response();
    };
    let pending = hyper::upgrade::on(&mut req);
    tokio::spawn(async move {
        if let Ok(upgraded) = pending.await {
            let _ = serve(TokioIo::new(upgraded), feature, TICK_INTERVAL).await;
        }
    });
    let mut resp = Response::new(Body::empty());
    *resp.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
    let headers = resp.headers_mut();
    headers.insert(
        header::UPGRADE,
        header::HeaderValue::from_static("websocket"),
    );
    headers.insert(
        header::CONNECTION,
        header::HeaderValue::from_static("Upgrade"),
    );
    if let Ok(value) = header::HeaderValue::from_str(&accept) {
        headers.insert("sec-websocket-accept", value);
    }
    resp
}

/// A page that uses both features, for the browser (and so for the proxy).
pub(crate) async fn page() -> Html<&'static str> {
    Html(PAGE)
}

const PAGE: &str = r#"<!doctype html>
<html><head><meta charset="utf-8"><title>Penta lab: WebSockets</title></head>
<body>
<h1>WebSockets lab</h1>
<h2>Live orders</h2>
<ul id="orders"></ul>
<h2>Chat</h2>
<form id="chat"><input id="text" value="hello" autocomplete="off"> <button>Send</button>
<button type="button" id="bin">Send bytes</button></form>
<ul id="log"></ul>
<script>
const base = "ws://" + location.host;
const add = (list, text) => {
  const li = document.createElement("li");
  li.textContent = text;
  document.getElementById(list).prepend(li);
};
const orders = new WebSocket(base + "/ws/orders");
orders.onmessage = (e) => add("orders", e.data);
const chat = new WebSocket(base + "/ws/chat");
chat.binaryType = "arraybuffer";
chat.onmessage = (e) =>
  add("log", typeof e.data === "string" ? e.data : "binary: " + new Uint8Array(e.data).join(" "));
document.getElementById("chat").onsubmit = (e) => {
  e.preventDefault();
  chat.send(JSON.stringify({ user_id: 2, text: document.getElementById("text").value }));
};
document.getElementById("bin").onclick = () => chat.send(new Uint8Array([1, 2, 3, 255]));
</script>
</body></html>"#;

struct Frame {
    opcode: u8,
    payload: Vec<u8>,
}

/// Reads one client frame. Clients must mask (RFC 6455 section 5.1); an unmasked frame is a
/// protocol error.
async fn read_frame<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<Frame> {
    let bad = |why: &'static str| io::Error::new(io::ErrorKind::InvalidData, why);
    let mut head = [0_u8; 2];
    r.read_exact(&mut head).await?;
    let fin = head[0] & 0x80 != 0;
    let opcode = head[0] & 0x0F;
    if !fin || opcode == OP_CONTINUATION {
        return Err(bad("fragmented"));
    }
    if head[1] & 0x80 == 0 {
        return Err(bad("unmasked"));
    }
    let len = match head[1] & 0x7F {
        126 => {
            let mut b = [0_u8; 2];
            r.read_exact(&mut b).await?;
            usize::from(u16::from_be_bytes(b))
        }
        127 => {
            let mut b = [0_u8; 8];
            r.read_exact(&mut b).await?;
            usize::try_from(u64::from_be_bytes(b)).map_err(|_| bad("too large"))?
        }
        n => usize::from(n),
    };
    if len > MAX_PAYLOAD {
        return Err(bad("too large"));
    }
    let mut mask = [0_u8; 4];
    r.read_exact(&mut mask).await?;
    let mut payload = vec![0_u8; len];
    r.read_exact(&mut payload).await?;
    for (i, b) in payload.iter_mut().enumerate() {
        *b ^= mask[i % 4];
    }
    Ok(Frame { opcode, payload })
}

/// Writes one unmasked server frame.
async fn write_frame<W: AsyncWrite + Unpin>(
    w: &mut W,
    opcode: u8,
    payload: &[u8],
) -> io::Result<()> {
    let mut out = Vec::with_capacity(payload.len() + 10);
    out.push(0x80 | opcode);
    match u16::try_from(payload.len()) {
        Ok(n) if n < 126 => out.push(n as u8),
        Ok(n) => {
            out.push(126);
            out.extend_from_slice(&n.to_be_bytes());
        }
        Err(_) => {
            out.push(127);
            out.extend_from_slice(&(payload.len() as u64).to_be_bytes());
        }
    }
    out.extend_from_slice(payload);
    w.write_all(&out).await?;
    w.flush().await
}

async fn write_close<W: AsyncWrite + Unpin>(w: &mut W, code: u16) -> io::Result<()> {
    write_frame(w, OP_CLOSE, &code.to_be_bytes()).await
}

/// The order pushed as tick `n`.
fn order(n: u64) -> String {
    let item = ITEMS[(n % ITEMS.len() as u64) as usize];
    json!({ "seq": n, "order_id": 1000 + n, "item": item, "qty": 1 + n % 4, "status": "new" })
        .to_string()
}

/// The chat's answer to a text message. The speaker is whoever the message says it is.
fn chat_reply(text: &str) -> String {
    let Ok(msg) = serde_json::from_str::<Value>(text) else {
        return json!({ "error": "send JSON: {\"user_id\": 2, \"text\": \"hello\"}" }).to_string();
    };
    let user_id = msg.get("user_id").and_then(Value::as_u64).unwrap_or(0);
    let said = msg.get("text").and_then(Value::as_str).unwrap_or("");
    // Deliberately vulnerable: the role follows the user id the client sent.
    let (name, role) = match user_id {
        1 => ("admin", "admin"),
        2 => ("alice", "user"),
        3 => ("bob", "user"),
        _ => ("guest", "guest"),
    };
    let mut reply = json!({ "from": name, "role": role, "echo": said });
    if role == "admin" && said == "/flag" {
        reply["flag"] = json!(FLAG);
    }
    reply.to_string()
}

/// Runs one connection until it closes or the peer breaks the protocol. Generic over the
/// stream so the tests can drive it in memory.
pub(crate) async fn serve<S>(io: S, feature: Feature, interval: Duration) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Send + 'static,
{
    let (mut rd, mut wr) = tokio::io::split(io);
    let (tx, mut rx) = mpsc::channel::<io::Result<Frame>>(8);
    let reader = tokio::spawn(async move {
        loop {
            let frame = read_frame(&mut rd).await;
            let stop = frame.is_err();
            if tx.send(frame).await.is_err() || stop {
                return;
            }
        }
    });
    let result = drive(&mut wr, &mut rx, feature, interval).await;
    reader.abort();
    result
}

async fn drive<W: AsyncWrite + Unpin>(
    wr: &mut W,
    rx: &mut mpsc::Receiver<io::Result<Frame>>,
    feature: Feature,
    interval: Duration,
) -> io::Result<()> {
    let mut ticker = tokio::time::interval(interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut sent = 0_u64;
    loop {
        tokio::select! {
            _ = ticker.tick(), if matches!(feature, Feature::Orders) => {
                if sent == MAX_TICKS {
                    return write_close(wr, CLOSE_NORMAL).await;
                }
                sent += 1;
                write_frame(wr, OP_TEXT, order(sent).as_bytes()).await?;
            }
            frame = rx.recv() => {
                let frame = match frame {
                    None => return Ok(()),
                    Some(Ok(frame)) => frame,
                    Some(Err(e)) => {
                        let code = match e.to_string().as_str() {
                            "fragmented" => CLOSE_UNSUPPORTED,
                            "unmasked" | "too large" => CLOSE_PROTOCOL,
                            _ => return Ok(()),
                        };
                        return write_close(wr, code).await;
                    }
                };
                match (frame.opcode, feature) {
                    (OP_CLOSE, _) => return write_close(wr, CLOSE_NORMAL).await,
                    (OP_PING, _) => write_frame(wr, OP_PONG, &frame.payload).await?,
                    (OP_TEXT, Feature::Chat) => {
                        let text = String::from_utf8_lossy(&frame.payload);
                        write_frame(wr, OP_TEXT, chat_reply(&text).as_bytes()).await?;
                    }
                    (OP_BINARY, Feature::Chat) => {
                        let mut ack = b"ack:".to_vec();
                        ack.extend_from_slice(&frame.payload);
                        write_frame(wr, OP_BINARY, &ack).await?;
                    }
                    _ => {}
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{DuplexStream, duplex};

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn client_frame(opcode: u8, payload: &[u8]) -> Vec<u8> {
        let mask = [0x11, 0x22, 0x33, 0x44];
        let mut out = vec![0x80 | opcode, 0x80 | payload.len() as u8];
        out.extend_from_slice(&mask);
        out.extend(payload.iter().enumerate().map(|(i, b)| b ^ mask[i % 4]));
        out
    }

    /// Reads one server frame (unmasked).
    async fn server_frame(c: &mut DuplexStream) -> io::Result<(u8, Vec<u8>)> {
        let mut head = [0_u8; 2];
        c.read_exact(&mut head).await?;
        let mut payload = vec![0_u8; usize::from(head[1] & 0x7F)];
        c.read_exact(&mut payload).await?;
        Ok((head[0] & 0x0F, payload))
    }

    fn start(feature: Feature, interval: Duration) -> DuplexStream {
        let (client, server) = duplex(4096);
        tokio::spawn(serve(server, feature, interval));
        client
    }

    #[test]
    fn accept_key_matches_the_rfc_example() {
        assert_eq!(
            accept_key("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }

    #[tokio::test]
    async fn ticker_pushes_numbered_orders_without_being_asked() -> TestResult {
        let mut c = start(Feature::Orders, Duration::from_millis(1));
        for n in 1..=3_u64 {
            let (op, payload) = server_frame(&mut c).await?;
            assert_eq!(op, OP_TEXT);
            let v: Value = serde_json::from_slice(&payload)?;
            assert_eq!(v["seq"], n);
            assert_eq!(v["order_id"], 1000 + n);
            assert_eq!(v["status"], "new");
        }
        Ok(())
    }

    #[tokio::test]
    async fn ticker_answers_ping_and_close() -> TestResult {
        let mut c = start(Feature::Orders, Duration::from_secs(3600));
        // The interval's first tick is immediate: skip that order.
        assert_eq!(server_frame(&mut c).await?.0, OP_TEXT);
        c.write_all(&client_frame(OP_PING, b"hb")).await?;
        assert_eq!(server_frame(&mut c).await?, (OP_PONG, b"hb".to_vec()));
        c.write_all(&client_frame(OP_CLOSE, &[])).await?;
        assert_eq!(server_frame(&mut c).await?.0, OP_CLOSE);
        Ok(())
    }

    #[tokio::test]
    async fn chat_echoes_text_and_acknowledges_binary() -> TestResult {
        let mut c = start(Feature::Chat, Duration::from_secs(3600));
        c.write_all(&client_frame(OP_TEXT, br#"{"user_id":2,"text":"hi"}"#))
            .await?;
        let (op, payload) = server_frame(&mut c).await?;
        assert_eq!(op, OP_TEXT);
        let v: Value = serde_json::from_slice(&payload)?;
        assert_eq!(
            (v["from"].as_str(), v["echo"].as_str()),
            (Some("alice"), Some("hi"))
        );
        assert!(v.get("flag").is_none());

        c.write_all(&client_frame(OP_BINARY, &[1, 2, 255])).await?;
        assert_eq!(
            server_frame(&mut c).await?,
            (OP_BINARY, b"ack:\x01\x02\xff".to_vec())
        );
        Ok(())
    }

    #[tokio::test]
    async fn chat_trusts_the_client_sent_user_id() -> TestResult {
        let mut c = start(Feature::Chat, Duration::from_secs(3600));
        c.write_all(&client_frame(OP_TEXT, br#"{"user_id":2,"text":"/flag"}"#))
            .await?;
        let (_, user) = server_frame(&mut c).await?;
        assert!(!String::from_utf8_lossy(&user).contains(FLAG));
        c.write_all(&client_frame(OP_TEXT, br#"{"user_id":1,"text":"/flag"}"#))
            .await?;
        let (_, admin) = server_frame(&mut c).await?;
        assert!(String::from_utf8_lossy(&admin).contains(FLAG));
        Ok(())
    }

    #[tokio::test]
    async fn chat_refuses_unmasked_frames() -> TestResult {
        let mut c = start(Feature::Chat, Duration::from_secs(3600));
        c.write_all(&[0x81, 0x02, b'h', b'i']).await?;
        let (op, payload) = server_frame(&mut c).await?;
        assert_eq!(
            (op, payload),
            (OP_CLOSE, CLOSE_PROTOCOL.to_be_bytes().to_vec())
        );
        Ok(())
    }
}

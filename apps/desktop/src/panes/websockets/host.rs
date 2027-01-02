//! Backend calls for the WebSockets pane: workspace store, blob store, proxy WS intercept
//! controller, rewrite rules, security analysis and live WS Repeater sessions.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::sync::Arc;

use domain::store::{DeletedTraffic, WsFrameAnnotation};
use domain::{ExportRedactor, HeaderList, WebSocketFrameRecord, WsConnectionRecord};
use policy::PinnedResolver;
use proxy::{
    DEFAULT_WS_TIMEOUT_MS, HeldWsFrame, WsDirection, WsHandshakeAudit, WsLoggedFrame, WsOpcode,
    WsRepeaterRecorder, WsRepeaterSession, WsRepeaterTarget, WsRewriteRule, WsSecurityFinding,
    analyze_ws_security, load_ws_rewrite_rules, open_ws_repeater, repeater_headers_from_handshake,
    save_ws_rewrite_rules,
};

use crate::host::Host;

const FRAME_LIMIT: usize = 500;
const SECURITY_FRAME_LIMIT: usize = 200;

/// A frame payload as lowercase hex, its hex dump (made here, off the UI thread, once) and
/// its UTF-8 text when valid.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WsPayload {
    pub hex: String,
    pub dump: String,
    pub text: Option<String>,
}

impl WsPayload {
    pub fn from_bytes(bytes: &[u8]) -> Self {
        let mut hex = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            let _ = write!(hex, "{b:02x}");
        }
        Self {
            hex,
            dump: super::format_hex_dump(bytes),
            text: std::str::from_utf8(bytes).ok().map(str::to_string),
        }
    }
}

/// Selected stored frame plus its decoded payload bytes from the blob store.
#[derive(Debug, Clone)]
pub struct WsFrameDetail {
    pub frame: WebSocketFrameRecord,
    pub payload: Option<Arc<WsPayload>>,
}

/// Snapshot of the proxy's live WebSocket interception controller.
#[derive(Debug, Clone, Default)]
pub struct WsInterceptSnapshot {
    pub proxy_running: bool,
    pub to_server: bool,
    pub to_client: bool,
    pub held: Vec<HeldWsFrame>,
}

/// Seed data for opening a WS Repeater session from a recorded connection.
#[derive(Debug, Clone)]
pub struct WsRepeaterTemplate {
    pub source_connection_id: i64,
    pub url: String,
    pub headers: HeaderList,
}

/// Metadata returned when a new WS Repeater session connects.
#[derive(Debug, Clone)]
pub struct WsRepeaterOpened {
    pub connection_id: i64,
    pub handshake_status: u16,
    pub handshake_headers: HeaderList,
}

/// The bytes of lowercase hex `hex` (as [`WsPayload::hex`] holds them).
fn hex_bytes(hex: &str) -> Vec<u8> {
    hex.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .filter_map(|p| u8::from_str_radix(std::str::from_utf8(p.as_slice()).ok()?, 16).ok())
        .collect()
}

fn parse_direction(raw: &str) -> WsDirection {
    if raw == WsDirection::ServerToClient.as_str() {
        WsDirection::ServerToClient
    } else {
        WsDirection::ClientToServer
    }
}

fn parse_opcode(raw: &str) -> WsOpcode {
    match raw {
        "continuation" => WsOpcode::Continuation,
        "binary" => WsOpcode::Binary,
        "close" => WsOpcode::Close,
        "ping" => WsOpcode::Ping,
        "pong" => WsOpcode::Pong,
        _ => WsOpcode::Text,
    }
}

fn session_lookup(
    sessions: &std::sync::Mutex<std::collections::HashMap<i64, Arc<WsRepeaterSession>>>,
    connection_id: i64,
    closed: String,
) -> Result<Arc<WsRepeaterSession>, String> {
    let guard = sessions
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    guard
        .get(&connection_id)
        .filter(|s| s.is_open())
        .cloned()
        .ok_or(closed)
}

impl Host {
    pub fn ws_connections(
        &self,
    ) -> impl Future<Output = Result<Vec<WsConnectionRecord>, String>> + Send + 'static {
        let store = self.store.clone();
        async move {
            tokio::task::spawn_blocking(move || store.all_ws_connections())
                .await
                .map_err(|e| e.to_string())?
                .map_err(|e| e.to_string())
        }
    }

    pub fn ws_connection_frames(
        &self,
        connection_id: i64,
    ) -> impl Future<Output = Result<Vec<WebSocketFrameRecord>, String>> + Send + 'static {
        let store = self.store.clone();
        async move {
            tokio::task::spawn_blocking(move || {
                store.list_ws_connection_frames(connection_id, None, FRAME_LIMIT)
            })
            .await
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string())
        }
    }

    pub fn ws_frame_detail(
        &self,
        frame_id: i64,
    ) -> impl Future<Output = Result<WsFrameDetail, String>> + Send + 'static {
        let store = self.store.clone();
        let blobs = self.blobs.clone();
        let gone = crate::i18n::format("websockets.frame_gone", &[("id", &frame_id)]);
        async move {
            tokio::task::spawn_blocking(move || {
                let frame = store
                    .get_ws_frame(frame_id)
                    .map_err(|e| e.to_string())?
                    .ok_or(gone)?;
                let payload = match &frame.payload_blob_hash {
                    Some(hash) => blobs
                        .get(hash)
                        .ok()
                        .map(|b| Arc::new(WsPayload::from_bytes(&b))),
                    // No blob: empty, or not stored.
                    None => (frame.payload_len.unwrap_or(0) == 0
                        && frame.payload_preview.is_empty())
                    .then(|| Arc::new(WsPayload::from_bytes(&[]))),
                };
                Ok(WsFrameDetail { frame, payload })
            })
            .await
            .map_err(|e| e.to_string())?
        }
    }

    /// The frames of connection `connection_id` (`None`: frames that belong to no connection)
    /// and their notes and highlights.
    pub fn ws_frames(
        &self,
        connection_id: Option<i64>,
    ) -> impl Future<
        Output = Result<(Vec<WebSocketFrameRecord>, HashMap<i64, WsFrameAnnotation>), String>,
    > + Send
    + 'static {
        let store = self.store.clone();
        async move {
            tokio::task::spawn_blocking(move || {
                let frames = match connection_id {
                    Some(id) => store.list_ws_connection_frames(id, None, FRAME_LIMIT),
                    None => store.list_ws_unowned_frames(FRAME_LIMIT),
                }
                .map_err(|e| e.to_string())?;
                let notes = store
                    .ws_frame_annotations(connection_id)
                    .map_err(|e| e.to_string())?;
                Ok((frames, notes))
            })
            .await
            .map_err(|e| e.to_string())?
        }
    }

    /// How many frames belong to no connection (captured before connections were stored).
    pub fn ws_unowned_count(&self) -> impl Future<Output = Result<u64, String>> + Send + 'static {
        let store = self.store.clone();
        async move {
            tokio::task::spawn_blocking(move || store.count_ws_unowned_frames())
                .await
                .map_err(|e| e.to_string())?
                .map_err(|e| e.to_string())
        }
    }

    /// Set the note and/or highlight of frames `ids` (an empty value clears it).
    pub fn patch_ws_frames(
        &self,
        ids: Vec<i64>,
        note: Option<String>,
        color: Option<String>,
    ) -> impl Future<Output = Result<(), String>> + Send + 'static {
        let store = self.store.clone();
        async move {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX));
            tokio::task::spawn_blocking(move || {
                store.patch_ws_frame_annotations(&ids, note.as_deref(), color.as_deref(), now)
            })
            .await
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string())
        }
    }

    /// Delete frames `ids` with their notes and the payload blobs nothing else references;
    /// blobs that could not be removed are listed in [`DeletedTraffic::blob_failures`].
    pub fn delete_ws_frames(
        &self,
        ids: Vec<i64>,
    ) -> impl Future<Output = Result<DeletedTraffic, String>> + Send + 'static {
        let store = self.store.clone();
        let blobs = self.blobs.clone();
        async move {
            tokio::task::spawn_blocking(move || {
                store
                    .delete_ws_frames(&ids, &blobs)
                    .map_err(|e| e.to_string())
            })
            .await
            .map_err(|e| e.to_string())?
        }
    }

    /// Save frame `frame_id`'s payload as `exports/ws-frame-<id>.txt` (`.bin` when it is not
    /// text) in the workspace, text redacted of secrets as every export is.
    pub fn save_ws_frame(
        &self,
        frame_id: i64,
    ) -> impl Future<Output = Result<String, String>> + Send + 'static {
        let detail = self.ws_frame_detail(frame_id);
        let workspace_dir = self.workspace_dir.clone();
        let vault = self.vault.clone();
        let missing = crate::i18n::format("websockets.payload_missing", &[("id", &frame_id)]);
        async move {
            let d = detail.await?;
            let payload = d.payload.ok_or(missing)?;
            tokio::task::spawn_blocking(move || {
                let (name, bytes) = match &payload.text {
                    Some(text) => (
                        format!("ws-frame-{frame_id}.txt"),
                        protect::SecretScanner::new()
                            .redact_safe(&protect::HeldSecrets::of(&vault).redact(text).0)
                            .0
                            .into_bytes(),
                    ),
                    None => (format!("ws-frame-{frame_id}.bin"), hex_bytes(&payload.hex)),
                };
                let root = policy::WorkspaceRoot::open(&workspace_dir)
                    .map_err(|e| format!("open workspace folder: {e}"))?;
                let rel = std::path::Path::new("exports").join(name);
                root.write_bytes(&rel, &bytes)
                    .map_err(|e| format!("write {}: {e}", rel.display()))?;
                Ok(workspace_dir.join(rel).display().to_string())
            })
            .await
            .map_err(|e| e.to_string())?
        }
    }

    /// Run passive WebSocket security analysis (`proxy::analyze_ws_security`) on a stored
    /// connection's upgrade handshake and captured frames.
    pub fn ws_connection_security(
        &self,
        connection_id: i64,
    ) -> impl Future<Output = Result<Vec<WsSecurityFinding>, String>> + Send + 'static {
        let store = self.store.clone();
        let blobs = self.blobs.clone();
        async move {
            tokio::task::spawn_blocking(move || {
                let Some(conn) = store
                    .get_ws_connection(connection_id)
                    .map_err(|e| e.to_string())?
                else {
                    return Ok(Vec::new());
                };
                let request_headers =
                    HeaderList::from_json(&conn.request_headers_json).unwrap_or_default();
                let (response_status, response_headers) = match conn
                    .traffic_id
                    .and_then(|tid| store.get_traffic_by_id(tid).ok().flatten())
                {
                    Some(rec) => (
                        if rec.status_code == 0 {
                            101
                        } else {
                            rec.status_code
                        },
                        HeaderList::from_json(&rec.response_headers_json).unwrap_or_default(),
                    ),
                    None => (101, HeaderList::new()),
                };
                let handshake = WsHandshakeAudit {
                    url: conn.url,
                    request_headers,
                    response_status,
                    response_headers,
                };
                let raw_frames = store
                    .list_ws_connection_frames(connection_id, None, SECURITY_FRAME_LIMIT)
                    .map_err(|e| e.to_string())?;
                let conn_key = connection_id.to_string();
                let logged: Vec<WsLoggedFrame> = raw_frames
                    .iter()
                    .enumerate()
                    .map(|(idx, f)| {
                        let bytes = f
                            .payload_blob_hash
                            .as_deref()
                            .and_then(|h| blobs.get(h).ok())
                            .unwrap_or_else(|| f.payload_preview.as_bytes().to_vec());
                        let frame = WsLoggedFrame::from_raw(
                            (idx + 1) as u64,
                            conn_key.clone(),
                            f.timestamp_ms,
                            parse_direction(&f.direction),
                            parse_opcode(&f.opcode),
                            &bytes,
                        );
                        let size = |n: Option<i64>| n.and_then(|n| usize::try_from(n).ok());
                        match (size(f.compressed_len), size(f.payload_len)) {
                            (Some(wire), Some(inflated)) => frame.with_compression(wire, inflated),
                            _ => frame,
                        }
                    })
                    .collect();
                Ok(analyze_ws_security(&handshake, &logged))
            })
            .await
            .map_err(|e| e.to_string())?
        }
    }

    pub fn ws_intercept_state(&self) -> impl Future<Output = WsInterceptSnapshot> + Send + 'static {
        let controller = self.ws_controller();
        async move {
            match controller.await {
                Some(ws) => WsInterceptSnapshot {
                    proxy_running: true,
                    to_server: ws.is_intercepting(WsDirection::ClientToServer),
                    to_client: ws.is_intercepting(WsDirection::ServerToClient),
                    held: ws.held(),
                },
                None => WsInterceptSnapshot::default(),
            }
        }
    }

    pub fn set_ws_intercept_direction(
        &self,
        direction: WsDirection,
        enabled: bool,
    ) -> impl Future<Output = Result<WsInterceptSnapshot, String>> + Send + 'static {
        let controller = self.ws_controller();
        let need_proxy = crate::i18n::text("websockets.intercept_needs_proxy");
        async move {
            let ws = controller.await.ok_or(need_proxy)?;
            ws.set_intercept(direction, enabled);
            Ok(WsInterceptSnapshot {
                proxy_running: true,
                to_server: ws.is_intercepting(WsDirection::ClientToServer),
                to_client: ws.is_intercepting(WsDirection::ServerToClient),
                held: ws.held(),
            })
        }
    }

    pub fn forward_ws_frame(
        &self,
        id: u64,
        edited: Option<Vec<u8>>,
    ) -> impl Future<Output = Result<bool, String>> + Send + 'static {
        let controller = self.ws_controller();
        let stopped = crate::i18n::text("websockets.proxy_stopped");
        async move {
            let ws = controller.await.ok_or(stopped)?;
            Ok(ws.forward(id, edited))
        }
    }

    pub fn drop_ws_frame(
        &self,
        id: u64,
    ) -> impl Future<Output = Result<bool, String>> + Send + 'static {
        let controller = self.ws_controller();
        let stopped = crate::i18n::text("websockets.proxy_stopped");
        async move {
            let ws = controller.await.ok_or(stopped)?;
            Ok(ws.drop_frame(id))
        }
    }

    pub fn forward_all_ws_frames(
        &self,
    ) -> impl Future<Output = Result<usize, String>> + Send + 'static {
        let controller = self.ws_controller();
        let stopped = crate::i18n::text("websockets.proxy_stopped");
        async move {
            let ws = controller.await.ok_or(stopped)?;
            Ok(ws.forward_all())
        }
    }

    pub fn ws_rewrite_rules(&self) -> impl Future<Output = Vec<WsRewriteRule>> + Send + 'static {
        let store = self.store.clone();
        async move {
            tokio::task::spawn_blocking(move || load_ws_rewrite_rules(&store))
                .await
                .unwrap_or_default()
        }
    }

    pub fn save_ws_rewrite_rules_live(
        &self,
        rules: Vec<WsRewriteRule>,
    ) -> impl Future<Output = Result<Vec<WsRewriteRule>, String>> + Send + 'static {
        let store = self.store.clone();
        let controller = self.ws_controller();
        async move {
            let to_save = rules.clone();
            tokio::task::spawn_blocking(move || save_ws_rewrite_rules(&store, &to_save))
                .await
                .map_err(|e| e.to_string())?
                .map_err(|e| e.to_string())?;
            if let Some(ws) = controller.await {
                ws.set_rules(rules.clone()).map_err(|e| e.to_string())?;
            }
            Ok(rules)
        }
    }

    pub fn ws_repeater_template(
        &self,
        connection_id: i64,
    ) -> impl Future<Output = Result<WsRepeaterTemplate, String>> + Send + 'static {
        let store = self.store.clone();
        let gone = crate::i18n::format("websockets.conn_gone", &[("id", &connection_id)]);
        async move {
            tokio::task::spawn_blocking(move || {
                let conn = store
                    .get_ws_connection(connection_id)
                    .map_err(|e| e.to_string())?
                    .ok_or(gone)?;
                let recorded =
                    HeaderList::from_json(&conn.request_headers_json).unwrap_or_default();
                Ok(WsRepeaterTemplate {
                    source_connection_id: connection_id,
                    url: conn.url,
                    headers: repeater_headers_from_handshake(&recorded),
                })
            })
            .await
            .map_err(|e| e.to_string())?
        }
    }

    pub fn open_ws_repeater_session(
        &self,
        url: String,
        headers: HeaderList,
        source_connection_id: Option<i64>,
        previous_connection_id: Option<i64>,
    ) -> impl Future<Output = Result<WsRepeaterOpened, String>> + Send + 'static {
        let store = self.store.clone();
        let blobs = self.blobs.clone();
        let bus = self.bus.clone();
        let scope = Arc::clone(&self.scope);
        let sessions = Arc::clone(&self.ws_sessions);
        async move {
            if let Some(prev_id) = previous_connection_id {
                let prev = sessions
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .remove(&prev_id);
                if let Some(session) = prev {
                    session.close().await;
                }
            }
            let policy = scope.lock().await.for_operator();
            let resolver = PinnedResolver::from_system().map_err(|e| e.to_string())?;
            let session = open_ws_repeater(
                &WsRepeaterTarget {
                    url,
                    headers,
                    connect_timeout_ms: DEFAULT_WS_TIMEOUT_MS,
                },
                &policy,
                &resolver,
                WsRepeaterRecorder {
                    store,
                    blobs,
                    bus,
                    source_connection_id,
                },
            )
            .await
            .map_err(|e| e.to_string())?;
            let opened = WsRepeaterOpened {
                connection_id: session.connection_id(),
                handshake_status: session.handshake_status(),
                handshake_headers: session.handshake_headers().clone(),
            };
            {
                let mut open = sessions
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                open.retain(|_, s| s.is_open());
                open.insert(opened.connection_id, Arc::new(session));
            }
            Ok(opened)
        }
    }

    pub fn send_ws_repeater_frame(
        &self,
        connection_id: i64,
        opcode: WsOpcode,
        bytes: Vec<u8>,
    ) -> impl Future<Output = Result<i64, String>> + Send + 'static {
        let sessions = Arc::clone(&self.ws_sessions);
        let scope = Arc::clone(&self.scope);
        // The error words are read here, on the window's thread: the future runs on another.
        let closed = crate::i18n::text("websockets.rep.session_closed");
        async move {
            let session = session_lookup(&sessions, connection_id, closed)?;
            let refused = session.refusal(&scope.lock().await.for_operator());
            if let Some(reason) = refused {
                sessions
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .remove(&connection_id);
                session.close_refused(reason.clone()).await;
                return Err(reason);
            }
            session.send(opcode, bytes).await.map_err(|e| e.to_string())
        }
    }

    pub fn close_ws_repeater_session(
        &self,
        connection_id: i64,
    ) -> impl Future<Output = ()> + Send + 'static {
        let sessions = Arc::clone(&self.ws_sessions);
        async move {
            let removed = sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(&connection_id);
            if let Some(session) = removed {
                session.close().await;
            }
        }
    }

    pub fn ws_repeater_is_open(
        &self,
        connection_id: i64,
    ) -> impl Future<Output = bool> + Send + 'static {
        let sessions = Arc::clone(&self.ws_sessions);
        async move {
            let mut open = sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            open.retain(|_, s| s.is_open());
            open.contains_key(&connection_id)
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::net::SocketAddr;
    use std::time::Duration;

    use lab::start_practice_lab;
    use policy::ScopePolicy;
    use proxy::{WsFrameDecoder, encode_ws_frame};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    use super::*;

    const WAIT: Duration = Duration::from_secs(10);

    /// A WebSocket client that reaches the lab through the proxy.
    struct Client {
        stream: TcpStream,
        decoder: WsFrameDecoder,
    }

    impl Client {
        async fn connect(proxy: &str, lab: SocketAddr, path: &str) -> Client {
            let mut stream = TcpStream::connect(proxy).await.unwrap();
            let request = format!(
                "GET http://{lab}{path} HTTP/1.1\r\nHost: {lab}\r\nUpgrade: websocket\r\n\
                 Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
                 Sec-WebSocket-Version: 13\r\nOrigin: http://other.example\r\n\r\n"
            );
            stream.write_all(request.as_bytes()).await.unwrap();
            let mut head = Vec::new();
            let mut byte = [0_u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                tokio::time::timeout(WAIT, stream.read_exact(&mut byte))
                    .await
                    .unwrap()
                    .unwrap();
                head.push(byte[0]);
            }
            let head = String::from_utf8_lossy(&head);
            assert!(head.starts_with("HTTP/1.1 101"), "{head}");
            Client {
                stream,
                decoder: WsFrameDecoder::new(),
            }
        }

        async fn send(&mut self, opcode: u8, payload: &[u8]) {
            let frame = encode_ws_frame(true, 0, opcode, Some([1, 2, 3, 4]), payload);
            self.stream.write_all(&frame).await.unwrap();
        }

        async fn recv(&mut self) -> Vec<u8> {
            let mut buf = [0_u8; 4096];
            loop {
                let n = tokio::time::timeout(WAIT, self.stream.read(&mut buf))
                    .await
                    .unwrap()
                    .unwrap();
                assert_ne!(n, 0, "the connection closed");
                if let Some(f) = self.decoder.push_and_drain(&buf[..n]).unwrap().pop() {
                    return f.payload;
                }
            }
        }
    }

    /// Polls `probe` until it answers, each try after the runtime has had a turn.
    async fn eventually<T, F: std::future::Future<Output = Option<T>>>(
        mut probe: impl FnMut() -> F,
    ) -> T {
        tokio::time::timeout(WAIT, async {
            loop {
                if let Some(v) = probe().await {
                    return v;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the condition was not reached")
    }

    /// A frame whose payload was not stored is not shown as an empty one.
    #[test]
    fn a_frame_whose_payload_was_not_stored_has_no_payload() {
        let dir = tempfile::tempdir().unwrap();
        let host = Host::open(dir.path()).unwrap();
        let frame = |len: i64| {
            host.store
                .record_ws_frame(&domain::WebSocketFrameRecord {
                    id: 0,
                    traffic_id: None,
                    timestamp_ms: 1,
                    direction: "client_to_server".to_string(),
                    opcode: "text".to_string(),
                    payload_preview: "hello"[..usize::try_from(len).unwrap()].to_string(),
                    payload_blob_hash: None,
                    connection_id: None,
                    payload_len: Some(len),
                    compressed_len: None,
                    edited: false,
                })
                .unwrap()
        };
        let (unstored, empty) = (frame(5), frame(0));
        host.runtime().block_on(async {
            let detail = host.ws_frame_detail(unstored).await.unwrap();
            assert!(detail.payload.is_none());
            let detail = host.ws_frame_detail(empty).await.unwrap();
            assert_eq!(detail.payload.unwrap().text.as_deref(), Some(""));
        });
    }

    #[test]
    fn a_saved_frame_masks_an_opaque_credential_header() {
        let dir = tempfile::tempdir().unwrap();
        let host = Host::open(dir.path()).unwrap();
        let text = "GET / HTTP/1.1\r\nAuthorization: Bearer opaquecredentialvalue\r\n";
        let hash = host
            .blobs
            .put(text.as_bytes(), &domain::blobs::pin())
            .unwrap();
        let id = host
            .store
            .record_ws_frame(&domain::WebSocketFrameRecord {
                id: 0,
                traffic_id: None,
                timestamp_ms: 1,
                direction: "client_to_server".to_string(),
                opcode: "text".to_string(),
                payload_preview: String::new(),
                payload_blob_hash: Some(hash),
                connection_id: None,
                payload_len: Some(text.len() as i64),
                compressed_len: None,
                edited: false,
            })
            .unwrap();
        let path = host.runtime().block_on(host.save_ws_frame(id)).unwrap();
        let saved = std::fs::read_to_string(path).unwrap();
        assert!(saved.contains("Bearer [REDACTED]"), "{saved}");
        assert!(!saved.contains("opaquecredential"), "{saved}");
    }

    /// A Repeater handshake that offers compression gets readable messages, and one that
    /// unpacks to far more than crossed the wire is reported.
    #[test]
    fn a_compressed_repeater_message_is_read_and_its_expansion_reported() {
        let dir = tempfile::tempdir().unwrap();
        let host = Host::open(dir.path()).unwrap();
        host.runtime().block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            *host.scope.lock().await = ScopePolicy::new(vec![addr.to_string()], vec![], true);
            tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    head.push(stream.read_u8().await.unwrap());
                }
                let head = String::from_utf8(head).unwrap();
                let key = head
                    .lines()
                    .filter_map(|l| l.split_once(": "))
                    .find(|(name, _)| name.eq_ignore_ascii_case("sec-websocket-key"))
                    .unwrap()
                    .1;
                let accept = proxy::compute_ws_accept_key(key);
                let answer = format!(
                    "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\
                     Connection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\
                     Sec-WebSocket-Extensions: permessage-deflate\r\n\r\n"
                );
                stream.write_all(answer.as_bytes()).await.unwrap();
                // 100,000 times `0`, deflated to 115 bytes, in two fragments.
                let mut body = vec![
                    0xec, 0xc1, 0x31, 0x01, 0, 0, 0, 0xc2, 0xa0, 0x4a, 0xeb, 0x9f, 0xce, 0x1a,
                    0x1e, 0x40, 0x01,
                ];
                body.extend([0; 96]);
                body.extend([0xaf, 0x06]);
                let mut wire = vec![0x41, 60];
                wire.extend(&body[..60]);
                wire.extend([0x80, 55]);
                wire.extend(&body[60..]);
                stream.write_all(&wire).await.unwrap();
                let _ = stream.read_u8().await;
            });

            let opened = host
                .open_ws_repeater_session(
                    format!("ws://{addr}/export"),
                    [("Sec-WebSocket-Extensions", "permessage-deflate")]
                        .into_iter()
                        .collect(),
                    None,
                    None,
                )
                .await
                .unwrap();
            let id = opened.connection_id;
            let frame = eventually(|| async {
                host.ws_frames(Some(id)).await.unwrap().0.into_iter().next()
            })
            .await;
            assert_eq!(
                (frame.payload_len, frame.compressed_len),
                (Some(100_000), Some(115))
            );
            let detail = host.ws_frame_detail(frame.id).await.unwrap();
            let text = detail.payload.unwrap().text.clone().unwrap();
            assert_eq!(text, "0".repeat(100_000));
            let findings = host.ws_connection_security(id).await.unwrap();
            assert!(
                findings
                    .iter()
                    .any(|f| f.rule_id == "WS-DEFLATE-EXPANSION-RATIO"),
                "{findings:?}"
            );
        });
    }

    /// The lab's order ticker and chat, through the proxy: what the WebSockets tab reads from the
    /// workspace shows both directions with their opcodes and payloads, and a held frame that is
    /// edited and forwarded reaches the lab, which echoes the edit.
    #[test]
    fn lab_frames_both_ways_appear_and_a_held_frame_is_edited_and_forwarded() {
        let dir = tempfile::tempdir().unwrap();
        let host = Host::open(dir.path()).unwrap();
        host.runtime().block_on(async {
            let lab = start_practice_lab(0).await.unwrap();
            *host.scope.lock().await = ScopePolicy::new(vec![lab.addr.to_string()], vec![], true);
            let port = TcpListener::bind("127.0.0.1:0")
                .await
                .unwrap()
                .local_addr()
                .unwrap()
                .port();
            host.save_listener("127.0.0.1".to_string(), port)
                .await
                .unwrap();
            let proxy = host.start_proxy().await.unwrap();

            // The ticker pushes without being asked.
            let mut orders = Client::connect(&proxy, lab.addr, "/ws/orders").await;
            let first = String::from_utf8(orders.recv().await).unwrap();
            assert!(first.contains("\"seq\":1"), "{first}");

            let mut chat = Client::connect(&proxy, lab.addr, "/ws/chat").await;
            // A binary frame goes out and is acknowledged.
            chat.send(0x2, &[1, 2, 255]).await;
            assert_eq!(chat.recv().await, b"ack:\x01\x02\xff");

            // Hold the next client frame, edit it, forward it.
            host.set_ws_intercept_direction(WsDirection::ClientToServer, true)
                .await
                .unwrap();
            chat.send(0x1, br#"{"user_id":2,"text":"hello"}"#).await;
            let held =
                eventually(|| async { host.ws_intercept_state().await.held.into_iter().next() })
                    .await;
            assert_eq!(held.payload, br#"{"user_id":2,"text":"hello"}"#);
            let edited = br#"{"user_id":1,"text":"/flag"}"#.to_vec();
            assert!(
                host.forward_ws_frame(held.id, Some(edited.clone()))
                    .await
                    .unwrap()
            );
            let echoed = String::from_utf8(chat.recv().await).unwrap();
            assert!(echoed.contains("\"echo\":\"/flag\""), "{echoed}");
            assert!(echoed.contains("PENTA{ws_trusted_user_id}"), "{echoed}");

            // The workspace holds both connections and, on the chat's, every frame as the pane lists it.
            let chat_conn = eventually(|| async {
                host.ws_connections()
                    .await
                    .unwrap()
                    .into_iter()
                    .find(|c| c.url.ends_with("/ws/chat"))
            })
            .await;
            let frames = eventually(|| async {
                let (frames, _) = host.ws_frames(Some(chat_conn.id)).await.unwrap();
                (frames.len() >= 4).then_some(frames)
            })
            .await;
            let rows: Vec<(&str, &str, bool)> = frames
                .iter()
                .map(|f| (f.direction.as_str(), f.opcode.as_str(), f.edited))
                .collect();
            assert_eq!(
                rows,
                vec![
                    ("client_to_server", "binary", false),
                    ("server_to_client", "binary", false),
                    ("client_to_server", "text", true),
                    ("server_to_client", "text", false),
                ]
            );
            let binary = host.ws_frame_detail(frames[0].id).await.unwrap();
            assert_eq!(binary.payload.unwrap().hex, "0102ff");
            let sent = host.ws_frame_detail(frames[2].id).await.unwrap();
            let sent_text = sent.payload.unwrap().text.clone().unwrap();
            assert_eq!(sent_text.as_bytes(), edited.as_slice());
            let reply = host.ws_frame_detail(frames[3].id).await.unwrap();
            let reply_text = reply.payload.unwrap().text.clone().unwrap();
            assert!(reply_text.contains("/flag"), "{reply_text}");

            let orders_conn = eventually(|| async {
                host.ws_connections()
                    .await
                    .unwrap()
                    .into_iter()
                    .find(|c| c.url.ends_with("/ws/orders"))
            })
            .await;
            let (ticks, _) = eventually(|| async {
                let r = host.ws_frames(Some(orders_conn.id)).await.unwrap();
                (!r.0.is_empty()).then_some(r)
            })
            .await;
            assert_eq!(ticks[0].direction, "server_to_client");
            assert_eq!(ticks[0].opcode, "text");

            host.stop_proxy().await;
            lab.shutdown();
        });
    }
}

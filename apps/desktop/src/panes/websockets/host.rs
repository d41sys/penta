//! Backend calls for the WebSockets pane: workspace store, blob store, proxy WS intercept
//! controller, rewrite rules, security analysis and live WS Repeater sessions.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::sync::Arc;

use penta_core::store::{DeletedTraffic, WsFrameAnnotation};
use penta_core::{HeaderList, WebSocketFrameRecord, WsConnectionRecord};
use penta_policy::PinnedResolver;
use penta_proxy::{
    DEFAULT_WS_TIMEOUT_MS, HeldWsFrame, WsDirection, WsHandshakeAudit, WsLoggedFrame, WsOpcode,
    WsRepeaterRecorder, WsRepeaterSession, WsRepeaterTarget, WsRewriteRule, WsSecurityFinding,
    analyze_ws_security, load_ws_rewrite_rules, open_ws_repeater, repeater_headers_from_handshake,
    save_ws_rewrite_rules,
};

use crate::host::Host;

const CONNECTION_LIMIT: usize = 500;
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
) -> Result<Arc<WsRepeaterSession>, String> {
    let guard = sessions
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    guard
        .get(&connection_id)
        .filter(|s| s.is_open())
        .cloned()
        .ok_or_else(|| "This WS Repeater connection is closed; connect again first.".to_string())
}

impl Host {
    pub fn ws_connections(
        &self,
    ) -> impl Future<Output = Result<Vec<WsConnectionRecord>, String>> + Send + 'static {
        let store = self.store.clone();
        async move {
            tokio::task::spawn_blocking(move || store.list_ws_connections(CONNECTION_LIMIT))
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
        async move {
            tokio::task::spawn_blocking(move || {
                let frame = store
                    .get_ws_frame(frame_id)
                    .map_err(|e| e.to_string())?
                    .ok_or_else(|| format!("WebSocket frame #{frame_id} is no longer stored."))?;
                let payload = match &frame.payload_blob_hash {
                    Some(hash) => blobs
                        .get(hash)
                        .ok()
                        .map(|b| Arc::new(WsPayload::from_bytes(&b))),
                    None => Some(Arc::new(WsPayload::from_bytes(&[]))),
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
        async move {
            let d = detail.await?;
            let payload = d
                .payload
                .ok_or_else(|| format!("The payload of frame #{frame_id} is missing."))?;
            tokio::task::spawn_blocking(move || {
                let (name, bytes) = match &payload.text {
                    Some(text) => (
                        format!("ws-frame-{frame_id}.txt"),
                        penta_protect::SecretScanner::new()
                            .redact_text_for_export(text)
                            .0
                            .into_bytes(),
                    ),
                    None => (format!("ws-frame-{frame_id}.bin"), hex_bytes(&payload.hex)),
                };
                let root = penta_policy::WorkspaceRoot::open(&workspace_dir)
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

    /// Run passive WebSocket security analysis (`penta_proxy::analyze_ws_security`) on a stored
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
                        WsLoggedFrame::from_raw(
                            (idx + 1) as u64,
                            conn_key.clone(),
                            f.timestamp_ms,
                            parse_direction(&f.direction),
                            parse_opcode(&f.opcode),
                            &bytes,
                        )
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
        async move {
            let ws = controller.await.ok_or_else(|| {
                "Start the proxy before intercepting WebSocket frames.".to_string()
            })?;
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
        async move {
            let ws = controller
                .await
                .ok_or_else(|| "Proxy is not running.".to_string())?;
            Ok(ws.forward(id, edited))
        }
    }

    pub fn drop_ws_frame(
        &self,
        id: u64,
    ) -> impl Future<Output = Result<bool, String>> + Send + 'static {
        let controller = self.ws_controller();
        async move {
            let ws = controller
                .await
                .ok_or_else(|| "Proxy is not running.".to_string())?;
            Ok(ws.drop_frame(id))
        }
    }

    pub fn forward_all_ws_frames(
        &self,
    ) -> impl Future<Output = Result<usize, String>> + Send + 'static {
        let controller = self.ws_controller();
        async move {
            let ws = controller
                .await
                .ok_or_else(|| "Proxy is not running.".to_string())?;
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
        async move {
            tokio::task::spawn_blocking(move || {
                let conn = store
                    .get_ws_connection(connection_id)
                    .map_err(|e| e.to_string())?
                    .ok_or_else(|| {
                        format!("WebSocket connection #{connection_id} is no longer stored.")
                    })?;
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
        async move {
            let session = session_lookup(&sessions, connection_id)?;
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

//! WebSocket history, frame interception, rewrite rules and Repeater sessions.

use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;
use std::sync::{Arc, LazyLock, Mutex as StdMutex};

use penta_core::{WebSocketFrameRecord, WsConnectionRecord};
use penta_policy::PinnedResolver;
use penta_proxy::{
    HeldWsFrame, WsDirection, WsOpcode, WsRepeaterRecorder, WsRepeaterSession, WsRepeaterTarget,
    WsRewriteRule, load_ws_rewrite_rules, open_ws_repeater, repeater_headers_from_handshake,
    save_ws_rewrite_rules,
};
use serde::{Deserialize, Serialize};

use crate::{DesktopState, MAX_IPC_LIST_LIMIT, clamp_ipc_limit};

type State<'a> = tauri::State<'a, Arc<DesktopState>>;

/// Open Repeater sessions keyed by their connection id.
static SESSIONS: LazyLock<StdMutex<HashMap<i64, Arc<WsRepeaterSession>>>> =
    LazyLock::new(|| StdMutex::new(HashMap::new()));

fn sessions() -> std::sync::MutexGuard<'static, HashMap<i64, Arc<WsRepeaterSession>>> {
    SESSIONS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// A payload as hex plus its UTF-8 text when it decodes cleanly.
#[derive(Debug, Serialize)]
pub(crate) struct WsPayload {
    hex: String,
    text: Option<String>,
}

impl WsPayload {
    fn new(bytes: &[u8]) -> Self {
        let mut hex = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            let _ = write!(hex, "{b:02x}");
        }
        Self {
            hex,
            text: std::str::from_utf8(bytes).ok().map(str::to_string),
        }
    }
}

/// Operator-written payload, typed as text or as hex digits (whitespace ignored).
#[derive(Debug, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub(crate) enum WsPayloadInput {
    Text(String),
    Hex(String),
}

impl WsPayloadInput {
    fn into_bytes(self) -> Result<Vec<u8>, String> {
        match self {
            Self::Text(text) => Ok(text.into_bytes()),
            Self::Hex(hex) => decode_hex(&hex),
        }
    }
}

fn decode_hex(input: &str) -> Result<Vec<u8>, String> {
    let digits: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if !digits.len().is_multiple_of(2) {
        return Err("Hex payload has an odd number of digits.".to_string());
    }
    digits
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| {
            std::str::from_utf8(pair)
                .ok()
                .and_then(|s| u8::from_str_radix(s, 16).ok())
                .ok_or_else(|| format!("'{}' is not a hex byte.", String::from_utf8_lossy(pair)))
        })
        .collect()
}

#[tauri::command]
pub(crate) fn list_ws_connections(
    state: State<'_>,
    limit: usize,
) -> Result<Vec<WsConnectionRecord>, String> {
    state
        .store
        .list_ws_connections(clamp_ipc_limit(limit, MAX_IPC_LIST_LIMIT))
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub(crate) fn list_ws_connection_frames(
    state: State<'_>,
    connection_id: i64,
    after_id: Option<i64>,
    limit: usize,
) -> Result<Vec<WebSocketFrameRecord>, String> {
    state
        .store
        .list_ws_connection_frames(
            connection_id,
            after_id,
            clamp_ipc_limit(limit, MAX_IPC_LIST_LIMIT),
        )
        .map_err(|e| e.to_string())
}

#[derive(Debug, Serialize)]
pub(crate) struct WsFrameDetail {
    frame: WebSocketFrameRecord,
    /// `None` when the payload was empty or its blob is gone.
    payload: Option<WsPayload>,
}

#[tauri::command]
pub(crate) fn get_ws_frame_detail(
    state: State<'_>,
    frame_id: i64,
) -> Result<WsFrameDetail, String> {
    let frame = state
        .store
        .get_ws_frame(frame_id)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("WebSocket frame #{frame_id} is no longer stored."))?;
    let payload = match &frame.payload_blob_hash {
        Some(hash) => state.blobs.get(hash).ok().map(|b| WsPayload::new(&b)),
        None => Some(WsPayload::new(&[])),
    };
    Ok(WsFrameDetail { frame, payload })
}

#[derive(Debug, Serialize)]
pub(crate) struct WsHeldItem {
    id: u64,
    connection_id: Option<i64>,
    url: String,
    direction: WsDirection,
    opcode: WsOpcode,
    payload: WsPayload,
    held_at_ms: i64,
}

impl From<HeldWsFrame> for WsHeldItem {
    fn from(frame: HeldWsFrame) -> Self {
        Self {
            id: frame.id,
            connection_id: frame.connection_id,
            url: frame.url,
            direction: frame.direction,
            opcode: frame.opcode,
            payload: WsPayload::new(&frame.payload),
            held_at_ms: frame.held_at_ms,
        }
    }
}

#[derive(Debug, Serialize)]
pub(crate) struct WsInterceptState {
    proxy_running: bool,
    to_server: bool,
    to_client: bool,
    held: Vec<WsHeldItem>,
}

#[tauri::command]
pub(crate) async fn get_ws_intercept_state(state: State<'_>) -> Result<WsInterceptState, String> {
    let guard = state.active_proxy.lock().await;
    Ok(guard.as_ref().map_or(
        WsInterceptState {
            proxy_running: false,
            to_server: false,
            to_client: false,
            held: Vec::new(),
        },
        |proxy| WsInterceptState {
            proxy_running: true,
            to_server: proxy.ws.is_intercepting(WsDirection::ClientToServer),
            to_client: proxy.ws.is_intercepting(WsDirection::ServerToClient),
            held: proxy.ws.held().into_iter().map(WsHeldItem::from).collect(),
        },
    ))
}

#[tauri::command]
pub(crate) async fn set_ws_intercept(
    state: State<'_>,
    direction: WsDirection,
    enabled: bool,
) -> Result<WsInterceptState, String> {
    {
        let guard = state.active_proxy.lock().await;
        let proxy = guard
            .as_ref()
            .ok_or_else(|| "Start the proxy before intercepting WebSocket frames.".to_string())?;
        proxy.ws.set_intercept(direction, enabled);
    }
    get_ws_intercept_state(state).await
}

#[tauri::command]
pub(crate) async fn forward_ws_frame(
    state: State<'_>,
    id: u64,
    payload: Option<WsPayloadInput>,
) -> Result<bool, String> {
    let edited = payload.map(WsPayloadInput::into_bytes).transpose()?;
    let guard = state.active_proxy.lock().await;
    Ok(guard.as_ref().is_some_and(|p| p.ws.forward(id, edited)))
}

#[tauri::command]
pub(crate) async fn drop_ws_frame(state: State<'_>, id: u64) -> Result<bool, String> {
    let guard = state.active_proxy.lock().await;
    Ok(guard.as_ref().is_some_and(|p| p.ws.drop_frame(id)))
}

#[tauri::command]
pub(crate) async fn forward_all_ws_frames(state: State<'_>) -> Result<usize, String> {
    let guard = state.active_proxy.lock().await;
    Ok(guard.as_ref().map_or(0, |p| p.ws.forward_all()))
}

#[tauri::command]
pub(crate) fn get_ws_rewrite_rules(state: State<'_>) -> Vec<WsRewriteRule> {
    load_ws_rewrite_rules(&state.store)
}

/// Save the ordered rule list and apply it to the running proxy at once.
#[tauri::command]
pub(crate) async fn set_ws_rewrite_rules(
    state: State<'_>,
    rules: Vec<WsRewriteRule>,
) -> Result<Vec<WsRewriteRule>, String> {
    save_ws_rewrite_rules(&state.store, &rules).map_err(|e| e.to_string())?;
    if let Some(proxy) = state.active_proxy.lock().await.as_ref() {
        proxy
            .ws
            .set_rules(rules.clone())
            .map_err(|e| e.to_string())?;
    }
    Ok(rules)
}

#[derive(Debug, Serialize)]
pub(crate) struct WsRepeaterTemplate {
    url: String,
    headers: BTreeMap<String, String>,
}

/// URL and reusable handshake headers of a recorded connection, for a new Repeater session.
#[tauri::command]
pub(crate) fn ws_repeater_template(
    state: State<'_>,
    connection_id: i64,
) -> Result<WsRepeaterTemplate, String> {
    let connection = state
        .store
        .get_ws_connection(connection_id)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("WebSocket connection #{connection_id} is no longer stored."))?;
    let recorded: BTreeMap<String, String> =
        serde_json::from_str(&connection.request_headers_json).unwrap_or_default();
    Ok(WsRepeaterTemplate {
        url: connection.url,
        headers: repeater_headers_from_handshake(&recorded),
    })
}

#[derive(Debug, Serialize)]
pub(crate) struct WsRepeaterOpened {
    connection_id: i64,
    handshake_status: u16,
    handshake_headers: BTreeMap<String, String>,
}

#[tauri::command]
pub(crate) async fn open_ws_repeater_session(
    state: State<'_>,
    url: String,
    headers: BTreeMap<String, String>,
    source_connection_id: Option<i64>,
) -> Result<WsRepeaterOpened, String> {
    let scope = state.scope.lock().await.for_operator();
    let resolver = PinnedResolver::from_system().map_err(|e| e.to_string())?;
    let session = open_ws_repeater(
        &WsRepeaterTarget {
            url,
            headers,
            connect_timeout_ms: penta_proxy::DEFAULT_WS_TIMEOUT_MS,
        },
        &scope,
        &resolver,
        WsRepeaterRecorder {
            store: state.store.clone(),
            blobs: state.blobs.clone(),
            bus: state.bus.clone(),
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
    let mut open = sessions();
    open.retain(|_, s| s.is_open());
    open.insert(opened.connection_id, Arc::new(session));
    Ok(opened)
}

fn session(connection_id: i64) -> Result<Arc<WsRepeaterSession>, String> {
    sessions()
        .get(&connection_id)
        .filter(|s| s.is_open())
        .cloned()
        .ok_or_else(|| "This Repeater connection is closed; open a new one.".to_string())
}

/// Send one message on an open Repeater session; returns the recorded frame id.
#[tauri::command]
pub(crate) async fn send_ws_repeater_frame(
    connection_id: i64,
    opcode: WsOpcode,
    payload: WsPayloadInput,
) -> Result<i64, String> {
    let bytes = payload.into_bytes()?;
    session(connection_id)?
        .send(opcode, bytes)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub(crate) async fn close_ws_repeater_session(connection_id: i64) -> Result<(), String> {
    let removed = sessions().remove(&connection_id);
    if let Some(session) = removed {
        session.close().await;
    }
    Ok(())
}

/// Connection ids of the Repeater sessions that are still open.
#[tauri::command]
pub(crate) fn list_ws_repeater_sessions() -> Vec<i64> {
    let mut open = sessions();
    open.retain(|_, s| s.is_open());
    open.keys().copied().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_payloads_round_trip_and_reject_bad_digits() {
        let shown = WsPayload::new(&[0x00, 0xff, b'a']);
        assert_eq!(shown.hex, "00ff61");
        assert_eq!(shown.text, None);
        assert_eq!(WsPayload::new(b"hi").text.as_deref(), Some("hi"));
        assert_eq!(decode_hex("00 ff\n61"), Ok(vec![0x00, 0xff, b'a']));
        assert!(decode_hex("abc").is_err());
        assert!(decode_hex("zz").is_err());
    }
}

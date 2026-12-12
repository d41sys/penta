//! Repeater commands: one manual request per tab over HTTP/1.1 or HTTP/2 (or the editor's
//! exact bytes), optional redirect following, cancellation of the in-flight send by a
//! caller-chosen request id, last-byte synchronised races, and the workspace's saved tabs.
//! Sends go through the listener's upstream proxy rules.

use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex as StdMutex};
use std::time::Duration;

use penta_core::HeaderList;
use penta_proxy::race::{LastByteRaceReport, run_last_byte_race};
use penta_proxy::replay::{
    HttpVersion, RedirectChain, RedirectMode, RedirectStop, ReplayInput, ReplayOptions,
    replay_following_redirects,
};
use penta_proxy::{ReplayRequest, decode_body_b64, encode_body_b64};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::sync::oneshot;

use crate::{DesktopState, now_ms, proxy_cmds, run_luau_http_hook};

/// Workspace KV key of the saved Repeater tabs (JSON owned by the frontend).
const REPEATER_TABS_KV: &str = "repeater_tabs_v2";

/// Redirects followed per send when the tab follows redirects.
const REPEATER_MAX_REDIRECTS: usize = 10;

#[derive(Debug, Serialize)]
pub(crate) struct RepeaterHopItem {
    method: String,
    url: String,
    traffic_id: i64,
    status_code: u16,
    headers: HeaderList,
    /// Exact response body bytes, base64.
    body_b64: String,
    body_utf8: String,
    /// Response body size in bytes as received (before text decoding).
    body_len: usize,
    duration_ms: u64,
    http_version: HttpVersion,
}

#[derive(Debug, Serialize)]
pub(crate) struct RepeaterSendResult {
    hops: Vec<RepeaterHopItem>,
    stop: RedirectStop,
    error: Option<String>,
}

impl From<RedirectChain> for RepeaterSendResult {
    fn from(chain: RedirectChain) -> Self {
        Self {
            hops: chain
                .hops
                .into_iter()
                .map(|hop| RepeaterHopItem {
                    method: hop.method,
                    url: hop.url,
                    traffic_id: hop.response.traffic_id,
                    status_code: hop.response.status_code,
                    headers: hop.response.headers,
                    body_len: hop.response.body.len(),
                    body_b64: encode_body_b64(&hop.response.body),
                    body_utf8: hop.response.body_utf8,
                    duration_ms: hop.response.duration_ms,
                    http_version: hop.response.http_version,
                })
                .collect(),
            stop: chain.stop,
            error: chain.error,
        }
    }
}

/// Cancel handles of in-flight sends, keyed by the caller's request id.
static IN_FLIGHT: LazyLock<StdMutex<HashMap<String, oneshot::Sender<()>>>> =
    LazyLock::new(Default::default);

/// Removes the cancel handle when the send finishes, however it finishes.
struct InFlightGuard(String);

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        if let Ok(mut map) = IN_FLIGHT.lock() {
            map.remove(&self.0);
        }
    }
}

/// Send one Repeater request. With `raw_b64` (the editor's exact bytes) the request is
/// written verbatim to `url`'s origin; otherwise `method`, `headers` and the body are sent with
/// framing headers computed from the body.
#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub(crate) async fn repeater_send(
    state: tauri::State<'_, Arc<DesktopState>>,
    request_id: String,
    method: String,
    url: String,
    headers: HeaderList,
    body_b64: String,
    raw_b64: Option<String>,
    redirect_mode: RedirectMode,
    http2: Option<bool>,
) -> Result<RepeaterSendResult, String> {
    let body = decode_body_b64(&body_b64)?;
    let raw = raw_b64.as_deref().map(decode_body_b64).transpose()?;
    let (cancel_tx, cancel_rx) = oneshot::channel();
    IN_FLIGHT
        .lock()
        .map_err(|_| "repeater state poisoned".to_string())?
        .insert(request_id.clone(), cancel_tx);
    let _guard = InFlightGuard(request_id);

    let req = ReplayRequest {
        method,
        url,
        headers,
        body,
    };
    tokio::select! {
        result = send(&state, req, raw, redirect_mode, http2.unwrap_or(false)) => result,
        _ = cancel_rx => Err("Request cancelled".to_string()),
    }
}

/// Cancel the send started with `request_id`. Hops already answered stay in History.
#[tauri::command]
pub(crate) fn repeater_cancel(request_id: String) -> bool {
    IN_FLIGHT
        .lock()
        .ok()
        .and_then(|mut map| map.remove(&request_id))
        .is_some_and(|tx| tx.send(()).is_ok())
}

async fn send(
    state: &DesktopState,
    req: ReplayRequest,
    raw: Option<Vec<u8>>,
    redirect_mode: RedirectMode,
    http2: bool,
) -> Result<RepeaterSendResult, String> {
    let policy = state.scope.lock().await.for_operator();
    let routing = proxy_cmds::current_routing(state)?;
    let pacer = state.pacer.lock().await.clone();
    let host_opt = pacer_host(&req.url);
    if let Some(host) = &host_opt {
        pacer.acquire(host).await;
    }

    // Verbatim bytes go out untouched; request hooks only see framed sends.
    let req = if raw.is_some() {
        req
    } else {
        apply_request_hooks(state, req)
    };
    let input = match &raw {
        Some(raw) => ReplayInput::Verbatim { url: &req.url, raw },
        None => ReplayInput::Framed(&req),
    };
    let chain = replay_following_redirects(
        input,
        &policy,
        &state.store,
        ReplayOptions {
            blobs: Some(&state.blobs),
            bus: Some(&state.bus),
            http2,
            routing: Some(&routing),
            ..ReplayOptions::default()
        },
        redirect_mode,
        REPEATER_MAX_REDIRECTS,
    )
    .await
    .map_err(|e| e.to_string())?;
    if let (Some(host), Some(last)) = (host_opt.as_ref(), chain.hops.last()) {
        pacer.record_status(host, last.response.status_code);
    }
    Ok(chain.into())
}

/// Apply the enabled persisted Luau request tamper hooks, then drop the editor's framing
/// headers, which are recomputed from the body.
fn apply_request_hooks(state: &DesktopState, req: ReplayRequest) -> ReplayRequest {
    let ReplayRequest {
        method: mut final_method,
        url,
        headers: mut final_headers,
        body: mut final_body,
    } = req;
    if let Ok(hooks) = state.store.list_luau_hooks() {
        for hook in hooks
            .into_iter()
            .filter(|h| h.enabled && h.phase == "request")
        {
            let body_text = String::from_utf8_lossy(&final_body).into_owned();
            let payload = json!({
                "method": final_method,
                "url": url,
                "headers": final_headers,
                "body": body_text,
            });
            if let Ok(mutated) = run_luau_http_hook(&hook.script, "on_request", &payload) {
                if let Some(m) = mutated["method"].as_str() {
                    final_method = m.to_string();
                }
                // A script sees the body as text; keep the exact bytes unless it changed it.
                if let Some(b) = mutated["body"].as_str()
                    && b != body_text
                {
                    final_body = b.as_bytes().to_vec();
                }
                if let Some(h) = mutated.get("headers")
                    && let Ok(next) = serde_json::from_value::<HeaderList>(h.clone())
                {
                    final_headers = next;
                }
            }
        }
    }
    strip_framing_headers(&mut final_headers);
    ReplayRequest {
        method: final_method,
        url,
        headers: final_headers,
        body: final_body,
    }
}

/// The workspace's saved Repeater tabs, or `None` before the first save.
#[tauri::command]
pub(crate) fn load_repeater_tabs(
    state: tauri::State<'_, Arc<DesktopState>>,
) -> Result<Option<String>, String> {
    state
        .store
        .get_kv(REPEATER_TABS_KV)
        .map_err(|e| e.to_string())
}

/// Save the workspace's Repeater tabs: drafts and per-tab send history (traffic ids).
#[tauri::command]
pub(crate) fn save_repeater_tabs(
    state: tauri::State<'_, Arc<DesktopState>>,
    tabs_json: String,
) -> Result<(), String> {
    let parsed: serde_json::Value =
        serde_json::from_str(&tabs_json).map_err(|e| format!("Repeater tabs are not JSON: {e}"))?;
    if !parsed.is_object() {
        return Err("Repeater tabs must be a JSON object".to_string());
    }
    state
        .store
        .set_kv(REPEATER_TABS_KV, &tabs_json, now_ms())
        .map_err(|e| e.to_string())
}

/// Host the egress pacer keys on.
fn pacer_host(url: &str) -> Option<String> {
    url.split_once("://")
        .map(|(_, rest)| rest.split('/').next().unwrap_or(rest))
        .map(|hp| hp.split(':').next().unwrap_or(hp).to_string())
        .filter(|h| !h.is_empty())
}

/// The raw editor may carry stale framing headers; they are recomputed from the body.
fn strip_framing_headers(headers: &mut HeaderList) {
    headers.retain(|name, _| {
        ![
            "content-length",
            "transfer-encoding",
            "connection",
            "proxy-connection",
        ]
        .iter()
        .any(|h| name.eq_ignore_ascii_case(h))
    });
}

/// A request as the frontend edits it (Repeater tab, race group, JWT attack, check bench).
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct WireRequest {
    method: String,
    url: String,
    headers: HeaderList,
    /// Exact body bytes, base64.
    body_b64: String,
}

impl WireRequest {
    /// The request for engines that set their own framing headers. Those engines carry the body
    /// as text, so a non-UTF-8 body is decoded lossily.
    pub(crate) fn into_audit(self) -> Result<penta_proxy::active::AuditRequest, String> {
        let body = decode_body_b64(&self.body_b64)?;
        let mut headers = self.headers;
        strip_framing_headers(&mut headers);
        Ok(penta_proxy::active::AuditRequest {
            method: self.method,
            url: self.url,
            headers,
            body: String::from_utf8_lossy(&body).into_owned(),
        })
    }
}

/// Send `requests` (2-32) on separate HTTP/1.1 connections and release their last bytes
/// together. Every exchange lands in History as a Repeater send.
#[tauri::command]
pub(crate) async fn repeater_race(
    state: tauri::State<'_, Arc<DesktopState>>,
    requests: Vec<WireRequest>,
    timeout_ms: Option<u64>,
) -> Result<LastByteRaceReport, String> {
    let policy = state.scope.lock().await.for_operator();
    let routing = proxy_cmds::current_routing(&state)?;
    let pacer = state.pacer.lock().await.clone();
    let mut prepared = Vec::with_capacity(requests.len());
    for req in requests {
        if let Some(host) = pacer_host(&req.url) {
            pacer.acquire(&host).await;
        }
        let body = decode_body_b64(&req.body_b64)?;
        let mut headers = req.headers;
        strip_framing_headers(&mut headers);
        prepared.push(ReplayRequest {
            method: req.method,
            url: req.url,
            headers,
            body,
        });
    }
    run_last_byte_race(
        &prepared,
        &policy,
        &state.store,
        Some(&state.blobs),
        Some(&state.bus),
        Some(&routing),
        Duration::from_millis(timeout_ms.unwrap_or(15_000).clamp(1_000, 60_000)),
    )
    .await
    .map_err(|e| e.to_string())
}

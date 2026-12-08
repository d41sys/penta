//! Repeater send/cancel commands: one manual request per tab, optional redirect following,
//! and cancellation of the in-flight send by a caller-chosen request id.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, LazyLock, Mutex as StdMutex};

use penta_proxy::ReplayRequest;
use penta_proxy::replay::{
    RedirectChain, RedirectMode, RedirectStop, ReplayOptions, replay_following_redirects,
};
use serde::Serialize;
use serde_json::json;
use tokio::sync::oneshot;

use crate::{DesktopState, run_luau_http_hook};

/// Redirects followed per send when the tab follows redirects.
const REPEATER_MAX_REDIRECTS: usize = 10;

#[derive(Debug, Serialize)]
pub(crate) struct RepeaterHopItem {
    method: String,
    url: String,
    traffic_id: i64,
    status_code: u16,
    headers: BTreeMap<String, String>,
    body_utf8: String,
    /// Response body size in bytes as received (before text decoding).
    body_len: usize,
    duration_ms: u64,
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
                    body_utf8: hop.response.body_utf8,
                    duration_ms: hop.response.duration_ms,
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

#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub(crate) async fn repeater_send(
    state: tauri::State<'_, Arc<DesktopState>>,
    request_id: String,
    method: String,
    url: String,
    headers: BTreeMap<String, String>,
    body_utf8: String,
    redirect_mode: RedirectMode,
) -> Result<RepeaterSendResult, String> {
    let (cancel_tx, cancel_rx) = oneshot::channel();
    IN_FLIGHT
        .lock()
        .map_err(|_| "repeater state poisoned".to_string())?
        .insert(request_id.clone(), cancel_tx);
    let _guard = InFlightGuard(request_id);

    tokio::select! {
        result = send(&state, method, url, headers, body_utf8, redirect_mode) => result,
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
    method: String,
    url: String,
    headers: BTreeMap<String, String>,
    body_utf8: String,
    redirect_mode: RedirectMode,
) -> Result<RepeaterSendResult, String> {
    let policy = state.scope.lock().await.for_operator();
    let pacer = state.pacer.lock().await.clone();
    let host_opt: Option<String> = url
        .split_once("://")
        .map(|(_, rest)| rest.split('/').next().unwrap_or(rest))
        .map(|hp| hp.split(':').next().unwrap_or(hp).to_string())
        .filter(|h| !h.is_empty());
    if let Some(host) = &host_opt {
        pacer.acquire(host).await;
    }

    // Apply any enabled persisted Luau request tamper hooks before replay
    let mut final_method = method;
    let mut final_headers = headers;
    let mut final_body = body_utf8;
    if let Ok(hooks) = state.store.list_luau_hooks() {
        for hook in hooks
            .into_iter()
            .filter(|h| h.enabled && h.phase == "request")
        {
            let payload = json!({
                "method": final_method,
                "url": url,
                "headers": final_headers,
                "body": final_body,
            });
            if let Ok(mutated) = run_luau_http_hook(&hook.script, "on_request", &payload) {
                if let Some(m) = mutated["method"].as_str() {
                    final_method = m.to_string();
                }
                if let Some(b) = mutated["body"].as_str() {
                    final_body = b.to_string();
                }
                if let Some(hobj) = mutated["headers"].as_object() {
                    let mut next_h = BTreeMap::new();
                    for (k, v) in hobj {
                        if let Some(vs) = v.as_str() {
                            next_h.insert(k.clone(), vs.to_string());
                        }
                    }
                    final_headers = next_h;
                }
            }
        }
    }

    // The raw editor may carry stale framing headers; hyper recomputes them from the body.
    final_headers.retain(|name, _| {
        ![
            "content-length",
            "transfer-encoding",
            "connection",
            "proxy-connection",
        ]
        .iter()
        .any(|h| name.eq_ignore_ascii_case(h))
    });
    let req = ReplayRequest {
        method: final_method,
        url,
        headers: final_headers,
        body: final_body.into_bytes(),
    };
    let chain = replay_following_redirects(
        &req,
        &policy,
        &state.store,
        ReplayOptions {
            blobs: Some(&state.blobs),
            bus: Some(&state.bus),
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

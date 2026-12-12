//! Decoder, Comparer and Sequencer commands: byte-preserving decode chains, smart decode,
//! word and byte diffs, and Sequencer live token capture over the scoped, paced replay path.

use penta_core::HeaderList;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex as StdMutex};
use std::time::Duration;

use penta_proxy::replay::{ReplayOptions, replay_with_options};
use penta_proxy::{
    ByteDiffResult, CompiledTokenLocation, DecoderBytes, DecoderPipelineResult, DecoderStep,
    ReplayError, ReplayRequest, SmartDecodeResult, TokenLocation, ToolSource, WordDiffResult,
    compute_byte_diff, compute_word_diff, run_decoder_pipeline, smart_decode,
};
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter};

use crate::DesktopState;

const SEQUENCER_EVENT: &str = "penta://sequencer";
/// Requests one live capture may send.
const MAX_CAPTURE_REQUESTS: usize = 5_000;
/// Longest pause the operator may set between capture requests.
const MAX_CAPTURE_DELAY_MS: u64 = 10_000;
/// Consecutive failed requests after which a capture gives up.
const MAX_CONSECUTIVE_CAPTURE_ERRORS: usize = 5;

#[tauri::command]
pub(crate) fn run_decoder_pipeline_cmd(
    input: DecoderBytes,
    steps: Vec<DecoderStep>,
) -> DecoderPipelineResult {
    run_decoder_pipeline(&input.0, &steps)
}

#[tauri::command]
pub(crate) fn smart_decode_cmd(input: DecoderBytes) -> SmartDecodeResult {
    smart_decode(&input.0)
}

#[tauri::command]
pub(crate) fn compute_word_diff_cmd(
    left: String,
    right: String,
    ignore_whitespace: bool,
) -> WordDiffResult {
    compute_word_diff(&left, &right, ignore_whitespace)
}

#[tauri::command]
pub(crate) fn compute_byte_diff_cmd(left: String, right: String) -> ByteDiffResult {
    compute_byte_diff(left.as_bytes(), right.as_bytes())
}

#[derive(Debug, Deserialize)]
pub(crate) struct SequencerCaptureRequest {
    method: String,
    url: String,
    #[serde(default)]
    headers: HeaderList,
    #[serde(default)]
    body: String,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct SequencerCaptureEvent {
    capture_id: u64,
    sent: usize,
    tokens: usize,
    errors: usize,
    /// Token pulled from the latest response, if it had one.
    token: Option<String>,
    error: Option<String>,
    done: bool,
    stopped: bool,
}

/// Stop flags of running captures, keyed by capture id.
static CAPTURES: LazyLock<StdMutex<HashMap<u64, Arc<AtomicBool>>>> =
    LazyLock::new(Default::default);
static NEXT_CAPTURE_ID: AtomicU64 = AtomicU64::new(1);

/// Replay `request` up to `count` times, pulling one token per response from `location`.
/// Every send goes through the operator scope policy and the egress pacer, and is recorded in
/// History. Progress arrives as `penta://sequencer` events; the last one has `done: true`.
#[tauri::command]
pub(crate) fn start_sequencer_capture_cmd(
    app: AppHandle,
    state: tauri::State<'_, Arc<DesktopState>>,
    request: SequencerCaptureRequest,
    location: TokenLocation,
    count: usize,
    delay_ms: u64,
) -> Result<u64, String> {
    let extractor = CompiledTokenLocation::new(location)?;
    if count == 0 || count > MAX_CAPTURE_REQUESTS {
        return Err(format!(
            "Request count must be between 1 and {MAX_CAPTURE_REQUESTS}."
        ));
    }
    let delay = Duration::from_millis(delay_ms.min(MAX_CAPTURE_DELAY_MS));
    let capture_id = NEXT_CAPTURE_ID.fetch_add(1, Ordering::Relaxed);
    let stop = Arc::new(AtomicBool::new(false));
    CAPTURES
        .lock()
        .map_err(|_| "sequencer state poisoned".to_string())?
        .insert(capture_id, Arc::clone(&stop));
    let state = state.inner().clone();
    tauri::async_runtime::spawn(async move {
        run_capture(
            &app, &state, capture_id, request, &extractor, count, delay, &stop,
        )
        .await;
        if let Ok(mut map) = CAPTURES.lock() {
            map.remove(&capture_id);
        }
    });
    Ok(capture_id)
}

/// Ask a running capture to stop after its in-flight request.
#[tauri::command]
pub(crate) fn stop_sequencer_capture_cmd(capture_id: u64) -> bool {
    CAPTURES
        .lock()
        .ok()
        .and_then(|map| map.get(&capture_id).cloned())
        .is_some_and(|stop| {
            stop.store(true, Ordering::Relaxed);
            true
        })
}

#[allow(clippy::too_many_arguments)]
async fn run_capture(
    app: &AppHandle,
    state: &DesktopState,
    capture_id: u64,
    request: SequencerCaptureRequest,
    extractor: &CompiledTokenLocation,
    count: usize,
    delay: Duration,
    stop: &AtomicBool,
) {
    let mut headers = request.headers;
    // hyper recomputes framing from the body; stale values from the editor would break it.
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
    let req = ReplayRequest {
        method: request.method,
        url: request.url,
        headers,
        body: request.body.into_bytes(),
    };
    let host = pace_host(&req.url);
    let mut event = SequencerCaptureEvent {
        capture_id,
        sent: 0,
        tokens: 0,
        errors: 0,
        token: None,
        error: None,
        done: false,
        stopped: false,
    };
    let mut consecutive_errors = 0;
    while event.sent < count {
        if stop.load(Ordering::Relaxed) {
            event.stopped = true;
            break;
        }
        if event.sent > 0 && !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
        // Re-read scope and pacing each time so changes made during a long capture apply.
        let policy = state.scope.lock().await.for_operator();
        let pacer = state.pacer.lock().await.clone();
        if let Some(host) = &host {
            pacer.acquire(host).await;
        }
        let outcome = replay_with_options(
            &req,
            &policy,
            &state.store,
            ReplayOptions {
                blobs: Some(&state.blobs),
                bus: Some(&state.bus),
                tool_source: ToolSource::Sequencer,
                ..ReplayOptions::default()
            },
        )
        .await;
        event.sent += 1;
        event.token = None;
        event.error = None;
        let mut fatal = false;
        match outcome {
            Ok(resp) => {
                if let Some(host) = &host {
                    pacer.record_status(host, resp.status_code);
                }
                consecutive_errors = 0;
                event.token = extractor.extract(&resp.headers, &resp.body_utf8);
                if event.token.is_some() {
                    event.tokens += 1;
                } else {
                    event.errors += 1;
                    event.error = Some(format!(
                        "Response {} (HTTP {}) had no token at the chosen location.",
                        resp.traffic_id, resp.status_code
                    ));
                }
            }
            Err(err) => {
                consecutive_errors += 1;
                event.errors += 1;
                fatal = matches!(
                    err,
                    ReplayError::InvalidUrl(..) | ReplayError::PolicyDenied(_)
                ) || consecutive_errors >= MAX_CONSECUTIVE_CAPTURE_ERRORS;
                event.error = Some(err.to_string());
            }
        }
        let _ = app.emit(SEQUENCER_EVENT, &event);
        if fatal {
            event.stopped = true;
            break;
        }
    }
    event.done = true;
    event.token = None;
    let _ = app.emit(SEQUENCER_EVENT, &event);
}

fn pace_host(url: &str) -> Option<String> {
    url.split_once("://")
        .map(|(_, rest)| rest.split('/').next().unwrap_or(rest))
        .map(|hp| hp.split(':').next().unwrap_or(hp).to_string())
        .filter(|h| !h.is_empty())
}

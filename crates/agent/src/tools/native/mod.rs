//! The native engines as typed tools. Each file describes one tool (name, schema, effect) and
//! adapts its engine; this module holds the host that lists and calls them and the argument
//! helpers they share.

mod active_scan;
mod browser_session;
mod browser_xss;
mod code_review;
mod cve_lookup;
mod desync;
mod exchange;
mod fingerprint_target;
mod iac_scan;
mod intruder;
mod oast;
mod output;
mod race;
mod sca_scan;
mod secret_scan;
mod shell;
mod tls_grade;
mod web_search;

pub(crate) use output::spill_oversized;

use std::sync::Arc;

use domain::{
    FindingRecord, HeaderList, TrafficRecord, TrafficScheme, compute_finding_fingerprint,
};
use plugins::{ToolCx, ToolDescriptor, ToolError, ToolFuture, ToolHost, preflight};
use proxy::replay::ReplayRequest;
use proxy::{AttackContext, AttackControl};
use serde_json::Value;

/// Longest text a tool hands back to the model.
pub(super) const MAX_RESULT_BYTES: usize = 12 * 1024;
/// Most History items one call takes.
pub(super) const MAX_TRAFFIC_IDS: usize = 25;
/// Most URLs one call takes.
pub(super) const MAX_URLS: usize = 25;

/// One native tool: a descriptor and the adapter that runs its engine.
pub(super) trait NativeEngine: Send + Sync {
    fn descriptor(&self) -> ToolDescriptor;
    fn run<'a>(&'a self, args: &'a Value, cx: &'a ToolCx<'a>) -> ToolFuture<'a>;
}

/// The host of the native tools.
pub struct NativeTools {
    engines: Vec<Box<dyn NativeEngine>>,
}

impl std::fmt::Debug for NativeTools {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NativeTools")
            .field("tools", &self.engines.len())
            .finish()
    }
}

impl Default for NativeTools {
    fn default() -> Self {
        Self::new()
    }
}

impl NativeTools {
    /// The native tools. The OAST catcher these tools share starts on the first
    /// `oast_create_payload` and stops when this host is dropped.
    #[must_use]
    pub fn new() -> Self {
        let oast = Arc::new(oast::CatcherSlot::default());
        Self {
            engines: vec![
                Box::new(active_scan::ActiveScan),
                Box::new(intruder::IntruderAttackTool),
                Box::new(oast::CreatePayload(Arc::clone(&oast))),
                Box::new(oast::PollHits),
                Box::new(race::RaceBurst),
                Box::new(desync::DesyncProbe),
                Box::new(browser_xss::BrowserXssCheck),
                Box::new(code_review::CodeReview),
                Box::new(secret_scan::SecretScan),
                Box::new(tls_grade::TlsGrade),
                Box::new(cve_lookup::CveLookup),
                Box::new(fingerprint_target::FingerprintTarget),
                Box::new(iac_scan::IacScan),
                Box::new(sca_scan::ScaScan),
                Box::new(exchange::ExchangeView),
                Box::new(exchange::ExchangeReplay),
                Box::new(output::ReadOutput),
                Box::new(shell::ShellExec),
                Box::<browser_session::BrowserSession>::default(),
                Box::new(web_search::WebSearch),
            ],
        }
    }
}

impl ToolHost for NativeTools {
    fn descriptors(&self) -> Vec<ToolDescriptor> {
        let mut all: Vec<ToolDescriptor> = self.engines.iter().map(|e| e.descriptor()).collect();
        all.sort_by(|a, b| a.name.cmp(&b.name));
        all
    }

    fn call<'a>(&'a self, name: &'a str, args: &'a Value, cx: &'a ToolCx<'a>) -> ToolFuture<'a> {
        Box::pin(async move {
            let engine = self
                .engines
                .iter()
                .find(|e| e.descriptor().name == name)
                .ok_or_else(|| ToolError::Unknown(name.to_string()))?;
            preflight(&engine.descriptor(), args, cx.policy, cx.approved)?;
            engine.run(args, cx).await
        })
    }
}

pub(super) fn attack_ctx<'a>(cx: &'a ToolCx<'a>) -> AttackContext<'a> {
    AttackContext {
        policy: cx.policy,
        pacer: cx.pacer,
        store: cx.store,
        blobs: cx.blobs,
        bus: cx.bus,
    }
}

/// Run `fut` (an engine run holding `control`); when the call is cancelled, stop the engine
/// and let it return what it has.
pub(super) async fn with_cancel<F: Future>(
    cx: &ToolCx<'_>,
    control: &AttackControl,
    fut: F,
) -> F::Output {
    tokio::pin!(fut);
    tokio::select! {
        out = &mut fut => out,
        () = crate::autonomous::cancellation(cx.cancel) => {
            control.stop();
            fut.await
        }
    }
}

pub(super) fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}

pub(super) fn invalid(message: impl Into<String>) -> ToolError {
    ToolError::InvalidArguments(message.into())
}

pub(super) fn failed(message: impl std::fmt::Display) -> ToolError {
    ToolError::Failed(message.to_string())
}

pub(super) fn str_arg<'v>(args: &'v Value, key: &str) -> Result<&'v str, ToolError> {
    args.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| invalid(format!("'{key}' is required and must be text")))
}

pub(super) fn opt_str_arg<'v>(args: &'v Value, key: &str) -> Result<Option<&'v str>, ToolError> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.as_str())),
        Some(_) => Err(invalid(format!("'{key}' must be text"))),
    }
}

/// An optional integer, clamped to `min..=max`; `default` when absent.
pub(super) fn int_arg(
    args: &Value,
    key: &str,
    default: usize,
    min: usize,
    max: usize,
) -> Result<usize, ToolError> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(default.clamp(min, max)),
        Some(v) => v
            .as_u64()
            .and_then(|n| usize::try_from(n).ok())
            .map(|n| n.clamp(min, max))
            .ok_or_else(|| invalid(format!("'{key}' must be a non-negative integer"))),
    }
}

pub(super) fn bool_arg(args: &Value, key: &str) -> bool {
    args.get(key).and_then(Value::as_bool).unwrap_or(false)
}

pub(super) fn string_list(args: &Value, key: &str, max: usize) -> Result<Vec<String>, ToolError> {
    let items = match args.get(key) {
        None | Some(Value::Null) => return Ok(Vec::new()),
        Some(Value::Array(items)) => items,
        Some(_) => return Err(invalid(format!("'{key}' must be a list of text"))),
    };
    if items.len() > max {
        return Err(invalid(format!("'{key}' takes at most {max} items")));
    }
    items
        .iter()
        .map(|i| {
            i.as_str()
                .map(str::to_string)
                .ok_or_else(|| invalid(format!("'{key}' must hold only text")))
        })
        .collect()
}

pub(super) fn headers_arg(args: &Value, key: &str) -> Result<HeaderList, ToolError> {
    let mut out = HeaderList::new();
    match args.get(key) {
        None | Some(Value::Null) => {}
        Some(Value::Object(map)) => {
            for (name, value) in map {
                let value = value
                    .as_str()
                    .ok_or_else(|| invalid(format!("header '{name}' must be text")))?;
                if name.chars().chain(value.chars()).any(char::is_control) {
                    return Err(invalid(format!(
                        "header '{name}' holds a control character"
                    )));
                }
                out.set(name, value.to_string());
            }
        }
        Some(_) => {
            return Err(invalid(format!(
                "'{key}' must be an object of header values"
            )));
        }
    }
    Ok(out)
}

/// The URL a History item was captured from.
pub(super) fn record_url(record: &TrafficRecord) -> String {
    let scheme = match record.scheme {
        TrafficScheme::Https => "https",
        TrafficScheme::Http => "http",
        TrafficScheme::Unknown if record.host.ends_with(":443") => "https",
        TrafficScheme::Unknown => "http",
    };
    format!("{scheme}://{}{}", record.host, record.path)
}

/// Largest request body unpacked from a stored History item.
const MAX_REPLAY_BODY_BYTES: usize = 8 * 1024 * 1024;

/// The request a History item holds.
pub(super) fn request_of_traffic(cx: &ToolCx<'_>, id: i64) -> Result<ReplayRequest, ToolError> {
    let record = cx
        .store
        .get_traffic_by_id(id)
        .map_err(failed)?
        .ok_or_else(|| invalid(format!("no History item with id {id}")))?;
    let mut headers = HeaderList::from_json(&record.request_headers_json).unwrap_or_default();
    let raw = match (&record.request_blob_hash, cx.blobs) {
        (Some(hash), Some(blobs)) => blobs.get(hash).map_err(|e| {
            failed(format!(
                "the body of History item {id} is missing from the blob store: {e}"
            ))
        })?,
        (Some(_), None) => {
            return Err(failed(format!(
                "History item {id} has a stored body but this workspace has no blob store to read it from"
            )));
        }
        (None, _) => Vec::new(),
    };
    // The body is sent as stored, bytes and all: a compressed one is unpacked (and its
    // `content-encoding` dropped) only when that works, and a binary body is never turned
    // into text.
    let body = match proxy::encoding::decode_http_body(
        headers.get_joined("content-encoding").as_deref(),
        &raw,
        MAX_REPLAY_BODY_BYTES,
    ) {
        Ok(decoded) => {
            headers.remove("content-encoding");
            decoded.bytes
        }
        Err(_) => raw,
    };
    // The engines frame the request themselves.
    for framing in ["host", "content-length", "transfer-encoding", "connection"] {
        headers.remove(framing);
    }
    Ok(ReplayRequest {
        method: record.method.to_ascii_uppercase(),
        url: record_url(&record),
        headers,
        body,
    })
}

/// The requests a call names: History items by `traffic_ids`, and/or `urls` sent with the
/// call's `method`, `headers` and `body`. Every request is checked against the scope here, so
/// a History item that is out of scope is refused like a URL.
pub(super) fn requests_arg(
    cx: &ToolCx<'_>,
    args: &Value,
    risk: policy::ActionRisk,
) -> Result<Vec<ReplayRequest>, ToolError> {
    let mut out = Vec::new();
    let ids = match args.get("traffic_ids") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(items)) if items.len() <= MAX_TRAFFIC_IDS => items
            .iter()
            .map(|i| {
                i.as_i64()
                    .ok_or_else(|| invalid("'traffic_ids' must hold integers"))
            })
            .collect::<Result<Vec<_>, _>>()?,
        Some(_) => {
            return Err(invalid(format!(
                "'traffic_ids' must be a list of at most {MAX_TRAFFIC_IDS} integers"
            )));
        }
    };
    for id in ids {
        out.push(request_of_traffic(cx, id)?);
    }
    let urls = string_list(args, "urls", MAX_URLS)?;
    if !urls.is_empty() {
        let method = opt_str_arg(args, "method")?
            .unwrap_or("GET")
            .to_ascii_uppercase();
        let headers = headers_arg(args, "headers")?;
        let body = opt_str_arg(args, "body")?
            .unwrap_or_default()
            .as_bytes()
            .to_vec();
        for url in urls {
            out.push(ReplayRequest {
                method: method.clone(),
                url,
                headers: headers.clone(),
                body: body.clone(),
            });
        }
    }
    if out.is_empty() {
        return Err(invalid("give 'traffic_ids' or 'urls'"));
    }
    for req in &out {
        require_in_scope(cx, &req.url, risk)?;
    }
    Ok(out)
}

/// The one request a call names (a History item or a URL).
pub(super) fn request_arg(
    cx: &ToolCx<'_>,
    args: &Value,
    risk: policy::ActionRisk,
) -> Result<ReplayRequest, ToolError> {
    let mut requests = requests_arg(cx, args, risk)?;
    if requests.len() != 1 {
        return Err(invalid("name exactly one request"));
    }
    Ok(requests.remove(0))
}

pub(super) fn require_in_scope(
    cx: &ToolCx<'_>,
    url: &str,
    risk: policy::ActionRisk,
) -> Result<(), ToolError> {
    match cx.policy.evaluate_url(url, risk) {
        policy::PolicyDecision::Allow => Ok(()),
        policy::PolicyDecision::RequireApproval { .. } if cx.approved => Ok(()),
        policy::PolicyDecision::RequireApproval { reason } => {
            Err(ToolError::ApprovalRequired(reason))
        }
        policy::PolicyDecision::Deny { reason } => Err(ToolError::PolicyDenied(reason)),
    }
}

/// Keep `text` within [`MAX_RESULT_BYTES`], on a character boundary.
pub(super) fn clip(mut text: String) -> String {
    if text.len() > MAX_RESULT_BYTES {
        let mut end = MAX_RESULT_BYTES;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        text.truncate(end);
        text.push_str("\n[output cut]");
    }
    text
}

/// A finding a tool found but did not prove: it is stored as a candidate.
pub(super) struct Candidate<'a> {
    pub vuln_class: &'a str,
    pub asset: &'a str,
    /// Where on the asset (path, `file:line`, port); with class and asset it identifies the
    /// finding, so a second run updates the first.
    pub place: &'a str,
    pub title: String,
    pub severity: &'a str,
    pub summary: String,
    pub traffic_id: Option<i64>,
}

/// Store a candidate finding, deduplicated by class, asset and place. Returns the id it was
/// stored under, or `None` when the store refused it.
pub(super) fn save_candidate(cx: &ToolCx<'_>, c: Candidate<'_>) -> Option<String> {
    let fingerprint = compute_finding_fingerprint(c.vuln_class, c.asset, c.place);
    let record = FindingRecord {
        id: format!("tool-{}", fingerprint.chars().take(16).collect::<String>()),
        title: c.title,
        severity: c.severity.to_string(),
        vuln_class: c.vuln_class.to_string(),
        status: "candidate".to_string(),
        asset_id: Some(c.asset.to_string()),
        traffic_id: c.traffic_id,
        summary: c.summary,
        poc_script: None,
        created_at_ms: now_ms(),
    };
    cx.store
        .upsert_finding_dedup_with_fingerprint(&record, &fingerprint)
        .ok()
        .map(|(id, _)| id)
}

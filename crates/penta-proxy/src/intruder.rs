//! Scope-gated, egress-paced Parameterized Batch Replay / Intruder engine
//! (Burp Intruder / Caido Automate parity for authorized testing).
//!
//! Enforces `ScopePolicy`, `PinnedResolver`, and `EgressPacer` (with 429/503 backoff) on
//! every generated request and flags anomalous responses by status or body-length delta.

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use futures_util::StreamExt as _;
use hyper::header::{HeaderName, HeaderValue};
use penta_core::{BlobStore, EventBus, HeaderList, WorkspaceStore};
use penta_policy::{ActionRisk, EgressPacer, PolicyDecision, ScopePolicy};
use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::Notify;
use url::Url;

use crate::payloads::{
    PayloadSet, PayloadSource, RecursiveGrepRule, build_payload_lists, build_payloads,
    process_payload, uses_base,
};
use crate::replay::{ReplayOptions, ReplayRequest, ReplayResponse, replay_with_options};
use crate::suite::ToolSource;

/// Hard ceiling on requests one attack may generate.
pub const MAX_INTRUDER_REQUESTS: usize = 10_000;
/// Hard ceiling on parallel in-flight requests for one attack.
pub const MAX_INTRUDER_CONCURRENCY: usize = 32;
const MAX_EXTRACT_CHARS: usize = 200;
const MAX_THROTTLE_DELAY_MS: u64 = 10_000;

const MAX_AUTO_MARK_BYTES: usize = 64 * 1024;
const MAX_AUTO_MARK_FIELDS: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IntruderMode {
    Sniper,
    BatteringRam,
    Pitchfork,
    ClusterBomb,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExpandedIntruderRequest {
    pub payloads: Vec<String>,
    pub method: String,
    pub url: String,
    pub headers: HeaderList,
    pub body: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntruderConfig {
    pub method: String,
    pub url_template: String,
    #[serde(default)]
    pub headers: HeaderList,
    #[serde(default)]
    pub body_template: String,
    pub mode: IntruderMode,
    /// One payload list per marker position. Sniper uses list 0 across each marker in turn, or
    /// list `i` at marker `i` when there are several markers and one list for each.
    #[serde(default)]
    pub payload_lists: Vec<Vec<String>>,
    #[serde(default = "default_max_requests")]
    pub max_requests: usize,
}

fn default_max_requests() -> usize {
    50
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntruderRow {
    /// 1-based request number; 0 is the unmodified baseline request.
    pub index: usize,
    pub payloads: Vec<String>,
    pub url: String,
    pub status_code: Option<u16>,
    pub response_bytes: usize,
    pub duration_ms: u64,
    pub traffic_id: Option<i64>,
    pub anomaly: bool,
    pub error: Option<String>,
    /// One flag per grep match term, in configuration order.
    #[serde(default)]
    pub matches: Vec<bool>,
    /// One value per grep extract rule, in configuration order (empty when absent).
    #[serde(default)]
    pub extracts: Vec<String>,
    /// Whether any of this row's payloads appear in the response.
    #[serde(default)]
    pub reflected: bool,
}

impl IntruderRow {
    fn failed(index: usize, payloads: Vec<String>, url: String, reason: String) -> Self {
        Self {
            index,
            payloads,
            url,
            status_code: None,
            response_bytes: 0,
            duration_ms: 0,
            traffic_id: None,
            anomaly: true,
            error: Some(reason),
            matches: Vec::new(),
            extracts: Vec::new(),
            reflected: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntruderRunResult {
    pub total_sent: usize,
    pub baseline_status: Option<u16>,
    pub baseline_bytes: usize,
    pub rows: Vec<IntruderRow>,
    /// The operator stopped the attack before every request was sent.
    #[serde(default)]
    pub stopped: bool,
}

/// Response checks applied to every attack result.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrepSettings {
    /// Terms flagged per row (one result column each).
    #[serde(default)]
    pub match_terms: Vec<String>,
    #[serde(default)]
    pub match_regex: bool,
    #[serde(default)]
    pub case_sensitive: bool,
    /// Search response headers as well as the body.
    #[serde(default)]
    pub include_headers: bool,
    /// Pause the attack when a row matches any term.
    #[serde(default)]
    pub pause_on_match: bool,
    #[serde(default)]
    pub extract: Vec<ExtractRule>,
    /// Flag rows whose payload is reflected in the response.
    #[serde(default)]
    pub flag_reflected: bool,
}

/// Regex whose first capture group (or whole match) becomes a result column.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtractRule {
    pub name: String,
    pub pattern: String,
}

/// Per-attack pacing, layered on top of the workspace egress pacer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourcePool {
    #[serde(default = "one_worker")]
    pub concurrency: usize,
    /// Fixed wait before each request.
    #[serde(default)]
    pub delay_ms: u64,
    /// Extra random wait in `0..=jitter_ms` before each request.
    #[serde(default)]
    pub jitter_ms: u64,
    /// Network-error retries per request.
    #[serde(default)]
    pub retries: u8,
    /// Statuses that double the wait between requests (up to 10 s) until they stop.
    #[serde(default)]
    pub throttle_statuses: Vec<u16>,
}

fn one_worker() -> usize {
    1
}

impl Default for ResourcePool {
    fn default() -> Self {
        Self {
            concurrency: 1,
            delay_ms: 0,
            jitter_ms: 0,
            retries: 0,
            throttle_statuses: Vec::new(),
        }
    }
}

/// A full Intruder attack: request template plus generated payload sets, checks and pacing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntruderAttack {
    #[serde(flatten)]
    pub request: IntruderConfig,
    /// One set per position (Sniper and Battering ram use set 0). Replaces `payload_lists`
    /// when non-empty.
    #[serde(default)]
    pub payload_sets: Vec<PayloadSet>,
    #[serde(default)]
    pub grep: GrepSettings,
    #[serde(default)]
    pub pool: ResourcePool,
    /// Send the request with every position at its default value first, as row 0.
    #[serde(default)]
    pub send_baseline: bool,
}

/// What an attack will do, computed without sending anything.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntruderPreview {
    /// Default value of each position, in payload-set order.
    pub positions: Vec<String>,
    pub payload_counts: Vec<usize>,
    pub planned_requests: usize,
    pub error: Option<String>,
}

/// Shared run state the operator uses to pause, resume or stop an attack.
#[derive(Debug, Default)]
pub struct AttackControl {
    paused: AtomicBool,
    stopped: AtomicBool,
    wake: Notify,
}

impl AttackControl {
    pub fn pause(&self) {
        self.paused.store(true, Ordering::SeqCst);
    }

    pub fn resume(&self) {
        self.paused.store(false, Ordering::SeqCst);
        self.wake.notify_waiters();
    }

    pub fn stop(&self) {
        self.stopped.store(true, Ordering::SeqCst);
        self.wake.notify_waiters();
    }

    #[must_use]
    pub fn is_paused(&self) -> bool {
        self.paused.load(Ordering::SeqCst)
    }

    #[must_use]
    pub fn is_stopped(&self) -> bool {
        self.stopped.load(Ordering::SeqCst)
    }

    /// Wait while paused; `false` once stopped.
    pub(crate) async fn proceed(&self) -> bool {
        loop {
            let woken = self.wake.notified();
            tokio::pin!(woken);
            woken.as_mut().enable();
            if self.is_stopped() {
                return false;
            }
            if !self.is_paused() {
                return true;
            }
            woken.await;
        }
    }
}

/// Workspace services an attack sends through.
#[derive(Clone, Copy)]
pub struct AttackContext<'a> {
    pub policy: &'a ScopePolicy,
    pub pacer: &'a EgressPacer,
    pub store: &'a WorkspaceStore,
    pub blobs: Option<&'a BlobStore>,
    pub bus: Option<&'a EventBus>,
}

impl std::fmt::Debug for AttackContext<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AttackContext").finish_non_exhaustive()
    }
}

/// Built-in benign diagnostic payload presets for authorized route/parameter testing.
#[must_use]
pub fn builtin_intruder_presets() -> BTreeMap<String, Vec<String>> {
    let mut map = BTreeMap::new();
    map.insert(
        "numeric_1_20".to_string(),
        (1..=20).map(|n| n.to_string()).collect(),
    );
    map.insert(
        "http_methods".to_string(),
        vec!["GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"]
            .into_iter()
            .map(ToString::to_string)
            .collect(),
    );
    map.insert(
        "common_api_paths".to_string(),
        vec![
            "health",
            "status",
            "metrics",
            "version",
            "openapi.json",
            "swagger.json",
            "graphql",
            "robots.txt",
            "api/v1",
            "api/v2",
        ]
        .into_iter()
        .map(ToString::to_string)
        .collect(),
    );
    map.insert(
        "content_types".to_string(),
        vec![
            "application/json",
            "application/x-www-form-urlencoded",
            "application/xml",
            "text/plain",
        ]
        .into_iter()
        .map(ToString::to_string)
        .collect(),
    );
    map
}

#[derive(Debug, Clone)]
struct MarkerSpan {
    start: usize,
    end: usize,
    default_val: String,
    global_idx: usize,
}

#[derive(Debug)]
struct CompiledTemplates {
    method_markers: Vec<MarkerSpan>,
    url_markers: Vec<MarkerSpan>,
    header_templates: Vec<(String, Vec<MarkerSpan>, String, Vec<MarkerSpan>)>,
    body_markers: Vec<MarkerSpan>,
    total_markers: usize,
}

impl CompiledTemplates {
    fn compile(cfg: &IntruderConfig) -> Self {
        let mut next_idx = 0usize;
        let method_markers = find_markers(&cfg.method, &mut next_idx);
        let url_markers = find_markers(&cfg.url_template, &mut next_idx);
        let mut header_templates = Vec::with_capacity(cfg.headers.len());
        for (k, v) in &cfg.headers {
            let k_markers = find_markers(k, &mut next_idx);
            let v_markers = find_markers(v, &mut next_idx);
            header_templates.push((k.to_string(), k_markers, v.to_string(), v_markers));
        }
        let body_markers = find_markers(&cfg.body_template, &mut next_idx);
        Self {
            method_markers,
            url_markers,
            header_templates,
            body_markers,
            total_markers: next_idx,
        }
    }

    fn render<F>(
        &self,
        cfg: &IntruderConfig,
        payloads: Vec<String>,
        mut pick: F,
    ) -> Result<ExpandedIntruderRequest, String>
    where
        F: FnMut(usize) -> Option<String>,
    {
        let method = render_field(&cfg.method, &self.method_markers, &mut pick);
        let url = render_field(&cfg.url_template, &self.url_markers, &mut pick);
        let mut headers = HeaderList::new();
        for (k, k_markers, v, v_markers) in &self.header_templates {
            let rendered_k = render_field(k, k_markers, &mut pick);
            let rendered_v = render_field(v, v_markers, &mut pick);
            validate_header_pair(&rendered_k, &rendered_v)?;
            headers.push(rendered_k, rendered_v);
        }
        let body = render_field(&cfg.body_template, &self.body_markers, &mut pick);
        validate_method_and_url(&method, &url)?;
        Ok(ExpandedIntruderRequest {
            payloads,
            method,
            url,
            headers,
            body,
        })
    }
}

/// Automatically wrap URL query parameter values and top-level JSON object string/number/bool
/// values with `§...§` Intruder markers.
///
/// Bounded by input size and field count; never panics on malformed JSON or URLs.
#[must_use]
pub fn auto_mark_url_and_json_markers(url: &str, body: &str) -> (String, String) {
    let marked_url = auto_mark_url_query(url);
    let marked_body = auto_mark_json_top_level(body);
    (marked_url, marked_body)
}

fn auto_mark_url_query(url: &str) -> String {
    if url.len() > MAX_AUTO_MARK_BYTES {
        return url.to_string();
    }
    let (before_frag, frag_opt) = match url.split_once('#') {
        Some((before, frag)) => (before, Some(frag)),
        None => (url, None),
    };
    let Some((base, query)) = before_frag.split_once('?') else {
        return url.to_string();
    };
    if query.is_empty() {
        return url.to_string();
    }

    let mut marked_count = 0usize;
    let mut parts = Vec::new();
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if marked_count < MAX_AUTO_MARK_FIELDS && !v.contains('§') {
                parts.push(format!("{k}=§{v}§"));
                marked_count += 1;
            } else {
                parts.push(pair.to_string());
            }
        } else {
            parts.push(pair.to_string());
        }
    }

    let mut out = format!("{base}?{}", parts.join("&"));
    if let Some(frag) = frag_opt {
        out.push('#');
        out.push_str(frag);
    }
    out
}

fn auto_mark_json_top_level(body: &str) -> String {
    if body.trim().is_empty() || body.len() > MAX_AUTO_MARK_BYTES {
        return body.to_string();
    }
    let Ok(Value::Object(map)) = serde_json::from_str::<Value>(body) else {
        return body.to_string();
    };

    let mut out = String::with_capacity(body.len().saturating_add(map.len() * 4));
    out.push('{');
    let mut marked_count = 0usize;

    for (idx, (key, val)) in map.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let Ok(encoded_key) = serde_json::to_string(key) else {
            return body.to_string();
        };
        out.push_str(&encoded_key);
        out.push(':');

        let can_mark = marked_count < MAX_AUTO_MARK_FIELDS;
        match val {
            Value::String(s) if can_mark && !s.contains('§') => {
                let Ok(encoded_str) = serde_json::to_string(s) else {
                    return body.to_string();
                };
                if let Some(inner) = encoded_str
                    .strip_prefix('"')
                    .and_then(|rest| rest.strip_suffix('"'))
                {
                    out.push_str("\"§");
                    out.push_str(inner);
                    out.push_str("§\"");
                    marked_count += 1;
                } else {
                    out.push_str(&encoded_str);
                }
            }
            Value::Number(n) if can_mark => {
                out.push('§');
                out.push_str(&n.to_string());
                out.push('§');
                marked_count += 1;
            }
            Value::Bool(b) if can_mark => {
                out.push('§');
                out.push_str(if *b { "true" } else { "false" });
                out.push('§');
                marked_count += 1;
            }
            other => {
                let Ok(encoded_other) = serde_json::to_string(other) else {
                    return body.to_string();
                };
                out.push_str(&encoded_other);
            }
        }
    }

    out.push('}');
    out
}

/// Expand `§default§` markers across HTTP method, URL, headers, and body using the configured
/// `IntruderMode` (`Sniper`, `BatteringRam`, `Pitchfork`, `ClusterBomb`).
///
/// Fails closed if `ClusterBomb` cartesian product exceeds `max_requests` / `MAX_INTRUDER_REQUESTS`
/// or if any expanded HTTP method, URL, or header contains forbidden control characters (`\r`, `\n`, `\0`)
/// or invalid HTTP header syntax.
pub fn try_expand_intruder_requests(
    cfg: &IntruderConfig,
) -> Result<Vec<ExpandedIntruderRequest>, String> {
    let compiled = CompiledTemplates::compile(cfg);
    let cap = cfg.max_requests.clamp(1, MAX_INTRUDER_REQUESTS);

    if compiled.total_markers == 0 {
        validate_method_and_url(&cfg.method, &cfg.url_template)?;
        for (k, v) in &cfg.headers {
            validate_header_pair(k, v)?;
        }
        return Ok(vec![ExpandedIntruderRequest {
            payloads: vec!["(no markers)".to_string()],
            method: cfg.method.clone(),
            url: cfg.url_template.clone(),
            headers: cfg.headers.clone(),
            body: cfg.body_template.clone(),
        }]);
    }

    let mut generated = Vec::new();
    match cfg.mode {
        IntruderMode::Sniper => {
            let Some(first) = cfg.payload_lists.first() else {
                return Ok(generated);
            };
            let per_position =
                compiled.total_markers > 1 && cfg.payload_lists.len() == compiled.total_markers;
            for pos_idx in 0..compiled.total_markers {
                let list = if per_position {
                    &cfg.payload_lists[pos_idx]
                } else {
                    first
                };
                for payload in list {
                    if generated.len() >= cap {
                        return Ok(generated);
                    }
                    let item = compiled.render(cfg, vec![payload.clone()], |i| {
                        if i == pos_idx {
                            Some(payload.clone())
                        } else {
                            None
                        }
                    })?;
                    generated.push(item);
                }
            }
        }
        IntruderMode::BatteringRam => {
            let Some(list) = cfg.payload_lists.first() else {
                return Ok(generated);
            };
            for payload in list.iter().take(cap) {
                let item =
                    compiled.render(cfg, vec![payload.clone()], |_| Some(payload.clone()))?;
                generated.push(item);
            }
        }
        IntruderMode::Pitchfork => {
            let min_len = (0..compiled.total_markers)
                .map(|i| cfg.payload_lists.get(i).map_or(0, Vec::len))
                .min()
                .unwrap_or(0);
            for row_idx in 0..min_len.min(cap) {
                let row_vals: Vec<String> = (0..compiled.total_markers)
                    .map(|i| {
                        cfg.payload_lists
                            .get(i)
                            .and_then(|l| l.get(row_idx))
                            .cloned()
                            .unwrap_or_default()
                    })
                    .collect();
                let item = compiled.render(cfg, row_vals.clone(), |i| row_vals.get(i).cloned())?;
                generated.push(item);
            }
        }
        IntruderMode::ClusterBomb => {
            let mut total: usize = 1;
            let mut lengths = Vec::with_capacity(compiled.total_markers);
            for i in 0..compiled.total_markers {
                let len = cfg.payload_lists.get(i).map_or(0, Vec::len);
                if len == 0 {
                    return Ok(Vec::new());
                }
                match total.checked_mul(len) {
                    Some(next) if next <= cap => {
                        total = next;
                        lengths.push(len);
                    }
                    _ => {
                        return Err(format!(
                            "cluster_bomb combinatorial product exceeds max_requests cap ({cap}; hard limit {MAX_INTRUDER_REQUESTS})"
                        ));
                    }
                }
            }

            generated.reserve(total);
            let mut indices = vec![0usize; compiled.total_markers];
            for _ in 0..total {
                let row_vals: Vec<String> = (0..compiled.total_markers)
                    .map(|i| {
                        cfg.payload_lists
                            .get(i)
                            .and_then(|l| l.get(indices[i]))
                            .cloned()
                            .unwrap_or_default()
                    })
                    .collect();
                let item = compiled.render(cfg, row_vals.clone(), |i| row_vals.get(i).cloned())?;
                generated.push(item);

                // Increment odometer from rightmost marker position
                for pos in (0..compiled.total_markers).rev() {
                    indices[pos] += 1;
                    if indices[pos] < lengths[pos] {
                        break;
                    }
                    indices[pos] = 0;
                }
            }
        }
    }
    Ok(generated)
}

/// Parse `§default§` markers and generate `(payload_values, rendered_url, rendered_body)` tuples.
///
/// Returns an empty list (fail-closed) when `try_expand_intruder_requests` rejects the batch
/// (e.g., `ClusterBomb` exceeding the combinatorial cap or forbidden header characters).
#[must_use]
pub fn expand_intruder_requests(cfg: &IntruderConfig) -> Vec<(Vec<String>, String, String)> {
    match try_expand_intruder_requests(cfg) {
        Ok(items) => items
            .into_iter()
            .map(|item| (item.payloads, item.url, item.body))
            .collect(),
        Err(_) => Vec::new(),
    }
}

fn find_markers(text: &str, next_idx: &mut usize) -> Vec<MarkerSpan> {
    let mut markers = Vec::new();
    let mut cursor = 0;
    while let Some(start_rel) = text[cursor..].find('§') {
        let start = cursor + start_rel;
        let after_start = start + '§'.len_utf8();
        let Some(end_rel) = text[after_start..].find('§') else {
            break;
        };
        let end = after_start + end_rel;
        let default_val = text[after_start..end].to_string();
        let global_idx = *next_idx;
        *next_idx += 1;
        markers.push(MarkerSpan {
            start,
            end: end + '§'.len_utf8(),
            default_val,
            global_idx,
        });
        cursor = end + '§'.len_utf8();
    }
    markers
}

fn render_field<F>(text: &str, markers: &[MarkerSpan], pick: &mut F) -> String
where
    F: FnMut(usize) -> Option<String>,
{
    if markers.is_empty() {
        return text.to_string();
    }
    let mut out = String::with_capacity(text.len());
    let mut last = 0;
    for span in markers {
        out.push_str(&text[last..span.start]);
        match pick(span.global_idx) {
            Some(replacement) => out.push_str(&replacement),
            None => out.push_str(&span.default_val),
        }
        last = span.end;
    }
    out.push_str(&text[last..]);
    out
}

fn is_valid_http_token(token: &str) -> bool {
    !token.is_empty()
        && token.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

fn validate_method_and_url(method: &str, url: &str) -> Result<(), String> {
    if method.len() > 32 || !is_valid_http_token(method) {
        return Err(format!(
            "invalid expanded HTTP method '{method}' (must be non-empty RFC 9110 token without control chars)"
        ));
    }
    if url.bytes().any(|b| matches!(b, b'\r' | b'\n' | b'\0')) {
        return Err(
            "invalid expanded URL: contains forbidden control character (CR/LF/NUL)".to_string(),
        );
    }
    Ok(())
}

fn validate_header_pair(name: &str, value: &str) -> Result<(), String> {
    if name.bytes().any(|b| matches!(b, b'\r' | b'\n' | b'\0'))
        || !is_valid_http_token(name)
        || HeaderName::from_bytes(name.as_bytes()).is_err()
    {
        return Err(format!(
            "invalid expanded HTTP header name '{name}': contains forbidden or non-token characters"
        ));
    }
    if value.bytes().any(|b| matches!(b, b'\r' | b'\n' | b'\0'))
        || HeaderValue::from_str(value).is_err()
    {
        return Err(format!(
            "invalid expanded HTTP header value for '{name}': contains forbidden CR/LF/NUL or invalid header characters"
        ));
    }
    Ok(())
}

/// Execute an authorized, scope-gated, egress-paced Intruder batch with default pacing and no
/// response checks.
pub async fn run_intruder_batch(
    cfg: &IntruderConfig,
    policy: &ScopePolicy,
    pacer: &EgressPacer,
    store: &WorkspaceStore,
    blobs: Option<&BlobStore>,
    bus: Option<&EventBus>,
) -> IntruderRunResult {
    let attack = IntruderAttack {
        request: cfg.clone(),
        payload_sets: Vec::new(),
        grep: GrepSettings::default(),
        pool: ResourcePool::default(),
        send_baseline: false,
    };
    let ctx = AttackContext {
        policy,
        pacer,
        store,
        blobs,
        bus,
    };
    run_intruder_attack(&attack, ctx, &AttackControl::default(), |_| {}).await
}

impl CompiledTemplates {
    /// Default value of every marker, in position order.
    fn defaults(&self) -> Vec<String> {
        let mut spans: Vec<&MarkerSpan> = self
            .method_markers
            .iter()
            .chain(&self.url_markers)
            .chain(
                self.header_templates
                    .iter()
                    .flat_map(|(_, k, _, v)| k.iter().chain(v)),
            )
            .chain(&self.body_markers)
            .collect();
        spans.sort_by_key(|span| span.global_idx);
        spans
            .into_iter()
            .map(|span| span.default_val.clone())
            .collect()
    }
}

/// The request template with `payload_lists` generated from the attack's payload sets. Set `k`
/// gets the default value of position `k` as its base value; in a Sniper attack over several
/// positions whose set uses the base value, set 0 is built once per position, with that
/// position's own base value.
fn resolve_payload_lists(attack: &IntruderAttack) -> Result<IntruderConfig, String> {
    let mut cfg = attack.request.clone();
    if !attack.payload_sets.is_empty() {
        let limit = cfg.max_requests.clamp(1, MAX_INTRUDER_REQUESTS);
        let bases = CompiledTemplates::compile(&cfg).defaults();
        cfg.payload_lists = match attack.payload_sets.first() {
            Some(set) if cfg.mode == IntruderMode::Sniper && bases.len() > 1 && uses_base(set) => {
                bases
                    .iter()
                    .map(|base| build_payloads(set, Some(base), limit))
                    .collect::<Result<_, _>>()
            }
            _ => build_payload_lists(&attack.payload_sets, &bases, limit),
        }
        .map_err(|e| e.to_string())?;
    }
    Ok(cfg)
}

/// The attack's recursive-grep set, if it has one: its index and compiled rule. Its payloads
/// come from the responses, so it runs one request at a time, in a Sniper attack with one
/// position, a Battering ram or a Pitchfork (where the other sets move on one payload a
/// request) as the only recursive-grep set.
fn recursive_chain(attack: &IntruderAttack) -> Result<Option<(usize, RecursiveGrepRule)>, String> {
    let mut chains = attack
        .payload_sets
        .iter()
        .enumerate()
        .filter_map(|(k, set)| match &set.source {
            PayloadSource::RecursiveGrep(rule) => Some((k, rule)),
            _ => None,
        });
    let Some((k, rule)) = chains.next() else {
        return Ok(None);
    };
    if chains.next().is_some() {
        return Err("only one payload set can use recursive grep".into());
    }
    let positions = CompiledTemplates::compile(&attack.request).total_markers;
    match attack.request.mode {
        IntruderMode::ClusterBomb => {
            return Err(
                "recursive grep works in Sniper, Battering ram and Pitchfork attacks".into(),
            );
        }
        IntruderMode::Sniper if positions > 1 => {
            return Err(
                "recursive grep in a Sniper attack needs exactly one position; use Battering ram to fill several"
                    .into(),
            );
        }
        _ => {}
    }
    rule.compile()
        .map(|compiled| Some((k, compiled)))
        .map_err(|e| e.to_string())
}

/// How many requests a recursive-grep attack can send at most.
fn chain_cap(cfg: &IntruderConfig, chain: usize) -> usize {
    let cap = cfg.max_requests.clamp(1, MAX_INTRUDER_REQUESTS);
    cfg.payload_lists
        .iter()
        .enumerate()
        .filter(|(j, _)| *j != chain)
        .map(|(_, list)| list.len())
        .fold(cap, usize::min)
}

/// Positions, payload counts and the number of requests an attack would send.
#[must_use]
pub fn preview_intruder_attack(attack: &IntruderAttack) -> IntruderPreview {
    let positions = CompiledTemplates::compile(&attack.request).defaults();
    let cfg = match resolve_payload_lists(attack) {
        Ok(cfg) => cfg,
        Err(reason) => {
            return IntruderPreview {
                positions,
                payload_counts: Vec::new(),
                planned_requests: 0,
                error: Some(reason),
            };
        }
    };
    let payload_counts = cfg.payload_lists.iter().map(Vec::len).collect();
    let (planned_requests, error) =
        match (recursive_chain(attack), try_expand_intruder_requests(&cfg)) {
            (Err(reason), _) | (_, Err(reason)) => (0, Some(reason)),
            (Ok(Some((k, _))), Ok(_)) => (chain_cap(&cfg, k), None),
            (Ok(None), Ok(items)) => (items.len(), None),
        };
    IntruderPreview {
        positions,
        payload_counts,
        planned_requests,
        error,
    }
}

struct CompiledGrep {
    terms: Vec<Regex>,
    extract: Vec<Regex>,
    include_headers: bool,
    flag_reflected: bool,
}

impl CompiledGrep {
    fn compile(settings: &GrepSettings) -> Result<Self, String> {
        let build = |pattern: &str, case_insensitive: bool| {
            RegexBuilder::new(pattern)
                .case_insensitive(case_insensitive)
                .size_limit(64 * 1024)
                .build()
                .map_err(|e| format!("bad grep pattern `{pattern}`: {e}"))
        };
        let terms = settings
            .match_terms
            .iter()
            .map(|term| {
                let pattern = if settings.match_regex {
                    term.clone()
                } else {
                    regex::escape(term)
                };
                build(&pattern, !settings.case_sensitive)
            })
            .collect::<Result<_, _>>()?;
        let extract = settings
            .extract
            .iter()
            .map(|rule| build(&rule.pattern, false))
            .collect::<Result<_, _>>()?;
        Ok(Self {
            terms,
            extract,
            include_headers: settings.include_headers,
            flag_reflected: settings.flag_reflected,
        })
    }

    fn inspect(
        &self,
        resp: &ReplayResponse,
        payloads: &[String],
    ) -> (Vec<bool>, Vec<String>, bool) {
        let headers: String = if self.include_headers {
            resp.headers
                .iter()
                .map(|(k, v)| format!("{k}: {v}\n"))
                .collect()
        } else {
            String::new()
        };
        let haystacks = [headers.as_str(), resp.body_utf8.as_str()];
        let matches = self
            .terms
            .iter()
            .map(|re| haystacks.iter().any(|h| re.is_match(h)))
            .collect();
        let extracts = self
            .extract
            .iter()
            .map(|re| {
                haystacks
                    .iter()
                    .find_map(|h| re.captures(h))
                    .and_then(|caps| caps.get(1).or_else(|| caps.get(0)))
                    .map(|m| m.as_str().chars().take(MAX_EXTRACT_CHARS).collect())
                    .unwrap_or_default()
            })
            .collect();
        let reflected = self.flag_reflected
            && payloads.iter().filter(|p| !p.is_empty()).any(|p| {
                let decoded = url::form_urlencoded::parse(format!("v={p}").as_bytes())
                    .next()
                    .map(|(_, v)| v.into_owned())
                    .unwrap_or_default();
                resp.body_utf8.contains(p.as_str())
                    || (!decoded.is_empty() && resp.body_utf8.contains(&decoded))
            });
        (matches, extracts, reflected)
    }
}

struct AttackShared<'a> {
    ctx: AttackContext<'a>,
    pool: &'a ResourcePool,
    grep: CompiledGrep,
    baseline: Mutex<Option<(u16, usize)>>,
    throttle_ms: AtomicU64,
    sent: AtomicUsize,
}

fn jitter_ms(max: u64) -> u64 {
    if max == 0 {
        return 0;
    }
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .subsec_nanos();
    u64::from(nanos) % (max + 1)
}

async fn send_one(
    shared: &AttackShared<'_>,
    index: usize,
    item: ExpandedIntruderRequest,
) -> IntruderRow {
    send_one_keeping(shared, index, item).await.0
}

/// [`send_one`], also handing back the response.
async fn send_one_keeping(
    shared: &AttackShared<'_>,
    index: usize,
    item: ExpandedIntruderRequest,
) -> (IntruderRow, Option<ReplayResponse>) {
    let ExpandedIntruderRequest {
        payloads,
        method,
        url,
        headers,
        body,
    } = item;
    let ctx = shared.ctx;
    if let PolicyDecision::Deny { reason } | PolicyDecision::RequireApproval { reason } =
        ctx.policy.evaluate_url(&url, ActionRisk::Active)
    {
        return (IntruderRow::failed(index, payloads, url, reason), None);
    }
    let wait = shared.pool.delay_ms
        + jitter_ms(shared.pool.jitter_ms)
        + shared.throttle_ms.load(Ordering::Relaxed);
    if wait > 0 {
        tokio::time::sleep(Duration::from_millis(wait)).await;
    }
    let host = Url::parse(&url)
        .ok()
        .and_then(|u| u.host_str().map(ToString::to_string))
        .unwrap_or_default();
    if !host.is_empty() {
        ctx.pacer.acquire(&host).await;
    }
    shared.sent.fetch_add(1, Ordering::Relaxed);
    let req = ReplayRequest {
        method,
        url: url.clone(),
        headers,
        body: body.into_bytes(),
    };
    let mut attempt = 0u8;
    let outcome = loop {
        let options = ReplayOptions {
            blobs: ctx.blobs,
            bus: ctx.bus,
            tool_source: ToolSource::Intruder,
            ..ReplayOptions::default()
        };
        match replay_with_options(&req, ctx.policy, ctx.store, options).await {
            Ok(resp) => break Ok(resp),
            Err(_) if attempt < shared.pool.retries => {
                attempt += 1;
                tokio::time::sleep(Duration::from_millis(250 * u64::from(attempt))).await;
            }
            Err(err) => break Err(err.to_string()),
        }
    };
    let resp = match outcome {
        Ok(resp) => resp,
        Err(reason) => return (IntruderRow::failed(index, payloads, url, reason), None),
    };
    if !host.is_empty() {
        ctx.pacer.record_status(&host, resp.status_code);
    }
    let throttled = shared.pool.throttle_statuses.contains(&resp.status_code);
    let current = shared.throttle_ms.load(Ordering::Relaxed);
    let next = if throttled {
        (current * 2).clamp(500, MAX_THROTTLE_DELAY_MS)
    } else {
        current / 2
    };
    shared.throttle_ms.store(next, Ordering::Relaxed);

    let len = resp.body.len();
    let (baseline_status, baseline_bytes) = *shared
        .baseline
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get_or_insert((resp.status_code, len));
    let threshold = (baseline_bytes / 6).max(32);
    let anomaly = baseline_status != resp.status_code || len.abs_diff(baseline_bytes) > threshold;
    let (matches, extracts, reflected) = shared.grep.inspect(&resp, &payloads);
    let row = IntruderRow {
        index,
        payloads,
        url,
        status_code: Some(resp.status_code),
        response_bytes: len,
        duration_ms: resp.duration_ms,
        traffic_id: Some(resp.traffic_id),
        anomaly,
        error: None,
        matches,
        extracts,
        reflected,
    };
    (row, Some(resp))
}

/// Run an authorized attack: every request is scope-checked, paced by the workspace egress
/// pacer plus the attack's resource pool, and recorded as Intruder traffic. `on_row` sees each
/// row as it completes (out of order when `pool.concurrency > 1`); the result is sorted.
pub async fn run_intruder_attack<F>(
    attack: &IntruderAttack,
    ctx: AttackContext<'_>,
    control: &AttackControl,
    mut on_row: F,
) -> IntruderRunResult
where
    F: FnMut(&IntruderRow),
{
    let failed_run = |rows: Vec<IntruderRow>| IntruderRunResult {
        total_sent: 0,
        baseline_status: None,
        baseline_bytes: 0,
        rows,
        stopped: false,
    };
    let prepared = resolve_payload_lists(attack).and_then(|cfg| {
        let items = try_expand_intruder_requests(&cfg)?;
        let grep = CompiledGrep::compile(&attack.grep)?;
        let chain = recursive_chain(attack)?;
        Ok((cfg, items, grep, chain))
    });
    let (cfg, items, grep, chain) = match prepared {
        Ok(prepared) => prepared,
        Err(reason) => {
            let row =
                IntruderRow::failed(1, Vec::new(), attack.request.url_template.clone(), reason);
            on_row(&row);
            return failed_run(vec![row]);
        }
    };

    // Parameterized batch fuzzing/enumeration is always at least Active (even for GET),
    // so fail closed up front when passive_only_lock is enabled.
    if let PolicyDecision::Deny { reason } | PolicyDecision::RequireApproval { reason } = ctx
        .policy
        .evaluate_action_risk(ActionRisk::Active, "intruder_batch")
    {
        let rows: Vec<IntruderRow> = items
            .into_iter()
            .enumerate()
            .map(|(idx, item)| {
                IntruderRow::failed(idx + 1, item.payloads, item.url, reason.clone())
            })
            .collect();
        rows.iter().for_each(&mut on_row);
        return failed_run(rows);
    }

    let pause_on_match = attack.grep.pause_on_match;
    let shared = AttackShared {
        ctx,
        pool: &attack.pool,
        grep,
        baseline: Mutex::new(None),
        throttle_ms: AtomicU64::new(0),
        sent: AtomicUsize::new(0),
    };
    let mut rows = Vec::with_capacity(items.len() + 1);
    let mut record = |row: IntruderRow, rows: &mut Vec<IntruderRow>| {
        if pause_on_match && row.matches.contains(&true) {
            control.pause();
        }
        on_row(&row);
        rows.push(row);
    };

    if attack.send_baseline && control.proceed().await {
        let row = match CompiledTemplates::compile(&cfg).render(&cfg, Vec::new(), |_| None) {
            Ok(item) => send_one(&shared, 0, item).await,
            Err(reason) => IntruderRow::failed(0, Vec::new(), cfg.url_template.clone(), reason),
        };
        record(row, &mut rows);
    }
    if let Some((k, rule)) = chain {
        let bases = CompiledTemplates::compile(&cfg).defaults();
        let base = bases.get(k).map(String::as_str);
        let mut raw = rule.initial().to_string();
        for step in 0..chain_cap(&cfg, k) {
            if !control.proceed().await {
                break;
            }
            let payload = match process_payload(&attack.payload_sets[k], raw.clone(), base) {
                Ok(Some(payload)) => payload,
                Ok(None) => break,
                Err(e) => {
                    let row = IntruderRow::failed(
                        step + 1,
                        Vec::new(),
                        cfg.url_template.clone(),
                        e.to_string(),
                    );
                    record(row, &mut rows);
                    break;
                }
            };
            let mut step_cfg = cfg.clone();
            for (j, list) in step_cfg.payload_lists.iter_mut().enumerate() {
                let value = if j == k {
                    payload.clone()
                } else {
                    list.get(step).cloned().unwrap_or_default()
                };
                *list = vec![value];
            }
            let item = match try_expand_intruder_requests(&step_cfg) {
                Ok(items) => items.into_iter().next(),
                Err(reason) => {
                    let row = IntruderRow::failed(
                        step + 1,
                        vec![payload],
                        cfg.url_template.clone(),
                        reason,
                    );
                    record(row, &mut rows);
                    break;
                }
            };
            let Some(item) = item else { break };
            let (row, resp) = send_one_keeping(&shared, step + 1, item).await;
            record(row, &mut rows);
            let Some(resp) = resp else { break };
            let headers: String = resp
                .headers
                .iter()
                .map(|(name, value)| format!("{name}: {value}\n"))
                .collect();
            match rule.next(&headers, &resp.body_utf8, &payload) {
                Some(next) => raw = next,
                None => break,
            }
        }
        return finish_run(&shared, rows, control);
    }
    let mut queue = items.into_iter().enumerate();
    // Without an explicit baseline the first response is the anomaly reference, so send it
    // alone before fanning out.
    if !attack.send_baseline
        && let Some((idx, item)) = queue.next()
        && control.proceed().await
    {
        record(send_one(&shared, idx + 1, item).await, &mut rows);
    }
    let concurrency = attack.pool.concurrency.clamp(1, MAX_INTRUDER_CONCURRENCY);
    let shared_ref = &shared;
    let mut in_flight = futures_util::stream::iter(queue.map(|(idx, item)| async move {
        if control.proceed().await {
            Some(send_one(shared_ref, idx + 1, item).await)
        } else {
            None
        }
    }))
    .buffer_unordered(concurrency);
    while let Some(row) = in_flight.next().await {
        if let Some(row) = row {
            record(row, &mut rows);
        }
    }
    drop(in_flight);
    finish_run(&shared, rows, control)
}

/// The run's result: its rows in order and the baseline the anomalies were measured against.
fn finish_run(
    shared: &AttackShared<'_>,
    mut rows: Vec<IntruderRow>,
    control: &AttackControl,
) -> IntruderRunResult {
    rows.sort_by_key(|row| row.index);
    let baseline = *shared
        .baseline
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    IntruderRunResult {
        total_sent: shared.sent.load(Ordering::Relaxed),
        baseline_status: baseline.map(|(status, _)| status),
        baseline_bytes: baseline.map_or(0, |(_, bytes)| bytes),
        rows,
        stopped: control.is_stopped(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sniper_gives_each_position_its_own_base_value() -> Result<(), String> {
        use crate::payloads::ProcessingRule;
        let attack = IntruderAttack {
            request: IntruderConfig {
                method: "GET".to_string(),
                url_template: "http://127.0.0.1:3000/§alice§/§42§".to_string(),
                headers: HeaderList::new(),
                body_template: String::new(),
                mode: IntruderMode::Sniper,
                payload_lists: Vec::new(),
                max_requests: 10,
            },
            payload_sets: vec![PayloadSet {
                source: PayloadSource::List {
                    items: vec!["{base}-x".into()],
                },
                processing: vec![ProcessingRule::ReplaceBase {
                    placeholder: "{base}".into(),
                }],
                url_encode_chars: Some(String::new()),
            }],
            grep: GrepSettings::default(),
            pool: ResourcePool::default(),
            send_baseline: false,
        };
        let cfg = resolve_payload_lists(&attack)?;
        let urls: Vec<String> = try_expand_intruder_requests(&cfg)?
            .into_iter()
            .map(|r| r.url)
            .collect();
        assert_eq!(
            urls,
            [
                "http://127.0.0.1:3000/alice-x/42",
                "http://127.0.0.1:3000/alice/42-x",
            ]
        );
        Ok(())
    }

    #[test]
    fn expands_sniper_and_pitchfork_markers() {
        let sniper = IntruderConfig {
            method: "GET".to_string(),
            url_template: "http://127.0.0.1:3000/api/invoices/§101§".to_string(),
            headers: HeaderList::new(),
            body_template: String::new(),
            mode: IntruderMode::Sniper,
            payload_lists: vec![vec!["101".into(), "102".into(), "103".into()]],
            max_requests: 10,
        };
        let rows = expand_intruder_requests(&sniper);
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[1].1, "http://127.0.0.1:3000/api/invoices/102");

        let pitch = IntruderConfig {
            method: "POST".to_string(),
            url_template: "http://127.0.0.1:3000/api/§a§".to_string(),
            headers: HeaderList::new(),
            body_template: "{\"id\":§b§}".to_string(),
            mode: IntruderMode::Pitchfork,
            payload_lists: vec![
                vec!["users".into(), "orders".into()],
                vec!["1".into(), "2".into()],
            ],
            max_requests: 10,
        };
        let p_rows = expand_intruder_requests(&pitch);
        assert_eq!(p_rows.len(), 2);
        assert_eq!(p_rows[1].1, "http://127.0.0.1:3000/api/orders");
        assert_eq!(p_rows[1].2, "{\"id\":2}");
    }

    #[tokio::test]
    async fn intruder_batch_get_fuzzing_is_denied_up_front_under_passive_only_lock()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_bg = Arc::clone(&hits);
        let server = tokio::spawn(async move {
            while let Ok((_sock, _)) = listener.accept().await {
                hits_bg.fetch_add(1, Ordering::SeqCst);
            }
        });

        let cfg = IntruderConfig {
            method: "GET".to_string(),
            url_template: format!("http://{addr}/api/item/§1§"),
            headers: HeaderList::new(),
            body_template: String::new(),
            mode: IntruderMode::Sniper,
            payload_lists: vec![(1..=10).map(|n| n.to_string()).collect()],
            max_requests: 10,
        };
        let locked = ScopePolicy::new(vec!["127.0.0.1".to_string()], vec![], true)
            .with_passive_only_lock(true);
        let pacer = EgressPacer::from_profile(penta_policy::NoiseProfile::Balanced);
        let store = WorkspaceStore::open_in_memory()?;

        let res = run_intruder_batch(&cfg, &locked, &pacer, &store, None, None).await;
        server.abort();

        assert_eq!(res.total_sent, 0);
        assert_eq!(hits.load(Ordering::SeqCst), 0);
        assert_eq!(res.rows.len(), 10);
        assert!(res.rows.iter().all(|r| {
            r.status_code.is_none()
                && r.error
                    .as_deref()
                    .is_some_and(|e| e.contains("passive_only_lock"))
        }));
        Ok(())
    }
}

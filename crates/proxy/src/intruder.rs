//! Scope-gated, egress-paced Parameterized Batch Replay / Intruder engine
//! (Burp Intruder / Caido Automate parity for authorized testing).
//!
//! Enforces `ScopePolicy`, `PinnedResolver`, and `EgressPacer` (with 429/503 backoff) on
//! every generated request, and ranks the responses once the attack has ended by how unlike
//! the others each is.

use protect::WrittenHandles;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::hash::{BuildHasher as _, RandomState};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use domain::{BlobStore, EventBus, HeaderList, WorkspaceStore};
use futures_util::StreamExt as _;
use hyper::header::{HeaderName, HeaderValue};
use policy::{ActionRisk, EgressPacer, PaceSlot, PolicyDecision, ScopePolicy};
use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::Notify;
use url::Url;

use crate::intruder_rank::{Oddity, Ranker, Sample};
use crate::login::{LoginUse, SessionRegistry, Slot};
use crate::payloads::{
    GrepMiss, MAX_RECURSIVE_GREP_BYTES, PayloadProcessor, PayloadSet, PayloadSource,
    RecursiveGrepRule, build_payload_lists, build_payloads, count_payloads, uses_base,
};
use crate::replay::{
    FollowRules, MAX_REDIRECT_HOPS, NextHop, RedirectMode, RedirectStop, ReplayError,
    ReplayOptions, ReplayRequest, ReplayResponse, next_hop, replay_with_options, replay_written,
};
use crate::suite::ToolSource;
use crate::tags::{self, Piece, Place, TagError};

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
    pub body: Vec<u8>,
    /// The parts of the request a position marks, which no session fills.
    #[serde(default)]
    pub tested: Vec<Slot>,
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
    /// The template's conversion tags ([`crate::tags`]) run on each request as it is sent, after
    /// its payloads are put in. Only a person turns it on, so it is not read from a description.
    #[serde(skip)]
    pub tags: bool,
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
    /// The request failed, or its answer is unlike the others. Until the attack has ended:
    /// its status is not the baseline's.
    pub anomaly: bool,
    /// How unlike the others the answer is; known once the attack has ended, and never for the
    /// baseline or a request that was not sent.
    #[serde(default)]
    pub odd: Option<Oddity>,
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
    /// Why the recursive-grep chain this row's request belongs to ended after it, or why its
    /// redirects were not followed to the end.
    #[serde(default)]
    pub chain_stop: Option<String>,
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
            odd: None,
            error: Some(reason),
            matches: Vec::new(),
            extracts: Vec::new(),
            reflected: false,
            chain_stop: None,
        }
    }
}

/// How many requests an attack's positions and payloads ask for, whatever its request limit
/// lets it send; a baseline request is not among them.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestTotal {
    pub count: usize,
    /// There are more than `count`: counting the payloads stopped there.
    pub at_least: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntruderRunResult {
    pub total_sent: usize,
    /// What the attack asked for; more than were sent when the request limit cut it.
    #[serde(default)]
    pub asked: RequestTotal,
    pub baseline_status: Option<u16>,
    pub baseline_bytes: usize,
    pub rows: Vec<IntruderRow>,
    /// The operator stopped the attack before every request was sent.
    #[serde(default)]
    pub stopped: bool,
    /// The attack stopped because a login could not sign in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sign_in: Option<SignInFailure>,
}

/// The account that could not sign in, and why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignInFailure {
    pub account: String,
    pub why: String,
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
    /// Whether a request that gets a redirect goes on to its target; the row then holds the
    /// last response of the chain (at most [`MAX_REDIRECT_HOPS`] redirects).
    #[serde(default)]
    pub redirects: RedirectMode,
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
            redirects: RedirectMode::Never,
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
    /// The requests the attack asks for, of which `planned_requests` are sent.
    #[serde(default)]
    pub asked: RequestTotal,
    pub error: Option<String>,
    /// The attack sends one request at a time whatever the pool's concurrency, because a
    /// payload set uses recursive grep.
    #[serde(default)]
    pub one_at_a_time: bool,
}

/// Shared run state the operator uses to pause, resume or stop an attack. A Global Stop made
/// after it was created stops it too.
#[derive(Debug, Default)]
pub struct AttackControl {
    paused: AtomicBool,
    stopped: AtomicBool,
    wake: Notify,
    ticket: policy::stop::Ticket,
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
        self.stopped.load(Ordering::SeqCst) || self.ticket.is_stopped()
    }

    /// Resolves once stopped.
    pub(crate) async fn stopped(&self) {
        loop {
            let woken = self.wake.notified();
            tokio::pin!(woken);
            woken.as_mut().enable();
            if self.is_stopped() {
                return;
            }
            tokio::select! {
                () = woken => {}
                () = self.ticket.stopped() => return,
            }
        }
    }

    /// Await a send, giving up on it at a Global Stop (`None`): its answer is not waited for.
    /// The attack's own stop lets a request that left finish and be recorded.
    pub(crate) async fn unless_halted<T>(&self, send: impl Future<Output = T>) -> Option<T> {
        tokio::select! {
            biased;
            () = self.ticket.stopped() => None,
            out = send => Some(out),
        }
    }

    /// [`Self::unless_halted`] for a replay, whose failure says it was stopped.
    pub(crate) async fn in_flight<T>(
        &self,
        send: impl Future<Output = Result<T, ReplayError>>,
    ) -> Result<T, ReplayError> {
        self.unless_halted(send)
            .await
            .unwrap_or_else(|| Err(ReplayError::Transport(policy::stop::Stopped.to_string())))
    }

    /// Wait for the pacer's leave to send to `host`, to be held until the answer is in; `None`
    /// once stopped, and then nothing is to be sent.
    pub(crate) async fn paced(&self, pacer: &EgressPacer, host: &str) -> Option<PaceSlot> {
        tokio::select! {
            biased;
            () = self.stopped() => None,
            slot = pacer.acquire(host) => (!self.is_stopped()).then_some(slot),
        }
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
            tokio::select! {
                () = woken => {}
                () = self.ticket.stopped() => {}
            }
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
    /// Where the logins of the workspace keep their sessions. `None`: every send that needs a
    /// login signs in for itself.
    pub sessions: Option<&'a SessionRegistry>,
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
    ) -> Result<ExpandedIntruderRequest, Refused>
    where
        F: FnMut(usize) -> Option<String>,
    {
        let mut field =
            |text: &str, markers: &[MarkerSpan], place: Place| -> Result<Vec<u8>, Refused> {
                if cfg.tags {
                    Ok(expand_field(text, markers, place, &mut pick)?)
                } else {
                    Ok(render_field(text, markers, &mut pick).into_bytes())
                }
            };
        let text = |bytes: Vec<u8>| String::from_utf8(bytes).map_err(|e| e.to_string());
        let method = text(field(
            &cfg.method,
            &self.method_markers,
            Place::RequestLine,
        )?)?;
        let url = text(field(
            &cfg.url_template,
            &self.url_markers,
            Place::RequestLine,
        )?)?;
        let mut headers = HeaderList::new();
        for (k, k_markers, v, v_markers) in &self.header_templates {
            let rendered_k = text(field(k, k_markers, Place::Header)?)?;
            let rendered_v = text(field(v, v_markers, Place::Header)?)?;
            validate_header_pair(&rendered_k, &rendered_v)?;
            headers.push(rendered_k, rendered_v);
        }
        let body = field(&cfg.body_template, &self.body_markers, Place::Body)?;
        validate_method_and_url(&method, &url)?;
        Ok(ExpandedIntruderRequest {
            payloads,
            method,
            url,
            headers,
            body,
            tested: self.tested_slots(),
        })
    }

    /// The first tag of the template that is not written right, with the payloads of `planned`.
    fn tags_written_wrong(&self, cfg: &IntruderConfig, planned: &Planned) -> Option<TagError> {
        let line = [
            (&cfg.method, &self.method_markers, Place::RequestLine),
            (&cfg.url_template, &self.url_markers, Place::RequestLine),
        ];
        let headers = self
            .header_templates
            .iter()
            .flat_map(|(k, ks, v, vs)| [(k, ks, Place::Header), (v, vs, Place::Header)]);
        let body = (&cfg.body_template, &self.body_markers, Place::Body);
        line.into_iter()
            .chain(headers)
            .chain([body])
            .find_map(|(text, markers, place)| {
                expand_field(text, markers, place, &mut |i| planned.value(i))
                    .err()
                    .filter(TagError::is_written_wrong)
            })
    }

    /// Every part a position marks, whether or not this request changes it.
    fn tested_slots(&self) -> Vec<Slot> {
        let marked = |text: &str| text.contains('§');
        let mut tested = Vec::new();
        for (name, name_markers, value, value_markers) in &self.header_templates {
            if name_markers.is_empty() && value_markers.is_empty() {
                continue;
            }
            if !name.eq_ignore_ascii_case("cookie") {
                tested.push(Slot::Header(name.clone()));
                continue;
            }
            for pair in value.split(';').filter(|pair| marked(pair)) {
                match pair.split_once('=') {
                    Some((cookie, _)) if !marked(cookie) => {
                        tested.push(Slot::Cookie(cookie.trim().to_string()));
                    }
                    // A position over a whole pair or name: the header as a whole.
                    _ => tested.push(Slot::Header(name.clone())),
                }
            }
        }
        if !self.url_markers.is_empty() {
            tested.push(Slot::Query(String::new()));
        }
        if !self.body_markers.is_empty() {
            tested.push(Slot::Body(String::new()));
        }
        tested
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
    plan_requests(cfg, compiled.total_markers)?
        .iter()
        .map(|planned| {
            planned
                .render(&compiled, cfg)
                .map_err(|why| why.to_string())
        })
        .collect()
}

/// Why a request of an attack cannot be made.
#[derive(Debug, thiserror::Error)]
pub enum Refused {
    #[error(transparent)]
    Tag(#[from] TagError),
    #[error("{0}")]
    Other(String),
}

impl From<String> for Refused {
    fn from(why: String) -> Self {
        Self::Other(why)
    }
}

/// What the positions of a request hold.
#[derive(Debug)]
enum Values {
    /// Each its default: the baseline, and a template without positions.
    Defaults,
    /// The payload in one position, its default in every other.
    At(usize),
    /// The one payload in every position.
    Everywhere,
    /// A payload for each position, in order.
    Each,
    /// What a recursive-grep chain puts in each position; `None` is its default.
    Given(Vec<Option<String>>),
}

/// A request of the attack that is not made yet.
#[derive(Debug)]
struct Planned {
    payloads: Vec<String>,
    values: Values,
}

impl Planned {
    fn baseline() -> Self {
        Self {
            payloads: Vec::new(),
            values: Values::Defaults,
        }
    }

    fn render(
        &self,
        compiled: &CompiledTemplates,
        cfg: &IntruderConfig,
    ) -> Result<ExpandedIntruderRequest, Refused> {
        compiled.render(cfg, self.payloads.clone(), |position| self.value(position))
    }

    /// What `position` holds; `None` is its default.
    fn value(&self, position: usize) -> Option<String> {
        match &self.values {
            Values::Defaults => None,
            Values::At(at) if *at != position => None,
            Values::At(_) | Values::Everywhere => self.payloads.first().cloned(),
            Values::Each => self.payloads.get(position).cloned(),
            Values::Given(values) => values.get(position).cloned().flatten(),
        }
    }
}

/// Refuse an attack that cannot be sent as planned. Without tags every request is made once to
/// see that it can be. With tags a request is made as it is sent and a payload that a tag cannot
/// convert costs its own row only, so here the first one shows whether the template itself is
/// written right.
fn check_requests(
    cfg: &IntruderConfig,
    compiled: &CompiledTemplates,
    planned: &[Planned],
) -> Result<(), String> {
    if cfg.tags {
        let wrong = planned
            .first()
            .and_then(|first| compiled.tags_written_wrong(cfg, first));
        return wrong.map_or(Ok(()), |error| Err(error.to_string()));
    }
    for request in planned {
        request
            .render(compiled, cfg)
            .map_err(|why| why.to_string())?;
    }
    Ok(())
}

/// The first request `attack` sends with a payload, as it would go out now.
pub fn first_request(attack: &IntruderAttack) -> Result<ExpandedIntruderRequest, Refused> {
    let cfg = resolve_payload_lists(attack)?;
    let compiled = CompiledTemplates::compile(&cfg);
    plan_requests(&cfg, compiled.total_markers)?
        .first()
        .ok_or_else(|| "the attack has no request to send".to_string())?
        .render(&compiled, &cfg)
}

/// The requests `cfg` stands for, in the order they are sent, for a template of `positions`.
fn plan_requests(cfg: &IntruderConfig, positions: usize) -> Result<Vec<Planned>, String> {
    let cap = cfg.max_requests.clamp(1, MAX_INTRUDER_REQUESTS);
    if positions == 0 {
        return Ok(vec![Planned {
            payloads: vec!["(no markers)".to_string()],
            values: Values::Defaults,
        }]);
    }

    let mut generated = Vec::new();
    match cfg.mode {
        IntruderMode::Sniper => {
            let Some(first) = cfg.payload_lists.first() else {
                return Ok(generated);
            };
            let per_position = positions > 1 && cfg.payload_lists.len() == positions;
            for pos_idx in 0..positions {
                let list = if per_position {
                    &cfg.payload_lists[pos_idx]
                } else {
                    first
                };
                for payload in list {
                    if generated.len() >= cap {
                        return Ok(generated);
                    }
                    generated.push(Planned {
                        payloads: vec![payload.clone()],
                        values: Values::At(pos_idx),
                    });
                }
            }
        }
        IntruderMode::BatteringRam => {
            let Some(list) = cfg.payload_lists.first() else {
                return Ok(generated);
            };
            generated.extend(list.iter().take(cap).map(|payload| Planned {
                payloads: vec![payload.clone()],
                values: Values::Everywhere,
            }));
        }
        IntruderMode::Pitchfork => {
            let min_len = (0..positions)
                .map(|i| cfg.payload_lists.get(i).map_or(0, Vec::len))
                .min()
                .unwrap_or(0);
            for row_idx in 0..min_len.min(cap) {
                let row_vals: Vec<String> = (0..positions)
                    .map(|i| {
                        cfg.payload_lists
                            .get(i)
                            .and_then(|l| l.get(row_idx))
                            .cloned()
                            .unwrap_or_default()
                    })
                    .collect();
                generated.push(Planned {
                    payloads: row_vals,
                    values: Values::Each,
                });
            }
        }
        IntruderMode::ClusterBomb => {
            let mut total: usize = 1;
            let mut lengths = Vec::with_capacity(positions);
            for i in 0..positions {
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
            let mut indices = vec![0usize; positions];
            for _ in 0..total {
                let row_vals: Vec<String> = (0..positions)
                    .map(|i| {
                        cfg.payload_lists
                            .get(i)
                            .and_then(|l| l.get(indices[i]))
                            .cloned()
                            .unwrap_or_default()
                    })
                    .collect();
                generated.push(Planned {
                    payloads: row_vals,
                    values: Values::Each,
                });

                // Increment odometer from rightmost marker position
                for pos in (0..positions).rev() {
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
            .map(|item| {
                let body = String::from_utf8_lossy(&item.body).into_owned();
                (item.payloads, item.url, body)
            })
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

/// [`render_field`] with the tags of `text` run on what the positions then hold. A payload is
/// what a tag round it converts, never a tag itself.
fn expand_field<F>(
    text: &str,
    markers: &[MarkerSpan],
    place: Place,
    pick: &mut F,
) -> Result<Vec<u8>, TagError>
where
    F: FnMut(usize) -> Option<String>,
{
    let values: Vec<Option<String>> = markers.iter().map(|m| pick(m.global_idx)).collect();
    let mut pieces = Vec::with_capacity(markers.len() * 2 + 1);
    let mut last = 0;
    for (span, value) in markers.iter().zip(&values) {
        pieces.push(Piece::Text(&text[last..span.start]));
        pieces.push(match value {
            Some(payload) => Piece::Data(payload),
            None => Piece::Text(&span.default_val),
        });
        last = span.end;
    }
    pieces.push(Piece::Text(&text[last..]));
    tags::expand(&pieces, place).map(|expanded| expanded.bytes)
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
        sessions: None,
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

/// What a position holds in each request of a recursive-grep chain.
#[derive(Debug, Clone)]
enum Fill {
    /// The position's default value (the other positions of a Sniper attack).
    Default,
    /// The chain's payload.
    Chain,
    /// One payload for the whole chain (a Cluster bomb's outer sets).
    Fixed(String),
    /// The list's next payload with each request (a Pitchfork's other sets).
    Step(Vec<String>),
}

/// One recursive-grep chain: it starts from the set's initial payload and takes each next one
/// from the response to the request before.
#[derive(Debug)]
struct ChainRun {
    /// What each position holds, by position.
    fill: Vec<Fill>,
    /// The base value the set's processing sees.
    base: Option<String>,
    /// The initial payload after the set's processing.
    first: String,
    /// Requests the chain may send.
    limit: usize,
    /// Why the chain ends when it reaches `limit` and could go on.
    limit_reason: String,
    /// The chain as its stop reason names it.
    name: String,
}

/// A recursive-grep attack: the set that chains, its rule, and its chains in the order they
/// run. Its payloads come from the responses, so it sends one request at a time:
///
/// - Sniper: one chain per position, in position order, each from the initial payload.
/// - Battering ram: one chain filling every position.
/// - Pitchfork: one chain; the other sets move on one payload a request and the chain ends
///   with the shortest of them.
/// - Cluster bomb: the recursive set must be the last one, the set that changes fastest. Each
///   combination of the other sets' payloads (the last of them changing fastest) gets its own
///   chain.
///
/// Several chains share the request limit equally.
struct ChainPlan {
    rule: RecursiveGrepRule,
    /// The recursive set's processing, compiled once for every chain.
    processor: PayloadProcessor,
    runs: Vec<ChainRun>,
}

/// The values a chain used, as found and as sent, kept only while "Stop on a repeated
/// payload" is on, and as keyed 64-bit hashes so each entry has the same size whatever the
/// value.
struct ChainSeen {
    hasher: RandomState,
    hashes: Option<HashSet<u64>>,
}

impl ChainSeen {
    fn new(track: bool) -> Self {
        Self {
            hasher: RandomState::new(),
            hashes: track.then(HashSet::new),
        }
    }

    /// Whether `value` was used before; always `false` when not tracking.
    fn contains(&self, value: &str) -> bool {
        self.hashes
            .as_ref()
            .is_some_and(|h| h.contains(&self.hasher.hash_one(value)))
    }

    fn insert(&mut self, value: &str) {
        if let Some(h) = &mut self.hashes {
            h.insert(self.hasher.hash_one(value));
        }
    }
}

impl ChainPlan {
    fn planned(&self) -> usize {
        self.runs.iter().map(|run| run.limit).sum()
    }
}

/// The attack's chain plan when a payload set uses recursive grep; `cfg` is the request with
/// its payload lists resolved. Refuses an arrangement where a chain has no defined order.
fn chain_plan(attack: &IntruderAttack, cfg: &IntruderConfig) -> Result<Option<ChainPlan>, String> {
    let mut chains = attack
        .payload_sets
        .iter()
        .enumerate()
        .filter_map(|(k, set)| match &set.source {
            PayloadSource::RecursiveGrep(rule) => Some((k, set, rule)),
            _ => None,
        });
    let Some((k, set, grep)) = chains.next() else {
        return Ok(None);
    };
    if chains.next().is_some() {
        return Err("only one payload set can use recursive grep".into());
    }
    let rule = grep.compile().map_err(|e| e.to_string())?;
    let processor = PayloadProcessor::compile(set).map_err(|e| e.to_string())?;
    let bases = CompiledTemplates::compile(cfg).defaults();
    let positions = bases.len();
    if positions == 0 {
        return Err("recursive grep needs a payload position; mark one with §".into());
    }
    let base = |p: usize| bases.get(p).cloned();
    let mut layouts: Vec<(Vec<Fill>, Option<String>, String)> = Vec::new();
    match cfg.mode {
        IntruderMode::Sniper => {
            if attack.payload_sets.len() > 1 {
                return Err(
                    "recursive grep in a Sniper attack takes one payload set for every position"
                        .into(),
                );
            }
            for p in 0..positions {
                let fill = (0..positions)
                    .map(|i| if i == p { Fill::Chain } else { Fill::Default })
                    .collect();
                let name = if positions == 1 {
                    "Chain".to_string()
                } else {
                    format!("Chain at position {}", p + 1)
                };
                layouts.push((fill, base(p), name));
            }
        }
        IntruderMode::BatteringRam => {
            layouts.push((vec![Fill::Chain; positions], base(0), "Chain".into()));
        }
        IntruderMode::Pitchfork => {
            if k >= positions {
                return Err(format!("payload set {} has no position to fill", k + 1));
            }
            let fill = (0..positions)
                .map(|j| {
                    if j == k {
                        Fill::Chain
                    } else {
                        Fill::Step(cfg.payload_lists.get(j).cloned().unwrap_or_default())
                    }
                })
                .collect();
            layouts.push((fill, base(k), "Chain".into()));
        }
        IntruderMode::ClusterBomb => {
            if k + 1 != positions {
                return Err(format!(
                    "recursive grep in a Cluster bomb attack must be the last payload set (set {positions}), the one that changes fastest; set {} uses it",
                    k + 1
                ));
            }
            let outer: Vec<&[String]> = (0..k)
                .map(|j| cfg.payload_lists.get(j).map_or(&[][..], Vec::as_slice))
                .collect();
            let cap = cfg.max_requests.clamp(1, MAX_INTRUDER_REQUESTS);
            let mut combos: usize = 1;
            for list in &outer {
                combos = combos
                    .checked_mul(list.len())
                    .filter(|&n| n <= cap)
                    .ok_or_else(|| {
                        format!(
                            "cluster_bomb combinatorial product exceeds max_requests cap ({cap}; hard limit {MAX_INTRUDER_REQUESTS})"
                        )
                    })?;
            }
            let mut idx = vec![0usize; outer.len()];
            for _ in 0..combos {
                let values: Vec<String> = outer
                    .iter()
                    .zip(&idx)
                    .map(|(list, &i)| list[i].clone())
                    .collect();
                let name = if values.is_empty() {
                    "Chain".to_string()
                } else {
                    format!("Chain for {}", values.join(", "))
                };
                let fill = values
                    .into_iter()
                    .map(Fill::Fixed)
                    .chain([Fill::Chain])
                    .collect();
                layouts.push((fill, base(k), name));
                for p in (0..outer.len()).rev() {
                    idx[p] += 1;
                    if idx[p] < outer[p].len() {
                        break;
                    }
                    idx[p] = 0;
                }
            }
        }
    }
    let cap = cfg.max_requests.clamp(1, MAX_INTRUDER_REQUESTS);
    layouts.truncate(cap);
    let share = cap / layouts.len().max(1);
    // Chains that share a base value (every chain of a Cluster bomb) share their first payload.
    let mut firsts: HashMap<Option<String>, String> = HashMap::new();
    let runs = layouts
        .into_iter()
        .map(|(fill, base, name)| {
            let first = match firsts.get(&base) {
                Some(first) => first.clone(),
                None => {
                    let Some(first) =
                        processor.apply(rule.initial().to_string(), base.as_deref())
                    else {
                        return Err(format!(
                            "payload set {}: the skip rule drops the initial payload, so the chain cannot start",
                            k + 1
                        ));
                    };
                    firsts.insert(base.clone(), first.clone());
                    first
                }
            };
            let shortest = fill
                .iter()
                .enumerate()
                .filter_map(|(j, f)| match f {
                    Fill::Step(list) => Some((list.len(), j)),
                    _ => None,
                })
                .min();
            let (limit, limit_reason) = match shortest {
                Some((len, j)) if len < share => {
                    (len, format!("payload set {} has no more payloads", j + 1))
                }
                _ if share < cap => (
                    share,
                    format!("it used its share of the request limit ({share} of {cap})"),
                ),
                _ => (share, format!("the request limit ({cap}) is reached")),
            };
            Ok(ChainRun {
                fill,
                base,
                first,
                limit,
                limit_reason,
                name,
            })
        })
        .collect::<Result<_, String>>()?;
    Ok(Some(ChainPlan {
        rule,
        processor,
        runs,
    }))
}

/// The next payload of a chain, from the response (`headers` one `name: value` per line, and
/// `body`) to its last request, put through the set's processing; or why the chain ends
/// there. `seen` holds the values the chain used.
fn next_chain_payload(
    plan: &ChainPlan,
    base: Option<&str>,
    headers: &str,
    body: &str,
    seen: &mut ChainSeen,
) -> Result<String, String> {
    let raw = match plan.rule.next(headers, body) {
        Ok(raw) => raw,
        Err(GrepMiss::Nothing) => {
            return Err("the response has no next payload for the recursive grep rule".into());
        }
        Err(GrepMiss::TooLong) => {
            return Err(format!(
                "the extracted value is longer than {MAX_RECURSIVE_GREP_BYTES} bytes"
            ));
        }
    };
    let shown: String = raw.chars().take(MAX_EXTRACT_CHARS).collect();
    let repeated =
        || format!("the response gave back '{shown}', a payload this chain already used");
    if seen.contains(&raw) {
        return Err(repeated());
    }
    let Some(payload) = plan.processor.apply(raw.clone(), base) else {
        return Err(format!("the skip rule dropped the next payload '{shown}'"));
    };
    if seen.contains(&payload) {
        return Err(repeated());
    }
    seen.insert(&raw);
    seen.insert(&payload);
    Ok(payload)
}

/// The plan of `cfg`, every request of which can be sent as far as is known before it is.
fn checked_plan(cfg: &IntruderConfig) -> Result<Vec<Planned>, String> {
    let compiled = CompiledTemplates::compile(cfg);
    let planned = plan_requests(cfg, compiled.total_markers)?;
    check_requests(cfg, &compiled, &planned)?;
    Ok(planned)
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
                asked: RequestTotal::default(),
                error: Some(reason),
                one_at_a_time: is_recursive(attack),
            };
        }
    };
    let payload_counts = cfg.payload_lists.iter().map(Vec::len).collect();
    let (planned_requests, error) = match (chain_plan(attack, &cfg), checked_plan(&cfg)) {
        (Err(reason), _) | (_, Err(reason)) => (0, Some(reason)),
        (Ok(Some(plan)), Ok(_)) => (plan.planned(), None),
        (Ok(None), Ok(planned)) => (planned.len(), None),
    };
    let (asked, error) = match error {
        Some(error) => (RequestTotal::default(), Some(error)),
        None => match request_total(attack, &cfg, planned_requests) {
            Ok(asked) => (asked, None),
            Err(error) => (RequestTotal::default(), Some(error)),
        },
    };
    IntruderPreview {
        positions,
        payload_counts,
        planned_requests,
        asked,
        error,
        one_at_a_time: is_recursive(attack),
    }
}

/// What the attack asks for when `planned` of it are sent. Only an attack that reaches its
/// request limit can have been cut, so only then are the payloads counted again. A Cluster
/// bomb over the limit is refused, and a recursive grep chain has no size of its own.
fn request_total(
    attack: &IntruderAttack,
    cfg: &IntruderConfig,
    planned: usize,
) -> Result<RequestTotal, String> {
    let as_planned = RequestTotal {
        count: planned,
        at_least: false,
    };
    let cap = cfg.max_requests.clamp(1, MAX_INTRUDER_REQUESTS);
    if planned < cap || cfg.mode == IntruderMode::ClusterBomb || is_recursive(attack) {
        return Ok(as_planned);
    }
    let bases = CompiledTemplates::compile(cfg).defaults();
    let sets = &attack.payload_sets;
    let size = |k: usize, position: usize| -> Result<(usize, bool), String> {
        if sets.is_empty() {
            return Ok((cfg.payload_lists.get(k).map_or(0, Vec::len), false));
        }
        count_payloads(sets, k, bases.get(position).map(String::as_str)).map_err(|e| e.to_string())
    };
    let positions = bases.len();
    let (count, at_least) = match cfg.mode {
        _ if positions == 0 => (planned, false),
        IntruderMode::Sniper => {
            let per_position = positions > 1 && cfg.payload_lists.len() == positions;
            let by_base = sets.first().is_some_and(uses_base);
            let mut total = (0_usize, false);
            for position in 0..positions {
                let set = if per_position && !by_base {
                    position
                } else {
                    0
                };
                let (count, more) = size(set, position)?;
                total = (total.0.saturating_add(count), total.1 || more);
            }
            total
        }
        IntruderMode::Pitchfork => {
            let mut least = size(0, 0)?;
            for position in 1..positions {
                least = least.min(size(position, position)?);
            }
            least
        }
        IntruderMode::BatteringRam | IntruderMode::ClusterBomb => size(0, 0)?,
    };
    Ok(RequestTotal { count, at_least })
}

/// Whether a payload set of the attack uses recursive grep.
fn is_recursive(attack: &IntruderAttack) -> bool {
    attack
        .payload_sets
        .iter()
        .any(|set| matches!(set.source, PayloadSource::RecursiveGrep(_)))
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
    cfg: &'a IntruderConfig,
    compiled: &'a CompiledTemplates,
    control: &'a AttackControl,
    pool: &'a ResourcePool,
    grep: CompiledGrep,
    baseline: Mutex<Option<(u16, usize)>>,
    throttle_ms: AtomicU64,
    sent: AtomicUsize,
    /// What the attack asked for, reported with its result.
    asked: RequestTotal,
    /// The most requests the attack may put on the wire, redirect hops included.
    ceiling: usize,
    /// How many redirect hops may be sent in all. Concurrent sends reserve the payload requests
    /// first, so this is what the ceiling leaves over; a recursive-grep chain sends one request
    /// at a time and is held to `ceiling` through `sent` alone.
    hop_cap: usize,
    hops: AtomicUsize,
    /// Set once a login could not sign in: nothing more is sent.
    sign_in: Mutex<Option<SignInFailure>>,
}

impl AttackShared<'_> {
    fn signed_out(&self) -> bool {
        self.sign_in
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_some()
    }

    fn note_sign_in(&self, error: &ReplayError) {
        if let ReplayError::SignIn { account, why, .. } = error {
            self.sign_in
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get_or_insert_with(|| SignInFailure {
                    account: account.clone(),
                    why: why.to_string(),
                });
        }
    }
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

/// The host a request goes to, for the pacer.
fn host_of(url: &str) -> String {
    Url::parse(url)
        .ok()
        .and_then(|u| u.host_str().map(ToString::to_string))
        .unwrap_or_default()
}

/// What every request on the wire waits for first: the pool's delay, jitter and throttle, then
/// the egress pacer's leave for the request's host. `None` once the attack is stopped.
async fn pace(shared: &AttackShared<'_>, host: &str) -> Option<PaceSlot> {
    let wait = shared.pool.delay_ms
        + jitter_ms(shared.pool.jitter_ms)
        + shared.throttle_ms.load(Ordering::Relaxed);
    if wait > 0 && !shared.sleep(Duration::from_millis(wait)).await {
        return None;
    }
    if host.is_empty() {
        (!shared.control.is_stopped()).then(PaceSlot::default)
    } else {
        shared.control.paced(shared.ctx.pacer, host).await
    }
}

impl AttackShared<'_> {
    /// Sleep for `time`; `false` if the attack was stopped first.
    async fn sleep(&self, time: Duration) -> bool {
        tokio::select! {
            biased;
            () = self.control.stopped() => false,
            () = tokio::time::sleep(time) => true,
        }
    }
}

/// Follows the redirects of `first` (the answer to `req`) as the pool's mode allows. Every hop
/// is paced like a payload request and counts against the sent counter and the attack's
/// request ceiling, so the count is what went on the wire. A hop that fails, or a ceiling that
/// is reached, ends the chain at the last response with a note; the hops already sent are not
/// repeated.
async fn follow_redirects(
    shared: &AttackShared<'_>,
    req: &ReplayRequest,
    first: ReplayResponse,
    tested: &[Slot],
) -> (ReplayResponse, Option<String>) {
    let ctx = shared.ctx;
    let rules = FollowRules {
        mode: shared.pool.redirects,
        max_hops: MAX_REDIRECT_HOPS,
        cookies: ReplayOptions::default().redirect_cookies,
    };
    let (mut current, mut response) = (req.clone(), first);
    // What a redirect may fill: the address and new cookies are the server's.
    let written = WrittenHandles::of(&req.url, &req.headers, &req.body).without_url();
    let mut hops = 0;
    loop {
        hops += 1;
        let next = match next_hop(
            &current,
            response.status_code,
            &response.headers,
            rules,
            ctx.policy,
            hops,
        ) {
            NextHop::Follow(next) => next,
            NextHop::Stop(RedirectStop::HopLimit) => {
                let note = format!("Stopped after {MAX_REDIRECT_HOPS} redirects.");
                return (response, Some(note));
            }
            NextHop::Stop(RedirectStop::CrossHost) => {
                let note = "Redirect not followed: it goes to another site.";
                return (response, Some(note.to_string()));
            }
            NextHop::Stop(RedirectStop::OutOfScope) => {
                let note = "Redirect not followed: its target is out of scope.";
                return (response, Some(note.to_string()));
            }
            NextHop::Stop(RedirectStop::InvalidLocation) => {
                let note = "Redirect not followed: its Location is not a usable address.";
                return (response, Some(note.to_string()));
            }
            NextHop::Stop(_) => return (response, None),
        };
        let reserved = shared
            .hops
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |hops| {
                (hops < shared.hop_cap).then_some(hops + 1)
            })
            .and_then(|_| {
                shared
                    .sent
                    .try_update(Ordering::Relaxed, Ordering::Relaxed, |sent| {
                        (sent < shared.ceiling).then_some(sent + 1)
                    })
            });
        if reserved.is_err() {
            let note = "Redirect not followed: the attack's request limit is reached.";
            return (response, Some(note.to_string()));
        }
        let host = host_of(&next.url);
        let Some(_slot) = pace(shared, &host).await else {
            let note = "Redirect not followed: the attack was stopped.";
            return (response, Some(note.to_string()));
        };
        let options = send_options(ctx, tested);
        match shared
            .control
            .in_flight(replay_written(
                &next,
                ctx.policy,
                ctx.store,
                options,
                written.clone(),
            ))
            .await
        {
            Ok(answer) => {
                if !host.is_empty() {
                    ctx.pacer.record_status(
                        &host,
                        answer.status_code,
                        answer.headers.get("retry-after"),
                    );
                }
                current = next;
                response = answer;
            }
            Err(err) => {
                shared.note_sign_in(&err);
                let note = format!("Redirect to {} failed: {err}", next.url);
                return (response, Some(note));
            }
        }
    }
}

/// How every request of an attack is sent.
fn send_options<'a>(ctx: AttackContext<'a>, tested: &'a [Slot]) -> ReplayOptions<'a> {
    ReplayOptions {
        blobs: ctx.blobs,
        bus: ctx.bus,
        tool_source: ToolSource::Intruder,
        typed_target: true,
        sessions: ctx.sessions,
        login: LoginUse::Rules,
        tested,
        ..ReplayOptions::default()
    }
}

/// What came of one request of the attack.
struct Sent {
    row: IntruderRow,
    /// What the ranking compares; none for a request that was not sent.
    sample: Option<Sample>,
    response: Option<ReplayResponse>,
}

impl Sent {
    fn unsent(row: IntruderRow) -> Self {
        Self {
            row,
            sample: None,
            response: None,
        }
    }
}

/// Send request `index` of the attack. With tags it is made again once the pacer lets it go, so
/// that a time in it is the time it is sent at.
async fn send_one(shared: &AttackShared<'_>, index: usize, planned: Planned) -> Sent {
    let ctx = shared.ctx;
    let unsent = |(url, why): (String, String)| {
        Sent::unsent(IntruderRow::failed(
            index,
            planned.payloads.clone(),
            url,
            why,
        ))
    };
    let make = || {
        let item = planned
            .render(shared.compiled, shared.cfg)
            .map_err(|why| (shared.cfg.url_template.clone(), why.to_string()))?;
        match ctx.policy.evaluate_url(&item.url, ActionRisk::Active) {
            PolicyDecision::Allow => Ok(item),
            PolicyDecision::Deny { reason } | PolicyDecision::RequireApproval { reason } => {
                Err((item.url, reason))
            }
        }
    };
    let mut item = match make() {
        Ok(item) => item,
        Err(why) => return unsent(why),
    };
    let host = host_of(&item.url);
    let Some(slot) = pace(shared, &host).await else {
        return unsent((item.url, "Stopped before it was sent.".to_string()));
    };
    if shared.cfg.tags {
        item = match make() {
            Ok(item) => item,
            Err(why) => return unsent(why),
        };
    }
    let ExpandedIntruderRequest {
        payloads,
        method,
        url,
        headers,
        body,
        tested,
    } = item;
    shared.sent.fetch_add(1, Ordering::Relaxed);
    let req = ReplayRequest {
        method,
        url: url.clone(),
        headers,
        body,
    };
    let mut attempt = 0u8;
    let outcome = loop {
        let options = send_options(ctx, &tested);
        match shared
            .control
            .in_flight(replay_with_options(&req, ctx.policy, ctx.store, options))
            .await
        {
            Ok(resp) => break Ok(resp),
            // Sent already: a retry would send it twice. A login is never retried.
            Err(err @ (ReplayError::Unrecorded { .. } | ReplayError::SignIn { .. })) => {
                break Err(err);
            }
            Err(err) if attempt < shared.pool.retries => {
                attempt += 1;
                if !shared
                    .sleep(Duration::from_millis(250 * u64::from(attempt)))
                    .await
                {
                    break Err(err);
                }
            }
            Err(err) => break Err(err),
        }
    };
    let resp = match outcome {
        Ok(resp) => resp,
        Err(err) => {
            shared.note_sign_in(&err);
            let mut row = IntruderRow::failed(index, payloads, url, err.to_string());
            if let ReplayError::SignIn {
                answer: Some(answer),
                ..
            } = &err
            {
                row.status_code = Some(answer.status_code);
                row.response_bytes = answer.body.len();
                row.traffic_id = Some(answer.traffic_id);
            }
            if let ReplayError::Unrecorded {
                status_code,
                traffic_id,
                ..
            } = err
            {
                row.status_code = Some(status_code);
                row.traffic_id = traffic_id;
            }
            // A request given up on at a stop says nothing about the target, and an answer that
            // could not be recorded is not a missing one.
            let unanswered = row.status_code.is_none() && !shared.control.is_stopped();
            let sample = unanswered.then(Sample::unanswered);
            return Sent {
                row,
                sample,
                response: None,
            };
        }
    };
    if !host.is_empty() {
        ctx.pacer
            .record_status(&host, resp.status_code, resp.headers.get("retry-after"));
    }
    // Each redirect hop takes its own room on its host.
    drop(slot);
    // Only the first request is retried: a retry would send the whole chain again.
    let (resp, chain_note) = if shared.pool.redirects == RedirectMode::Never {
        (resp, None)
    } else {
        follow_redirects(shared, &req, resp, &tested).await
    };
    let throttled = shared.pool.throttle_statuses.contains(&resp.status_code);
    let current = shared.throttle_ms.load(Ordering::Relaxed);
    let next = if throttled {
        (current * 2).clamp(500, MAX_THROTTLE_DELAY_MS)
    } else {
        current / 2
    };
    shared.throttle_ms.store(next, Ordering::Relaxed);

    let len = resp.body.len();
    let (baseline_status, _) = *shared
        .baseline
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get_or_insert((resp.status_code, len));
    let (matches, extracts, reflected) = shared.grep.inspect(&resp, &payloads);
    let sample = Sample::of(&resp, &payloads);
    let row = IntruderRow {
        index,
        payloads,
        url,
        status_code: Some(resp.status_code),
        response_bytes: len,
        duration_ms: resp.duration_ms,
        traffic_id: Some(resp.traffic_id),
        anomaly: baseline_status != resp.status_code,
        odd: None,
        error: None,
        matches,
        extracts,
        reflected,
        chain_stop: chain_note,
    };
    Sent {
        row,
        sample: Some(sample),
        response: Some(resp),
    }
}

/// The `Host` a template takes when its target moves from the origin `old` to `new` (both
/// `scheme://host[:port]`); `None` when `value` did not name `old`.
#[must_use]
pub fn retargeted_host(value: &str, old: &str, new: &str) -> Option<String> {
    let bare = |scheme: &str, authority: &str| {
        let default = if scheme == "https" { ":443" } else { ":80" };
        authority
            .strip_suffix(default)
            .unwrap_or(authority)
            .to_ascii_lowercase()
    };
    let (old_scheme, old_authority) = old.split_once("://")?;
    let (new_scheme, new_authority) = new.split_once("://")?;
    (bare(old_scheme, value.trim()) == bare(old_scheme, old_authority))
        .then(|| bare(new_scheme, new_authority))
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
    let _work = policy::stop::begin(policy::stop::WorkKind::Intruder);
    let failed_run = |rows: Vec<IntruderRow>| IntruderRunResult {
        total_sent: 0,
        asked: RequestTotal::default(),
        baseline_status: None,
        baseline_bytes: 0,
        rows,
        stopped: false,
        sign_in: None,
    };
    let prepared = resolve_payload_lists(attack).and_then(|cfg| {
        let chain = chain_plan(attack, &cfg)?;
        let items = checked_plan(&cfg)?;
        let grep = CompiledGrep::compile(&attack.grep)?;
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

    let compiled = CompiledTemplates::compile(&cfg);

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
                let url = item
                    .render(&compiled, &cfg)
                    .map_or_else(|_| cfg.url_template.clone(), |made| made.url);
                IntruderRow::failed(idx + 1, item.payloads, url, reason.clone())
            })
            .collect();
        rows.iter().for_each(&mut on_row);
        return failed_run(rows);
    }

    let pause_on_match = attack.grep.pause_on_match;
    let ceiling =
        cfg.max_requests.clamp(1, MAX_INTRUDER_REQUESTS) + usize::from(attack.send_baseline);
    let shared = AttackShared {
        ctx,
        cfg: &cfg,
        compiled: &compiled,
        control,
        pool: &attack.pool,
        grep,
        baseline: Mutex::new(None),
        throttle_ms: AtomicU64::new(0),
        sent: AtomicUsize::new(0),
        asked: {
            let planned = chain.as_ref().map_or(items.len(), ChainPlan::planned);
            request_total(attack, &cfg, planned).unwrap_or(RequestTotal {
                count: planned,
                at_least: true,
            })
        },
        ceiling,
        hop_cap: if chain.is_some() {
            ceiling
        } else {
            ceiling.saturating_sub(items.len() + usize::from(attack.send_baseline))
        },
        hops: AtomicUsize::new(0),
        sign_in: Mutex::new(None),
    };
    let mut rows = Vec::with_capacity(items.len() + 1);
    let mut ranker = Ranker::default();
    let mut record = |row: IntruderRow, sample: Option<Sample>, rows: &mut Vec<IntruderRow>| {
        if pause_on_match && row.matches.contains(&true) {
            control.pause();
        }
        on_row(&row);
        // The baseline is what the others are compared with, not one of them.
        if row.index > 0
            && let Some(sample) = sample
        {
            ranker.add(row.index, sample);
        }
        rows.push(row);
    };

    if attack.send_baseline && control.proceed().await {
        let row = send_one(&shared, 0, Planned::baseline()).await.row;
        record(row, None, &mut rows);
    }
    if let Some(plan) = chain {
        // One request at a time, whatever the pool's concurrency: each payload comes from
        // the response before.
        let mut index = 0;
        'runs: for run in &plan.runs {
            let mut payload = run.first.clone();
            let mut seen = ChainSeen::new(plan.rule.stop_on_duplicate());
            seen.insert(plan.rule.initial());
            seen.insert(&payload);
            for step in 0..run.limit {
                if shared.signed_out() || !control.proceed().await {
                    break 'runs;
                }
                index += 1;
                let value = |fill: &Fill| match fill {
                    Fill::Default => None,
                    Fill::Chain => Some(payload.clone()),
                    Fill::Fixed(v) => Some(v.clone()),
                    Fill::Step(list) => Some(list.get(step).cloned().unwrap_or_default()),
                };
                // The row lists the chain's payload once, even where it fills every position.
                let first_chain = run.fill.iter().position(|f| matches!(f, Fill::Chain));
                let values: Vec<String> = run
                    .fill
                    .iter()
                    .enumerate()
                    .filter(|&(p, f)| !matches!(f, Fill::Chain) || Some(p) == first_chain)
                    .filter_map(|(_, f)| value(f))
                    .collect();
                let planned = Planned {
                    payloads: values,
                    values: Values::Given(run.fill.iter().map(value).collect()),
                };
                let Sent {
                    mut row,
                    sample,
                    response,
                } = send_one(&shared, index, planned).await;
                let next = match response {
                    Some(resp) => {
                        let headers: String = resp
                            .headers
                            .iter()
                            .map(|(name, value)| format!("{name}: {value}\n"))
                            .collect();
                        next_chain_payload(
                            &plan,
                            run.base.as_deref(),
                            &headers,
                            &resp.body_utf8,
                            &mut seen,
                        )
                    }
                    None => Err("there is no response to take the next payload from".into()),
                };
                let end = match next {
                    Ok(next) if step + 1 < run.limit => {
                        payload = next;
                        None
                    }
                    Ok(_) => Some(run.limit_reason.clone()),
                    Err(reason) => Some(reason),
                };
                let ended = end.is_some();
                let stopped = end.map(|reason| format!("{} stopped: {reason}.", run.name));
                row.chain_stop = match (row.chain_stop.take(), stopped) {
                    (Some(redirect), Some(chain)) => Some(format!("{redirect} {chain}")),
                    (redirect, chain) => redirect.or(chain),
                };
                record(row, sample, &mut rows);
                if ended {
                    break;
                }
            }
        }
        return finish_run(&shared, rows, ranker, control).await;
    }
    let mut queue = items.into_iter().enumerate();
    // Without an explicit baseline the first response is the anomaly reference, so send it
    // alone before fanning out.
    if !attack.send_baseline
        && let Some((idx, item)) = queue.next()
        && !shared.signed_out()
        && control.proceed().await
    {
        let sent = send_one(&shared, idx + 1, item).await;
        record(sent.row, sent.sample, &mut rows);
    }
    let concurrency = attack.pool.concurrency.clamp(1, MAX_INTRUDER_CONCURRENCY);
    let shared_ref = &shared;
    let mut in_flight = futures_util::stream::iter(queue.map(|(idx, item)| async move {
        if !shared_ref.signed_out() && control.proceed().await {
            let sent = send_one(shared_ref, idx + 1, item).await;
            Some((sent.row, sent.sample))
        } else {
            None
        }
    }))
    .buffer_unordered(concurrency);
    while let Some(sent) = in_flight.next().await {
        if let Some((row, sample)) = sent {
            record(row, sample, &mut rows);
        }
    }
    drop(in_flight);
    finish_run(&shared, rows, ranker, control).await
}

/// The run's result, finished or stopped: its rows in order, ranked, and the baseline.
async fn finish_run(
    shared: &AttackShared<'_>,
    mut rows: Vec<IntruderRow>,
    ranker: Ranker,
    control: &AttackControl,
) -> IntruderRunResult {
    rows.sort_by_key(|row| row.index);
    let baseline = *shared
        .baseline
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let status = baseline.map(|(status, _)| status);
    // Off the runtime's own threads: the proxy answers on them while a long attack is ranked.
    // Should it fail, the rows are there without their scores.
    let verdicts = tokio::task::spawn_blocking(move || ranker.finish(status))
        .await
        .unwrap_or_default();
    for verdict in verdicts {
        if let Ok(at) = rows.binary_search_by_key(&verdict.id, |row| row.index) {
            let row = &mut rows[at];
            row.anomaly = verdict.flagged || row.error.is_some();
            row.odd = Some(verdict.odd);
        }
    }
    IntruderRunResult {
        total_sent: shared.sent.load(Ordering::Relaxed),
        asked: shared.asked,
        baseline_status: status,
        baseline_bytes: baseline.map_or(0, |(_, bytes)| bytes),
        rows,
        stopped: control.is_stopped(),
        sign_in: shared
            .sign_in
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::payloads::{ProcessingRule, RecursiveGrep};
    use policy::PaceConfig;
    use std::net::SocketAddr;
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::TcpListener;

    type Answer = Arc<dyn Fn(&str) -> String + Send + Sync>;

    /// A loopback server that records each request target (path and query) and answers it
    /// with `answer(target)` as the body.
    async fn token_server(
        answer: Answer,
    ) -> std::io::Result<(
        SocketAddr,
        Arc<Mutex<Vec<String>>>,
        tokio::task::JoinHandle<()>,
    )> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&seen);
        let server = tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let answer = Arc::clone(&answer);
                let log = Arc::clone(&log);
                tokio::spawn(async move {
                    let mut head = Vec::new();
                    let mut buf = [0u8; 1024];
                    loop {
                        let Ok(n) = sock.read(&mut buf).await else {
                            return;
                        };
                        if n == 0 {
                            break;
                        }
                        head.extend_from_slice(&buf[..n]);
                        if head.windows(4).any(|w| w == b"\r\n\r\n") {
                            break;
                        }
                    }
                    let head = String::from_utf8_lossy(&head);
                    let target = head
                        .split_whitespace()
                        .nth(1)
                        .unwrap_or_default()
                        .to_string();
                    let body = answer(&target);
                    log.lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .push(target);
                    let reply = format!(
                        "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(reply.as_bytes()).await;
                });
            }
        });
        Ok((addr, seen, server))
    }

    fn query(target: &str, key: &str) -> String {
        target
            .split_once('?')
            .map(|(_, q)| q)
            .unwrap_or_default()
            .split('&')
            .find_map(|pair| pair.strip_prefix(&format!("{key}=")))
            .unwrap_or_default()
            .to_string()
    }

    fn grep(initial: &str, stop_on_duplicate: bool) -> PayloadSet {
        PayloadSet {
            source: PayloadSource::RecursiveGrep(RecursiveGrep {
                initial: initial.into(),
                start_after: "next=".into(),
                end_at: String::new(),
                regex: String::new(),
                stop_on_duplicate,
                exclude_headers: true,
            }),
            processing: Vec::new(),
            url_encode_chars: Some(String::new()),
        }
    }

    fn chain_attack(
        url_template: String,
        mode: IntruderMode,
        payload_sets: Vec<PayloadSet>,
        max_requests: usize,
    ) -> IntruderAttack {
        IntruderAttack {
            request: IntruderConfig {
                method: "GET".into(),
                url_template,
                headers: HeaderList::new(),
                body_template: String::new(),
                mode,
                payload_lists: Vec::new(),
                max_requests,
                tags: false,
            },
            payload_sets,
            grep: GrepSettings::default(),
            pool: ResourcePool {
                concurrency: 8,
                ..ResourcePool::default()
            },
            send_baseline: false,
        }
    }

    /// Runs `attack` against the server at `addr`; the targets it sent and the result.
    async fn run_chain(
        attack: &IntruderAttack,
        addr: SocketAddr,
        seen: &Arc<Mutex<Vec<String>>>,
    ) -> Result<(Vec<String>, IntruderRunResult), Box<dyn std::error::Error>> {
        seen.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
        let policy = ScopePolicy::new(vec![addr.to_string()], vec![], true);
        let pacer = EgressPacer::new(PaceConfig {
            requests_per_second: 1000.0,
            burst: 1000.0,
        });
        let store = WorkspaceStore::open_in_memory()?;
        let ctx = AttackContext {
            policy: &policy,
            pacer: &pacer,
            store: &store,
            blobs: None,
            bus: None,
            sessions: None,
        };
        let result = run_intruder_attack(attack, ctx, &AttackControl::default(), |_| {}).await;
        let sent = seen
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        Ok((sent, result))
    }

    /// Answers `next=<value>x` for the one value of `a`, `b` or `t` that is not its default
    /// (upper case), until the value is three characters long.
    fn grow_token() -> Answer {
        Arc::new(|target: &str| {
            let value = ["a", "b", "t"]
                .iter()
                .map(|k| query(target, k))
                .find(|v| !v.is_empty() && v.chars().all(|c| c.is_ascii_lowercase()));
            match value {
                Some(v) if v.len() < 3 => format!("next={v}x"),
                _ => "done".into(),
            }
        })
    }

    #[tokio::test]
    async fn sniper_runs_one_chain_per_position_from_the_initial_payload()
    -> Result<(), Box<dyn std::error::Error>> {
        let (addr, seen, server) = token_server(grow_token()).await?;
        let attack = chain_attack(
            format!("http://{addr}/p?a=§A§&b=§B§"),
            IntruderMode::Sniper,
            vec![grep("t", false)],
            10,
        );
        let preview = preview_intruder_attack(&attack);
        assert_eq!(preview.error, None);
        assert_eq!(preview.planned_requests, 10, "5 for each position's chain");
        assert!(preview.one_at_a_time);
        let (sent, result) = run_chain(&attack, addr, &seen).await?;
        server.abort();
        assert_eq!(
            sent,
            [
                "/p?a=t&b=B",
                "/p?a=tx&b=B",
                "/p?a=txx&b=B",
                "/p?a=A&b=t",
                "/p?a=A&b=tx",
                "/p?a=A&b=txx",
            ]
        );
        let stops: Vec<(usize, Option<&str>)> = result
            .rows
            .iter()
            .map(|r| (r.index, r.chain_stop.as_deref()))
            .collect();
        let no_next = "the response has no next payload for the recursive grep rule.";
        assert_eq!(
            stops,
            [
                (1, None),
                (2, None),
                (3, Some(&*format!("Chain at position 1 stopped: {no_next}"))),
                (4, None),
                (5, None),
                (6, Some(&*format!("Chain at position 2 stopped: {no_next}"))),
            ]
        );
        assert_eq!(result.rows[4].payloads, ["tx"]);
        Ok(())
    }

    #[tokio::test]
    async fn cluster_bomb_chains_the_last_set_and_refuses_any_other()
    -> Result<(), Box<dyn std::error::Error>> {
        let (addr, seen, server) = token_server(grow_token()).await?;
        let users = PayloadSet {
            source: PayloadSource::List {
                items: vec!["alice".into(), "bob".into()],
            },
            processing: Vec::new(),
            url_encode_chars: Some(String::new()),
        };
        let mut attack = chain_attack(
            format!("http://{addr}/c?u=§U§&t=§T§"),
            IntruderMode::ClusterBomb,
            vec![users.clone(), grep("tx", false)],
            10,
        );
        assert_eq!(preview_intruder_attack(&attack).planned_requests, 10);
        let (sent, result) = run_chain(&attack, addr, &seen).await?;
        assert_eq!(
            sent,
            [
                "/c?u=alice&t=tx",
                "/c?u=alice&t=txx",
                "/c?u=bob&t=tx",
                "/c?u=bob&t=txx",
            ]
        );
        assert_eq!(result.rows[3].payloads, ["bob", "txx"]);
        assert!(
            result.rows[1]
                .chain_stop
                .as_deref()
                .is_some_and(|s| s.starts_with("Chain for alice stopped: "))
        );

        attack.payload_sets = vec![grep("tx", false), users];
        let preview = preview_intruder_attack(&attack);
        let refusal = "recursive grep in a Cluster bomb attack must be the last payload set (set 2), the one that changes fastest; set 1 uses it";
        assert_eq!(preview.error.as_deref(), Some(refusal));
        assert_eq!(preview.planned_requests, 0);
        let (sent, result) = run_chain(&attack, addr, &seen).await?;
        server.abort();
        assert!(sent.is_empty(), "nothing is sent: {sent:?}");
        assert_eq!(result.total_sent, 0);
        assert_eq!(result.rows.len(), 1);
        assert_eq!(result.rows[0].error.as_deref(), Some(refusal));
        Ok(())
    }

    #[tokio::test]
    async fn a_repeated_payload_stops_the_chain_only_when_asked()
    -> Result<(), Box<dyn std::error::Error>> {
        // `t` leads to `u` and `u` back to `t`: a cycle, not only the same value twice running.
        let (addr, seen, server) = token_server(Arc::new(|target: &str| {
            if target.ends_with("/t") {
                "next=u".into()
            } else {
                "next=t".into()
            }
        }))
        .await?;
        let url = format!("http://{addr}/d/§x§");
        let attack = chain_attack(url.clone(), IntruderMode::Sniper, vec![grep("t", true)], 4);
        let (sent, result) = run_chain(&attack, addr, &seen).await?;
        assert_eq!(sent, ["/d/t", "/d/u"]);
        assert_eq!(
            result.rows[1].chain_stop.as_deref(),
            Some("Chain stopped: the response gave back 't', a payload this chain already used.")
        );

        let attack = chain_attack(url, IntruderMode::Sniper, vec![grep("t", false)], 4);
        let (sent, result) = run_chain(&attack, addr, &seen).await?;
        server.abort();
        assert_eq!(sent, ["/d/t", "/d/u", "/d/t", "/d/u"]);
        assert_eq!(
            result.rows[3].chain_stop.as_deref(),
            Some("Chain stopped: the request limit (4) is reached.")
        );
        assert!(result.rows[..3].iter().all(|r| r.chain_stop.is_none()));
        Ok(())
    }

    #[tokio::test]
    async fn an_oversize_extracted_value_stops_the_chain() -> Result<(), Box<dyn std::error::Error>>
    {
        // 3 MiB on one line, under the 4 MiB a response body is decoded to text up to.
        let huge: Answer = Arc::new(|_: &str| format!("next={}", "a".repeat(3 * 1024 * 1024)));
        let (addr, seen, server) = token_server(huge).await?;
        let attack = chain_attack(
            format!("http://{addr}/h/§x§"),
            IntruderMode::Sniper,
            vec![grep("t", true)],
            50,
        );
        let (sent, result) = run_chain(&attack, addr, &seen).await?;
        server.abort();
        assert_eq!(sent, ["/h/t"]);
        assert_eq!(result.rows.len(), 1);
        assert_eq!(
            result.rows[0].chain_stop.as_deref(),
            Some(&*format!(
                "Chain stopped: the extracted value is longer than {MAX_RECURSIVE_GREP_BYTES} bytes."
            ))
        );
        Ok(())
    }

    fn plan_for(attack: &IntruderAttack) -> Result<ChainPlan, String> {
        chain_plan(attack, &resolve_payload_lists(attack)?)?.ok_or_else(|| "no chain".into())
    }

    #[test]
    fn seen_values_are_fixed_size_hashes_kept_only_when_asked() -> Result<(), String> {
        let url = "http://127.0.0.1:1/s/§x§".to_string();
        for track in [true, false] {
            let attack = chain_attack(
                url.clone(),
                IntruderMode::Sniper,
                vec![grep("t", track)],
                10,
            );
            let plan = plan_for(&attack)?;
            let mut seen = ChainSeen::new(plan.rule.stop_on_duplicate());
            for i in 0..10_000 {
                let next = next_chain_payload(&plan, None, "", &format!("next=v{i}"), &mut seen)?;
                assert_eq!(next, format!("v{i}"));
            }
            // The type pins each entry to a 64-bit hash, whatever the value's length.
            let hashes: Option<&HashSet<u64>> = seen.hashes.as_ref();
            assert_eq!(hashes.map(HashSet::len), track.then_some(10_000));
            assert_eq!(
                next_chain_payload(&plan, None, "", "next=v42", &mut seen).is_err(),
                track,
                "a repeat stops the chain only when asked"
            );
            let over = format!("next={}", "v".repeat(MAX_RECURSIVE_GREP_BYTES + 1));
            assert_eq!(
                next_chain_payload(&plan, None, "", &over, &mut seen),
                Err(format!(
                    "the extracted value is longer than {MAX_RECURSIVE_GREP_BYTES} bytes"
                ))
            );
        }
        Ok(())
    }

    #[test]
    fn a_plan_of_thousands_of_chains_compiles_its_processing_once() -> Result<(), String> {
        let users = PayloadSet {
            source: PayloadSource::List {
                items: (0..2_000).map(|n| format!("u{n}")).collect(),
            },
            processing: Vec::new(),
            url_encode_chars: Some(String::new()),
        };
        let mut chained = grep("t", true);
        chained.processing = vec![ProcessingRule::MatchReplace {
            pattern: "t+".into(),
            replacement: "x".into(),
        }];
        let attack = chain_attack(
            "http://127.0.0.1:1/c?u=§U§&t=§T§".into(),
            IntruderMode::ClusterBomb,
            vec![users, chained],
            MAX_INTRUDER_REQUESTS,
        );
        let cfg = resolve_payload_lists(&attack)?;
        let before = crate::payloads::chain_compilations();
        let plan = chain_plan(&attack, &cfg)?.ok_or("no chain")?;
        assert_eq!(crate::payloads::chain_compilations() - before, 1);
        assert_eq!(plan.runs.len(), 2_000);
        assert!(plan.runs.iter().all(|r| r.first == "x" && r.limit == 5));
        Ok(())
    }

    #[tokio::test]
    async fn processing_and_the_skip_rule_apply_to_each_extracted_payload()
    -> Result<(), Box<dyn std::error::Error>> {
        let calls = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&calls);
        let (addr, seen, server) = token_server(Arc::new(move |_: &str| {
            let n = counter.fetch_add(1, Ordering::SeqCst);
            format!("next={}", ["one", "two", "stop"].get(n).unwrap_or(&"more"))
        }))
        .await?;
        let mut set = grep("t", true);
        set.processing = vec![
            ProcessingRule::Prefix { value: "x-".into() },
            ProcessingRule::Case {
                case: crate::payloads::CaseRule::Upper,
            },
            ProcessingRule::SkipIfMatches {
                pattern: "STOP".into(),
            },
        ];
        let mut attack = chain_attack(
            format!("http://{addr}/v/§x§"),
            IntruderMode::BatteringRam,
            vec![set],
            50,
        );
        let (sent, result) = run_chain(&attack, addr, &seen).await?;
        assert_eq!(sent, ["/v/X-T", "/v/X-ONE", "/v/X-TWO"]);
        assert_eq!(
            result.rows[2].chain_stop.as_deref(),
            Some("Chain stopped: the skip rule dropped the next payload 'stop'.")
        );

        if let PayloadSource::RecursiveGrep(rule) = &mut attack.payload_sets[0].source {
            rule.initial = "stop".into();
        }
        assert_eq!(
            preview_intruder_attack(&attack).error.as_deref(),
            Some(
                "payload set 1: the skip rule drops the initial payload, so the chain cannot start"
            )
        );
        server.abort();
        Ok(())
    }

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
                tags: false,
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
            tags: false,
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
            tags: false,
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
            tags: false,
        };
        let locked = ScopePolicy::new(vec!["127.0.0.1".to_string()], vec![], true)
            .with_passive_only_lock(true);
        let pacer = EgressPacer::from_profile(policy::NoiseProfile::Balanced);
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

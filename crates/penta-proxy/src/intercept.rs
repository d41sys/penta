//! Interactive HTTP request/response breakpoint & intercept queue.
//!
//! Request and response interception switch on independently. Which exchanges pause is decided
//! by an ordered rule list: the first enabled rule that applies to the phase and matches decides
//! (include = hold, exclude = pass). When no rule matches, the message is held unless the phase
//! has at least one enabled include rule, in which case include rules act as an allowlist.
//! The "in scope only" switch passes out-of-scope messages before any rule runs. A response the
//! operator asked for ("intercept the response to this request") is held regardless of both.

use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use penta_core::{Actor, EventBus, EventKind, HeaderList};
use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::sync::oneshot;

pub const DEFAULT_MAX_PENDING_INTERCEPTS: usize = 128;
/// Recent decisions kept for the Intercept history list; older ones are dropped.
pub const MAX_INTERCEPT_HISTORY: usize = 200;
/// Extensions the default "static files" exclude rule passes without holding.
pub const STATIC_FILE_EXTENSIONS: &[&str] = &[
    "gif", "jpg", "jpeg", "png", "svg", "ico", "webp", "css", "js", "mjs", "map", "woff", "woff2",
    "ttf", "otf", "eot", "mp4", "webm",
];
/// Id of the default static-files exclude rule.
pub const STATIC_FILES_RULE_ID: &str = "default-static-files";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InterceptPhase {
    Request,
    Response,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InterceptRuleAction {
    /// Hold matching messages.
    Include,
    /// Let matching messages through without pausing.
    Exclude,
}

/// Which phase a rule is evaluated in.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InterceptRuleScope {
    Request,
    Response,
    #[default]
    Both,
}

impl InterceptRuleScope {
    const fn covers(self, phase: InterceptPhase) -> bool {
        matches!(
            (self, phase),
            (Self::Both, _)
                | (Self::Request, InterceptPhase::Request)
                | (Self::Response, InterceptPhase::Response)
        )
    }
}

const fn default_true() -> bool {
    true
}

/// One operator-defined intercept rule. Every condition that is set must match (AND);
/// unset conditions match anything.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InterceptRule {
    pub id: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub action: InterceptRuleAction,
    #[serde(default)]
    pub applies_to: InterceptRuleScope,
    /// Case-insensitive regex over `host:port`.
    #[serde(default)]
    pub host_regex: Option<String>,
    /// Any of these methods (case-insensitive). Empty matches every method.
    #[serde(default)]
    pub methods: Vec<String>,
    /// Regex over the path including the query string.
    #[serde(default)]
    pub path_regex: Option<String>,
    /// File extensions of the last path segment, with or without the leading dot.
    #[serde(default)]
    pub extensions: Vec<String>,
    /// Require the request to carry (or not carry) query or body parameters.
    #[serde(default)]
    pub has_params: Option<bool>,
    /// Response only: case-insensitive regex over the response `Content-Type`.
    #[serde(default)]
    pub content_type_regex: Option<String>,
    /// Response only: comma-separated codes, classes or ranges, e.g. `302, 4xx, 500-599`.
    #[serde(default)]
    pub status_codes: Option<String>,
    /// Only match hosts inside the workspace scope.
    #[serde(default)]
    pub only_in_scope: bool,
    /// Response only: whether the operator held the request of this exchange.
    #[serde(default)]
    pub request_intercepted: Option<bool>,
}

impl InterceptRule {
    /// A rule with no conditions; set the ones you need.
    #[must_use]
    pub fn new(id: impl Into<String>, action: InterceptRuleAction) -> Self {
        Self {
            id: id.into(),
            enabled: true,
            action,
            applies_to: InterceptRuleScope::Both,
            host_regex: None,
            methods: Vec::new(),
            path_regex: None,
            extensions: Vec::new(),
            has_params: None,
            content_type_regex: None,
            status_codes: None,
            only_in_scope: false,
            request_intercepted: None,
        }
    }
}

/// Rules a workspace starts with: static files pass without holding.
#[must_use]
pub fn default_intercept_rules() -> Vec<InterceptRule> {
    let mut static_files = InterceptRule::new(STATIC_FILES_RULE_ID, InterceptRuleAction::Exclude);
    static_files.extensions = STATIC_FILE_EXTENSIONS
        .iter()
        .map(|e| (*e).to_string())
        .collect();
    vec![static_files]
}

#[derive(Debug, thiserror::Error)]
pub enum InterceptRuleError {
    #[error("rule {position}: invalid {field} regex: {source}")]
    Regex {
        position: usize,
        field: &'static str,
        #[source]
        source: regex::Error,
    },
    #[error("rule {position}: invalid status pattern '{pattern}' (use 404, 4xx or 500-599)")]
    Status { position: usize, pattern: String },
}

/// Why an operator resolution was refused; the message stays held.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum InterceptResolveError {
    #[error("Intercept #{0} is no longer pending.")]
    NotPending(u64),
    #[error(
        "Intercept #{id} is held for {held}; the edit points it at {edited}. Intercept forwards to the held target only: send it to Repeater to aim at another host."
    )]
    TargetChanged {
        id: u64,
        held: String,
        edited: String,
    },
}

/// Facts about the exchange that rules can test, independent of the phase being paused.
#[derive(Debug, Clone, Copy)]
pub struct InterceptExchange<'a> {
    pub method: &'a str,
    /// `host:port`
    pub host: &'a str,
    /// Origin-form path with query.
    pub path: &'a str,
    /// `http` or `https`, from the upstream TLS choice.
    pub scheme: &'a str,
    pub in_scope: bool,
    pub has_params: bool,
    /// Response phase: the request of this exchange was held by the operator.
    pub request_intercepted: bool,
    /// Response phase: the operator asked to hold this response whatever the switches and rules say.
    pub intercept_response: bool,
    /// `HTTP/1.1` or `HTTP/2`: the browser's version for a request, the upstream's for a response.
    pub http_version: &'a str,
    /// Response phase: the request as it went upstream, shown next to the held response.
    pub request: Option<ExchangeRequest<'a>>,
}

/// The request half of an exchange whose response is being paused.
#[derive(Debug, Clone, Copy)]
pub struct ExchangeRequest<'a> {
    pub headers: &'a HeaderList,
    pub body: &'a [u8],
}

/// The request a held response answers, exactly as it was sent upstream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeldRequest {
    pub headers: HeaderList,
    /// Standard base64 of the sent body.
    pub body_b64: String,
    /// The body as text when it is UTF-8; `None` for binary bodies.
    pub body_text: Option<String>,
    /// The operator held (and possibly edited) this request before it went upstream.
    pub was_held: bool,
}

/// Snapshot of a live HTTP message paused waiting for operator decision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingIntercept {
    pub id: u64,
    pub phase: InterceptPhase,
    pub method: String,
    /// `http` or `https`.
    pub scheme: String,
    /// `host:port`
    pub host: String,
    pub path: String,
    pub status_code: Option<u16>,
    pub headers: HeaderList,
    /// Exact held bytes (after unpacking a compressed response), standard base64.
    pub body_b64: String,
    /// The body as text when it is UTF-8; `None` for binary bodies.
    pub body_text: Option<String>,
    /// `HTTP/1.1` or `HTTP/2`: the browser's version for a request, the upstream's for a response.
    pub http_version: String,
    /// When the message was held, Unix milliseconds.
    pub held_at_ms: u64,
    /// Response phase: the request it answers. `method`, `host` and `path` are that request's.
    pub request: Option<HeldRequest>,
}

/// Operator resolution for a paused HTTP message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum InterceptResolution {
    Forward {
        /// Request phase only: hold the response to this request even if responses are off.
        #[serde(default)]
        intercept_response: bool,
    },
    Modify {
        /// Request phase only: replacement HTTP method.
        #[serde(default)]
        method: Option<String>,
        /// Request phase only: origin-form path, or an absolute URL naming the held target.
        #[serde(default)]
        path: Option<String>,
        #[serde(default)]
        status_code: Option<u16>,
        headers: HeaderList,
        /// Standard base64 of the replacement body; `None` sends the held bytes unchanged.
        #[serde(default)]
        body_b64: Option<String>,
        /// Request phase only: hold the response to this request even if responses are off.
        #[serde(default)]
        intercept_response: bool,
    },
    /// The client gets a 502 page naming Penta Intercept; the exchange is recorded as dropped.
    Drop {
        #[serde(default)]
        reason: String,
    },
}

impl InterceptResolution {
    /// Forward unchanged without holding the response.
    pub const FORWARD: Self = Self::Forward {
        intercept_response: false,
    };

    /// Whether the operator asked to hold the response to this request.
    #[must_use]
    pub const fn intercepts_response(&self) -> bool {
        matches!(
            self,
            Self::Forward {
                intercept_response: true
            } | Self::Modify {
                intercept_response: true,
                ..
            }
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InterceptOutcome {
    Forwarded,
    Edited,
    Dropped,
    /// The client disconnected while the message was held; nothing was sent.
    ClientGone,
}

impl InterceptOutcome {
    const fn of(resolution: &InterceptResolution) -> Self {
        match resolution {
            InterceptResolution::Forward { .. } => Self::Forwarded,
            InterceptResolution::Modify { .. } => Self::Edited,
            InterceptResolution::Drop { .. } => Self::Dropped,
        }
    }

    const fn label(self) -> &'static str {
        match self {
            Self::Forwarded => "forward",
            Self::Edited => "modify",
            Self::Dropped => "drop",
            Self::ClientGone => "client_gone",
        }
    }
}

/// One entry of the intercept decision history.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InterceptDecision {
    pub intercept_id: u64,
    pub timestamp_ms: u64,
    pub phase: InterceptPhase,
    pub method: String,
    pub host: String,
    pub path: String,
    pub status_code: Option<u16>,
    pub outcome: InterceptOutcome,
    /// Set when Penta decided without the operator: `queue_full`, `timeout`, `intercept_off`,
    /// `intercept_disabled` (its phase was switched off), `rules_changed`, `client_gone`.
    pub automatic_reason: Option<String>,
}

/// Quick exclusion built from a held message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuickExclusion {
    Host,
    Extension,
    /// The held request's directory on its host: the path up to its last `/`.
    Directory,
}

/// Whether a request carries parameters: a non-empty query string or a form/JSON body.
#[must_use]
pub fn request_has_params(path: &str, headers: &HeaderList, body: &[u8]) -> bool {
    if path.split_once('?').is_some_and(|(_, q)| !q.is_empty()) {
        return true;
    }
    !body.is_empty()
        && headers.get("content-type").is_some_and(|ct| {
            let ct = ct.to_ascii_lowercase();
            ct.contains("x-www-form-urlencoded")
                || ct.contains("multipart/form-data")
                || ct.contains("json")
        })
}

/// Exact body bytes as standard base64, the form bodies cross IPC in.
#[must_use]
pub fn encode_body_b64(body: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(body)
}

/// Decodes a standard-base64 body sent over IPC (Intercept edits, Repeater sends).
pub fn decode_body_b64(body_b64: &str) -> Result<Vec<u8>, String> {
    base64::engine::general_purpose::STANDARD
        .decode(body_b64)
        .map_err(|err| format!("body is not valid base64: {err}"))
}

/// The path rules match: dot segments, encoded separators and repeated slashes resolved (so
/// `/api/../admin` is `/admin`), the query kept. `None` when the path does not normalise.
fn rule_path(path: &str) -> Option<String> {
    let canonical = penta_policy::normalize_url_path(path).ok()?;
    let rest = path.find(['?', '#']).map_or("", |at| &path[at..]);
    Some(format!("{}{rest}", canonical.as_str()))
}

/// The directory of an origin-form path, normalised: everything up to and including the last
/// `/` (`/api/v1/users?id=1` gives `/api/v1/`, `/api/../admin/x` gives `/admin/`). `None` for
/// the root, for `*` and for anything that is not a normalisable `/` path, so "this directory"
/// never stands for a whole host.
#[must_use]
pub fn path_directory(path: &str) -> Option<String> {
    let canonical = penta_policy::normalize_url_path(path).ok()?;
    let canonical = canonical.as_str();
    // The canonical form drops a trailing slash; `/api/v1/` is its own directory.
    if path
        .split(['?', '#'])
        .next()
        .is_some_and(|p| p.ends_with('/'))
        && canonical != "/"
    {
        return Some(format!("{canonical}/"));
    }
    let end = canonical.rfind('/')?;
    (end > 0).then(|| canonical[..=end].to_string())
}

/// Lowercase extension of the last path segment, without the dot.
#[must_use]
pub fn path_extension(path: &str) -> Option<String> {
    let path = path.split(['?', '#']).next().unwrap_or_default();
    let segment = path.rsplit('/').next().unwrap_or_default();
    let (stem, ext) = segment.rsplit_once('.')?;
    (!stem.is_empty() && !ext.is_empty()).then(|| ext.to_ascii_lowercase())
}

/// Reject rule lists that contain invalid regexes or status patterns.
pub fn validate_intercept_rules(rules: &[InterceptRule]) -> Result<(), InterceptRuleError> {
    compile_rules(rules).map(drop)
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[derive(Debug, Clone, Copy)]
enum StatusMatcher {
    Range(u16, u16),
}

impl StatusMatcher {
    fn parse(raw: &str) -> Option<Self> {
        let raw = raw.trim().to_ascii_lowercase();
        if let Some((lo, hi)) = raw.split_once('-') {
            let (lo, hi) = (lo.trim().parse().ok()?, hi.trim().parse().ok()?);
            return (lo <= hi).then_some(Self::Range(lo, hi));
        }
        if let Some(class) = raw.strip_suffix("xx") {
            let digit: u16 = class.parse().ok().filter(|d| (1..=9).contains(d))?;
            return Some(Self::Range(digit * 100, digit * 100 + 99));
        }
        let code = raw.parse().ok()?;
        Some(Self::Range(code, code))
    }

    const fn matches(self, status: u16) -> bool {
        let Self::Range(lo, hi) = self;
        lo <= status && status <= hi
    }
}

#[derive(Debug)]
struct CompiledRule {
    action: InterceptRuleAction,
    applies_to: InterceptRuleScope,
    host: Option<Regex>,
    methods: Vec<String>,
    path: Option<Regex>,
    extensions: Vec<String>,
    has_params: Option<bool>,
    content_type: Option<Regex>,
    status: Vec<StatusMatcher>,
    only_in_scope: bool,
    request_intercepted: Option<bool>,
}

impl CompiledRule {
    fn compile(position: usize, rule: &InterceptRule) -> Result<Self, InterceptRuleError> {
        let regex = |field: &'static str, raw: Option<&str>, ci: bool| {
            raw.map(str::trim)
                .filter(|r| !r.is_empty())
                .map(|r| RegexBuilder::new(r).case_insensitive(ci).build())
                .transpose()
                .map_err(|source| InterceptRuleError::Regex {
                    position,
                    field,
                    source,
                })
        };
        let status = rule
            .status_codes
            .as_deref()
            .unwrap_or_default()
            .split(',')
            .filter(|s| !s.trim().is_empty())
            .map(|s| {
                StatusMatcher::parse(s).ok_or_else(|| InterceptRuleError::Status {
                    position,
                    pattern: s.trim().to_string(),
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self {
            action: rule.action,
            applies_to: rule.applies_to,
            host: regex("host", rule.host_regex.as_deref(), true)?,
            methods: rule
                .methods
                .iter()
                .map(|m| m.trim().to_ascii_uppercase())
                .filter(|m| !m.is_empty())
                .collect(),
            path: regex("path", rule.path_regex.as_deref(), false)?,
            extensions: rule
                .extensions
                .iter()
                .map(|e| e.trim().trim_start_matches('.').to_ascii_lowercase())
                .filter(|e| !e.is_empty())
                .collect(),
            has_params: rule.has_params,
            content_type: regex("content type", rule.content_type_regex.as_deref(), true)?,
            status,
            only_in_scope: rule.only_in_scope,
            request_intercepted: rule.request_intercepted,
        })
    }

    fn matches(&self, ex: &InterceptExchange<'_>, response: Option<(u16, Option<&str>)>) -> bool {
        if self.only_in_scope && !ex.in_scope {
            return false;
        }
        if !self.methods.is_empty() && !self.methods.iter().any(|m| m.as_str() == ex.method) {
            return false;
        }
        if self.host.as_ref().is_some_and(|re| !re.is_match(ex.host)) {
            return false;
        }
        if let Some(re) = &self.path {
            match rule_path(ex.path) {
                Some(path) if re.is_match(&path) => {}
                // A path that does not normalise is never excluded by its path, so no
                // encoding trick slips a request past Intercept.
                None if self.action != InterceptRuleAction::Exclude && re.is_match(ex.path) => {}
                _ => return false,
            }
        }
        if !self.extensions.is_empty()
            && !path_extension(ex.path).is_some_and(|e| self.extensions.contains(&e))
        {
            return false;
        }
        if self.has_params.is_some_and(|want| want != ex.has_params) {
            return false;
        }
        if self.content_type.is_none()
            && self.status.is_empty()
            && self.request_intercepted.is_none()
        {
            return true;
        }
        // Response conditions never match a request.
        let Some((status, content_type)) = response else {
            return false;
        };
        (self.status.is_empty() || self.status.iter().any(|s| s.matches(status)))
            && self
                .content_type
                .as_ref()
                .is_none_or(|re| re.is_match(content_type.unwrap_or_default()))
            && self
                .request_intercepted
                .is_none_or(|want| want == ex.request_intercepted)
    }
}

fn compile_rules(rules: &[InterceptRule]) -> Result<Vec<CompiledRule>, InterceptRuleError> {
    rules
        .iter()
        .enumerate()
        .filter(|(_, r)| r.enabled)
        .map(|(i, r)| CompiledRule::compile(i + 1, r))
        .collect()
}

fn should_hold(
    set: &RuleSet,
    phase: InterceptPhase,
    ex: &InterceptExchange<'_>,
    response: Option<(u16, Option<&str>)>,
) -> bool {
    if phase == InterceptPhase::Response && ex.intercept_response {
        return true;
    }
    if set.in_scope_only && !ex.in_scope {
        return false;
    }
    let method = ex.method.to_ascii_uppercase();
    let ex = InterceptExchange {
        method: &method,
        ..*ex
    };
    let mut has_include = false;
    for rule in set.compiled.iter().filter(|r| r.applies_to.covers(phase)) {
        if rule.matches(&ex, response) {
            return rule.action == InterceptRuleAction::Include;
        }
        has_include |= rule.action == InterceptRuleAction::Include;
    }
    !has_include
}

#[derive(Debug, Default)]
struct RuleSet {
    rules: Vec<InterceptRule>,
    compiled: Vec<CompiledRule>,
    in_scope_only: bool,
}

struct PendingEntry {
    snapshot: PendingIntercept,
    in_scope: bool,
    has_params: bool,
    request_intercepted: bool,
    intercept_response: bool,
    tx: oneshot::Sender<InterceptResolution>,
}

/// Removes a held message whose waiting future was dropped (the client went away) and records
/// the decision as `client_gone`. A resolved message is already gone from the queue.
struct HeldGuard {
    ctrl: InterceptController,
    id: u64,
}

impl Drop for HeldGuard {
    fn drop(&mut self) {
        let removed = lock(&self.ctrl.pending).remove(&self.id);
        if let Some(entry) = removed {
            self.ctrl.log_decision(
                entry.snapshot,
                InterceptOutcome::ClientGone,
                Some("client_gone"),
            );
        }
    }
}

/// `scheme://host:port` of an absolute URL, with the scheme's default port filled in.
fn url_origin(url: &url::Url) -> Option<(String, String)> {
    let host = url.host_str()?;
    let port = url.port_or_known_default()?;
    Some((url.scheme().to_ascii_lowercase(), format!("{host}:{port}")))
}

/// `host:port` of a `Host` header value, with the scheme's default port filled in.
fn host_header_authority(value: &str, scheme: &str) -> String {
    let value = value.trim();
    let has_port = value.rsplit_once(':').is_some_and(|(h, p)| {
        !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) && !h.ends_with(':')
    });
    if has_port {
        value.to_string()
    } else {
        let port = if scheme.eq_ignore_ascii_case("https") {
            443
        } else {
            80
        };
        format!("{value}:{port}")
    }
}

/// A request edit may not aim the held message at another target. An absolute-form path naming
/// the held target becomes origin-form; any other target, more than one `Host` line, or a `Host`
/// header changed to another authority, is refused.
fn check_request_target(
    snap: &PendingIntercept,
    resolution: &mut InterceptResolution,
) -> Result<(), InterceptResolveError> {
    let InterceptResolution::Modify { path, headers, .. } = resolution else {
        return Ok(());
    };
    let held = format!("{}://{}", snap.scheme, snap.host);
    let changed = |edited: String| InterceptResolveError::TargetChanged {
        id: snap.id,
        held: held.clone(),
        edited,
    };
    if let Some(p) = path.as_deref().map(str::trim)
        && !p.starts_with('/')
        && p.contains("://")
    {
        let url = url::Url::parse(p).map_err(|_| changed(p.to_string()))?;
        let same = url_origin(&url).is_some_and(|(scheme, authority)| {
            scheme == snap.scheme && authority.eq_ignore_ascii_case(&snap.host)
        });
        if !same {
            return Err(changed(p.to_string()));
        }
        let origin_form = match url.query() {
            Some(q) => format!("{}?{q}", url.path()),
            None => url.path().to_string(),
        };
        *path = Some(origin_form);
    }
    let hosts: Vec<&str> = headers.get_all("host").map(str::trim).collect();
    if hosts.len() > 1 {
        return Err(changed(
            hosts
                .iter()
                .map(|h| format!("Host: {h}"))
                .collect::<Vec<_>>()
                .join(", "),
        ));
    }
    if let Some(&edited) = hosts.first() {
        let unchanged = snap
            .headers
            .get("host")
            .is_some_and(|orig| orig.trim().eq_ignore_ascii_case(edited));
        if !unchanged
            && !host_header_authority(edited, &snap.scheme).eq_ignore_ascii_case(&snap.host)
        {
            return Err(changed(format!("Host: {edited}")));
        }
    }
    Ok(())
}

/// Thread-safe live breakpoint controller attached to `RunningProxy`.
#[derive(Clone)]
pub struct InterceptController {
    /// Master switch; the phase flags below only count while it is on.
    enabled: Arc<AtomicBool>,
    requests: Arc<AtomicBool>,
    responses: Arc<AtomicBool>,
    next_id: Arc<AtomicU64>,
    rules: Arc<Mutex<RuleSet>>,
    pending: Arc<Mutex<BTreeMap<u64, PendingEntry>>>,
    history: Arc<Mutex<VecDeque<InterceptDecision>>>,
    max_pending: usize,
    pause_timeout: Arc<Mutex<Option<Duration>>>,
    queue_full_forwarded: Arc<AtomicU64>,
    bus: EventBus,
}

impl std::fmt::Debug for InterceptController {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InterceptController")
            .field("enabled", &self.enabled.load(Ordering::Relaxed))
            .field("requests", &self.requests.load(Ordering::Relaxed))
            .field("responses", &self.responses.load(Ordering::Relaxed))
            .field("max_pending", &self.max_pending)
            .finish_non_exhaustive()
    }
}

impl InterceptController {
    #[must_use]
    pub fn new(bus: EventBus) -> Self {
        Self {
            enabled: Arc::new(AtomicBool::new(false)),
            // Burp's defaults: once intercept is on, requests pause and responses pass.
            requests: Arc::new(AtomicBool::new(true)),
            responses: Arc::new(AtomicBool::new(false)),
            next_id: Arc::new(AtomicU64::new(1)),
            rules: Arc::new(Mutex::new(RuleSet::default())),
            pending: Arc::new(Mutex::new(BTreeMap::new())),
            history: Arc::new(Mutex::new(VecDeque::new())),
            max_pending: DEFAULT_MAX_PENDING_INTERCEPTS,
            pause_timeout: Arc::new(Mutex::new(None)),
            queue_full_forwarded: Arc::new(AtomicU64::new(0)),
            bus,
        }
    }

    #[must_use]
    pub const fn with_max_pending(mut self, max_pending: usize) -> Self {
        self.max_pending = max_pending;
        self
    }

    #[must_use]
    pub fn with_pause_timeout(self, timeout: Option<Duration>) -> Self {
        self.set_pause_timeout(timeout);
        self
    }

    pub fn set_pause_timeout(&self, timeout: Option<Duration>) {
        *lock(&self.pause_timeout) = timeout;
    }

    fn flag(&self, phase: InterceptPhase) -> &AtomicBool {
        match phase {
            InterceptPhase::Request => &self.requests,
            InterceptPhase::Response => &self.responses,
        }
    }

    /// The master switch: with it off nothing is held, whatever the phase settings say.
    #[must_use]
    pub fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::SeqCst)
    }

    /// Turn intercept on or off without touching the phase settings, so turning it back on
    /// restores them. Off forwards every held message (`intercept_off`), requested responses too.
    pub fn set_enabled(&self, enabled: bool) {
        let drained: Vec<PendingEntry> = {
            let mut map = lock(&self.pending);
            self.enabled.store(enabled, Ordering::SeqCst);
            if enabled {
                Vec::new()
            } else {
                std::mem::take(&mut *map).into_values().collect()
            }
        };
        for entry in drained {
            self.finish(entry, InterceptResolution::FORWARD, Some("intercept_off"));
        }
    }

    /// The phase setting, kept while the master switch is off.
    #[must_use]
    pub fn phase_enabled(&self, phase: InterceptPhase) -> bool {
        self.flag(phase).load(Ordering::SeqCst)
    }

    /// Enable or disable one phase. Disabling updates the flag and drains that phase's paused
    /// items atomically under the pending mutex so in-flight connections can never deadlock.
    /// The phase only holds messages while the master switch ([`Self::set_enabled`]) is on.
    pub fn set_phase_enabled(&self, phase: InterceptPhase, enabled: bool) {
        let drained: Vec<PendingEntry> = {
            let mut map = lock(&self.pending);
            self.flag(phase).store(enabled, Ordering::SeqCst);
            if enabled {
                Vec::new()
            } else {
                let ids: Vec<u64> = map
                    .values()
                    .filter(|e| e.snapshot.phase == phase)
                    .map(|e| e.snapshot.id)
                    .collect();
                ids.iter().filter_map(|id| map.remove(id)).collect()
            }
        };
        for entry in drained {
            self.finish(
                entry,
                InterceptResolution::FORWARD,
                Some("intercept_disabled"),
            );
        }
    }

    /// Replace the ordered rule list, then forward every held message the new rules no longer
    /// pause. Invalid rules are rejected and the current list is kept.
    pub fn set_rules(&self, rules: Vec<InterceptRule>) -> Result<(), InterceptRuleError> {
        let compiled = compile_rules(&rules)?;
        self.apply_rules(
            |set| {
                set.rules = rules;
                set.compiled = compiled;
            },
            Some("rules_changed"),
        );
        Ok(())
    }

    #[must_use]
    pub fn rules(&self) -> Vec<InterceptRule> {
        lock(&self.rules).rules.clone()
    }

    /// Pass out-of-scope messages without holding them, before any rule runs. Switching it on
    /// forwards held out-of-scope messages.
    pub fn set_in_scope_only(&self, enabled: bool) {
        self.apply_rules(|set| set.in_scope_only = enabled, Some("rules_changed"));
    }

    #[must_use]
    pub fn in_scope_only(&self) -> bool {
        lock(&self.rules).in_scope_only
    }

    /// Change the rule set and release held messages it no longer pauses.
    fn apply_rules(&self, change: impl FnOnce(&mut RuleSet), reason: Option<&str>) {
        let released: Vec<PendingEntry> = {
            let mut set = lock(&self.rules);
            change(&mut set);
            let mut map = lock(&self.pending);
            let ids: Vec<u64> = map
                .values()
                .filter(|e| !Self::entry_held(&set, e))
                .map(|e| e.snapshot.id)
                .collect();
            ids.iter().filter_map(|i| map.remove(i)).collect()
        };
        for entry in released {
            self.finish(entry, InterceptResolution::FORWARD, reason);
        }
    }

    /// Recent decisions, newest first.
    #[must_use]
    pub fn history(&self) -> Vec<InterceptDecision> {
        lock(&self.history).iter().rev().cloned().collect()
    }

    pub fn clear_history(&self) {
        lock(&self.history).clear();
    }

    /// Messages forwarded without holding because the queue was full, since the proxy started.
    #[must_use]
    pub fn queue_full_forwarded(&self) -> u64 {
        self.queue_full_forwarded.load(Ordering::Relaxed)
    }

    #[must_use]
    pub fn list_pending(&self) -> Vec<PendingIntercept> {
        lock(&self.pending)
            .values()
            .map(|e| e.snapshot.clone())
            .collect()
    }

    /// Resolve a paused intercept by ID. A request edit that aims the message at another target
    /// is refused and the message stays held.
    pub fn resolve(
        &self,
        id: u64,
        mut resolution: InterceptResolution,
    ) -> Result<(), InterceptResolveError> {
        let entry = {
            let mut map = lock(&self.pending);
            let entry = map.get(&id).ok_or(InterceptResolveError::NotPending(id))?;
            if entry.snapshot.phase == InterceptPhase::Request {
                check_request_target(&entry.snapshot, &mut resolution)?;
            }
            map.remove(&id)
                .ok_or(InterceptResolveError::NotPending(id))?
        };
        self.finish(entry, resolution, None);
        Ok(())
    }

    /// Forward every held message unchanged. Returns how many were released.
    pub fn forward_all(&self) -> usize {
        self.resolve_all(&InterceptResolution::FORWARD)
    }

    /// Drop every held message. Returns how many were dropped.
    pub fn drop_all(&self) -> usize {
        self.resolve_all(&InterceptResolution::Drop {
            reason: String::new(),
        })
    }

    fn resolve_all(&self, resolution: &InterceptResolution) -> usize {
        let drained = std::mem::take(&mut *lock(&self.pending));
        let count = drained.len();
        for entry in drained.into_values() {
            self.finish(entry, resolution.clone(), None);
        }
        count
    }

    /// Put an exclude rule for the held message's host, directory (on that host) or file
    /// extension at the top of the rule list, then forward every held message the new rules no
    /// longer pause, including this one. Returns the new rule, or `None` when the message is
    /// gone or has no extension.
    pub fn add_quick_exclusion(&self, id: u64, kind: QuickExclusion) -> Option<InterceptRule> {
        let (host, path) = {
            let map = lock(&self.pending);
            let snap = &map.get(&id)?.snapshot;
            (snap.host.clone(), snap.path.clone())
        };
        let mut rule = InterceptRule::new(
            format!("quick-{}-{id}", now_ms()),
            InterceptRuleAction::Exclude,
        );
        let bare = host
            .rsplit_once(':')
            .filter(|(_, port)| port.chars().all(|c| c.is_ascii_digit()))
            .map_or(host.as_str(), |(h, _)| h);
        let host_regex = format!("^{}(:\\d+)?$", regex::escape(bare));
        match kind {
            QuickExclusion::Host => rule.host_regex = Some(host_regex),
            QuickExclusion::Directory => {
                rule.host_regex = Some(host_regex);
                rule.path_regex = Some(format!("^{}", regex::escape(&path_directory(&path)?)));
            }
            QuickExclusion::Extension => rule.extensions = vec![path_extension(&path)?],
        }
        let mut rules = self.rules();
        rules.insert(0, rule.clone());
        // Generated patterns are escaped, and existing rules already compiled.
        let compiled = compile_rules(&rules).ok()?;
        self.apply_rules(
            |set| {
                set.rules = rules;
                set.compiled = compiled;
            },
            None,
        );
        Some(rule)
    }

    fn entry_held(set: &RuleSet, e: &PendingEntry) -> bool {
        let s = &e.snapshot;
        let ex = InterceptExchange {
            method: &s.method,
            host: &s.host,
            path: &s.path,
            scheme: &s.scheme,
            in_scope: e.in_scope,
            has_params: e.has_params,
            request_intercepted: e.request_intercepted,
            intercept_response: e.intercept_response,
            http_version: &s.http_version,
            request: None,
        };
        let response = s.status_code.map(|st| (st, s.headers.get("content-type")));
        should_hold(set, s.phase, &ex, response)
    }

    fn finish(
        &self,
        entry: PendingEntry,
        resolution: InterceptResolution,
        automatic: Option<&str>,
    ) {
        let outcome = InterceptOutcome::of(&resolution);
        let _ = entry.tx.send(resolution);
        self.log_decision(entry.snapshot, outcome, automatic);
    }

    fn log_decision(
        &self,
        s: PendingIntercept,
        outcome: InterceptOutcome,
        automatic: Option<&str>,
    ) {
        let id = s.id;
        let (actor, message) = match (automatic, outcome) {
            (Some(_), InterceptOutcome::ClientGone) => (
                Actor::System,
                format!("Intercept #{id} released: the client disconnected"),
            ),
            (Some(reason), _) => (
                Actor::System,
                format!("Auto-forwarded intercept #{id} ({reason})"),
            ),
            (None, _) => (
                Actor::Operator,
                format!("Resolved intercept #{id} ({})", outcome.label()),
            ),
        };
        self.record(InterceptDecision {
            intercept_id: id,
            timestamp_ms: now_ms(),
            phase: s.phase,
            method: s.method,
            host: s.host,
            path: s.path,
            status_code: s.status_code,
            outcome,
            automatic_reason: automatic.map(str::to_string),
        });
        self.bus.publish_with_payload(
            actor,
            EventKind::TrafficInterceptResolved,
            message,
            json!({ "intercept_id": id, "action": outcome.label(), "reason": automatic }),
        );
    }

    fn record(&self, decision: InterceptDecision) {
        let mut history = lock(&self.history);
        if history.len() >= MAX_INTERCEPT_HISTORY {
            history.pop_front();
        }
        history.push_back(decision);
    }

    /// Whether [`Self::maybe_pause`] would hold this message right now: intercept is on, and its
    /// phase is enabled and the rules hold it, or the operator asked for this response.
    #[must_use]
    pub fn will_hold(
        &self,
        phase: InterceptPhase,
        exchange: &InterceptExchange<'_>,
        status_code: Option<u16>,
        headers: &HeaderList,
    ) -> bool {
        let requested = phase == InterceptPhase::Response && exchange.intercept_response;
        self.is_enabled()
            && (requested || self.phase_enabled(phase))
            && should_hold(
                &lock(&self.rules),
                phase,
                exchange,
                status_code.map(|st| (st, headers.get("content-type"))),
            )
    }

    /// Pause a message if intercept is on, its phase is enabled and the rules hold it (or the
    /// operator asked for this response). Returns `None` when the message passed without being
    /// held, otherwise the decision. `status_code` is `Some` for the response phase. Dropping the
    /// returned future (the client disconnected) removes the message from the queue as
    /// `client_gone`.
    pub async fn maybe_pause(
        &self,
        phase: InterceptPhase,
        exchange: &InterceptExchange<'_>,
        status_code: Option<u16>,
        headers: &HeaderList,
        body: &[u8],
    ) -> Option<InterceptResolution> {
        if !self.will_hold(phase, exchange, status_code, headers) {
            return None;
        }
        let requested = phase == InterceptPhase::Response && exchange.intercept_response;

        let id = self.next_id.fetch_add(1, Ordering::SeqCst);
        let snapshot = PendingIntercept {
            id,
            phase,
            method: exchange.method.to_string(),
            scheme: exchange.scheme.to_string(),
            host: exchange.host.to_string(),
            path: exchange.path.to_string(),
            status_code,
            headers: headers.clone(),
            body_b64: encode_body_b64(body),
            body_text: std::str::from_utf8(body).ok().map(str::to_string),
            http_version: exchange.http_version.to_string(),
            held_at_ms: now_ms(),
            request: exchange
                .request
                .filter(|_| phase == InterceptPhase::Response)
                .map(|r| HeldRequest {
                    headers: r.headers.clone(),
                    body_b64: encode_body_b64(r.body),
                    body_text: std::str::from_utf8(r.body).ok().map(str::to_string),
                    was_held: exchange.request_intercepted,
                }),
        };
        let (tx, rx) = oneshot::channel();
        let entry = PendingEntry {
            snapshot,
            in_scope: exchange.in_scope,
            has_params: exchange.has_params,
            request_intercepted: exchange.request_intercepted,
            intercept_response: requested,
            tx,
        };
        {
            // Rules before pending, as `apply_rules` takes them: a rule change that lands between
            // `will_hold` and this insert is seen here, so its sweep cannot miss this message.
            let set = lock(&self.rules);
            let mut map = lock(&self.pending);
            // Re-check the switches INSIDE the pending mutex to eliminate the disable race.
            let switched_on = self.is_enabled() && (requested || self.phase_enabled(phase));
            if !switched_on || !Self::entry_held(&set, &entry) {
                return None;
            }
            if map.len() >= self.max_pending {
                drop(map);
                drop(set);
                self.queue_full_forwarded.fetch_add(1, Ordering::Relaxed);
                self.finish(entry, InterceptResolution::FORWARD, Some("queue_full"));
                return None;
            }
            map.insert(id, entry);
        }
        let guard = HeldGuard {
            ctrl: self.clone(),
            id,
        };

        let InterceptExchange {
            method, host, path, ..
        } = *exchange;
        self.bus.publish_with_payload(
            Actor::System,
            EventKind::TrafficInterceptPaused,
            format!("Intercept #{id} paused {phase:?}: {method} {host}{path}"),
            json!({
                "intercept_id": id,
                "phase": phase,
                "method": method,
                "host": host,
                "path": path,
            }),
        );

        let pause_timeout = *lock(&self.pause_timeout);
        let resolution = match pause_timeout {
            Some(dur) => match tokio::time::timeout(dur, rx).await {
                Ok(res) => res.unwrap_or(InterceptResolution::FORWARD),
                Err(_) => {
                    let removed = lock(&self.pending).remove(&id);
                    if let Some(entry) = removed {
                        self.finish(entry, InterceptResolution::FORWARD, Some("timeout"));
                    }
                    InterceptResolution::FORWARD
                }
            },
            None => rx.await.unwrap_or(InterceptResolution::FORWARD),
        };
        drop(guard);
        Some(resolution)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn exchange(path: &str) -> InterceptExchange<'_> {
        InterceptExchange {
            method: "GET",
            host: "lab.local:80",
            path,
            scheme: "http",
            in_scope: true,
            has_params: false,
            request_intercepted: false,
            intercept_response: false,
            http_version: "HTTP/1.1",
            request: None,
        }
    }

    fn rule(action: InterceptRuleAction) -> InterceptRule {
        InterceptRule::new("r", action)
    }

    fn rule_set(rules: &[InterceptRule]) -> Result<RuleSet, InterceptRuleError> {
        Ok(RuleSet {
            compiled: compile_rules(rules)?,
            ..RuleSet::default()
        })
    }

    fn held_request(headers: HeaderList) -> PendingIntercept {
        PendingIntercept {
            id: 7,
            phase: InterceptPhase::Request,
            method: "GET".to_string(),
            scheme: "https".to_string(),
            host: "app.lab.test:443".to_string(),
            path: "/a".to_string(),
            status_code: None,
            headers,
            body_b64: String::new(),
            body_text: Some(String::new()),
            http_version: "HTTP/1.1".to_string(),
            held_at_ms: 0,
            request: None,
        }
    }

    fn modify(path: &str, headers: HeaderList) -> InterceptResolution {
        InterceptResolution::Modify {
            method: None,
            path: Some(path.to_string()),
            status_code: None,
            headers,
            body_b64: None,
            intercept_response: false,
        }
    }

    #[test]
    fn request_edits_keep_the_held_target() {
        let mut orig = HeaderList::new();
        orig.push("Host", "app.lab.test");
        let snap = held_request(orig.clone());

        // Absolute form naming the held target becomes origin form.
        let mut same = modify("HTTPS://app.lab.test/b?x=1", orig.clone());
        assert_eq!(check_request_target(&snap, &mut same), Ok(()));
        assert!(
            matches!(&same, InterceptResolution::Modify { path: Some(p), .. } if p == "/b?x=1")
        );

        // Another host, port or scheme is refused.
        for target in [
            "https://evil.test/b",
            "https://app.lab.test:8443/b",
            "http://app.lab.test/b",
        ] {
            let mut other = modify(target, orig.clone());
            assert!(
                matches!(
                    check_request_target(&snap, &mut other),
                    Err(InterceptResolveError::TargetChanged { .. })
                ),
                "{target}"
            );
        }

        // A Host header naming the same authority (explicit default port) passes; another fails.
        let mut explicit = HeaderList::new();
        explicit.push("Host", "APP.lab.test:443");
        assert_eq!(
            check_request_target(&snap, &mut modify("/b", explicit)),
            Ok(())
        );
        let mut moved = HeaderList::new();
        moved.push("Host", "evil.test");
        assert!(check_request_target(&snap, &mut modify("/b", moved)).is_err());

        // Keeping the held Host line but adding another one is refused, whatever it names.
        for extra in ["evil.test", "app.lab.test"] {
            let mut doubled = orig.clone();
            doubled.push("Host", extra);
            let err = check_request_target(&snap, &mut modify("/b", doubled));
            assert!(
                matches!(&err, Err(InterceptResolveError::TargetChanged { edited, .. })
                    if edited.contains("Host: app.lab.test") && edited.contains(&format!("Host: {extra}"))),
                "{err:?}"
            );
        }
    }

    /// A rule change between `will_hold` and the queue insert must not leave a message held that
    /// the new rules pass: `maybe_pause` re-checks under the rules lock before inserting.
    #[test]
    fn a_rule_change_during_pause_is_never_missed() -> Result<(), Box<dyn std::error::Error>> {
        let ctrl = InterceptController::new(EventBus::new());
        ctrl.set_enabled(true);
        let pending_lock = lock(&ctrl.pending);

        // The pause passes `will_hold` with no rules, then waits for the queue.
        let pauser = {
            let ctrl = ctrl.clone();
            std::thread::spawn(move || {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_time()
                    .build()?;
                Ok::<_, std::io::Error>(rt.block_on(async {
                    ctrl.maybe_pause(
                        InterceptPhase::Request,
                        &exchange("/a"),
                        None,
                        &HeaderList::new(),
                        b"",
                    )
                    .await
                }))
            })
        };
        std::thread::sleep(Duration::from_millis(50));
        // Meanwhile the operator adds a rule that passes everything.
        let setter = {
            let ctrl = ctrl.clone();
            std::thread::spawn(move || {
                ctrl.set_rules(vec![rule(InterceptRuleAction::Exclude)])
                    .map_err(|e| e.to_string())
            })
        };
        std::thread::sleep(Duration::from_millis(50));
        drop(pending_lock);

        setter.join().map_err(|_| "setter panicked")??;
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while !ctrl.list_pending().is_empty() && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        let stuck = ctrl.list_pending().len();
        ctrl.forward_all();
        let outcome = pauser.join().map_err(|_| "pauser panicked")??;
        assert_eq!(
            stuck, 0,
            "the new rules pass the message; it must not stay held"
        );
        // Either the re-check passed it, or the rule sweep forwarded it.
        assert!(matches!(
            outcome,
            None | Some(InterceptResolution::Forward { .. })
        ));
        Ok(())
    }

    #[test]
    fn request_was_intercepted_condition_matches_responses_only() -> Result<(), InterceptRuleError>
    {
        let mut r = rule(InterceptRuleAction::Include);
        r.applies_to = InterceptRuleScope::Response;
        r.request_intercepted = Some(true);
        let set = rule_set(&[r])?;
        let mut ex = exchange("/a");
        assert!(!should_hold(
            &set,
            InterceptPhase::Response,
            &ex,
            Some((200, None))
        ));
        ex.request_intercepted = true;
        assert!(should_hold(
            &set,
            InterceptPhase::Response,
            &ex,
            Some((200, None))
        ));
        assert!(should_hold(&set, InterceptPhase::Request, &ex, None));
        Ok(())
    }

    #[test]
    fn in_scope_only_passes_out_of_scope_before_rules_and_requested_responses_always_hold()
    -> Result<(), InterceptRuleError> {
        let mut set = rule_set(&[rule(InterceptRuleAction::Include)])?;
        set.in_scope_only = true;
        let mut ex = exchange("/a");
        ex.in_scope = false;
        assert!(!should_hold(&set, InterceptPhase::Request, &ex, None));
        ex.intercept_response = true;
        assert!(should_hold(
            &set,
            InterceptPhase::Response,
            &ex,
            Some((200, None))
        ));
        Ok(())
    }

    #[test]
    fn default_rules_pass_static_files() -> Result<(), InterceptRuleError> {
        let set = rule_set(&default_intercept_rules())?;
        for path in ["/main.js", "/a/b.WOFF2?v=1", "/logo.png", "/app.css.map"] {
            assert!(
                !should_hold(&set, InterceptPhase::Request, &exchange(path), None),
                "{path}"
            );
        }
        assert!(should_hold(
            &set,
            InterceptPhase::Request,
            &exchange("/api/login"),
            None
        ));
        Ok(())
    }

    #[test]
    fn invalid_rules_are_rejected_and_keep_the_previous_list() {
        let ctrl = InterceptController::new(EventBus::new());
        let mut good = rule(InterceptRuleAction::Exclude);
        good.host_regex = Some("^cdn\\.".to_string());
        assert!(ctrl.set_rules(vec![good.clone()]).is_ok());

        let mut bad_regex = rule(InterceptRuleAction::Include);
        bad_regex.path_regex = Some("(unclosed".to_string());
        assert!(ctrl.set_rules(vec![bad_regex]).is_err());

        let mut bad_status = rule(InterceptRuleAction::Include);
        bad_status.status_codes = Some("4yy".to_string());
        assert!(ctrl.set_rules(vec![bad_status]).is_err());

        assert_eq!(ctrl.rules(), vec![good]);
    }

    #[test]
    fn response_conditions_match_status_classes_and_content_type() -> Result<(), InterceptRuleError>
    {
        let mut r = rule(InterceptRuleAction::Include);
        r.status_codes = Some("302, 5xx, 400-403".to_string());
        r.content_type_regex = Some("json".to_string());
        let rules = rule_set(&[r])?;
        let ex = exchange("/a");
        let json = Some("Application/JSON");
        assert!(should_hold(
            &rules,
            InterceptPhase::Response,
            &ex,
            Some((503, json))
        ));
        assert!(should_hold(
            &rules,
            InterceptPhase::Response,
            &ex,
            Some((401, json))
        ));
        assert!(!should_hold(
            &rules,
            InterceptPhase::Response,
            &ex,
            Some((200, json))
        ));
        assert!(!should_hold(
            &rules,
            InterceptPhase::Response,
            &ex,
            Some((302, Some("text/html")))
        ));
        // A response-only condition never holds the request.
        assert!(!should_hold(&rules, InterceptPhase::Request, &ex, None));
        Ok(())
    }

    #[test]
    fn extension_params_and_scope_conditions() -> Result<(), InterceptRuleError> {
        let mut assets = rule(InterceptRuleAction::Exclude);
        assets.extensions = vec![".PNG".to_string(), "css".to_string()];
        let mut params_only = rule(InterceptRuleAction::Include);
        params_only.has_params = Some(true);
        params_only.only_in_scope = true;
        let rules = rule_set(&[assets, params_only])?;

        let mut ex = exchange("/img/logo.png?v=2");
        ex.has_params = true;
        assert!(!should_hold(&rules, InterceptPhase::Request, &ex, None));
        let mut ex = exchange("/search?q=1");
        ex.has_params = true;
        assert!(should_hold(&rules, InterceptPhase::Request, &ex, None));
        ex.in_scope = false;
        assert!(!should_hold(&rules, InterceptPhase::Request, &ex, None));
        assert!(!should_hold(
            &rules,
            InterceptPhase::Request,
            &exchange("/plain"),
            None
        ));
        Ok(())
    }

    #[test]
    fn has_params_and_extension_helpers() {
        let mut headers = HeaderList::new();
        assert!(request_has_params("/a?x=1", &headers, b""));
        assert!(!request_has_params("/a?", &headers, b""));
        assert!(!request_has_params("/a", &headers, b"raw"));
        headers.push("Content-Type", "application/x-www-form-urlencoded");
        assert!(request_has_params("/a", &headers, b"x=1"));
        assert_eq!(path_extension("/a/b.min.JS?x=1"), Some("js".to_string()));
        assert_eq!(path_extension("/a.b/c"), None);
        assert_eq!(path_extension("/.hidden"), None);
    }

    #[tokio::test]
    async fn enforces_max_pending_cap_and_optional_pause_timeout()
    -> Result<(), Box<dyn std::error::Error>> {
        let ctrl = InterceptController::new(EventBus::new())
            .with_max_pending(2)
            .with_pause_timeout(Some(Duration::from_millis(120)));
        ctrl.set_enabled(true);

        let spawn_pause = |path: &'static str| {
            let c = ctrl.clone();
            tokio::spawn(async move {
                c.maybe_pause(
                    InterceptPhase::Request,
                    &exchange(path),
                    None,
                    &HeaderList::new(),
                    b"",
                )
                .await
            })
        };
        let t1 = spawn_pause("/1");
        let t2 = spawn_pause("/2");

        while ctrl.list_pending().len() < 2 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }

        // 3rd request exceeds max_pending=2 -> auto-forwards immediately without blocking
        let third = tokio::time::timeout(
            Duration::from_millis(40),
            ctrl.maybe_pause(
                InterceptPhase::Request,
                &exchange("/3"),
                None,
                &HeaderList::new(),
                b"",
            ),
        )
        .await?;
        assert_eq!(third, None);
        assert_eq!(ctrl.queue_full_forwarded(), 1);
        assert_eq!(ctrl.list_pending().len(), 2);

        // Both paused requests auto-forward cleanly when pause_timeout elapses
        assert_eq!(t1.await?, Some(InterceptResolution::FORWARD));
        assert_eq!(t2.await?, Some(InterceptResolution::FORWARD));
        assert!(ctrl.list_pending().is_empty());
        let reasons: Vec<_> = ctrl
            .history()
            .into_iter()
            .filter_map(|d| d.automatic_reason)
            .collect();
        assert_eq!(reasons.len(), 3);
        assert!(reasons.contains(&"queue_full".to_string()));
        Ok(())
    }

    #[test]
    fn path_directory_keeps_the_path_up_to_its_last_slash() {
        assert_eq!(
            path_directory("/api/v1/users?id=1/2").as_deref(),
            Some("/api/v1/")
        );
        assert_eq!(path_directory("/api/v1/").as_deref(), Some("/api/v1/"));
        assert_eq!(
            path_directory("/api/../admin/x").as_deref(),
            Some("/admin/")
        );
        // Never a whole host: the root, `*` and paths that are not `/` paths have none.
        for whole_host in ["/index.php", "/", "", "*", "api/x", "/api/../x"] {
            assert_eq!(path_directory(whole_host), None, "{whole_host}");
        }
    }

    #[tokio::test]
    async fn directory_exclusion_releases_held_requests_under_that_directory_on_that_host()
    -> Result<(), Box<dyn std::error::Error>> {
        let ctrl = InterceptController::new(EventBus::new());
        ctrl.set_enabled(true);
        let pause = |host: &'static str, path: &'static str| {
            let c = ctrl.clone();
            tokio::spawn(async move {
                c.maybe_pause(
                    InterceptPhase::Request,
                    &InterceptExchange {
                        host,
                        ..exchange(path)
                    },
                    None,
                    &HeaderList::new(),
                    b"",
                )
                .await
            })
        };
        let first = pause("lab.local:80", "/api/v1/users?id=1");
        let sibling = pause("lab.local:80", "/api/v1/orders");
        let other_dir = pause("lab.local:80", "/api/v2/users");
        let other_host = pause("evil.local:80", "/api/v1/users");
        let escaped = pause("lab.local:80", "/api/v1/../../admin");
        while ctrl.list_pending().len() < 5 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let id = ctrl
            .list_pending()
            .iter()
            .find(|p| p.path == "/api/v1/users?id=1")
            .map(|p| p.id)
            .ok_or("held request missing")?;
        let rule = ctrl
            .add_quick_exclusion(id, QuickExclusion::Directory)
            .ok_or("no rule")?;
        assert_eq!(rule.action, InterceptRuleAction::Exclude);
        assert_eq!(rule.path_regex.as_deref(), Some("^/api/v1/"));
        assert_eq!(first.await?, Some(InterceptResolution::FORWARD));
        assert_eq!(sibling.await?, Some(InterceptResolution::FORWARD));
        let mut left: Vec<String> = ctrl
            .list_pending()
            .into_iter()
            .map(|p| format!("{}{}", p.host, p.path))
            .collect();
        left.sort();
        assert_eq!(
            left,
            [
                "evil.local:80/api/v1/users",
                "lab.local:80/api/v1/../../admin",
                "lab.local:80/api/v2/users"
            ]
        );
        ctrl.set_enabled(false);
        assert!(
            other_dir
                .await?
                .is_none_or(|r| r == InterceptResolution::FORWARD)
        );
        for held in [other_host, escaped] {
            assert!(
                held.await?
                    .is_none_or(|r| r == InterceptResolution::FORWARD)
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_held_root_request_gives_no_directory_exclusion() {
        let ctrl = InterceptController::new(EventBus::new());
        ctrl.set_enabled(true);
        let c = ctrl.clone();
        let held = tokio::spawn(async move {
            c.maybe_pause(
                InterceptPhase::Request,
                &exchange("/index.php"),
                None,
                &HeaderList::new(),
                b"",
            )
            .await
        });
        while ctrl.list_pending().is_empty() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let id = ctrl.list_pending()[0].id;
        assert!(
            ctrl.add_quick_exclusion(id, QuickExclusion::Directory)
                .is_none(),
            "a root request must not exclude its whole host"
        );
        assert!(ctrl.rules().is_empty());
        ctrl.set_enabled(false);
        let _ = held.await;
    }

    #[tokio::test]
    async fn disable_vs_maybe_pause_race_never_deadlocks() -> Result<(), Box<dyn std::error::Error>>
    {
        let ctrl = InterceptController::new(EventBus::new()).with_max_pending(256);

        for _ in 0..40 {
            ctrl.set_enabled(true);
            let mut handles = Vec::new();
            for i in 0..16 {
                let c = ctrl.clone();
                handles.push(tokio::spawn(async move {
                    let path = format!("/item/{i}");
                    c.maybe_pause(
                        InterceptPhase::Request,
                        &exchange(&path),
                        None,
                        &HeaderList::new(),
                        b"",
                    )
                    .await
                }));
            }
            tokio::task::yield_now().await;
            ctrl.set_enabled(false);

            for h in handles {
                let res = tokio::time::timeout(Duration::from_millis(250), h).await??;
                assert!(res.is_none_or(|r| r == InterceptResolution::FORWARD));
            }
            assert!(ctrl.list_pending().is_empty());
        }
        Ok(())
    }
}

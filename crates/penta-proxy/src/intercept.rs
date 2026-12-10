//! Interactive HTTP request/response breakpoint & intercept queue.
//!
//! Request and response interception switch on independently. Which exchanges pause is decided
//! by an ordered rule list: the first enabled rule that applies to the phase and matches decides
//! (include = hold, exclude = pass). When no rule matches, the message is held unless the phase
//! has at least one enabled include rule, in which case include rules act as an allowlist.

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
}

/// Operator resolution for a paused HTTP message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum InterceptResolution {
    Forward,
    Modify {
        /// Request phase only: replacement HTTP method.
        #[serde(default)]
        method: Option<String>,
        #[serde(default)]
        path: Option<String>,
        #[serde(default)]
        status_code: Option<u16>,
        headers: HeaderList,
        /// Standard base64 of the replacement body; `None` sends the held bytes unchanged.
        #[serde(default)]
        body_b64: Option<String>,
    },
    Drop {
        #[serde(default = "default_drop_status")]
        status_code: u16,
        #[serde(default)]
        reason: String,
    },
}

const fn default_drop_status() -> u16 {
    499
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InterceptOutcome {
    Forwarded,
    Edited,
    Dropped,
}

impl InterceptOutcome {
    const fn of(resolution: &InterceptResolution) -> Self {
        match resolution {
            InterceptResolution::Forward => Self::Forwarded,
            InterceptResolution::Modify { .. } => Self::Edited,
            InterceptResolution::Drop { .. } => Self::Dropped,
        }
    }

    const fn label(self) -> &'static str {
        match self {
            Self::Forwarded => "forward",
            Self::Edited => "modify",
            Self::Dropped => "drop",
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
    /// Set when Penta decided without the operator: `queue_full`, `timeout`, `intercept_disabled`.
    pub automatic_reason: Option<String>,
}

/// Quick exclusion built from a held message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuickExclusion {
    Host,
    Extension,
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
        })
    }

    fn matches(&self, ex: &InterceptExchange<'_>, response: Option<(u16, Option<&str>)>) -> bool {
        if self.only_in_scope && !ex.in_scope {
            return false;
        }
        if !self.methods.is_empty() && !self.methods.iter().any(|m| m.as_str() == ex.method) {
            return false;
        }
        if self.host.as_ref().is_some_and(|re| !re.is_match(ex.host))
            || self.path.as_ref().is_some_and(|re| !re.is_match(ex.path))
        {
            return false;
        }
        if !self.extensions.is_empty()
            && !path_extension(ex.path).is_some_and(|e| self.extensions.contains(&e))
        {
            return false;
        }
        if self.has_params.is_some_and(|want| want != ex.has_params) {
            return false;
        }
        if self.content_type.is_none() && self.status.is_empty() {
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
    rules: &[CompiledRule],
    phase: InterceptPhase,
    ex: &InterceptExchange<'_>,
    response: Option<(u16, Option<&str>)>,
) -> bool {
    let method = ex.method.to_ascii_uppercase();
    let ex = InterceptExchange {
        method: &method,
        ..*ex
    };
    let mut has_include = false;
    for rule in rules.iter().filter(|r| r.applies_to.covers(phase)) {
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
}

struct PendingEntry {
    snapshot: PendingIntercept,
    in_scope: bool,
    has_params: bool,
    tx: oneshot::Sender<InterceptResolution>,
}

/// Thread-safe live breakpoint controller attached to `RunningProxy`.
#[derive(Clone)]
pub struct InterceptController {
    requests: Arc<AtomicBool>,
    responses: Arc<AtomicBool>,
    next_id: Arc<AtomicU64>,
    rules: Arc<Mutex<RuleSet>>,
    pending: Arc<Mutex<BTreeMap<u64, PendingEntry>>>,
    history: Arc<Mutex<VecDeque<InterceptDecision>>>,
    max_pending: usize,
    pause_timeout: Arc<Mutex<Option<Duration>>>,
    bus: EventBus,
}

impl std::fmt::Debug for InterceptController {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InterceptController")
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
            requests: Arc::new(AtomicBool::new(false)),
            responses: Arc::new(AtomicBool::new(false)),
            next_id: Arc::new(AtomicU64::new(1)),
            rules: Arc::new(Mutex::new(RuleSet::default())),
            pending: Arc::new(Mutex::new(BTreeMap::new())),
            history: Arc::new(Mutex::new(VecDeque::new())),
            max_pending: DEFAULT_MAX_PENDING_INTERCEPTS,
            pause_timeout: Arc::new(Mutex::new(None)),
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

    /// Whether request interception is on.
    #[must_use]
    pub fn is_enabled(&self) -> bool {
        self.phase_enabled(InterceptPhase::Request)
    }

    /// Switch request interception; see [`Self::set_phase_enabled`].
    pub fn set_enabled(&self, enabled: bool) {
        self.set_phase_enabled(InterceptPhase::Request, enabled);
    }

    #[must_use]
    pub fn phase_enabled(&self, phase: InterceptPhase) -> bool {
        self.flag(phase).load(Ordering::SeqCst)
    }

    /// Enable or disable one phase. Disabling updates the flag and drains that phase's paused
    /// items atomically under the pending mutex so in-flight connections can never deadlock.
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
                InterceptResolution::Forward,
                Some("intercept_disabled"),
            );
        }
    }

    /// Turn off both phases and release everything held.
    pub fn disable_all(&self) {
        self.set_phase_enabled(InterceptPhase::Request, false);
        self.set_phase_enabled(InterceptPhase::Response, false);
    }

    /// Replace the ordered rule list. Invalid rules are rejected and the current list is kept.
    pub fn set_rules(&self, rules: Vec<InterceptRule>) -> Result<(), InterceptRuleError> {
        let compiled = compile_rules(&rules)?;
        *lock(&self.rules) = RuleSet { rules, compiled };
        Ok(())
    }

    #[must_use]
    pub fn rules(&self) -> Vec<InterceptRule> {
        lock(&self.rules).rules.clone()
    }

    /// Recent decisions, newest first.
    #[must_use]
    pub fn history(&self) -> Vec<InterceptDecision> {
        lock(&self.history).iter().rev().cloned().collect()
    }

    pub fn clear_history(&self) {
        lock(&self.history).clear();
    }

    #[must_use]
    pub fn list_pending(&self) -> Vec<PendingIntercept> {
        lock(&self.pending)
            .values()
            .map(|e| e.snapshot.clone())
            .collect()
    }

    /// Resolve a paused intercept by ID. Returns `true` if the ID existed and was resolved.
    pub fn resolve(&self, id: u64, resolution: InterceptResolution) -> bool {
        let entry = lock(&self.pending).remove(&id);
        entry.is_some_and(|entry| {
            self.finish(entry, resolution, None);
            true
        })
    }

    /// Forward every held message unchanged. Returns how many were released.
    pub fn forward_all(&self) -> usize {
        self.resolve_all(&InterceptResolution::Forward)
    }

    /// Drop every held message. Returns how many were dropped.
    pub fn drop_all(&self) -> usize {
        self.resolve_all(&InterceptResolution::Drop {
            status_code: default_drop_status(),
            reason: "Dropped by Penta Intercept".to_string(),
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

    /// Put an exclude rule for the held message's host or file extension at the top of the
    /// rule list, then forward every held message the new rules no longer pause, including
    /// this one. Returns the new rule, or `None` when the message is gone or has no extension.
    pub fn add_quick_exclusion(&self, id: u64, kind: QuickExclusion) -> Option<InterceptRule> {
        let (host, path) = {
            let map = lock(&self.pending);
            let snap = &map.get(&id)?.snapshot;
            (snap.host.clone(), snap.path.clone())
        };
        let stamp = now_ms();
        let mut rule = InterceptRule {
            id: format!("quick-{stamp}-{id}"),
            enabled: true,
            action: InterceptRuleAction::Exclude,
            applies_to: InterceptRuleScope::Both,
            host_regex: None,
            methods: Vec::new(),
            path_regex: None,
            extensions: Vec::new(),
            has_params: None,
            content_type_regex: None,
            status_codes: None,
            only_in_scope: false,
        };
        match kind {
            QuickExclusion::Host => {
                let bare = host
                    .rsplit_once(':')
                    .filter(|(_, port)| port.chars().all(|c| c.is_ascii_digit()))
                    .map_or(host.as_str(), |(h, _)| h);
                rule.host_regex = Some(format!("^{}(:\\d+)?$", regex::escape(bare)));
            }
            QuickExclusion::Extension => rule.extensions = vec![path_extension(&path)?],
        }
        let released: Vec<PendingEntry> = {
            let mut set = lock(&self.rules);
            let mut rules = set.rules.clone();
            rules.insert(0, rule.clone());
            // Generated patterns are escaped, and existing rules already compiled.
            let compiled = compile_rules(&rules).ok()?;
            *set = RuleSet { rules, compiled };
            let mut map = lock(&self.pending);
            let ids: Vec<u64> = map
                .values()
                .filter(|e| !Self::entry_held(&set.compiled, e))
                .map(|e| e.snapshot.id)
                .collect();
            ids.iter().filter_map(|i| map.remove(i)).collect()
        };
        for entry in released {
            self.finish(entry, InterceptResolution::Forward, None);
        }
        Some(rule)
    }

    fn entry_held(rules: &[CompiledRule], e: &PendingEntry) -> bool {
        let s = &e.snapshot;
        let ex = InterceptExchange {
            method: &s.method,
            host: &s.host,
            path: &s.path,
            scheme: &s.scheme,
            in_scope: e.in_scope,
            has_params: e.has_params,
        };
        let response = s.status_code.map(|st| (st, s.headers.get("content-type")));
        should_hold(rules, s.phase, &ex, response)
    }

    fn finish(
        &self,
        entry: PendingEntry,
        resolution: InterceptResolution,
        automatic: Option<&str>,
    ) {
        let outcome = InterceptOutcome::of(&resolution);
        let _ = entry.tx.send(resolution);
        let s = entry.snapshot;
        let id = s.id;
        let (actor, message) = match automatic {
            Some(reason) => (
                Actor::System,
                format!("Auto-forwarded intercept #{id} ({reason})"),
            ),
            None => (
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

    /// Whether [`Self::maybe_pause`] would hold this message right now: its phase is enabled and
    /// the rules hold it.
    #[must_use]
    pub fn will_hold(
        &self,
        phase: InterceptPhase,
        exchange: &InterceptExchange<'_>,
        status_code: Option<u16>,
        headers: &HeaderList,
    ) -> bool {
        self.phase_enabled(phase)
            && should_hold(
                &lock(&self.rules).compiled,
                phase,
                exchange,
                status_code.map(|st| (st, headers.get("content-type"))),
            )
    }

    /// Pause a message if its phase is enabled and the rules hold it; otherwise return `Forward`.
    /// `status_code` is `Some` for the response phase.
    pub async fn maybe_pause(
        &self,
        phase: InterceptPhase,
        exchange: &InterceptExchange<'_>,
        status_code: Option<u16>,
        headers: &HeaderList,
        body: &[u8],
    ) -> InterceptResolution {
        if !self.will_hold(phase, exchange, status_code, headers) {
            return InterceptResolution::Forward;
        }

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
        };
        let (tx, rx) = oneshot::channel();
        let entry = PendingEntry {
            snapshot,
            in_scope: exchange.in_scope,
            has_params: exchange.has_params,
            tx,
        };
        {
            let mut map = lock(&self.pending);
            // Re-check the flag INSIDE the pending mutex to eliminate the disable race.
            if !self.phase_enabled(phase) {
                return InterceptResolution::Forward;
            }
            if map.len() >= self.max_pending {
                drop(map);
                self.finish(entry, InterceptResolution::Forward, Some("queue_full"));
                return InterceptResolution::Forward;
            }
            map.insert(id, entry);
        }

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
        match pause_timeout {
            Some(dur) => match tokio::time::timeout(dur, rx).await {
                Ok(res) => res.unwrap_or(InterceptResolution::Forward),
                Err(_) => {
                    let removed = lock(&self.pending).remove(&id);
                    if let Some(entry) = removed {
                        self.finish(entry, InterceptResolution::Forward, Some("timeout"));
                    }
                    InterceptResolution::Forward
                }
            },
            None => rx.await.unwrap_or(InterceptResolution::Forward),
        }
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
        }
    }

    fn rule(action: InterceptRuleAction) -> InterceptRule {
        InterceptRule {
            id: "r".to_string(),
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
        }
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
        let rules = compile_rules(&[r])?;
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
        let rules = compile_rules(&[assets, params_only])?;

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
        assert_eq!(third, InterceptResolution::Forward);
        assert_eq!(ctrl.list_pending().len(), 2);

        // Both paused requests auto-forward cleanly when pause_timeout elapses
        assert_eq!(t1.await?, InterceptResolution::Forward);
        assert_eq!(t2.await?, InterceptResolution::Forward);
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
                assert_eq!(res, InterceptResolution::Forward);
            }
            assert!(ctrl.list_pending().is_empty());
        }
        Ok(())
    }
}

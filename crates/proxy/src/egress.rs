//! Composable live egress pipeline controls for `penta-proxy` and `replay`.
//!
//! Wires `penta-policy` controls (`AssetInterceptRule`, `EgressPacer`, `StatefulLeaseRegistry`,
//! `AssessmentIdentity`), thread-safe `SessionJarStore`,
//! pluggable `RequestResponseHook` seams, bounded streaming SSE capture, and live `SuiteLogger` /
//! `SiteMapTree` recording into a single runtime coordinator.

use std::collections::BTreeSet;
use std::fmt;
use std::future::Future;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Buf;
use domain::{HeaderList, SessionCookieRecord, WorkspaceStore};
use http_body_util::BodyExt;
use hyper::Method;
use hyper::body::Body;
use hyper::header::{HeaderName, HeaderValue};
use policy::{
    ActionRisk, AssessmentIdentity, AssetInterceptRule, EgressPacer, PaceSlot, PinnedResolver,
    PolicyDecision, ScopePolicy, StatefulLeaseRegistry, check_asset_intercept_rules,
};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::replay::asks_for_host;
use crate::routing::{PinnedProxy, UpstreamProxy};
use crate::session::{build_cookie_header_for_url, parse_set_cookie};
use crate::suite::{HttpExchange, SiteMapTree, SuiteLogger, ToolSource};

/// Default maximum bytes captured from a streaming `text/event-stream` response (1 MiB).
pub const MAX_SSE_CAPTURE_BYTES: usize = 1024 * 1024;

/// Default wall-clock cap for incremental `text/event-stream` response capture (2 seconds).
pub const MAX_SSE_CAPTURE_DURATION: Duration = Duration::from_secs(2);

/// How long a per-host lease in [`StatefulLeaseRegistry`] outlives a holder that never gives it
/// back; longer than any request takes.
pub const DEFAULT_LEASE_TTL: Duration = Duration::from_secs(600);

/// Where the workspace keeps the Assessment User-Agent.
pub const ASSESSMENT_IDENTITY_KEY: &str = "assessment_identity_json";

/// The Assessment User-Agent the workspace saved.
///
/// # Errors
/// It cannot be read. Send nothing then.
pub fn saved_identity(store: &WorkspaceStore) -> Result<AssessmentIdentity, String> {
    match store
        .get_kv(ASSESSMENT_IDENTITY_KEY)
        .map_err(|e| e.to_string())?
    {
        Some(raw) => serde_json::from_str(&raw)
            .map_err(|e| format!("saved Assessment User-Agent is unreadable: {e}")),
        None => Ok(AssessmentIdentity::default()),
    }
}

/// Maximum cookies retained in an in-memory [`SessionJarStore`].
pub const MAX_SESSION_COOKIES: usize = 4096;

/// Mutable HTTP request envelope passed to [`RequestResponseHook::on_request`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HookHttpRequest {
    pub method: String,
    /// `http` or `https`.
    pub scheme: String,
    pub host: String,
    pub path: String,
    pub headers: HeaderList,
    pub body: Vec<u8>,
}

/// Mutable HTTP response envelope passed to [`RequestResponseHook::on_response`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HookHttpResponse {
    pub method: String,
    pub host: String,
    pub path: String,
    pub status_code: u16,
    pub headers: HeaderList,
    pub body: Vec<u8>,
}

/// Live request/response hook seam for Luau or native custom tamper logic.
pub trait RequestResponseHook: Send + Sync + fmt::Debug {
    fn on_request(&self, req: &mut HookHttpRequest) -> Result<(), String>;
    fn on_response(&self, resp: &mut HookHttpResponse) -> Result<(), String>;

    /// Whether `on_response` can read or change a response; the pipeline decompresses response
    /// bodies before running hooks that do.
    fn handles_responses(&self) -> bool {
        true
    }
}

/// Composite hook executing a list of [`RequestResponseHook`] instances in order.
#[derive(Debug, Default, Clone)]
pub struct HookChain {
    hooks: Vec<Arc<dyn RequestResponseHook>>,
}

impl HookChain {
    #[must_use]
    pub fn new(hooks: Vec<Arc<dyn RequestResponseHook>>) -> Self {
        Self { hooks }
    }

    pub fn push(&mut self, hook: Arc<dyn RequestResponseHook>) {
        self.hooks.push(hook);
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.hooks.is_empty()
    }
}

impl RequestResponseHook for HookChain {
    fn on_request(&self, req: &mut HookHttpRequest) -> Result<(), String> {
        for hook in &self.hooks {
            hook.on_request(req)?;
        }
        Ok(())
    }

    fn on_response(&self, resp: &mut HookHttpResponse) -> Result<(), String> {
        for hook in &self.hooks {
            hook.on_response(resp)?;
        }
        Ok(())
    }

    fn handles_responses(&self) -> bool {
        self.hooks.iter().any(|h| h.handles_responses())
    }
}

/// Thread-safe session cookie jar backed by `session.rs` `parse_set_cookie` and
/// `build_cookie_header_for_url`.
#[derive(Debug, Clone, Default)]
pub struct SessionJarStore {
    cookies: Arc<Mutex<Vec<SessionCookieRecord>>>,
}

impl SessionJarStore {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn with_cookies(cookies: Vec<SessionCookieRecord>) -> Self {
        Self {
            cookies: Arc::new(Mutex::new(cookies)),
        }
    }

    /// Return a cloned snapshot of all cookies currently in the jar.
    #[must_use]
    pub fn snapshot(&self) -> Vec<SessionCookieRecord> {
        self.cookies
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Insert or replace a cookie record matched by its canonical `id` (`domain:path:name`).
    /// Cookies containing control characters (`\r`, `\n`, `\0`, etc.) in name, value, domain, or
    /// path are rejected fail-closed.
    pub fn upsert(&self, cookie: SessionCookieRecord) {
        if !is_valid_cookie_record(&cookie) {
            return;
        }
        let mut guard = self
            .cookies
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(existing) = guard.iter_mut().find(|c| c.id == cookie.id) {
            *existing = cookie;
            return;
        }
        if guard.len() >= MAX_SESSION_COOKIES {
            guard.remove(0);
        }
        guard.push(cookie);
    }

    /// Remove the cookie with canonical `id`; returns whether one was present.
    pub fn remove(&self, id: &str) -> bool {
        let mut guard = self
            .cookies
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let before = guard.len();
        guard.retain(|c| c.id != id);
        guard.len() != before
    }

    /// Parse all `Set-Cookie` response headers for `origin_host` and upsert RFC-6265 domain-valid
    /// cookies into the jar. Returns the number of cookies ingested.
    pub fn ingest_set_cookie_headers(
        &self,
        origin_host: &str,
        resp_headers: &HeaderList,
        now_ms: i64,
    ) -> usize {
        let norm_origin = normalize_host_only(origin_host);
        if norm_origin.is_empty() {
            return 0;
        }
        let mut ingested = 0usize;
        for line in resp_headers.get_all("set-cookie") {
            if has_forbidden_cookie_chars(line) {
                continue;
            }
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Some(cookie) = parse_set_cookie(&norm_origin, trimmed, now_ms)
                && is_valid_cookie_record(&cookie)
                && domain_matches_origin(&norm_origin, &cookie.domain)
            {
                self.upsert(cookie);
                ingested = ingested.saturating_add(1);
            }
        }
        ingested
    }

    /// Build the scoped `Cookie` header value matching `target_url` from the jar.
    #[must_use]
    pub fn cookie_header_for_url(&self, target_url: &str) -> Option<String> {
        let parsed = Url::parse(target_url).ok()?;
        let target_host = normalize_host_only(parsed.host_str()?);
        let guard = self
            .cookies
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let eligible: Vec<SessionCookieRecord> = guard
            .iter()
            .filter(|c| is_valid_cookie_record(c) && domain_matches_origin(&target_host, &c.domain))
            .cloned()
            .collect();
        build_cookie_header_for_url(&eligible, target_url)
    }

    /// Inject scoped cookies matching `target_url` into `req_headers`, preserving any explicit
    /// cookies already supplied on the request without clobbering them.
    pub fn inject_cookie_header(&self, target_url: &str, req_headers: &mut HeaderList) -> bool {
        let Some(jar_header) = self.cookie_header_for_url(target_url) else {
            return false;
        };
        if req_headers.contains("cookie") {
            // Several Cookie lines carry one cookie list; `set` below keeps a single line.
            let existing = req_headers.get_all("cookie").collect::<Vec<_>>().join("; ");
            let merged = merge_cookie_headers(&existing, &jar_header);
            req_headers.set("cookie", merged);
        } else {
            req_headers.push("Cookie", jar_header);
        }
        true
    }
}

fn has_forbidden_cookie_chars(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7f)
}

fn is_valid_cookie_record(cookie: &SessionCookieRecord) -> bool {
    !cookie.name.is_empty()
        && !cookie.domain.is_empty()
        && !has_forbidden_cookie_chars(&cookie.name)
        && !has_forbidden_cookie_chars(&cookie.value)
        && !has_forbidden_cookie_chars(&cookie.domain)
        && !has_forbidden_cookie_chars(&cookie.path)
        && !cookie
            .name
            .bytes()
            .any(|b| matches!(b, b';' | b'=' | b' ' | b'\t'))
        && !cookie.value.contains(';')
}

/// Enforce RFC 6265 §5.1.3 domain matching:
/// - Exact match always succeeds (including IP literals).
/// - IP-address origins NEVER suffix-match a `Domain` attribute.
/// - Single-label domains (e.g. `com`, `1`, `local`) NEVER suffix-match a different host.
fn domain_matches_origin(origin_host: &str, cookie_domain: &str) -> bool {
    let origin = origin_host
        .trim()
        .trim_matches(['[', ']'])
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let domain = cookie_domain
        .trim()
        .trim_matches(['[', ']'])
        .trim_start_matches('.')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if origin.is_empty()
        || domain.is_empty()
        || has_forbidden_cookie_chars(&origin)
        || has_forbidden_cookie_chars(&domain)
    {
        return false;
    }
    if origin == domain {
        return true;
    }
    if origin.parse::<IpAddr>().is_ok() || domain.parse::<IpAddr>().is_ok() {
        return false;
    }
    if !domain.contains('.') {
        return false;
    }
    origin.ends_with(&format!(".{domain}"))
}

/// Validate an HTTP request target path in strict origin-form (must start with `'/'`,
/// no whitespace or ASCII control characters `\r`, `\n`, `\0`).
pub fn validate_request_target_path(path: &str) -> Result<(), String> {
    if !path.starts_with('/') {
        return Err(format!(
            "request path must be in origin-form starting with '/': '{path}'"
        ));
    }
    if path.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err("request path contains forbidden whitespace or control characters".to_string());
    }
    Ok(())
}

/// The request-target of `url` as it is written: path, query and `#` part, with nothing
/// resolved, re-encoded or cut off. Only a space or tab, which would end the request line's
/// target, is percent-encoded; other control characters stay, for
/// [`validate_request_target_path`] to refuse.
pub(crate) fn typed_request_target(url: &str) -> String {
    let url = url.trim_matches(|c: char| c <= ' ');
    let after_scheme = url.find("://").map_or(url, |at| &url[at + 3..]);
    let target = after_scheme
        .find(['/', '\\', '?', '#'])
        .map_or("", |at| &after_scheme[at..]);
    let slash = if target.starts_with(['/', '\\']) {
        ""
    } else {
        "/"
    };
    format!("{slash}{target}")
        .replace(' ', "%20")
        .replace('\t', "%09")
}

/// Whether `http::Uri`, and so hyper, writes `target` byte for byte: it cuts a `#` part off
/// and refuses `<`, `>` and a backtick.
pub(crate) fn uri_carries(target: &str) -> bool {
    !target.contains(['#', '<', '>', '`'])
}

/// [`ScopePolicy::evaluate_url`] for a URL whose path goes out as written. There a `#` is on
/// the wire, where a server may read it as part of the path, so that reading is judged too.
pub(crate) fn evaluate_typed_url(
    policy: &ScopePolicy,
    url: &str,
    risk: ActionRisk,
) -> PolicyDecision {
    let decision = policy.evaluate_url(url, risk);
    if !url.contains('#') {
        return decision;
    }
    decision.strictest(policy.evaluate_url(&url.replace('#', "%23"), risk))
}

pub(crate) fn validate_header_list(headers: &HeaderList) -> Result<(), String> {
    for (name, value) in headers.iter() {
        if name.is_empty()
            || name.bytes().any(|b| b <= 0x20 || b == 0x7f)
            || HeaderName::from_bytes(name.as_bytes()).is_err()
        {
            return Err(format!("invalid HTTP header name '{name}'"));
        }
        if value
            .bytes()
            .any(|b| b == b'\r' || b == b'\n' || b == 0 || b == 0x7f)
            || HeaderValue::from_str(value).is_err()
        {
            return Err(format!(
                "invalid HTTP header value for '{name}' (control/CRLF rejected)"
            ));
        }
    }
    Ok(())
}

fn validate_hook_request(req: &HookHttpRequest) -> Result<(), String> {
    if req.method.is_empty()
        || req.method.bytes().any(|b| b <= 0x20 || b == 0x7f)
        || Method::from_bytes(req.method.as_bytes()).is_err()
    {
        return Err(format!("invalid HTTP method '{}'", req.method));
    }
    validate_request_target_path(&req.path)?;
    validate_header_list(&req.headers)
}

fn validate_hook_response(resp: &HookHttpResponse) -> Result<(), String> {
    validate_header_list(&resp.headers)
}

fn merge_cookie_headers(existing: &str, jar: &str) -> String {
    let mut parts: Vec<String> = Vec::new();
    let mut seen_names: BTreeSet<String> = BTreeSet::new();

    for raw in existing.split(';') {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some((name, _)) = trimmed.split_once('=') {
            seen_names.insert(name.trim().to_string());
        }
        parts.push(trimmed.to_string());
    }

    for raw in jar.split(';') {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let name = trimmed
            .split_once('=')
            .map(|(n, _)| n.trim())
            .unwrap_or(trimmed);
        if !seen_names.contains(name) {
            seen_names.insert(name.to_string());
            parts.push(trimmed.to_string());
        }
    }

    parts.join("; ")
}

/// Apply the first matching per-origin [`AssessmentIdentity`] User-Agent to `headers`.
///
/// `target_origin_or_url` may be either an origin (`http://127.0.0.1:8080`) or a full request URL.
/// Existing `User-Agent` headers (any casing) are replaced only when an identity rule matches.
pub fn apply_assessment_identity_ua(
    headers: &mut HeaderList,
    target_origin_or_url: &str,
    rules: &[AssessmentIdentity],
) -> Option<String> {
    for rule in rules {
        if let Some(ua) = rule.user_agent_for(target_origin_or_url) {
            headers.remove("user-agent");
            headers.push("User-Agent", ua.clone());
            return Some(ua);
        }
    }
    None
}

/// RAII guard that releases a [`StatefulLeaseRegistry`] host lease automatically on drop.
#[derive(Debug)]
pub struct HostLeaseGuard {
    registry: Arc<StatefulLeaseRegistry>,
    host: String,
    owner: String,
}

impl Drop for HostLeaseGuard {
    fn drop(&mut self) {
        self.registry.release(&self.host, &self.owner);
    }
}

/// Result of bounded incremental SSE body capture via [`read_sse_body_bounded`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SseCaptureResult {
    pub bytes: Vec<u8>,
    pub truncated_by_bytes: bool,
    pub truncated_by_timeout: bool,
    /// Why the stream broke off after `bytes`, when it did.
    pub broke_off: Option<String>,
}

/// Return `true` if `headers` contains a `Content-Type` header matching `text/event-stream`.
#[must_use]
pub fn is_sse_response(headers: &HeaderList) -> bool {
    headers
        .get_all("content-type")
        .any(|v| v.to_ascii_lowercase().contains("text/event-stream"))
}

/// Read an HTTP `text/event-stream` response body incrementally with strict byte and wall-clock
/// bounds so long-lived or infinite SSE streams never hang the proxy or repeater.
pub async fn read_sse_body_bounded<B>(
    mut body: B,
    max_bytes: usize,
    max_duration: Duration,
) -> Result<SseCaptureResult, String>
where
    B: Body + Unpin,
    B::Data: Buf,
    B::Error: fmt::Display,
{
    let cap = max_bytes.max(1);
    let deadline = tokio::time::Instant::now() + max_duration;
    let mut out = Vec::new();
    let mut truncated_by_bytes = false;
    let mut truncated_by_timeout = false;
    let mut broke_off = None;

    loop {
        match tokio::time::timeout_at(deadline, body.frame()).await {
            Ok(Some(Ok(frame))) => {
                if let Ok(mut data) = frame.into_data() {
                    while data.has_remaining() {
                        let chunk = data.chunk();
                        let chunk_len = chunk.len();
                        let remaining_cap = cap.saturating_sub(out.len());
                        if remaining_cap == 0 {
                            truncated_by_bytes = true;
                            break;
                        }
                        let take = chunk_len.min(remaining_cap);
                        out.extend_from_slice(&chunk[..take]);
                        data.advance(take);
                        if take < chunk_len {
                            truncated_by_bytes = true;
                            break;
                        }
                    }
                    if truncated_by_bytes {
                        break;
                    }
                }
            }
            Ok(Some(Err(err))) => {
                if out.is_empty() {
                    return Err(err.to_string());
                }
                broke_off = Some(err.to_string());
                break;
            }
            Ok(None) => break,
            Err(_) => {
                truncated_by_timeout = true;
                break;
            }
        }
    }

    Ok(SseCaptureResult {
        bytes: out,
        truncated_by_bytes,
        truncated_by_timeout,
        broke_off,
    })
}

tokio::task_local! {
    static WORKSPACE_CONTROLS: Arc<ProxyPipelineControls>;
    static PACE_WAIT: Arc<std::sync::Mutex<PaceWait>>;
    static STREAM_READ: Arc<StreamRead>;
}

/// How much of an event stream the sends of one piece of work read, and whether that was all.
pub(crate) struct StreamRead {
    pub(crate) max_bytes: usize,
    pub(crate) max_duration: Duration,
    cut: std::sync::atomic::AtomicBool,
}

impl StreamRead {
    pub(crate) const fn new(max_bytes: usize, max_duration: Duration) -> Self {
        Self {
            max_bytes,
            max_duration,
            cut: std::sync::atomic::AtomicBool::new(false),
        }
    }

    pub(crate) fn note(&self, read: &SseCaptureResult) {
        if read.truncated_by_bytes || read.truncated_by_timeout || read.broke_off.is_some() {
            self.cut.store(true, std::sync::atomic::Ordering::Relaxed);
        }
    }

    /// Whether a stream went on after its reader stopped.
    pub(crate) fn was_cut(&self) -> bool {
        self.cut.load(std::sync::atomic::Ordering::Relaxed)
    }
}

/// Run `work`, whose sends read an event stream as far as `read` says instead of for the
/// usual moment.
pub(crate) async fn reading_streams<F: Future>(read: &Arc<StreamRead>, work: F) -> F::Output {
    STREAM_READ.scope(Arc::clone(read), work).await
}

/// The limits [`reading_streams`] set for the work that runs now.
pub(crate) fn stream_read() -> Option<Arc<StreamRead>> {
    STREAM_READ.try_with(Arc::clone).ok()
}

/// How long the sends of one [`timeout_paced`] have waited for their pacer's leave.
#[derive(Default)]
struct PaceWait {
    total: Duration,
    waiting: u32,
    since: Option<tokio::time::Instant>,
}

impl PaceWait {
    fn so_far(&self) -> Duration {
        self.total + self.since.map_or(Duration::ZERO, |since| since.elapsed())
    }
}

/// Counts as waiting while it lives, so a cancelled wait ends too.
struct Waiting(Arc<std::sync::Mutex<PaceWait>>);

impl Waiting {
    fn start(wait: Arc<std::sync::Mutex<PaceWait>>) -> Self {
        {
            let mut held = wait
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            held.waiting += 1;
            held.since.get_or_insert_with(tokio::time::Instant::now);
        }
        Self(wait)
    }
}

impl Drop for Waiting {
    fn drop(&mut self) {
        let mut held = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        held.waiting -= 1;
        if held.waiting == 0
            && let Some(since) = held.since.take()
        {
            held.total += since.elapsed();
        }
    }
}

/// The work of a [`timeout_paced`] took longer than its limit.
#[derive(Debug)]
pub struct Overdue;

/// `tokio::time::timeout` for work that sends: the time its sends wait for the pacer's leave
/// does not count, so a busy host does not read as one that does not answer.
///
/// # Errors
/// [`Overdue`] when the work ran for `limit` outside such waits.
pub async fn timeout_paced<F: Future>(limit: Duration, work: F) -> Result<F::Output, Overdue> {
    if let Ok(wait) = PACE_WAIT.try_with(Arc::clone) {
        return run_paced(limit, &wait, work).await;
    }
    let wait = Arc::<std::sync::Mutex<PaceWait>>::default();
    PACE_WAIT
        .scope(Arc::clone(&wait), run_paced(limit, &wait, work))
        .await
}

async fn run_paced<F: Future>(
    limit: Duration,
    wait: &std::sync::Mutex<PaceWait>,
    work: F,
) -> Result<F::Output, Overdue> {
    let waited = || {
        wait.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .so_far()
    };
    let (started, before) = (tokio::time::Instant::now(), waited());
    let mut work = std::pin::pin!(work);
    loop {
        let used = started
            .elapsed()
            .saturating_sub(waited().saturating_sub(before));
        let Some(left) = limit.checked_sub(used).filter(|left| !left.is_zero()) else {
            return Err(Overdue);
        };
        tokio::select! {
            biased;
            out = &mut work => return Ok(out),
            () = tokio::time::sleep(left) => {}
        }
    }
}

/// Run `work` with `controls` as those of every send in it that names none of its own: its
/// login steps and checks too, however deep they are made.
pub async fn with_workspace_controls<F: Future>(
    controls: ProxyPipelineControls,
    work: F,
) -> F::Output {
    WORKSPACE_CONTROLS.scope(Arc::new(controls), work).await
}

/// The controls [`with_workspace_controls`] set for the work that runs now.
#[must_use]
pub fn workspace_controls() -> Option<Arc<ProxyPipelineControls>> {
    WORKSPACE_CONTROLS.try_with(Arc::clone).ok()
}

/// Composable runtime pipeline controls shared across MITM proxy forwarding and HTTP replay.
///
/// `ProxyPipelineControls::default()` leaves all optional runtime controls disabled for full
/// backward compatibility with existing proxy and replay callers.
#[derive(Debug, Clone)]
pub struct ProxyPipelineControls {
    pub scope_policy: Option<ScopePolicy>,
    pub pacer: Option<Arc<EgressPacer>>,
    pub intercept_rules: Vec<AssetInterceptRule>,
    pub leases: Option<Arc<StatefulLeaseRegistry>>,
    pub lease_ttl: Duration,
    pub identity_rules: Vec<AssessmentIdentity>,
    pub session_jar: Option<Arc<SessionJarStore>>,
    /// Whether responses' `Set-Cookie` headers are added to `session_jar`. Off for a jar holding
    /// only operator-saved cookies (see [`Self::with_saved_session_jar`]).
    pub learn_session_cookies: bool,
    pub hooks: Option<Arc<dyn RequestResponseHook>>,
    pub suite_logger: Option<Arc<Mutex<SuiteLogger>>>,
    pub site_map: Option<Arc<Mutex<SiteMapTree>>>,
    pub sse_capture_max_bytes: usize,
    pub sse_capture_duration: Duration,
}

impl Default for ProxyPipelineControls {
    fn default() -> Self {
        Self {
            scope_policy: None,
            pacer: None,
            intercept_rules: Vec::new(),
            leases: None,
            lease_ttl: DEFAULT_LEASE_TTL,
            identity_rules: Vec::new(),
            session_jar: None,
            learn_session_cookies: false,
            hooks: None,
            suite_logger: None,
            site_map: None,
            sse_capture_max_bytes: MAX_SSE_CAPTURE_BYTES,
            sse_capture_duration: MAX_SSE_CAPTURE_DURATION,
        }
    }
}

impl ProxyPipelineControls {
    /// Attach a [`ScopePolicy`] enforced fail-closed (including normalized URL path prefix
    /// allow/deny rules) before and after outgoing request hooks.
    #[must_use]
    pub fn with_scope_policy(mut self, policy: ScopePolicy) -> Self {
        self.scope_policy = Some(policy);
        self
    }

    #[must_use]
    pub fn with_pacer(mut self, pacer: Arc<EgressPacer>) -> Self {
        self.pacer = Some(pacer);
        self
    }

    #[must_use]
    pub fn with_intercept_rules(mut self, rules: Vec<AssetInterceptRule>) -> Self {
        self.intercept_rules = rules;
        self
    }

    #[must_use]
    pub fn with_leases(mut self, leases: Arc<StatefulLeaseRegistry>) -> Self {
        self.leases = Some(leases);
        self
    }

    #[must_use]
    pub const fn with_lease_ttl(mut self, ttl: Duration) -> Self {
        self.lease_ttl = ttl;
        self
    }

    #[must_use]
    pub fn with_identity_rules(mut self, rules: Vec<AssessmentIdentity>) -> Self {
        self.identity_rules = rules;
        self
    }

    /// Inject the jar's cookies into requests and learn `Set-Cookie` from responses, for traffic
    /// Penta originates (agent, crawler, replay).
    #[must_use]
    pub fn with_session_jar(mut self, jar: Arc<SessionJarStore>) -> Self {
        self.session_jar = Some(jar);
        self.learn_session_cookies = true;
        self
    }

    /// Inject only the cookies already in `jar` (the ones the operator saved), never learning
    /// cookies from responses: browser traffic keeps its own session, so one login does not leak
    /// into an anonymous or second-user browser profile.
    #[must_use]
    pub fn with_saved_session_jar(mut self, jar: Arc<SessionJarStore>) -> Self {
        self.session_jar = Some(jar);
        self.learn_session_cookies = false;
        self
    }

    #[must_use]
    pub fn with_hooks(mut self, hooks: Arc<dyn RequestResponseHook>) -> Self {
        self.hooks = Some(hooks);
        self
    }

    #[must_use]
    pub fn with_suite_logger(mut self, logger: Arc<Mutex<SuiteLogger>>) -> Self {
        self.suite_logger = Some(logger);
        self
    }

    #[must_use]
    pub fn with_site_map(mut self, site_map: Arc<Mutex<SiteMapTree>>) -> Self {
        self.site_map = Some(site_map);
        self
    }

    #[must_use]
    pub const fn with_sse_limits(mut self, max_bytes: usize, max_duration: Duration) -> Self {
        self.sse_capture_max_bytes = max_bytes;
        self.sse_capture_duration = max_duration;
        self
    }

    /// Evaluate configured `AssetInterceptRule`s fail-closed (`Block` and `Ask` deny egress).
    pub fn check_asset_intercept(
        &self,
        host: &str,
        resolved_ip: Option<IpAddr>,
    ) -> Result<(), String> {
        check_asset_intercept_rules(&self.intercept_rules, host, resolved_ip)
    }

    /// Take the lease of `host_key` for a request of `owner` that may change something there,
    /// when `leases` is attached. One owner may hold it several times at once; another is
    /// refused until it is free. A read (`GET`, `HEAD`, `OPTIONS`) takes none.
    pub fn acquire_lease(
        &self,
        host_key: &str,
        owner: &str,
        method: &str,
    ) -> Result<Option<HostLeaseGuard>, String> {
        let Some(ref registry) = self.leases else {
            return Ok(None);
        };
        if ActionRisk::from_http_method(method) == ActionRisk::Passive {
            return Ok(None);
        }
        registry
            .take(host_key, owner, self.lease_ttl)
            .map_err(|why| format!("{why}: this request was not sent"))?;
        Ok(Some(HostLeaseGuard {
            registry: Arc::clone(registry),
            host: host_key.to_string(),
            owner: owner.to_string(),
        }))
    }

    /// Whether a send under these controls waits for a pacer's leave itself.
    #[must_use]
    pub fn paces(&self) -> bool {
        self.pacer.is_some()
    }

    /// Wait for the pacer's leave to send to `host_key`, to be held until the answer is in.
    pub async fn pace_egress(&self, host_key: &str) -> PaceSlot {
        let Some(ref pacer) = self.pacer else {
            return PaceSlot::default();
        };
        let _waiting = PACE_WAIT.try_with(Arc::clone).ok().map(Waiting::start);
        pacer.acquire(host_key).await
    }

    /// Record an upstream HTTP response into the pacer: its status (429/503 backoff) and its
    /// `Retry-After` header.
    pub fn record_egress_status(
        &self,
        host_key: &str,
        status_code: u16,
        retry_after: Option<&str>,
    ) {
        if let Some(ref pacer) = self.pacer {
            pacer.record_status(host_key, status_code, retry_after);
        }
    }

    /// Enforce attached [`ScopePolicy`] (host, normalized path allow/deny prefixes, and HTTP
    /// method risk) fail-closed before egress.
    pub fn check_url_scope(&self, target_url: &str, method: &str) -> Result<(), String> {
        let Some(ref policy) = self.scope_policy else {
            return Ok(());
        };
        let risk = ActionRisk::from_http_method(method);
        match policy.evaluate_url(target_url, risk) {
            PolicyDecision::Allow => Ok(()),
            PolicyDecision::Deny { reason } | PolicyDecision::RequireApproval { reason } => {
                Err(reason)
            }
        }
    }

    /// Apply scope enforcement, per-origin identity User-Agent, scoped session cookies, and
    /// request hooks, strictly validating hook-mutated method, origin-form path, headers, and
    /// post-hook URL path scope.
    pub fn prepare_outgoing_request(
        &self,
        target_url: &str,
        req: &mut HookHttpRequest,
    ) -> Result<(), String> {
        self.check_url_scope(target_url, &req.method)?;
        // It names the job to the origins that asked for it, not to a neighbour on the server.
        let url = Url::parse(target_url).ok();
        let origin = url
            .as_ref()
            .and_then(|url| url.host_str().zip(url.port_or_known_default()));
        let asked = |headers: &HeaderList| {
            origin.is_some_and(|(host, port)| asks_for_host(headers, host, port))
        };
        let user_agent = |headers: &HeaderList| headers.get("user-agent").map(str::to_string);
        let typed = user_agent(&req.headers);
        if asked(&req.headers) {
            apply_assessment_identity_ua(&mut req.headers, target_url, &self.identity_rules);
        }
        if let Some(ref jar) = self.session_jar {
            jar.inject_cookie_header(target_url, &mut req.headers);
        }
        if let Some(ref hook) = self.hooks {
            let was = req.body.len();
            let sent = user_agent(&req.headers);
            hook.on_request(req)?;
            if sent != typed && user_agent(&req.headers) == sent && !asked(&req.headers) {
                match typed {
                    Some(own) => req.headers.set("user-agent", own),
                    None => {
                        req.headers.remove("user-agent");
                    }
                }
            }
            // A length that was right stays right; one typed wrong is the person's.
            if req.body.len() != was
                && req.headers.get("content-length").map(str::trim) == Some(&was.to_string())
            {
                req.headers
                    .set("content-length", req.body.len().to_string());
            }
        }
        validate_hook_request(req)?;
        if self.scope_policy.is_some() {
            let final_url = rebuild_url_with_path(target_url, &req.path)?;
            self.check_url_scope(&final_url, &req.method)?;
        }
        Ok(())
    }

    /// These controls for a request that goes to a host but asks for another: without the
    /// session cookies and identity saved for the first, and without hooks unless `hooks`.
    pub(crate) fn for_another_host(&self, hooks: bool) -> Self {
        Self {
            identity_rules: Vec::new(),
            session_jar: None,
            hooks: self.hooks.clone().filter(|_| hooks),
            ..self.clone()
        }
    }

    /// These controls for a request that goes out as it was given, one of an account or of a
    /// proof: without the session cookies and the hooks, which would change it. Host rules,
    /// pace, back-off and leases stay.
    #[must_use]
    pub fn as_given(&self) -> Self {
        Self {
            session_jar: None,
            hooks: None,
            ..self.clone()
        }
    }

    /// [`Self::prepare_outgoing_request`], with hooks run off the async threads so that a slow
    /// one does not hold up other traffic.
    pub async fn prepare_request(
        &self,
        target_url: String,
        mut req: HookHttpRequest,
    ) -> Result<HookHttpRequest, String> {
        if self.hooks.is_none() {
            self.prepare_outgoing_request(&target_url, &mut req)?;
            return Ok(req);
        }
        let controls = self.clone();
        tokio::task::spawn_blocking(move || {
            controls
                .prepare_outgoing_request(&target_url, &mut req)
                .map(|()| req)
        })
        .await
        .map_err(|e| e.to_string())?
    }

    /// [`Self::process_incoming_response`], with hooks run off the async threads.
    pub async fn process_response(
        &self,
        origin_host: &str,
        mut resp: HookHttpResponse,
        now_ms: i64,
    ) -> Result<HookHttpResponse, String> {
        if !self.reads_responses() {
            self.process_incoming_response(origin_host, &mut resp, now_ms)?;
            return Ok(resp);
        }
        let controls = self.clone();
        let origin = origin_host.to_string();
        tokio::task::spawn_blocking(move || {
            controls
                .process_incoming_response(&origin, &mut resp, now_ms)
                .map(|()| resp)
        })
        .await
        .map_err(|e| e.to_string())?
    }

    /// Run response hooks (on a decompressed body), validate mutated headers, and ingest
    /// `Set-Cookie` headers into a learning `session_jar`.
    pub fn process_incoming_response(
        &self,
        origin_host: &str,
        resp: &mut HookHttpResponse,
        now_ms: i64,
    ) -> Result<(), String> {
        if let Some(hook) = &self.hooks
            && hook.handles_responses()
        {
            // Hooks see and edit text; the plain body is sent without its `Content-Encoding`,
            // as body rules do.
            if resp.headers.contains("content-encoding") {
                crate::encoding::unpack_body(
                    &mut resp.headers,
                    &mut resp.body,
                    crate::encoding::DEFAULT_MAX_DECODED_BYTES,
                );
            }
            hook.on_response(resp)?;
        }
        validate_hook_response(resp)?;
        self.learn_cookies(origin_host, &resp.headers, now_ms);
        Ok(())
    }

    /// Whether a hook reads or changes response bodies, so they must be read whole first.
    #[must_use]
    pub(crate) fn reads_responses(&self) -> bool {
        self.hooks.as_ref().is_some_and(|h| h.handles_responses())
    }

    /// Put the response's `Set-Cookie` lines in the session jar, when it learns them.
    pub(crate) fn learn_cookies(&self, origin_host: &str, headers: &HeaderList, now_ms: i64) {
        if self.learn_session_cookies
            && let Some(jar) = &self.session_jar
        {
            jar.ingest_set_cookie_headers(origin_host, headers, now_ms);
        }
    }

    /// Resolve and pin a proxy of the upstream rules, enforcing the saved-proxy address rule and
    /// the asset rules on both the name and every address. Returns the handle that dials it.
    pub(crate) async fn pin_routed_proxy(
        &self,
        resolver: &PinnedResolver,
        policy: &ScopePolicy,
        proxy: &UpstreamProxy,
    ) -> Result<PinnedProxy, String> {
        let (host, port) = proxy.endpoint();
        self.check_asset_intercept(host, None)?;
        let pinned = resolver
            .resolve_and_pin_proxy(policy, host, port)
            .await
            .map_err(|e| format!("upstream proxy SSRF/DNS policy denied '{proxy}': {e}"))?;
        for addr in &pinned {
            self.check_asset_intercept(host, Some(addr.ip()))?;
        }
        Ok(PinnedProxy::new(proxy.clone(), pinned))
    }

    /// Record a completed HTTP exchange into attached `SuiteLogger` and `SiteMapTree`.
    pub fn record_suite_exchange(
        &self,
        tool: ToolSource,
        exchange: &HttpExchange,
        policy: &ScopePolicy,
        note: Option<String>,
    ) {
        if let Some(ref logger) = self.suite_logger {
            let mut guard = logger
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.record_exchange(tool, exchange, policy, note);
        }
        if let Some(ref tree) = self.site_map {
            let mut guard = tree
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.ingest_exchange(exchange, policy);
        }
    }
}

fn rebuild_url_with_path(target_url: &str, path: &str) -> Result<String, String> {
    let parsed = Url::parse(target_url).map_err(|e| format!("invalid target URL: {e}"))?;
    let host = parsed
        .host_str()
        .ok_or_else(|| "target URL missing host".to_string())?;
    let authority = match parsed.port() {
        Some(p) if host.contains(':') && !host.starts_with('[') => format!("[{host}]:{p}"),
        Some(p) => format!("{host}:{p}"),
        None => host.to_string(),
    };
    Ok(format!("{}://{authority}{path}", parsed.scheme()))
}

fn normalize_host_only(raw_host: &str) -> String {
    let trimmed = raw_host.trim().trim_end_matches('.');
    if let Some(rest) = trimmed.strip_prefix('[') {
        return rest.split(']').next().unwrap_or(rest).to_ascii_lowercase();
    }
    if trimmed.matches(':').count() > 1 {
        return trimmed.to_ascii_lowercase();
    }
    trimmed
        .split(':')
        .next()
        .unwrap_or(trimmed)
        .to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jar_cookie_merge_keeps_every_existing_cookie_line() {
        let jar = SessionJarStore::with_cookies(vec![SessionCookieRecord {
            id: "app.example.com:/:jar".to_string(),
            domain: "app.example.com".to_string(),
            path: "/".to_string(),
            name: "jar".to_string(),
            value: "3".to_string(),
            secure: false,
            http_only: false,
            updated_at_ms: 1000,
        }]);
        let mut headers: HeaderList = [("Cookie", "a=1"), ("Accept", "*/*"), ("cookie", "b=2")]
            .into_iter()
            .collect();
        assert!(jar.inject_cookie_header("http://app.example.com/x", &mut headers));
        let cookies: Vec<&str> = headers.get_all("cookie").collect();
        assert_eq!(cookies.len(), 1, "{cookies:?}");
        for part in ["a=1", "b=2", "jar=3"] {
            assert!(cookies[0].contains(part), "{cookies:?}");
        }
    }

    #[test]
    fn session_jar_merges_without_clobbering_explicit_cookies_and_blocks_foreign_domain() {
        let jar = SessionJarStore::new();
        let resp_hdrs: HeaderList = [
            ("Set-Cookie", "sid=from-jar; Path=/"),
            ("Set-Cookie", "theme=dark; Path=/"),
            ("Set-Cookie", "evil=1; Domain=other.local; Path=/"),
        ]
        .into_iter()
        .collect();
        let ingested = jar.ingest_set_cookie_headers("app.local:8080", &resp_hdrs, 1000);
        assert_eq!(ingested, 2);

        let mut req_hdrs: HeaderList = [("Cookie", "sid=explicit-override")].into_iter().collect();
        assert!(jar.inject_cookie_header("http://app.local:8080/dashboard", &mut req_hdrs));
        assert_eq!(
            req_hdrs.get("Cookie"),
            Some("sid=explicit-override; theme=dark")
        );

        let mut other_hdrs = HeaderList::new();
        assert!(!jar.inject_cookie_header("http://other.local:8080/", &mut other_hdrs));
        assert!(!other_hdrs.contains("Cookie"));
    }

    #[test]
    fn saved_session_jar_injects_only_saved_cookies_and_never_learns_from_responses() {
        let jar = Arc::new(SessionJarStore::with_cookies(vec![SessionCookieRecord {
            id: "app.local:/:sid".to_string(),
            domain: "app.local".to_string(),
            path: "/".to_string(),
            name: "sid".to_string(),
            value: "operator-saved".to_string(),
            secure: false,
            http_only: true,
            updated_at_ms: 1,
        }]));
        let pipeline = ProxyPipelineControls::default().with_saved_session_jar(Arc::clone(&jar));

        // The browser logs in as someone else: its Set-Cookie must not enter the jar.
        let mut resp = HookHttpResponse {
            method: "POST".to_string(),
            host: "app.local".to_string(),
            path: "/login".to_string(),
            status_code: 200,
            headers: [("Set-Cookie", "session=browser-login; Path=/")]
                .into_iter()
                .collect(),
            body: Vec::new(),
        };
        assert!(
            pipeline
                .process_incoming_response("app.local", &mut resp, 1000)
                .is_ok()
        );
        assert_eq!(jar.snapshot().len(), 1, "{:?}", jar.snapshot());

        let request = |cookie: Option<&str>| HookHttpRequest {
            method: "GET".to_string(),
            scheme: "http".to_string(),
            host: "app.local".to_string(),
            path: "/me".to_string(),
            headers: cookie.map(|c| ("Cookie", c)).into_iter().collect(),
            body: Vec::new(),
        };
        // Absent: the saved cookie is added; the browser's learned one is not.
        let mut req = request(None);
        assert!(
            pipeline
                .prepare_outgoing_request("http://app.local/me", &mut req)
                .is_ok()
        );
        let sent = req.headers.get_joined("cookie").unwrap_or_default();
        assert!(sent.contains("sid=operator-saved"), "{sent}");
        assert!(!sent.contains("browser-login"), "{sent}");

        // Present: the request's own cookie of that name wins.
        let mut req = request(Some("sid=fresh-profile"));
        assert!(
            pipeline
                .prepare_outgoing_request("http://app.local/me", &mut req)
                .is_ok()
        );
        let sent = req.headers.get_joined("cookie").unwrap_or_default();
        assert_eq!(sent, "sid=fresh-profile");
    }

    #[derive(Debug)]
    struct UppercaseBodyHook;

    impl RequestResponseHook for UppercaseBodyHook {
        fn on_request(&self, _req: &mut HookHttpRequest) -> Result<(), String> {
            Ok(())
        }

        fn on_response(&self, resp: &mut HookHttpResponse) -> Result<(), String> {
            let text = String::from_utf8(resp.body.clone()).map_err(|e| e.to_string())?;
            resp.body = text.to_uppercase().into_bytes();
            Ok(())
        }
    }

    #[test]
    fn response_hooks_see_a_decompressed_body_and_its_encoding_is_dropped()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::io::Write as _;
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gz.write_all(b"{\"role\":\"user\"}")?;
        let compressed = gz.finish()?;
        let pipeline =
            ProxyPipelineControls::default()
                .with_hooks(Arc::new(HookChain::new(vec![
                    Arc::new(UppercaseBodyHook) as Arc<dyn RequestResponseHook>
                ])));
        let mut resp = HookHttpResponse {
            method: "GET".to_string(),
            host: "app.local".to_string(),
            path: "/me".to_string(),
            status_code: 200,
            headers: [
                ("Content-Encoding", "gzip".to_string()),
                ("Content-Length", compressed.len().to_string()),
            ]
            .into_iter()
            .collect(),
            body: compressed,
        };
        pipeline.process_incoming_response("app.local", &mut resp, 1000)?;
        assert_eq!(resp.body, b"{\"ROLE\":\"USER\"}");
        assert!(!resp.headers.contains("content-encoding"));
        Ok(())
    }

    #[test]
    fn scope_policy_json_and_yaml_backwards_compatibility_and_path_rules()
    -> Result<(), Box<dyn std::error::Error>> {
        // Legacy JSON/YAML without path rule fields deserialize cleanly
        let legacy_json =
            r#"{"allow_hosts":["127.0.0.1:8080"],"deny_hosts":[],"allow_loopback_lab":true}"#;
        let from_json: ScopePolicy = serde_json::from_str(legacy_json)?;
        assert!(!from_json.has_path_rules());
        assert_eq!(
            from_json.evaluate_url("http://127.0.0.1:8080/anything", ActionRisk::Passive),
            PolicyDecision::Allow
        );
        let reserialized = serde_json::to_string(&from_json)?;
        assert!(!reserialized.contains("allow_paths"));
        assert!(!reserialized.contains("deny_paths"));

        let yaml_with_paths = "\
allow_hosts:\n  - 127.0.0.1:8080\ndeny_hosts: []\nallow_loopback_lab: true\nallow_paths:\n  - /api/v1/\ndeny_paths:\n  - /api/v1/admin\n";
        let from_yaml: ScopePolicy = serde_yaml_ng::from_str(yaml_with_paths)?;
        assert!(from_yaml.has_path_rules());
        assert_eq!(
            from_yaml.evaluate_url("http://127.0.0.1:8080/api/v1/users", ActionRisk::Passive),
            PolicyDecision::Allow
        );
        assert!(matches!(
            from_yaml.evaluate_url(
                "http://127.0.0.1:8080/api/v1/%2e%2e/admin",
                ActionRisk::Passive
            ),
            PolicyDecision::Deny { .. }
        ));
        assert!(matches!(
            from_yaml.evaluate_url("http://127.0.0.1:8080/api/v1/ADMIN", ActionRisk::Passive),
            PolicyDecision::Deny { .. }
        ));
        Ok(())
    }

    #[derive(Debug)]
    struct PathRewriteBypassHook {
        target_path: String,
    }

    impl RequestResponseHook for PathRewriteBypassHook {
        fn on_request(&self, req: &mut HookHttpRequest) -> Result<(), String> {
            req.path = self.target_path.clone();
            Ok(())
        }

        fn on_response(&self, _resp: &mut HookHttpResponse) -> Result<(), String> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn live_loopback_proxy_repeater_and_intruder_enforce_path_scope_before_upstream()
    -> Result<(), Box<dyn std::error::Error>> {
        use domain::{BlobStore, EventBus, WorkspaceStore};
        use policy::PaceConfig;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::{TcpListener, TcpStream};

        use crate::intruder::{IntruderConfig, IntruderMode, run_intruder_batch};
        use crate::replay::{ReplayRequest, replay_with_pipeline};
        use crate::{ProxyConfig, start_proxy_with_pipeline};

        let hit_paths: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let hits_clone = Arc::clone(&hit_paths);
        let upstream = TcpListener::bind("127.0.0.1:0").await?;
        let upstream_addr = upstream.local_addr()?;

        let server_handle = tokio::spawn(async move {
            while let Ok((mut sock, _)) = upstream.accept().await {
                let hits = Arc::clone(&hits_clone);
                tokio::spawn(async move {
                    let mut buf = [0_u8; 4096];
                    if let Ok(n) = sock.read(&mut buf).await
                        && n > 0
                    {
                        let req_str = String::from_utf8_lossy(&buf[..n]);
                        let req_path = req_str
                            .lines()
                            .next()
                            .and_then(|l| l.split_whitespace().nth(1))
                            .unwrap_or("")
                            .to_string();
                        hits.lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .push(req_path);
                        let _ = sock
                            .write_all(
                                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                            )
                            .await;
                    }
                });
            }
        });

        let dir = tempfile::tempdir()?;
        let blobs = BlobStore::open(dir.path().join("blobs"))?;
        let store = WorkspaceStore::open_in_memory()?;
        let bus = EventBus::new();

        let policy = ScopePolicy::new(vec![upstream_addr.to_string()], vec![], true)
            .with_path_rules(
                vec!["/api/v1".to_string()],
                vec!["/api/v1/admin".to_string()],
            );
        let pipeline = ProxyPipelineControls::default().with_scope_policy(policy.clone());

        let running = start_proxy_with_pipeline(
            ProxyConfig {
                listen_addr: "127.0.0.1:0".to_string(),
                record_bodies: true,
                max_body_bytes: 64 * 1024,
            },
            policy.clone(),
            store.clone(),
            blobs.clone(),
            bus.clone(),
            "path-scope-test",
            pipeline.clone(),
        )
        .await?;

        let send_via_proxy = |raw_req: String| {
            let proxy_addr = running.addr;
            async move {
                let mut client = TcpStream::connect(proxy_addr).await?;
                client.write_all(raw_req.as_bytes()).await?;
                let mut out = Vec::new();
                client.read_to_end(&mut out).await?;
                Ok::<String, std::io::Error>(String::from_utf8_lossy(&out).into_owned())
            }
        };

        // 1. Live Proxy: /api/v1/users is allowed and reaches loopback server
        let allowed_resp = send_via_proxy(format!(
            "GET http://{upstream_addr}/api/v1/users HTTP/1.1\r\nHost: {upstream_addr}\r\nConnection: close\r\n\r\n"
        ))
        .await?;
        assert!(
            allowed_resp.contains("200 OK"),
            "unexpected: {allowed_resp}"
        );

        // 2. Live Proxy: traversal, double-encoding, segment-boundary, and case-bypass denied BEFORE upstream dial
        for blocked_path in [
            "/api/v1/%2e%2e/admin",
            "/api/v1/%252e%252e/admin",
            "/api/v1/..%2fadmin",
            "/api/v10/users",
            "/api/v1/ADMIN/keys",
        ] {
            let resp = send_via_proxy(format!(
                "GET http://{upstream_addr}{blocked_path} HTTP/1.1\r\nHost: {upstream_addr}\r\nConnection: close\r\n\r\n"
            ))
            .await?;
            assert!(
                !resp.contains("200 OK"),
                "proxy must hard-block `{blocked_path}`, got: {resp}"
            );
        }

        // 3. Live Repeater (`replay_with_pipeline`): /api/v1/users allowed; /api/v1/%2e%2e/admin blocked
        let ok_replay = replay_with_pipeline(
            &ReplayRequest {
                method: "GET".to_string(),
                url: format!("http://{upstream_addr}/api/v1/users"),
                headers: HeaderList::new(),
                body: Vec::new(),
            },
            &policy,
            &store,
            Some(&blobs),
            Some(&bus),
            &pipeline,
        )
        .await?;
        assert_eq!(ok_replay.status_code, 200);

        let blocked_replay = replay_with_pipeline(
            &ReplayRequest {
                method: "GET".to_string(),
                url: format!("http://{upstream_addr}/api/v1/%2e%2e/admin"),
                headers: HeaderList::new(),
                body: Vec::new(),
            },
            &policy,
            &store,
            Some(&blobs),
            Some(&bus),
            &pipeline,
        )
        .await;
        assert!(blocked_replay.is_err());

        // 4. Hook mutation bypass attempt: hook rewrites /api/v1/users -> /api/v1/%2e%2e/admin
        let hook_pipeline = ProxyPipelineControls::default()
            .with_scope_policy(policy.clone())
            .with_hooks(Arc::new(PathRewriteBypassHook {
                target_path: "/api/v1/%2e%2e/admin".to_string(),
            }));
        let hook_blocked = replay_with_pipeline(
            &ReplayRequest {
                method: "GET".to_string(),
                url: format!("http://{upstream_addr}/api/v1/users"),
                headers: HeaderList::new(),
                body: Vec::new(),
            },
            &policy,
            &store,
            Some(&blobs),
            Some(&bus),
            &hook_pipeline,
        )
        .await;
        assert!(hook_blocked.is_err());

        // 5. Live Intruder (`run_intruder_batch`): only in-scope payload hits loopback server
        let pacer = EgressPacer::new(PaceConfig {
            requests_per_second: 100.0,
            burst: 100.0,
        });
        let intruder_cfg = IntruderConfig {
            method: "GET".to_string(),
            url_template: format!("http://{upstream_addr}/api/v1/§target§"),
            headers: HeaderList::new(),
            body_template: String::new(),
            mode: IntruderMode::Sniper,
            payload_lists: vec![vec![
                "users".to_string(),
                "%2e%2e/admin".to_string(),
                "%252e%252e/admin".to_string(),
                "ADMIN".to_string(),
            ]],
            max_requests: 10,
            tags: false,
        };
        let intruder_res = run_intruder_batch(
            &intruder_cfg,
            &policy,
            &pacer,
            &store,
            Some(&blobs),
            Some(&bus),
        )
        .await;
        assert_eq!(intruder_res.total_sent, 1);
        assert_eq!(intruder_res.rows.len(), 4);
        assert_eq!(intruder_res.rows[0].status_code, Some(200));
        assert!(intruder_res.rows[1].error.is_some());
        assert!(intruder_res.rows[2].error.is_some());
        assert!(intruder_res.rows[3].error.is_some());

        // Verify loopback upstream NEVER received any blocked path
        let recorded = hit_paths
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        assert_eq!(
            recorded,
            vec![
                "/api/v1/users".to_string(),
                "/api/v1/users".to_string(),
                "/api/v1/users".to_string(),
            ]
        );

        running.shutdown().await;
        server_handle.abort();
        Ok(())
    }

    #[tokio::test]
    async fn default_proxy_websocket_and_replay_enforce_path_scope_without_pipeline_opt_in()
    -> Result<(), Box<dyn std::error::Error>> {
        use domain::{BlobStore, EventBus, WorkspaceStore};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::{TcpListener, TcpStream};

        use crate::replay::{ReplayError, ReplayRequest, replay_request};
        use crate::rewrite::{RewriteAction, RewriteMatcher, RewritePhase, RewriteRule};
        use crate::{ProxyConfig, start_proxy};

        let hit_paths: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let hits_clone = Arc::clone(&hit_paths);
        let upstream = TcpListener::bind("127.0.0.1:0").await?;
        let upstream_addr = upstream.local_addr()?;

        let server_handle = tokio::spawn(async move {
            while let Ok((mut sock, _)) = upstream.accept().await {
                let hits = Arc::clone(&hits_clone);
                tokio::spawn(async move {
                    let mut buf = [0_u8; 4096];
                    if let Ok(n) = sock.read(&mut buf).await
                        && n > 0
                    {
                        let req_str = String::from_utf8_lossy(&buf[..n]);
                        let req_path = req_str
                            .lines()
                            .next()
                            .and_then(|l| l.split_whitespace().nth(1))
                            .unwrap_or("")
                            .to_string();
                        hits.lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .push(req_path.clone());
                        let response = if req_path == "/api/v1/ws" {
                            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                .as_slice()
                        } else {
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                                .as_slice()
                        };
                        let _ = sock.write_all(response).await;
                    }
                });
            }
        });

        let dir = tempfile::tempdir()?;
        let blobs = BlobStore::open(dir.path().join("blobs"))?;
        let store = WorkspaceStore::open_in_memory()?;
        let bus = EventBus::new();

        let policy = ScopePolicy::new(vec![upstream_addr.to_string()], vec![], true)
            .with_path_rules(
                vec!["/api/v1".to_string()],
                vec!["/api/v1/admin".to_string()],
            );

        // Default `start_proxy` without explicit `pipeline.with_scope_policy(...)`
        let running = start_proxy(
            ProxyConfig {
                listen_addr: "127.0.0.1:0".to_string(),
                record_bodies: true,
                max_body_bytes: 64 * 1024,
            },
            policy.clone(),
            store.clone(),
            blobs.clone(),
            bus.clone(),
            "default-path-scope-test",
        )
        .await?;

        let send_via_proxy = |raw_req: String| {
            let proxy_addr = running.addr;
            async move {
                let mut client = TcpStream::connect(proxy_addr).await?;
                client.write_all(raw_req.as_bytes()).await?;
                let mut out = Vec::new();
                client.read_to_end(&mut out).await?;
                Ok::<String, std::io::Error>(String::from_utf8_lossy(&out).into_owned())
            }
        };

        // 1. Default `start_proxy`: /api/v1/users allowed; traversal/matrix/deny paths blocked with 403
        let ok_proxy = send_via_proxy(format!(
            "GET http://{upstream_addr}/api/v1/users HTTP/1.1\r\nHost: {upstream_addr}\r\nConnection: close\r\n\r\n"
        ))
        .await?;
        assert!(ok_proxy.contains("200 OK"), "unexpected: {ok_proxy}");

        for blocked_path in [
            "/api/v1/%2e%2e/admin",
            "/api/v1/;foo/admin",
            "/api/v1/..%3f/admin",
            "/api/v1/admin",
        ] {
            let resp = send_via_proxy(format!(
                "GET http://{upstream_addr}{blocked_path} HTTP/1.1\r\nHost: {upstream_addr}\r\nConnection: close\r\n\r\n"
            ))
            .await?;
            assert!(
                resp.contains("403 Forbidden"),
                "default proxy must return 403 Forbidden for `{blocked_path}`, got: {resp}"
            );
        }

        let send_upgrade_via_proxy = |raw_req: String| {
            let proxy_addr = running.addr;
            async move {
                let mut client = TcpStream::connect(proxy_addr).await?;
                client.write_all(raw_req.as_bytes()).await?;
                let mut out = Vec::new();
                let mut tmp = [0_u8; 1024];
                let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
                while !out.windows(4).any(|w| w == b"\r\n\r\n") {
                    match tokio::time::timeout_at(deadline, client.read(&mut tmp)).await {
                        Ok(Ok(0)) => break,
                        Ok(Ok(n)) => out.extend_from_slice(&tmp[..n]),
                        Ok(Err(e)) => return Err(e),
                        Err(_) => {
                            return Err(std::io::Error::new(
                                std::io::ErrorKind::TimedOut,
                                "timed out reading upgrade response headers",
                            ));
                        }
                    }
                }
                Ok::<String, std::io::Error>(String::from_utf8_lossy(&out).into_owned())
            }
        };

        // 2. WebSocket upgrade: blocked path returns 403 before upstream dial; allowed path reaches upstream
        for blocked_ws_path in ["/api/v1/%2e%2e/admin", "/api/v1/admin"] {
            let ws_blocked = send_upgrade_via_proxy(format!(
                "GET http://{upstream_addr}{blocked_ws_path} HTTP/1.1\r\nHost: {upstream_addr}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
            ))
            .await?;
            assert!(
                ws_blocked.contains("403 Forbidden"),
                "websocket upgrade must return 403 Forbidden for `{blocked_ws_path}`, got: {ws_blocked}"
            );
        }

        let ws_allowed = send_upgrade_via_proxy(format!(
            "GET http://{upstream_addr}/api/v1/ws HTTP/1.1\r\nHost: {upstream_addr}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
        ))
        .await?;
        assert!(
            ws_allowed.contains("200 OK"),
            "in-scope websocket upgrade should reach upstream, got: {ws_allowed}"
        );

        // 3. Rewrite rule redirecting /api/v1/users -> /api/v1/admin must be blocked post-mutation
        running.rewrite.upsert_rule(RewriteRule {
            id: "redirect-admin".to_string(),
            name: "Attempt path escape".to_string(),
            enabled: true,
            priority: 1,
            phase: RewritePhase::Request,
            matcher: RewriteMatcher::default(),
            actions: vec![RewriteAction::ReplacePathRegex {
                pattern: "/api/v1/users".to_string(),
                replacement: "/api/v1/admin".to_string(),
                literal: false,
            }],
        })?;
        let rewrite_blocked = send_via_proxy(format!(
            "GET http://{upstream_addr}/api/v1/users HTTP/1.1\r\nHost: {upstream_addr}\r\nConnection: close\r\n\r\n"
        ))
        .await?;
        assert!(
            rewrite_blocked.contains("403 Forbidden"),
            "rewrite path escape must return 403 Forbidden, got: {rewrite_blocked}"
        );

        // 4. Default `replay_request` (without pipeline): /api/v1/users allowed; disallowed paths denied
        let ok_replay = replay_request(
            &ReplayRequest {
                method: "GET".to_string(),
                url: format!("http://{upstream_addr}/api/v1/users"),
                headers: HeaderList::new(),
                body: Vec::new(),
            },
            &policy,
            &store,
            Some(&blobs),
            Some(&bus),
        )
        .await?;
        assert_eq!(ok_replay.status_code, 200);

        for blocked_path in [
            "/api/v1/%2e%2e/admin",
            "/api/v1/;foo/admin",
            "/api/v1/..%23/admin",
            "/api/v1/admin",
        ] {
            let blocked = replay_request(
                &ReplayRequest {
                    method: "GET".to_string(),
                    url: format!("http://{upstream_addr}{blocked_path}"),
                    headers: HeaderList::new(),
                    body: Vec::new(),
                },
                &policy,
                &store,
                Some(&blobs),
                Some(&bus),
            )
            .await;
            assert!(
                matches!(blocked, Err(ReplayError::PolicyDenied(_))),
                "default replay_request must return PolicyDenied for `{blocked_path}`, got: {blocked:?}"
            );
        }

        // Verify loopback upstream ONLY ever received the 3 allowed requests (0 blocked hits)
        let recorded = hit_paths
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        assert_eq!(
            recorded,
            vec![
                "/api/v1/users".to_string(),
                "/api/v1/ws".to_string(),
                "/api/v1/users".to_string(),
            ]
        );

        running.shutdown().await;
        server_handle.abort();
        Ok(())
    }
}

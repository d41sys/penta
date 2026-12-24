//! Composable live egress pipeline controls for `penta-proxy` and `replay`.
//!
//! Wires `penta-policy` controls (`AssetInterceptRule`, `EgressPacer`, `StatefulLeaseRegistry`,
//! `AssessmentIdentity`), thread-safe `SessionJarStore`, validated `UpstreamProxySelector`,
//! pluggable `RequestResponseHook` seams, bounded streaming SSE capture, and live `SuiteLogger` /
//! `SiteMapTree` recording into a single runtime coordinator.

use std::collections::BTreeSet;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine as _;
use bytes::Buf;
use domain::{HeaderList, SessionCookieRecord};
use http_body_util::BodyExt;
use hyper::Method;
use hyper::body::Body;
use hyper::header::{HeaderName, HeaderValue};
use policy::{
    ActionRisk, AssessmentIdentity, AssetInterceptRule, EgressPacer, PinnedResolver,
    PolicyDecision, ScopePolicy, StatefulLeaseRegistry, check_asset_intercept_rules,
    validate_upstream_proxy_url,
};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::routing::{PinnedProxy, UpstreamProxy};
use crate::session::{build_cookie_header_for_url, parse_set_cookie};
use crate::suite::{HttpExchange, SiteMapTree, SuiteLogger, ToolSource};

/// Default maximum bytes captured from a streaming `text/event-stream` response (1 MiB).
pub const MAX_SSE_CAPTURE_BYTES: usize = 1024 * 1024;

/// Default wall-clock cap for incremental `text/event-stream` response capture (2 seconds).
pub const MAX_SSE_CAPTURE_DURATION: Duration = Duration::from_secs(2);

/// Default TTL used when acquiring per-host leases in [`StatefulLeaseRegistry`].
pub const DEFAULT_LEASE_TTL: Duration = Duration::from_secs(30);

/// Maximum cookies retained in an in-memory [`SessionJarStore`].
pub const MAX_SESSION_COOKIES: usize = 4096;

static LEASE_OWNER_SEQ: AtomicU64 = AtomicU64::new(1);

/// Mutable HTTP request envelope passed to [`RequestResponseHook::on_request`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HookHttpRequest {
    pub method: String,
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

/// Validated upstream proxy pool entry whose `Debug` output strictly masks credentials.
#[derive(Clone, PartialEq, Eq)]
pub struct UpstreamProxyEntry {
    id: String,
    scheme: String,
    raw_url: String,
    masked_display: String,
    enabled: bool,
    healthy: bool,
}

impl fmt::Debug for UpstreamProxyEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UpstreamProxyEntry")
            .field("id", &self.id)
            .field("scheme", &self.scheme)
            .field("url", &self.masked_display)
            .field("enabled", &self.enabled)
            .field("healthy", &self.healthy)
            .finish()
    }
}

impl UpstreamProxyEntry {
    /// Validate `raw_url` via `policy::validate_upstream_proxy_url` and reject statically
    /// forbidden IP literals (cloud metadata, link-local, unspecified, multicast, broadcast,
    /// private ranges, and IPv4-mapped / NAT64 / 6to4 equivalents).
    pub fn new(id: impl Into<String>, raw_url: &str, enabled: bool) -> Result<Self, String> {
        let trimmed = raw_url.trim();
        let (scheme, masked_display) = validate_upstream_proxy_url(trimmed)?;
        let parsed = Url::parse(trimmed).map_err(|e| format!("Invalid proxy URL: {e}"))?;
        let raw_host = parsed
            .host_str()
            .ok_or_else(|| "Upstream proxy URL missing host".to_string())?;
        let unbracketed = raw_host.trim_matches(['[', ']']);
        if let Ok(ip) = unbracketed.parse::<IpAddr>() {
            let static_guard = ScopePolicy::new(vec![], vec![], true);
            if !static_guard.is_dial_ip_allowed(ip) {
                return Err(format!(
                    "Upstream proxy IP '{ip}' is forbidden by SSRF/egress policy"
                ));
            }
        }
        Ok(Self {
            id: id.into(),
            scheme,
            raw_url: trimmed.to_string(),
            masked_display,
            enabled,
            healthy: true,
        })
    }

    #[must_use]
    pub fn id(&self) -> &str {
        &self.id
    }

    #[must_use]
    pub fn scheme(&self) -> &str {
        &self.scheme
    }

    #[must_use]
    pub fn masked_display(&self) -> &str {
        &self.masked_display
    }

    #[must_use]
    pub fn url(&self) -> &str {
        &self.raw_url
    }

    #[must_use]
    pub const fn is_enabled(&self) -> bool {
        self.enabled
    }

    #[must_use]
    pub const fn is_healthy(&self) -> bool {
        self.healthy
    }

    /// Extract `(unbracketed_host, port)` for TCP/DNS resolution of the validated upstream proxy.
    pub fn dial_target(&self) -> Result<(String, u16), String> {
        let parsed = Url::parse(&self.raw_url).map_err(|e| format!("invalid proxy URL: {e}"))?;
        let host = parsed
            .host_str()
            .ok_or_else(|| "upstream proxy missing host".to_string())?
            .trim_matches(['[', ']'])
            .to_string();
        let port = parsed
            .port()
            .ok_or_else(|| "upstream proxy missing port".to_string())?;
        Ok((host, port))
    }

    /// Build a `Basic ...` `Proxy-Authorization` header value if credentials are present.
    #[must_use]
    pub fn proxy_authorization_header(&self) -> Option<String> {
        let parsed = Url::parse(&self.raw_url).ok()?;
        let user = parsed.username();
        let pass = parsed.password();
        if user.is_empty() && pass.is_none() {
            return None;
        }
        let creds = format!("{user}:{}", pass.unwrap_or_default());
        let encoded = base64::engine::general_purpose::STANDARD.encode(creds.as_bytes());
        Some(format!("Basic {encoded}"))
    }
}

/// Thread-safe round-robin selector over enabled, healthy [`UpstreamProxyEntry`] instances.
#[derive(Debug)]
pub struct UpstreamProxySelector {
    entries: Mutex<Vec<UpstreamProxyEntry>>,
    cursor: AtomicUsize,
}

impl UpstreamProxySelector {
    #[must_use]
    pub fn new(entries: Vec<UpstreamProxyEntry>) -> Self {
        Self {
            entries: Mutex::new(entries),
            cursor: AtomicUsize::new(0),
        }
    }

    /// Build a selector from validated proxy URLs (`http://`, `https://`, `socks5://`).
    pub fn from_urls(urls: &[&str]) -> Result<Self, String> {
        let mut entries = Vec::with_capacity(urls.len());
        for (idx, raw) in urls.iter().enumerate() {
            entries.push(UpstreamProxyEntry::new(format!("proxy-{idx}"), raw, true)?);
        }
        Ok(Self::new(entries))
    }

    /// Select the next enabled and healthy upstream proxy using deterministic round-robin order.
    #[must_use]
    pub fn select_next(&self) -> Option<UpstreamProxyEntry> {
        let guard = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let active: Vec<&UpstreamProxyEntry> =
            guard.iter().filter(|e| e.enabled && e.healthy).collect();
        if active.is_empty() {
            return None;
        }
        let idx = self.cursor.fetch_add(1, Ordering::Relaxed) % active.len();
        active.get(idx).copied().cloned()
    }

    /// Mark an entry healthy or unhealthy by `id`. Returns `true` if the entry was found.
    pub fn mark_healthy(&self, id: &str, healthy: bool) -> bool {
        let mut guard = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(entry) = guard.iter_mut().find(|e| e.id == id) {
            entry.healthy = healthy;
            return true;
        }
        false
    }

    /// Total configured entries (regardless of enabled/healthy state).
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Return credential-masked display URLs for all configured proxies.
    #[must_use]
    pub fn snapshot_masked(&self) -> Vec<String> {
        self.entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .map(|e| e.masked_display.clone())
            .collect()
    }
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
    })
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
    pub upstream_proxies: Option<Arc<UpstreamProxySelector>>,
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
            upstream_proxies: None,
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

    #[must_use]
    pub fn with_upstream_proxies(mut self, selector: Arc<UpstreamProxySelector>) -> Self {
        self.upstream_proxies = Some(selector);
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

    /// Acquire a per-host RAII lease if `leases` is attached.
    pub fn acquire_lease(
        &self,
        host_key: &str,
        actor_prefix: &str,
    ) -> Result<Option<HostLeaseGuard>, String> {
        let Some(ref registry) = self.leases else {
            return Ok(None);
        };
        let seq = LEASE_OWNER_SEQ.fetch_add(1, Ordering::Relaxed);
        let owner = format!("{actor_prefix}-{seq}");
        if registry.acquire(host_key, &owner, self.lease_ttl) {
            Ok(Some(HostLeaseGuard {
                registry: Arc::clone(registry),
                host: host_key.to_string(),
                owner,
            }))
        } else {
            Err(format!(
                "host mutation lease for '{host_key}' is currently held by another owner"
            ))
        }
    }

    /// Apply per-host token-bucket pacing if `pacer` is attached.
    pub async fn pace_egress(&self, host_key: &str) {
        if let Some(ref pacer) = self.pacer {
            pacer.acquire(host_key).await;
        }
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
        apply_assessment_identity_ua(&mut req.headers, target_url, &self.identity_rules);
        if let Some(ref jar) = self.session_jar {
            jar.inject_cookie_header(target_url, &mut req.headers);
        }
        if let Some(ref hook) = self.hooks {
            hook.on_request(req)?;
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
        if self.learn_session_cookies
            && let Some(jar) = &self.session_jar
        {
            jar.ingest_set_cookie_headers(origin_host, &resp.headers, now_ms);
        }
        Ok(())
    }

    /// Resolve and pin a selected [`UpstreamProxyEntry`] through `PinnedResolver`, enforcing
    /// `ScopePolicy` (`allow_loopback_lab`, `deny_hosts`, SSRF/metadata/link-local blocks) and
    /// `AssetInterceptRule` on both the hostname and every resolved IP address before dialing.
    pub async fn resolve_and_pin_upstream_proxy(
        &self,
        resolver: &PinnedResolver,
        policy: &ScopePolicy,
        entry: &UpstreamProxyEntry,
    ) -> Result<SocketAddr, String> {
        let (host, port) = entry.dial_target()?;
        let shown = entry.masked_display();
        let pinned = self
            .pin_proxy_host(resolver, policy, &host, port, shown)
            .await?;
        pinned
            .first()
            .copied()
            .ok_or_else(|| format!("no pinned address resolved for upstream proxy '{shown}'"))
    }

    /// [`Self::resolve_and_pin_upstream_proxy`] for a proxy of the listener's routing rules,
    /// returning the handle that dials it.
    pub(crate) async fn pin_routed_proxy(
        &self,
        resolver: &PinnedResolver,
        policy: &ScopePolicy,
        proxy: &UpstreamProxy,
    ) -> Result<PinnedProxy, String> {
        let (host, port) = proxy.endpoint();
        let addrs = self
            .pin_proxy_host(resolver, policy, host, port, &proxy.to_string())
            .await?;
        Ok(PinnedProxy::new(proxy.clone(), addrs))
    }

    async fn pin_proxy_host(
        &self,
        resolver: &PinnedResolver,
        policy: &ScopePolicy,
        host: &str,
        port: u16,
        shown: &str,
    ) -> Result<Vec<SocketAddr>, String> {
        self.check_asset_intercept(host, None)?;
        let pinned = resolver
            .resolve_and_pin_proxy(policy, host, port)
            .await
            .map_err(|e| format!("upstream proxy SSRF/DNS policy denied '{shown}': {e}"))?;
        for addr in &pinned {
            self.check_asset_intercept(host, Some(addr.ip()))?;
        }
        Ok(pinned)
    }

    /// Select an upstream proxy entry when `upstream_proxies` is configured and non-empty.
    ///
    /// Returns `Ok(None)` when no upstream proxy pool is configured (direct egress).
    /// Returns `Err(...)` fail-closed when proxies are configured but none are enabled & healthy.
    pub fn select_upstream_proxy(&self) -> Result<Option<UpstreamProxyEntry>, String> {
        let Some(ref selector) = self.upstream_proxies else {
            return Ok(None);
        };
        if selector.is_empty() {
            return Ok(None);
        }
        selector
            .select_next()
            .map(Some)
            .ok_or_else(|| "no healthy upstream proxy available in configured pool".to_string())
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
    fn upstream_proxy_selector_round_robins_and_masks_credentials_in_debug() -> Result<(), String> {
        let p1 = UpstreamProxyEntry::new("p1", "http://alice:supersecret@127.0.0.1:8081", true)?;
        let p2 = UpstreamProxyEntry::new("p2", "socks5://bob:topsecret@127.0.0.1:9050", true)?;
        let dbg1 = format!("{p1:?}");
        assert!(!dbg1.contains("supersecret"));
        assert!(!dbg1.contains("alice"));
        assert!(dbg1.contains("http://•••@127.0.0.1:8081"));
        assert!(p1.proxy_authorization_header().is_some());

        let selector = UpstreamProxySelector::new(vec![p1, p2]);
        let dbg_sel = format!("{selector:?}");
        assert!(!dbg_sel.contains("topsecret"));

        let first = selector
            .select_next()
            .ok_or_else(|| "missing first".to_string())?;
        let second = selector
            .select_next()
            .ok_or_else(|| "missing second".to_string())?;
        assert_eq!(first.id(), "p1");
        assert_eq!(second.id(), "p2");

        assert!(selector.mark_healthy("p1", false));
        let third = selector
            .select_next()
            .ok_or_else(|| "missing third".to_string())?;
        assert_eq!(third.id(), "p2");

        assert!(UpstreamProxyEntry::new("bad", "ftp://127.0.0.1:21", true).is_err());
        Ok(())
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
    fn apply_assessment_identity_ua_scopes_to_matching_origin() {
        let rules = vec![AssessmentIdentity {
            enabled: true,
            engagement_ref: "ENG-117".to_string(),
            allowed_origins: vec!["http://127.0.0.1:8080".to_string()],
        }];
        let mut hdrs: HeaderList = [("user-agent", "curl/8.0")].into_iter().collect();
        let applied = apply_assessment_identity_ua(&mut hdrs, "http://127.0.0.1:8080/api", &rules);
        assert_eq!(
            applied.as_deref(),
            Some("Penta-Assessment/1.0 (engagement=ENG-117)")
        );
        assert_eq!(
            hdrs.iter().collect::<Vec<_>>(),
            vec![("User-Agent", "Penta-Assessment/1.0 (engagement=ENG-117)")]
        );

        let mut other: HeaderList = [("User-Agent", "curl/8.0")].into_iter().collect();
        assert!(
            apply_assessment_identity_ua(&mut other, "http://127.0.0.1:9090/api", &rules).is_none()
        );
        assert_eq!(other.get("User-Agent"), Some("curl/8.0"));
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
        use std::time::{SystemTime, UNIX_EPOCH};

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

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("penta-path-scope-live-{nanos}"));
        let blobs = BlobStore::open(dir.join("blobs"))?;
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

        running.shutdown();
        server_handle.abort();
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[tokio::test]
    async fn default_proxy_websocket_and_replay_enforce_path_scope_without_pipeline_opt_in()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::time::{SystemTime, UNIX_EPOCH};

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

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("penta-default-path-scope-{nanos}"));
        let blobs = BlobStore::open(dir.join("blobs"))?;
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

        running.shutdown();
        server_handle.abort();
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }
}

//! Proof gate. A finding is confirmed only by a PoC the harness runs itself: the attack must
//! satisfy a declared oracle, a control request (the attack with the payload removed) must not,
//! and a fresh replay of the attack must satisfy it again. The proof level is derived here, from
//! what was observed; a caller never supplies it.
//!
//! Levels: L1 claim, L2 cited evidence checked in code (see [`crate::evidence`]), L3 PoC with a
//! failing control and a fresh replay, L4 the PoC fails after a patch while the control behaves
//! as before, L5 formal proof (reserved, never produced).

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use base64::Engine;
use domain::{BlobStore, HeaderList, WorkspaceStore};
use policy::{
    ActionRisk, PinnedResolver, PolicyDecision, ScopePolicy, generate_run_nonce,
    validate_upstream_proxy_url,
};
use protect::{AgentVaultBroker, extract_vault_handles};
use proxy::browser::{OfflineRenderer, RecordedPage, find_chromium};
use proxy::{
    ReplayOptions, ReplayRequest, ToolSource, redact_response_with_vault, replay_with_options,
};
use regex::{Regex, RegexBuilder};
use reqwest::header::{HeaderName, HeaderValue};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use url::Url;

/// Maximum HTTP response body size read during PoC verification (2 MiB).
pub const MAX_POC_RESPONSE_BYTES: usize = 2 * 1024 * 1024;

/// Per-request timeout. A timing oracle may not ask for a delay at or above it.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_TIME_ORACLE_MS: u64 = 8_000;
const MAX_REGEX_BYTES: usize = 1 << 20;
const MAX_ORACLE_DEPTH: usize = 4;
const MAX_ORACLE_TERMS: usize = 16;
/// Where a `script_executed` payload calls the harness: each request replaces it with a fresh
/// function name that exists only in that request.
pub const XSS_MARKER: &str = "{{xss_marker}}";
/// The marker after percent-encoding its braces, upper-cased: it is matched against
/// upper-cased text, so `%7b` and `%7B` both count.
const XSS_MARKER_ENCODED: &str = "%7B%7BXSS_MARKER%7D%7D";
/// How long one response may take to load and run in the offline browser.
const RENDER_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Error)]
pub enum VerifyError {
    #[error("policy denied PoC replay: {0}")]
    PolicyDenied(String),
    #[error("invalid PoC specification: {0}")]
    InvalidSpec(String),
    #[error("invalid upstream proxy URL: {0}")]
    ProxyInvalid(String),
    #[error("PoC response body exceeded {limit_bytes} byte limit")]
    ResponseTooLarge { limit_bytes: usize },
    #[error("HTTP error during PoC replay: {0}")]
    Http(#[from] reqwest::Error),
    #[error("PoC replay failed: {0}")]
    Replay(String),
    #[error("the browser for the script oracle failed: {0}")]
    Browser(String),
}

/// Lifecycle of a finding in the store (`findings.status`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingStage {
    Candidate,
    Verified,
    Dismissed,
}

impl FindingStage {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Candidate => "candidate",
            Self::Verified => "verified",
            Self::Dismissed => "dismissed",
        }
    }
}

/// How far a finding has been proven. Ordered: a higher level implies every lower one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ProofLevel {
    L1Claim,
    L2Evidence,
    L3Replayed,
    L4FixVerified,
    /// Reserved for formal proof; no code path produces it.
    L5Formal,
}

impl ProofLevel {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::L1Claim => "L1",
            Self::L2Evidence => "L2",
            Self::L3Replayed => "L3",
            Self::L4FixVerified => "L4",
            Self::L5Formal => "L5",
        }
    }
}

/// One HTTP request of a PoC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PocRequest {
    pub method: String,
    pub url: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub body: Option<String>,
}

impl PocRequest {
    /// Render a standalone, shell-safe, secret-redacted `curl` command reproducing this request.
    #[must_use]
    pub fn to_curl_command(&self) -> String {
        // `-g`: brackets and braces in the URL are sent as written, not expanded by curl.
        let mut parts = vec![
            "curl".to_string(),
            "-sS".to_string(),
            "-g".to_string(),
            "-i".to_string(),
        ];
        let method = self.method.trim().to_ascii_uppercase();
        if !method.is_empty() && method != "GET" {
            parts.push("-X".to_string());
            parts.push(shell_single_quote(&method));
        }
        for (k, v) in &self.headers {
            let rendered_value = if is_sensitive_header(k) {
                "<REDACTED>"
            } else {
                v.as_str()
            };
            parts.push("-H".to_string());
            parts.push(shell_single_quote(&format!("{k}: {rendered_value}")));
        }
        if let Some(body) = &self.body {
            parts.push("-d".to_string());
            parts.push(shell_single_quote(body));
        }
        parts.push("--".to_string());
        parts.push(shell_single_quote(&self.url));
        parts.join(" ")
    }
}

/// What must hold on the attack and must not hold on the control. Declared before anything is
/// sent. An out-of-band oracle is not supported yet and is refused when parsed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Oracle {
    Status {
        status: u16,
    },
    BodyRegex {
        pattern: String,
    },
    HeaderRegex {
        name: String,
        pattern: String,
    },
    /// The response took at least this long. Both attack runs must reach it and the control
    /// must not.
    TimeAtLeastMs {
        ms: u64,
    },
    /// Script injected by the attack ran. The attack holds [`XSS_MARKER`] where its payload
    /// runs JavaScript, always as a call with no arguments: `<img src=x onerror={{xss_marker}}()>`.
    /// Each request gets a fresh function name in its place, and the response is loaded in a
    /// browser with no network; the oracle holds when script in the page's origin called that
    /// function with no arguments. A page that only echoes the payload as text does not call it.
    ScriptExecuted,
    /// Every term holds.
    All {
        oracles: Vec<Oracle>,
    },
}

enum CompiledOracle {
    Status(u16),
    Body(Regex),
    Header(String, Regex),
    Time(Duration),
    Script,
    All(Vec<CompiledOracle>),
}

impl Oracle {
    fn compile(&self, depth: usize) -> Result<CompiledOracle, VerifyError> {
        let regex = |pattern: &str| -> Result<Regex, VerifyError> {
            if pattern.trim().is_empty() {
                return Err(VerifyError::InvalidSpec(
                    "oracle pattern must not be empty or whitespace-only".to_string(),
                ));
            }
            RegexBuilder::new(pattern)
                .size_limit(MAX_REGEX_BYTES)
                .build()
                .map_err(|e| VerifyError::InvalidSpec(format!("invalid oracle regex: {e}")))
        };
        match self {
            Self::Status { status } => {
                if !(100..=599).contains(status) {
                    return Err(VerifyError::InvalidSpec(format!(
                        "oracle status {status} is not an HTTP status"
                    )));
                }
                Ok(CompiledOracle::Status(*status))
            }
            Self::BodyRegex { pattern } => Ok(CompiledOracle::Body(regex(pattern)?)),
            Self::HeaderRegex { name, pattern } => {
                if name.trim().is_empty() {
                    return Err(VerifyError::InvalidSpec(
                        "oracle header name must not be empty".to_string(),
                    ));
                }
                Ok(CompiledOracle::Header(
                    name.trim().to_ascii_lowercase(),
                    regex(pattern)?,
                ))
            }
            Self::TimeAtLeastMs { ms } => {
                if *ms == 0 || *ms > MAX_TIME_ORACLE_MS {
                    return Err(VerifyError::InvalidSpec(format!(
                        "oracle time threshold must be 1..={MAX_TIME_ORACLE_MS} ms"
                    )));
                }
                Ok(CompiledOracle::Time(Duration::from_millis(*ms)))
            }
            Self::ScriptExecuted => Ok(CompiledOracle::Script),
            Self::All { oracles } => {
                if oracles.is_empty() || oracles.len() > MAX_ORACLE_TERMS {
                    return Err(VerifyError::InvalidSpec(format!(
                        "an 'all' oracle needs 1..={MAX_ORACLE_TERMS} terms"
                    )));
                }
                if depth >= MAX_ORACLE_DEPTH {
                    return Err(VerifyError::InvalidSpec(
                        "oracle nesting is too deep".to_string(),
                    ));
                }
                oracles
                    .iter()
                    .map(|o| o.compile(depth + 1))
                    .collect::<Result<_, _>>()
                    .map(CompiledOracle::All)
            }
        }
    }

    /// Reject an oracle that cannot be evaluated, without sending anything.
    pub fn validate(&self) -> Result<(), VerifyError> {
        self.compile(0).map(drop)
    }
}

impl CompiledOracle {
    fn any(&self, pred: &dyn Fn(&Self) -> bool) -> bool {
        pred(self)
            || match self {
                Self::All(all) => all.iter().any(|o| o.any(pred)),
                _ => false,
            }
    }

    /// The oracle pins a status itself, so a non-2xx attack answer is deliberate.
    fn names_status(&self) -> bool {
        self.any(&|o| matches!(o, Self::Status(_)))
    }

    /// The oracle depends on how long the response took, which one sample cannot show.
    fn is_timing(&self) -> bool {
        self.any(&|o| matches!(o, Self::Time(_)))
    }

    /// The oracle asks whether injected script ran, which a browser must show.
    fn is_script(&self) -> bool {
        self.any(&|o| matches!(o, Self::Script))
    }

    fn holds(&self, obs: &Observation) -> bool {
        match self {
            Self::Status(s) => obs.status == *s,
            Self::Body(re) => re.is_match(&String::from_utf8_lossy(&obs.body)),
            Self::Header(name, re) => obs
                .headers
                .iter()
                .any(|(k, v)| k.eq_ignore_ascii_case(name) && re.is_match(v)),
            Self::Time(min) => obs.elapsed >= *min,
            Self::Script => obs.script_ran == Some(true),
            Self::All(all) => all.iter().all(|o| o.holds(obs)),
        }
    }
}

/// Attack, control and oracle, declared up front.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PocProof {
    pub attack: PocRequest,
    /// The attack with the payload removed or replaced by a benign value.
    pub control: PocRequest,
    pub oracle: Oracle,
    /// The status the control is expected to return when it is not a 2xx or 3xx, for example
    /// 401 for an IDOR control sent without credentials. Without it a control must answer 2xx
    /// or 3xx, or the attack's status class.
    #[serde(default)]
    pub expected_control_status: Option<u16>,
}

/// One response as the harness saw it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Observation {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub elapsed: Duration,
    /// Whether the injected script ran when the response was loaded in the offline browser;
    /// `None` when the oracle does not ask.
    pub script_ran: Option<bool>,
}

impl Observation {
    /// JSON for storage as a blob: status, headers, elapsed and the body in base64.
    #[must_use]
    pub fn to_blob_json(&self) -> Vec<u8> {
        serde_json::json!({
            "status": self.status,
            "headers": self.headers,
            "elapsed_ms": u64::try_from(self.elapsed.as_millis()).unwrap_or(u64::MAX),
            "script_ran": self.script_ran,
            "body_base64": base64::engine::general_purpose::STANDARD.encode(&self.body),
        })
        .to_string()
        .into_bytes()
    }
}

/// Why a finding did not reach the level it claimed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "reason", content = "detail", rename_all = "snake_case")]
pub enum DismissalReason {
    OracleFailedOnAttack,
    /// The oracle also holds without the payload, so it proves nothing.
    OracleHeldOnControl,
    /// The attack held once and did not hold on a fresh replay.
    ReplayDiverged,
    /// The control did not answer like a working request (a 2xx or 3xx, or the attack's status
    /// class), so it says nothing about the payload.
    ControlInvalid(u16),
    /// The attack was answered with an error status and the oracle does not name one, so a
    /// match is more likely an echo in an error page than a vulnerability.
    AttackNotSuccessful(u16),
    /// The replay came from a cache (`Age` above 0 or a cache hit header), not the server.
    ReplayCached,
    /// A fix check: the attack now meets an auth wall, a missing page or a rate limit, which
    /// blocks the request without fixing anything.
    AttackBlocked(u16),
    EvidenceMissing(String),
    NoCounterevidence,
    /// The exchange cited as counterevidence is not the control request; says why, without
    /// any of its values.
    ControlMismatch(String),
    /// A fix check: the attack still satisfies the oracle after the patch.
    FixNotEffective,
    /// A fix check: the attack now makes the server fail, which is not a fix.
    AttackErrored(u16),
}

impl DismissalReason {
    /// Text stored in `verification_note`.
    #[must_use]
    pub fn note(&self) -> String {
        match self {
            Self::OracleFailedOnAttack => "The oracle did not hold on the attack request.".into(),
            Self::OracleHeldOnControl => {
                "The oracle also held on the control request, so it does not depend on the payload."
                    .into()
            }
            Self::ReplayDiverged => {
                "The oracle held once but not on a fresh replay of the attack.".into()
            }
            Self::ControlInvalid(status) => {
                format!(
                    "The control request returned HTTP {status}, so it is not a valid baseline."
                )
            }
            Self::AttackNotSuccessful(status) => format!(
                "The attack returned HTTP {status} and the oracle does not name a status; an error page is not proof."
            ),
            Self::ReplayCached => {
                "The replay was served from a cache, so it is not a fresh request to the server."
                    .into()
            }
            Self::AttackBlocked(status) => format!(
                "The attack returned HTTP {status} after the fix, which is a block and not a fix."
            ),
            Self::EvidenceMissing(why) => format!("Cited evidence failed the check: {why}"),
            Self::NoCounterevidence => {
                "No negative control was cited as counterevidence; send the control request, then give its History id and what it showed."
                    .into()
            }
            Self::ControlMismatch(why) => format!(
                "The exchange cited as counterevidence is not the control request: {why}. Send the control request and give its History id."
            ),
            Self::FixNotEffective => "The attack still satisfies the oracle after the fix.".into(),
            Self::AttackErrored(status) => {
                format!("The attack returned HTTP {status} after the fix, which is not a fix.")
            }
        }
    }
}

/// Result of [`run_proof`] or [`verify_fix`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProofReport {
    pub attack: Observation,
    pub control: Option<Observation>,
    pub replay: Option<Observation>,
    /// L3 when the proof passed (L4 from [`verify_fix`]); L1 when it was dismissed. A fix check
    /// that fails leaves the finding at L3.
    pub level: ProofLevel,
    pub dismissal: Option<DismissalReason>,
    /// Redacted `curl` for the attack request.
    pub curl_command: String,
}

/// Send one request through the scope policy (dial-time DNS pinning, or a validated upstream
/// proxy) and read at most [`MAX_POC_RESPONSE_BYTES`] of the response.
pub async fn send_once(
    policy: &ScopePolicy,
    req: &PocRequest,
    proxy_url: Option<&str>,
) -> Result<Observation, VerifyError> {
    send_limited(policy, req, proxy_url, MAX_POC_RESPONSE_BYTES).await
}

/// Headers the HTTP client computes itself.
pub(crate) fn is_framing_header(name: &str) -> bool {
    ["host", "content-length", "transfer-encoding", "connection"]
        .iter()
        .any(|framing| name.trim().eq_ignore_ascii_case(framing))
}

/// [`send_once`] with a different response size limit, for feeds larger than a PoC response.
pub async fn send_limited(
    policy: &ScopePolicy,
    req: &PocRequest,
    proxy_url: Option<&str>,
    max_bytes: usize,
) -> Result<Observation, VerifyError> {
    let method_str = req.method.trim().to_ascii_uppercase();
    if method_str.is_empty() {
        return Err(VerifyError::InvalidSpec(
            "HTTP method must not be empty".to_string(),
        ));
    }
    // `send_vaulted` fills handles in before it gets here; nothing else does.
    if holds_handle(req) {
        return Err(VerifyError::PolicyDenied(
            "the request holds a {{vault:…}} handle that no vault filled in; nothing was sent"
                .to_string(),
        ));
    }
    let method = reqwest::Method::from_bytes(method_str.as_bytes()).map_err(|e| {
        VerifyError::InvalidSpec(format!("invalid HTTP method '{}': {e}", req.method))
    })?;

    let parsed = Url::parse(&req.url)
        .map_err(|e| VerifyError::InvalidSpec(format!("invalid target URL: {e}")))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(VerifyError::InvalidSpec(format!(
            "PoC URL scheme must be http or https, got '{}'",
            parsed.scheme()
        )));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| VerifyError::InvalidSpec("PoC URL missing host".to_string()))?;
    let port = parsed
        .port_or_known_default()
        .ok_or_else(|| VerifyError::InvalidSpec("PoC URL missing known port".to_string()))?;

    let mut validated_headers = Vec::with_capacity(req.headers.len());
    for (k, v) in &req.headers {
        // The client computes these; a caller-set `Host` would reach another virtual host
        // behind an in-scope address.
        if is_framing_header(k) {
            continue;
        }
        let name = HeaderName::from_bytes(k.as_bytes())
            .map_err(|e| VerifyError::InvalidSpec(format!("invalid header name '{k}': {e}")))?;
        let value = HeaderValue::from_str(v).map_err(|e| {
            VerifyError::InvalidSpec(format!("invalid header value for '{k}': {e}"))
        })?;
        validated_headers.push((name, value));
    }

    let risk = match method_str.as_str() {
        "GET" | "HEAD" | "OPTIONS" => ActionRisk::Passive,
        _ => ActionRisk::Active,
    };
    match policy.evaluate_url(&req.url, risk) {
        PolicyDecision::Allow => {}
        PolicyDecision::Deny { reason } | PolicyDecision::RequireApproval { reason } => {
            return Err(VerifyError::PolicyDenied(reason));
        }
    }

    // The target is resolved and checked whether or not a proxy carries the request: a proxy
    // must not be asked to reach what Penta may not.
    let resolver =
        PinnedResolver::from_system().map_err(|e| VerifyError::PolicyDenied(e.to_string()))?;
    let pinned = resolver
        .resolve_and_pin(policy, host, port, risk)
        .await
        .map_err(|e| VerifyError::PolicyDenied(e.to_string()))?;

    let mut builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(REQUEST_TIMEOUT);

    // The one name the client resolves itself: the proxy's when there is one, else the target.
    let (dialed_host, addrs) = if let Some(proxy) = proxy_url {
        validate_upstream_proxy_url(proxy).map_err(VerifyError::ProxyInvalid)?;
        let proxy = proxy.trim();
        let endpoint = Url::parse(proxy).map_err(|e| VerifyError::ProxyInvalid(e.to_string()))?;
        let (Some(proxy_host), Some(proxy_port)) = (endpoint.host_str(), endpoint.port()) else {
            return Err(VerifyError::ProxyInvalid(
                "the proxy URL needs a host and a port".to_string(),
            ));
        };
        let addrs = resolver
            .resolve_and_pin_client_proxy(policy, proxy_host, proxy_port)
            .await
            .map_err(|e| VerifyError::PolicyDenied(e.to_string()))?;
        builder = builder.proxy(reqwest::Proxy::all(proxy)?);
        (proxy_host.to_string(), addrs)
    } else {
        builder = builder.no_proxy();
        (host.to_string(), pinned)
    };
    if dialed_host
        .trim_matches(['[', ']'])
        .parse::<IpAddr>()
        .is_err()
    {
        builder = builder.resolve_to_addrs(&dialed_host, &addrs);
    }

    let client = builder.build()?;
    let mut builder = client.request(method, &req.url);
    for (name, value) in validated_headers {
        builder = builder.header(name, value);
    }
    if let Some(body) = &req.body {
        builder = builder.body(body.clone());
    }

    let started = Instant::now();
    let mut resp = builder.send().await?;
    let status = resp.status().as_u16();
    let headers = resp
        .headers()
        .iter()
        .map(|(k, v)| {
            (
                k.as_str().to_string(),
                String::from_utf8_lossy(v.as_bytes()).into_owned(),
            )
        })
        .collect();
    if let Some(len) = resp.content_length()
        && len > max_bytes as u64
    {
        return Err(VerifyError::ResponseTooLarge {
            limit_bytes: max_bytes,
        });
    }
    let mut body = Vec::new();
    while let Some(chunk) = resp.chunk().await? {
        if body.len().saturating_add(chunk.len()) > max_bytes {
            return Err(VerifyError::ResponseTooLarge {
                limit_bytes: max_bytes,
            });
        }
        body.extend_from_slice(&chunk);
    }
    Ok(Observation {
        status,
        headers,
        body,
        elapsed: started.elapsed(),
        script_ran: None,
    })
}

fn check_proof(proof: &PocProof) -> Result<CompiledOracle, VerifyError> {
    if proof.attack == proof.control {
        return Err(VerifyError::InvalidSpec(
            "the control request must differ from the attack request".to_string(),
        ));
    }
    let host = |req: &PocRequest| {
        Url::parse(&req.url)
            .ok()
            .and_then(|u| {
                u.host_str().map(|h| {
                    format!(
                        "{}:{}",
                        h.to_ascii_lowercase(),
                        u.port_or_known_default().unwrap_or(0)
                    )
                })
            })
            .ok_or_else(|| VerifyError::InvalidSpec(format!("invalid target URL '{}'", req.url)))
    };
    if host(&proof.attack)? != host(&proof.control)? {
        return Err(VerifyError::InvalidSpec(
            "the control request must go to the same host and port as the attack".to_string(),
        ));
    }
    let oracle = proof.oracle.compile(0)?;
    // Every marker must be a call, not just a name: a parameter that takes only a function
    // name (a JSONP callback) would otherwise run the harness's function with nothing injected.
    if oracle.is_script() && !calls_marker(&proof.attack) {
        return Err(VerifyError::InvalidSpec(format!(
            "a script_executed oracle needs {XSS_MARKER}() in the attack, and each \
             {XSS_MARKER} must be that call with no arguments, where the injected script runs"
        )));
    }
    if !oracle.is_script() && (holds_marker(&proof.attack) || holds_marker(&proof.control)) {
        return Err(VerifyError::InvalidSpec(format!(
            "{XSS_MARKER} belongs to a script_executed oracle"
        )));
    }
    Ok(oracle)
}

fn texts(req: &PocRequest) -> impl Iterator<Item = &String> {
    std::iter::once(&req.url)
        .chain(req.headers.values())
        .chain(req.body.iter())
}

/// A stand-in for the marker that no request text holds.
const MARKER_SEEN: &str = "\u{0}xss\u{0}";

fn holds_marker(req: &PocRequest) -> bool {
    texts(req).any(|text| fill_marker(text, MARKER_SEEN).contains(MARKER_SEEN))
}

/// `req` holds a marker, and every marker is followed by `()`, raw or percent-encoded.
fn calls_marker(req: &PocRequest) -> bool {
    holds_marker(req)
        && texts(req).all(|text| {
            let filled = fill_marker(text, MARKER_SEEN);
            filled.split(MARKER_SEEN).skip(1).all(|after| {
                let after = after.to_ascii_uppercase();
                ["()", "(%29", "%28)", "%28%29"]
                    .iter()
                    .any(|call| after.starts_with(call))
            })
        })
}

/// `text` with every marker, raw or with its braces percent-encoded, replaced by `function`.
fn fill_marker(text: &str, function: &str) -> String {
    let text = text.replace(XSS_MARKER, function);
    let mut out = String::with_capacity(text.len());
    let mut rest = text.as_str();
    while let Some(i) = rest.to_ascii_uppercase().find(XSS_MARKER_ENCODED) {
        out.push_str(&rest[..i]);
        out.push_str(function);
        rest = &rest[i + XSS_MARKER_ENCODED.len()..];
    }
    out.push_str(rest);
    out
}

/// `req` with every marker replaced by `function`.
fn with_marker(req: &PocRequest, function: &str) -> PocRequest {
    PocRequest {
        method: req.method.clone(),
        url: fill_marker(&req.url, function),
        headers: req
            .headers
            .iter()
            .map(|(k, v)| (k.clone(), fill_marker(v, function)))
            .collect(),
        body: req.body.as_deref().map(|b| fill_marker(b, function)),
    }
}

/// The offline browser a `script_executed` oracle loads responses in, started on first use and
/// shared by every request of one proof.
#[derive(Debug, Default)]
struct ScriptCheck {
    renderer: Option<OfflineRenderer>,
}

impl ScriptCheck {
    /// Close the browser, if one was started, and remove its profile.
    async fn close(self) {
        if let Some(renderer) = self.renderer {
            renderer.close().await;
        }
    }
    /// Whether the page `obs` makes at `url` calls `function`.
    async fn ran(
        &mut self,
        url: &str,
        obs: &Observation,
        function: &str,
    ) -> Result<bool, VerifyError> {
        let compressed = obs.headers.iter().any(|(k, v)| {
            k.eq_ignore_ascii_case("content-encoding") && !v.trim().eq_ignore_ascii_case("identity")
        });
        if compressed {
            return Err(unverifiable(
                "the response is compressed; send the attack without an Accept-Encoding header",
            ));
        }
        // A page that kept the last browser busy to its deadline got it killed.
        if self.renderer.as_ref().is_some_and(OfflineRenderer::stopped)
            && let Some(renderer) = self.renderer.take()
        {
            renderer.close().await;
        }
        if self.renderer.is_none() {
            let exe = find_chromium().ok_or_else(|| {
                VerifyError::Browser(
                    "a script_executed oracle needs Chrome, Chromium, Edge or Brave installed"
                        .to_string(),
                )
            })?;
            let launched = OfflineRenderer::launch(&exe)
                .await
                .map_err(|e| VerifyError::Browser(e.to_string()))?;
            self.renderer = Some(launched);
        }
        let Some(renderer) = &mut self.renderer else {
            return Err(VerifyError::Browser(
                "the browser did not start".to_string(),
            ));
        };
        renderer
            .page_calls(
                RecordedPage {
                    url,
                    status: obs.status,
                    headers: &obs.headers,
                    body: &obs.body,
                },
                function,
                RENDER_TIMEOUT,
            )
            .await
            .map_err(|e| VerifyError::Browser(e.to_string()))
    }
}

const TIMING_SAMPLES: usize = 3;

/// The proxy a proof is configured to go through, and whose it is.
#[derive(Debug, Clone, Copy)]
pub enum ProxyRoute<'a> {
    /// Penta's own listener, connecting straight to targets, and the History it records into. It
    /// has no vault, so a proof with a `{{vault:...}}` handle is sent directly and recorded here
    /// with the handle in place of the secret.
    Listener {
        url: &'a str,
        store: &'a WorkspaceStore,
        blobs: Option<&'a BlobStore>,
    },
    /// Any other proxy, and Penta's listener while it forwards to an upstream proxy: never gone
    /// around, and never given a secret.
    External(&'a str),
}

/// How every request of one proof leaves, so attack and control take the same route.
#[derive(Debug, Clone, Copy)]
enum Via<'a> {
    Proxy(Option<&'a str>),
    Recorded(&'a WorkspaceStore, Option<&'a BlobStore>),
}

/// [`send_once`], with the `{{vault:...}}` handles of `req` filled in by `vault` at the wire and
/// their echoes scrubbed from the response.
async fn send_vaulted(
    policy: &ScopePolicy,
    req: &PocRequest,
    via: Via<'_>,
    vault: Option<&AgentVaultBroker>,
) -> Result<Observation, VerifyError> {
    let proxy_url = match via {
        Via::Proxy(url) => url,
        Via::Recorded(store, blobs) => {
            return send_recorded(policy, req, vault, store, blobs).await;
        }
    };
    let Some(vault) = vault else {
        return send_once(policy, req, proxy_url).await;
    };
    let headers: HeaderList = req
        .headers
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    let injected = vault
        .inject_http_request(
            "verify_poc",
            &req.method,
            &req.url,
            &headers,
            req.body.as_deref().unwrap_or_default().as_bytes(),
            policy,
            None,
        )
        .map_err(|e| VerifyError::PolicyDenied(e.to_string()))?;
    if injected.injected_handles.is_empty() {
        return send_once(policy, req, proxy_url).await;
    }
    if proxy_url.is_some() {
        return Err(exposes_secret());
    }
    let wire = PocRequest {
        method: req.method.clone(),
        url: injected.url.clone(),
        headers: injected
            .headers
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
        body: req
            .body
            .as_ref()
            .map(|_| String::from_utf8_lossy(&injected.body).into_owned()),
    };
    let mut obs = send_once(policy, &wire, None).await.map_err(|e| match e {
        VerifyError::Http(e) => VerifyError::Http(e.without_url()),
        other => VerifyError::PolicyDenied(injected.redactor.redact_text(&other.to_string())),
    })?;
    let mut echoed: HeaderList = std::mem::take(&mut obs.headers).into_iter().collect();
    if let Some(reason) = redact_response_with_vault(&injected.redactor, &mut echoed, &mut obs.body)
    {
        return Err(unverifiable(&reason));
    }
    obs.headers = echoed
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    Ok(obs)
}

fn holds_handle(req: &PocRequest) -> bool {
    std::iter::once(&req.url)
        .chain(req.headers.values())
        .chain(req.body.iter())
        .any(|text| !extract_vault_handles(text).is_empty())
}

/// Send `req` straight to its target as Repeater does: the vault fills the handles in, and
/// History keeps the exchange with the handles.
async fn send_recorded(
    policy: &ScopePolicy,
    req: &PocRequest,
    vault: Option<&AgentVaultBroker>,
    store: &WorkspaceStore,
    blobs: Option<&BlobStore>,
) -> Result<Observation, VerifyError> {
    let request = ReplayRequest {
        method: req.method.trim().to_ascii_uppercase(),
        url: req.url.clone(),
        headers: req
            .headers
            .iter()
            .filter(|(name, _)| !is_framing_header(name))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect(),
        body: req.body.clone().unwrap_or_default().into_bytes(),
    };
    let options = ReplayOptions {
        blobs,
        vault_broker: vault,
        actor_label: "verify_poc",
        tool_source: ToolSource::Agent,
        ..ReplayOptions::default()
    };
    let resp = tokio::time::timeout(
        REQUEST_TIMEOUT,
        replay_with_options(&request, policy, store, options),
    )
    .await
    .map_err(|_| VerifyError::Replay("the request timed out".to_string()))?
    .map_err(|e| VerifyError::Replay(e.to_string()))?;
    if let Some(reason) = resp.withheld {
        return Err(unverifiable(&reason));
    }
    if resp.body.len() > MAX_POC_RESPONSE_BYTES {
        return Err(VerifyError::ResponseTooLarge {
            limit_bytes: MAX_POC_RESPONSE_BYTES,
        });
    }
    Ok(Observation {
        status: resp.status_code,
        headers: resp
            .headers
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
        body: resp.body,
        elapsed: Duration::from_millis(resp.duration_ms),
        script_ran: None,
    })
}

/// An oracle run on the placeholder would prove or clear a finding on nothing.
fn unverifiable(reason: &str) -> VerifyError {
    VerifyError::PolicyDenied(format!("the response cannot be verified: {reason}"))
}

fn exposes_secret() -> VerifyError {
    VerifyError::PolicyDenied(
        "a request with a role credential cannot go through the configured proxy without \
         exposing the secret to it; stop the proxy, then verify again. Nothing was sent"
            .to_string(),
    )
}

/// The route both requests of a proof take, decided before either is sent. A configured proxy
/// that is not Penta's own is never gone around, and would have to be given the secret a handle
/// stands for, to keep: so those two do not go together.
fn route<'a>(proof: &PocProof, proxy: Option<ProxyRoute<'a>>) -> Result<Via<'a>, VerifyError> {
    let secret = holds_handle(&proof.attack) || holds_handle(&proof.control);
    match proxy {
        None => Ok(Via::Proxy(None)),
        Some(ProxyRoute::Listener { store, blobs, .. }) if secret => {
            Ok(Via::Recorded(store, blobs))
        }
        Some(ProxyRoute::Listener { url, .. }) => Ok(Via::Proxy(Some(url))),
        Some(ProxyRoute::External(_)) if secret => Err(exposes_secret()),
        Some(ProxyRoute::External(url)) => Ok(Via::Proxy(Some(url))),
    }
}

/// Send `req` once, or [`TIMING_SAMPLES`] times for a timing oracle and keep the response with
/// the median elapsed time, so one slow or fast answer does not decide.
/// For a script oracle the request first gets a fresh marker, and the response kept is loaded
/// in `scripts`' browser.
async fn sample(
    policy: &ScopePolicy,
    req: &PocRequest,
    via: Via<'_>,
    vault: Option<&AgentVaultBroker>,
    oracle: &CompiledOracle,
    scripts: &mut ScriptCheck,
) -> Result<Observation, VerifyError> {
    let n = if oracle.is_timing() {
        TIMING_SAMPLES
    } else {
        1
    };
    let marker = oracle
        .is_script()
        .then(|| format!("pnt_{}", generate_run_nonce()));
    let filled;
    let req = match &marker {
        Some(function) => {
            filled = with_marker(req, function);
            &filled
        }
        None => req,
    };
    let mut all = Vec::with_capacity(n);
    for _ in 0..n {
        all.push(send_vaulted(policy, req, via, vault).await?);
    }
    all.sort_by_key(|o| o.elapsed);
    let mut kept = all.swap_remove(n / 2);
    if let Some(function) = &marker {
        kept.script_ran = Some(scripts.ran(&req.url, &kept, function).await?);
    }
    Ok(kept)
}

fn is_success(status: u16) -> bool {
    (200..400).contains(&status)
}

/// A control is a valid baseline when it answers like a working request: 2xx or 3xx, or the
/// same status class as the attack. A 401, 403, 404 or 429 control proves nothing unless the proof declares it as expected.
fn control_is_valid(attack: u16, control: u16, declared: Option<u16>) -> bool {
    match declared {
        Some(expected) => control == expected,
        None => is_success(control) || (control < 500 && control / 100 == attack / 100),
    }
}

/// A response that came from a cache rather than the server.
fn served_from_cache(obs: &Observation) -> bool {
    obs.headers.iter().any(|(k, v)| {
        let k = k.to_ascii_lowercase();
        (k == "age" && v.trim().parse::<u64>().is_ok_and(|a| a > 0))
            || (matches!(
                k.as_str(),
                "x-cache" | "x-cache-status" | "cf-cache-status" | "x-proxy-cache"
            ) && v.to_ascii_uppercase().contains("HIT"))
    })
}

/// The attack with headers asking caches to go to the origin.
fn uncached(req: &PocRequest) -> PocRequest {
    let mut fresh = req.clone();
    for (name, value) in [("Cache-Control", "no-cache"), ("Pragma", "no-cache")] {
        if !fresh.headers.keys().any(|k| k.eq_ignore_ascii_case(name)) {
            fresh.headers.insert(name.to_string(), value.to_string());
        }
    }
    fresh
}

fn dismissed(
    attack: Observation,
    control: Option<Observation>,
    replay: Option<Observation>,
    reason: DismissalReason,
    level: ProofLevel,
    proof: &PocProof,
) -> ProofReport {
    ProofReport {
        attack,
        control,
        replay,
        level,
        dismissal: Some(reason),
        curl_command: proof.attack.to_curl_command(),
    }
}

/// Run the L3 proof: the oracle must hold on the attack, fail on the control, and hold again on
/// an uncached second attack request. Unless the oracle names a status itself, the attack must
/// be answered 2xx or 3xx, and the control must go to the same host, answer 2xx or 3xx (or the
/// attack's status class) and not satisfy the oracle. A timing oracle is judged on the median of
/// three samples of both attack and control. Anything else is a dismissal, not an error; an error means the
/// proof could not be run (bad spec, policy denial, transport failure).
pub async fn run_proof(
    policy: &ScopePolicy,
    proof: &PocProof,
    proxy: Option<ProxyRoute<'_>>,
    vault: Option<&AgentVaultBroker>,
) -> Result<ProofReport, VerifyError> {
    let oracle = check_proof(proof)?;
    // Both take the same route: neither is sent when one could not be.
    let via = route(proof, proxy)?;
    let mut scripts = ScriptCheck::default();
    let report = prove(policy, proof, via, vault, &oracle, &mut scripts).await;
    scripts.close().await;
    report
}

async fn prove(
    policy: &ScopePolicy,
    proof: &PocProof,
    via: Via<'_>,
    vault: Option<&AgentVaultBroker>,
    oracle: &CompiledOracle,
    scripts: &mut ScriptCheck,
) -> Result<ProofReport, VerifyError> {
    let attack = sample(policy, &proof.attack, via, vault, oracle, scripts).await?;
    if !oracle.holds(&attack) {
        return Ok(dismissed(
            attack,
            None,
            None,
            DismissalReason::OracleFailedOnAttack,
            ProofLevel::L1Claim,
            proof,
        ));
    }
    if !is_success(attack.status) && !oracle.names_status() {
        let status = attack.status;
        return Ok(dismissed(
            attack,
            None,
            None,
            DismissalReason::AttackNotSuccessful(status),
            ProofLevel::L1Claim,
            proof,
        ));
    }
    let control = sample(policy, &proof.control, via, vault, oracle, scripts).await?;
    if !control_is_valid(attack.status, control.status, proof.expected_control_status) {
        let status = control.status;
        return Ok(dismissed(
            attack,
            Some(control),
            None,
            DismissalReason::ControlInvalid(status),
            ProofLevel::L1Claim,
            proof,
        ));
    }
    if oracle.holds(&control) {
        return Ok(dismissed(
            attack,
            Some(control),
            None,
            DismissalReason::OracleHeldOnControl,
            ProofLevel::L1Claim,
            proof,
        ));
    }
    let replay = sample(
        policy,
        &uncached(&proof.attack),
        via,
        vault,
        oracle,
        scripts,
    )
    .await?;
    if served_from_cache(&replay) {
        return Ok(dismissed(
            attack,
            Some(control),
            Some(replay),
            DismissalReason::ReplayCached,
            ProofLevel::L1Claim,
            proof,
        ));
    }
    if !oracle.holds(&replay) {
        return Ok(dismissed(
            attack,
            Some(control),
            Some(replay),
            DismissalReason::ReplayDiverged,
            ProofLevel::L1Claim,
            proof,
        ));
    }
    Ok(ProofReport {
        attack,
        control: Some(control),
        replay: Some(replay),
        level: ProofLevel::L3Replayed,
        dismissal: None,
        curl_command: proof.attack.to_curl_command(),
    })
}

/// Run the L4 check against a patched target: the oracle must no longer hold on the attack, the
/// attack must not crash the server (5xx) or be blocked (401, 403, 404, 429 are walls, not
/// fixes), and the control must answer 2xx without satisfying the oracle. A removed endpoint is
/// a 404 and is therefore refused. A failed check leaves the finding at L3 and reports why.
pub async fn verify_fix(
    policy: &ScopePolicy,
    proof: &PocProof,
    proxy: Option<ProxyRoute<'_>>,
    vault: Option<&AgentVaultBroker>,
) -> Result<ProofReport, VerifyError> {
    let oracle = check_proof(proof)?;
    // Both take the same route: neither is sent when one could not be.
    let via = route(proof, proxy)?;
    let mut scripts = ScriptCheck::default();
    let report = check_fix(policy, proof, via, vault, &oracle, &mut scripts).await;
    scripts.close().await;
    report
}

async fn check_fix(
    policy: &ScopePolicy,
    proof: &PocProof,
    via: Via<'_>,
    vault: Option<&AgentVaultBroker>,
    oracle: &CompiledOracle,
    scripts: &mut ScriptCheck,
) -> Result<ProofReport, VerifyError> {
    let attack = sample(policy, &proof.attack, via, vault, oracle, scripts).await?;
    if oracle.holds(&attack) {
        return Ok(dismissed(
            attack,
            None,
            None,
            DismissalReason::FixNotEffective,
            ProofLevel::L3Replayed,
            proof,
        ));
    }
    if attack.status >= 500 {
        let status = attack.status;
        return Ok(dismissed(
            attack,
            None,
            None,
            DismissalReason::AttackErrored(status),
            ProofLevel::L3Replayed,
            proof,
        ));
    }
    if matches!(attack.status, 401 | 403 | 404 | 429) {
        let status = attack.status;
        return Ok(dismissed(
            attack,
            None,
            None,
            DismissalReason::AttackBlocked(status),
            ProofLevel::L3Replayed,
            proof,
        ));
    }
    let control = sample(policy, &proof.control, via, vault, oracle, scripts).await?;
    let control_ok = match proof.expected_control_status {
        Some(expected) => control.status == expected,
        None => (200..300).contains(&control.status),
    };
    if !control_ok {
        let status = control.status;
        return Ok(dismissed(
            attack,
            Some(control),
            None,
            DismissalReason::ControlInvalid(status),
            ProofLevel::L3Replayed,
            proof,
        ));
    }
    if oracle.holds(&control) {
        return Ok(dismissed(
            attack,
            Some(control),
            None,
            DismissalReason::OracleHeldOnControl,
            ProofLevel::L3Replayed,
            proof,
        ));
    }
    Ok(ProofReport {
        attack,
        control: Some(control),
        replay: None,
        level: ProofLevel::L4FixVerified,
        dismissal: None,
        curl_command: proof.attack.to_curl_command(),
    })
}

fn shell_single_quote(raw: &str) -> String {
    format!("'{}'", raw.replace('\'', "'\\''"))
}

fn is_sensitive_header(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "authorization"
            | "proxy-authorization"
            | "cookie"
            | "set-cookie"
            | "x-api-key"
            | "api-key"
            | "x-auth-token"
            | "x-access-token"
            | "x-csrf-token"
            | "x-xsrf-token"
    ) || lower.contains("token")
        || lower.contains("secret")
        || lower.contains("password")
        || lower.contains("passwd")
        || lower.contains("credential")
        || lower.contains("apikey")
        || lower.contains("api-key")
        || lower.contains("auth")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use crate::test_support::serve;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn get(url: String) -> PocRequest {
        PocRequest {
            method: "GET".to_string(),
            url,
            headers: BTreeMap::new(),
            body: None,
        }
    }

    fn body_has(pattern: &str) -> Oracle {
        Oracle::BodyRegex {
            pattern: pattern.to_string(),
        }
    }

    fn local_policy(addr: std::net::SocketAddr) -> ScopePolicy {
        ScopePolicy::new(vec![addr.to_string()], vec![], true)
    }

    fn zero() -> Duration {
        Duration::ZERO
    }

    #[test]
    fn to_curl_command_quotes_shell_metacharacters_adds_double_dash_and_redacts_secrets() {
        let mut headers = BTreeMap::new();
        headers.insert(
            "Authorization".to_string(),
            "Bearer super-secret-token-123".to_string(),
        );
        headers.insert("Cookie".to_string(), "session=topsecret".to_string());
        headers.insert("X-Api-Key".to_string(), "sk-live-999".to_string());
        headers.insert(
            "X-Test".to_string(),
            "foo'; rm -rf /; echo 'bar".to_string(),
        );

        let req = PocRequest {
            method: "POST; $(id)".to_string(),
            url: "-K/etc/passwd'$(whoami)".to_string(),
            headers,
            body: Some("a=1&b='$(cat /etc/passwd)'".to_string()),
        };

        let cmd = req.to_curl_command();
        assert!(!cmd.contains("super-secret-token-123"));
        assert!(!cmd.contains("topsecret"));
        assert!(!cmd.contains("sk-live-999"));
        assert!(cmd.contains("'Authorization: <REDACTED>'"));
        assert!(cmd.contains("'Cookie: <REDACTED>'"));
        assert!(cmd.contains("'X-Api-Key: <REDACTED>'"));
        assert!(cmd.contains("-X 'POST; $(ID)'"));
        assert!(cmd.contains("-- '-K/etc/passwd'\\''$(whoami)'"));
        assert!(cmd.contains("'X-Test: foo'\\''; rm -rf /; echo '\\''bar'"));
        assert!(cmd.contains("-d 'a=1&b='\\''$(cat /etc/passwd)'\\'''"));
    }

    #[tokio::test]
    async fn invalid_specs_policy_denials_and_bad_proxies_are_refused() {
        let policy = ScopePolicy::new(
            vec!["127.0.0.1:3000".to_string(), "169.254.169.254".to_string()],
            vec![],
            true,
        );
        let attack = get("http://127.0.0.1:3000/?q=x".to_string());
        let control = get("http://127.0.0.1:3000/?q=y".to_string());
        let proof = |oracle: Oracle| PocProof {
            expected_control_status: None,
            attack: attack.clone(),
            control: control.clone(),
            oracle,
        };

        for bad in [
            body_has("   \t\n "),
            body_has("("),
            Oracle::HeaderRegex {
                name: " ".to_string(),
                pattern: "x".to_string(),
            },
            Oracle::Status { status: 42 },
            Oracle::TimeAtLeastMs { ms: 0 },
            Oracle::TimeAtLeastMs { ms: 60_000 },
            Oracle::All { oracles: vec![] },
        ] {
            assert!(
                matches!(
                    run_proof(&policy, &proof(bad.clone()), None, None).await,
                    Err(VerifyError::InvalidSpec(_))
                ),
                "{bad:?} must be refused"
            );
        }

        // Identical attack and control prove nothing.
        let same = PocProof {
            expected_control_status: None,
            attack: attack.clone(),
            control: attack.clone(),
            oracle: body_has("ok"),
        };
        assert!(matches!(
            run_proof(&policy, &same, None, None).await,
            Err(VerifyError::InvalidSpec(_))
        ));

        // Malformed and empty methods fail instead of falling back to GET.
        for method in ["GET /evil HTTP/1.1", "   "] {
            let mut bad = proof(body_has("ok"));
            bad.attack.method = method.to_string();
            assert!(matches!(
                run_proof(&policy, &bad, None, None).await,
                Err(VerifyError::InvalidSpec(_))
            ));
        }

        assert!(matches!(
            run_proof(
                &policy,
                &proof(body_has("ok")),
                Some(ProxyRoute::External("http://127.0.0.1:8080/badpath")),
                None,
            )
            .await,
            Err(VerifyError::ProxyInvalid(_))
        ));

        // Cloud metadata is blocked at dial time even when allowlisted.
        let metadata = PocProof {
            expected_control_status: None,
            attack: get("http://169.254.169.254/latest/meta-data/".to_string()),
            control: get("http://169.254.169.254/latest/".to_string()),
            oracle: body_has("ami-id"),
        };
        assert!(matches!(
            run_proof(&policy, &metadata, None, None).await,
            Err(VerifyError::PolicyDenied(_))
        ));

        // The passive-only lock blocks an active POST PoC.
        let locked = policy.with_passive_only_lock(true);
        let mut post = proof(body_has("ok"));
        post.attack.method = "post".to_string();
        post.attack.body = Some("x=1".to_string());
        assert!(matches!(
            run_proof(&locked, &post, None, None).await,
            Err(VerifyError::PolicyDenied(_))
        ));
    }

    #[test]
    fn out_of_band_oracle_is_refused_when_parsed() {
        let parsed: Result<Oracle, _> = serde_json::from_str(r#"{"type":"oob_hit","token":"abc"}"#);
        assert!(parsed.is_err());
        let all: Result<Oracle, _> = serde_json::from_str(
            r#"{"type":"all","oracles":[{"type":"status","status":200},{"type":"body_regex","pattern":"x"}]}"#,
        );
        assert!(all.is_ok());
    }

    #[tokio::test]
    async fn send_once_enforces_the_response_size_cap_and_redacts_secrets() -> TestResult {
        let addr = serve(|target, _| {
            if target.starts_with("/huge") {
                (200, "A".repeat(MAX_POC_RESPONSE_BYTES + 128), zero())
            } else {
                (200, "verified-sentinel-token".to_string(), zero())
            }
        })
        .await?;
        let policy = local_policy(addr);
        assert!(matches!(
            send_once(&policy, &get(format!("http://{addr}/huge")), None).await,
            Err(VerifyError::ResponseTooLarge { .. })
        ));

        let mut ok = get(format!("http://{addr}/ok"));
        ok.method = "get".to_string();
        ok.headers
            .insert("Authorization".to_string(), "Bearer secret-val".to_string());
        let obs = send_once(&policy, &ok, None).await?;
        assert_eq!(obs.status, 200);
        assert_eq!(obs.body, b"verified-sentinel-token");
        let curl = ok.to_curl_command();
        assert!(!curl.contains("secret-val") && curl.contains("<REDACTED>"));
        Ok(())
    }

    #[tokio::test]
    async fn an_always_matching_page_fails_at_the_control_step() -> TestResult {
        let addr = serve(|_, _| (200, "welcome PENTA-MARK".to_string(), zero())).await?;
        let proof = PocProof {
            expected_control_status: None,
            attack: get(format!("http://{addr}/p?q=PENTA-MARK")),
            control: get(format!("http://{addr}/p?q=benign")),
            oracle: body_has("PENTA-MARK"),
        };
        let report = run_proof(&local_policy(addr), &proof, None, None).await?;
        assert_eq!(report.dismissal, Some(DismissalReason::OracleHeldOnControl));
        assert_eq!(report.level, ProofLevel::L1Claim);
        assert!(report.control.is_some() && report.replay.is_none());
        Ok(())
    }

    #[tokio::test]
    async fn reflected_xss_reaches_l3_with_three_observations() -> TestResult {
        let addr = serve(|target, _| {
            let query = target.split_once('?').map_or("", |(_, q)| q);
            let decoded = url::form_urlencoded::parse(query.as_bytes())
                .find(|(k, _)| k == "q")
                .map(|(_, v)| v.into_owned())
                .unwrap_or_default();
            (200, format!("<html>results for {decoded}</html>"), zero())
        })
        .await?;
        let proof = PocProof {
            expected_control_status: None,
            attack: get(format!(
                "http://{addr}/search?q=%3Csvg%2Fonload%3Dalert(1)%3E"
            )),
            control: get(format!("http://{addr}/search?q=harmless")),
            oracle: body_has(r"<svg/onload=alert\(1\)>"),
        };
        let report = run_proof(&local_policy(addr), &proof, None, None).await?;
        assert_eq!(report.dismissal, None);
        assert_eq!(report.level, ProofLevel::L3Replayed);
        let control = report.control.as_ref().ok_or("control")?;
        assert!(!String::from_utf8_lossy(&control.body).contains("<svg"));
        assert!(report.replay.is_some());
        Ok(())
    }

    #[tokio::test]
    async fn a_replay_that_diverges_is_dismissed() -> TestResult {
        // Only the first request reflects, so the fresh replay of the attack does not.
        let addr = serve(|target, nth| {
            if target.contains("attack") && nth == 0 {
                (200, "HIT".to_string(), zero())
            } else {
                (200, "miss".to_string(), zero())
            }
        })
        .await?;
        let proof = PocProof {
            expected_control_status: None,
            attack: get(format!("http://{addr}/?v=attack")),
            control: get(format!("http://{addr}/?v=control")),
            oracle: body_has("HIT"),
        };
        let report = run_proof(&local_policy(addr), &proof, None, None).await?;
        assert_eq!(report.dismissal, Some(DismissalReason::ReplayDiverged));
        Ok(())
    }

    #[tokio::test]
    async fn a_control_that_errors_is_not_a_valid_baseline() -> TestResult {
        let addr = serve(|target, _| {
            if target.contains("control") {
                (500, "boom".to_string(), zero())
            } else {
                (200, "HIT".to_string(), zero())
            }
        })
        .await?;
        let proof = PocProof {
            expected_control_status: None,
            attack: get(format!("http://{addr}/?v=attack")),
            control: get(format!("http://{addr}/?v=control")),
            oracle: body_has("HIT"),
        };
        let report = run_proof(&local_policy(addr), &proof, None, None).await?;
        assert_eq!(report.dismissal, Some(DismissalReason::ControlInvalid(500)));
        Ok(())
    }

    #[tokio::test]
    async fn an_oracle_that_never_holds_on_the_attack_is_dismissed_before_the_control() -> TestResult
    {
        let addr = serve(|_, _| (200, "nothing here".to_string(), zero())).await?;
        let proof = PocProof {
            expected_control_status: None,
            attack: get(format!("http://{addr}/?v=attack")),
            control: get(format!("http://{addr}/?v=control")),
            oracle: body_has("HIT"),
        };
        let report = run_proof(&local_policy(addr), &proof, None, None).await?;
        assert_eq!(
            report.dismissal,
            Some(DismissalReason::OracleFailedOnAttack)
        );
        assert!(report.control.is_none());
        Ok(())
    }

    #[tokio::test]
    async fn a_timing_oracle_needs_both_attack_runs_over_the_threshold() -> TestResult {
        let addr = serve(|target, _| {
            let delay = if target.contains("slow") {
                Duration::from_millis(400)
            } else {
                zero()
            };
            (200, "ok".to_string(), delay)
        })
        .await?;
        let proof = PocProof {
            expected_control_status: None,
            attack: get(format!("http://{addr}/?v=slow")),
            control: get(format!("http://{addr}/?v=fast")),
            oracle: Oracle::TimeAtLeastMs { ms: 300 },
        };
        let report = run_proof(&local_policy(addr), &proof, None, None).await?;
        assert_eq!(report.level, ProofLevel::L3Replayed);
        Ok(())
    }

    #[tokio::test]
    async fn an_all_oracle_that_also_holds_on_the_control_is_dismissed() -> TestResult {
        let addr = serve(|_, _| (200, "x".to_string(), zero())).await?;
        let proof = PocProof {
            expected_control_status: None,
            attack: get(format!("http://{addr}/?v=a")),
            control: get(format!("http://{addr}/?v=b")),
            oracle: Oracle::All {
                oracles: vec![
                    Oracle::Status { status: 200 },
                    Oracle::HeaderRegex {
                        name: "Content-Length".to_string(),
                        pattern: "^1$".to_string(),
                    },
                ],
            },
        };
        let report = run_proof(&local_policy(addr), &proof, None, None).await?;
        assert_eq!(report.dismissal, Some(DismissalReason::OracleHeldOnControl));
        Ok(())
    }

    #[tokio::test]
    async fn a_fix_passes_only_when_the_attack_fails_and_the_control_still_works() -> TestResult {
        let patched = serve(|target, _| {
            if target.contains("attack") {
                (400, "rejected".to_string(), zero())
            } else {
                (200, "fine".to_string(), zero())
            }
        })
        .await?;
        let vulnerable = serve(|_, _| (200, "HIT".to_string(), zero())).await?;
        let crashing = serve(|target, _| {
            if target.contains("attack") {
                (500, "boom".to_string(), zero())
            } else {
                (200, "fine".to_string(), zero())
            }
        })
        .await?;
        let proof_for = |addr: std::net::SocketAddr| PocProof {
            expected_control_status: None,
            attack: get(format!("http://{addr}/?v=attack")),
            control: get(format!("http://{addr}/?v=control")),
            oracle: body_has("HIT"),
        };

        let ok = verify_fix(&local_policy(patched), &proof_for(patched), None, None).await?;
        assert_eq!((ok.level, ok.dismissal), (ProofLevel::L4FixVerified, None));

        let still = verify_fix(
            &local_policy(vulnerable),
            &proof_for(vulnerable),
            None,
            None,
        )
        .await?;
        assert_eq!(still.level, ProofLevel::L3Replayed);
        assert_eq!(still.dismissal, Some(DismissalReason::FixNotEffective));

        let crash = verify_fix(&local_policy(crashing), &proof_for(crashing), None, None).await?;
        assert_eq!(crash.dismissal, Some(DismissalReason::AttackErrored(500)));
        Ok(())
    }

    fn marker_server(
        control_status: u16,
        attack_status: u16,
    ) -> impl std::future::Future<Output = Result<std::net::SocketAddr, Box<dyn std::error::Error>>>
    {
        serve(move |target, _| {
            if target.contains("attack") {
                (attack_status, "PENTA-MARK".to_string(), zero())
            } else {
                (control_status, "denied".to_string(), zero())
            }
        })
    }

    fn marker_proof(addr: std::net::SocketAddr) -> PocProof {
        PocProof {
            expected_control_status: None,
            attack: get(format!("http://{addr}/?v=attack")),
            control: get(format!("http://{addr}/?v=control")),
            oracle: body_has("PENTA-MARK"),
        }
    }

    #[tokio::test]
    async fn a_refused_control_is_a_baseline_only_when_the_proof_declares_it() -> TestResult {
        for refused in [400, 401, 403, 404, 429] {
            let addr = marker_server(refused, 200).await?;
            let report = run_proof(&local_policy(addr), &marker_proof(addr), None, None).await?;
            assert_eq!(
                report.dismissal,
                Some(DismissalReason::ControlInvalid(refused)),
                "an undeclared {refused} control proves nothing"
            );
        }
        let addr = marker_server(401, 200).await?;
        let mut proof = marker_proof(addr);
        proof.expected_control_status = Some(401);
        let report = run_proof(&local_policy(addr), &proof, None, None).await?;
        assert_eq!(report.level, ProofLevel::L3Replayed);
        // A declared status must be the one that came back.
        proof.expected_control_status = Some(403);
        let report = run_proof(&local_policy(addr), &proof, None, None).await?;
        assert_eq!(report.dismissal, Some(DismissalReason::ControlInvalid(401)));
        Ok(())
    }

    #[tokio::test]
    async fn a_control_to_another_host_is_refused_before_anything_is_sent() -> TestResult {
        let addr = marker_server(200, 200).await?;
        let mut proof = marker_proof(addr);
        proof.control = get("http://127.0.0.1:1/?v=control".to_string());
        assert!(matches!(
            run_proof(&local_policy(addr), &proof, None, None).await,
            Err(VerifyError::InvalidSpec(m)) if m.contains("same host")
        ));
        Ok(())
    }

    #[tokio::test]
    async fn an_error_page_that_echoes_the_marker_is_not_an_attack_success() -> TestResult {
        let addr = marker_server(200, 404).await?;
        let report = run_proof(&local_policy(addr), &marker_proof(addr), None, None).await?;
        assert_eq!(
            report.dismissal,
            Some(DismissalReason::AttackNotSuccessful(404))
        );
        // An oracle that names the status makes the 404 deliberate.
        let mut proof = marker_proof(addr);
        proof.oracle = Oracle::All {
            oracles: vec![Oracle::Status { status: 404 }, body_has("PENTA-MARK")],
        };
        let report = run_proof(&local_policy(addr), &proof, None, None).await?;
        assert_eq!(report.dismissal, None);
        Ok(())
    }

    #[tokio::test]
    async fn one_slow_control_answer_does_not_decide_a_timing_oracle() -> TestResult {
        let control_hits = std::sync::Arc::new(AtomicUsize::new(0));
        let counter = std::sync::Arc::clone(&control_hits);
        let addr = serve(move |target, _| {
            if target.contains("slow") {
                return (200, "ok".to_string(), Duration::from_millis(400));
            }
            // The first control answer is slow, the rest are fast: the median is fast.
            let nth = counter.fetch_add(1, Ordering::SeqCst);
            let delay = if nth == 0 {
                Duration::from_millis(400)
            } else {
                zero()
            };
            (200, "ok".to_string(), delay)
        })
        .await?;
        let proof = PocProof {
            expected_control_status: None,
            attack: get(format!("http://{addr}/?v=slow")),
            control: get(format!("http://{addr}/?v=fast")),
            oracle: Oracle::TimeAtLeastMs { ms: 300 },
        };
        let report = run_proof(&local_policy(addr), &proof, None, None).await?;
        assert_eq!(report.level, ProofLevel::L3Replayed);
        assert_eq!(
            control_hits.load(Ordering::SeqCst),
            3,
            "control is sampled three times"
        );
        Ok(())
    }

    #[tokio::test]
    async fn a_replay_served_from_a_cache_is_dismissed() -> TestResult {
        for (name, value) in [
            ("Age", "30"),
            ("X-Cache", "HIT from edge"),
            ("CF-Cache-Status", "HIT"),
        ] {
            let addr = crate::test_support::serve_raw(move |target, nth| {
                let hit = target.contains("attack") && nth > 0;
                let headers = if hit {
                    vec![(name.to_string(), value.to_string())]
                } else {
                    Vec::new()
                };
                let body = if target.contains("attack") {
                    "PENTA-MARK"
                } else {
                    "plain"
                };
                (200, headers, body.to_string(), zero())
            })
            .await?;
            let report = run_proof(&local_policy(addr), &marker_proof(addr), None, None).await?;
            assert_eq!(
                report.dismissal,
                Some(DismissalReason::ReplayCached),
                "{name}"
            );
        }
        Ok(())
    }

    #[test]
    fn the_replay_asks_caches_to_go_to_the_origin_without_overriding_the_callers_headers() {
        let mut req = get("http://x/".to_string());
        req.headers
            .insert("cache-control".to_string(), "max-age=0".to_string());
        let fresh = uncached(&req);
        assert_eq!(
            fresh.headers.get("cache-control").map(String::as_str),
            Some("max-age=0")
        );
        assert_eq!(
            fresh.headers.get("Pragma").map(String::as_str),
            Some("no-cache")
        );
        let plain = uncached(&get("http://x/".to_string()));
        assert_eq!(
            plain.headers.get("Cache-Control").map(String::as_str),
            Some("no-cache")
        );
    }

    #[tokio::test]
    async fn a_fix_check_rejects_walls_and_non_2xx_controls() -> TestResult {
        for wall in [401, 403, 404, 429] {
            let addr = marker_server(200, wall).await?;
            // The oracle no longer matches the wall's body.
            let mut proof = marker_proof(addr);
            proof.oracle = body_has("NO-SUCH-TEXT");
            let report_nomatch = verify_fix(&local_policy(addr), &proof, None, None).await?;
            assert_eq!(
                report_nomatch.dismissal,
                Some(DismissalReason::AttackBlocked(wall)),
                "a {wall} is a block, not a fix"
            );
            assert_eq!(report_nomatch.level, ProofLevel::L3Replayed);
        }
        for control in [301, 400, 404] {
            let addr = marker_server(control, 200).await?;
            let mut proof = marker_proof(addr);
            proof.oracle = body_has("NO-SUCH-TEXT");
            let report = verify_fix(&local_policy(addr), &proof, None, None).await?;
            assert_eq!(
                report.dismissal,
                Some(DismissalReason::ControlInvalid(control)),
                "the fix control must answer 2xx"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn caller_set_framing_headers_are_not_sent() -> TestResult {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await?;
            let mut buf = vec![0_u8; 8192];
            let n = sock.read(&mut buf).await?;
            sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await?;
            Ok::<_, std::io::Error>(String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase())
        });
        let mut req = get(format!("http://{addr}/"));
        for (k, v) in [
            ("Host", "evil.example"),
            ("content-length", "999"),
            ("Transfer-Encoding", "chunked"),
            ("Connection", "upgrade"),
            ("X-Keep", "yes"),
        ] {
            req.headers.insert(k.to_string(), v.to_string());
        }
        send_limited(&local_policy(addr), &req, None, 1024).await?;
        let seen = server.await??;
        assert!(!seen.contains("evil.example"), "{seen}");
        assert!(!seen.contains("content-length: 999"), "{seen}");
        assert!(!seen.contains("transfer-encoding"), "{seen}");
        assert!(!seen.contains("upgrade"), "{seen}");
        assert!(seen.contains("x-keep: yes"), "{seen}");
        Ok(())
    }
}

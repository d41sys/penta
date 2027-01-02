//! Abuse Control (ACE) Testing Harness.
//!
//! Authorized defensive verification harness for validating rate-limiting, anti-scraping,
//! credential-lockout, and business-logic replay controls against scoped targets.
//!
//! Security invariants enforced fail-closed:
//! - Strict upfront configuration bounds (`1..=MAX_ACE_REQUESTS`, `0..=MAX_ACE_DELAY_MS`,
//!   valid HTTP/HTTPS URL and ASCII HTTP method).
//! - Mandatory `ScopePolicy` enforcement (`passive_only_lock`, `evaluate_url` at
//!   `ActionRisk::Active`, and `evaluate_http_method`) BEFORE any wire connection.
//! - Every probe executes through [`crate::replay::replay_request`] so dial-time
//!   `PinnedResolver` DNS pinning, SSRF guards, path scope, and traffic ledger recording are
//!   always enforced (no raw HTTP client bypassing `penta-policy`).
//! - Probes are paced through `policy::EgressPacer` plus `min_delay_ms`.
//! - [`AceReport`] never stores raw request headers, bodies, credentials, or response body
//!   snippets—only status codes, latencies, redacted URL, matched block indicator labels, and
//!   a deterministic domain-separated BLAKE3 receipt.

use std::fmt;
use std::time::Duration;

use domain::{Actor, BlobStore, EventBus, EventKind, HeaderList, WorkspaceStore};
use policy::{ActionRisk, EgressPacer, NoiseProfile, PolicyDecision, ScopePolicy};
use serde::{Deserialize, Serialize};
use serde_json::json;
use thiserror::Error;
use url::Url;

use crate::replay::{ReplayError, ReplayRequest, ReplayResponse, replay_request};

/// Hard upper bound on HTTP probes dispatched in a single ACE verification run.
pub const MAX_ACE_REQUESTS: usize = 100;

/// Hard upper bound on configured per-probe minimum delay in milliseconds.
pub const MAX_ACE_DELAY_MS: u64 = 5_000;

/// Domain separator for deterministic BLAKE3 ACE verification receipts.
pub const ACE_RECEIPT_DOMAIN: &str = "penta:ace-verification-receipt:v1";

/// Maximum response body bytes inspected when matching configured block markers (`256 KiB`).
pub const MAX_ACE_RESPONSE_SCAN_BYTES: usize = 256 * 1024;

/// Maximum configured block status codes accepted in one [`AceConfig`].
pub const MAX_ACE_BLOCK_STATUSES: usize = 16;

/// Maximum configured block body markers accepted in one [`AceConfig`].
pub const MAX_ACE_BLOCK_MARKERS: usize = 32;

/// Maximum byte length of any single configured block body marker.
pub const MAX_ACE_MARKER_LEN: usize = 128;

/// Errors returned by the Abuse Control (ACE) verification harness.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum AceError {
    #[error("invalid ACE configuration: {0}")]
    InvalidConfig(String),
    #[error("scope policy denied ACE verification: {0}")]
    PolicyDenied(String),
    #[error("DNS pinning or SSRF guard blocked ACE probe: {0}")]
    DnsBlocked(String),
    #[error("HTTP transport failed during ACE probe: {0}")]
    Transport(String),
    #[error("adaptive noise governor circuit open during ACE verification: {0}")]
    CircuitOpen(String),
    #[error("workspace store error during ACE verification: {0}")]
    Store(String),
}

/// Defensive abuse-control scenario under verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AceScenarioKind {
    RateLimit,
    AntiScraping,
    CredentialLockout,
    BusinessLogicReplay,
}

impl AceScenarioKind {
    /// Stable machine-readable identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RateLimit => "rate_limit",
            Self::AntiScraping => "anti_scraping",
            Self::CredentialLockout => "credential_lockout",
            Self::BusinessLogicReplay => "business_logic_replay",
        }
    }

    /// Human-readable scenario label.
    #[must_use]
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::RateLimit => "Rate Limiting",
            Self::AntiScraping => "Anti-Scraping",
            Self::CredentialLockout => "Credential Lockout",
            Self::BusinessLogicReplay => "Business-Logic Replay Defense",
        }
    }
}

impl fmt::Display for AceScenarioKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Default HTTP status codes treated as defensive blocks (`[429, 403, 423]`).
#[must_use]
pub fn default_ace_block_statuses() -> Vec<u16> {
    vec![429, 403, 423]
}

/// Default case-insensitive response body markers treated as defensive blocks.
#[must_use]
pub fn default_ace_block_body_markers() -> Vec<String> {
    vec![
        "rate limit".to_string(),
        "locked".to_string(),
        "too many requests".to_string(),
    ]
}

const fn default_true() -> bool {
    true
}

/// Configuration for a scoped defensive Abuse Control (ACE) verification run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AceConfig {
    /// Target `http://` or `https://` URL within workspace scope.
    pub target_url: String,
    /// HTTP method for every probe (e.g. `"GET"`, `"POST"`).
    pub method: String,
    /// Optional request headers (never persisted in [`AceReport`]).
    #[serde(default)]
    pub headers: HeaderList,
    /// Optional request body template (`{{seq}}` expands to 1-based sequence index).
    /// Never persisted in [`AceReport`].
    #[serde(default)]
    pub body_template: Option<String>,
    /// Defensive control scenario being verified.
    pub scenario: AceScenarioKind,
    /// Maximum probes to send (`1..=MAX_ACE_REQUESTS`).
    pub max_requests: usize,
    /// Minimum delay in milliseconds between consecutive probes (`0..=MAX_ACE_DELAY_MS`).
    #[serde(default)]
    pub min_delay_ms: u64,
    /// HTTP status codes recognized as defensive enforcement blocks (defaults `[429, 403, 423]`).
    #[serde(default = "default_ace_block_statuses")]
    pub block_statuses: Vec<u16>,
    /// Case-insensitive response body markers recognized as defensive enforcement blocks.
    #[serde(default = "default_ace_block_body_markers")]
    pub block_body_markers: Vec<String>,
    /// Stop sending additional probes immediately after the first defensive block is observed.
    #[serde(default = "default_true")]
    pub stop_on_first_block: bool,
}

impl AceConfig {
    /// Construct a bounded [`AceConfig`] with standard defensive block detectors.
    #[must_use]
    pub fn new(scenario: AceScenarioKind, target_url: impl Into<String>) -> Self {
        Self {
            target_url: target_url.into(),
            method: "GET".to_string(),
            headers: HeaderList::new(),
            body_template: None,
            scenario,
            max_requests: 10,
            min_delay_ms: 0,
            block_statuses: default_ace_block_statuses(),
            block_body_markers: default_ace_block_body_markers(),
            stop_on_first_block: true,
        }
    }
}

/// Non-secret observation captured for a single ACE probe exchange.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AceProbeObservation {
    /// Zero-based probe index (`0..requests_sent`).
    pub index: usize,
    /// HTTP response status code observed on the wire.
    pub status_code: u16,
    /// Measured round-trip latency in milliseconds.
    pub latency_ms: u64,
    /// Whether this response satisfied a configured defensive block indicator.
    pub blocked: bool,
    /// Non-secret matched block indicator label (e.g. `"status:429"` or `"body_marker:locked"`).
    pub block_indicator: Option<String>,
    /// Workspace traffic ledger identifier for auditability.
    pub traffic_id: i64,
}

/// Secret-free verification report emitted by [`run_abuse_control_test`].
///
/// Contains only redacted target metadata, HTTP status codes, latency percentiles,
/// non-secret block indicator labels, and a deterministic BLAKE3 receipt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AceReport {
    pub scenario: AceScenarioKind,
    pub target_url_redacted: String,
    pub requests_sent: usize,
    pub blocked_count: usize,
    pub first_block_index: Option<usize>,
    pub first_block_status: Option<u16>,
    pub control_effective: bool,
    pub p50_ms: u64,
    pub p95_ms: u64,
    pub probes: Vec<AceProbeObservation>,
    pub summary: String,
    pub receipt_blake3: String,
}

struct ValidatedAceTarget {
    method: String,
    host_port: String,
    redacted_url: String,
    normalized_markers: Vec<String>,
}

/// Redact userinfo, query parameter values, and fragments from a URL so secrets in URLs
/// never leak into [`AceReport`] or audit events.
#[must_use]
pub fn redact_ace_target_url(raw_url: &str) -> String {
    let Ok(parsed) = Url::parse(raw_url) else {
        return "[INVALID_URL]".to_string();
    };
    let scheme = parsed.scheme();
    let host = parsed.host_str().unwrap_or_default();
    let authority = match parsed.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_string(),
    };
    let path = parsed.path();
    let query = parsed.query().map(|q| {
        q.split('&')
            .filter(|pair| !pair.is_empty())
            .map(|pair| match pair.split_once('=') {
                Some((key, _)) => format!("{key}=[REDACTED]"),
                None => "[REDACTED]".to_string(),
            })
            .collect::<Vec<_>>()
            .join("&")
    });
    match query {
        Some(q) if !q.is_empty() => format!("{scheme}://{authority}{path}?{q}"),
        _ => format!("{scheme}://{authority}{path}"),
    }
}

/// Compute a deterministic, domain-separated BLAKE3 receipt over the non-secret verification
/// outcomes of an ACE run (`ACE_RECEIPT_DOMAIN`).
#[must_use]
pub fn compute_ace_verification_receipt(
    scenario: AceScenarioKind,
    target_url_redacted: &str,
    method: &str,
    probes: &[AceProbeObservation],
) -> String {
    let requests_sent = probes.len();
    let blocked_count = probes.iter().filter(|p| p.blocked).count();
    let first_block = probes.iter().find(|p| p.blocked);
    let first_block_index = first_block.map(|p| p.index);
    let first_block_status = first_block.map(|p| p.status_code);
    let control_effective = blocked_count > 0;

    let mut hasher = blake3::Hasher::new();
    update_len_prefixed(&mut hasher, ACE_RECEIPT_DOMAIN.as_bytes());
    update_len_prefixed(&mut hasher, scenario.as_str().as_bytes());
    update_len_prefixed(&mut hasher, target_url_redacted.as_bytes());
    update_len_prefixed(&mut hasher, method.to_ascii_uppercase().as_bytes());
    hasher.update(&(requests_sent as u64).to_le_bytes());
    hasher.update(&(blocked_count as u64).to_le_bytes());
    match first_block_index {
        Some(idx) => {
            hasher.update(&[1]);
            hasher.update(&(idx as u64).to_le_bytes());
        }
        None => {
            hasher.update(&[0]);
            hasher.update(&0_u64.to_le_bytes());
        }
    }
    hasher.update(&first_block_status.unwrap_or(0).to_le_bytes());
    hasher.update(&[u8::from(control_effective)]);
    hasher.update(&(probes.len() as u64).to_le_bytes());
    for probe in probes {
        hasher.update(&(probe.index as u64).to_le_bytes());
        hasher.update(&probe.status_code.to_le_bytes());
        hasher.update(&[u8::from(probe.blocked)]);
        update_len_prefixed(
            &mut hasher,
            probe.block_indicator.as_deref().unwrap_or("").as_bytes(),
        );
    }
    hasher.finalize().to_hex().to_string()
}

/// Execute an authorized Abuse Control (ACE) defensive verification run using a default
/// [`EgressPacer`] (`NoiseProfile::Balanced`).
pub async fn run_abuse_control_test(
    config: &AceConfig,
    policy: &ScopePolicy,
    store: &WorkspaceStore,
    blobs: Option<&BlobStore>,
    bus: Option<&EventBus>,
) -> Result<AceReport, AceError> {
    let pacer = EgressPacer::from_profile(NoiseProfile::Balanced);
    run_abuse_control_test_with_pacer(config, policy, &pacer, store, blobs, bus).await
}

/// Execute an authorized Abuse Control (ACE) defensive verification run with an explicit
/// [`EgressPacer`].
///
/// Enforces upfront config bounds, fail-closed `ScopePolicy` (`passive_only_lock`,
/// `evaluate_url`, and `evaluate_http_method`), pacing via `pacer` + `min_delay_ms`, and
/// routes every probe through [`replay_request`] for dial-time DNS pinning and SSRF safety.
pub async fn run_abuse_control_test_with_pacer(
    config: &AceConfig,
    policy: &ScopePolicy,
    pacer: &EgressPacer,
    store: &WorkspaceStore,
    blobs: Option<&BlobStore>,
    bus: Option<&EventBus>,
) -> Result<AceReport, AceError> {
    policy::stop::run(
        policy::stop::WorkKind::Scan,
        run_abuse_control_test_with_pacer_now(config, policy, pacer, store, blobs, bus),
    )
    .await
    .unwrap_or_else(|stopped| Err(AceError::Transport(stopped.to_string())))
}

async fn run_abuse_control_test_with_pacer_now(
    config: &AceConfig,
    policy: &ScopePolicy,
    pacer: &EgressPacer,
    store: &WorkspaceStore,
    blobs: Option<&BlobStore>,
    bus: Option<&EventBus>,
) -> Result<AceReport, AceError> {
    let validated = validate_ace_config(config)?;
    enforce_ace_policy(config, &validated, policy)?;

    let mut probes = Vec::with_capacity(config.max_requests);
    let mut latencies = Vec::with_capacity(config.max_requests);
    let mut blocked_count = 0usize;
    let mut first_block_index = None;
    let mut first_block_status = None;

    for idx in 0..config.max_requests {
        if idx > 0 && config.min_delay_ms > 0 {
            tokio::time::sleep(Duration::from_millis(config.min_delay_ms)).await;
        }
        let _slot = pacer
            .acquire_checked(&validated.host_port)
            .await
            .map_err(|err| AceError::CircuitOpen(err.to_string()))?;

        let body = config.body_template.as_ref().map_or_else(Vec::new, |tpl| {
            tpl.replace("{{seq}}", &(idx + 1).to_string()).into_bytes()
        });
        let probe_req = ReplayRequest {
            method: validated.method.clone(),
            url: config.target_url.clone(),
            headers: config.headers.clone(),
            body,
        };

        // Pass `None` for the per-probe EventBus so raw query strings/credentials
        // never leak onto live audit streams; `publish_ace_event` emits the redacted summary.
        let resp = match replay_request(&probe_req, policy, store, blobs, None)
            .await
            .and_then(|resp| {
                // A status that blocks came whole, whatever became of the body.
                if config.block_statuses.contains(&resp.status_code) {
                    Ok(resp)
                } else {
                    resp.whole()
                }
            }) {
            Ok(resp) => resp,
            Err(err) => {
                if matches!(err, ReplayError::Transport(_) | ReplayError::TimedOut(_)) {
                    pacer.record_outcome(&validated.host_port, 503, 0);
                }
                return Err(map_replay_error(err));
            }
        };
        pacer.record_outcome(&validated.host_port, resp.status_code, resp.duration_ms);
        pacer.honor_retry_after(
            &validated.host_port,
            resp.status_code,
            resp.headers.get("retry-after"),
        );

        let block_indicator =
            detect_block_indicator(&resp, &config.block_statuses, &validated.normalized_markers);
        let blocked = block_indicator.is_some();
        if blocked {
            blocked_count += 1;
            if first_block_index.is_none() {
                first_block_index = Some(idx);
                first_block_status = Some(resp.status_code);
            }
        }

        latencies.push(resp.duration_ms);
        probes.push(AceProbeObservation {
            index: idx,
            status_code: resp.status_code,
            latency_ms: resp.duration_ms,
            blocked,
            block_indicator,
            traffic_id: resp.traffic_id,
        });

        if blocked && config.stop_on_first_block {
            break;
        }
    }

    let requests_sent = probes.len();
    let control_effective = blocked_count > 0;
    latencies.sort_unstable();
    let p50_ms = percentile_ms(&latencies, 50);
    let p95_ms = percentile_ms(&latencies, 95);

    let receipt_blake3 = compute_ace_verification_receipt(
        config.scenario,
        &validated.redacted_url,
        &validated.method,
        &probes,
    );

    let summary = if control_effective {
        format!(
            "{} control verified effective against {}: defensive block observed on probe #{} (HTTP {}) after {}/{} requests.",
            config.scenario.display_name(),
            validated.redacted_url,
            first_block_index.map_or(1, |i| i + 1),
            first_block_status.unwrap_or(0),
            requests_sent,
            config.max_requests
        )
    } else {
        format!(
            "{} control NOT observed against {}: all {}/{} probes completed without triggering a configured block status or marker.",
            config.scenario.display_name(),
            validated.redacted_url,
            requests_sent,
            config.max_requests
        )
    };

    let report = AceReport {
        scenario: config.scenario,
        target_url_redacted: validated.redacted_url,
        requests_sent,
        blocked_count,
        first_block_index,
        first_block_status,
        control_effective,
        p50_ms,
        p95_ms,
        probes,
        summary,
        receipt_blake3,
    };
    publish_ace_event(bus, &report);
    Ok(report)
}

fn validate_ace_config(config: &AceConfig) -> Result<ValidatedAceTarget, AceError> {
    if config.max_requests == 0 || config.max_requests > MAX_ACE_REQUESTS {
        return Err(AceError::InvalidConfig(format!(
            "max_requests must be in 1..={MAX_ACE_REQUESTS} (got {})",
            config.max_requests
        )));
    }
    if config.min_delay_ms > MAX_ACE_DELAY_MS {
        return Err(AceError::InvalidConfig(format!(
            "min_delay_ms must be <= {MAX_ACE_DELAY_MS}ms (got {}ms)",
            config.min_delay_ms
        )));
    }
    let method = config.method.trim().to_ascii_uppercase();
    if method.is_empty() || method.len() > 16 || !method.bytes().all(|b| b.is_ascii_alphabetic()) {
        return Err(AceError::InvalidConfig(
            "method must be a valid ASCII HTTP method token".to_string(),
        ));
    }
    if config.target_url.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(AceError::InvalidConfig(
            "target_url must not contain ASCII control characters".to_string(),
        ));
    }
    let parsed = Url::parse(&config.target_url)
        .map_err(|err| AceError::InvalidConfig(format!("invalid target_url: {err}")))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(AceError::InvalidConfig(format!(
            "target_url scheme '{}' is unsupported; only http and https are allowed",
            parsed.scheme()
        )));
    }
    let host = parsed
        .host_str()
        .filter(|h| !h.is_empty())
        .ok_or_else(|| AceError::InvalidConfig("target_url is missing host".to_string()))?;
    let port = parsed
        .port_or_known_default()
        .ok_or_else(|| AceError::InvalidConfig("target_url is missing port".to_string()))?;
    let host_port = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };

    if config.headers.len() > 64 {
        return Err(AceError::InvalidConfig(
            "headers count exceeds limit of 64".to_string(),
        ));
    }
    if let Some(body) = config.body_template.as_ref()
        && body.len() > 64 * 1024
    {
        return Err(AceError::InvalidConfig(
            "body_template exceeds limit of 65536 bytes".to_string(),
        ));
    }

    if config.block_statuses.len() > MAX_ACE_BLOCK_STATUSES {
        return Err(AceError::InvalidConfig(format!(
            "block_statuses exceeds limit of {MAX_ACE_BLOCK_STATUSES}"
        )));
    }
    for &status in &config.block_statuses {
        if !(100..=599).contains(&status) {
            return Err(AceError::InvalidConfig(format!(
                "invalid HTTP status code '{status}' in block_statuses"
            )));
        }
    }
    if config.block_body_markers.len() > MAX_ACE_BLOCK_MARKERS {
        return Err(AceError::InvalidConfig(format!(
            "block_body_markers exceeds limit of {MAX_ACE_BLOCK_MARKERS}"
        )));
    }

    let mut normalized_markers = Vec::with_capacity(config.block_body_markers.len());
    for marker in &config.block_body_markers {
        let trimmed = marker.trim();
        if trimmed.is_empty() || trimmed.len() > MAX_ACE_MARKER_LEN {
            return Err(AceError::InvalidConfig(format!(
                "every block_body_marker must be 1..={MAX_ACE_MARKER_LEN} bytes"
            )));
        }
        normalized_markers.push(trimmed.to_ascii_lowercase());
    }

    if config.block_statuses.is_empty() && normalized_markers.is_empty() {
        return Err(AceError::InvalidConfig(
            "at least one block status code or block body marker must be configured".to_string(),
        ));
    }

    Ok(ValidatedAceTarget {
        method,
        host_port,
        redacted_url: redact_ace_target_url(&config.target_url),
        normalized_markers,
    })
}

fn enforce_ace_policy(
    config: &AceConfig,
    validated: &ValidatedAceTarget,
    policy: &ScopePolicy,
) -> Result<(), AceError> {
    if policy.passive_only_lock() {
        return Err(AceError::PolicyDenied(format!(
            "passive_only_lock is active: active ACE '{}' verification against '{}' is denied fail-closed",
            config.scenario.as_str(),
            validated.redacted_url
        )));
    }
    match policy.evaluate_url(&config.target_url, ActionRisk::Active) {
        PolicyDecision::Allow => {}
        PolicyDecision::Deny { reason } | PolicyDecision::RequireApproval { reason } => {
            return Err(AceError::PolicyDenied(reason));
        }
    }
    match policy.evaluate_http_method(&validated.host_port, &validated.method) {
        PolicyDecision::Allow => {}
        PolicyDecision::Deny { reason } | PolicyDecision::RequireApproval { reason } => {
            return Err(AceError::PolicyDenied(reason));
        }
    }
    Ok(())
}

fn detect_block_indicator(
    resp: &ReplayResponse,
    block_statuses: &[u16],
    normalized_markers: &[String],
) -> Option<String> {
    if block_statuses.contains(&resp.status_code) {
        return Some(format!("status:{}", resp.status_code));
    }
    if normalized_markers.is_empty() || resp.body_utf8.is_empty() {
        return None;
    }
    let bounded = truncate_utf8(&resp.body_utf8, MAX_ACE_RESPONSE_SCAN_BYTES);
    let lower = bounded.to_ascii_lowercase();
    for marker in normalized_markers {
        if lower.contains(marker.as_str()) {
            return Some(format!("body_marker:{marker}"));
        }
    }
    None
}

fn percentile_ms(sorted_latencies: &[u64], percentile: usize) -> u64 {
    if sorted_latencies.is_empty() {
        return 0;
    }
    let n = sorted_latencies.len();
    let rank = (n.saturating_mul(percentile)).div_ceil(100);
    let idx = rank.saturating_sub(1).min(n - 1);
    sorted_latencies[idx]
}

fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn update_len_prefixed(hasher: &mut blake3::Hasher, bytes: &[u8]) {
    let len = bytes.len() as u64;
    hasher.update(&len.to_le_bytes());
    hasher.update(bytes);
}

fn map_replay_error(err: ReplayError) -> AceError {
    match err {
        ReplayError::InvalidUrl(u, msg) => {
            let safe_url = redact_ace_target_url(&u);
            AceError::InvalidConfig(format!("invalid URL '{safe_url}': {msg}"))
        }
        ReplayError::PolicyDenied(reason) => AceError::PolicyDenied(reason),
        ReplayError::Dns(reason) => AceError::DnsBlocked(reason),
        ReplayError::Transport(reason) | ReplayError::TimedOut(reason) => {
            AceError::Transport(reason)
        }
        err @ ReplayError::Http2(_) => AceError::Transport(err.to_string()),
        ReplayError::Store(reason) => AceError::Store(reason),
        err @ ReplayError::Unrecorded { .. } => AceError::Store(err.to_string()),
        err @ (ReplayError::Vault(_) | ReplayError::Upstream(_) | ReplayError::SignIn { .. }) => {
            AceError::PolicyDenied(err.to_string())
        }
    }
}

fn publish_ace_event(bus: Option<&EventBus>, report: &AceReport) {
    let Some(bus) = bus else {
        return;
    };
    let kind = if report.control_effective {
        EventKind::AssetUpdated
    } else {
        EventKind::FindingVerified
    };
    bus.publish_with_payload(
        Actor::System,
        kind,
        report.summary.clone(),
        json!({
            "scenario": report.scenario.as_str(),
            "target_url_redacted": report.target_url_redacted,
            "requests_sent": report.requests_sent,
            "blocked_count": report.blocked_count,
            "first_block_index": report.first_block_index,
            "first_block_status": report.first_block_status,
            "control_effective": report.control_effective,
            "p50_ms": report.p50_ms,
            "p95_ms": report.p95_ms,
            "receipt_blake3": report.receipt_blake3,
        }),
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use policy::{CircuitState, GovernorConfig, PaceConfig};

    #[tokio::test]
    async fn ace_fails_closed_when_adaptive_governor_circuit_is_open()
    -> Result<(), Box<dyn std::error::Error>> {
        let pacer = EgressPacer::new(PaceConfig {
            requests_per_second: 100.0,
            burst: 100.0,
        })
        .with_governor(GovernorConfig {
            min_samples: 2,
            distress_threshold: 0.5,
            latency_spike_ms: 5_000,
            // The longest backoff there is, so the circuit is still open when the run starts on
            // a loaded machine (with 500 ms it half-opened first and the run dialled the port).
            base_backoff_ms: policy::MAX_BACKOFF_MS,
            max_backoff_ms: policy::MAX_BACKOFF_MS,
        })?;

        // Pre-trip the circuit for this host:port
        pacer.record_outcome("127.0.0.1:9", 503, 40);
        pacer.record_outcome("127.0.0.1:9", 429, 45);
        assert_eq!(
            pacer.host_health("127.0.0.1:9").circuit_state,
            CircuitState::Open
        );

        let policy = ScopePolicy::new(vec!["127.0.0.1:9".to_string()], vec![], true);
        let store = WorkspaceStore::open_in_memory()?;
        let cfg = AceConfig::new(AceScenarioKind::RateLimit, "http://127.0.0.1:9/health");

        let res =
            run_abuse_control_test_with_pacer(&cfg, &policy, &pacer, &store, None, None).await;
        assert!(
            matches!(res, Err(AceError::CircuitOpen(_))),
            "expected CircuitOpen fail-closed before dialing, got: {res:?}"
        );
        assert!(store.list_traffic(10)?.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn ace_half_open_transport_failure_immediately_reopens_circuit()
    -> Result<(), Box<dyn std::error::Error>> {
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        drop(listener);
        let host_port = addr.to_string();

        let pacer = EgressPacer::new(PaceConfig {
            requests_per_second: 100.0,
            burst: 100.0,
        })
        .with_governor(GovernorConfig {
            min_samples: 2,
            distress_threshold: 0.5,
            latency_spike_ms: 5_000,
            base_backoff_ms: 40,
            max_backoff_ms: 500,
        })?;

        // Trip circuit -> Open (40ms backoff), then wait for HalfOpen.
        pacer.record_outcome(&host_port, 503, 25);
        pacer.record_outcome(&host_port, 429, 30);
        assert_eq!(
            pacer.host_health(&host_port).circuit_state,
            CircuitState::Open
        );

        tokio::time::sleep(Duration::from_millis(55)).await;
        let pre_probe = pacer.host_health(&host_port);
        assert_eq!(pre_probe.circuit_state, CircuitState::HalfOpen);
        assert!(!pre_probe.half_open_in_flight);

        let policy = ScopePolicy::new(vec![host_port.clone()], vec![], true);
        let store = WorkspaceStore::open_in_memory()?;
        let cfg = AceConfig::new(
            AceScenarioKind::RateLimit,
            format!("http://{host_port}/health"),
        );

        let res =
            run_abuse_control_test_with_pacer(&cfg, &policy, &pacer, &store, None, None).await;
        assert!(
            matches!(res, Err(AceError::Transport(_))),
            "expected Transport error against closed loopback port, got: {res:?}"
        );

        let post_probe = pacer.host_health(&host_port);
        assert_eq!(post_probe.circuit_state, CircuitState::Open);
        assert!(!post_probe.half_open_in_flight);
        assert_eq!(post_probe.consecutive_trips, 2);
        Ok(())
    }
}

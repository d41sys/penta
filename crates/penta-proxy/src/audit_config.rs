//! Open-Suite-inspired Audit Strategy, Frequent Insertion Point Limiter, Safe Payload Relocation,
//! Issue Noise Reducer (`OT-SCAN-AUDIT-*` / `OT-SCAN-POINTS-*`), and Live Session Auth-Macro
//! 401/403 Auto-Refresh State Machine (`#56`).
//!
//! All state trackers enforce hard memory bounds (`CWE-400`), all payload and header mutations
//! enforce strict RFC 9110 header-name validation plus CR/LF/NUL and hop-by-hop/framing header
//! rejection, and every outbound request in [`AuthMacroRefreshEngine`] enforces fail-closed
//! [`ScopePolicy::evaluate_url`], dial-time [`PinnedResolver::resolve_and_pin`], disabled proxy
//! and redirect following, bounded 256 KiB response reads, and at most one 401/403 refresh retry.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use hyper::header::{HeaderName, HeaderValue};
use penta_policy::{ActionRisk, DnsPinError, PinnedResolver, PolicyDecision, ScopePolicy};
use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use thiserror::Error;
use url::Url;

use crate::egress::SessionJarStore;

/// Maximum unique `(origin, param_name)` keys retained by [`FrequentInsertionPointTracker`].
pub const MAX_TRACKED_KEYS: usize = 8_192;

/// Maximum unique `(origin, rule_id)` alert buckets retained by [`IssueNoiseReducer`].
pub const MAX_NOISE_BUCKETS: usize = 4_096;

/// Maximum sequential steps allowed in a single [`AuthMacroRefreshEngine::run_macro`] invocation.
pub const MAX_AUTH_MACRO_STEPS: usize = 8;

/// Maximum response body bytes read per HTTP exchange in [`AuthMacroRefreshEngine`] (256 KiB).
pub const MAX_AUTH_MACRO_RESPONSE_BYTES: usize = 256 * 1024;

/// Maximum auth-macro refresh attempts performed on a `401`/`403` response (prevents infinite loops).
pub const MAX_REFRESH_RETRIES: usize = 1;

/// Minimum per-request timeout in milliseconds for [`AuthMacroRefreshEngine`].
pub const MIN_AUTH_MACRO_TIMEOUT_MS: u64 = 100;

/// Maximum per-request timeout in milliseconds for [`AuthMacroRefreshEngine`].
pub const MAX_AUTH_MACRO_TIMEOUT_MS: u64 = 30_000;

/// Hard upper bound for `max_insertion_points_per_request` in [`AuditExecutionConfig`].
pub const MAX_AUDIT_INSERTION_POINTS_PER_REQUEST: usize = 512;

/// Hard upper bound for `max_payloads_per_point` in [`AuditExecutionConfig`].
pub const MAX_AUDIT_PAYLOADS_PER_POINT: usize = 256;

/// Hard upper bound for `max_consecutive_timeouts_per_host` in [`AuditExecutionConfig`].
pub const MAX_AUDIT_CONSECUTIVE_TIMEOUTS_PER_HOST: usize = 10;

/// Hard upper bound for `max_frequent_param_occurrences` in [`AuditExecutionConfig`].
pub const MAX_AUDIT_FREQUENT_PARAM_OCCURRENCES: usize = 128;

/// Hard upper bound for `max_alerts_per_rule_per_origin` in [`AuditExecutionConfig`].
pub const MAX_AUDIT_ALERTS_PER_RULE_PER_ORIGIN: usize = 100;

const MAX_HEADER_NAME_LEN: usize = 256;
const MAX_EXTRACTED_TOKEN_LEN: usize = 8_192;
const MAX_JSON_POINTER_DEPTH: usize = 16;

const FORBIDDEN_HOP_BY_HOP_HEADERS: &[&str] = &[
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "upgrade",
    "keep-alive",
    "proxy-connection",
    "te",
    "trailer",
];

const COMMON_FREQUENT_PARAMS: &[&str] = &[
    "csrf",
    "_csrf",
    "csrf_token",
    "csrftoken",
    "csrfmiddlewaretoken",
    "anti_csrf",
    "xsrf",
    "_xsrf",
    "xsrf_token",
    "authenticity_token",
    "__requestverificationtoken",
    "_token",
    "__viewstate",
    "__viewstategenerator",
    "__eventvalidation",
    "utm_source",
    "utm_medium",
    "utm_campaign",
    "utm_term",
    "utm_content",
    "gclid",
    "fbclid",
    "_ga",
    "_gid",
    "_gat",
    "cachebuster",
    "_cb",
];

/// Errors returned by payload relocation, header validation, and live auth-macro execution.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum AuditConfigError {
    #[error("invalid relocation target name '{name}': {reason}")]
    InvalidTargetName { name: String, reason: String },
    #[error("payload contains forbidden control characters (CR/LF/NUL)")]
    ForbiddenControlChars,
    #[error("invalid RFC 9110 header name '{0}'")]
    InvalidHeaderName(String),
    #[error("invalid HTTP header value for '{name}': {reason}")]
    InvalidHeaderValue { name: String, reason: String },
    #[error("forbidden hop-by-hop or framing header '{0}'")]
    ForbiddenHeader(String),
    #[error("invalid URL '{url}': {reason}")]
    InvalidUrl { url: String, reason: String },
    #[error("invalid HTTP method '{0}'")]
    InvalidMethod(String),
    #[error("invalid request body for relocation: {0}")]
    InvalidBody(String),
    #[error("auth macro must contain at least one step")]
    EmptyAuthMacro,
    #[error("auth macro exceeds maximum step limit ({count} > {max})")]
    TooManyMacroSteps { count: usize, max: usize },
    #[error("DNS resolver initialization failed: {0}")]
    ResolverInit(String),
    #[error("scope policy denied '{url}': {reason}")]
    ScopeDenied { url: String, reason: String },
    #[error("DNS pinning blocked '{host}': {reason}")]
    DnsPinFailed { host: String, reason: String },
    #[error("HTTP transport error for '{url}': {reason}")]
    Transport { url: String, reason: String },
    #[error("HTTP request timed out for '{url}'")]
    Timeout { url: String },
    #[error("auth macro token extraction failed: {0}")]
    TokenExtractionFailed(String),
}

// ============================================================================
// 1. Audit Strategy & Execution Config
// ============================================================================

/// Predefined audit thoroughness profile inspired by Open-Suite `OT-SCAN-AUDIT-*`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditStrategy {
    Fast,
    #[default]
    Balanced,
    Thorough,
}

/// Bounded execution parameters governing active audit insertion points, payloads, timeouts,
/// frequent-point capping, and per-rule alert noise reduction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditExecutionConfig {
    pub strategy: AuditStrategy,
    pub max_insertion_points_per_request: usize,
    pub max_payloads_per_point: usize,
    pub max_consecutive_timeouts_per_host: usize,
    pub max_frequent_param_occurrences: usize,
    pub max_alerts_per_rule_per_origin: usize,
    pub noise_reduction_enabled: bool,
}

impl Default for AuditExecutionConfig {
    fn default() -> Self {
        Self::for_strategy(AuditStrategy::Balanced)
    }
}

impl AuditExecutionConfig {
    /// Return bounded defaults tuned for the selected [`AuditStrategy`].
    #[must_use]
    pub const fn for_strategy(strategy: AuditStrategy) -> Self {
        match strategy {
            AuditStrategy::Fast => Self {
                strategy,
                max_insertion_points_per_request: 32,
                max_payloads_per_point: 8,
                max_consecutive_timeouts_per_host: 2,
                max_frequent_param_occurrences: 3,
                max_alerts_per_rule_per_origin: 3,
                noise_reduction_enabled: true,
            },
            AuditStrategy::Balanced => Self {
                strategy,
                max_insertion_points_per_request: 96,
                max_payloads_per_point: 24,
                max_consecutive_timeouts_per_host: 3,
                max_frequent_param_occurrences: 5,
                max_alerts_per_rule_per_origin: 5,
                noise_reduction_enabled: true,
            },
            AuditStrategy::Thorough => Self {
                strategy,
                max_insertion_points_per_request: 256,
                max_payloads_per_point: 64,
                max_consecutive_timeouts_per_host: 5,
                max_frequent_param_occurrences: 12,
                max_alerts_per_rule_per_origin: 10,
                noise_reduction_enabled: true,
            },
        }
    }

    /// Return a copy with every numeric limit clamped within hard safety bounds.
    #[must_use]
    pub const fn clamped(&self) -> Self {
        Self {
            strategy: self.strategy,
            max_insertion_points_per_request: clamp_usize(
                self.max_insertion_points_per_request,
                1,
                MAX_AUDIT_INSERTION_POINTS_PER_REQUEST,
            ),
            max_payloads_per_point: clamp_usize(
                self.max_payloads_per_point,
                1,
                MAX_AUDIT_PAYLOADS_PER_POINT,
            ),
            max_consecutive_timeouts_per_host: clamp_usize(
                self.max_consecutive_timeouts_per_host,
                1,
                MAX_AUDIT_CONSECUTIVE_TIMEOUTS_PER_HOST,
            ),
            max_frequent_param_occurrences: clamp_usize(
                self.max_frequent_param_occurrences,
                1,
                MAX_AUDIT_FREQUENT_PARAM_OCCURRENCES,
            ),
            max_alerts_per_rule_per_origin: clamp_usize(
                self.max_alerts_per_rule_per_origin,
                1,
                MAX_AUDIT_ALERTS_PER_RULE_PER_ORIGIN,
            ),
            noise_reduction_enabled: self.noise_reduction_enabled,
        }
    }
}

const fn clamp_usize(value: usize, min: usize, max: usize) -> usize {
    if value < min {
        min
    } else if value > max {
        max
    } else {
        value
    }
}

// ============================================================================
// 2. Frequent Insertion Point Limiter
// ============================================================================

/// Bounded tracker capping repeated fuzzing of ubiquitous parameters (such as anti-CSRF tokens
/// or analytics parameters) across pages of the same origin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrequentInsertionPointTracker {
    max_occurrences: usize,
    skip_common_defaults: bool,
    counts: BTreeMap<(String, String), usize>,
    skipped_frequent_count: u64,
}

impl FrequentInsertionPointTracker {
    /// Create a tracker allowing each normalized `(origin, param_name)` pair to be tested at most
    /// `max_occurrences` times before returning `false`.
    #[must_use]
    pub fn new(max_occurrences: usize) -> Self {
        Self {
            max_occurrences,
            skip_common_defaults: false,
            counts: BTreeMap::new(),
            skipped_frequent_count: 0,
        }
    }

    /// Create a tracker initialized from [`AuditExecutionConfig::max_frequent_param_occurrences`].
    #[must_use]
    pub fn from_config(config: &AuditExecutionConfig) -> Self {
        Self::new(config.clamped().max_frequent_param_occurrences)
    }

    /// Enable or disable immediate skipping of well-known anti-CSRF and analytics parameters
    /// (e.g. `csrf_token`, `_csrf`, `__RequestVerificationToken`, `utm_source`, `gclid`).
    #[must_use]
    pub const fn with_skip_common_defaults(mut self, enabled: bool) -> Self {
        self.skip_common_defaults = enabled;
        self
    }

    /// Return `true` if `param_name` is a recognized anti-CSRF, framework state, or analytics
    /// boilerplate parameter name (case-insensitive).
    #[must_use]
    pub fn is_common_frequent_param(param_name: &str) -> bool {
        let norm = param_name.trim().to_ascii_lowercase();
        COMMON_FREQUENT_PARAMS.contains(&norm.as_str())
    }

    /// Record an observation of `(origin, param_name)` and return `true` if the insertion point
    /// should still be tested, or `false` once `seen > max_occurrences` (or when common-default
    /// skipping is enabled and matches).
    pub fn should_test(&mut self, origin: &str, param_name: &str) -> bool {
        let norm_origin = normalize_origin_key(origin);
        let norm_param = param_name.trim().to_ascii_lowercase();

        if self.skip_common_defaults && COMMON_FREQUENT_PARAMS.contains(&norm_param.as_str()) {
            self.skipped_frequent_count = self.skipped_frequent_count.saturating_add(1);
            return false;
        }

        let key = (norm_origin, norm_param);
        if let Some(seen) = self.counts.get_mut(&key) {
            *seen = seen.saturating_add(1);
            if *seen > self.max_occurrences {
                self.skipped_frequent_count = self.skipped_frequent_count.saturating_add(1);
                return false;
            }
            return true;
        }

        if self.counts.len() < MAX_TRACKED_KEYS {
            self.counts.insert(key, 1);
        }

        if 1 > self.max_occurrences {
            self.skipped_frequent_count = self.skipped_frequent_count.saturating_add(1);
            return false;
        }
        true
    }

    /// Return how many times `(origin, param_name)` has been observed so far.
    #[must_use]
    pub fn seen_count(&self, origin: &str, param_name: &str) -> usize {
        let key = (
            normalize_origin_key(origin),
            param_name.trim().to_ascii_lowercase(),
        );
        self.counts.get(&key).copied().unwrap_or(0)
    }

    /// Cumulative number of insertion points skipped due to frequency limits or common defaults.
    #[must_use]
    pub const fn skipped_frequent_count(&self) -> u64 {
        self.skipped_frequent_count
    }

    /// Number of unique `(origin, param_name)` keys currently tracked (always `<= MAX_TRACKED_KEYS`).
    #[must_use]
    pub fn tracked_key_count(&self) -> usize {
        self.counts.len()
    }
}

// ============================================================================
// 3. Safe Payload Relocation
// ============================================================================

/// Destination (or source) HTTP surface for [`PayloadRelocationRule`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "name", rename_all = "snake_case")]
pub enum PayloadRelocationTarget {
    QueryParam(String),
    FormField(String),
    JsonField(String),
    Header(String),
}

/// Rule describing where to inject (and optionally relocate from) an audit payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PayloadRelocationRule {
    pub source: Option<PayloadRelocationTarget>,
    pub target: PayloadRelocationTarget,
    #[serde(default)]
    pub remove_source: bool,
}

impl PayloadRelocationRule {
    /// Construct a rule that places a payload into `target` without removing any other surface.
    #[must_use]
    pub const fn to(target: PayloadRelocationTarget) -> Self {
        Self {
            source: None,
            target,
            remove_source: false,
        }
    }

    /// Construct a rule that removes `source` (if present) and relocates the payload into `target`.
    #[must_use]
    pub const fn relocate(
        source: PayloadRelocationTarget,
        target: PayloadRelocationTarget,
    ) -> Self {
        Self {
            source: Some(source),
            target,
            remove_source: true,
        }
    }
}

/// Editable HTTP request envelope shared by [`apply_payload_relocation`] and
/// [`AuthMacroRefreshEngine::execute_with_auth_refresh`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelocatableRequest {
    pub method: String,
    pub url: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub body: Vec<u8>,
}

/// Relocate or inject `payload` into `req` according to `rule`.
///
/// Strictly rejects CR/LF/NUL bytes in names and payloads, validates RFC 9110 header names,
/// and blocks hop-by-hop and message-framing headers (`host`, `content-length`,
/// `transfer-encoding`, `connection`, `upgrade`, `keep-alive`, `proxy-connection`, `te`,
/// `trailer`).
pub fn apply_payload_relocation(
    req: &mut RelocatableRequest,
    rule: &PayloadRelocationRule,
    payload: &str,
) -> Result<(), AuditConfigError> {
    if contains_crlf_or_nul(payload) {
        return Err(AuditConfigError::ForbiddenControlChars);
    }

    validate_relocation_target(&rule.target)?;
    if let Some(ref src) = rule.source {
        validate_relocation_target(src)?;
    }

    if let PayloadRelocationTarget::Header(ref hdr_name) = rule.target {
        validate_header_value(hdr_name, payload)?;
    }

    let mut migrated_form_to_json: Option<Map<String, Value>> = None;
    let mut migrated_json_to_form: Option<Vec<(String, String)>> = None;

    if rule.remove_source
        && let Some(ref src) = rule.source
        && src != &rule.target
    {
        match (src, &rule.target) {
            (
                PayloadRelocationTarget::FormField(src_name),
                PayloadRelocationTarget::JsonField(_),
            ) => {
                if !req.body.is_empty() {
                    let body_str = std::str::from_utf8(&req.body).map_err(|e| {
                        AuditConfigError::InvalidBody(format!("form body is not valid UTF-8: {e}"))
                    })?;
                    let mut map = Map::new();
                    for (k, v) in url::form_urlencoded::parse(body_str.as_bytes()) {
                        if k.as_ref() != src_name.as_str() {
                            map.insert(k.into_owned(), Value::String(v.into_owned()));
                        }
                    }
                    migrated_form_to_json = Some(map);
                }
            }
            (
                PayloadRelocationTarget::JsonField(src_name),
                PayloadRelocationTarget::FormField(_),
            ) => {
                if !req.body.is_empty()
                    && let Ok(Value::Object(mut obj)) = serde_json::from_slice::<Value>(&req.body)
                {
                    remove_json_field(&mut obj, src_name);
                    let mut pairs = Vec::new();
                    for (k, v) in obj {
                        let rendered = match v {
                            Value::String(s) => s,
                            Value::Null => String::new(),
                            other => other.to_string(),
                        };
                        pairs.push((k, rendered));
                    }
                    migrated_json_to_form = Some(pairs);
                }
            }
            _ => {
                remove_relocation_source(req, src)?;
            }
        }
    }

    match &rule.target {
        PayloadRelocationTarget::QueryParam(name) => {
            upsert_query_param(&mut req.url, name, payload)?;
        }
        PayloadRelocationTarget::FormField(name) => {
            let mut pairs: Vec<(String, String)> = match migrated_json_to_form {
                Some(converted) => converted,
                None => parse_form_body(&req.body)?,
            };
            upsert_pair(&mut pairs, name, payload);
            req.body = serialize_form_pairs(&pairs).into_bytes();
            set_header_ci(
                &mut req.headers,
                "Content-Type",
                "application/x-www-form-urlencoded",
            );
            sync_content_length_if_present(&mut req.headers, req.body.len());
        }
        PayloadRelocationTarget::JsonField(field_name) => {
            let mut root = match migrated_form_to_json {
                Some(converted) => Value::Object(converted),
                None => parse_json_object_body(&req.body)?,
            };
            set_json_field(&mut root, field_name, Value::String(payload.to_string()))?;
            req.body = serde_json::to_vec(&root).map_err(|e| {
                AuditConfigError::InvalidBody(format!("JSON serialization failed: {e}"))
            })?;
            set_header_ci(&mut req.headers, "Content-Type", "application/json");
            sync_content_length_if_present(&mut req.headers, req.body.len());
        }
        PayloadRelocationTarget::Header(header_name) => {
            set_header_ci(&mut req.headers, header_name, payload);
        }
    }

    Ok(())
}

/// Validate a header name against RFC 9110 token rules and reject forbidden hop-by-hop/framing
/// headers.
pub fn validate_custom_header_name(name: &str) -> Result<(), AuditConfigError> {
    if name.is_empty()
        || name.len() > MAX_HEADER_NAME_LEN
        || contains_crlf_or_nul(name)
        || !name.bytes().all(is_rfc9110_tchar)
        || HeaderName::from_bytes(name.as_bytes()).is_err()
    {
        return Err(AuditConfigError::InvalidHeaderName(name.to_string()));
    }
    if is_forbidden_hop_by_hop_header(name) {
        return Err(AuditConfigError::ForbiddenHeader(name.to_string()));
    }
    Ok(())
}

/// Return `true` if `name` is a forbidden hop-by-hop or framing header (case-insensitive).
#[must_use]
pub fn is_forbidden_hop_by_hop_header(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    FORBIDDEN_HOP_BY_HOP_HEADERS.contains(&lower.as_str())
}

fn validate_relocation_target(target: &PayloadRelocationTarget) -> Result<(), AuditConfigError> {
    match target {
        PayloadRelocationTarget::QueryParam(name)
        | PayloadRelocationTarget::FormField(name)
        | PayloadRelocationTarget::JsonField(name) => {
            if name.is_empty() {
                return Err(AuditConfigError::InvalidTargetName {
                    name: name.clone(),
                    reason: "target name must not be empty".to_string(),
                });
            }
            if contains_crlf_or_nul(name) {
                return Err(AuditConfigError::InvalidTargetName {
                    name: name.clone(),
                    reason: "target name contains forbidden CR/LF/NUL characters".to_string(),
                });
            }
            Ok(())
        }
        PayloadRelocationTarget::Header(name) => validate_custom_header_name(name),
    }
}

fn validate_header_value(name: &str, value: &str) -> Result<(), AuditConfigError> {
    if contains_crlf_or_nul(value) {
        return Err(AuditConfigError::ForbiddenControlChars);
    }
    if value.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f)
        || HeaderValue::from_str(value).is_err()
    {
        return Err(AuditConfigError::InvalidHeaderValue {
            name: name.to_string(),
            reason: "contains forbidden HTTP header value characters".to_string(),
        });
    }
    Ok(())
}

fn remove_relocation_source(
    req: &mut RelocatableRequest,
    source: &PayloadRelocationTarget,
) -> Result<(), AuditConfigError> {
    match source {
        PayloadRelocationTarget::QueryParam(name) => {
            remove_query_param(&mut req.url, name)?;
        }
        PayloadRelocationTarget::FormField(name) => {
            if !req.body.is_empty() {
                let mut pairs = parse_form_body(&req.body)?;
                pairs.retain(|(k, _)| k != name);
                req.body = serialize_form_pairs(&pairs).into_bytes();
                sync_content_length_if_present(&mut req.headers, req.body.len());
            }
        }
        PayloadRelocationTarget::JsonField(name) => {
            if !req.body.is_empty() {
                let mut root = parse_json_object_body(&req.body)?;
                if let Value::Object(ref mut obj) = root {
                    remove_json_field(obj, name);
                }
                req.body = serde_json::to_vec(&root).map_err(|e| {
                    AuditConfigError::InvalidBody(format!("JSON serialization failed: {e}"))
                })?;
                sync_content_length_if_present(&mut req.headers, req.body.len());
            }
        }
        PayloadRelocationTarget::Header(name) => {
            remove_header_ci(&mut req.headers, name);
        }
    }
    Ok(())
}

fn upsert_query_param(
    raw_url: &mut String,
    name: &str,
    value: &str,
) -> Result<(), AuditConfigError> {
    mutate_query_params(raw_url, |pairs| upsert_pair(pairs, name, value))
}

fn remove_query_param(raw_url: &mut String, name: &str) -> Result<(), AuditConfigError> {
    mutate_query_params(raw_url, |pairs| pairs.retain(|(k, _)| k != name))
}

fn mutate_query_params<F>(raw_url: &mut String, mutator: F) -> Result<(), AuditConfigError>
where
    F: FnOnce(&mut Vec<(String, String)>),
{
    if contains_crlf_or_nul(raw_url) {
        return Err(AuditConfigError::InvalidUrl {
            url: raw_url.clone(),
            reason: "URL contains CR/LF/NUL characters".to_string(),
        });
    }

    if raw_url.starts_with('/') {
        let (path_and_query, fragment) = match raw_url.split_once('#') {
            Some((before, frag)) => (before, Some(frag)),
            None => (raw_url.as_str(), None),
        };
        let (path, existing_query) = match path_and_query.split_once('?') {
            Some((p, q)) => (p, Some(q)),
            None => (path_and_query, None),
        };
        let mut pairs: Vec<(String, String)> = existing_query
            .map(|q| {
                url::form_urlencoded::parse(q.as_bytes())
                    .map(|(k, v)| (k.into_owned(), v.into_owned()))
                    .collect()
            })
            .unwrap_or_default();
        mutator(&mut pairs);
        let serialized = serialize_form_pairs(&pairs);
        let mut rebuilt = path.to_string();
        if !serialized.is_empty() {
            rebuilt.push('?');
            rebuilt.push_str(&serialized);
        }
        if let Some(frag) = fragment {
            rebuilt.push('#');
            rebuilt.push_str(frag);
        }
        *raw_url = rebuilt;
        return Ok(());
    }

    let mut parsed = Url::parse(raw_url).map_err(|e| AuditConfigError::InvalidUrl {
        url: raw_url.clone(),
        reason: e.to_string(),
    })?;
    let mut pairs: Vec<(String, String)> = parsed
        .query()
        .map(|q| {
            url::form_urlencoded::parse(q.as_bytes())
                .map(|(k, v)| (k.into_owned(), v.into_owned()))
                .collect()
        })
        .unwrap_or_default();
    mutator(&mut pairs);
    let serialized = serialize_form_pairs(&pairs);
    if serialized.is_empty() {
        parsed.set_query(None);
    } else {
        parsed.set_query(Some(&serialized));
    }
    *raw_url = parsed.into();
    Ok(())
}

fn parse_form_body(body: &[u8]) -> Result<Vec<(String, String)>, AuditConfigError> {
    if body.is_empty() {
        return Ok(Vec::new());
    }
    let text = std::str::from_utf8(body)
        .map_err(|e| AuditConfigError::InvalidBody(format!("form body is not valid UTF-8: {e}")))?;
    Ok(url::form_urlencoded::parse(text.as_bytes())
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect())
}

fn serialize_form_pairs(pairs: &[(String, String)]) -> String {
    let mut ser = url::form_urlencoded::Serializer::new(String::new());
    for (k, v) in pairs {
        ser.append_pair(k, v);
    }
    ser.finish()
}

fn upsert_pair(pairs: &mut Vec<(String, String)>, name: &str, value: &str) {
    let mut replaced = false;
    pairs.retain_mut(|(k, v)| {
        if k == name {
            if !replaced {
                *v = value.to_string();
                replaced = true;
                true
            } else {
                false
            }
        } else {
            true
        }
    });
    if !replaced {
        pairs.push((name.to_string(), value.to_string()));
    }
}

fn parse_json_object_body(body: &[u8]) -> Result<Value, AuditConfigError> {
    if body.iter().all(u8::is_ascii_whitespace) {
        return Ok(Value::Object(Map::new()));
    }
    let val: Value = serde_json::from_slice(body)
        .map_err(|e| AuditConfigError::InvalidBody(format!("body is not valid JSON: {e}")))?;
    if !val.is_object() {
        return Err(AuditConfigError::InvalidBody(
            "JSON body root must be an object".to_string(),
        ));
    }
    Ok(val)
}

fn set_json_field(
    root: &mut Value,
    field_name: &str,
    value: Value,
) -> Result<(), AuditConfigError> {
    if let Some(rest) = field_name.strip_prefix('/') {
        let segments = decode_json_pointer_segments(rest)?;
        if segments.is_empty() {
            return Err(AuditConfigError::InvalidTargetName {
                name: field_name.to_string(),
                reason: "JSON pointer must contain at least one segment".to_string(),
            });
        }
        let mut cursor = root;
        for seg in &segments[..segments.len() - 1] {
            let obj = cursor.as_object_mut().ok_or_else(|| {
                AuditConfigError::InvalidBody(
                    "intermediate JSON pointer target is not an object".to_string(),
                )
            })?;
            cursor = obj
                .entry(seg.clone())
                .or_insert_with(|| Value::Object(Map::new()));
            if !cursor.is_object() {
                *cursor = Value::Object(Map::new());
            }
        }
        let obj = cursor.as_object_mut().ok_or_else(|| {
            AuditConfigError::InvalidBody("JSON pointer parent is not an object".to_string())
        })?;
        if let Some(last) = segments.last() {
            obj.insert(last.clone(), value);
        }
        return Ok(());
    }

    let obj = root.as_object_mut().ok_or_else(|| {
        AuditConfigError::InvalidBody("JSON body root must be an object".to_string())
    })?;
    obj.insert(field_name.to_string(), value);
    Ok(())
}

fn remove_json_field(obj: &mut Map<String, Value>, field_name: &str) {
    if let Some(rest) = field_name.strip_prefix('/') {
        let Ok(segments) = decode_json_pointer_segments(rest) else {
            return;
        };
        if segments.is_empty() {
            return;
        }
        let mut cur_map = obj;
        for seg in &segments[..segments.len() - 1] {
            let Some(Value::Object(next)) = cur_map.get_mut(seg) else {
                return;
            };
            cur_map = next;
        }
        if let Some(last) = segments.last() {
            cur_map.remove(last);
        }
    } else {
        obj.remove(field_name);
    }
}

fn decode_json_pointer_segments(rest: &str) -> Result<Vec<String>, AuditConfigError> {
    let mut segments = Vec::new();
    for raw in rest.split('/') {
        if segments.len() >= MAX_JSON_POINTER_DEPTH {
            return Err(AuditConfigError::InvalidTargetName {
                name: format!("/{rest}"),
                reason: format!("JSON pointer exceeds max depth {MAX_JSON_POINTER_DEPTH}"),
            });
        }
        let unescaped = raw.replace("~1", "/").replace("~0", "~");
        segments.push(unescaped);
    }
    Ok(segments)
}

// ============================================================================
// 4. Issue Noise Reducer
// ============================================================================

/// Decision emitted by [`IssueNoiseReducer::record_alert`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum NoiseDecision {
    Emit,
    Suppress { suppressed_total: u64 },
}

/// Deterministic per-`(origin, rule_id)` suppression summary emitted by
/// [`IssueNoiseReducer::suppressed_summary`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuppressedRuleSummary {
    pub origin: String,
    pub rule_id: String,
    pub emitted_count: usize,
    pub suppressed_count: u64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct NoiseBucket {
    emitted: usize,
    suppressed: u64,
}

/// Bounded alert deduplicator and noise capper keyed by normalized `(origin, rule_id)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssueNoiseReducer {
    max_per_rule_per_origin: usize,
    enabled: bool,
    buckets: BTreeMap<(String, String), NoiseBucket>,
    total_suppressed: u64,
}

impl IssueNoiseReducer {
    /// Create an enabled noise reducer emitting at most `max_per_rule_per_origin` alerts per
    /// `(origin, rule_id)` pair.
    #[must_use]
    pub fn new(max_per_rule_per_origin: usize) -> Self {
        Self {
            max_per_rule_per_origin,
            enabled: true,
            buckets: BTreeMap::new(),
            total_suppressed: 0,
        }
    }

    /// Create a noise reducer from [`AuditExecutionConfig`].
    #[must_use]
    pub fn from_config(config: &AuditExecutionConfig) -> Self {
        let clamped = config.clamped();
        Self {
            max_per_rule_per_origin: clamped.max_alerts_per_rule_per_origin,
            enabled: clamped.noise_reduction_enabled,
            buckets: BTreeMap::new(),
            total_suppressed: 0,
        }
    }

    /// Toggle whether suppression is active. When disabled, every alert returns
    /// [`NoiseDecision::Emit`].
    #[must_use]
    pub const fn with_enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }

    /// Record an alert for `(origin, rule_id)` and decide whether to emit or suppress it.
    pub fn record_alert(&mut self, origin: &str, rule_id: &str) -> NoiseDecision {
        if !self.enabled {
            return NoiseDecision::Emit;
        }

        let key = (
            normalize_origin_key(origin),
            rule_id.trim().to_ascii_lowercase(),
        );

        if let Some(bucket) = self.buckets.get_mut(&key) {
            if bucket.emitted < self.max_per_rule_per_origin {
                bucket.emitted = bucket.emitted.saturating_add(1);
                return NoiseDecision::Emit;
            }
            bucket.suppressed = bucket.suppressed.saturating_add(1);
            self.total_suppressed = self.total_suppressed.saturating_add(1);
            return NoiseDecision::Suppress {
                suppressed_total: bucket.suppressed,
            };
        }

        if self.buckets.len() < MAX_NOISE_BUCKETS {
            if self.max_per_rule_per_origin == 0 {
                self.buckets.insert(
                    key,
                    NoiseBucket {
                        emitted: 0,
                        suppressed: 1,
                    },
                );
                self.total_suppressed = self.total_suppressed.saturating_add(1);
                return NoiseDecision::Suppress {
                    suppressed_total: 1,
                };
            }
            self.buckets.insert(
                key,
                NoiseBucket {
                    emitted: 1,
                    suppressed: 0,
                },
            );
            return NoiseDecision::Emit;
        }

        if self.max_per_rule_per_origin == 0 {
            self.total_suppressed = self.total_suppressed.saturating_add(1);
            return NoiseDecision::Suppress {
                suppressed_total: 1,
            };
        }
        NoiseDecision::Emit
    }

    /// Return deterministic summaries for every `(origin, rule_id)` bucket that suppressed at least
    /// one alert.
    #[must_use]
    pub fn suppressed_summary(&self) -> Vec<SuppressedRuleSummary> {
        self.buckets
            .iter()
            .filter(|(_, bucket)| bucket.suppressed > 0)
            .map(|((origin, rule_id), bucket)| SuppressedRuleSummary {
                origin: origin.clone(),
                rule_id: rule_id.clone(),
                emitted_count: bucket.emitted,
                suppressed_count: bucket.suppressed,
            })
            .collect()
    }

    /// Total suppressed alerts across all tracked `(origin, rule_id)` buckets.
    #[must_use]
    pub const fn total_suppressed(&self) -> u64 {
        self.total_suppressed
    }

    /// Number of unique `(origin, rule_id)` buckets currently tracked (always `<= MAX_NOISE_BUCKETS`).
    #[must_use]
    pub fn bucket_count(&self) -> usize {
        self.buckets.len()
    }
}

// ============================================================================
// 5. Live Session Auth-Macro 401/403 Auto-Refresh State Machine (#56)
// ============================================================================

/// Strategy for extracting refreshed authentication material from an auth-macro HTTP response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TokenExtractor {
    /// Rely solely on automatic `Set-Cookie` ingestion into [`SessionJarStore`].
    SetCookieOnly,
    /// Extract a string token via RFC 6901 JSON Pointer (e.g. `"/access_token"`) and inject it
    /// into `header_name` with `value_prefix` (e.g. `"Authorization"` / `"Bearer "`).
    JsonPointer {
        pointer: String,
        header_name: String,
        value_prefix: String,
    },
    /// Extract a token between literal `prefix` and `suffix` delimiters via linear search
    /// (zero regex / ReDoS-free) and inject it into `header_name` with `value_prefix`.
    PrefixSuffix {
        prefix: String,
        suffix: String,
        header_name: String,
        value_prefix: String,
    },
}

impl TokenExtractor {
    /// Extract an optional `(header_name, full_header_value)` pair from a bounded response body,
    /// validating RFC 9110 header name rules and rejecting CR/LF/NUL or hop-by-hop headers.
    pub fn extract(&self, body: &[u8]) -> Result<Option<(String, String)>, AuditConfigError> {
        match self {
            Self::SetCookieOnly => Ok(None),
            Self::JsonPointer {
                pointer,
                header_name,
                value_prefix,
            } => {
                validate_custom_header_name(header_name)?;
                validate_header_value(header_name, value_prefix)?;
                if !pointer.is_empty() && !pointer.starts_with('/') {
                    return Err(AuditConfigError::TokenExtractionFailed(format!(
                        "RFC 6901 JSON pointer must start with '/': '{pointer}'"
                    )));
                }
                let parsed: Value = serde_json::from_slice(body).map_err(|e| {
                    AuditConfigError::TokenExtractionFailed(format!(
                        "response body is not valid JSON: {e}"
                    ))
                })?;
                let target = parsed.pointer(pointer).ok_or_else(|| {
                    AuditConfigError::TokenExtractionFailed(format!(
                        "JSON pointer '{pointer}' did not match any value"
                    ))
                })?;
                let token = target.as_str().ok_or_else(|| {
                    AuditConfigError::TokenExtractionFailed(format!(
                        "JSON pointer '{pointer}' did not resolve to a string token"
                    ))
                })?;
                validate_extracted_token(token)?;
                let full_value = format!("{value_prefix}{token}");
                validate_header_value(header_name, &full_value)?;
                Ok(Some((header_name.clone(), full_value)))
            }
            Self::PrefixSuffix {
                prefix,
                suffix,
                header_name,
                value_prefix,
            } => {
                validate_custom_header_name(header_name)?;
                validate_header_value(header_name, value_prefix)?;
                if prefix.is_empty() || suffix.is_empty() {
                    return Err(AuditConfigError::TokenExtractionFailed(
                        "prefix and suffix must both be non-empty".to_string(),
                    ));
                }
                let text = String::from_utf8_lossy(body);
                let after_prefix = text
                    .find(prefix.as_str())
                    .map(|idx| idx + prefix.len())
                    .ok_or_else(|| {
                        AuditConfigError::TokenExtractionFailed(
                            "prefix delimiter not found in response body".to_string(),
                        )
                    })?;
                let remainder = &text[after_prefix..];
                let end_offset = remainder.find(suffix.as_str()).ok_or_else(|| {
                    AuditConfigError::TokenExtractionFailed(
                        "suffix delimiter not found after prefix in response body".to_string(),
                    )
                })?;
                let token = remainder[..end_offset].trim();
                validate_extracted_token(token)?;
                let full_value = format!("{value_prefix}{token}");
                validate_header_value(header_name, &full_value)?;
                Ok(Some((header_name.clone(), full_value)))
            }
        }
    }
}

fn validate_extracted_token(token: &str) -> Result<(), AuditConfigError> {
    if token.is_empty() {
        return Err(AuditConfigError::TokenExtractionFailed(
            "extracted token is empty".to_string(),
        ));
    }
    if token.len() > MAX_EXTRACTED_TOKEN_LEN {
        return Err(AuditConfigError::TokenExtractionFailed(format!(
            "extracted token exceeds max length ({} > {MAX_EXTRACTED_TOKEN_LEN})",
            token.len()
        )));
    }
    if contains_crlf_or_nul(token) {
        return Err(AuditConfigError::ForbiddenControlChars);
    }
    Ok(())
}

/// Single HTTP step inside a multi-step authentication refresh macro.
///
/// Header values and raw request body bytes are masked in [`fmt::Debug`] output to prevent
/// accidental credential leakage in logs.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthMacroStep {
    pub method: String,
    pub url: String,
    #[serde(default)]
    pub headers: Vec<(String, String)>,
    #[serde(default)]
    pub body: Vec<u8>,
    pub extractor: TokenExtractor,
}

impl fmt::Debug for AuthMacroStep {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let header_names: Vec<&str> = self.headers.iter().map(|(k, _)| k.as_str()).collect();
        f.debug_struct("AuthMacroStep")
            .field("method", &self.method)
            .field("url", &self.url)
            .field("header_names", &header_names)
            .field("body_len", &self.body.len())
            .field("extractor", &self.extractor)
            .finish()
    }
}

/// Refreshed authentication headers and cookie ingestion counts produced by
/// [`AuthMacroRefreshEngine::run_macro`].
///
/// Header values are strictly masked as `"[REDACTED]"` in [`fmt::Debug`] output.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct RefreshedAuthMaterial {
    pub auth_headers: BTreeMap<String, String>,
    pub cookies_ingested: usize,
    pub steps_executed: usize,
}

impl fmt::Debug for RefreshedAuthMaterial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let masked_headers: BTreeMap<&str, &str> = self
            .auth_headers
            .keys()
            .map(|k| (k.as_str(), "[REDACTED]"))
            .collect();
        f.debug_struct("RefreshedAuthMaterial")
            .field("auth_headers", &masked_headers)
            .field("cookies_ingested", &self.cookies_ingested)
            .field("steps_executed", &self.steps_executed)
            .finish()
    }
}

/// Response returned by [`AuthMacroRefreshEngine::execute_with_auth_refresh`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthRefreshedResponse {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
    pub refreshed: bool,
    pub refresh_attempts: usize,
}

/// Map an HTTP method to [`ActionRisk`] (`GET`, `HEAD`, `OPTIONS` -> `Passive`, all others ->
/// `Active`), matching `ScopePolicy::passive_only_lock` semantics.
#[must_use]
pub fn action_risk_for_method(method: &str) -> ActionRisk {
    match method.trim().to_ascii_uppercase().as_str() {
        "GET" | "HEAD" | "OPTIONS" => ActionRisk::Passive,
        _ => ActionRisk::Active,
    }
}

/// Live session auth-macro executor and `401`/`403` single-retry auto-refresh state machine.
#[derive(Debug, Clone)]
pub struct AuthMacroRefreshEngine {
    resolver: PinnedResolver,
}

impl AuthMacroRefreshEngine {
    /// Create a new engine backed by the system [`PinnedResolver`].
    pub fn new() -> Result<Self, AuditConfigError> {
        let resolver = PinnedResolver::from_system()
            .map_err(|e| AuditConfigError::ResolverInit(e.to_string()))?;
        Ok(Self { resolver })
    }

    /// Create an engine using an explicit [`PinnedResolver`].
    #[must_use]
    pub const fn with_resolver(resolver: PinnedResolver) -> Self {
        Self { resolver }
    }

    /// Execute a bounded sequence (`1..=MAX_AUTH_MACRO_STEPS`) of scope-gated, DNS-pinned HTTP
    /// auth macro steps, ingesting `Set-Cookie` headers into `jar` and extracting configured auth
    /// headers.
    pub async fn run_macro(
        &self,
        steps: &[AuthMacroStep],
        jar: &SessionJarStore,
        scope: &ScopePolicy,
        timeout_ms: u64,
    ) -> Result<RefreshedAuthMaterial, AuditConfigError> {
        if steps.is_empty() {
            return Err(AuditConfigError::EmptyAuthMacro);
        }
        if steps.len() > MAX_AUTH_MACRO_STEPS {
            return Err(AuditConfigError::TooManyMacroSteps {
                count: steps.len(),
                max: MAX_AUTH_MACRO_STEPS,
            });
        }

        let bounded_timeout = Duration::from_millis(
            timeout_ms.clamp(MIN_AUTH_MACRO_TIMEOUT_MS, MAX_AUTH_MACRO_TIMEOUT_MS),
        );

        let mut extracted_headers: BTreeMap<String, String> = BTreeMap::new();
        let mut cookies_ingested = 0usize;
        let mut steps_executed = 0usize;

        for step in steps {
            let mut step_headers = BTreeMap::new();
            for (k, v) in &extracted_headers {
                step_headers.insert(k.clone(), v.clone());
            }
            for (k, v) in &step.headers {
                validate_custom_header_name(k)?;
                validate_header_value(k, v)?;
                set_header_ci(&mut step_headers, k, v);
            }
            jar.inject_cookie_header(&step.url, &mut step_headers);

            let resp = self
                .send_scoped_pinned_request(
                    &step.method,
                    &step.url,
                    &step_headers,
                    &step.body,
                    scope,
                    bounded_timeout,
                )
                .await?;

            if let Ok(parsed) = Url::parse(&step.url)
                && let Some(host) = parsed.host_str()
            {
                let added = jar.ingest_set_cookie_headers(host, &resp.headers, now_ms());
                cookies_ingested = cookies_ingested.saturating_add(added);
            }

            if let Some((hdr_name, hdr_value)) = step.extractor.extract(&resp.body)? {
                set_header_ci(&mut extracted_headers, &hdr_name, &hdr_value);
            }

            steps_executed = steps_executed.saturating_add(1);
        }

        Ok(RefreshedAuthMaterial {
            auth_headers: extracted_headers,
            cookies_ingested,
            steps_executed,
        })
    }

    /// Execute `req` with scoped cookies from `jar`, `ScopePolicy`, and `PinnedResolver`.
    ///
    /// If the target responds with `401 Unauthorized` or `403 Forbidden` and `macro_steps` is
    /// non-empty, executes [`Self::run_macro`] **at most once** (`MAX_REFRESH_RETRIES == 1`),
    /// injects refreshed cookies and extracted auth headers, and retries `req` once.
    pub async fn execute_with_auth_refresh(
        &self,
        req: &RelocatableRequest,
        macro_steps: &[AuthMacroStep],
        jar: &SessionJarStore,
        scope: &ScopePolicy,
        timeout_ms: u64,
    ) -> Result<AuthRefreshedResponse, AuditConfigError> {
        let bounded_timeout = Duration::from_millis(
            timeout_ms.clamp(MIN_AUTH_MACRO_TIMEOUT_MS, MAX_AUTH_MACRO_TIMEOUT_MS),
        );

        let mut initial_headers = validate_request_headers(&req.headers)?;
        jar.inject_cookie_header(&req.url, &mut initial_headers);

        let initial_resp = self
            .send_scoped_pinned_request(
                &req.method,
                &req.url,
                &initial_headers,
                &req.body,
                scope,
                bounded_timeout,
            )
            .await?;

        if let Ok(parsed) = Url::parse(&req.url)
            && let Some(host) = parsed.host_str()
        {
            let _ = jar.ingest_set_cookie_headers(host, &initial_resp.headers, now_ms());
        }

        if !matches!(initial_resp.status, 401 | 403) || macro_steps.is_empty() {
            return Ok(AuthRefreshedResponse {
                status: initial_resp.status,
                headers: initial_resp.headers,
                body: initial_resp.body,
                refreshed: false,
                refresh_attempts: 0,
            });
        }

        // At most MAX_REFRESH_RETRIES (1) macro refresh + retry cycle.
        let mut last_resp = initial_resp;
        let mut refresh_attempts = 0usize;

        while refresh_attempts < MAX_REFRESH_RETRIES {
            let material = self.run_macro(macro_steps, jar, scope, timeout_ms).await?;
            refresh_attempts = refresh_attempts.saturating_add(1);

            let mut retry_headers = validate_request_headers(&req.headers)?;
            for (hdr_name, hdr_value) in &material.auth_headers {
                set_header_ci(&mut retry_headers, hdr_name, hdr_value);
            }
            inject_refreshed_jar_cookies(jar, &req.url, &mut retry_headers);

            let retry_resp = self
                .send_scoped_pinned_request(
                    &req.method,
                    &req.url,
                    &retry_headers,
                    &req.body,
                    scope,
                    bounded_timeout,
                )
                .await?;

            if let Ok(parsed) = Url::parse(&req.url)
                && let Some(host) = parsed.host_str()
            {
                let _ = jar.ingest_set_cookie_headers(host, &retry_resp.headers, now_ms());
            }

            last_resp = retry_resp;
            if !matches!(last_resp.status, 401 | 403) {
                break;
            }
        }

        Ok(AuthRefreshedResponse {
            status: last_resp.status,
            headers: last_resp.headers,
            body: last_resp.body,
            refreshed: refresh_attempts > 0,
            refresh_attempts,
        })
    }

    async fn send_scoped_pinned_request(
        &self,
        raw_method: &str,
        raw_url: &str,
        headers: &BTreeMap<String, String>,
        body: &[u8],
        scope: &ScopePolicy,
        timeout: Duration,
    ) -> Result<RawHttpResponse, AuditConfigError> {
        let method_trimmed = raw_method.trim();
        if method_trimmed.is_empty() || method_trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f) {
            return Err(AuditConfigError::InvalidMethod(raw_method.to_string()));
        }
        let method = Method::from_bytes(method_trimmed.as_bytes())
            .map_err(|_| AuditConfigError::InvalidMethod(raw_method.to_string()))?;

        let parsed = Url::parse(raw_url).map_err(|e| AuditConfigError::InvalidUrl {
            url: raw_url.to_string(),
            reason: e.to_string(),
        })?;
        if !matches!(parsed.scheme(), "http" | "https") {
            return Err(AuditConfigError::InvalidUrl {
                url: raw_url.to_string(),
                reason: format!("unsupported URL scheme '{}'", parsed.scheme()),
            });
        }
        let host = parsed
            .host_str()
            .ok_or_else(|| AuditConfigError::InvalidUrl {
                url: raw_url.to_string(),
                reason: "URL missing host".to_string(),
            })?
            .to_string();
        let port = parsed
            .port_or_known_default()
            .ok_or_else(|| AuditConfigError::InvalidUrl {
                url: raw_url.to_string(),
                reason: "URL missing port".to_string(),
            })?;

        let risk = action_risk_for_method(method.as_str());
        match scope.evaluate_url(raw_url, risk) {
            PolicyDecision::Allow => {}
            PolicyDecision::Deny { reason } | PolicyDecision::RequireApproval { reason } => {
                return Err(AuditConfigError::ScopeDenied {
                    url: raw_url.to_string(),
                    reason,
                });
            }
        }

        let pinned_addrs = self
            .resolver
            .resolve_and_pin(scope, &host, port, risk)
            .await
            .map_err(|err| match err {
                DnsPinError::ScopeDenied { reason, .. } => AuditConfigError::ScopeDenied {
                    url: raw_url.to_string(),
                    reason,
                },
                DnsPinError::ForbiddenIp { host, ip } => AuditConfigError::DnsPinFailed {
                    host,
                    reason: format!("resolved IP {ip} is forbidden by SSRF/egress policy"),
                },
                other => AuditConfigError::DnsPinFailed {
                    host: host.clone(),
                    reason: other.to_string(),
                },
            })?;

        let resolve_host = host.trim_matches(['[', ']']);
        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(timeout)
            .resolve_to_addrs(resolve_host, &pinned_addrs)
            .build()
            .map_err(|e| AuditConfigError::Transport {
                url: raw_url.to_string(),
                reason: e.to_string(),
            })?;

        let mut builder = client.request(method, raw_url);
        for (k, v) in headers {
            builder = builder.header(k.as_str(), v.as_str());
        }
        if !body.is_empty() {
            builder = builder.body(body.to_vec());
        }

        let deadline = tokio::time::Instant::now() + timeout;
        let mut resp = match tokio::time::timeout_at(deadline, builder.send()).await {
            Ok(Ok(r)) => r,
            Ok(Err(err)) if err.is_timeout() => {
                return Err(AuditConfigError::Timeout {
                    url: raw_url.to_string(),
                });
            }
            Err(_) => {
                return Err(AuditConfigError::Timeout {
                    url: raw_url.to_string(),
                });
            }
            Ok(Err(err)) => {
                return Err(AuditConfigError::Transport {
                    url: raw_url.to_string(),
                    reason: err.to_string(),
                });
            }
        };

        let status = resp.status().as_u16();
        let mut resp_headers = BTreeMap::new();
        for (name, val) in resp.headers() {
            if let Ok(val_str) = val.to_str() {
                let key = name.as_str().to_string();
                resp_headers
                    .entry(key)
                    .and_modify(|existing: &mut String| {
                        existing.push('\n');
                        existing.push_str(val_str);
                    })
                    .or_insert_with(|| val_str.to_string());
            }
        }

        let mut resp_body = Vec::new();
        loop {
            match tokio::time::timeout_at(deadline, resp.chunk()).await {
                Ok(Ok(Some(chunk))) => {
                    let remaining = MAX_AUTH_MACRO_RESPONSE_BYTES.saturating_sub(resp_body.len());
                    if remaining == 0 {
                        break;
                    }
                    if chunk.len() > remaining {
                        resp_body.extend_from_slice(&chunk[..remaining]);
                        break;
                    }
                    resp_body.extend_from_slice(&chunk);
                }
                Ok(Ok(None)) => break,
                Ok(Err(err)) if err.is_timeout() => {
                    return Err(AuditConfigError::Timeout {
                        url: raw_url.to_string(),
                    });
                }
                Err(_) => {
                    return Err(AuditConfigError::Timeout {
                        url: raw_url.to_string(),
                    });
                }
                Ok(Err(err)) => {
                    return Err(AuditConfigError::Transport {
                        url: raw_url.to_string(),
                        reason: err.to_string(),
                    });
                }
            }
        }

        Ok(RawHttpResponse {
            status,
            headers: resp_headers,
            body: resp_body,
        })
    }
}

struct RawHttpResponse {
    status: u16,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

// ============================================================================
// Internal Helpers
// ============================================================================

fn validate_request_headers(
    headers: &BTreeMap<String, String>,
) -> Result<BTreeMap<String, String>, AuditConfigError> {
    let mut validated = BTreeMap::new();
    for (k, v) in headers {
        validate_custom_header_name(k)?;
        validate_header_value(k, v)?;
        set_header_ci(&mut validated, k, v);
    }
    Ok(validated)
}

/// Inject fresh jar cookies on a retry request, giving refreshed jar cookies precedence over
/// stale cookies of the same name while retaining any unrelated explicit cookies.
fn inject_refreshed_jar_cookies(
    jar: &SessionJarStore,
    target_url: &str,
    headers: &mut BTreeMap<String, String>,
) {
    let Some(jar_header) = jar.cookie_header_for_url(target_url) else {
        return;
    };
    let existing_key = headers
        .keys()
        .find(|k| k.eq_ignore_ascii_case("cookie"))
        .cloned();
    let merged = match existing_key {
        Some(ref key) => {
            let existing_val = headers.get(key).cloned().unwrap_or_default();
            merge_cookies_with_jar_precedence(&jar_header, &existing_val)
        }
        None => jar_header,
    };
    if let Some(key) = existing_key {
        headers.insert(key, merged);
    } else {
        headers.insert("Cookie".to_string(), merged);
    }
}

fn merge_cookies_with_jar_precedence(jar: &str, existing: &str) -> String {
    let mut parts = Vec::new();
    let mut seen_names = BTreeSet::new();

    for raw in jar.split(';') {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let name = trimmed.split_once('=').map_or(trimmed, |(n, _)| n.trim());
        if seen_names.insert(name.to_string()) {
            parts.push(trimmed.to_string());
        }
    }

    for raw in existing.split(';') {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let name = trimmed.split_once('=').map_or(trimmed, |(n, _)| n.trim());
        if seen_names.insert(name.to_string()) {
            parts.push(trimmed.to_string());
        }
    }

    parts.join("; ")
}

fn contains_crlf_or_nul(s: &str) -> bool {
    s.bytes().any(|b| matches!(b, b'\r' | b'\n' | 0))
}

fn is_rfc9110_tchar(b: u8) -> bool {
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
}

fn normalize_origin_key(origin: &str) -> String {
    origin.trim().trim_end_matches('/').to_ascii_lowercase()
}

fn remove_header_ci(headers: &mut BTreeMap<String, String>, name: &str) {
    let matching: Vec<String> = headers
        .keys()
        .filter(|k| k.eq_ignore_ascii_case(name))
        .cloned()
        .collect();
    for k in matching {
        headers.remove(&k);
    }
}

fn set_header_ci(headers: &mut BTreeMap<String, String>, name: &str, value: &str) {
    remove_header_ci(headers, name);
    headers.insert(name.to_string(), value.to_string());
}

fn sync_content_length_if_present(headers: &mut BTreeMap<String, String>, len: usize) {
    let existing = headers
        .keys()
        .find(|k| k.eq_ignore_ascii_case("content-length"))
        .cloned();
    if let Some(key) = existing {
        headers.insert(key, len.to_string());
    }
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}

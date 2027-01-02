//! Open-Suite-inspired Audit Strategy, Frequent Insertion Point Limiter and Safe Payload
//! Relocation (`OT-SCAN-AUDIT-*` / `OT-SCAN-POINTS-*`), and the token extractors login steps use.
//!
//! All state trackers enforce hard memory bounds (`CWE-400`), and all payload and header
//! mutations enforce strict RFC 9110 header-name validation plus CR/LF/NUL and
//! hop-by-hop/framing header rejection.

use std::collections::BTreeMap;

use domain::HeaderList;
use hyper::header::{HeaderName, HeaderValue};
use policy::ActionRisk;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use thiserror::Error;
use url::Url;

use crate::active::{InsertionKind, InsertionPoint};
use crate::scan_report::UntestedReason;
use crate::session_rules::build_regex;
use domain::fold_path_template;

/// Maximum inputs [`FrequentInsertionPointTracker`] counts; an input past it is always tested.
pub const MAX_TRACKED_KEYS: usize = 8_192;

/// Most steps one login may have.
pub const MAX_AUTH_MACRO_STEPS: usize = 8;

/// Hard upper bound for `max_insertion_points_per_request` in [`AuditExecutionConfig`].
pub const MAX_AUDIT_INSERTION_POINTS_PER_REQUEST: usize = 512;

/// Hard upper bound for `max_payloads_per_point` in [`AuditExecutionConfig`].
pub const MAX_AUDIT_PAYLOADS_PER_POINT: usize = 256;

/// Hard upper bound for `max_consecutive_timeouts_per_host` in [`AuditExecutionConfig`].
pub const MAX_AUDIT_CONSECUTIVE_TIMEOUTS_PER_HOST: usize = 10;

/// Hard upper bound for `max_frequent_param_occurrences` in [`AuditExecutionConfig`].
pub const MAX_AUDIT_FREQUENT_PARAM_OCCURRENCES: usize = 128;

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

/// Errors returned by payload relocation, header validation and token extraction.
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
    #[error("invalid request body for relocation: {0}")]
    InvalidBody(String),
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

/// Bounded execution parameters governing active audit insertion points, payloads,
/// timeouts and frequent-point capping.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditExecutionConfig {
    pub strategy: AuditStrategy,
    pub max_insertion_points_per_request: usize,
    pub max_payloads_per_point: usize,
    pub max_consecutive_timeouts_per_host: usize,
    pub max_frequent_param_occurrences: usize,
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
            },
            AuditStrategy::Balanced => Self {
                strategy,
                max_insertion_points_per_request: 96,
                max_payloads_per_point: 24,
                max_consecutive_timeouts_per_host: 3,
                max_frequent_param_occurrences: 5,
            },
            AuditStrategy::Thorough => Self {
                strategy,
                max_insertion_points_per_request: 256,
                max_payloads_per_point: 64,
                max_consecutive_timeouts_per_host: 5,
                max_frequent_param_occurrences: 12,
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

/// Where a request goes, as the tracker counts it: `/orders/1` and `/orders/2` are one route.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditRoute {
    origin: String,
    method: String,
    path: String,
}

impl AuditRoute {
    #[must_use]
    pub fn new(method: &str, url: &Url) -> Self {
        Self {
            origin: url.origin().ascii_serialization(),
            method: method.to_ascii_uppercase(),
            path: fold_path_template(url.path()).template,
        }
    }
}

/// Decides which inputs a scan leaves out because it tested them often enough already, or
/// because they are rarely worth testing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrequentInsertionPointTracker {
    max_occurrences: usize,
    counts: BTreeMap<String, usize>,
}

impl FrequentInsertionPointTracker {
    /// Each input is tested at most `max_occurrences` times.
    #[must_use]
    pub const fn new(max_occurrences: usize) -> Self {
        Self {
            max_occurrences,
            counts: BTreeMap::new(),
        }
    }

    /// Why `point` is left out this time; `None` when it is to be tested, which counts it. A
    /// header or cookie is on every request, so it is one input per origin; any other point is
    /// one per route.
    pub fn skip(&mut self, route: &AuditRoute, point: &InsertionPoint) -> Option<UntestedReason> {
        // A JSON point is named by its pointer.
        let name = match point.kind {
            InsertionKind::Json => point.name.rsplit('/').next().unwrap_or(&point.name),
            _ => &point.name,
        };
        if COMMON_FREQUENT_PARAMS
            .iter()
            .any(|common| common.eq_ignore_ascii_case(name.trim()))
        {
            return Some(UntestedReason::RarelyUseful);
        }
        let key = Self::key(route, point);
        if let Some(seen) = self.counts.get_mut(&key) {
            if *seen >= self.max_occurrences {
                return Some(UntestedReason::Repeated);
            }
            *seen += 1;
        } else if self.counts.len() < MAX_TRACKED_KEYS {
            self.counts.insert(key, 1);
        }
        None
    }

    /// Take back the count of a point that was not tested in the end, so that a target that did
    /// not answer costs the next request nothing.
    pub fn not_tested(&mut self, route: &AuditRoute, point: &InsertionPoint) {
        if let Some(seen) = self.counts.get_mut(&Self::key(route, point)) {
            *seen = seen.saturating_sub(1);
        }
    }

    fn key(route: &AuditRoute, point: &InsertionPoint) -> String {
        let AuditRoute {
            origin,
            method,
            path,
        } = route;
        match point.kind {
            InsertionKind::Header | InsertionKind::Cookie => format!(
                "{origin}\n{:?}\n{}",
                point.kind,
                point.name.to_ascii_lowercase()
            ),
            InsertionKind::Query
            | InsertionKind::Form
            | InsertionKind::Json
            | InsertionKind::Xml
            | InsertionKind::PathSegment
            | InsertionKind::Multipart => {
                format!(
                    "{origin}\n{method}\n{path}\n{:?}\n{}",
                    point.kind, point.name
                )
            }
        }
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

/// A place a scan also tries each parameter in, besides the one the request carries it in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "name", rename_all = "snake_case")]
pub enum RelocationPlace {
    Query,
    Form,
    Json,
    /// A custom header of this name.
    Header(String),
}

impl RelocationPlace {
    /// The rule that moves the parameter at `point` here, under the same name. `None` when
    /// `point` is no query, form or JSON parameter, or is here already.
    #[must_use]
    pub fn rule(&self, point: &InsertionPoint) -> Option<PayloadRelocationRule> {
        let (source, name) = match point.kind {
            InsertionKind::Query => (
                PayloadRelocationTarget::QueryParam(point.name.clone()),
                point.name.clone(),
            ),
            InsertionKind::Form => (
                PayloadRelocationTarget::FormField(point.name.clone()),
                point.name.clone(),
            ),
            // A JSON point is named by its pointer; an array item goes by the array's name.
            InsertionKind::Json => (
                PayloadRelocationTarget::JsonField(point.name.clone()),
                point
                    .name
                    .rsplit('/')
                    .find(|segment| segment.parse::<usize>().is_err())
                    .unwrap_or_default()
                    .replace("~1", "/")
                    .replace("~0", "~"),
            ),
            InsertionKind::Xml
            | InsertionKind::Cookie
            | InsertionKind::Header
            | InsertionKind::PathSegment
            | InsertionKind::Multipart => return None,
        };
        let target = match self {
            Self::Query if point.kind != InsertionKind::Query => {
                PayloadRelocationTarget::QueryParam(name)
            }
            Self::Form if point.kind != InsertionKind::Form => {
                PayloadRelocationTarget::FormField(name)
            }
            Self::Json if point.kind != InsertionKind::Json => PayloadRelocationTarget::JsonField(
                format!("/{}", name.replace('~', "~0").replace('/', "~1")),
            ),
            Self::Header(header) => PayloadRelocationTarget::Header(header.clone()),
            Self::Query | Self::Form | Self::Json => return None,
        };
        Some(PayloadRelocationRule::relocate(source, target))
    }
}

/// Editable HTTP request envelope of [`apply_payload_relocation`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelocatableRequest {
    pub method: String,
    pub url: String,
    #[serde(default)]
    pub headers: HeaderList,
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
        || HeaderValue::from_bytes(value.as_bytes()).is_err()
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
            req.headers.remove(name);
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
// 4. Live Session Auth-Macro 401/403 Auto-Refresh State Machine (#56)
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
    /// Extract what `pattern` finds in the body (its first capture group, or the whole match when
    /// it has none). The `regex` crate runs in linear time and the compiled size is capped.
    Regex {
        pattern: String,
        header_name: String,
        value_prefix: String,
    },
    /// Extract the value of the response header `name`.
    Header {
        name: String,
        header_name: String,
        value_prefix: String,
    },
}

impl TokenExtractor {
    /// The request header the token goes in and what is written before it; `None` when the
    /// session is the answer's cookies alone.
    #[must_use]
    pub fn injects(&self) -> Option<(&str, &str)> {
        match self {
            Self::SetCookieOnly => None,
            Self::JsonPointer {
                header_name,
                value_prefix,
                ..
            }
            | Self::PrefixSuffix {
                header_name,
                value_prefix,
                ..
            }
            | Self::Regex {
                header_name,
                value_prefix,
                ..
            }
            | Self::Header {
                header_name,
                value_prefix,
                ..
            } => Some((header_name, value_prefix)),
        }
    }

    /// [`Self::injects`], to change.
    pub fn injects_mut(&mut self) -> Option<(&mut String, &mut String)> {
        match self {
            Self::SetCookieOnly => None,
            Self::JsonPointer {
                header_name,
                value_prefix,
                ..
            }
            | Self::PrefixSuffix {
                header_name,
                value_prefix,
                ..
            }
            | Self::Regex {
                header_name,
                value_prefix,
                ..
            }
            | Self::Header {
                header_name,
                value_prefix,
                ..
            } => Some((header_name, value_prefix)),
        }
    }

    /// Check that the extractor can run: the headers are well-formed and what it looks for is
    /// written so it can be found.
    pub fn validate(&self) -> Result<(), AuditConfigError> {
        let Some((header_name, value_prefix)) = self.injects() else {
            return Ok(());
        };
        validate_custom_header_name(header_name)?;
        validate_header_value(header_name, value_prefix)?;
        let wrong = |why: String| Err(AuditConfigError::TokenExtractionFailed(why));
        match self {
            Self::SetCookieOnly => Ok(()),
            Self::JsonPointer { pointer, .. }
                if !pointer.is_empty() && !pointer.starts_with('/') =>
            {
                wrong(format!(
                    "RFC 6901 JSON pointer must start with '/': '{pointer}'"
                ))
            }
            Self::PrefixSuffix { prefix, suffix, .. } if prefix.is_empty() || suffix.is_empty() => {
                wrong("prefix and suffix must both be non-empty".to_string())
            }
            Self::Regex { pattern, .. } if pattern.is_empty() => {
                wrong("the regex must not be empty".to_string())
            }
            Self::Regex { pattern, .. } => build_regex(pattern).map(|_| ()).or_else(wrong),
            Self::Header { name, .. } if HeaderName::from_bytes(name.as_bytes()).is_err() => {
                wrong(format!("'{name}' is not a response header name"))
            }
            Self::JsonPointer { .. } | Self::PrefixSuffix { .. } | Self::Header { .. } => Ok(()),
        }
    }

    /// Extract an optional `(header_name, full_header_value)` pair from a response's headers and
    /// bounded body, rejecting CR/LF/NUL and over-long tokens.
    pub fn extract(
        &self,
        headers: &HeaderList,
        body: &[u8],
    ) -> Result<Option<(String, String)>, AuditConfigError> {
        self.validate()?;
        let Some((header_name, value_prefix)) = self.injects() else {
            return Ok(None);
        };
        let missing = |why: String| AuditConfigError::TokenExtractionFailed(why);
        let parsed: Value;
        let text;
        let token = match self {
            Self::SetCookieOnly => return Ok(None),
            Self::JsonPointer { pointer, .. } => {
                parsed = serde_json::from_slice(body)
                    .map_err(|e| missing(format!("response body is not valid JSON: {e}")))?;
                let target = parsed.pointer(pointer).ok_or_else(|| {
                    missing(format!("JSON pointer '{pointer}' did not match any value"))
                })?;
                target.as_str().ok_or_else(|| {
                    missing(format!(
                        "JSON pointer '{pointer}' did not resolve to a string token"
                    ))
                })?
            }
            Self::PrefixSuffix { prefix, suffix, .. } => {
                text = String::from_utf8_lossy(body);
                let (_, rest) = text.split_once(prefix.as_str()).ok_or_else(|| {
                    missing("prefix delimiter not found in response body".to_string())
                })?;
                let (token, _) = rest.split_once(suffix.as_str()).ok_or_else(|| {
                    missing("suffix delimiter not found after prefix in response body".to_string())
                })?;
                token.trim()
            }
            Self::Regex { pattern, .. } => {
                text = String::from_utf8_lossy(body);
                let regex = build_regex(pattern).map_err(missing)?;
                let group = usize::from(regex.captures_len() > 1);
                regex
                    .captures(&text)
                    .and_then(|found| found.get(group))
                    .ok_or_else(|| {
                        missing("the regex did not match the response body".to_string())
                    })?
                    .as_str()
            }
            Self::Header { name, .. } => headers
                .get(name)
                .ok_or_else(|| missing(format!("the response has no '{name}' header")))?
                .trim(),
        };
        validate_extracted_token(token)?;
        let full_value = format!("{value_prefix}{token}");
        validate_header_value(header_name, &full_value)?;
        Ok(Some((header_name.to_string(), full_value)))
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

/// Map an HTTP method to [`ActionRisk`] (`GET`, `HEAD`, `OPTIONS` -> `Passive`, all others ->
/// `Active`), matching `ScopePolicy::passive_only_lock` semantics.
#[must_use]
pub fn action_risk_for_method(method: &str) -> ActionRisk {
    match method.trim().to_ascii_uppercase().as_str() {
        "GET" | "HEAD" | "OPTIONS" => ActionRisk::Passive,
        _ => ActionRisk::Active,
    }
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

fn set_header_ci(headers: &mut HeaderList, name: &str, value: &str) {
    headers.remove(name);
    headers.push(name, value);
}

fn sync_content_length_if_present(headers: &mut HeaderList, len: usize) {
    if headers.contains("content-length") {
        headers.set("content-length", len.to_string());
    }
}

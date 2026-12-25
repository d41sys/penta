//! Traffic-to-OpenAPI 3.1.0 & Safe Read-Only Action Synthesizer.
//!
//! Synthesizes deterministic, zero-leak OpenAPI 3.1.0 specifications and a strictly
//! read-only replay action catalog (`GET` / `HEAD` / `OPTIONS` only, with GraphQL
//! `mutation` rejection) directly from captured HTTP traffic exchanges or a Penta
//! [`WorkspaceStore`].
//!
//! Security and complexity invariants enforced fail-closed:
//! - Hard `O(N)` bounds: [`MAX_SYNTH_EXCHANGES`], [`MAX_PATH_TEMPLATES`],
//!   [`MAX_JSON_SCHEMA_DEPTH`], [`MAX_OBJECT_PROPS`], and [`MAX_BODY_BYTES`].
//! - Linear `O(N)` path parameter folding with zero backtracking regexes
//!   (UUIDs -> `{uuid}`, pure digits -> `{id}`, long opaque hex/base64 IDs -> `{token_id}`),
//!   then word-like names -> `{slug}` where the responses show they are values (`fold_slugs`).
//! - Schemas of different hosts, and of different GraphQL operations on one endpoint, are never
//!   merged: where they differ they are the titled branches of an `anyOf`.
//! - Structural-only JSON Schema inference (`type`, `properties`, `items`, `required`, and
//!   safe `format` hints `uuid` / `date-time` / `ipv4` only). Raw request/response values
//!   are never emitted into `example`, `examples`, `default`, `enum`, or `description`.
//! - Auth, session, cookie, CSRF, and secret headers are stripped before synthesis, and
//!   query parameter values are never stored or emitted.
//! - Final OpenAPI 3.1.0 JSON and read-only action catalog pass through
//!   [`domain::ExportRedactionGate`] and [`domain::assert_no_raw_pii_or_secrets`]
//!   and fail closed with [`TrafficSchemaError::UnredactedSensitiveData`] if any residual
//!   secret or PII pattern remains.
//! - Deterministic domain-separated BLAKE3 digests (`"penta:openapi-synth:v1"`).

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;

use domain::{
    BlobStore, ExportRedactionGate, ExportRedactor, HeaderList, PrivacyExportError, TrafficRecord,
    WorkspaceStore, assert_no_raw_pii_or_secrets,
};
use protect::SecretScanner;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use thiserror::Error;
use url::Url;

use crate::api_import::is_valid_graphql_name;
use crate::credential_names::is_credential_name;
use crate::encoding::{DEFAULT_MAX_DECODED_BYTES, decode_http_body};
use crate::graphql_doc::{graphql_operations, is_graphql_mutation_document};
use crate::next_data;

/// Maximum number of HTTP exchanges inspected in a single synthesis pass.
pub const MAX_SYNTH_EXCHANGES: usize = 5_000;

/// Maximum number of distinct folded path templates, counted per host, retained in one
/// OpenAPI document.
pub const MAX_PATH_TEMPLATES: usize = 512;

/// Maximum distinct GraphQL operations kept apart on one endpoint.
pub const MAX_GRAPHQL_OPERATIONS: usize = 64;

/// Distinct names in one path position, answered with the same shape, that make it a parameter.
const MIN_SLUG_VALUES: usize = 3;

/// Path positions looked at for slugs.
const MAX_SLUG_POSITIONS: usize = 16;

/// Groups of like records, the largest first, that another record in their place is held against.
const MAX_SLUG_GROUPS: usize = 8;

/// Maximum structural nesting depth for inferred JSON Schemas.
pub const MAX_JSON_SCHEMA_DEPTH: usize = 16;

/// Maximum number of properties tracked on a single inferred JSON object schema.
pub const MAX_OBJECT_PROPS: usize = 128;

/// Maximum request or response body byte length parsed for schema inference (`256 KiB`).
pub const MAX_BODY_BYTES: usize = 256 * 1024;

/// Maximum distinct query parameters tracked per operation.
pub const MAX_QUERY_PARAMS_PER_OP: usize = 64;

/// Maximum distinct non-sensitive header parameters tracked per operation.
pub const MAX_HEADERS_PER_OP: usize = 64;

/// Maximum distinct JSON nodes inspected within a single body payload.
pub const MAX_JSON_NODES_PER_BODY: usize = 4_096;

/// Maximum elements inspected per JSON array payload.
pub const MAX_ARRAY_SAMPLE_ITEMS: usize = 64;

/// In the schema of an HTML page: the schema of the data a Next.js page was rendered from.
pub(crate) const NEXT_DATA_KEY: &str = "x-next-data";

/// Maximum distinct origins recorded in the OpenAPI `servers` array.
pub const MAX_SERVERS: usize = 64;

/// Domain separator for deterministic BLAKE3 digests over synthesized OpenAPI artifacts.
pub const OPENAPI_SYNTH_DIGEST_DOMAIN: &str = "penta:openapi-synth:v1";

/// Schema version tag embedded in [`ReadOnlyActionCatalog`].
pub const READ_ONLY_CATALOG_SCHEMA_VERSION: &str = "penta.read_only_actions/v1";

/// Errors returned by the traffic-to-OpenAPI synthesizer.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum TrafficSchemaError {
    #[error("invalid traffic synthesis input: {0}")]
    InvalidInput(String),
    #[error("unredacted sensitive data detected in synthesized output ({category})")]
    UnredactedSensitiveData { category: String },
    #[error("workspace store error during traffic synthesis: {0}")]
    Store(String),
    #[error("serialization error during traffic synthesis: {0}")]
    Serialization(String),
}

/// Single captured HTTP request/response exchange fed into the OpenAPI synthesizer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapturedHttpSample {
    pub method: String,
    pub url: String,
    #[serde(default)]
    pub request_headers: Vec<(String, String)>,
    #[serde(default)]
    pub request_body: Vec<u8>,
    pub response_status: u16,
    #[serde(default)]
    pub response_headers: Vec<(String, String)>,
    #[serde(default)]
    pub response_body: Vec<u8>,
}

/// Parameter extracted while folding dynamic path segments.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FoldedPathParam {
    pub name: String,
    pub schema_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub format: Option<String>,
}

/// Result of linear `O(N)` path parameter folding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FoldedPath {
    pub template: String,
    pub params: Vec<FoldedPathParam>,
}

/// Structural parameter metadata included in [`ReadOnlyAction`] (never raw values).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionParamSpec {
    pub name: String,
    pub schema_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub format: Option<String>,
}

/// Single safe, strictly read-only replay action synthesized from observed traffic.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadOnlyAction {
    pub action_id: String,
    pub method: String,
    pub origin: String,
    pub path_template: String,
    pub path_params: Vec<ActionParamSpec>,
    pub query_params: Vec<ActionParamSpec>,
    pub safe_headers: Vec<String>,
    pub observed_statuses: Vec<u16>,
    pub observed_count: usize,
}

/// Catalog of strictly whitelisted read-only (`GET` / `HEAD` / `OPTIONS`) replay actions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadOnlyActionCatalog {
    pub schema_version: String,
    pub actions: Vec<ReadOnlyAction>,
    pub digest_blake3: String,
}

/// Bounded synthesis telemetry counters.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SynthesisStats {
    pub exchanges_inspected: usize,
    pub exchanges_truncated: usize,
    pub path_templates_synthesized: usize,
    pub path_templates_dropped_by_cap: usize,
    /// Distinct path names replaced by `{slug}`.
    #[serde(default)]
    pub path_slugs_folded: usize,
    pub operations_synthesized: usize,
    pub headers_stripped: usize,
    pub read_only_actions_emitted: usize,
    pub mutating_operations_excluded: usize,
    pub graphql_mutations_rejected: usize,
    /// Exchanges whose bodies were left out because their endpoint has too many operations.
    #[serde(default)]
    pub graphql_operations_dropped_by_cap: usize,
    pub bodies_skipped_oversize: usize,
}

/// Complete output of traffic-to-OpenAPI 3.1.0 synthesis.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SynthesizedApiBundle {
    pub openapi: Value,
    pub openapi_json: String,
    pub read_only_catalog: ReadOnlyActionCatalog,
    pub stats: SynthesisStats,
    pub digest_blake3: String,
}

/// Return `true` if `name` is an auth, session, cookie, CSRF, or secret HTTP header that
/// MUST be stripped before schema synthesis.
#[must_use]
pub fn is_sensitive_header_name(name: &str) -> bool {
    name.trim().is_empty() || is_credential_name(name)
}

pub(crate) fn is_standard_transport_header(lower: &str) -> bool {
    matches!(
        lower,
        "host"
            | "content-type"
            | "content-length"
            | "content-encoding"
            | "connection"
            | "keep-alive"
            | "transfer-encoding"
            | "te"
            | "trailer"
            | "upgrade"
            | "accept"
            | "accept-encoding"
            | "user-agent"
            | "origin"
            | "referer"
            | "date"
            | "server"
            | "etag"
            | "if-none-match"
            | "if-modified-since"
            | "last-modified"
            | "cache-control"
            | "pragma"
            | "expires"
            | "age"
            | "vary"
            | "via"
            | "forwarded"
            | "dnt"
            | "priority"
            | "upgrade-insecure-requests"
    ) || lower.starts_with("sec-fetch-")
        || lower.starts_with("sec-ch-")
        || lower.starts_with("x-forwarded-")
}

fn is_valid_http_header_token(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// Linear `O(N)` path parameter folding (zero backtracking regexes).
///
/// Folds:
/// - Standard 36-character UUIDs -> `{uuid}` (`string`, `format: "uuid"`)
/// - Pure ASCII digit segments -> `{id}` (`integer`)
/// - Long hex / base64-like opaque IDs (`>= 16` chars), JWTs, emails, and prefixed secrets
///   -> `{token_id}` (`string`)
///
/// Repeated placeholder names within a single path receive deterministic suffixes
/// (`{id}`, `{id_2}`, `{id_3}`, ...) so the resulting OpenAPI 3.1.0 path template is valid.
#[must_use]
pub fn fold_path_template(raw_path: &str) -> FoldedPath {
    render_path(&split_path(raw_path))
}

/// One path segment. Only `Literal` holds captured text.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Segment {
    Literal(String),
    Uuid,
    Id,
    Token,
    Slug,
}

impl Segment {
    fn classify(raw: &str) -> Self {
        if is_uuid(raw) {
            Self::Uuid
        } else if is_pure_digits(raw) {
            Self::Id
        } else if is_opaque_token_segment(raw) {
            Self::Token
        } else {
            Self::Literal(raw.to_string())
        }
    }

    fn literal(&self) -> Option<&str> {
        match self {
            Self::Literal(text) => Some(text),
            Self::Uuid | Self::Id | Self::Token | Self::Slug => None,
        }
    }
}

fn split_path(raw_path: &str) -> Vec<Segment> {
    raw_path
        .split('/')
        .filter(|segment| !segment.is_empty())
        .map(Segment::classify)
        .collect()
}

fn render_path(segments: &[Segment]) -> FoldedPath {
    let mut template = String::new();
    let mut params: Vec<FoldedPathParam> = Vec::new();
    let mut base_counts: BTreeMap<&'static str, usize> = BTreeMap::new();
    for segment in segments {
        template.push('/');
        let (base, schema_type, format) = match segment {
            Segment::Literal(text) => {
                template.push_str(text);
                continue;
            }
            Segment::Uuid => ("uuid", "string", Some("uuid")),
            Segment::Id => ("id", "integer", None),
            Segment::Token => ("token_id", "string", None),
            Segment::Slug => ("slug", "string", None),
        };
        let name = next_param_name(base, &mut base_counts);
        template.push('{');
        template.push_str(&name);
        template.push('}');
        params.push(FoldedPathParam {
            name,
            schema_type: schema_type.to_string(),
            format: format.map(str::to_string),
        });
    }
    if template.is_empty() {
        template.push('/');
    }
    FoldedPath { template, params }
}

fn next_param_name(base: &'static str, counts: &mut BTreeMap<&'static str, usize>) -> String {
    let entry = counts.entry(base).or_insert(0);
    *entry += 1;
    if *entry == 1 {
        base.to_string()
    } else {
        format!("{base}_{}", *entry)
    }
}

fn is_pure_digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

fn is_uuid(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 36 {
        return false;
    }
    for (idx, &ch) in b.iter().enumerate() {
        if matches!(idx, 8 | 13 | 18 | 23) {
            if ch != b'-' {
                return false;
            }
        } else if !ch.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

fn is_opaque_token_segment(seg: &str) -> bool {
    // Fold email-like segments so raw PII never lands in path templates.
    if is_email_like_segment(seg) {
        return true;
    }

    // Fold JWT-like 3-part dot-separated base64url segments.
    if is_jwt_like_segment(seg) {
        return true;
    }

    // Fold well-known prefixed API token / credential segments.
    if has_sensitive_token_prefix(seg) {
        return true;
    }

    let bytes = seg.as_bytes();
    if bytes.len() < 16 {
        return false;
    }

    // Pure hex >= 16 chars (with at least one digit, or >= 24 hex chars).
    let all_hex = bytes.iter().all(|b| b.is_ascii_hexdigit());
    let digit_count = bytes.iter().filter(|b| b.is_ascii_digit()).count();
    if all_hex && (digit_count > 0 || bytes.len() >= 24) {
        return true;
    }

    // Base64 / base64url / opaque token >= 16 chars with mixed letters and digits.
    let all_token_chars = bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'+' | b'=' | b'~'));
    if !all_token_chars {
        return false;
    }

    let lower_count = bytes.iter().filter(|b| b.is_ascii_lowercase()).count();
    let upper_count = bytes.iter().filter(|b| b.is_ascii_uppercase()).count();
    let has_letter = lower_count > 0 || upper_count > 0;
    if !has_letter || digit_count == 0 {
        return false;
    }

    let has_hyphen = bytes.contains(&b'-');
    let ends_with_pad = bytes.ends_with(b"=");
    let mixed_case_and_digits = lower_count > 0 && upper_count > 0 && digit_count > 0;
    let transitions = count_char_class_transitions(bytes);

    if ends_with_pad || mixed_case_and_digits {
        return true;
    }
    if !has_hyphen && digit_count >= 2 {
        return true;
    }
    // High-entropy mixed-class strings even if they contain base64url hyphens.
    digit_count * 5 >= bytes.len() && transitions >= 4
}

fn count_char_class_transitions(bytes: &[u8]) -> usize {
    let mut transitions = 0usize;
    let mut prev_class = 0u8;
    for (idx, &b) in bytes.iter().enumerate() {
        let cls = if b.is_ascii_digit() {
            1
        } else if b.is_ascii_uppercase() {
            2
        } else if b.is_ascii_lowercase() {
            3
        } else {
            4
        };
        if idx > 0 && cls != prev_class {
            transitions += 1;
        }
        prev_class = cls;
    }
    transitions
}

fn is_email_like_segment(seg: &str) -> bool {
    let decoded = if seg.contains("%40") || seg.contains("%40".to_ascii_lowercase().as_str()) {
        seg.replace("%40", "@")
    } else {
        seg.to_string()
    };
    let Some((local, domain)) = decoded.split_once('@') else {
        return false;
    };
    !local.is_empty()
        && !domain.is_empty()
        && !domain.contains('@')
        && domain.contains('.')
        && !domain.starts_with('.')
        && !domain.ends_with('.')
}

fn is_jwt_like_segment(seg: &str) -> bool {
    let mut parts = seg.split('.');
    let (Some(p1), Some(p2), Some(p3), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    p1.len() >= 8
        && p2.len() >= 8
        && p3.len() >= 8
        && [p1, p2, p3].iter().all(|p| {
            p.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'='))
        })
}

fn has_sensitive_token_prefix(seg: &str) -> bool {
    seg.len() >= 12
        && (seg.starts_with("sk-")
            || seg.starts_with("sk_")
            || seg.starts_with("pk_")
            || seg.starts_with("ghp_")
            || seg.starts_with("gho_")
            || seg.starts_with("ghu_")
            || seg.starts_with("ghs_")
            || seg.starts_with("ghr_")
            || seg.starts_with("glpat-")
            || seg.starts_with("AKIA")
            || seg.starts_with("ASIA")
            || seg.starts_with("xoxb-")
            || seg.starts_with("xoxp-")
            || seg.starts_with("AIza"))
}

/// Linear `O(N)` RFC 3339 date-time detector (`YYYY-MM-DDTHH:MM:SS(.frac)?(Z|[+-]HH:MM)`).
fn is_rfc3339_datetime(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() < 20 || b.len() > 35 {
        return false;
    }
    if !(b[0].is_ascii_digit()
        && b[1].is_ascii_digit()
        && b[2].is_ascii_digit()
        && b[3].is_ascii_digit()
        && b[4] == b'-'
        && b[5].is_ascii_digit()
        && b[6].is_ascii_digit()
        && b[7] == b'-'
        && b[8].is_ascii_digit()
        && b[9].is_ascii_digit()
        && matches!(b[10], b'T' | b't')
        && b[11].is_ascii_digit()
        && b[12].is_ascii_digit()
        && b[13] == b':'
        && b[14].is_ascii_digit()
        && b[15].is_ascii_digit()
        && b[16] == b':'
        && b[17].is_ascii_digit()
        && b[18].is_ascii_digit())
    {
        return false;
    }

    let month = (b[5] - b'0') * 10 + (b[6] - b'0');
    let day = (b[8] - b'0') * 10 + (b[9] - b'0');
    let hour = (b[11] - b'0') * 10 + (b[12] - b'0');
    let minute = (b[14] - b'0') * 10 + (b[15] - b'0');
    let second = (b[17] - b'0') * 10 + (b[18] - b'0');
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return false;
    }

    let mut idx = 19usize;
    if idx < b.len() && b[idx] == b'.' {
        idx += 1;
        let frac_start = idx;
        while idx < b.len() && b[idx].is_ascii_digit() {
            idx += 1;
        }
        let frac_len = idx - frac_start;
        if frac_len == 0 || frac_len > 9 {
            return false;
        }
    }

    if idx >= b.len() {
        return false;
    }
    if matches!(b[idx], b'Z' | b'z') {
        return idx + 1 == b.len();
    }
    if matches!(b[idx], b'+' | b'-') && idx + 6 == b.len() {
        if !(b[idx + 1].is_ascii_digit()
            && b[idx + 2].is_ascii_digit()
            && b[idx + 3] == b':'
            && b[idx + 4].is_ascii_digit()
            && b[idx + 5].is_ascii_digit())
        {
            return false;
        }
        let tz_h = (b[idx + 1] - b'0') * 10 + (b[idx + 2] - b'0');
        let tz_m = (b[idx + 4] - b'0') * 10 + (b[idx + 5] - b'0');
        return tz_h <= 23 && tz_m <= 59;
    }

    false
}

fn is_ipv4(s: &str) -> bool {
    s.len() <= 15 && s.parse::<Ipv4Addr>().is_ok()
}

/// Safe structural string format hints allowed in synthesized OpenAPI 3.1.0 schemas.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SafeFormat {
    Uuid,
    DateTime,
    Ipv4,
}

impl SafeFormat {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Uuid => "uuid",
            Self::DateTime => "date-time",
            Self::Ipv4 => "ipv4",
        }
    }
}

fn detect_safe_string_format(s: &str) -> Option<SafeFormat> {
    if is_uuid(s) {
        Some(SafeFormat::Uuid)
    } else if is_rfc3339_datetime(s) {
        Some(SafeFormat::DateTime)
    } else if is_ipv4(s) {
        Some(SafeFormat::Ipv4)
    } else {
        None
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FormatTrack {
    Unset,
    Uniform(SafeFormat),
    Mixed,
}

impl FormatTrack {
    fn observe(&mut self, fmt: Option<SafeFormat>) {
        match (*self, fmt) {
            (Self::Mixed, _) => {}
            (Self::Unset, Some(f)) => *self = Self::Uniform(f),
            (Self::Unset, None) => *self = Self::Mixed,
            (Self::Uniform(prev), Some(next)) if prev == next => {}
            (Self::Uniform(_), _) => *self = Self::Mixed,
        }
    }

    const fn resolved(self) -> Option<SafeFormat> {
        match self {
            Self::Uniform(f) => Some(f),
            Self::Unset | Self::Mixed => None,
        }
    }
}

#[derive(Debug, Clone)]
struct PropertySlot {
    present_count: usize,
    schema: InferredSchema,
}

/// Bounded structural JSON Schema accumulator (never stores raw values).
#[derive(Debug, Clone)]
struct InferredSchema {
    has_null: bool,
    has_boolean: bool,
    has_integer: bool,
    has_number: bool,
    has_string: bool,
    has_array: bool,
    has_object: bool,
    string_format: FormatTrack,
    object_observations: usize,
    properties: BTreeMap<String, PropertySlot>,
    items: Option<Box<InferredSchema>>,
}

impl InferredSchema {
    const fn new() -> Self {
        Self {
            has_null: false,
            has_boolean: false,
            has_integer: false,
            has_number: false,
            has_string: false,
            has_array: false,
            has_object: false,
            string_format: FormatTrack::Unset,
            object_observations: 0,
            properties: BTreeMap::new(),
            items: None,
        }
    }

    fn observe_json(&mut self, val: &Value, depth: usize, budget: &mut usize) {
        if *budget == 0 {
            return;
        }
        *budget -= 1;

        match val {
            Value::Null => {
                self.has_null = true;
            }
            Value::Bool(_) => {
                self.has_boolean = true;
            }
            Value::Number(n) => {
                if n.is_i64() || n.is_u64() {
                    self.has_integer = true;
                } else {
                    self.has_number = true;
                }
            }
            Value::String(s) => {
                self.has_string = true;
                self.string_format.observe(detect_safe_string_format(s));
            }
            Value::Array(arr) => {
                self.has_array = true;
                if depth >= MAX_JSON_SCHEMA_DEPTH {
                    return;
                }
                let item_schema = self
                    .items
                    .get_or_insert_with(|| Box::new(InferredSchema::new()));
                for elem in arr.iter().take(MAX_ARRAY_SAMPLE_ITEMS) {
                    if *budget == 0 {
                        break;
                    }
                    item_schema.observe_json(elem, depth + 1, budget);
                }
            }
            Value::Object(map) => {
                self.has_object = true;
                self.object_observations += 1;
                if depth >= MAX_JSON_SCHEMA_DEPTH {
                    return;
                }
                for (key, prop_val) in map {
                    if *budget == 0 {
                        break;
                    }
                    if let Some(slot) = self.properties.get_mut(key) {
                        slot.present_count += 1;
                        slot.schema.observe_json(prop_val, depth + 1, budget);
                    } else if self.properties.len() < MAX_OBJECT_PROPS {
                        let mut schema = InferredSchema::new();
                        schema.observe_json(prop_val, depth + 1, budget);
                        self.properties.insert(
                            key.clone(),
                            PropertySlot {
                                present_count: 1,
                                schema,
                            },
                        );
                    }
                }
            }
        }
    }

    fn observe_query_scalar(&mut self, raw_value: &str) {
        if raw_value == "true" || raw_value == "false" {
            self.has_boolean = true;
        } else if is_clean_integer_literal(raw_value) {
            self.has_integer = true;
        } else if is_clean_float_literal(raw_value) {
            self.has_number = true;
        } else {
            self.has_string = true;
            self.string_format
                .observe(detect_safe_string_format(raw_value));
        }
    }

    fn observe_form_urlencoded(&mut self, raw: &str) {
        self.has_object = true;
        self.object_observations += 1;
        let mut seen_keys = BTreeSet::new();
        for (k, v) in url::form_urlencoded::parse(raw.as_bytes()) {
            let key = k.into_owned();
            if key.is_empty() || !seen_keys.insert(key.clone()) {
                continue;
            }
            if let Some(slot) = self.properties.get_mut(&key) {
                slot.present_count += 1;
                slot.schema.observe_query_scalar(&v);
            } else if self.properties.len() < MAX_OBJECT_PROPS {
                let mut schema = InferredSchema::new();
                schema.observe_query_scalar(&v);
                self.properties.insert(
                    key,
                    PropertySlot {
                        present_count: 1,
                        schema,
                    },
                );
            }
        }
    }

    fn primary_type_label(&self) -> String {
        let types = self.type_list();
        match types.as_slice() {
            [] => "string".to_string(),
            [only] => (*only).to_string(),
            _ => {
                if self.has_string {
                    "string".to_string()
                } else if self.has_number {
                    "number".to_string()
                } else {
                    types[0].to_string()
                }
            }
        }
    }

    fn type_list(&self) -> Vec<&'static str> {
        let mut types = Vec::with_capacity(6);
        if self.has_object {
            types.push("object");
        }
        if self.has_array {
            types.push("array");
        }
        if self.has_string {
            types.push("string");
        }
        if self.has_number {
            types.push("number");
        } else if self.has_integer {
            types.push("integer");
        }
        if self.has_boolean {
            types.push("boolean");
        }
        if self.has_null {
            types.push("null");
        }
        types
    }

    fn to_openapi_value(&self, depth: usize) -> Value {
        let mut obj = Map::new();
        let types = self.type_list();
        match types.as_slice() {
            [] => {}
            [single] => {
                obj.insert("type".to_string(), Value::String((*single).to_string()));
            }
            many => {
                obj.insert(
                    "type".to_string(),
                    Value::Array(
                        many.iter()
                            .map(|t| Value::String((*t).to_string()))
                            .collect(),
                    ),
                );
            }
        }

        if self.has_string
            && !self.has_object
            && !self.has_array
            && !self.has_number
            && !self.has_integer
            && !self.has_boolean
            && let Some(fmt) = self.string_format.resolved()
        {
            obj.insert(
                "format".to_string(),
                Value::String(fmt.as_str().to_string()),
            );
        }

        if self.has_object && depth < MAX_JSON_SCHEMA_DEPTH && !self.properties.is_empty() {
            let mut props_map = Map::new();
            let mut required = Vec::new();
            for (name, slot) in &self.properties {
                props_map.insert(name.clone(), slot.schema.to_openapi_value(depth + 1));
                if self.object_observations > 0 && slot.present_count == self.object_observations {
                    required.push(Value::String(name.clone()));
                }
            }
            obj.insert("properties".to_string(), Value::Object(props_map));
            if !required.is_empty() {
                obj.insert("required".to_string(), Value::Array(required));
            }
        }

        if self.has_array && depth < MAX_JSON_SCHEMA_DEPTH {
            let item_val = self
                .items
                .as_ref()
                .map_or_else(|| json!({}), |inner| inner.to_openapi_value(depth + 1));
            obj.insert("items".to_string(), item_val);
        }

        Value::Object(obj)
    }
}

fn is_clean_integer_literal(s: &str) -> bool {
    if s.is_empty() || s.len() > 20 {
        return false;
    }
    let digits = s.strip_prefix('-').unwrap_or(s);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    if digits.len() > 1 && digits.starts_with('0') {
        return false;
    }
    s.parse::<i64>().is_ok()
}

fn is_clean_float_literal(s: &str) -> bool {
    if s.is_empty() || s.len() > 32 || !s.contains('.') {
        return false;
    }
    s.parse::<f64>().is_ok_and(f64::is_finite)
}

/// A captured exchange with its URL parsed and its path split.
struct Route<'a> {
    sample: &'a CapturedHttpSample,
    sighting: Option<Sighting>,
    method: String,
    url: Url,
    origin: String,
    segments: Vec<Segment>,
    /// The route a Next.js page says rendered it.
    page: Option<String>,
}

const ID_KEYS: [&str; 3] = ["id", "_id", "uuid"];

/// Fields that hold what a record is called.
const NAME_KEYS: [&str; 7] = ["name", "slug", "username", "login", "handle", "user", "key"];

/// The structure of a JSON object response, for telling the records of one collection from
/// endpoints that only share a prefix.
struct RecordShape {
    /// Whether some list is empty or holds more than plain values, as in a listing.
    has_list: bool,
    /// Whether the record itself has an id, not only an object beside or inside it.
    has_id: bool,
    /// Bit `i`: a field of the record is the path's segment `i`.
    named_segments: u32,
    /// Whether the record's id or name is the path's last segment.
    is_called_last_segment: bool,
    /// The record's own keys, without its id.
    fields: BTreeSet<String>,
}

impl RecordShape {
    fn of(route: &Route<'_>) -> Option<Self> {
        let body = &route.sample.response_body;
        if body.len() > MAX_BODY_BYTES {
            return None;
        }
        let value: Value = serde_json::from_slice(body).ok()?;
        let record = record_in(value.as_object()?);
        let mut named_segments = 0;
        let last = route.segments.last().and_then(Segment::literal);
        let is_called_last_segment = last.is_some_and(|last| {
            ID_KEYS.iter().chain(&NAME_KEYS).any(|key| {
                record
                    .get(*key)
                    .and_then(Value::as_str)
                    .is_some_and(|text| text.eq_ignore_ascii_case(last))
            })
        });
        for (key, field) in record {
            // `"type": "members"` says what is listed, not which record this is.
            let Some(text) = field.as_str() else { continue };
            if matches!(key.as_str(), "type" | "kind" | "object") {
                continue;
            }
            for (i, segment) in route.segments.iter().take(MAX_SLUG_POSITIONS).enumerate() {
                if segment
                    .literal()
                    .is_some_and(|name| name.eq_ignore_ascii_case(text))
                {
                    named_segments |= 1 << i;
                }
            }
        }
        Some(Self {
            has_list: has_listing(&value),
            has_id: has_id(record),
            named_segments,
            is_called_last_segment,
            fields: record
                .keys()
                .filter(|key| !ID_KEYS.contains(&key.as_str()))
                .cloned()
                .collect(),
        })
    }

    /// Whether the response repeats the name in segment `position`.
    const fn names(&self, position: usize) -> bool {
        self.named_segments & (1 << position) != 0
    }

    /// Whether the response alone shows that it is the record segment `position` names: it
    /// repeats the name, or has an id and lists nothing. `{"items": []}`,
    /// `{"org": {"id": 1}, "items": []}` or `{"success": true, "message": "ok"}` is what
    /// unrelated endpoints share.
    const fn is_record_at(&self, position: usize) -> bool {
        self.names(position) || (self.has_id && !self.has_list)
    }

    /// Whether this has most of `fields`; an id in common says nothing.
    fn has_most_of(&self, fields: &BTreeSet<String>) -> bool {
        self.fields.intersection(fields).count() * 2 > fields.len()
    }
}

fn has_id(object: &Map<String, Value>) -> bool {
    ID_KEYS.iter().any(|key| object.contains_key(*key))
}

/// The record a response holds: the response itself, or the object under `data`, `result` or
/// its only key.
fn record_in(response: &Map<String, Value>) -> &Map<String, Value> {
    if has_id(response) {
        return response;
    }
    response
        .get("data")
        .or_else(|| response.get("result"))
        .or_else(|| response.values().next().filter(|_| response.len() == 1))
        .and_then(Value::as_object)
        .unwrap_or(response)
}

/// Whether `value` holds a list that is empty or has more than plain values in it.
fn has_listing(value: &Value) -> bool {
    match value {
        Value::Object(map) => map.values().any(has_listing),
        Value::Array(items) => {
            items.is_empty() || items.iter().any(|i| i.is_object() || i.is_array())
        }
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => false,
    }
}

/// `/users/me`: an endpoint of its own beside the records, and no collection.
fn is_self_alias(segment: &str) -> bool {
    ["me", "self", "current"]
        .iter()
        .any(|alias| segment.eq_ignore_ascii_case(alias))
}

/// `api`, `rest`, `v1`, `v2.1`: what follows is the name of a collection, not of a record.
fn is_api_root(segment: &str) -> bool {
    let lower = segment.to_ascii_lowercase();
    matches!(lower.as_str(), "api" | "apis" | "rest" | "rpc")
        || lower.strip_prefix('v').is_some_and(|version| {
            !version.is_empty() && version.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        })
}

/// The literal at `position` when it may be a record's name: it follows a collection's name.
fn slug_candidate(segments: &[Segment], position: usize) -> Option<&str> {
    let collection = segments.get(position.checked_sub(1)?)?.literal()?;
    if is_api_root(collection) || is_self_alias(collection) {
        return None;
    }
    let name = segments.get(position)?.literal()?;
    (!is_self_alias(name)).then_some(name)
}

/// Exchanges that differ in one path position only, by the name in it. Keyed by the origin and
/// the segments before and after that position.
type Siblings<'a> =
    BTreeMap<(&'a str, &'a [Segment], &'a [Segment]), BTreeMap<&'a str, Vec<usize>>>;

/// Turn word-like names into parameters: `/users/alice`, `/users/bob` and `/users/carol` are
/// `/users/{slug}` when at least [`MIN_SLUG_VALUES`] of them answer a `GET` with a record of the
/// same fields; `/users/dave`, a record with most of those fields, then is one too. A name found
/// this way is one on every route below the same prefix, whatever the method or status. An
/// endpoint that answers with no such record (`/users/search`, `/users/settings`) stays apart.
/// Returns how many names were folded.
///
/// With `mask_lone_names`, one `/users/alice` is enough when its response is called `alice`.
fn fold_slugs(routes: &mut [Route<'_>], mask_lone_names: bool) -> usize {
    let mut shapes: Vec<Option<Option<RecordShape>>> = Vec::new();
    shapes.resize_with(routes.len(), || None);
    let mut folded = 0;
    for position in 1..MAX_SLUG_POSITIONS {
        let mut siblings: Siblings<'_> = BTreeMap::new();
        for (i, route) in routes.iter().enumerate() {
            if route.method == "GET"
                && (200..300).contains(&route.sample.response_status)
                && let Some(name) = slug_candidate(&route.segments, position)
            {
                let (before, rest) = route.segments.split_at(position);
                siblings
                    .entry((&route.origin, before, &rest[1..]))
                    .or_default()
                    .entry(name)
                    .or_default()
                    .push(i);
            }
        }

        let mut slugs: BTreeSet<(&str, &[Segment], &str)> = BTreeSet::new();
        for ((origin, before, after), names) in siblings {
            let mask_lone_names = mask_lone_names && after.is_empty();
            if names.len() < MIN_SLUG_VALUES && !mask_lone_names {
                continue;
            }
            for &i in names.values().flatten() {
                shapes[i].get_or_insert_with(|| RecordShape::of(&routes[i]));
            }
            let records: Vec<(&str, &RecordShape)> = names
                .iter()
                .flat_map(|(name, members)| members.iter().map(move |&i| (*name, i)))
                .filter_map(|(name, i)| Some((name, shapes[i].as_ref()?.as_ref()?)))
                .filter(|(_, shape)| shape.has_id || shape.names(position))
                .collect();
            let mut by_fields: BTreeMap<&BTreeSet<String>, BTreeSet<&str>> = BTreeMap::new();
            for &(name, shape) in &records {
                if shape.is_record_at(position) {
                    by_fields.entry(&shape.fields).or_default().insert(name);
                }
            }
            by_fields.retain(|_, same| same.len() >= MIN_SLUG_VALUES);
            let mut largest: Vec<&BTreeSet<String>> = by_fields.keys().copied().collect();
            largest.sort_by_key(|fields| Reverse(by_fields[fields].len()));
            largest.truncate(MAX_SLUG_GROUPS);
            for (name, shape) in records {
                if by_fields
                    .get(&shape.fields)
                    .is_some_and(|same| same.contains(name))
                    || largest.iter().any(|fields| shape.has_most_of(fields))
                    || (mask_lone_names && shape.is_called_last_segment)
                {
                    slugs.insert((origin, before, name));
                }
            }
        }

        folded += slugs.len();
        let hits: Vec<usize> = (0..routes.len())
            .filter(|&i| {
                let route = &routes[i];
                slug_candidate(&route.segments, position).is_some_and(|name| {
                    slugs.contains(&(&route.origin, &route.segments[..position], name))
                })
            })
            .collect();
        for i in hits {
            routes[i].segments[position] = Segment::Slug;
        }
    }
    folded
}

/// Turn the names into parameters that a page says are some: the `__NEXT_DATA__` of
/// `/en/users/alice` gives its route as `/users/[name]`. As in [`fold_slugs`], such a name is one
/// on every route below the same prefix. Returns how many names were folded.
fn fold_page_routes(routes: &mut [Route<'_>]) -> usize {
    let mut names: BTreeMap<String, BTreeSet<Vec<Segment>>> = BTreeMap::new();
    for route in routes.iter() {
        let Some(page) = &route.page else { continue };
        let parts: Vec<&str> = page.split('/').filter(|part| !part.is_empty()).collect();
        // A base path or a locale may stand before the route.
        let Some(start) = route.segments.len().checked_sub(parts.len()) else {
            continue;
        };
        if route.segments.len() > MAX_SLUG_POSITIONS {
            continue;
        }
        // `[...path]` stands for any number of segments.
        let is_param =
            |part: &str| part.starts_with('[') && part.ends_with(']') && !part.contains("...");
        let fits = parts
            .iter()
            .zip(&route.segments[start..])
            .all(|(part, segment)| is_param(part) || segment.literal() == Some(part));
        if !fits {
            continue;
        }
        for (i, part) in parts.iter().enumerate() {
            let position = start + i;
            if is_param(part) && route.segments[position].literal().is_some() {
                names
                    .entry(route.origin.clone())
                    .or_default()
                    .insert(route.segments[..=position].to_vec());
            }
        }
    }
    for route in routes.iter_mut() {
        let Some(names) = names.get(&route.origin) else {
            continue;
        };
        let hits: Vec<usize> = (0..route.segments.len().min(MAX_SLUG_POSITIONS))
            .filter(|&position| names.contains(&route.segments[..=position]))
            .collect();
        for position in hits {
            route.segments[position] = Segment::Slug;
        }
    }
    names.values().map(BTreeSet::len).sum()
}

/// Give paths that differ only in the kind of a parameter one template, on every host: OpenAPI
/// takes `/users/{id}` and `/users/{slug}` for the same path and forbids having both.
fn unify_path_params(routes: &mut [Route<'_>]) {
    let mut same_path: BTreeMap<Vec<Option<&str>>, Vec<usize>> = BTreeMap::new();
    for (i, route) in routes.iter().enumerate() {
        let literals = route.segments.iter().map(Segment::literal).collect();
        same_path.entry(literals).or_default().push(i);
    }
    let mut unified: Vec<(Vec<usize>, Vec<Segment>)> = Vec::new();
    for members in same_path.into_values() {
        let mut segments = routes[members[0]].segments.clone();
        for &i in &members {
            for (kept, seen) in segments.iter_mut().zip(&routes[i].segments) {
                if kept != seen {
                    let slug = *kept == Segment::Slug || *seen == Segment::Slug;
                    *kept = if slug { Segment::Slug } else { Segment::Token };
                }
            }
        }
        unified.push((members, segments));
    }
    for (members, segments) in unified {
        for i in members {
            routes[i].segments.clone_from(&segments);
        }
    }
}

fn is_graphql_path(url: &Url) -> bool {
    url.path().to_ascii_lowercase().contains("graphql")
}

/// The name of the GraphQL operation an exchange asks for, or `None` when it asks for none that
/// can be told. A batch is `[A, B]`.
fn graphql_operation_label(url: &Url, content_type: Option<&str>, body: &[u8]) -> Option<String> {
    let on_graphql_path = is_graphql_path(url);
    let param = |name: &str| {
        url.query_pairs()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value)
    };
    let extensions = param("extensions").and_then(|text| serde_json::from_str(&text).ok());
    let from_url = name_graphql_operation(
        param("query").as_deref(),
        param("operationName").as_deref(),
        extensions.as_ref(),
        on_graphql_path,
    );
    if from_url.is_some() || body.is_empty() || body.len() > MAX_BODY_BYTES {
        return from_url;
    }

    let from_json = |request: &Value| {
        name_graphql_operation(
            request["query"].as_str(),
            request["operationName"].as_str(),
            request.get("extensions"),
            on_graphql_path,
        )
    };
    match serde_json::from_slice::<Value>(body) {
        Ok(Value::Array(batch)) => {
            let names: BTreeSet<String> = batch
                .iter()
                .take(MAX_ARRAY_SAMPLE_ITEMS)
                .filter_map(from_json)
                .collect();
            (!names.is_empty())
                .then(|| format!("[{}]", names.into_iter().collect::<Vec<_>>().join(", ")))
        }
        Ok(request) => from_json(&request),
        Err(_) if on_graphql_path || content_type.is_some_and(|ct| ct.contains("graphql")) => {
            name_graphql_operation(std::str::from_utf8(body).ok(), None, None, true)
        }
        Err(_) => None,
    }
}

/// Name an operation by `operationName`, else the name in its document, else its root fields,
/// else the hash of its persisted query. Never holds an argument or a variable.
fn name_graphql_operation(
    document: Option<&str>,
    operation_name: Option<&str>,
    extensions: Option<&Value>,
    on_graphql_path: bool,
) -> Option<String> {
    let operations = document.map(graphql_operations).unwrap_or_default();
    let persisted = extensions
        .and_then(|e| e["persistedQuery"]["sha256Hash"].as_str())
        .filter(|hash| hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit()));
    if operations.is_empty() && persisted.is_none() && !on_graphql_path {
        return None;
    }
    let first = operations.first();
    let named = [operation_name, first.and_then(|operation| operation.name)];
    if let Some(name) = named
        .into_iter()
        .flatten()
        .find(|name| is_valid_graphql_name(name))
    {
        return Some(name.to_string());
    }
    if let Some(operation) = first {
        let fields: Vec<&str> = operation
            .root_fields
            .iter()
            .copied()
            .filter(|field| is_valid_graphql_name(field))
            .collect();
        return Some(format!("{{ {} }}", fields.join(", ")));
    }
    persisted.map(|hash| format!("persisted {}", &hash[..12]))
}

fn sample_contains_graphql_mutation(url: &Url, content_type: Option<&str>, body: &[u8]) -> bool {
    let path_is_graphql = is_graphql_path(url);

    for (key, val) in url.query_pairs() {
        let key_lower = key.to_ascii_lowercase();
        if path_is_graphql
            && matches!(key_lower.as_str(), "operationtype" | "type" | "operation")
            && val.trim().eq_ignore_ascii_case("mutation")
        {
            return true;
        }
        if is_graphql_mutation_document(&val) {
            return true;
        }
    }

    if body.is_empty() || body.len() > MAX_BODY_BYTES {
        return false;
    }

    let is_json_ct = content_type.is_some_and(is_json_media_type);
    let is_gql_ct =
        content_type.is_some_and(|ct| ct == "application/graphql" || ct.contains("graphql"));

    if is_gql_ct
        && let Ok(text) = std::str::from_utf8(body)
        && is_graphql_mutation_document(text)
    {
        return true;
    }

    if (is_json_ct || path_is_graphql || body.first().is_some_and(|b| matches!(b, b'{' | b'[')))
        && let Ok(val) = serde_json::from_slice::<Value>(body)
        && json_value_contains_graphql_mutation(&val)
    {
        return true;
    }

    if path_is_graphql
        && let Ok(text) = std::str::from_utf8(body)
        && is_graphql_mutation_document(text)
    {
        return true;
    }

    false
}

fn json_value_contains_graphql_mutation(val: &Value) -> bool {
    match val {
        Value::Object(map) => map
            .get("query")
            .and_then(Value::as_str)
            .is_some_and(is_graphql_mutation_document),
        Value::Array(items) => items
            .iter()
            .take(MAX_ARRAY_SAMPLE_ITEMS)
            .any(json_value_contains_graphql_mutation),
        _ => false,
    }
}

fn normalize_media_type(raw: &str) -> Option<String> {
    let bare = raw.split(';').next()?.trim().to_ascii_lowercase();
    let (ty, sub) = bare.split_once('/')?;
    if ty.is_empty() || sub.is_empty() || bare.len() > 128 {
        return None;
    }
    let valid_part = |part: &str| {
        part.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'+' | b'_'))
    };
    if valid_part(ty) && valid_part(sub) {
        Some(bare)
    } else {
        None
    }
}

fn is_html_media_type(mt: &str) -> bool {
    mt == "text/html" || mt == "application/xhtml+xml"
}

fn is_json_media_type(mt: &str) -> bool {
    mt == "application/json" || mt.ends_with("+json")
}

fn is_valid_openapi_method(method_upper: &str) -> bool {
    matches!(
        method_upper,
        "GET" | "PUT" | "POST" | "DELETE" | "OPTIONS" | "HEAD" | "PATCH" | "TRACE"
    )
}

fn is_read_only_method(method_upper: &str) -> bool {
    matches!(method_upper, "GET" | "HEAD" | "OPTIONS")
}

#[derive(Debug, Clone)]
struct BodyMediaAccum {
    schema: InferredSchema,
    has_structured_schema: bool,
    /// The data in a Next.js page.
    next_data: Option<InferredSchema>,
}

impl BodyMediaAccum {
    const fn new() -> Self {
        Self {
            schema: InferredSchema::new(),
            has_structured_schema: false,
            next_data: None,
        }
    }
}

type MediaSchemas = BTreeMap<String, BodyMediaAccum>;

/// The bodies of one GraphQL operation, or of all exchanges where there is none.
#[derive(Debug, Clone, Default)]
struct ExchangeSchemas {
    request: MediaSchemas,
    responses: BTreeMap<u16, MediaSchemas>,
}

/// What was seen of one method on one path of one host.
#[derive(Debug, Clone)]
struct OperationAccum {
    path_params: Vec<FoldedPathParam>,
    query_params: BTreeMap<String, InferredSchema>,
    header_params: BTreeSet<String>,
    /// By GraphQL operation; `None` holds everything else.
    exchanges: BTreeMap<Option<String>, ExchangeSchemas>,
    observed_statuses: BTreeSet<u16>,
    observed_count: usize,
    saw_graphql_mutation: bool,
}

impl OperationAccum {
    const fn new(path_params: Vec<FoldedPathParam>) -> Self {
        Self {
            path_params,
            query_params: BTreeMap::new(),
            header_params: BTreeSet::new(),
            exchanges: BTreeMap::new(),
            observed_statuses: BTreeSet::new(),
            observed_count: 0,
            saw_graphql_mutation: false,
        }
    }
}

pub(crate) fn extract_origin(url: &Url) -> Option<String> {
    let scheme = url.scheme();
    if scheme != "http" && scheme != "https" {
        return None;
    }
    let host = url.host_str()?;
    if host.is_empty() {
        return None;
    }
    Some(match url.port() {
        Some(port) => format!("{scheme}://{host}:{port}"),
        None => format!("{scheme}://{host}"),
    })
}

fn find_content_type(headers: &[(String, String)]) -> Option<String> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
        .and_then(|(_, v)| normalize_media_type(v))
}

fn ingest_body(
    media_map: &mut MediaSchemas,
    content_type: Option<String>,
    body: &[u8],
    stats: &mut SynthesisStats,
) {
    if body.is_empty() {
        return;
    }
    if body.len() > MAX_BODY_BYTES {
        stats.bodies_skipped_oversize += 1;
        return;
    }

    let trimmed = trim_ascii_whitespace(body);
    let looks_json =
        trimmed.first().is_some_and(|b| matches!(b, b'{' | b'[')) && content_type.is_none();

    let media_type = match content_type {
        Some(ct) => ct,
        None if looks_json => "application/json".to_string(),
        None => "application/octet-stream".to_string(),
    };

    let entry = media_map
        .entry(media_type.clone())
        .or_insert_with(BodyMediaAccum::new);

    if is_json_media_type(&media_type) {
        if let Ok(val) = serde_json::from_slice::<Value>(body) {
            let mut budget = MAX_JSON_NODES_PER_BODY;
            entry.schema.observe_json(&val, 0, &mut budget);
            entry.has_structured_schema = true;
        }
    } else if media_type == "application/x-www-form-urlencoded" {
        if let Ok(text) = std::str::from_utf8(body) {
            entry.schema.observe_form_urlencoded(text);
            entry.has_structured_schema = true;
        }
    } else {
        // Never leak raw non-JSON text/binary body contents; emit purely structural string schema.
        entry.schema.has_string = true;
        entry.schema.string_format = FormatTrack::Mixed;
        entry.has_structured_schema = true;
        if is_html_media_type(&media_type)
            && let Some(props) = next_data::props(body)
        {
            let mut budget = MAX_JSON_NODES_PER_BODY;
            entry
                .next_data
                .get_or_insert_with(InferredSchema::new)
                .observe_json(&props, 0, &mut budget);
        }
    }
}

fn trim_ascii_whitespace(bytes: &[u8]) -> &[u8] {
    let start = bytes
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .unwrap_or(bytes.len());
    let end = bytes
        .iter()
        .rposition(|b| !b.is_ascii_whitespace())
        .map_or(start, |p| p + 1);
    &bytes[start..end]
}

fn update_len_prefixed(hasher: &mut blake3::Hasher, data: &[u8]) {
    hasher.update(&(data.len() as u64).to_le_bytes());
    hasher.update(data);
}

fn compute_domain_digest(tag: &[u8], parts: &[&[u8]]) -> String {
    let mut hasher = blake3::Hasher::new();
    update_len_prefixed(&mut hasher, OPENAPI_SYNTH_DIGEST_DOMAIN.as_bytes());
    update_len_prefixed(&mut hasher, tag);
    for part in parts {
        update_len_prefixed(&mut hasher, part);
    }
    hasher.finalize().to_hex().to_string()
}

fn build_action_id(method: &str, origin: &str, path_template: &str) -> String {
    let mut slug = String::with_capacity(method.len() + path_template.len() + 16);
    slug.push_str(&method.to_ascii_lowercase());
    for seg in path_template.split('/').filter(|s| !s.is_empty()) {
        slug.push('_');
        for ch in seg.chars() {
            if ch.is_ascii_alphanumeric() {
                slug.push(ch.to_ascii_lowercase());
            } else if ch == '_' || ch == '-' {
                slug.push('_');
            }
        }
    }
    if slug.len() > 64 {
        slug.truncate(64);
    }
    let short_hash = compute_domain_digest(
        b"action-id",
        &[
            method.as_bytes(),
            origin.as_bytes(),
            path_template.as_bytes(),
        ],
    );
    let suffix = &short_hash[..8];
    format!("{slug}_{suffix}")
}

pub(crate) fn verify_zero_leak_gate(
    text: &str,
    known_secrets: &[String],
) -> Result<(), TrafficSchemaError> {
    let gate = ExportRedactionGate::with_known_secrets(known_secrets.iter().cloned());
    let (_, gate_hits) = gate.redact(text);
    if gate_hits > 0 {
        return Err(TrafficSchemaError::UnredactedSensitiveData {
            category: "export_redaction_gate".to_string(),
        });
    }
    if let Err(PrivacyExportError::UnredactedSensitiveData { category }) =
        assert_no_raw_pii_or_secrets(text)
    {
        return Err(TrafficSchemaError::UnredactedSensitiveData { category });
    }
    Ok(())
}

/// Leave out the page data the gate would refuse the whole document for, as when a page keys it
/// by email address: the document is complete without it.
fn drop_refused_next_data(value: &mut Value, known_secrets: &[String]) {
    match value {
        Value::Object(map) => {
            if map.get(NEXT_DATA_KEY).is_some_and(|data| {
                verify_zero_leak_gate(&data.to_string(), known_secrets).is_err()
            }) {
                map.remove(NEXT_DATA_KEY);
            }
            for inner in map.values_mut() {
                drop_refused_next_data(inner, known_secrets);
            }
        }
        Value::Array(items) => {
            for inner in items {
                drop_refused_next_data(inner, known_secrets);
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
    }
}

/// Synthesize a deterministic OpenAPI 3.1.0 specification and strictly read-only action
/// catalog from captured HTTP exchanges.
pub fn synthesize_openapi(
    samples: &[CapturedHttpSample],
) -> Result<SynthesizedApiBundle, TrafficSchemaError> {
    synthesize_openapi_with_known_secrets(samples, &[])
}

/// Operations keyed by origin, path template and method.
type Operations = BTreeMap<(String, String, String), OperationAccum>;

/// What an exchange says of its endpoint when only the untested ones are listed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sighting {
    /// Nothing: out of scope, or no answer of an endpoint.
    Ignored,
    Untested,
    /// The endpoint is not listed, whatever its other exchanges say.
    Tested,
}

/// Build the OpenAPI 3.1.0 document of `samples`, which no redaction gate has passed yet. Paths
/// are folded over all of them; only the origins `keep_origin` accepts are then described, and
/// with `sightings`, one for each sample, only the untested endpoints.
fn build_openapi(
    samples: &[CapturedHttpSample],
    mask_lone_names: bool,
    keep_origin: impl Fn(&str) -> bool,
    sightings: Option<&[Sighting]>,
) -> (Value, Operations, SynthesisStats) {
    // What is built from a URL keeps its path segments and parameter names, so the URL goes
    // through safe mode first: the gate below knows fewer forms.
    let scanner = SecretScanner::new();
    let mut stats = SynthesisStats::default();
    let bounded = if samples.len() > MAX_SYNTH_EXCHANGES {
        stats.exchanges_truncated = samples.len() - MAX_SYNTH_EXCHANGES;
        &samples[..MAX_SYNTH_EXCHANGES]
    } else {
        samples
    };

    let mut servers: BTreeSet<String> = BTreeSet::new();
    let mut routes: Vec<Route<'_>> = Vec::with_capacity(bounded.len());

    for (at, sample) in bounded.iter().enumerate() {
        stats.exchanges_inspected += 1;

        let method_upper = sample.method.trim().to_ascii_uppercase();
        if !is_valid_openapi_method(&method_upper) {
            continue;
        }
        let Ok(url) = Url::parse(&scanner.redact_safe(sample.url.trim()).0) else {
            continue;
        };
        let Some(origin) = extract_origin(&url) else {
            continue;
        };

        if servers.len() < MAX_SERVERS && keep_origin(&origin) {
            servers.insert(origin.clone());
        }
        let segments = split_path(url.path());
        let page = find_content_type(&sample.response_headers)
            .filter(|media_type| is_html_media_type(media_type))
            .and_then(|_| next_data::route(&sample.response_body));
        routes.push(Route {
            sample,
            sighting: sightings.and_then(|sightings| sightings.get(at).copied()),
            method: method_upper,
            url,
            origin,
            segments,
            page,
        });
    }
    stats.path_slugs_folded =
        fold_page_routes(&mut routes) + fold_slugs(&mut routes, mask_lone_names);
    unify_path_params(&mut routes);
    routes.retain(|route| keep_origin(&route.origin));
    if sightings.is_some() {
        // Before the limits below, so that what is not listed does not use up their room.
        let endpoint = |route: &Route<'_>| {
            let path = render_path(&route.segments).template;
            (route.origin.clone(), path, route.method.clone())
        };
        let tested: BTreeSet<_> = routes
            .iter()
            .filter(|route| route.sighting == Some(Sighting::Tested))
            .map(endpoint)
            .collect();
        routes.retain(|route| {
            route.sighting == Some(Sighting::Untested) && !tested.contains(&endpoint(route))
        });
        let origins: BTreeSet<&String> = routes.iter().map(|route| &route.origin).collect();
        servers = origins.into_iter().take(MAX_SERVERS).cloned().collect();
    }

    let mut operations = Operations::new();
    let mut host_paths: BTreeSet<(String, String)> = BTreeSet::new();

    for route in routes {
        let Route {
            sample,
            sighting: _,
            method,
            url,
            origin,
            segments,
            page: _,
        } = route;

        // Strip all auth/session/secret headers BEFORE synthesis.
        let mut clean_req_headers: Vec<(String, String)> = Vec::new();
        for (k, v) in &sample.request_headers {
            if is_sensitive_header_name(k) {
                stats.headers_stripped += 1;
            } else {
                clean_req_headers.push((k.clone(), v.clone()));
            }
        }
        let mut clean_resp_headers: Vec<(String, String)> = Vec::new();
        for (k, v) in &sample.response_headers {
            if is_sensitive_header_name(k) {
                stats.headers_stripped += 1;
            } else {
                clean_resp_headers.push((k.clone(), v.clone()));
            }
        }

        let req_ct = find_content_type(&clean_req_headers);
        let resp_ct = find_content_type(&clean_resp_headers);

        let folded = render_path(&segments);
        let host_path = (origin.clone(), folded.template.clone());
        if !host_paths.contains(&host_path) {
            if host_paths.len() >= MAX_PATH_TEMPLATES {
                stats.path_templates_dropped_by_cap += 1;
                continue;
            }
            host_paths.insert(host_path);
        }

        let is_gql_mutation =
            sample_contains_graphql_mutation(&url, req_ct.as_deref(), &sample.request_body);
        if is_gql_mutation {
            stats.graphql_mutations_rejected += 1;
        }

        let has_request_schema = !is_read_only_method(&method);
        let op = operations
            .entry((origin, folded.template, method))
            .or_insert_with(|| OperationAccum::new(folded.params));

        op.observed_count += 1;
        if is_gql_mutation {
            op.saw_graphql_mutation = true;
        }

        // Query parameters: record ONLY parameter name + structural type, NEVER raw values.
        for (q_name, q_val) in url.query_pairs() {
            let name = q_name.into_owned();
            if name.is_empty() {
                continue;
            }
            if let Some(existing) = op.query_params.get_mut(&name) {
                existing.observe_query_scalar(&q_val);
            } else if op.query_params.len() < MAX_QUERY_PARAMS_PER_OP {
                let mut schema = InferredSchema::new();
                schema.observe_query_scalar(&q_val);
                op.query_params.insert(name, schema);
            }
        }

        // Non-sensitive custom request headers: record ONLY header names, NEVER values.
        for (h_name, _) in &clean_req_headers {
            let lower = h_name.trim().to_ascii_lowercase();
            if is_standard_transport_header(&lower) || !is_valid_http_header_token(&lower) {
                continue;
            }
            if op.header_params.len() < MAX_HEADERS_PER_OP {
                op.header_params.insert(lower);
            }
        }

        let status = if (100..=599).contains(&sample.response_status) {
            sample.response_status
        } else {
            200
        };
        op.observed_statuses.insert(status);

        let label = graphql_operation_label(&url, req_ct.as_deref(), &sample.request_body);
        if op.exchanges.len() >= MAX_GRAPHQL_OPERATIONS && !op.exchanges.contains_key(&label) {
            stats.graphql_operations_dropped_by_cap += 1;
            continue;
        }
        let schemas = op.exchanges.entry(label).or_default();
        // Request body schema (only for methods that conventionally carry bodies).
        if has_request_schema {
            ingest_body(
                &mut schemas.request,
                req_ct,
                &sample.request_body,
                &mut stats,
            );
        }
        ingest_body(
            schemas.responses.entry(status).or_default(),
            resp_ct,
            &sample.response_body,
            &mut stats,
        );
    }

    // Build OpenAPI 3.1.0 JSON Value deterministically.
    let mut by_path: BTreeMap<&str, BTreeMap<&str, Vec<HostOperation<'_>>>> = BTreeMap::new();
    for ((origin, template, method), op) in &operations {
        by_path
            .entry(template)
            .or_default()
            .entry(method)
            .or_default()
            .push((origin, op));
    }
    let mut paths_obj = Map::new();
    for (template, methods) in &by_path {
        let mut path_item = Map::new();
        for (method, hosts) in methods {
            stats.operations_synthesized += 1;
            path_item.insert(
                method.to_ascii_lowercase(),
                render_openapi_operation(hosts, servers.len() > 1),
            );
        }
        paths_obj.insert((*template).to_string(), Value::Object(path_item));
    }
    stats.path_templates_synthesized = by_path.len();

    let servers_arr: Vec<Value> = servers
        .iter()
        .map(|origin| json!({ "url": origin }))
        .collect();

    let openapi = json!({
        "openapi": "3.1.0",
        "info": {
            "title": "Penta Synthesized API Specification",
            "version": "1.0.0"
        },
        "servers": servers_arr,
        "paths": Value::Object(paths_obj)
    });
    (openapi, operations, stats)
}

/// The document for a reader who is not the operator: lone names in paths are masked too (see
/// [`fold_slugs`]). The caller masks the other names and passes the redaction gate.
pub(crate) fn openapi_for_model(
    samples: &[CapturedHttpSample],
    keep_origin: impl Fn(&str) -> bool,
    sightings: Option<&[Sighting]>,
) -> (Value, SynthesisStats) {
    let (openapi, _, stats) = build_openapi(samples, true, keep_origin, sightings);
    (openapi, stats)
}

/// Synthesize a deterministic OpenAPI 3.1.0 specification and strictly read-only action
/// catalog while also enforcing zero leakage of caller-supplied `known_secrets`.
pub fn synthesize_openapi_with_known_secrets(
    samples: &[CapturedHttpSample],
    known_secrets: &[String],
) -> Result<SynthesizedApiBundle, TrafficSchemaError> {
    let (mut openapi, operations, mut stats) = build_openapi(samples, false, |_| true, None);
    drop_refused_next_data(&mut openapi, known_secrets);
    let openapi_json = serde_json::to_string_pretty(&openapi)
        .map_err(|e| TrafficSchemaError::Serialization(e.to_string()))?;

    // Build strictly whitelisted ReadOnlyActionCatalog (`GET`, `HEAD`, `OPTIONS` only,
    // excluding any endpoint that observed a GraphQL mutation).
    let mut actions = Vec::new();
    for ((origin, path_template, method_upper), op) in operations {
        if !is_read_only_method(&method_upper) {
            stats.mutating_operations_excluded += 1;
            continue;
        }
        if op.saw_graphql_mutation {
            continue;
        }

        let path_params = op
            .path_params
            .into_iter()
            .map(|p| ActionParamSpec {
                name: p.name,
                schema_type: p.schema_type,
                format: p.format,
            })
            .collect();

        let query_params = op
            .query_params
            .into_iter()
            .map(|(name, schema)| {
                let format = if schema.has_string
                    && !schema.has_object
                    && !schema.has_array
                    && !schema.has_number
                    && !schema.has_integer
                    && !schema.has_boolean
                {
                    schema
                        .string_format
                        .resolved()
                        .map(|f| f.as_str().to_string())
                } else {
                    None
                };
                ActionParamSpec {
                    name,
                    schema_type: schema.primary_type_label(),
                    format,
                }
            })
            .collect();

        let action_id = build_action_id(&method_upper, &origin, &path_template);
        actions.push(ReadOnlyAction {
            action_id,
            method: method_upper,
            origin,
            path_template,
            path_params,
            query_params,
            safe_headers: op.header_params.into_iter().collect(),
            observed_statuses: op.observed_statuses.into_iter().collect(),
            observed_count: op.observed_count,
        });
    }
    stats.read_only_actions_emitted = actions.len();

    let actions_canonical = serde_json::to_string(&actions)
        .map_err(|e| TrafficSchemaError::Serialization(e.to_string()))?;
    let catalog_digest = compute_domain_digest(
        b"read-only-catalog",
        &[
            READ_ONLY_CATALOG_SCHEMA_VERSION.as_bytes(),
            actions_canonical.as_bytes(),
        ],
    );

    let read_only_catalog = ReadOnlyActionCatalog {
        schema_version: READ_ONLY_CATALOG_SCHEMA_VERSION.to_string(),
        actions,
        digest_blake3: catalog_digest,
    };

    let catalog_json = serde_json::to_string(&read_only_catalog)
        .map_err(|e| TrafficSchemaError::Serialization(e.to_string()))?;

    // Hard Zero-Leak Redaction Gate (fail closed if ANY secret or PII pattern remains).
    verify_zero_leak_gate(&openapi_json, known_secrets)?;
    verify_zero_leak_gate(&catalog_json, known_secrets)?;

    let digest_blake3 = compute_domain_digest(
        b"bundle",
        &[
            openapi_json.as_bytes(),
            read_only_catalog.digest_blake3.as_bytes(),
        ],
    );

    Ok(SynthesizedApiBundle {
        openapi,
        openapi_json,
        read_only_catalog,
        stats,
        digest_blake3,
    })
}

/// One method on one path, as seen on the host named first.
type HostOperation<'a> = (&'a str, &'a OperationAccum);

/// A schema with the GraphQL operation and the host it was seen for.
type SeenSchema<'a> = (Option<&'a str>, &'a str, Value);

/// One schema for all of `seen`. Schemas that differ, or belong to different GraphQL operations,
/// become `anyOf` branches titled with the operation and, where it matters, the hosts.
fn combine_schemas(seen: Vec<SeenSchema<'_>>, many_hosts: bool) -> Value {
    let mut distinct: Vec<(Option<&str>, Vec<&str>, Value)> = Vec::new();
    for (operation, host, schema) in seen {
        match distinct
            .iter_mut()
            .find(|(o, _, s)| *o == operation && *s == schema)
        {
            Some((_, hosts, _)) => hosts.push(host),
            None => distinct.push((operation, vec![host], schema)),
        }
    }
    let name_hosts = many_hosts && distinct.len() > 1;
    let mut branches: Vec<Value> = distinct
        .into_iter()
        .map(|(operation, hosts, mut schema)| {
            let hosts = name_hosts.then(|| hosts.join(", "));
            let title = match (operation, hosts) {
                (Some(operation), Some(hosts)) => Some(format!("{operation} at {hosts}")),
                (Some(operation), None) => Some(operation.to_string()),
                (None, hosts) => hosts,
            };
            if let (Some(title), Value::Object(map)) = (title, &mut schema) {
                map.insert("title".to_string(), Value::String(title));
            }
            schema
        })
        .collect();
    if branches.len() == 1 {
        branches.remove(0)
    } else {
        json!({ "anyOf": branches })
    }
}

/// The `content` of a request or response: each media type with its combined schema.
fn render_content<'a>(
    bodies: impl Iterator<Item = (Option<&'a str>, &'a str, &'a MediaSchemas)>,
    many_hosts: bool,
) -> Map<String, Value> {
    let mut by_media: BTreeMap<&str, Vec<SeenSchema<'_>>> = BTreeMap::new();
    for (operation, host, media_map) in bodies {
        for (media_type, body) in media_map {
            let mut schema = if body.has_structured_schema {
                body.schema.to_openapi_value(0)
            } else {
                json!({})
            };
            if let Some(next_data) = &body.next_data {
                schema[NEXT_DATA_KEY] = next_data.to_openapi_value(0);
            }
            by_media
                .entry(media_type)
                .or_default()
                .push((operation, host, schema));
        }
    }
    by_media
        .into_iter()
        .map(|(media_type, seen)| {
            let schema = combine_schemas(seen, many_hosts);
            (media_type.to_string(), json!({ "schema": schema }))
        })
        .collect()
}

/// Render one method of one path from every host it was seen on (at least one).
fn render_openapi_operation(hosts: &[HostOperation<'_>], list_servers: bool) -> Value {
    let mut obj = Map::new();
    let many_hosts = hosts.len() > 1;
    if list_servers {
        let servers: Vec<Value> = hosts.iter().map(|(url, _)| json!({ "url": url })).collect();
        obj.insert("servers".to_string(), Value::Array(servers));
    }
    let graphql: BTreeSet<&String> = hosts
        .iter()
        .flat_map(|(_, op)| op.exchanges.keys().flatten())
        .collect();
    if !graphql.is_empty() {
        obj.insert("x-graphql-operations".to_string(), json!(graphql));
    }

    let mut params = Vec::new();
    // The same template has the same parameters on every host.
    for p in hosts.iter().take(1).flat_map(|(_, op)| &op.path_params) {
        let mut schema = Map::new();
        schema.insert("type".to_string(), Value::String(p.schema_type.clone()));
        if let Some(fmt) = &p.format {
            schema.insert("format".to_string(), Value::String(fmt.clone()));
        }
        params.push(json!({
            "name": p.name,
            "in": "path",
            "required": true,
            "schema": Value::Object(schema),
        }));
    }

    let mut query_params: BTreeMap<&str, Vec<SeenSchema<'_>>> = BTreeMap::new();
    for (host, op) in hosts {
        for (name, schema) in &op.query_params {
            query_params
                .entry(name)
                .or_default()
                .push((None, host, schema.to_openapi_value(0)));
        }
    }
    for (q_name, seen) in query_params {
        params.push(json!({
            "name": q_name,
            "in": "query",
            "required": false,
            "schema": combine_schemas(seen, many_hosts),
        }));
    }

    let header_params: BTreeSet<&String> =
        hosts.iter().flat_map(|(_, op)| &op.header_params).collect();
    for h_name in header_params {
        params.push(json!({
            "name": h_name,
            "in": "header",
            "required": false,
            "schema": { "type": "string" },
        }));
    }

    if !params.is_empty() {
        obj.insert("parameters".to_string(), Value::Array(params));
    }

    let exchanges = || {
        hosts.iter().flat_map(|(host, op)| {
            op.exchanges
                .iter()
                .map(move |(operation, schemas)| (operation.as_deref(), *host, schemas))
        })
    };
    let content = render_content(
        exchanges().map(|(operation, host, schemas)| (operation, host, &schemas.request)),
        many_hosts,
    );
    if !content.is_empty() {
        obj.insert("requestBody".to_string(), json!({ "content": content }));
    }

    let statuses: BTreeSet<u16> = hosts
        .iter()
        .flat_map(|(_, op)| op.observed_statuses.iter().copied())
        .collect();
    let mut responses = Map::new();
    for status in statuses {
        let mut resp_obj = Map::new();
        resp_obj.insert(
            "description".to_string(),
            Value::String(status_phrase(status).to_string()),
        );
        let content = render_content(
            exchanges().filter_map(|(operation, host, schemas)| {
                Some((operation, host, schemas.responses.get(&status)?))
            }),
            many_hosts,
        );
        if !content.is_empty() {
            resp_obj.insert("content".to_string(), Value::Object(content));
        }
        responses.insert(status.to_string(), Value::Object(resp_obj));
    }
    obj.insert("responses".to_string(), Value::Object(responses));

    Value::Object(obj)
}

const fn status_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        204 => "No Content",
        301 => "Moved Permanently",
        302 => "Found",
        304 => "Not Modified",
        307 => "Temporary Redirect",
        308 => "Permanent Redirect",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        422 => "Unprocessable Content",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "Observed response",
    }
}

/// Synthesize an OpenAPI 3.1.0 specification and safe read-only action catalog directly
/// from captured traffic stored in a Penta [`WorkspaceStore`] and optional [`BlobStore`].
pub fn synthesize_from_workspace_store(
    store: &WorkspaceStore,
    blobs: Option<&BlobStore>,
    limit: usize,
) -> Result<SynthesizedApiBundle, TrafficSchemaError> {
    let effective_limit = limit.min(MAX_SYNTH_EXCHANGES);
    let records = store
        .list_traffic(effective_limit)
        .map_err(|e| TrafficSchemaError::Store(e.to_string()))?;
    synthesize_openapi(&samples_from_records(records, blobs, usize::MAX).0)
}

/// The URL `record` was an exchange with.
#[must_use]
pub fn record_url(record: &TrafficRecord) -> String {
    let scheme = record.scheme.as_http_str().unwrap_or_else(|| {
        if record.host.ends_with(":443") {
            "https"
        } else {
            "http"
        }
    });
    let slash = if record.path.starts_with('/') {
        ""
    } else {
        "/"
    };
    format!("{scheme}://{}{slash}{}", record.host, record.path)
}

/// Load `records` with their bodies decoded, until those hold `max_body_bytes`; the exchanges
/// after that come without bodies, and their count is returned too.
pub(crate) fn samples_from_records(
    records: Vec<TrafficRecord>,
    blobs: Option<&BlobStore>,
    max_body_bytes: usize,
) -> (Vec<CapturedHttpSample>, usize) {
    let load = |hash: Option<&str>, headers: &HeaderList| {
        let raw = blobs
            .zip(hash)
            .and_then(|(blobs, hash)| blobs.get(hash).ok())
            .unwrap_or_default();
        let mut body = match headers.get_joined("content-encoding") {
            Some(encoding) => decode_http_body(Some(&encoding), &raw, DEFAULT_MAX_DECODED_BYTES)
                .map_or(raw, |decoded| decoded.bytes),
            None => raw,
        };
        // Of a page only this is read, and it stands at the end.
        if body.len() > MAX_BODY_BYTES
            && headers
                .get("content-type")
                .and_then(normalize_media_type)
                .is_some_and(|media_type| is_html_media_type(&media_type))
            && let Some(element) = next_data::element(&body)
        {
            body = body[element].to_vec();
        }
        // Enough to be counted as too large; the rest would only be held in memory.
        if body.len() > MAX_BODY_BYTES + 1 {
            body.truncate(MAX_BODY_BYTES + 1);
            body.shrink_to_fit();
        }
        body
    };
    let mut held = 0;
    let mut without_bodies = 0;
    let mut samples = Vec::with_capacity(records.len());
    for record in records {
        let url = record_url(&record);
        let request_headers =
            HeaderList::from_json(&record.request_headers_json).unwrap_or_default();
        let response_headers =
            HeaderList::from_json(&record.response_headers_json).unwrap_or_default();
        let (request_body, response_body) = if held < max_body_bytes {
            (
                load(record.request_blob_hash.as_deref(), &request_headers),
                load(record.response_blob_hash.as_deref(), &response_headers),
            )
        } else {
            without_bodies += 1;
            (Vec::new(), Vec::new())
        };
        held += request_body.len() + response_body.len();
        samples.push(CapturedHttpSample {
            method: record.method,
            url,
            request_headers: request_headers.into_iter().collect(),
            request_body,
            response_status: record.status_code,
            response_headers: response_headers.into_iter().collect(),
            response_body,
        });
    }
    (samples, without_bodies)
}

#[cfg(test)]
mod tests {
    use super::*;
    use domain::{TrafficRecord, TrafficScheme, TrafficState, TrafficTool};
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn a_page_keyed_by_email_address_does_not_stop_the_export() -> Result<(), TrafficSchemaError> {
        let page = |path: &str, data: &str| CapturedHttpSample {
            method: "GET".to_string(),
            url: format!("https://a.example/{path}"),
            request_headers: Vec::new(),
            request_body: Vec::new(),
            response_status: 200,
            response_headers: vec![("Content-Type".to_string(), "text/html".to_string())],
            response_body: format!(
                r#"<script id="__NEXT_DATA__">{{"props":{{{data}}},"page":"/{path}"}}</script>"#
            )
            .into_bytes(),
        };
        let bundle = synthesize_openapi(&[
            page("members", r#""ann@corp.example":{"age":3}"#),
            page("prices", r#""total":3"#),
        ])?;
        let schema = |path: &str| {
            bundle.openapi["paths"][path]["get"]["responses"]["200"]["content"]["text/html"]
                ["schema"]
                .clone()
        };
        assert_eq!(schema("/members"), json!({ "type": "string" }));
        assert_eq!(
            schema("/prices")["x-next-data"]["properties"]["total"]["type"],
            "integer"
        );
        Ok(())
    }

    #[test]
    fn a_credential_in_a_url_path_stays_out_of_the_specification() -> Result<(), TrafficSchemaError>
    {
        let bundle = synthesize_openapi(&[CapturedHttpSample {
            method: "GET".to_string(),
            url: "https://api.example.com/v1/x-api-key:Zq7Lm2Xa4Kp9".to_string(),
            request_headers: Vec::new(),
            request_body: Vec::new(),
            response_status: 200,
            response_headers: Vec::new(),
            response_body: Vec::new(),
        }])?;
        assert!(
            !bundle.openapi_json.contains("Zq7Lm2Xa4Kp9"),
            "{}",
            bundle.openapi_json
        );
        Ok(())
    }

    fn unique_tmp_dir(label: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        std::env::temp_dir().join(format!("penta-traffic-schema-{label}-{nanos}"))
    }

    fn json_depth(val: &Value) -> usize {
        match val {
            Value::Object(map) => {
                let mut best = 0;
                if let Some(Value::Object(props)) = map.get("properties") {
                    for child in props.values() {
                        best = best.max(1 + json_depth(child));
                    }
                }
                if let Some(items) = map.get("items") {
                    best = best.max(1 + json_depth(items));
                }
                best
            }
            _ => 0,
        }
    }

    fn assert_no_raw_value_keywords(val: &Value) {
        match val {
            Value::Object(map) => {
                for forbidden in ["example", "examples", "default", "enum", "const"] {
                    assert!(
                        !map.contains_key(forbidden),
                        "forbidden schema keyword '{forbidden}' must never be emitted"
                    );
                }
                for child in map.values() {
                    assert_no_raw_value_keywords(child);
                }
            }
            Value::Array(items) => {
                for item in items {
                    assert_no_raw_value_keywords(item);
                }
            }
            _ => {}
        }
    }

    #[test]
    fn path_param_folding_handles_uuids_digits_tokens_and_duplicates() {
        let folded = fold_path_template(
            "/api/v1/orgs/42/users/550e8400-e29b-41d4-a716-446655440000/orders/99/receipts/a1b2c3d4e5f6071890ab",
        );
        assert_eq!(
            folded.template,
            "/api/v1/orgs/{id}/users/{uuid}/orders/{id_2}/receipts/{token_id}"
        );
        assert_eq!(folded.params.len(), 4);
        assert_eq!(folded.params[0].name, "id");
        assert_eq!(folded.params[0].schema_type, "integer");
        assert_eq!(folded.params[1].name, "uuid");
        assert_eq!(folded.params[1].format.as_deref(), Some("uuid"));
        assert_eq!(folded.params[2].name, "id_2");
        assert_eq!(folded.params[3].name, "token_id");
        assert_eq!(folded.params[3].schema_type, "string");

        // Normal kebab-case slugs must NOT be over-folded.
        let static_slug = fold_path_template("/api/v2/oauth2-callback-url/user-profile-settings");
        assert_eq!(
            static_slug.template,
            "/api/v2/oauth2-callback-url/user-profile-settings"
        );
        assert!(static_slug.params.is_empty());

        // Base64 opaque token with padding folds cleanly.
        let b64 = fold_path_template("/tokens/YWJjZGVmZ2hpamtsbW5vcDEyMzQ=");
        assert_eq!(b64.template, "/tokens/{token_id}");
    }

    fn exchange(
        method: &str,
        url: &str,
        request_body: &str,
        status: u16,
        response_body: &str,
    ) -> CapturedHttpSample {
        let json_type = vec![("Content-Type".to_string(), "application/json".to_string())];
        CapturedHttpSample {
            method: method.to_string(),
            url: url.to_string(),
            request_headers: json_type.clone(),
            request_body: request_body.as_bytes().to_vec(),
            response_status: status,
            response_headers: json_type,
            response_body: response_body.as_bytes().to_vec(),
        }
    }

    fn path_keys(bundle: &SynthesizedApiBundle) -> Vec<&str> {
        bundle.openapi["paths"]
            .as_object()
            .map(|paths| paths.keys().map(String::as_str).collect())
            .unwrap_or_default()
    }

    /// The titled `anyOf` branches of a JSON body schema: title and property names.
    fn branches(content: &Value) -> Vec<(&str, Vec<&str>)> {
        content["application/json"]["schema"]["anyOf"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|branch| {
                let names = branch["properties"]
                    .as_object()
                    .map(|p| p.keys().map(String::as_str).collect())
                    .unwrap_or_default();
                (branch["title"].as_str().unwrap_or("untitled"), names)
            })
            .collect()
    }

    #[test]
    fn names_answered_with_the_same_record_fold_into_a_slug() -> Result<(), TrafficSchemaError> {
        // A map in the record has other keys for each user.
        let user = |name: &str, role: &str| {
            exchange(
                "GET",
                &format!("https://a.example/api/users/{name}"),
                "",
                200,
                &format!(r#"{{"id":1,"bio":"x","roles":{{"{role}":true}}}}"#),
            )
        };
        let mut samples = vec![
            user("alice", "r1"),
            user("bob", "r2"),
            user("me", "r3"),
            exchange(
                "GET",
                "https://a.example/api/users/search",
                "",
                200,
                r#"{"hits":[]}"#,
            ),
            // Has an id, but is no user.
            exchange(
                "GET",
                "https://a.example/api/users/settings",
                "",
                200,
                r#"{"id":9,"theme":"dark"}"#,
            ),
            exchange("DELETE", "https://a.example/api/users/alice", "", 204, ""),
            exchange(
                "GET",
                "https://a.example/api/users/alice/keys",
                "",
                403,
                "{}",
            ),
            // A record with a field of its own.
            exchange(
                "GET",
                "https://a.example/api/users/dave",
                "",
                200,
                r#"{"id":4,"bio":null,"roles":{},"company":{"name":"y"},"tags":[]}"#,
            ),
        ];
        // Two names are not enough.
        let two = synthesize_openapi(&samples)?;
        assert_eq!(two.stats.path_slugs_folded, 0);
        assert!(path_keys(&two).contains(&"/api/users/alice"));

        samples.push(user("carol", "r4"));
        let three = synthesize_openapi(&samples)?;
        assert_eq!(
            path_keys(&three),
            [
                "/api/users/me",
                "/api/users/search",
                "/api/users/settings",
                "/api/users/{slug}",
                "/api/users/{slug}/keys"
            ]
        );
        assert_eq!(three.stats.path_slugs_folded, 4);
        let item = &three.openapi["paths"]["/api/users/{slug}"];
        assert_eq!(item["get"]["parameters"][0]["name"], "slug");
        assert!(item["delete"].is_object());
        for name in ["alice", "bob", "carol", "dave"] {
            assert!(!three.openapi_json.contains(name));
            assert!(
                three
                    .read_only_catalog
                    .actions
                    .iter()
                    .all(|a| !a.path_template.contains(name) && !a.action_id.contains(name))
            );
        }

        samples.reverse();
        assert_eq!(
            synthesize_openapi(&samples)?.digest_blake3,
            three.digest_blake3
        );
        Ok(())
    }

    #[test]
    fn a_record_with_lists_folds_when_it_repeats_its_name() -> Result<(), TrafficSchemaError> {
        let samples: Vec<_> = ["red-shoe", "blue-hat", "old-bag"]
            .iter()
            .map(|slug| {
                exchange(
                    "GET",
                    &format!("https://a.example/shop/{slug}"),
                    "",
                    200,
                    &format!(r#"{{"slug":"{slug}","tags":[]}}"#),
                )
            })
            .collect();
        assert_eq!(path_keys(&synthesize_openapi(&samples)?), ["/shop/{slug}"]);
        Ok(())
    }

    #[test]
    fn endpoints_that_only_share_a_shape_do_not_fold() -> Result<(), TrafficSchemaError> {
        let record = r#"{"id":1,"name":"x"}"#;
        for (method, prefix, status, body) in [
            ("GET", "/api", 200, record),
            ("GET", "/v2", 200, record),
            ("GET", "", 200, record),
            ("GET", "/orgs/7", 200, record),
            ("GET", "/admin", 200, r#"{"items":[],"total":0}"#),
            ("GET", "/admin", 403, r#"{"error":"no","code":1}"#),
            ("GET", "/health", 200, r#"{"status":"ok"}"#),
            ("GET", "/admin", 200, r#"{"success":true,"message":"ok"}"#),
            ("GET", "/org", 200, r#"{"org":{"id":1},"items":[{"id":2}]}"#),
            ("GET", "/org", 200, r#"{"org":{"id":1},"total":3}"#),
            ("GET", "/org", 200, r#"{"id":1,"items":[]}"#),
            ("POST", "/users", 200, record),
        ] {
            let samples: Vec<_> = ["users", "roles", "groups"]
                .iter()
                .map(|name| {
                    let url = format!("https://a.example{prefix}/{name}");
                    exchange(method, &url, "", status, body)
                })
                .collect();
            let bundle = synthesize_openapi(&samples)?;
            assert_eq!(path_keys(&bundle).len(), 3, "{method} {prefix} {body}");
        }
        Ok(())
    }

    #[test]
    fn paths_that_differ_in_the_kind_of_parameter_are_one() -> Result<(), TrafficSchemaError> {
        let get = |url: &str| exchange("GET", url, "", 200, r#"{"id":1}"#);
        let uuid = "550e8400-e29b-41d4-a716-446655440000";
        let bundle = synthesize_openapi(&[
            get("https://a.example/users/alice"),
            get("https://a.example/users/bob"),
            get("https://a.example/users/carol"),
            get("https://a.example/users/42"),
            get("https://b.example/users/7"),
            get("https://a.example/orders/42/lines/1"),
            get(&format!("https://a.example/orders/{uuid}/lines/2")),
            get("https://a.example/orders/42"),
        ])?;
        assert_eq!(
            path_keys(&bundle),
            [
                "/orders/{id}",
                "/orders/{token_id}/lines/{id}",
                "/users/{slug}"
            ]
        );
        let users = &bundle.openapi["paths"]["/users/{slug}"]["get"];
        assert_eq!(users["servers"].as_array().map(Vec::len), Some(2));
        assert_eq!(users["parameters"][0]["schema"], json!({"type": "string"}));
        Ok(())
    }

    #[test]
    fn hosts_that_share_a_path_keep_their_own_schemas() -> Result<(), TrafficSchemaError> {
        let samples = [
            exchange(
                "GET",
                "https://a.example/users?page=1",
                "",
                200,
                r#"{"login":"x"}"#,
            ),
            exchange(
                "GET",
                "https://b.example/users?page=next",
                "",
                200,
                r#"{"total":1}"#,
            ),
            exchange("GET", "https://a.example/ping", "", 200, r#"{"up":true}"#),
            exchange("GET", "https://b.example/ping", "", 200, r#"{"up":true}"#),
            exchange("GET", "https://b.example/only", "", 200, r#"{"up":true}"#),
        ];
        let bundle = synthesize_openapi(&samples)?;
        let paths = &bundle.openapi["paths"];

        let users = &paths["/users"]["get"];
        assert_eq!(
            branches(&users["responses"]["200"]["content"]),
            [
                ("https://a.example", vec!["login"]),
                ("https://b.example", vec!["total"])
            ]
        );
        assert_eq!(
            users["parameters"][0]["schema"]["anyOf"][0]["type"],
            "integer"
        );
        assert_eq!(
            users["servers"],
            json!([{ "url": "https://a.example" }, { "url": "https://b.example" }])
        );
        // The same schema on both hosts stays one plain schema.
        let ping = &paths["/ping"]["get"]["responses"]["200"]["content"]["application/json"];
        assert_eq!(ping["schema"]["properties"]["up"]["type"], "boolean");
        assert!(ping["schema"].get("title").is_none());
        assert_eq!(
            paths["/only"]["get"]["servers"],
            json!([{ "url": "https://b.example" }])
        );
        // One host needs no servers of its own on each operation.
        let single = synthesize_openapi(&samples[..1])?;
        assert!(
            single.openapi["paths"]["/users"]["get"]
                .get("servers")
                .is_none()
        );
        Ok(())
    }

    #[test]
    fn graphql_operations_keep_their_own_requests_and_responses() -> Result<(), TrafficSchemaError>
    {
        let hash = "ab12cd34ef56".repeat(6)[..64].to_string();
        let post = |body: &str, response: &str| {
            exchange("POST", "https://a.example/graphql", body, 200, response)
        };
        let samples = [
            post(
                r#"{"operationName":"","query":"query GetUser($id: ID) { user(id: $id) { id } }","variables":{"id":"sekret"}}"#,
                r#"{"user":{}}"#,
            ),
            post(
                r#"{"operationName":"Purge","query":"mutation Purge { purge }"}"#,
                r#"{"purge":true}"#,
            ),
            post(
                r#"{"query":"{ me: viewer(token: \"sekret\") { id } }"}"#,
                r#"{"me":{}}"#,
            ),
            post(
                &format!(r#"{{"extensions":{{"persistedQuery":{{"sha256Hash":"{hash}"}}}}}}"#),
                r#"{"cart":{}}"#,
            ),
            post(
                r#"[{"operationName":"B"},{"operationName":"A"}]"#,
                r#"[{"a":1},{"b":1}]"#,
            ),
        ];
        let bundle = synthesize_openapi(&samples)?;
        let op = &bundle.openapi["paths"]["/graphql"]["post"];
        assert_eq!(
            branches(&op["responses"]["200"]["content"]),
            [
                ("GetUser", vec!["user"]),
                ("Purge", vec!["purge"]),
                ("[A, B]", vec![]),
                ("persisted ab12cd34ef56", vec!["cart"]),
                ("{ viewer }", vec!["me"]),
            ]
        );
        assert_eq!(
            branches(&op["requestBody"]["content"])[0],
            ("GetUser", vec!["operationName", "query", "variables"])
        );
        assert!(!bundle.openapi_json.contains("sekret"));

        // A search phrase in a REST body is no GraphQL operation.
        let rest = synthesize_openapi(&[exchange(
            "POST",
            "https://a.example/search",
            r#"{"query":"red shoes","operationName":"x"}"#,
            200,
            r#"{"hits":1}"#,
        )])?;
        let content = &rest.openapi["paths"]["/search"]["post"]["requestBody"]["content"];
        assert!(content["application/json"]["schema"].get("title").is_none());

        // Past the limit an operation's bodies are left out, not mixed into another's.
        let many: Vec<_> = (0..MAX_GRAPHQL_OPERATIONS + 3)
            .map(|i| {
                post(
                    &format!(r#"{{"operationName":"Op{i}"}}"#),
                    &format!(r#"{{"f{i}":1}}"#),
                )
            })
            .collect();
        let capped = synthesize_openapi(&many)?;
        assert_eq!(capped.stats.graphql_operations_dropped_by_cap, 3);
        let op = &capped.openapi["paths"]["/graphql"]["post"];
        let kept = branches(&op["responses"]["200"]["content"]);
        assert_eq!(kept.len(), MAX_GRAPHQL_OPERATIONS);
        assert!(kept.iter().all(|(_, properties)| properties.len() == 1));
        Ok(())
    }

    #[test]
    fn json_schema_merging_tracks_required_types_formats_and_enforces_depth_16()
    -> Result<(), Box<dyn std::error::Error>> {
        let s1 = CapturedHttpSample {
            method: "GET".to_string(),
            url: "https://api.example.com/v1/users/101?page=1&active=true&trace=550e8400-e29b-41d4-a716-446655440000".to_string(),
            request_headers: vec![("Accept".to_string(), "application/json".to_string())],
            request_body: Vec::new(),
            response_status: 200,
            response_headers: vec![(
                "Content-Type".to_string(),
                "application/json; charset=utf-8".to_string(),
            )],
            response_body: br#"{
                "id": "550e8400-e29b-41d4-a716-446655440000",
                "created_at": "2026-01-15T10:20:30Z",
                "client_ip": "192.0.2.10",
                "score": 10,
                "nickname": "alice-secret-value",
                "tags": ["alpha", "beta"]
            }"#
            .to_vec(),
        };
        let s2 = CapturedHttpSample {
            method: "GET".to_string(),
            url: "https://api.example.com/v1/users/202?page=2&active=false&trace=660e8400-e29b-41d4-a716-446655440001".to_string(),
            request_headers: vec![("Accept".to_string(), "application/json".to_string())],
            request_body: Vec::new(),
            response_status: 200,
            response_headers: vec![("Content-Type".to_string(), "application/json".to_string())],
            response_body: br#"{
                "id": "660e8400-e29b-41d4-a716-446655440001",
                "created_at": "2026-02-01T11:22:33.123+02:00",
                "client_ip": "198.51.100.7",
                "score": 12.5,
                "tags": ["gamma"]
            }"#
            .to_vec(),
        };

        let bundle = synthesize_openapi(&[s1, s2])?;
        assert_eq!(bundle.openapi["openapi"], "3.1.0");
        assert_no_raw_value_keywords(&bundle.openapi);
        assert!(!bundle.openapi_json.contains("alice-secret-value"));
        assert!(!bundle.openapi_json.contains("192.0.2.10"));
        assert!(!bundle.openapi_json.contains("550e8400"));

        let schema = &bundle.openapi["paths"]["/v1/users/{id}"]["get"]["responses"]["200"]["content"]
            ["application/json"]["schema"];
        assert_eq!(schema["type"], "object");
        assert_eq!(schema["properties"]["id"]["format"], "uuid");
        assert_eq!(schema["properties"]["created_at"]["format"], "date-time");
        assert_eq!(schema["properties"]["client_ip"]["format"], "ipv4");
        // integer + float merges cleanly into number.
        assert_eq!(schema["properties"]["score"]["type"], "number");
        assert_eq!(schema["properties"]["tags"]["type"], "array");
        assert_eq!(schema["properties"]["tags"]["items"]["type"], "string");

        // `nickname` was only in s1, so it must NOT be in `required`.
        let required: Vec<&str> = schema["required"]
            .as_array()
            .map(|arr| arr.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        assert!(required.contains(&"id"));
        assert!(required.contains(&"score"));
        assert!(!required.contains(&"nickname"));

        // Verify MAX_JSON_SCHEMA_DEPTH = 16 guard on a 25-level nested JSON payload.
        let mut deep = json!("leaf");
        for _ in 0..25 {
            deep = json!({ "nested": deep });
        }
        let deep_sample = CapturedHttpSample {
            method: "GET".to_string(),
            url: "https://api.example.com/v1/deep".to_string(),
            request_headers: Vec::new(),
            request_body: Vec::new(),
            response_status: 200,
            response_headers: vec![("Content-Type".to_string(), "application/json".to_string())],
            response_body: serde_json::to_vec(&deep)?,
        };
        let deep_bundle = synthesize_openapi(&[deep_sample])?;
        let deep_schema = &deep_bundle.openapi["paths"]["/v1/deep"]["get"]["responses"]["200"]["content"]
            ["application/json"]["schema"];
        let measured_depth = json_depth(deep_schema);
        assert!(
            measured_depth <= MAX_JSON_SCHEMA_DEPTH,
            "measured schema depth {measured_depth} exceeded MAX_JSON_SCHEMA_DEPTH ({MAX_JSON_SCHEMA_DEPTH})"
        );
        assert_eq!(measured_depth, MAX_JSON_SCHEMA_DEPTH);

        Ok(())
    }

    #[test]
    fn auth_cookie_secret_headers_and_pii_are_stripped_and_gate_fails_closed()
    -> Result<(), Box<dyn std::error::Error>> {
        let synthetic_stripe = format!("{}_{}_{}", "sk", "live", "0123456789abcdef0123456789");
        let synthetic_aws = format!("{}{}", "AKIA", "IOSFODNN7EXAMPLE");
        let synthetic_gh = format!("{}_{}", "ghp", "1234567890abcdef1234567890abcdef1234");
        let sample = CapturedHttpSample {
            method: "GET".to_string(),
            url: format!(
                "https://user:superpass@api.example.com/v1/accounts/alice@example.com?api_key={synthetic_stripe}&ssn=123-45-6789"
            ),
            request_headers: vec![
                (
                    "Authorization".to_string(),
                    "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc123def456"
                        .to_string(),
                ),
                (
                    "Cookie".to_string(),
                    "session=supersecretcookie123".to_string(),
                ),
                ("X-Api-Key".to_string(), synthetic_aws.clone()),
                ("X-CSRF-Token".to_string(), "csrf-val-999".to_string()),
                ("X-Session-Custom".to_string(), "sess-abc".to_string()),
                (
                    "X-Tenant-Id".to_string(),
                    "tenant-raw-value-must-not-appear".to_string(),
                ),
            ],
            request_body: Vec::new(),
            response_status: 200,
            response_headers: vec![
                (
                    "Set-Cookie".to_string(),
                    "sid=topsecret; HttpOnly".to_string(),
                ),
                ("Content-Type".to_string(), "application/json".to_string()),
            ],
            response_body: format!(r#"{{"email":"alice@example.com","token":"{synthetic_gh}"}}"#)
                .into_bytes(),
        };

        let bundle = synthesize_openapi(&[sample])?;
        assert!(bundle.stats.headers_stripped >= 6);
        for leaked in [
            "superpass",
            "eyJhbGciOiJIUzI1NiJ9",
            "supersecretcookie123",
            synthetic_aws.as_str(),
            "csrf-val-999",
            "sess-abc",
            "tenant-raw-value-must-not-appear",
            synthetic_stripe.as_str(),
            "123-45-6789",
            "alice@example.com",
            synthetic_gh.as_str(),
            "topsecret",
        ] {
            assert!(
                !bundle.openapi_json.contains(leaked),
                "sensitive material '{leaked}' leaked into OpenAPI JSON"
            );
        }

        // Sensitive header names must not appear as OpenAPI header parameters.
        let params = bundle.openapi["paths"]["/v1/accounts/{token_id}"]["get"]["parameters"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        let header_param_names: Vec<&str> = params
            .iter()
            .filter(|p| p["in"] == "header")
            .filter_map(|p| p["name"].as_str())
            .collect();
        assert_eq!(header_param_names, vec!["x-tenant-id"]);

        // Now prove the final Hard Zero-Leak Redaction Gate fails closed when a raw secret
        // or PII slips into a structural JSON property key (which is preserved by schema synthesis).
        let leaky_key_sample = CapturedHttpSample {
            method: "GET".to_string(),
            url: "https://api.example.com/v1/leak-test".to_string(),
            request_headers: Vec::new(),
            request_body: Vec::new(),
            response_status: 200,
            response_headers: vec![("Content-Type".to_string(), "application/json".to_string())],
            response_body: br#"{"AKIA9X7K2M4P8Q3R5T6V": true}"#.to_vec(),
        };
        let err = synthesize_openapi(&[leaky_key_sample]);
        assert!(
            matches!(err, Err(TrafficSchemaError::UnredactedSensitiveData { .. })),
            "expected UnredactedSensitiveData fail-closed error, got {err:?}"
        );

        let leaky_email_key = CapturedHttpSample {
            method: "GET".to_string(),
            url: "https://api.example.com/v1/email-key-leak".to_string(),
            request_headers: Vec::new(),
            request_body: Vec::new(),
            response_status: 200,
            response_headers: vec![("Content-Type".to_string(), "application/json".to_string())],
            response_body: br#"{"alice@example.com": 1}"#.to_vec(),
        };
        let err_email = synthesize_openapi(&[leaky_email_key]);
        assert!(matches!(
            err_email,
            Err(TrafficSchemaError::UnredactedSensitiveData { .. })
        ));

        Ok(())
    }

    #[test]
    fn read_only_catalog_strictly_whitelists_get_head_options_and_rejects_graphql_mutations()
    -> Result<(), Box<dyn std::error::Error>> {
        let samples = vec![
            CapturedHttpSample {
                method: "GET".to_string(),
                url: "https://api.example.com/v1/items/12".to_string(),
                request_headers: Vec::new(),
                request_body: Vec::new(),
                response_status: 200,
                response_headers: Vec::new(),
                response_body: Vec::new(),
            },
            CapturedHttpSample {
                method: "HEAD".to_string(),
                url: "https://api.example.com/v1/items/12".to_string(),
                request_headers: Vec::new(),
                request_body: Vec::new(),
                response_status: 200,
                response_headers: Vec::new(),
                response_body: Vec::new(),
            },
            CapturedHttpSample {
                method: "OPTIONS".to_string(),
                url: "https://api.example.com/v1/items/12".to_string(),
                request_headers: Vec::new(),
                request_body: Vec::new(),
                response_status: 204,
                response_headers: Vec::new(),
                response_body: Vec::new(),
            },
            CapturedHttpSample {
                method: "POST".to_string(),
                url: "https://api.example.com/v1/items".to_string(),
                request_headers: vec![("Content-Type".to_string(), "application/json".to_string())],
                request_body: br#"{"name":"widget"}"#.to_vec(),
                response_status: 201,
                response_headers: Vec::new(),
                response_body: Vec::new(),
            },
            CapturedHttpSample {
                method: "PUT".to_string(),
                url: "https://api.example.com/v1/items/12".to_string(),
                request_headers: Vec::new(),
                request_body: Vec::new(),
                response_status: 200,
                response_headers: Vec::new(),
                response_body: Vec::new(),
            },
            CapturedHttpSample {
                method: "PATCH".to_string(),
                url: "https://api.example.com/v1/items/12".to_string(),
                request_headers: Vec::new(),
                request_body: Vec::new(),
                response_status: 200,
                response_headers: Vec::new(),
                response_body: Vec::new(),
            },
            CapturedHttpSample {
                method: "DELETE".to_string(),
                url: "https://api.example.com/v1/items/12".to_string(),
                request_headers: Vec::new(),
                request_body: Vec::new(),
                response_status: 204,
                response_headers: Vec::new(),
                response_body: Vec::new(),
            },
            // GraphQL mutation smuggled over GET query params MUST be rejected!
            CapturedHttpSample {
                method: "GET".to_string(),
                url: "https://api.example.com/graphql-mut?query=%23+comment%0Amutation+DeleteItem(%24id%3AID!)%7BdeleteItem(id%3A%24id)%7Bok%7D%7D".to_string(),
                request_headers: Vec::new(),
                request_body: Vec::new(),
                response_status: 200,
                response_headers: Vec::new(),
                response_body: Vec::new(),
            },
            // Safe read-only GraphQL query over GET is allowed.
            CapturedHttpSample {
                method: "GET".to_string(),
                url: "https://api.example.com/graphql-ro?query=query+GetItem+%7B+item(tag%3A%22mutation%22)+%7B+id+%7D+%7D".to_string(),
                request_headers: Vec::new(),
                request_body: Vec::new(),
                response_status: 200,
                response_headers: Vec::new(),
                response_body: Vec::new(),
            },
        ];

        let bundle = synthesize_openapi(&samples)?;
        assert_eq!(bundle.stats.mutating_operations_excluded, 4);
        assert_eq!(bundle.stats.graphql_mutations_rejected, 1);

        let methods: Vec<&str> = bundle
            .read_only_catalog
            .actions
            .iter()
            .map(|a| a.method.as_str())
            .collect();
        assert!(
            methods
                .iter()
                .all(|m| matches!(*m, "GET" | "HEAD" | "OPTIONS")),
            "non-read-only methods leaked into catalog: {methods:?}"
        );

        let paths: Vec<&str> = bundle
            .read_only_catalog
            .actions
            .iter()
            .map(|a| a.path_template.as_str())
            .collect();
        assert!(!paths.contains(&"/graphql-mut"));
        assert!(paths.contains(&"/graphql-ro"));
        assert_eq!(bundle.read_only_catalog.actions.len(), 4);

        // Determinism check: reversed sample order produces identical digest.
        let mut reversed = samples;
        reversed.reverse();
        let bundle_rev = synthesize_openapi(&reversed)?;
        assert_eq!(bundle.digest_blake3, bundle_rev.digest_blake3);
        assert_eq!(
            bundle.read_only_catalog.digest_blake3,
            bundle_rev.read_only_catalog.digest_blake3
        );
        assert_eq!(bundle.digest_blake3.len(), 64);

        Ok(())
    }

    #[test]
    fn workspace_store_end_to_end_synthesis_reads_records_and_blobs()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = unique_tmp_dir("e2e");
        let blobs = BlobStore::open(dir.join("blobs"))?;
        let store = WorkspaceStore::open_in_memory()?;

        let resp_body =
            br#"{"invoice_id":"550e8400-e29b-41d4-a716-446655440000","total":42,"paid":true}"#;
        let resp_hash = blobs.put(resp_body, &domain::blobs::pin())?;

        let mut req_headers = HeaderList::new();
        req_headers.push("Authorization", "Bearer super-secret-jwt-token");
        req_headers.push("X-Correlation-Id", "corr-12345");

        let mut resp_headers = HeaderList::new();
        resp_headers.push("Content-Type", "application/json");
        resp_headers.push("Set-Cookie", "sid=secret_session");

        store.record_traffic(&TrafficRecord {
            request_body_missing: false,
            id: 0,
            timestamp_ms: 1_700_000_000_000,
            method: "GET".to_string(),
            host: "127.0.0.1:8080".to_string(),
            path: "/api/v1/invoices/777?expand=lines".to_string(),
            status_code: 200,
            request_blob_hash: None,
            response_blob_hash: Some(resp_hash),
            request_headers_json: req_headers.to_json(),
            response_headers_json: resp_headers.to_json(),
            scheme: TrafficScheme::Http,
            tool: TrafficTool::Proxy,
            http_version: "HTTP/1.1".to_string(),
            state: TrafficState::Complete,
            state_reason: String::new(),
        })?;

        let post_req_hash = blobs.put(br#"{"amount":99}"#, &domain::blobs::pin())?;
        store.record_traffic(&TrafficRecord {
            request_body_missing: false,
            id: 0,
            timestamp_ms: 1_700_000_001_000,
            method: "POST".to_string(),
            host: "127.0.0.1:8080".to_string(),
            path: "/api/v1/invoices".to_string(),
            status_code: 201,
            request_blob_hash: Some(post_req_hash),
            response_blob_hash: None,
            request_headers_json: r#"{"content-type":"application/json"}"#.to_string(),
            response_headers_json: "{}".to_string(),
            scheme: TrafficScheme::Http,
            tool: TrafficTool::Proxy,
            http_version: "HTTP/1.1".to_string(),
            state: TrafficState::Complete,
            state_reason: String::new(),
        })?;

        let bundle = synthesize_from_workspace_store(&store, Some(&blobs), 100)?;
        assert_eq!(bundle.stats.exchanges_inspected, 2);
        assert_eq!(bundle.stats.path_templates_synthesized, 2);
        assert_eq!(bundle.stats.read_only_actions_emitted, 1);
        assert_eq!(bundle.stats.mutating_operations_excluded, 1);
        assert!(bundle.stats.headers_stripped >= 2);

        let inv_schema = &bundle.openapi["paths"]["/api/v1/invoices/{id}"]["get"]["responses"]["200"]
            ["content"]["application/json"]["schema"];
        assert_eq!(inv_schema["properties"]["invoice_id"]["format"], "uuid");
        assert_eq!(inv_schema["properties"]["total"]["type"], "integer");
        assert_eq!(inv_schema["properties"]["paid"]["type"], "boolean");

        assert!(!bundle.openapi_json.contains("super-secret-jwt-token"));
        assert!(!bundle.openapi_json.contains("secret_session"));
        assert!(!bundle.openapi_json.contains("corr-12345"));
        assert!(!bundle.openapi_json.contains("lines"));

        let action = &bundle.read_only_catalog.actions[0];
        assert_eq!(action.method, "GET");
        assert_eq!(action.origin, "http://127.0.0.1:8080");
        assert_eq!(action.path_template, "/api/v1/invoices/{id}");
        assert_eq!(action.safe_headers, vec!["x-correlation-id".to_string()]);
        assert_eq!(action.query_params.len(), 1);
        assert_eq!(action.query_params[0].name, "expand");

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn enforces_object_props_body_bytes_path_templates_and_exchange_bounds()
    -> Result<(), Box<dyn std::error::Error>> {
        // 1. MAX_OBJECT_PROPS = 128 cap
        let mut wide_map = Map::new();
        for i in 0..200 {
            wide_map.insert(format!("prop_{i:03}"), json!(i));
        }
        let wide_sample = CapturedHttpSample {
            method: "GET".to_string(),
            url: "https://api.example.com/v1/wide".to_string(),
            request_headers: Vec::new(),
            request_body: Vec::new(),
            response_status: 200,
            response_headers: vec![("Content-Type".to_string(), "application/json".to_string())],
            response_body: serde_json::to_vec(&Value::Object(wide_map))?,
        };
        let wide_bundle = synthesize_openapi(&[wide_sample])?;
        let props = wide_bundle.openapi["paths"]["/v1/wide"]["get"]["responses"]["200"]["content"]
            ["application/json"]["schema"]["properties"]
            .as_object()
            .map_or(0, Map::len);
        assert_eq!(props, MAX_OBJECT_PROPS);

        // 2. MAX_BODY_BYTES = 256 KiB oversize skip
        let mut big_body = Vec::with_capacity(MAX_BODY_BYTES + 128);
        big_body.extend_from_slice(br#"{"data":""#);
        big_body.resize(MAX_BODY_BYTES + 64, b'a');
        big_body.extend_from_slice(br#""}"#);
        let big_sample = CapturedHttpSample {
            method: "GET".to_string(),
            url: "https://api.example.com/v1/oversize".to_string(),
            request_headers: Vec::new(),
            request_body: Vec::new(),
            response_status: 200,
            response_headers: vec![("Content-Type".to_string(), "application/json".to_string())],
            response_body: big_body,
        };
        let big_bundle = synthesize_openapi(&[big_sample])?;
        assert_eq!(big_bundle.stats.bodies_skipped_oversize, 1);

        // 3. MAX_PATH_TEMPLATES = 512 cap
        let many_paths: Vec<CapturedHttpSample> = (0..(MAX_PATH_TEMPLATES + 25))
            .map(|i| CapturedHttpSample {
                method: "GET".to_string(),
                url: format!("https://api.example.com/v1/route-{i}"),
                request_headers: Vec::new(),
                request_body: Vec::new(),
                response_status: 200,
                response_headers: Vec::new(),
                response_body: Vec::new(),
            })
            .collect();
        let capped = synthesize_openapi(&many_paths)?;
        assert_eq!(capped.stats.path_templates_synthesized, MAX_PATH_TEMPLATES);
        assert_eq!(capped.stats.path_templates_dropped_by_cap, 25);

        // 4. MAX_SYNTH_EXCHANGES = 5_000 truncation
        let too_many: Vec<CapturedHttpSample> = (0..(MAX_SYNTH_EXCHANGES + 10))
            .map(|_| CapturedHttpSample {
                method: "GET".to_string(),
                url: "https://api.example.com/v1/ping".to_string(),
                request_headers: Vec::new(),
                request_body: Vec::new(),
                response_status: 200,
                response_headers: Vec::new(),
                response_body: Vec::new(),
            })
            .collect();
        let truncated = synthesize_openapi(&too_many)?;
        assert_eq!(truncated.stats.exchanges_inspected, MAX_SYNTH_EXCHANGES);
        assert_eq!(truncated.stats.exchanges_truncated, 10);

        Ok(())
    }

    #[test]
    fn synthesized_openapi_3_1_roundtrips_through_api_import_and_known_secrets_gate()
    -> Result<(), Box<dyn std::error::Error>> {
        let sample = CapturedHttpSample {
            method: "GET".to_string(),
            url: "https://api.example.com/v1/projects/550e8400-e29b-41d4-a716-446655440000"
                .to_string(),
            request_headers: Vec::new(),
            request_body: Vec::new(),
            response_status: 200,
            response_headers: vec![("Content-Type".to_string(), "application/json".to_string())],
            response_body: br#"{"id":"550e8400-e29b-41d4-a716-446655440000","name":"demo"}"#
                .to_vec(),
        };
        let bundle = synthesize_openapi(&[sample])?;

        // Re-import into Penta's own OpenAPI importer to validate structural conformance.
        let imported = crate::api_import::import_api_schema(
            &bundle.openapi_json,
            "https://api.example.com",
            None,
        )?;
        assert_eq!(imported.endpoints.len(), 1);
        assert_eq!(imported.endpoints[0].method, "GET");
        assert_eq!(imported.endpoints[0].path, "/v1/projects/{uuid}");

        // Caller-supplied known vault secret in a JSON property key MUST fail closed.
        let secret_key_sample = CapturedHttpSample {
            method: "GET".to_string(),
            url: "https://api.example.com/v1/vault-check".to_string(),
            request_headers: Vec::new(),
            request_body: Vec::new(),
            response_status: 200,
            response_headers: vec![("Content-Type".to_string(), "application/json".to_string())],
            response_body: br#"{"vault_canary_xyz_9876": 1}"#.to_vec(),
        };
        let err = synthesize_openapi_with_known_secrets(
            &[secret_key_sample],
            &["vault_canary_xyz_9876".to_string()],
        );
        assert!(matches!(
            err,
            Err(TrafficSchemaError::UnredactedSensitiveData { .. })
        ));

        // GraphQL mutation bypass regressions: `$query` variable, `Query` type, `query` op name,
        // input-object default value inside `(...)`, and directive object argument inside `(...)`
        for bypass_doc in [
            "mutation UpdateSearch($query: String!) { updateSearch(q: $query) { ok } }",
            "mutation($x: Query) { deleteAll { ok } }",
            "mutation query { deleteAll { ok } }",
            "query ReadFirst { ok } mutation ($query: Query) @auth { purge { ok } }",
            "mutation($input: FilterInput = { a: 1 }) { deleteAll(input: $input) { ok } }",
            "mutation @auth(policy: { role: \"admin\" }) { deleteAll { ok } }",
        ] {
            assert!(
                is_graphql_mutation_document(bypass_doc),
                "must detect GraphQL mutation bypass: {bypass_doc}"
            );
        }
        // Read-only GraphQL queries/fragments naming `mutation` must NOT false-positive.
        for benign_doc in [
            "query mutation { viewer { id } }",
            "fragment mutation on User { id } query Read { viewer { ...mutation } }",
        ] {
            assert!(
                !is_graphql_mutation_document(benign_doc),
                "must not false-positive on read-only GraphQL document: {benign_doc}"
            );
        }

        Ok(())
    }
}

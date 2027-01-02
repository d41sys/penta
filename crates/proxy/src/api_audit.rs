//! OWASP API Security Top 10 (2023) Passive Auditor, Linear `O(N)` Bounded GraphQL
//! Security Inspector, and Scope-Gated Live Active Probes (`#154`).
//!
//! # Security & Resource Invariants
//! - Passive analysis caps body inspection at [`MAX_API_AUDIT_BODY_BYTES`] (`512 KiB`) and
//!   walks JSON iteratively with depth `<= 16` and node budget `<= 4_096` (`CWE-400`).
//! - Sensitive header values (`Authorization`, `Cookie`, `Set-Cookie`, `X-API-Key`, etc.) and
//!   raw request/response bodies are masked in [`fmt::Debug`] and NEVER emitted in finding
//!   `evidence` strings.
//! - GraphQL inspection is strictly linear `O(N)` with hard byte and token caps and iterative
//!   3-color DFS fragment cycle detection (zero recursive stack growth).
//! - Live active probes enforce fail-closed [`ScopePolicy::evaluate_url`] (including
//!   `passive_only_lock` on mutating `POST` probes), dial-time [`PinnedResolver::resolve_and_pin`],
//!   disabled system proxies, disabled redirects, and streaming `resp.chunk()` body reads capped
//!   at `256 KiB`.

use crate::credential_names::{is_credential_name, is_secret_in_url};
use std::collections::{BTreeSet, HashMap};
use std::fmt;
use std::time::Duration;

use domain::HeaderList;
use policy::{ActionRisk, DnsPinError, PinnedResolver, PolicyDecision, ScopePolicy};
use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;
use url::Url;

use crate::audit_config::action_risk_for_method;
use crate::dial::{self, RouteError};
use crate::reach::TargetTimeouts;
use crate::upstream::Upstream;

/// Maximum request or response body bytes inspected during passive API auditing (`512 KiB`).
pub const MAX_API_AUDIT_BODY_BYTES: usize = 512 * 1024;

/// Maximum JSON nesting depth traversed during passive BOPLA / mass-assignment inspection.
pub const MAX_API_JSON_DEPTH: usize = 16;

/// Maximum JSON nodes visited per body during passive BOPLA / mass-assignment inspection.
pub const MAX_API_JSON_NODES: usize = 4_096;

/// JSON array item threshold above which unpaginated/un-rate-limited responses trigger API4.
pub const API4_ARRAY_ITEM_THRESHOLD: usize = 50;

/// Response byte threshold (`128 KiB`) above which unpaginated/un-rate-limited JSON array
/// responses trigger API4.
pub const API4_LARGE_RESPONSE_BYTES: usize = 128 * 1024;

/// Default maximum GraphQL document size in bytes (`64 KiB`).
pub const DEFAULT_GRAPHQL_MAX_DOCUMENT_BYTES: usize = 64 * 1024;

/// Default maximum GraphQL lexer token budget.
pub const DEFAULT_GRAPHQL_MAX_TOKENS: usize = 8_192;

/// Default maximum GraphQL selection set nesting depth.
pub const DEFAULT_GRAPHQL_MAX_DEPTH: usize = 8;

/// Default maximum GraphQL aliases per document.
pub const DEFAULT_GRAPHQL_MAX_ALIASES: usize = 15;

/// Default maximum GraphQL JSON batch entries per request.
pub const DEFAULT_GRAPHQL_MAX_BATCH_SIZE: usize = 10;

/// Hard upper bound for active probe response body reads (`256 KiB`).
pub const MAX_API_PROBE_RESPONSE_BYTES: usize = 256 * 1024;

/// Default timeout for live active API probes (`5 seconds`).
pub const DEFAULT_API_PROBE_TIMEOUT_MS: u64 = 5_000;

/// Minimum clamped timeout for live active API probes (`100 ms`).
pub const MIN_API_PROBE_TIMEOUT_MS: u64 = 100;

/// Maximum clamped timeout for live active API probes (`30 seconds`).
pub const MAX_API_PROBE_TIMEOUT_MS: u64 = 30_000;

/// Benign reserved RFC 2606 origin sent during live CORS reflection probes.
pub const UNTRUSTED_CORS_PROBE_ORIGIN: &str = "https://untrusted-origin.example";

/// Body of the GraphQL introspection probe (a read-only `__schema` query). Named, as some servers
/// refuse an anonymous operation.
pub const GRAPHQL_INTROSPECTION_PROBE_BODY: &str =
    r#"{"query":"query Types { __schema { queryType { name } types { name } } }"}"#;

const SENSITIVE_RESPONSE_JSON_KEYS: &[&str] = &[
    "passwordhash",
    "secretkey",
    "apisecret",
    "privatekey",
    "ssn",
    "creditcard",
    "internalrole",
    "issuperadmin",
    "totpsecret",
    "resettoken",
];

const PRIVILEGED_MASS_ASSIGNMENT_KEYS: &[&str] = &[
    "role",
    "roles",
    "isadmin",
    "permissions",
    "accountbalance",
    "tier",
    "verified",
    "ownerid",
];

const RATE_LIMIT_HEADERS: &[&str] = &["x-ratelimit-limit", "ratelimit-limit", "retry-after"];

const PAGINATION_HEADERS: &[&str] = &["link", "x-next-page", "x-total-count"];

const AUTH_HEADERS: &[&str] = &["authorization", "cookie", "x-api-key"];

const OVERRIDE_HEADERS: &[&str] = &[
    "x-http-method-override",
    "x-method-override",
    "x-original-url",
    "x-rewrite-url",
];

const ADMIN_PATH_SEGMENTS: &[&str] = &["admin", "internal", "actuator", "manage"];

const SHADOW_VERSION_SEGMENTS: &[&str] = &["v0", "beta", "alpha", "dev", "staging"];

const EXPOSED_SPEC_SUFFIXES: &[&str] = &[
    "/swagger.json",
    "/openapi.json",
    "/api-docs",
    "/graphiql",
    "/playground",
];

/// Query parameters that are a finding whatever their value.
const SENSITIVE_QUERY_CREDENTIAL_KEYS: &[&str] = &[
    "password",
    "passwd",
    "access_token",
    "api_key",
    "apikey",
    "secret",
    "jwt",
    "auth_token",
];

const VERBOSE_ERROR_MARKERS: &[(&str, &str)] = &[
    ("stacktrace", "stackTrace"),
    ("stack_trace", "stack_trace"),
    ("traceback", "traceback"),
    ("sqlstate[", "SQLSTATE["),
    ("at java.", "at java."),
    ("goroutine ", "goroutine "),
];

// ============================================================================
// 1. Types & Error
// ============================================================================

/// Errors produced by GraphQL security inspection and scope-gated active API probes.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ApiAuditError {
    #[error("GraphQL document exceeds maximum byte size ({size} > {max})")]
    DocumentTooLarge { size: usize, max: usize },
    #[error("GraphQL document exceeds maximum token budget ({count} > {max})")]
    TokenLimitExceeded { count: usize, max: usize },
    #[error("invalid GraphQL document: {0}")]
    InvalidGraphQl(String),
    #[error("invalid target URL '{url}': {reason}")]
    InvalidUrl { url: String, reason: String },
    #[error("scope policy denied '{url}': {reason}")]
    ScopeDenied { url: String, reason: String },
    #[error("DNS resolver initialization failed: {0}")]
    ResolverInit(String),
    #[error("DNS pinning blocked '{host}': {reason}")]
    DnsPinFailed { host: String, reason: String },
    #[error("HTTP transport error for '{url}': {reason}")]
    Transport { url: String, reason: String },
    #[error("HTTP probe timed out for '{url}'")]
    Timeout { url: String },
}

/// OWASP API Security Top 10 (2023) category classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OwaspApiCategory {
    Api1Bola,
    Api2BrokenAuth,
    Api3BoplaMassAssignment,
    Api4UnrestrictedResourceConsumption,
    Api5Bfla,
    Api8SecurityMisconfiguration,
    Api9ImproperInventoryManagement,
}

impl OwaspApiCategory {
    /// Return the canonical OWASP API Top 10 (2023) identifier string.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Api1Bola => "API1:2023",
            Self::Api2BrokenAuth => "API2:2023",
            Self::Api3BoplaMassAssignment => "API3:2023",
            Self::Api4UnrestrictedResourceConsumption => "API4:2023",
            Self::Api5Bfla => "API5:2023",
            Self::Api8SecurityMisconfiguration => "API8:2023",
            Self::Api9ImproperInventoryManagement => "API9:2023",
        }
    }
}

/// Severity assigned to an [`ApiAuditFinding`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApiAuditSeverity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

/// Recorded HTTP API request/response exchange inspected by passive rules.
///
/// Custom [`fmt::Debug`] redacts sensitive authentication/cookie header values and omits
/// raw request/response body payloads to prevent credential leakage in logs.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiExchange {
    pub method: String,
    pub url: String,
    #[serde(default)]
    pub request_headers: HeaderList,
    #[serde(default)]
    pub request_body: Vec<u8>,
    pub response_status: u16,
    #[serde(default)]
    pub response_headers: HeaderList,
    #[serde(default)]
    pub response_body: Vec<u8>,
}

impl fmt::Debug for ApiExchange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let req_headers = redact_headers_for_debug(&self.request_headers);
        let resp_headers = redact_headers_for_debug(&self.response_headers);
        f.debug_struct("ApiExchange")
            .field("method", &self.method)
            .field("url", &sanitize_url_for_display(&self.url))
            .field("request_headers", &req_headers)
            .field("request_body_len", &self.request_body.len())
            .field("response_status", &self.response_status)
            .field("response_headers", &resp_headers)
            .field("response_body_len", &self.response_body.len())
            .finish()
    }
}

/// Structured security finding produced by passive OWASP API auditing, GraphQL inspection,
/// or live active API probes.
///
/// `evidence` strictly redacts sensitive header and JSON field values.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiAuditFinding {
    pub rule_id: String,
    pub owasp_category: OwaspApiCategory,
    pub cwe: String,
    pub severity: ApiAuditSeverity,
    pub title: String,
    pub evidence: String,
    pub remediation: String,
}

// ============================================================================
// 2. Passive OWASP API Top 10 (2023) Analyzer
// ============================================================================

/// Passively analyze an HTTP API exchange against OWASP API Security Top 10 (2023) checks.
///
/// Body parsing is strictly capped at [`MAX_API_AUDIT_BODY_BYTES`] (`512 KiB`), and JSON
/// traversal is iteratively bounded (`depth <= 16`, `nodes <= 4_096`).
#[must_use]
pub fn analyze_api_exchange_passive(exchange: &ApiExchange) -> Vec<ApiAuditFinding> {
    let mut findings = Vec::new();
    let method_upper = exchange.method.trim().to_ascii_uppercase();
    let parsed_url = Url::parse(&exchange.url).ok();

    let req_body = bounded_slice(&exchange.request_body, MAX_API_AUDIT_BODY_BYTES);
    let resp_body = bounded_slice(&exchange.response_body, MAX_API_AUDIT_BODY_BYTES);
    let req_json = serde_json::from_slice::<Value>(req_body).ok();
    let resp_json = serde_json::from_slice::<Value>(resp_body).ok();

    // API1:2023 Broken Object Level Authorization (BOLA)
    check_api1_bola(
        &method_upper,
        parsed_url.as_ref(),
        exchange.response_status,
        resp_json.as_ref(),
        &mut findings,
    );

    // API2:2023 Broken Authentication (credentials in URL query parameters)
    check_api2_query_credentials(parsed_url.as_ref(), &mut findings);

    // API3:2023 Broken Object Property Level Authorization (BOPLA) & Mass Assignment
    check_api3_bopla_and_mass_assignment(
        &method_upper,
        req_json.as_ref(),
        resp_json.as_ref(),
        &mut findings,
    );

    // API4:2023 Unrestricted Resource Consumption
    check_api4_unrestricted_resource_consumption(
        exchange.response_status,
        &exchange.response_headers,
        &exchange.response_body,
        resp_body,
        resp_json.as_ref(),
        &mut findings,
    );

    // API5:2023 Broken Function Level Authorization (BFLA)
    check_api5_bfla(
        parsed_url.as_ref(),
        &exchange.request_headers,
        exchange.response_status,
        &mut findings,
    );

    // API8:2023 Security Misconfiguration (CORS, stack traces, GraphQL field suggestions)
    check_api8_cors(
        parsed_url.as_ref(),
        &exchange.request_headers,
        &exchange.response_headers,
        &mut findings,
    );
    check_api8_verbose_errors(
        exchange.response_status,
        resp_body,
        resp_json.as_ref(),
        &mut findings,
    );
    check_api8_graphql_field_suggestions(
        parsed_url.as_ref(),
        resp_body,
        resp_json.as_ref(),
        &mut findings,
    );

    // API9:2023 Improper Inventory Management
    check_api9_inventory_management(
        parsed_url.as_ref(),
        exchange.response_status,
        &exchange.response_headers,
        &mut findings,
    );

    findings
}

fn check_api1_bola(
    method_upper: &str,
    parsed_url: Option<&Url>,
    response_status: u16,
    resp_json: Option<&Value>,
    findings: &mut Vec<ApiAuditFinding>,
) {
    if !matches!(method_upper, "GET" | "PUT" | "PATCH" | "DELETE") || response_status != 200 {
        return;
    }
    if !matches!(resp_json, Some(Value::Object(_))) {
        return;
    }
    let Some(url) = parsed_url else {
        return;
    };

    let mut indicators: Vec<String> = Vec::new();

    if let Some(segments) = url.path_segments() {
        let mut prev_segment: Option<&str> = None;
        for seg in segments {
            if is_predictable_sequential_int(seg)
                && prev_segment.is_some_and(|p| p.starts_with(|c: char| c.is_ascii_alphabetic()))
            {
                let parent = prev_segment.unwrap_or("");
                indicators.push(format!("path segment '/{parent}/<int>'"));
                break;
            }
            if !seg.is_empty() {
                prev_segment = Some(seg);
            }
        }
    }

    for (k, v) in url.query_pairs() {
        let norm_key = k.to_ascii_lowercase();
        let looks_like_id_key = norm_key == "id"
            || norm_key.ends_with("_id")
            || norm_key.ends_with("-id")
            || (k.len() > 2 && k.ends_with("Id"))
            || matches!(
                norm_key.as_str(),
                "userid"
                    | "accountid"
                    | "orderid"
                    | "customerid"
                    | "orgid"
                    | "tenantid"
                    | "memberid"
                    | "invoiceid"
            );
        if looks_like_id_key && is_predictable_sequential_int(&v) {
            indicators.push(format!("query parameter '{k}=<int>'"));
            break;
        }
    }

    if !indicators.is_empty() {
        findings.push(ApiAuditFinding {
            rule_id: "API1-BOLA-SEQUENTIAL-ID".to_string(),
            owasp_category: OwaspApiCategory::Api1Bola,
            cwe: "CWE-639".to_string(),
            severity: ApiAuditSeverity::Medium,
            title: "Predictable sequential integer object identifier in API endpoint".to_string(),
            evidence: format!(
                "{method_upper} returned 200 OK JSON object using {}",
                indicators.join(" and ")
            ),
            remediation: "Enforce per-object ownership and authorization checks on every request, and prefer opaque non-sequential identifiers (such as UUIDv4/ULID) for externally addressable resources.".to_string(),
        });
    }
}

fn check_api2_query_credentials(parsed_url: Option<&Url>, findings: &mut Vec<ApiAuditFinding>) {
    let Some(url) = parsed_url else {
        return;
    };
    let mut matched_keys = BTreeSet::new();
    for (k, v) in url.query_pairs() {
        if v.trim().is_empty() {
            continue;
        }
        if SENSITIVE_QUERY_CREDENTIAL_KEYS.contains(&k.trim().to_ascii_lowercase().as_str())
            || is_secret_in_url(&k, &v)
        {
            matched_keys.insert(k.into_owned());
        }
    }
    if !matched_keys.is_empty() {
        let keys: Vec<String> = matched_keys.into_iter().collect();
        findings.push(ApiAuditFinding {
            rule_id: "API2-CREDENTIAL-IN-QUERY".to_string(),
            owasp_category: OwaspApiCategory::Api2BrokenAuth,
            cwe: "CWE-598".to_string(),
            severity: ApiAuditSeverity::High,
            title: "Authentication material transmitted in URL query string".to_string(),
            evidence: format!(
                "sensitive query parameter key(s): {} (values redacted)",
                keys.join(", ")
            ),
            remediation: "Pass tokens and credentials exclusively via HTTP headers (such as Authorization) or secure HttpOnly cookies rather than URL query parameters.".to_string(),
        });
    }
}

fn check_api3_bopla_and_mass_assignment(
    method_upper: &str,
    req_json: Option<&Value>,
    resp_json: Option<&Value>,
    findings: &mut Vec<ApiAuditFinding>,
) {
    if let Some(val) = resp_json {
        let matched = collect_matching_json_keys_bounded(
            val,
            SENSITIVE_RESPONSE_JSON_KEYS,
            MAX_API_JSON_DEPTH,
            MAX_API_JSON_NODES,
        );
        if !matched.is_empty() {
            let keys: Vec<String> = matched.into_iter().collect();
            findings.push(ApiAuditFinding {
                rule_id: "API3-BOPLA-SENSITIVE-RESPONSE-FIELDS".to_string(),
                owasp_category: OwaspApiCategory::Api3BoplaMassAssignment,
                cwe: "CWE-213".to_string(),
                severity: ApiAuditSeverity::High,
                title: "Sensitive internal properties exposed in JSON API response".to_string(),
                evidence: format!(
                    "response JSON contains sensitive field key(s): {} (values redacted)",
                    keys.join(", ")
                ),
                remediation: "Use explicit response DTOs / allowlisted serializers and strip credential hashes, secrets, PII, and internal privilege flags before serialization.".to_string(),
            });
        }
    }

    if matches!(method_upper, "POST" | "PUT" | "PATCH")
        && let Some(val) = req_json
    {
        let matched = collect_matching_json_keys_bounded(
            val,
            PRIVILEGED_MASS_ASSIGNMENT_KEYS,
            MAX_API_JSON_DEPTH,
            MAX_API_JSON_NODES,
        );
        if !matched.is_empty() {
            let keys: Vec<String> = matched.into_iter().collect();
            findings.push(ApiAuditFinding {
                rule_id: "API3-MASS-ASSIGNMENT-REQUEST-FIELDS".to_string(),
                owasp_category: OwaspApiCategory::Api3BoplaMassAssignment,
                cwe: "CWE-915".to_string(),
                severity: ApiAuditSeverity::Medium,
                title: "Privileged fields supplied in mutating JSON request body".to_string(),
                evidence: format!(
                    "{method_upper} JSON body includes privileged field key(s): {} (values redacted)",
                    keys.join(", ")
                ),
                remediation: "Bind request payloads strictly to allowlisted input DTOs and reject or ignore client-supplied privilege, ownership, verification, and balance fields.".to_string(),
            });
        }
    }
}

fn check_api4_unrestricted_resource_consumption(
    response_status: u16,
    response_headers: &HeaderList,
    raw_resp_body: &[u8],
    bounded_resp_body: &[u8],
    resp_json: Option<&Value>,
    findings: &mut Vec<ApiAuditFinding>,
) {
    if response_status != 200 {
        return;
    }
    let has_rate_limit = RATE_LIMIT_HEADERS
        .iter()
        .any(|h| response_headers.get(h).is_some());
    let has_pagination = PAGINATION_HEADERS
        .iter()
        .any(|h| response_headers.get(h).is_some());
    if has_rate_limit || has_pagination {
        return;
    }

    let total_bytes = raw_resp_body.len();
    match resp_json {
        Some(Value::Array(items)) => {
            if items.len() > API4_ARRAY_ITEM_THRESHOLD || total_bytes > API4_LARGE_RESPONSE_BYTES {
                findings.push(ApiAuditFinding {
                    rule_id: "API4-UNBOUNDED-JSON-COLLECTION".to_string(),
                    owasp_category: OwaspApiCategory::Api4UnrestrictedResourceConsumption,
                    cwe: "CWE-770".to_string(),
                    severity: ApiAuditSeverity::Medium,
                    title: "Large unpaginated JSON array returned without rate-limit headers"
                        .to_string(),
                    evidence: format!(
                        "200 OK JSON array with {} items ({} bytes) lacks rate-limit and pagination headers",
                        items.len(),
                        total_bytes
                    ),
                    remediation: "Enforce server-side page size limits, return cursor/Link pagination headers, and advertise/enforce per-client rate limits (RateLimit-Limit / Retry-After).".to_string(),
                });
            }
        }
        None if total_bytes > MAX_API_AUDIT_BODY_BYTES
            && looks_like_json_array(bounded_resp_body) =>
        {
            findings.push(ApiAuditFinding {
                rule_id: "API4-UNBOUNDED-JSON-COLLECTION".to_string(),
                owasp_category: OwaspApiCategory::Api4UnrestrictedResourceConsumption,
                cwe: "CWE-770".to_string(),
                severity: ApiAuditSeverity::Medium,
                title: "Oversized unpaginated JSON array returned without rate-limit headers"
                    .to_string(),
                evidence: format!(
                    "200 OK JSON array response ({total_bytes} bytes, exceeds {MAX_API_AUDIT_BODY_BYTES}-byte inspection cap) lacks rate-limit and pagination headers"
                ),
                remediation: "Enforce server-side page size limits, return cursor/Link pagination headers, and advertise/enforce per-client rate limits.".to_string(),
            });
        }
        _ => {}
    }
}

fn check_api5_bfla(
    parsed_url: Option<&Url>,
    request_headers: &HeaderList,
    response_status: u16,
    findings: &mut Vec<ApiAuditFinding>,
) {
    if (200..300).contains(&response_status)
        && let Some(url) = parsed_url
        && is_admin_or_management_path(url.path())
    {
        let has_auth = AUTH_HEADERS
            .iter()
            .any(|h| request_headers.get(h).is_some_and(|v| !v.trim().is_empty()));
        if !has_auth {
            findings.push(ApiAuditFinding {
                rule_id: "API5-BFLA-UNAUTHENTICATED-ADMIN-PATH".to_string(),
                owasp_category: OwaspApiCategory::Api5Bfla,
                cwe: "CWE-285".to_string(),
                severity: ApiAuditSeverity::High,
                title: "Administrative or internal API endpoint succeeded without credentials"
                    .to_string(),
                evidence: format!(
                    "path '{}' returned HTTP {response_status} without Authorization, Cookie, or X-API-Key header",
                    url.path()
                ),
                remediation: "Deny administrative, actuator, and internal endpoints by default and enforce role-based function-level authorization on every route.".to_string(),
            });
        }
    }

    let mut found_overrides: Vec<String> = Vec::new();
    for hdr in OVERRIDE_HEADERS {
        if let Some((orig_name, _)) = get_header_entry_ci(request_headers, hdr) {
            found_overrides.push(orig_name.to_string());
        }
    }
    if !found_overrides.is_empty() {
        findings.push(ApiAuditFinding {
            rule_id: "API5-BFLA-METHOD-OR-URL-OVERRIDE".to_string(),
            owasp_category: OwaspApiCategory::Api5Bfla,
            cwe: "CWE-285".to_string(),
            severity: ApiAuditSeverity::Medium,
            title: "HTTP verb or path override header present in API request".to_string(),
            evidence: format!(
                "request contains override header(s): {}",
                found_overrides.join(", ")
            ),
            remediation: "Disable HTTP method and URL rewrite override headers at the gateway and application layer, or ensure authorization runs after final route/method resolution.".to_string(),
        });
    }
}

fn check_api8_cors(
    parsed_url: Option<&Url>,
    request_headers: &HeaderList,
    response_headers: &HeaderList,
    findings: &mut Vec<ApiAuditFinding>,
) {
    let Some(acao_raw) = response_headers.get("access-control-allow-origin") else {
        return;
    };
    let acao = acao_raw.trim();
    let allow_creds = response_headers
        .get("access-control-allow-credentials")
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("true"));

    if acao == "*" && allow_creds {
        findings.push(ApiAuditFinding {
            rule_id: "API8-CORS-WILDCARD-CREDENTIALS".to_string(),
            owasp_category: OwaspApiCategory::Api8SecurityMisconfiguration,
            cwe: "CWE-942".to_string(),
            severity: ApiAuditSeverity::High,
            title: "CORS wildcard Access-Control-Allow-Origin combined with credentials".to_string(),
            evidence: "Access-Control-Allow-Origin: * with Access-Control-Allow-Credentials: true"
                .to_string(),
            remediation: "Never combine wildcard CORS with Access-Control-Allow-Credentials: true; validate Origin against an explicit allowlist of trusted origins.".to_string(),
        });
        return;
    }

    let req_origin = request_headers.get("origin").map(str::trim);

    if acao.eq_ignore_ascii_case("null")
        && (req_origin.is_some_and(|o| o.eq_ignore_ascii_case("null")) || allow_creds)
    {
        findings.push(ApiAuditFinding {
            rule_id: "API8-CORS-NULL-ORIGIN".to_string(),
            owasp_category: OwaspApiCategory::Api8SecurityMisconfiguration,
            cwe: "CWE-942".to_string(),
            severity: if allow_creds {
                ApiAuditSeverity::High
            } else {
                ApiAuditSeverity::Medium
            },
            title: "CORS policy reflects or trusts the 'null' Origin".to_string(),
            evidence: format!(
                "Access-Control-Allow-Origin: null (Access-Control-Allow-Credentials={allow_creds})"
            ),
            remediation: "Reject 'Origin: null' in CORS middleware; sandboxed iframes and local documents can forge null origins.".to_string(),
        });
        return;
    }

    if let Some(origin) = req_origin
        && allow_creds
        && acao.eq_ignore_ascii_case(origin)
        && !is_same_origin(origin, parsed_url)
    {
        findings.push(ApiAuditFinding {
            rule_id: "API8-CORS-REFLECTED-ORIGIN-CREDENTIALS".to_string(),
            owasp_category: OwaspApiCategory::Api8SecurityMisconfiguration,
            cwe: "CWE-942".to_string(),
            severity: ApiAuditSeverity::High,
            title: "CORS echoes cross-origin request Origin with credentials enabled".to_string(),
            evidence: format!(
                "Access-Control-Allow-Origin echoed cross-origin '{}' with Access-Control-Allow-Credentials: true",
                sanitize_origin_for_evidence(origin)
            ),
            remediation: "Validate the request Origin against a strict static allowlist before setting Access-Control-Allow-Origin and Access-Control-Allow-Credentials.".to_string(),
        });
    }
}

fn check_api8_verbose_errors(
    response_status: u16,
    resp_body: &[u8],
    resp_json: Option<&Value>,
    findings: &mut Vec<ApiAuditFinding>,
) {
    if resp_body.is_empty() {
        return;
    }
    let is_error_context = response_status >= 400
        || resp_json.is_some_and(|v| {
            v.as_object().is_some_and(|obj| {
                obj.keys().any(|k| {
                    let lk = k.to_ascii_lowercase();
                    matches!(
                        lk.as_str(),
                        "error"
                            | "errors"
                            | "exception"
                            | "stacktrace"
                            | "stack_trace"
                            | "traceback"
                    )
                })
            })
        });
    if !is_error_context {
        return;
    }

    let body_lower = String::from_utf8_lossy(resp_body).to_ascii_lowercase();
    let mut matched_markers: Vec<&'static str> = Vec::new();
    for &(needle, label) in VERBOSE_ERROR_MARKERS {
        if body_lower.contains(needle) {
            matched_markers.push(label);
        }
    }
    if !matched_markers.is_empty() {
        findings.push(ApiAuditFinding {
            rule_id: "API8-VERBOSE-ERROR-LEAKAGE".to_string(),
            owasp_category: OwaspApiCategory::Api8SecurityMisconfiguration,
            cwe: "CWE-209".to_string(),
            severity: ApiAuditSeverity::Medium,
            title: "Verbose debug or stack-trace details leaked in API response".to_string(),
            evidence: format!(
                "HTTP {response_status} response contains diagnostic marker(s): {}",
                matched_markers.join(", ")
            ),
            remediation: "Disable debug error pages and stack-trace serialization in production; return generic error envelopes with opaque correlation IDs.".to_string(),
        });
    }
}

fn check_api8_graphql_field_suggestions(
    parsed_url: Option<&Url>,
    resp_body: &[u8],
    resp_json: Option<&Value>,
    findings: &mut Vec<ApiAuditFinding>,
) {
    if resp_body.is_empty() {
        return;
    }
    let is_graphql_error = resp_json.is_some_and(|v| {
        v.get("errors")
            .and_then(Value::as_array)
            .is_some_and(|errs| !errs.is_empty())
    }) || parsed_url
        .is_some_and(|u| u.path().to_ascii_lowercase().contains("graphql"));

    if !is_graphql_error {
        return;
    }

    let body_lower = String::from_utf8_lossy(resp_body).to_ascii_lowercase();
    if body_lower.contains("did you mean") {
        findings.push(ApiAuditFinding {
            rule_id: "API8-GRAPHQL-FIELD-SUGGESTIONS".to_string(),
            owasp_category: OwaspApiCategory::Api8SecurityMisconfiguration,
            cwe: "CWE-209".to_string(),
            severity: ApiAuditSeverity::Low,
            title: "GraphQL error response leaks schema field suggestions".to_string(),
            evidence: "GraphQL error payload contains 'Did you mean' field suggestion hint"
                .to_string(),
            remediation: "Disable GraphQL field suggestion hints in production error formatters so unauthenticated callers cannot enumerate schema fields.".to_string(),
        });
    }
}

fn check_api9_inventory_management(
    parsed_url: Option<&Url>,
    response_status: u16,
    response_headers: &HeaderList,
    findings: &mut Vec<ApiAuditFinding>,
) {
    if !(200..300).contains(&response_status) {
        return;
    }
    let Some(url) = parsed_url else {
        return;
    };
    let path_lower = url.path().to_ascii_lowercase();
    let trimmed_path = path_lower.trim_end_matches('/');

    let mut reasons: Vec<String> = Vec::new();

    for suffix in EXPOSED_SPEC_SUFFIXES {
        if trimmed_path == *suffix || trimmed_path.ends_with(suffix) {
            reasons.push(format!(
                "exposed API specification/console endpoint '{suffix}'"
            ));
            break;
        }
    }

    let segments: Vec<&str> = trimmed_path.split('/').filter(|s| !s.is_empty()).collect();

    for seg in &segments {
        if SHADOW_VERSION_SEGMENTS.contains(seg) {
            reasons.push(format!("shadow/pre-release API version segment '/{seg}/'"));
            break;
        }
    }

    let has_deprecation_header =
        response_headers.get("deprecation").is_some() || response_headers.get("sunset").is_some();
    if has_deprecation_header && segments.iter().any(|s| *s == "v1" || s.starts_with('v')) {
        reasons
            .push("deprecated API version active alongside Deprecation/Sunset header".to_string());
    }

    if !reasons.is_empty() {
        findings.push(ApiAuditFinding {
            rule_id: "API9-IMPROPER-API-INVENTORY".to_string(),
            owasp_category: OwaspApiCategory::Api9ImproperInventoryManagement,
            cwe: "CWE-1059".to_string(),
            severity: ApiAuditSeverity::Medium,
            title: "Deprecated, shadow, or exposed API specification endpoint detected".to_string(),
            evidence: format!(
                "path '{}' returned HTTP {response_status}: {}",
                url.path(),
                reasons.join("; ")
            ),
            remediation: "Retire deprecated/shadow API versions, restrict interactive consoles (GraphiQL/Playground) and OpenAPI specs to authorized internal environments, and maintain an authoritative API inventory.".to_string(),
        });
    }
}

// ============================================================================
// 3. Linear O(N) Bounded GraphQL Query Security Inspector
// ============================================================================

/// Resource and complexity bounds enforced by [`analyze_graphql_document`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphQlAuditLimits {
    pub max_document_bytes: usize,
    pub max_tokens: usize,
    pub max_depth: usize,
    pub max_aliases: usize,
    pub max_batch_size: usize,
}

impl Default for GraphQlAuditLimits {
    fn default() -> Self {
        Self {
            max_document_bytes: DEFAULT_GRAPHQL_MAX_DOCUMENT_BYTES,
            max_tokens: DEFAULT_GRAPHQL_MAX_TOKENS,
            max_depth: DEFAULT_GRAPHQL_MAX_DEPTH,
            max_aliases: DEFAULT_GRAPHQL_MAX_ALIASES,
            max_batch_size: DEFAULT_GRAPHQL_MAX_BATCH_SIZE,
        }
    }
}

/// Structural security metrics and OWASP findings produced by [`analyze_graphql_document`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphQlAnalysis {
    pub max_depth: usize,
    pub alias_count: usize,
    pub operation_count: usize,
    pub batch_size: usize,
    pub fragment_count: usize,
    pub has_fragment_cycle: bool,
    pub uses_introspection: bool,
    pub token_count: usize,
    pub findings: Vec<ApiAuditFinding>,
}

/// Inspect a raw GraphQL document or JSON GraphQL envelope/batch in linear `O(N)` time
/// with strict byte/token budgets and zero recursive parsing.
pub fn analyze_graphql_document(
    doc: &str,
    limits: &GraphQlAuditLimits,
) -> Result<GraphQlAnalysis, ApiAuditError> {
    if doc.len() > limits.max_document_bytes {
        return Err(ApiAuditError::DocumentTooLarge {
            size: doc.len(),
            max: limits.max_document_bytes,
        });
    }

    let trimmed = doc.trim();
    if trimmed.is_empty() {
        return Err(ApiAuditError::InvalidGraphQl(
            "GraphQL document is empty".to_string(),
        ));
    }

    let (batch_size, queries) = extract_graphql_queries(trimmed)?;

    let mut total_tokens = 0usize;
    let mut overall_max_depth = 0usize;
    let mut overall_aliases = 0usize;
    let mut overall_operations = 0usize;
    let mut overall_fragments = 0usize;
    let mut overall_has_cycle = false;
    let mut overall_introspection = false;

    for query in &queries {
        let remaining_tokens = limits.max_tokens.saturating_sub(total_tokens);
        let tokens = lex_graphql_linear(query, remaining_tokens, total_tokens, limits.max_tokens)?;
        total_tokens = total_tokens.saturating_add(tokens.len());

        let single = analyze_graphql_tokens(&tokens);
        overall_max_depth = overall_max_depth.max(single.max_depth);
        overall_aliases = overall_aliases.saturating_add(single.alias_count);
        overall_operations = overall_operations.saturating_add(single.operation_count);
        overall_fragments = overall_fragments.saturating_add(single.fragment_count);
        overall_has_cycle |= single.has_fragment_cycle;
        overall_introspection |= single.uses_introspection;
    }

    let mut findings = Vec::new();

    if overall_has_cycle {
        findings.push(ApiAuditFinding {
            rule_id: "API4-GRAPHQL-FRAGMENT-CYCLE".to_string(),
            owasp_category: OwaspApiCategory::Api4UnrestrictedResourceConsumption,
            cwe: "CWE-674".to_string(),
            severity: ApiAuditSeverity::High,
            title: "Circular GraphQL fragment definitions detected".to_string(),
            evidence: format!(
                "fragment cycle detected across {overall_fragments} fragment definition(s)"
            ),
            remediation: "Reject cyclic GraphQL fragment spreads during validation (GraphQL spec §5.5.2.2) before query planning or execution.".to_string(),
        });
    }

    if overall_max_depth > limits.max_depth {
        findings.push(ApiAuditFinding {
            rule_id: "API4-GRAPHQL-EXCESSIVE-DEPTH".to_string(),
            owasp_category: OwaspApiCategory::Api4UnrestrictedResourceConsumption,
            cwe: "CWE-770".to_string(),
            severity: ApiAuditSeverity::High,
            title: "GraphQL query selection depth exceeds safe limit".to_string(),
            evidence: format!(
                "selection set nesting depth {overall_max_depth} exceeds configured maximum {}",
                limits.max_depth
            ),
            remediation: "Enforce a strict GraphQL query depth limit (e.g. <= 8) and query cost analysis before execution.".to_string(),
        });
    }

    if overall_aliases > limits.max_aliases {
        findings.push(ApiAuditFinding {
            rule_id: "API4-GRAPHQL-ALIAS-BATCHING".to_string(),
            owasp_category: OwaspApiCategory::Api4UnrestrictedResourceConsumption,
            cwe: "CWE-770".to_string(),
            severity: ApiAuditSeverity::High,
            title: "GraphQL alias count exceeds safe batching limit".to_string(),
            evidence: format!(
                "detected {overall_aliases} field alias(es), exceeding configured maximum {}",
                limits.max_aliases
            ),
            remediation: "Cap total field aliases per GraphQL operation and count aliased resolver invocations against per-client rate limits.".to_string(),
        });
    }

    if batch_size > limits.max_batch_size {
        findings.push(ApiAuditFinding {
            rule_id: "API4-GRAPHQL-JSON-BATCHING".to_string(),
            owasp_category: OwaspApiCategory::Api4UnrestrictedResourceConsumption,
            cwe: "CWE-770".to_string(),
            severity: ApiAuditSeverity::Medium,
            title: "GraphQL JSON batch size exceeds safe limit".to_string(),
            evidence: format!(
                "JSON batch array contains {batch_size} operations, exceeding configured maximum {}",
                limits.max_batch_size
            ),
            remediation: "Disable HTTP JSON query batching or cap batch length strictly and charge each batched operation against rate limits.".to_string(),
        });
    }

    if overall_introspection {
        findings.push(ApiAuditFinding {
            rule_id: "API8-GRAPHQL-INTROSPECTION".to_string(),
            owasp_category: OwaspApiCategory::Api8SecurityMisconfiguration,
            cwe: "CWE-200".to_string(),
            severity: ApiAuditSeverity::Medium,
            title: "GraphQL schema introspection query detected".to_string(),
            evidence: "document references GraphQL introspection meta-field (__schema or __type)"
                .to_string(),
            remediation: "Disable GraphQL introspection (__schema / __type) in production environments or restrict it strictly to authenticated internal roles.".to_string(),
        });
    }

    Ok(GraphQlAnalysis {
        max_depth: overall_max_depth,
        alias_count: overall_aliases,
        operation_count: overall_operations,
        batch_size,
        fragment_count: overall_fragments,
        has_fragment_cycle: overall_has_cycle,
        uses_introspection: overall_introspection,
        token_count: total_tokens,
        findings,
    })
}

fn extract_graphql_queries(trimmed: &str) -> Result<(usize, Vec<String>), ApiAuditError> {
    if trimmed.starts_with('[') {
        let value: Value = serde_json::from_str(trimmed).map_err(|e| {
            ApiAuditError::InvalidGraphQl(format!("malformed GraphQL JSON batch array: {e}"))
        })?;
        let Some(entries) = value.as_array() else {
            return Err(ApiAuditError::InvalidGraphQl(
                "expected JSON array for GraphQL batch".to_string(),
            ));
        };
        if entries.is_empty() {
            return Err(ApiAuditError::InvalidGraphQl(
                "GraphQL JSON batch array is empty".to_string(),
            ));
        }
        let mut queries = Vec::with_capacity(entries.len());
        for entry in entries {
            if let Some(q) = entry.get("query").and_then(Value::as_str) {
                queries.push(q.to_string());
            }
        }
        return Ok((entries.len(), queries));
    }

    if trimmed.starts_with('{')
        && let Ok(Value::Object(map)) = serde_json::from_str::<Value>(trimmed)
    {
        if let Some(q) = map.get("query").and_then(Value::as_str) {
            return Ok((1, vec![q.to_string()]));
        }
        return Err(ApiAuditError::InvalidGraphQl(
            "JSON GraphQL envelope is missing a string 'query' field".to_string(),
        ));
    }

    Ok((1, vec![trimmed.to_string()]))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GqlToken<'a> {
    Name(&'a str),
    String,
    Number,
    Spread,
    LBrace,
    RBrace,
    LParen,
    RParen,
    LBracket,
    RBracket,
    Colon,
    At,
    Equals,
    Other,
}

fn lex_graphql_linear<'a>(
    input: &'a str,
    remaining_budget: usize,
    prior_tokens: usize,
    global_max_tokens: usize,
) -> Result<Vec<GqlToken<'a>>, ApiAuditError> {
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut tokens = Vec::new();

    while i < len {
        let b = bytes[i];

        // Ignored whitespace and commas (GraphQL insignificant punctuation).
        if matches!(b, b' ' | b'\t' | b'\n' | b'\r' | b',') {
            i += 1;
            continue;
        }
        // UTF-8 BOM (EF BB BF).
        if b == 0xEF && i + 2 < len && bytes[i + 1] == 0xBB && bytes[i + 2] == 0xBF {
            i += 3;
            continue;
        }

        // Line comment: '#' until newline or EOF.
        if b == b'#' {
            i += 1;
            while i < len && bytes[i] != b'\n' && bytes[i] != b'\r' {
                i += 1;
            }
            continue;
        }

        // Block string: """ ... """
        if b == b'"' && i + 2 < len && bytes[i + 1] == b'"' && bytes[i + 2] == b'"' {
            i += 3;
            while i < len {
                if bytes[i] == b'\\'
                    && i + 3 < len
                    && bytes[i + 1] == b'"'
                    && bytes[i + 2] == b'"'
                    && bytes[i + 3] == b'"'
                {
                    i += 4;
                    continue;
                }
                if bytes[i] == b'"' && i + 2 < len && bytes[i + 1] == b'"' && bytes[i + 2] == b'"' {
                    i += 3;
                    break;
                }
                let step = input[i..].chars().next().map_or(1, char::len_utf8);
                i += step;
            }
            push_token(
                &mut tokens,
                GqlToken::String,
                remaining_budget,
                prior_tokens,
                global_max_tokens,
            )?;
            continue;
        }

        // Single-line quoted string: "..."
        if b == b'"' {
            i += 1;
            while i < len {
                let cur = bytes[i];
                if cur == b'\\' {
                    i += 1;
                    if i < len {
                        let step = input[i..].chars().next().map_or(1, char::len_utf8);
                        i += step;
                    }
                    continue;
                }
                if cur == b'"' {
                    i += 1;
                    break;
                }
                if cur == b'\n' || cur == b'\r' {
                    break;
                }
                let step = input[i..].chars().next().map_or(1, char::len_utf8);
                i += step;
            }
            push_token(
                &mut tokens,
                GqlToken::String,
                remaining_budget,
                prior_tokens,
                global_max_tokens,
            )?;
            continue;
        }

        // Spread operator: ...
        if b == b'.' && i + 2 < len && bytes[i + 1] == b'.' && bytes[i + 2] == b'.' {
            i += 3;
            push_token(
                &mut tokens,
                GqlToken::Spread,
                remaining_budget,
                prior_tokens,
                global_max_tokens,
            )?;
            continue;
        }

        // Single-character punctuators.
        let punct = match b {
            b'{' => Some(GqlToken::LBrace),
            b'}' => Some(GqlToken::RBrace),
            b'(' => Some(GqlToken::LParen),
            b')' => Some(GqlToken::RParen),
            b'[' => Some(GqlToken::LBracket),
            b']' => Some(GqlToken::RBracket),
            b':' => Some(GqlToken::Colon),
            b'@' => Some(GqlToken::At),
            b'=' => Some(GqlToken::Equals),
            b'!' | b'$' | b'&' | b'|' => Some(GqlToken::Other),
            _ => None,
        };
        if let Some(tok) = punct {
            i += 1;
            push_token(
                &mut tokens,
                tok,
                remaining_budget,
                prior_tokens,
                global_max_tokens,
            )?;
            continue;
        }

        // Identifier / Name: [A-Za-z_][A-Za-z0-9_]*
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            i += 1;
            while i < len && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            push_token(
                &mut tokens,
                GqlToken::Name(&input[start..i]),
                remaining_budget,
                prior_tokens,
                global_max_tokens,
            )?;
            continue;
        }

        // Numeric literal: -?[0-9]+(\.[0-9]+)?([eE][+-]?[0-9]+)?
        if b.is_ascii_digit() || (b == b'-' && i + 1 < len && bytes[i + 1].is_ascii_digit()) {
            i += 1;
            while i < len
                && (bytes[i].is_ascii_digit()
                    || matches!(bytes[i], b'.' | b'e' | b'E' | b'+' | b'-'))
            {
                i += 1;
            }
            push_token(
                &mut tokens,
                GqlToken::Number,
                remaining_budget,
                prior_tokens,
                global_max_tokens,
            )?;
            continue;
        }

        // Unknown UTF-8 character: consume cleanly without panicking.
        let step = input[i..].chars().next().map_or(1, char::len_utf8);
        i += step;
        push_token(
            &mut tokens,
            GqlToken::Other,
            remaining_budget,
            prior_tokens,
            global_max_tokens,
        )?;
    }

    Ok(tokens)
}

fn push_token<'a>(
    tokens: &mut Vec<GqlToken<'a>>,
    token: GqlToken<'a>,
    remaining_budget: usize,
    prior_tokens: usize,
    global_max_tokens: usize,
) -> Result<(), ApiAuditError> {
    if tokens.len() >= remaining_budget {
        return Err(ApiAuditError::TokenLimitExceeded {
            count: prior_tokens.saturating_add(tokens.len()).saturating_add(1),
            max: global_max_tokens,
        });
    }
    tokens.push(token);
    Ok(())
}

#[derive(Debug, Default)]
struct SelectionBodyMetrics {
    local_max_depth: usize,
    local_aliases: usize,
    uses_introspection: bool,
    /// `(fragment_name, base_depth_at_spread_site)`
    spreads: Vec<(String, usize)>,
}

struct SingleQueryMetrics {
    max_depth: usize,
    alias_count: usize,
    operation_count: usize,
    fragment_count: usize,
    has_fragment_cycle: bool,
    uses_introspection: bool,
}

fn analyze_graphql_tokens(tokens: &[GqlToken<'_>]) -> SingleQueryMetrics {
    let mut operations: Vec<SelectionBodyMetrics> = Vec::new();
    let mut fragments: Vec<(String, SelectionBodyMetrics)> = Vec::new();
    let mut fragment_index: HashMap<String, usize> = HashMap::new();

    let mut idx = 0usize;
    let len = tokens.len();

    while idx < len {
        match tokens[idx] {
            GqlToken::LBrace => {
                // Shorthand anonymous query: `{ ... }`
                let metrics = parse_selection_set_iterative(tokens, &mut idx);
                operations.push(metrics);
            }
            GqlToken::Name("query" | "mutation" | "subscription") => {
                idx += 1;
                // Optional operation name
                if matches!(tokens.get(idx), Some(GqlToken::Name(_))) {
                    idx += 1;
                }
                // Optional variable definitions `(...)`
                if matches!(tokens.get(idx), Some(GqlToken::LParen)) {
                    skip_balanced_parens(tokens, &mut idx);
                }
                // Optional directives
                skip_directives(tokens, &mut idx);
                if matches!(tokens.get(idx), Some(GqlToken::LBrace)) {
                    let metrics = parse_selection_set_iterative(tokens, &mut idx);
                    operations.push(metrics);
                }
            }
            GqlToken::Name("fragment") => {
                idx += 1;
                let frag_name = match tokens.get(idx) {
                    Some(GqlToken::Name(name)) => {
                        idx += 1;
                        (*name).to_string()
                    }
                    _ => continue,
                };
                if matches!(tokens.get(idx), Some(GqlToken::Name("on"))) {
                    idx += 1;
                    if matches!(tokens.get(idx), Some(GqlToken::Name(_))) {
                        idx += 1;
                    }
                }
                skip_directives(tokens, &mut idx);
                if matches!(tokens.get(idx), Some(GqlToken::LBrace)) {
                    let metrics = parse_selection_set_iterative(tokens, &mut idx);
                    let pos = fragments.len();
                    fragment_index.entry(frag_name.clone()).or_insert(pos);
                    fragments.push((frag_name, metrics));
                }
            }
            GqlToken::Name(
                "type" | "interface" | "input" | "enum" | "union" | "scalar" | "schema"
                | "directive" | "extend",
            ) => {
                // Skip SDL top-level definition cleanly without miscounting as executable.
                idx += 1;
                while idx < len {
                    match tokens[idx] {
                        GqlToken::LBrace => {
                            skip_balanced_braces(tokens, &mut idx);
                            break;
                        }
                        GqlToken::LParen => skip_balanced_parens(tokens, &mut idx),
                        GqlToken::Name(
                            "query" | "mutation" | "subscription" | "fragment" | "type"
                            | "interface" | "input" | "enum" | "union" | "scalar" | "schema"
                            | "directive" | "extend",
                        ) => break,
                        _ => idx += 1,
                    }
                }
            }
            _ => {
                idx += 1;
            }
        }
    }

    let frag_count = fragments.len();
    let (frag_resolved_depth, frag_resolved_aliases, frag_resolved_introspection, has_cycle) =
        resolve_fragment_graph_iterative(&fragments, &fragment_index);

    let mut max_depth = 0usize;
    let mut uses_introspection = false;
    let mut referenced_frags = vec![false; frag_count];
    let mut reach_stack: Vec<usize> = Vec::new();
    let mut alias_count = 0usize;

    for op in &operations {
        max_depth = max_depth.max(op.local_max_depth);
        uses_introspection |= op.uses_introspection;
        alias_count = alias_count.saturating_add(op.local_aliases);

        for (frag_name, base_depth) in &op.spreads {
            if let Some(&f_idx) = fragment_index.get(frag_name) {
                if !referenced_frags[f_idx] {
                    referenced_frags[f_idx] = true;
                    reach_stack.push(f_idx);
                }
                max_depth = max_depth.max(base_depth.saturating_add(frag_resolved_depth[f_idx]));
                uses_introspection |= frag_resolved_introspection[f_idx];
                alias_count = alias_count.saturating_add(frag_resolved_aliases[f_idx]);
            }
        }
    }

    // Mark all fragments transitively reachable from operations so nested fragments are not
    // double-counted by the standalone fragment fallback pass below.
    while let Some(u_idx) = reach_stack.pop() {
        for (target_name, _) in &fragments[u_idx].1.spreads {
            if let Some(&v_idx) = fragment_index.get(target_name)
                && !referenced_frags[v_idx]
            {
                referenced_frags[v_idx] = true;
                reach_stack.push(v_idx);
            }
        }
    }

    // Include any standalone/unreferenced fragments (e.g. fragment-only documents or orphan cycles).
    for f_idx in 0..frag_count {
        if !referenced_frags[f_idx] {
            max_depth = max_depth.max(frag_resolved_depth[f_idx]);
            uses_introspection |= frag_resolved_introspection[f_idx];
            alias_count = alias_count.saturating_add(fragments[f_idx].1.local_aliases);
        }
    }

    SingleQueryMetrics {
        max_depth,
        alias_count,
        operation_count: operations.len(),
        fragment_count: frag_count,
        has_fragment_cycle: has_cycle,
        uses_introspection,
    }
}

/// Iteratively parse a GraphQL selection set `{ ... }` starting at `tokens[*idx] == LBrace`.
fn parse_selection_set_iterative(tokens: &[GqlToken<'_>], idx: &mut usize) -> SelectionBodyMetrics {
    let mut metrics = SelectionBodyMetrics::default();
    if !matches!(tokens.get(*idx), Some(GqlToken::LBrace)) {
        return metrics;
    }

    // Explicit stack of open selection-set base depths (root selection set has depth 0).
    let mut depth_stack: Vec<usize> = vec![0];
    *idx += 1;

    while *idx < tokens.len() && !depth_stack.is_empty() {
        let current_depth = depth_stack.last().copied().unwrap_or(0);
        match tokens[*idx] {
            GqlToken::RBrace => {
                depth_stack.pop();
                *idx += 1;
            }
            GqlToken::Spread => {
                *idx += 1;
                if matches!(tokens.get(*idx), Some(GqlToken::Name("on"))) {
                    // Inline fragment with type condition: `... on Type @dir { ... }`
                    *idx += 1;
                    if matches!(tokens.get(*idx), Some(GqlToken::Name(_))) {
                        *idx += 1;
                    }
                    skip_directives(tokens, idx);
                    if matches!(tokens.get(*idx), Some(GqlToken::LBrace)) {
                        let next_depth = current_depth.saturating_add(1);
                        metrics.local_max_depth = metrics.local_max_depth.max(next_depth);
                        depth_stack.push(next_depth);
                        *idx += 1;
                    }
                } else if matches!(tokens.get(*idx), Some(GqlToken::At | GqlToken::LBrace)) {
                    // Inline fragment without type condition: `... @dir { ... }` or `... { ... }`
                    skip_directives(tokens, idx);
                    if matches!(tokens.get(*idx), Some(GqlToken::LBrace)) {
                        let next_depth = current_depth.saturating_add(1);
                        metrics.local_max_depth = metrics.local_max_depth.max(next_depth);
                        depth_stack.push(next_depth);
                        *idx += 1;
                    }
                } else if let Some(GqlToken::Name(frag_name)) = tokens.get(*idx) {
                    // Named fragment spread: `...FragName @dir`
                    metrics
                        .spreads
                        .push(((*frag_name).to_string(), current_depth));
                    *idx += 1;
                    skip_directives(tokens, idx);
                }
            }
            GqlToken::Name(first_name) => {
                *idx += 1;
                let field_name = if matches!(tokens.get(*idx), Some(GqlToken::Colon)) {
                    *idx += 1;
                    metrics.local_aliases = metrics.local_aliases.saturating_add(1);
                    if let Some(GqlToken::Name(real_field)) = tokens.get(*idx) {
                        *idx += 1;
                        *real_field
                    } else {
                        first_name
                    }
                } else {
                    first_name
                };

                if field_name == "__schema" || field_name == "__type" {
                    metrics.uses_introspection = true;
                }

                // Skip field arguments `(...)` and directives `@...`
                if matches!(tokens.get(*idx), Some(GqlToken::LParen)) {
                    skip_balanced_parens(tokens, idx);
                }
                skip_directives(tokens, idx);

                let field_depth = current_depth.saturating_add(1);
                metrics.local_max_depth = metrics.local_max_depth.max(field_depth);

                if matches!(tokens.get(*idx), Some(GqlToken::LBrace)) {
                    depth_stack.push(field_depth);
                    *idx += 1;
                }
            }
            GqlToken::LParen => {
                skip_balanced_parens(tokens, idx);
            }
            GqlToken::LBrace => {
                let next_depth = current_depth.saturating_add(1);
                metrics.local_max_depth = metrics.local_max_depth.max(next_depth);
                depth_stack.push(next_depth);
                *idx += 1;
            }
            _ => {
                *idx += 1;
            }
        }
    }

    metrics
}

fn skip_directives(tokens: &[GqlToken<'_>], idx: &mut usize) {
    while matches!(tokens.get(*idx), Some(GqlToken::At)) {
        *idx += 1;
        if matches!(tokens.get(*idx), Some(GqlToken::Name(_))) {
            *idx += 1;
        }
        if matches!(tokens.get(*idx), Some(GqlToken::LParen)) {
            skip_balanced_parens(tokens, idx);
        }
    }
}

fn skip_balanced_parens(tokens: &[GqlToken<'_>], idx: &mut usize) {
    if !matches!(tokens.get(*idx), Some(GqlToken::LParen)) {
        return;
    }
    let mut depth = 0usize;
    while *idx < tokens.len() {
        match tokens[*idx] {
            GqlToken::LParen => depth = depth.saturating_add(1),
            GqlToken::RParen => {
                depth = depth.saturating_sub(1);
                *idx += 1;
                if depth == 0 {
                    break;
                }
                continue;
            }
            _ => {}
        }
        *idx += 1;
    }
}

fn skip_balanced_braces(tokens: &[GqlToken<'_>], idx: &mut usize) {
    if !matches!(tokens.get(*idx), Some(GqlToken::LBrace)) {
        return;
    }
    let mut depth = 0usize;
    while *idx < tokens.len() {
        match tokens[*idx] {
            GqlToken::LBrace => depth = depth.saturating_add(1),
            GqlToken::RBrace => {
                depth = depth.saturating_sub(1);
                *idx += 1;
                if depth == 0 {
                    break;
                }
                continue;
            }
            _ => {}
        }
        *idx += 1;
    }
}

/// Iterative 3-color DFS over fragment spreads to detect cycles and compute memoized
/// maximum depth, alias count, and introspection propagation in `O(V + E)` time.
fn resolve_fragment_graph_iterative(
    fragments: &[(String, SelectionBodyMetrics)],
    fragment_index: &HashMap<String, usize>,
) -> (Vec<usize>, Vec<usize>, Vec<bool>, bool) {
    let n = fragments.len();
    // 0 = unvisited, 1 = visiting (on active DFS path), 2 = visited (finished)
    let mut color = vec![0u8; n];
    let mut resolved_depth: Vec<usize> = fragments.iter().map(|(_, m)| m.local_max_depth).collect();
    let mut resolved_aliases: Vec<usize> = fragments.iter().map(|(_, m)| m.local_aliases).collect();
    let mut resolved_introspection: Vec<bool> = fragments
        .iter()
        .map(|(_, m)| m.uses_introspection)
        .collect();
    let mut has_cycle = false;

    for start in 0..n {
        if color[start] != 0 {
            continue;
        }
        // Stack entries: (node_index, next_spread_edge_index)
        let mut stack: Vec<(usize, usize)> = vec![(start, 0)];
        color[start] = 1;

        while let Some((u, edge_idx)) = stack.last_mut() {
            let u_node = *u;
            let spreads = &fragments[u_node].1.spreads;
            if *edge_idx < spreads.len() {
                let (ref target_name, base_depth) = spreads[*edge_idx];
                *edge_idx += 1;

                let Some(&v_node) = fragment_index.get(target_name) else {
                    continue;
                };

                match color[v_node] {
                    1 => {
                        has_cycle = true;
                    }
                    0 => {
                        color[v_node] = 1;
                        stack.push((v_node, 0));
                    }
                    _ => {
                        resolved_depth[u_node] = resolved_depth[u_node]
                            .max(base_depth.saturating_add(resolved_depth[v_node]));
                        resolved_aliases[u_node] =
                            resolved_aliases[u_node].saturating_add(resolved_aliases[v_node]);
                        resolved_introspection[u_node] |= resolved_introspection[v_node];
                    }
                }
            } else {
                color[u_node] = 2;
                stack.pop();
                if let Some(&(parent, parent_next_edge)) = stack.last()
                    && parent_next_edge > 0
                {
                    let base_depth = fragments[parent].1.spreads[parent_next_edge - 1].1;
                    resolved_depth[parent] = resolved_depth[parent]
                        .max(base_depth.saturating_add(resolved_depth[u_node]));
                    resolved_aliases[parent] =
                        resolved_aliases[parent].saturating_add(resolved_aliases[u_node]);
                    resolved_introspection[parent] |= resolved_introspection[u_node];
                }
            }
        }
    }

    (
        resolved_depth,
        resolved_aliases,
        resolved_introspection,
        has_cycle,
    )
}

// ============================================================================
// 4. Scope-Gated Live Active Probes
// ============================================================================

/// Configuration for [`run_api_active_probes`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiProbeConfig {
    pub timeout: Duration,
    pub max_response_bytes: usize,
    pub probe_cors_reflection: bool,
    pub probe_graphql_introspection: bool,
}

impl Default for ApiProbeConfig {
    fn default() -> Self {
        Self {
            timeout: Duration::from_millis(DEFAULT_API_PROBE_TIMEOUT_MS),
            max_response_bytes: MAX_API_PROBE_RESPONSE_BYTES,
            probe_cors_reflection: true,
            probe_graphql_introspection: true,
        }
    }
}

/// Summary and findings returned by [`run_api_active_probes`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiProbeReport {
    pub target_url: String,
    pub cors_probed: bool,
    pub graphql_introspection_probed: bool,
    pub findings: Vec<ApiAuditFinding>,
}

/// Execute scope-gated, DNS-pinned live API probes (CORS reflection `GET` and GraphQL
/// introspection `POST`) against `target_url`.
///
/// Enforces fail-closed [`ScopePolicy::evaluate_url`] (including `passive_only_lock` on the
/// mutating `POST` GraphQL probe) and [`PinnedResolver::resolve_and_pin`] BEFORE any network
/// dial, disables proxies and redirects, and caps streamed responses at `256 KiB`.
pub async fn run_api_active_probes(
    target_url: &str,
    scope: &ScopePolicy,
    upstream: &Upstream,
    config: &ApiProbeConfig,
) -> Result<ApiProbeReport, ApiAuditError> {
    let resolver =
        PinnedResolver::from_system().map_err(|e| ApiAuditError::ResolverInit(e.to_string()))?;
    run_api_active_probes_with_resolver(target_url, scope, upstream, config, &resolver).await
}

/// Variant of [`run_api_active_probes`] accepting an explicit [`PinnedResolver`].
pub async fn run_api_active_probes_with_resolver(
    target_url: &str,
    scope: &ScopePolicy,
    upstream: &Upstream,
    config: &ApiProbeConfig,
    resolver: &PinnedResolver,
) -> Result<ApiProbeReport, ApiAuditError> {
    let parsed = Url::parse(target_url).map_err(|e| ApiAuditError::InvalidUrl {
        url: target_url.to_string(),
        reason: e.to_string(),
    })?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(ApiAuditError::InvalidUrl {
            url: target_url.to_string(),
            reason: format!("unsupported URL scheme '{}'", parsed.scheme()),
        });
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| ApiAuditError::InvalidUrl {
            url: target_url.to_string(),
            reason: "URL missing host".to_string(),
        })?
        .to_string();
    let port = parsed
        .port_or_known_default()
        .ok_or_else(|| ApiAuditError::InvalidUrl {
            url: target_url.to_string(),
            reason: "URL missing port".to_string(),
        })?;

    // Determine highest required action risk across enabled probes and evaluate scope BEFORE
    // any DNS dial or network I/O so passive_only_lock blocks mutating POST probes fail-closed.
    let effective_risk = if config.probe_graphql_introspection {
        action_risk_for_method("POST")
    } else {
        action_risk_for_method("GET")
    };

    evaluate_scope_fail_closed(scope, target_url, ActionRisk::Passive)?;
    if config.probe_graphql_introspection {
        evaluate_scope_fail_closed(scope, target_url, effective_risk)?;
    }

    let route = dial::route(scope, resolver, None, upstream, &host, port, effective_risk)
        .await
        .map_err(|err| match err {
            RouteError::Target(err) => map_dns_pin_error(target_url, &host, err),
            RouteError::Refused(reason) | RouteError::Own(reason) => ApiAuditError::Transport {
                url: target_url.to_string(),
                reason,
            },
        })?;

    let bounded_timeout = config.timeout.clamp(
        Duration::from_millis(MIN_API_PROBE_TIMEOUT_MS),
        Duration::from_millis(MAX_API_PROBE_TIMEOUT_MS),
    );
    let max_response_bytes = config
        .max_response_bytes
        .clamp(1, MAX_API_PROBE_RESPONSE_BYTES);

    let transport = |reason: String| ApiAuditError::Transport {
        url: target_url.to_string(),
        reason,
    };
    let client = route
        .http_client()
        .map_err(transport)?
        .timeout(bounded_timeout)
        .build()
        .map_err(|e| transport(e.to_string()))?;

    let mut report = ApiProbeReport {
        target_url: sanitize_url_for_display(target_url),
        cors_probed: false,
        graphql_introspection_probed: false,
        findings: Vec::new(),
    };

    if config.probe_cors_reflection {
        let headers: HeaderList = [("Origin", UNTRUSTED_CORS_PROBE_ORIGIN)]
            .into_iter()
            .collect();
        let resp = send_bounded_probe_request(
            (&client, route.timeouts()),
            Method::GET,
            target_url,
            &headers,
            &[],
            bounded_timeout,
            max_response_bytes,
        )
        .await?;
        report.cors_probed = true;
        inspect_cors_probe_response(&resp.headers, &mut report.findings);
    }

    if config.probe_graphql_introspection {
        let headers: HeaderList = [
            ("Content-Type", "application/json"),
            ("Accept", "application/json"),
        ]
        .into_iter()
        .collect();
        let resp = send_bounded_probe_request(
            (&client, route.timeouts()),
            Method::POST,
            target_url,
            &headers,
            GRAPHQL_INTROSPECTION_PROBE_BODY.as_bytes(),
            bounded_timeout,
            max_response_bytes,
        )
        .await?;
        report.graphql_introspection_probed = true;
        inspect_graphql_introspection_response(resp.status, &resp.body, &mut report.findings);
    }

    Ok(report)
}

fn evaluate_scope_fail_closed(
    scope: &ScopePolicy,
    target_url: &str,
    risk: ActionRisk,
) -> Result<(), ApiAuditError> {
    match scope.evaluate_url(target_url, risk) {
        PolicyDecision::Allow => Ok(()),
        PolicyDecision::Deny { reason } | PolicyDecision::RequireApproval { reason } => {
            Err(ApiAuditError::ScopeDenied {
                url: sanitize_url_for_display(target_url),
                reason,
            })
        }
    }
}

fn map_dns_pin_error(target_url: &str, host: &str, err: DnsPinError) -> ApiAuditError {
    match err {
        DnsPinError::ScopeDenied { reason, .. } => ApiAuditError::ScopeDenied {
            url: sanitize_url_for_display(target_url),
            reason,
        },
        DnsPinError::ForbiddenIp { host, ip } => ApiAuditError::DnsPinFailed {
            host,
            reason: format!("resolved IP {ip} is forbidden by SSRF/egress policy"),
        },
        other => ApiAuditError::DnsPinFailed {
            host: host.to_string(),
            reason: other.to_string(),
        },
    }
}

struct BoundedProbeResponse {
    status: u16,
    headers: HeaderList,
    body: Vec<u8>,
}

async fn send_bounded_probe_request(
    (client, limits): (&reqwest::Client, TargetTimeouts),
    method: Method,
    target_url: &str,
    headers: &HeaderList,
    body: &[u8],
    timeout: Duration,
    max_response_bytes: usize,
) -> Result<BoundedProbeResponse, ApiAuditError> {
    let mut builder = client.request(method, target_url);
    for (k, v) in headers.iter() {
        builder = builder.header(k, v.as_bytes());
    }
    if !body.is_empty() {
        builder = builder.body(body.to_vec());
    }

    let deadline = tokio::time::Instant::now() + timeout;
    let sent = limits.answer(builder.send());
    let mut resp = match tokio::time::timeout_at(deadline, sent).await {
        Ok(Ok(Ok(r))) => r,
        Ok(Ok(Err(err))) if err.is_timeout() => {
            return Err(ApiAuditError::Timeout {
                url: sanitize_url_for_display(target_url),
            });
        }
        Err(_) | Ok(Err(_)) => {
            return Err(ApiAuditError::Timeout {
                url: sanitize_url_for_display(target_url),
            });
        }
        Ok(Ok(Err(err))) => {
            return Err(ApiAuditError::Transport {
                url: sanitize_url_for_display(target_url),
                reason: err.to_string(),
            });
        }
    };

    let status = resp.status().as_u16();
    let resp_headers = crate::capture_headers(resp.headers());

    let mut resp_body = Vec::new();
    loop {
        match tokio::time::timeout_at(deadline, limits.more(resp.chunk())).await {
            Ok(Ok(Ok(Some(chunk)))) => {
                let remaining = max_response_bytes.saturating_sub(resp_body.len());
                if remaining == 0 {
                    break;
                }
                if chunk.len() > remaining {
                    resp_body.extend_from_slice(&chunk[..remaining]);
                    break;
                }
                resp_body.extend_from_slice(&chunk);
            }
            Ok(Ok(Ok(None))) => break,
            Ok(Ok(Err(err))) if err.is_timeout() => {
                return Err(ApiAuditError::Timeout {
                    url: sanitize_url_for_display(target_url),
                });
            }
            Err(_) | Ok(Err(_)) => {
                return Err(ApiAuditError::Timeout {
                    url: sanitize_url_for_display(target_url),
                });
            }
            Ok(Ok(Err(err))) => {
                return Err(ApiAuditError::Transport {
                    url: sanitize_url_for_display(target_url),
                    reason: err.to_string(),
                });
            }
        }
    }

    Ok(BoundedProbeResponse {
        status,
        headers: resp_headers,
        body: resp_body,
    })
}

/// Findings for the response to a `GET` sent with `Origin: UNTRUSTED_CORS_PROBE_ORIGIN`.
#[must_use]
pub fn cors_probe_findings(response_headers: &HeaderList) -> Vec<ApiAuditFinding> {
    let mut findings = Vec::new();
    inspect_cors_probe_response(response_headers, &mut findings);
    findings
}

/// Findings for the response to a `POST` of [`GRAPHQL_INTROSPECTION_PROBE_BODY`].
#[must_use]
pub fn graphql_introspection_findings(status: u16, body: &[u8]) -> Vec<ApiAuditFinding> {
    let mut findings = Vec::new();
    inspect_graphql_introspection_response(status, body, &mut findings);
    findings
}

fn inspect_cors_probe_response(response_headers: &HeaderList, findings: &mut Vec<ApiAuditFinding>) {
    let Some(acao_raw) = response_headers.get("access-control-allow-origin") else {
        return;
    };
    let acao = acao_raw.trim();
    let allow_creds = response_headers
        .get("access-control-allow-credentials")
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("true"));

    if acao.eq_ignore_ascii_case(UNTRUSTED_CORS_PROBE_ORIGIN) {
        findings.push(ApiAuditFinding {
            rule_id: "API8-ACTIVE-CORS-ORIGIN-REFLECTION".to_string(),
            owasp_category: OwaspApiCategory::Api8SecurityMisconfiguration,
            cwe: "CWE-942".to_string(),
            severity: if allow_creds {
                ApiAuditSeverity::High
            } else {
                ApiAuditSeverity::Medium
            },
            title: "Target reflects arbitrary untrusted Origin in CORS response".to_string(),
            evidence: format!(
                "GET with Origin: {UNTRUSTED_CORS_PROBE_ORIGIN} received Access-Control-Allow-Origin: {UNTRUSTED_CORS_PROBE_ORIGIN} (Access-Control-Allow-Credentials={allow_creds})"
            ),
            remediation: "Validate Origin against an explicit server-side allowlist instead of echoing request Origin values.".to_string(),
        });
    } else if acao == "*" && allow_creds {
        findings.push(ApiAuditFinding {
            rule_id: "API8-ACTIVE-CORS-WILDCARD-CREDENTIALS".to_string(),
            owasp_category: OwaspApiCategory::Api8SecurityMisconfiguration,
            cwe: "CWE-942".to_string(),
            severity: ApiAuditSeverity::High,
            title: "Target returns wildcard CORS with Access-Control-Allow-Credentials: true"
                .to_string(),
            evidence: "Access-Control-Allow-Origin: * with Access-Control-Allow-Credentials: true"
                .to_string(),
            remediation: "Replace wildcard Access-Control-Allow-Origin with a strict origin allowlist when credentials are enabled.".to_string(),
        });
    }
}

fn inspect_graphql_introspection_response(
    status: u16,
    body: &[u8],
    findings: &mut Vec<ApiAuditFinding>,
) {
    if !(200..300).contains(&status) || body.is_empty() {
        return;
    }
    let Ok(json) = serde_json::from_slice::<Value>(body) else {
        return;
    };
    let Some(schema_obj) = json
        .get("data")
        .and_then(|d| d.get("__schema"))
        .and_then(Value::as_object)
    else {
        return;
    };

    let query_type = schema_obj
        .get("queryType")
        .and_then(|qt| qt.get("name"))
        .and_then(Value::as_str)
        .unwrap_or("<unknown>");
    let type_count = schema_obj
        .get("types")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);

    findings.push(ApiAuditFinding {
        rule_id: "API8-ACTIVE-GRAPHQL-INTROSPECTION".to_string(),
        owasp_category: OwaspApiCategory::Api8SecurityMisconfiguration,
        cwe: "CWE-200".to_string(),
        severity: ApiAuditSeverity::Medium,
        title: "GraphQL schema introspection is enabled on target endpoint".to_string(),
        evidence: format!(
            "POST __schema probe returned HTTP {status} with queryType='{query_type}' and {type_count} exposed type(s)"
        ),
        remediation: "Disable GraphQL introspection in production server configuration or require elevated internal authorization.".to_string(),
    });
}

// ============================================================================
// Internal Helpers
// ============================================================================

fn bounded_slice(bytes: &[u8], cap: usize) -> &[u8] {
    &bytes[..bytes.len().min(cap)]
}

fn is_predictable_sequential_int(seg: &str) -> bool {
    let trimmed = seg.trim();
    !trimmed.is_empty() && trimmed.len() <= 12 && trimmed.bytes().all(|b| b.is_ascii_digit())
}

fn normalize_json_key(key: &str) -> String {
    key.bytes()
        .filter(|b| *b != b'_' && *b != b'-')
        .map(|b| b.to_ascii_lowercase() as char)
        .collect()
}

/// Iteratively walk a `serde_json::Value` tree within `max_depth` and `max_nodes`, returning
/// unique original key names matching `target_normalized_keys`.
fn collect_matching_json_keys_bounded(
    root: &Value,
    target_normalized_keys: &[&str],
    max_depth: usize,
    max_nodes: usize,
) -> BTreeSet<String> {
    let mut matched = BTreeSet::new();
    let mut visited = 0usize;
    let mut stack: Vec<(&Value, usize)> = vec![(root, 0)];

    while let Some((node, depth)) = stack.pop() {
        if visited >= max_nodes {
            break;
        }
        visited += 1;

        match node {
            Value::Object(map) => {
                for (k, v) in map {
                    let norm = normalize_json_key(k);
                    if target_normalized_keys.contains(&norm.as_str()) {
                        matched.insert(k.clone());
                    }
                    if depth < max_depth && visited < max_nodes {
                        stack.push((v, depth + 1));
                    }
                }
            }
            Value::Array(items) if depth < max_depth => {
                for item in items {
                    if visited.saturating_add(stack.len()) >= max_nodes {
                        break;
                    }
                    stack.push((item, depth + 1));
                }
            }
            _ => {}
        }
    }

    matched
}

fn looks_like_json_array(bytes: &[u8]) -> bool {
    bytes
        .iter()
        .find(|b| !b.is_ascii_whitespace())
        .is_some_and(|b| *b == b'[')
}

fn is_admin_or_management_path(path: &str) -> bool {
    path.split('/').filter(|s| !s.is_empty()).any(|seg| {
        let lower = seg.to_ascii_lowercase();
        ADMIN_PATH_SEGMENTS.contains(&lower.as_str())
    })
}

fn get_header_entry_ci<'a>(headers: &'a HeaderList, name: &str) -> Option<(&'a str, &'a str)> {
    headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name))
}

fn is_same_origin(origin_header: &str, target_url: Option<&Url>) -> bool {
    let Some(target) = target_url else {
        return false;
    };
    let Ok(origin_url) = Url::parse(origin_header) else {
        return false;
    };
    origin_url.scheme().eq_ignore_ascii_case(target.scheme())
        && origin_url
            .host_str()
            .zip(target.host_str())
            .is_some_and(|(a, b)| a.eq_ignore_ascii_case(b))
        && origin_url.port_or_known_default() == target.port_or_known_default()
}

fn is_sensitive_header_name(name: &str) -> bool {
    // Debug output hides any `…key…` too: hiding more than a credential costs nothing here.
    crate::traffic_schema::is_sensitive_header_name(name)
        || name.to_ascii_lowercase().contains("key")
}

fn redact_headers_for_debug(headers: &HeaderList) -> Vec<(&str, &str)> {
    headers
        .iter()
        .map(|(k, v)| {
            if is_sensitive_header_name(k) {
                (k, "[REDACTED]")
            } else {
                (k, v)
            }
        })
        .collect()
}

fn sanitize_url_for_display(raw_url: &str) -> String {
    let Ok(mut parsed) = Url::parse(raw_url) else {
        return "<invalid-url>".to_string();
    };
    if !parsed.username().is_empty() || parsed.password().is_some() {
        let _ = parsed.set_username("");
        let _ = parsed.set_password(None);
    }
    if parsed.query().is_some() {
        let redacted_pairs: Vec<(String, String)> = parsed
            .query_pairs()
            .map(|(k, v)| {
                // Hiding more than a credential costs nothing here.
                if SENSITIVE_QUERY_CREDENTIAL_KEYS.contains(&k.to_ascii_lowercase().as_str())
                    || is_credential_name(&k)
                {
                    (k.into_owned(), "[REDACTED]".to_string())
                } else {
                    (k.into_owned(), v.into_owned())
                }
            })
            .collect();
        let mut ser = parsed.query_pairs_mut();
        ser.clear();
        for (k, v) in redacted_pairs {
            ser.append_pair(&k, &v);
        }
    }
    parsed.to_string()
}

fn sanitize_origin_for_evidence(origin: &str) -> String {
    match Url::parse(origin) {
        Ok(u) => {
            let host = u.host_str().unwrap_or("<unknown>");
            match u.port() {
                Some(p) => format!("{}://{host}:{p}", u.scheme()),
                None => format!("{}://{host}", u.scheme()),
            }
        }
        Err(_) => "<unparseable-origin>".to_string(),
    }
}

#[cfg(test)]
mod query_credential_tests {
    use super::*;

    fn raises(pair: &str) -> bool {
        let url = Url::parse(&format!("https://app.test/x?{pair}")).ok();
        let mut findings: Vec<ApiAuditFinding> = Vec::new();
        check_api2_query_credentials(url.as_ref(), &mut findings);
        !findings.is_empty()
    }

    #[test]
    fn only_a_credential_in_the_url_is_a_finding() {
        // Every name found before, whatever its value.
        for name in [
            "password",
            "passwd",
            "access_token",
            "api_key",
            "apikey",
            "secret",
            "jwt",
            "auth_token",
        ] {
            assert!(raises(&format!("{name}=abc")), "{name}");
        }
        // Other spellings of a credential, around a value that could be one.
        for name in [
            "sessionToken",
            "authToken",
            "api-token",
            "refresh_token",
            "sid",
            "jsessionid",
            "client_secret",
            "X-Amz-Signature",
        ] {
            assert!(raises(&format!("{name}=Qm2Lx7aaTk4bN8vR")), "{name}");
            for ordinary in ["17", "true", "false", "none"] {
                assert!(!raises(&format!("{name}={ordinary}")), "{name}={ordinary}");
            }
        }
        for pair in [
            "token_count=1234567890",
            "session_type=Qm2Lx7aaTk4bN8vR",
            "tokens=Qm2Lx7aaTk4bN8vR",
            "tokenizer=Qm2Lx7aaTk4bN8vR",
            "signature_required=Qm2Lx7aaTk4bN8vR",
            "has_password=true",
            "password_reset=Qm2Lx7aaTk4bN8vR",
            "authMethod=Qm2Lx7aaTk4bN8vR",
            "cookie_banner=Qm2Lx7aaTk4bN8vR",
            "secretary_id=Qm2Lx7aaTk4bN8vR",
            "session=morning-slot",
            "sid=productList",
            "session=SpringTerm",
        ] {
            // `session` is a name the WebSocket check has always found.
            if pair.starts_with("session=") && raises("session=abc") {
                continue;
            }
            assert!(!raises(pair), "{pair}");
        }
    }
}

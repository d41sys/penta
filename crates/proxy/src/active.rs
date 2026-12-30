//! Native active audit engine.
//!
//! Derives insertion points from recorded requests (query, form, JSON, XML, cookies, selected
//! headers, path segments), sends bounded probes through the scope-gated replay path, and turns
//! confirmed differential evidence into findings. Every probe is recorded as Scanner traffic, so
//! each issue links to the exact request and response that prove it.

mod tries;
use tries::{RequestTries, Watch};

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, LazyLock};

use domain::{
    FindingEvidenceRecord, FindingRecord, HeaderList, MachineResult, Role, StoreError, TryReason,
    VerdictSource, WorkspaceStore, compute_finding_fingerprint, fingerprint_id,
};
use policy::{ActionRisk, PolicyDecision};
use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use url::Url;

use crate::audit_config::{
    AuditExecutionConfig, AuditRoute, AuditStrategy, FrequentInsertionPointTracker,
    PayloadRelocationTarget, RelocatableRequest, RelocationPlace, apply_payload_relocation,
    validate_custom_header_name,
};
use crate::authz::{SavedIdentities, request_role};
use crate::intruder::{AttackContext, AttackControl};
use crate::login::{
    AccountLogin, AccountSend, Caller, LoginBudget, LoginContext, LoginUse, NotUsable,
    SessionRegistry, SignInMode, Slot, Standing, account_login, request_unsafe_to_follow, send_as,
    strip_all_sessions,
};
use crate::replay::{
    ForeignHost, Refusals, ReplayError, ReplayOptions, ReplayRequest, replay_with_options,
};
use crate::scan_report::{ScanEnding, Untested, UntestedReason};
use crate::sql_error::{self, SqlErrorKind};
use crate::suite::ToolSource;
use crate::templates::{ActiveScope, AuditTemplate, evaluate_yaml_template};
use crate::traffic_schema::{baseline_refusal, unanswered};

/// Hard ceiling on probes one audit may send.
pub const MAX_AUDIT_REQUESTS: usize = 50_000;
const MAX_BODY_FOR_ANALYSIS: usize = 2 * 1024 * 1024;
const SIMILARITY_SLACK_BYTES: usize = 24;

/// A recorded or crawled request the audit derives insertion points from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditRequest {
    pub method: String,
    pub url: String,
    #[serde(default)]
    pub headers: HeaderList,
    #[serde(default)]
    pub body: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InsertionKind {
    Query,
    Form,
    Json,
    Xml,
    Cookie,
    Header,
    PathSegment,
}

/// One place a probe value can be put.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InsertionPoint {
    pub kind: InsertionKind,
    pub name: String,
    pub base_value: String,
    /// Occurrence among same-kind points (query/form pair index, path segment index, JSON pointer
    /// is in `name`).
    pub position: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckId {
    SqlError,
    SqlBoolean,
    SqlTime,
    XssReflected,
    PathTraversal,
    CommandInjection,
    TemplateInjection,
    OpenRedirect,
    HeaderInjection,
    XxeFile,
    OutOfBand,
    /// Request-level: an unkeyed header or parameter is reflected and served from cache to
    /// requests without it.
    CachePoisoning,
    /// An operator-defined active check (`AuditIssue::custom_id` names it). Not in `ALL`.
    Custom,
}

impl CheckId {
    pub const ALL: [Self; 12] = [
        Self::SqlError,
        Self::SqlBoolean,
        Self::SqlTime,
        Self::XssReflected,
        Self::PathTraversal,
        Self::CommandInjection,
        Self::TemplateInjection,
        Self::OpenRedirect,
        Self::HeaderInjection,
        Self::XxeFile,
        Self::OutOfBand,
        Self::CachePoisoning,
    ];

    #[must_use]
    pub const fn slug(self) -> &'static str {
        match self {
            Self::SqlError => "sql_injection_error",
            Self::SqlBoolean => "sql_injection_boolean",
            Self::SqlTime => "sql_injection_time",
            Self::XssReflected => "xss_reflected",
            Self::PathTraversal => "path_traversal",
            Self::CommandInjection => "os_command_injection",
            Self::TemplateInjection => "server_side_template_injection",
            Self::OpenRedirect => "open_redirect",
            Self::HeaderInjection => "http_header_injection",
            Self::XxeFile => "xxe",
            Self::OutOfBand => "out_of_band_interaction",
            Self::CachePoisoning => "web_cache_poisoning",
            Self::Custom => "custom_check",
        }
    }

    #[must_use]
    pub const fn title(self) -> &'static str {
        match self {
            Self::SqlError => "SQL injection (database error)",
            Self::SqlBoolean => "SQL injection (boolean condition)",
            Self::SqlTime => "SQL injection (time delay)",
            Self::XssReflected => "Reflected cross-site scripting",
            Self::PathTraversal => "Path traversal / file read",
            Self::CommandInjection => "OS command injection",
            Self::TemplateInjection => "Server-side template injection",
            Self::OpenRedirect => "Open redirection",
            Self::HeaderInjection => "HTTP response header injection",
            Self::XxeFile => "XML external entity injection",
            Self::OutOfBand => "Out-of-band interaction (SSRF / blind injection)",
            Self::CachePoisoning => "Web cache poisoning (unkeyed input)",
            Self::Custom => "Custom check",
        }
    }

    const fn severity(self) -> &'static str {
        match self {
            Self::SqlError
            | Self::SqlBoolean
            | Self::SqlTime
            | Self::CommandInjection
            | Self::TemplateInjection
            | Self::XxeFile => "critical",
            Self::PathTraversal | Self::OutOfBand | Self::CachePoisoning => "high",
            Self::XssReflected | Self::HeaderInjection => "medium",
            Self::OpenRedirect => "low",
            Self::Custom => "medium",
        }
    }

    /// Checks that wait for a delay; skipped by the fast strategy.
    const fn is_timing(self) -> bool {
        matches!(self, Self::SqlTime)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    Certain,
    Firm,
    Tentative,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveAuditConfig {
    #[serde(default)]
    pub strategy: AuditStrategy,
    /// Checks to run; empty runs every check.
    #[serde(default)]
    pub checks: Vec<CheckId>,
    /// Request headers treated as insertion points.
    #[serde(default = "default_test_headers")]
    pub test_headers: Vec<String>,
    /// Base URL of a reachable callback catcher (e.g. `http://127.0.0.1:PORT/cb`); enables
    /// out-of-band probes.
    #[serde(default)]
    pub oast_callback_base: Option<String>,
    /// DNS zone answered by a running DNS callback catcher (e.g. `oast.example.com`); out-of-band
    /// probes then use hosts under it, so a lookup is caught even when HTTP egress is blocked,
    /// and add `nslookup` command-injection probes.
    #[serde(default)]
    pub oast_dns_zone: Option<String>,
    /// Operator-defined checks with an `active` section.
    #[serde(default)]
    pub custom_checks: Vec<AuditTemplate>,
    #[serde(default = "default_delay_secs")]
    pub time_delay_secs: u64,
    #[serde(default = "default_max_requests")]
    pub max_requests: usize,
    /// Places each query, form and JSON parameter is also tried in.
    #[serde(default)]
    pub relocations: Vec<RelocationPlace>,
    /// How many times one unproven low or info alert is reported per origin; the rest are
    /// counted in [`AuditReport::folded`]. 0, the default, reports all.
    #[serde(default)]
    pub max_repeats: usize,
    /// The requests of the run that a form on a page makes. Of these a `400` or `422` to the
    /// request as it was is a refusal too: a bad anti-CSRF token is often answered so.
    #[serde(skip)]
    pub form_requests: Vec<AuditRequest>,
    /// Send as this account; without one, by the session rules. Not part of a saved config.
    #[serde(skip)]
    pub account: Option<AuditAccount>,
}

/// The account an audit acts as, by [`send_as`], with the store, blobs, bus and sessions of
/// its [`AttackContext`].
#[derive(Debug, Clone)]
pub struct AuditAccount {
    pub name: String,
    /// The sign-ins of this run, shared with the crawl before it.
    pub budget: Arc<LoginBudget>,
}

impl PartialEq for AuditAccount {
    fn eq(&self, other: &Self) -> bool {
        self.name == other.name && Arc::ptr_eq(&self.budget, &other.budget)
    }
}

impl Eq for AuditAccount {}

fn default_test_headers() -> Vec<String> {
    vec!["User-Agent".into(), "Referer".into()]
}

const fn default_delay_secs() -> u64 {
    5
}

const fn default_max_requests() -> usize {
    5_000
}

impl Default for ActiveAuditConfig {
    fn default() -> Self {
        Self {
            strategy: AuditStrategy::Balanced,
            checks: Vec::new(),
            test_headers: default_test_headers(),
            oast_callback_base: None,
            oast_dns_zone: None,
            custom_checks: Vec::new(),
            time_delay_secs: default_delay_secs(),
            max_requests: default_max_requests(),
            relocations: Vec::new(),
            max_repeats: 0,
            form_requests: Vec::new(),
            account: None,
        }
    }
}

/// What an exchange shows in the proof of an issue.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExchangeRole {
    /// It carries the payload, or shows its effect.
    Attack,
    /// The same request with a payload that must not have the effect.
    Control,
    /// An attack or a control sent again, with the same outcome.
    Repeat,
}

impl ExchangeRole {
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Attack => "attack",
            Self::Control => "control",
            Self::Repeat => "repeat",
        }
    }
}

/// One exchange of an issue's proof. A check without a control has none with that role.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProofExchange {
    pub role: ExchangeRole,
    pub traffic_id: i64,
}

impl ProofExchange {
    const fn attack(traffic_id: i64) -> Self {
        Self {
            role: ExchangeRole::Attack,
            traffic_id,
        }
    }

    const fn control(traffic_id: i64) -> Self {
        Self {
            role: ExchangeRole::Control,
            traffic_id,
        }
    }

    const fn repeat(traffic_id: i64) -> Self {
        Self {
            role: ExchangeRole::Repeat,
            traffic_id,
        }
    }
}

/// The title of a database error that a quote causes and its control does too.
const SQL_LEAD_TITLE: &str = "Database error caused by a quote, injection not confirmed";

/// A confirmed problem with the proof needed to reproduce it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditIssue {
    pub check: CheckId,
    pub title: String,
    pub severity: String,
    pub confidence: Confidence,
    pub method: String,
    pub url: String,
    pub insertion_point: InsertionPoint,
    pub payload: String,
    /// Response substrings that prove the issue (for highlighting).
    pub evidence: Vec<String>,
    pub detail: String,
    /// The exchanges that prove it, an attack first.
    pub exchanges: Vec<ProofExchange>,
    /// Finding id the issue was stored under, when persisted.
    pub finding_id: Option<String>,
    /// Template id of a custom check.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom_id: Option<String>,
}

impl AuditIssue {
    fn new(check: CheckId, req: &AuditRequest, point: InsertionPoint, found: Found) -> Self {
        let (title, severity) = if is_sql_lead(check, found.confidence) {
            (SQL_LEAD_TITLE, "medium")
        } else {
            (check.title(), check.severity())
        };
        Self {
            check,
            title: title.to_string(),
            severity: severity.to_string(),
            confidence: found.confidence,
            method: req.method.clone(),
            url: req.url.clone(),
            insertion_point: point,
            payload: found.payload,
            evidence: found.evidence,
            detail: found.detail,
            exchanges: found.exchanges,
            finding_id: None,
            custom_id: None,
        }
    }

    fn custom(
        tpl: &AuditTemplate,
        req: &AuditRequest,
        point: InsertionPoint,
        found: Found,
    ) -> Self {
        Self {
            title: tpl.name.clone(),
            severity: tpl.severity.clone(),
            custom_id: Some(tpl.id.clone()),
            ..Self::new(CheckId::Custom, req, point, found)
        }
    }

    /// A database error alone, which the other SQL checks may still prove.
    const fn is_sql_lead(&self) -> bool {
        is_sql_lead(self.check, self.confidence)
    }

    /// The exchange that shows the issue.
    #[must_use]
    pub fn proof(&self) -> Option<i64> {
        self.exchanges.first().map(|exchange| exchange.traffic_id)
    }

    /// Key for de-duplication and the stored finding's class.
    fn class(&self) -> String {
        self.custom_id.as_ref().map_or_else(
            || self.check.slug().to_string(),
            |id| format!("custom:{id}"),
        )
    }
}

/// The error check is sure of an injection or it has a lead.
const fn is_sql_lead(check: CheckId, confidence: Confidence) -> bool {
    matches!(check, CheckId::SqlError) && matches!(confidence, Confidence::Tentative)
}

/// One probe a custom check sent, for the test bench.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CustomCheckStep {
    pub insertion_point: Option<String>,
    pub payload: String,
    pub method: String,
    pub url: String,
    pub status: Option<u16>,
    pub length: usize,
    pub matched: bool,
    pub evidence: String,
    pub traffic_id: Option<i64>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CustomCheckTestReport {
    pub baseline_status: Option<u16>,
    /// The unmodified response already matches, so the check is skipped there.
    pub baseline_matched: bool,
    pub steps: Vec<CustomCheckStep>,
    pub issues: Vec<AuditIssue>,
    pub requests_sent: usize,
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AuditEvent {
    /// Work on base request `index` (0-based) started.
    Item {
        index: usize,
        total: usize,
        url: String,
        insertion_points: usize,
    },
    Issue {
        issue: Box<AuditIssue>,
    },
    /// The finding is stored, its exchanges are not attached to it.
    EvidenceNotStored {
        finding_id: String,
        reason: String,
    },
    Progress {
        requests_sent: usize,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditReport {
    pub items_total: usize,
    /// Requests whose every input the scan meant to try was tried and answered.
    pub items_done: usize,
    pub requests_sent: usize,
    pub issues: Vec<AuditIssue>,
    pub untested: Untested,
    pub ending: ScanEnding,
    /// Requests left unscanned because they were refused; the scan itself finished.
    pub warning: Option<String>,
    /// Alerts past [`ActiveAuditConfig::max_repeats`], counted and not reported one by one.
    pub folded: Vec<FoldedAlert>,
}

/// Repeats of one unproven low or info alert that were counted only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FoldedAlert {
    pub title: String,
    pub origin: String,
    /// The input it repeats in; a request-level check's probe path.
    pub parameter: String,
    pub count: usize,
}

// ---------------------------------------------------------------------------
// Insertion points
// ---------------------------------------------------------------------------

fn body_kind(req: &AuditRequest) -> Option<InsertionKind> {
    let body = req.body.trim_start();
    if body.is_empty() {
        return None;
    }
    let ct = req
        .headers
        .get("content-type")
        .unwrap_or("")
        .to_ascii_lowercase();
    if ct.contains("json")
        || ((body.starts_with('{') || body.starts_with('[')) && !ct.contains("form"))
    {
        return serde_json::from_str::<Value>(body)
            .ok()
            .map(|_| InsertionKind::Json);
    }
    if ct.contains("xml") || body.starts_with("<?xml") {
        return Some(InsertionKind::Xml);
    }
    if ct.contains("x-www-form-urlencoded") || (ct.is_empty() && body.contains('=')) {
        return Some(InsertionKind::Form);
    }
    None
}

/// Items of one JSON array that are inputs of their own.
const MAX_JSON_ARRAY_ITEMS: usize = 8;

/// The scalars of `value`: those to test go to `out`, those past the array limit to `over`.
fn json_points(
    value: &Value,
    pointer: &str,
    out: &mut Vec<InsertionPoint>,
    over: &mut Vec<InsertionPoint>,
) {
    match value {
        Value::Object(map) => {
            for (k, v) in map {
                let escaped = k.replace('~', "~0").replace('/', "~1");
                json_points(v, &format!("{pointer}/{escaped}"), out, over);
            }
        }
        Value::Array(items) => {
            let (tested, rest) = items.split_at(items.len().min(MAX_JSON_ARRAY_ITEMS));
            for (i, v) in tested.iter().enumerate() {
                json_points(v, &format!("{pointer}/{i}"), out, over);
            }
            for (i, v) in (tested.len()..).zip(rest) {
                let mut past = Vec::new();
                json_points(v, &format!("{pointer}/{i}"), &mut past, over);
                over.append(&mut past);
            }
        }
        Value::String(s) => out.push(InsertionPoint {
            kind: InsertionKind::Json,
            name: pointer.to_string(),
            base_value: s.clone(),
            position: out.len(),
        }),
        Value::Number(n) => out.push(InsertionPoint {
            kind: InsertionKind::Json,
            name: pointer.to_string(),
            base_value: n.to_string(),
            position: out.len(),
        }),
        Value::Bool(b) => out.push(InsertionPoint {
            kind: InsertionKind::Json,
            name: pointer.to_string(),
            base_value: b.to_string(),
            position: out.len(),
        }),
        Value::Null => {}
    }
}

/// Every place in `req` a probe can be inserted, in a stable order, capped at `max`.
#[must_use]
pub fn insertion_points(
    req: &AuditRequest,
    test_headers: &[String],
    max: usize,
) -> Vec<InsertionPoint> {
    let mut points = limited_points(req, test_headers).0;
    points.truncate(max);
    points
}

/// [`insertion_points`] without a cap, and the points a long JSON array leaves out.
fn limited_points(
    req: &AuditRequest,
    test_headers: &[String],
) -> (Vec<InsertionPoint>, Vec<InsertionPoint>) {
    let (mut points, mut over) = (Vec::new(), Vec::new());
    let Ok(url) = Url::parse(&req.url) else {
        return (points, over);
    };
    for (i, (name, value)) in url.query_pairs().enumerate() {
        points.push(InsertionPoint {
            kind: InsertionKind::Query,
            name: name.into_owned(),
            base_value: value.into_owned(),
            position: i,
        });
    }
    match body_kind(req) {
        Some(InsertionKind::Form) => {
            for (i, (name, value)) in url::form_urlencoded::parse(req.body.as_bytes()).enumerate() {
                points.push(InsertionPoint {
                    kind: InsertionKind::Form,
                    name: name.into_owned(),
                    base_value: value.into_owned(),
                    position: i,
                });
            }
        }
        Some(InsertionKind::Json) => {
            if let Ok(value) = serde_json::from_str::<Value>(&req.body) {
                json_points(&value, "", &mut points, &mut over);
            }
        }
        Some(InsertionKind::Xml) => {
            if let Some(found) = XML_TEXT_NODE.captures(&req.body).and_then(|c| c.get(1)) {
                points.push(InsertionPoint {
                    kind: InsertionKind::Xml,
                    name: "first text node".into(),
                    base_value: found.as_str().to_string(),
                    position: found.start(),
                });
            }
        }
        _ => {}
    }
    if let Some(cookie) = req.headers.get("cookie") {
        for (i, pair) in cookie.split(';').enumerate() {
            if let Some((name, value)) = pair.trim().split_once('=') {
                points.push(InsertionPoint {
                    kind: InsertionKind::Cookie,
                    name: name.to_string(),
                    base_value: value.to_string(),
                    position: i,
                });
            }
        }
    }
    for name in test_headers {
        points.push(InsertionPoint {
            kind: InsertionKind::Header,
            name: name.clone(),
            base_value: req.headers.get(name).unwrap_or("").to_string(),
            position: 0,
        });
    }
    let segments: Vec<&str> = url.path().split('/').collect();
    for (i, segment) in segments.iter().enumerate() {
        if !segment.is_empty() {
            points.push(InsertionPoint {
                kind: InsertionKind::PathSegment,
                name: format!("path[{i}]"),
                base_value: percent_decode(segment),
                position: i,
            });
        }
    }
    (points, over)
}

static XML_TEXT_NODE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r">([^<>\s][^<>]*)</").unwrap_or_else(|_| unreachable!()));

fn percent_decode(text: &str) -> String {
    url::form_urlencoded::parse(format!("v={}", text.replace('+', "%2B")).as_bytes())
        .next()
        .map(|(_, v)| v.into_owned())
        .unwrap_or_default()
}

/// Characters a path segment probe keeps literal; everything else is percent-encoded.
fn encode_path_segment(value: &str) -> String {
    let mut out = String::new();
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:@".contains(&byte) {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

fn encode_cookie_value(value: &str) -> String {
    let mut out = String::new();
    for c in value.chars() {
        match c {
            ';' | ',' | ' ' | '\r' | '\n' | '%' => {
                let mut buf = [0u8; 4];
                for byte in c.encode_utf8(&mut buf).bytes() {
                    out.push_str(&format!("%{byte:02X}"));
                }
            }
            _ => out.push(c),
        }
    }
    out
}

/// `req` with `value` placed at `point`. `None` when the value cannot be carried there
/// (e.g. a line break in a header).
#[must_use]
pub fn inject(req: &AuditRequest, point: &InsertionPoint, value: &str) -> Option<AuditRequest> {
    let mut out = req.clone();
    match point.kind {
        InsertionKind::Query => {
            let mut url = Url::parse(&req.url).ok()?;
            let pairs: Vec<(String, String)> = url
                .query_pairs()
                .enumerate()
                .map(|(i, (k, v))| {
                    let v = if i == point.position {
                        value.to_string()
                    } else {
                        v.into_owned()
                    };
                    (k.into_owned(), v)
                })
                .collect();
            url.query_pairs_mut().clear().extend_pairs(pairs);
            out.url = url.into();
        }
        InsertionKind::Form => {
            let mut serializer = url::form_urlencoded::Serializer::new(String::new());
            for (i, (k, v)) in url::form_urlencoded::parse(req.body.as_bytes()).enumerate() {
                serializer.append_pair(&k, if i == point.position { value } else { &v });
            }
            out.body = serializer.finish();
        }
        InsertionKind::Json => {
            let mut doc: Value = serde_json::from_str(&req.body).ok()?;
            *doc.pointer_mut(&point.name)? = Value::String(value.to_string());
            out.body = serde_json::to_string(&doc).ok()?;
        }
        InsertionKind::Xml => {
            let start = point.position;
            let end = start + point.base_value.len();
            let escaped = value
                .replace('&', "&amp;")
                .replace('<', "&lt;")
                .replace('>', "&gt;");
            out.body = format!("{}{}{}", &req.body[..start], escaped, &req.body[end..]);
        }
        InsertionKind::Cookie => {
            let cookie = req.headers.get("cookie")?;
            let rebuilt: Vec<String> = cookie
                .split(';')
                .enumerate()
                .map(|(i, pair)| {
                    let pair = pair.trim();
                    match pair.split_once('=') {
                        Some((name, _)) if i == point.position => {
                            format!("{name}={}", encode_cookie_value(value))
                        }
                        _ => pair.to_string(),
                    }
                })
                .collect();
            out.headers.set("cookie", rebuilt.join("; "));
        }
        InsertionKind::Header => {
            if value.contains(['\r', '\n', '\0']) {
                return None;
            }
            out.headers.set(&point.name, value);
        }
        InsertionKind::PathSegment => {
            let mut url = Url::parse(&req.url).ok()?;
            let segments: Vec<String> = url
                .path()
                .split('/')
                .enumerate()
                .map(|(i, s)| {
                    if i == point.position {
                        encode_path_segment(value)
                    } else {
                        s.to_string()
                    }
                })
                .collect();
            url.set_path(&segments.join("/"));
            out.url = url.into();
        }
    }
    Some(out)
}

/// `req` with the parameter at `point` moved to `place`, and where it then is. `None` when
/// `place` cannot carry it: not a parameter, a body of another kind, or a value or header name
/// the relocation refuses.
fn relocate(
    req: &AuditRequest,
    point: &InsertionPoint,
    place: &RelocationPlace,
) -> Option<(AuditRequest, InsertionPoint)> {
    let rule = place.rule(point)?;
    // A field inside an array cannot be taken out: that would be a copy, not a move.
    if point.kind == InsertionKind::Json
        && let Ok(body) = serde_json::from_str::<Value>(&req.body)
        && point
            .name
            .match_indices('/')
            .any(|(at, _)| body.pointer(&point.name[..at]).is_some_and(Value::is_array))
    {
        return None;
    }
    // A form body takes the place of a JSON object only, and of no other body.
    if matches!(rule.target, PayloadRelocationTarget::FormField(_)) && !req.body.is_empty() {
        let fits = if point.kind == InsertionKind::Json {
            serde_json::from_str::<Value>(&req.body).is_ok_and(|body| body.is_object())
        } else {
            body_kind(req) == Some(InsertionKind::Form)
        };
        if !fits {
            return None;
        }
    }
    let mut out = RelocatableRequest {
        method: req.method.clone(),
        url: req.url.clone(),
        headers: req.headers.clone(),
        body: req.body.clone().into_bytes(),
    };
    apply_payload_relocation(&mut out, &rule, &point.base_value).ok()?;
    let out = AuditRequest {
        method: out.method,
        url: out.url,
        headers: out.headers,
        body: String::from_utf8(out.body).ok()?,
    };
    let (kind, name, position) = match rule.target {
        PayloadRelocationTarget::QueryParam(name) => {
            let url = Url::parse(&out.url).ok()?;
            let at = url.query_pairs().position(|(k, _)| k == name.as_str())?;
            (InsertionKind::Query, name, at)
        }
        PayloadRelocationTarget::FormField(name) => {
            let at = url::form_urlencoded::parse(out.body.as_bytes())
                .position(|(k, _)| k == name.as_str())?;
            (InsertionKind::Form, name, at)
        }
        PayloadRelocationTarget::JsonField(name) => (InsertionKind::Json, name, 0),
        PayloadRelocationTarget::Header(name) => (InsertionKind::Header, name, 0),
    };
    let point = InsertionPoint {
        kind,
        name,
        base_value: point.base_value.clone(),
        position,
    };
    Some((out, point))
}

/// A parameter moved to another place, tested as an input of its own.
struct Moved {
    req: AuditRequest,
    point: InsertionPoint,
    /// Index of the point it was moved from.
    source: usize,
    /// Says in an issue which move reached it.
    note: String,
}

const fn place_name(kind: InsertionKind) -> &'static str {
    match kind {
        InsertionKind::Query => "the query string",
        InsertionKind::Form => "the form body",
        InsertionKind::Json => "the JSON body",
        InsertionKind::Header => "a header",
        InsertionKind::Xml => "the XML body",
        InsertionKind::Cookie => "a cookie",
        InsertionKind::PathSegment => "the path",
    }
}

// ---------------------------------------------------------------------------
// Detection rules (Penta-authored signatures)
// ---------------------------------------------------------------------------

struct Signatures {
    template_errors: Vec<Regex>,
    unix_passwd: Regex,
    win_ini: Regex,
}

static SIGNATURES: LazyLock<Signatures> = LazyLock::new(|| {
    let build = |p: &str| {
        RegexBuilder::new(p)
            .case_insensitive(true)
            .build()
            .unwrap_or_else(|_| unreachable!())
    };
    Signatures {
        template_errors: [
            r"jinja2\.exceptions\.\w+",
            r"TemplateSyntaxError",
            r"Twig[_\\]Error",
            r"freemarker\.core\.\w+Exception",
            r"FreeMarker template error",
            r"org\.apache\.velocity\.exception",
            r"Liquid::\w*Error",
            r"Smarty(?:Compiler)?Exception|Smarty error:",
            r"mako\.exceptions\.\w+",
            r"tornado\.template\.ParseError",
            r"org\.thymeleaf\.exceptions\.\w+",
            r"Parse error on line \d+:[\s\S]{0,200}Expecting",
            r"\(erb\):\d+: syntax error",
            r"django\.template\.exceptions\.TemplateSyntaxError",
            r"pug(?:\.compile)?.*Unexpected token|Error: [^\n]*\.(?:pug|jade):\d+",
            r"ejs:\d+[\s\S]{0,120}SyntaxError",
            r"Handlebars[\s\S]{0,80}(?:Parse error|Expecting)",
        ]
        .iter()
        .map(|p| build(p))
        .collect(),
        unix_passwd: build(r"root:[x*!]?:0:0:"),
        win_ini: build(r"\[fonts\]|; for 16-bit app support"),
    }
});

// ---------------------------------------------------------------------------
// Engine
// ---------------------------------------------------------------------------

pub(crate) struct Probe {
    pub(crate) status: u16,
    pub(crate) headers: HeaderList,
    pub(crate) body: String,
    pub(crate) duration_ms: u64,
    pub(crate) traffic_id: i64,
    /// It failed the login's check and was not cleared: nothing is clean by it.
    pub(crate) dead: bool,
    /// `duration_ms` is that of this one request: not so when it signed in or was sent twice.
    timed: bool,
}

impl Probe {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name)
    }

    fn is_html(&self) -> bool {
        self.header("content-type")
            .is_none_or(|ct| ct.to_ascii_lowercase().contains("html"))
    }

    /// Body length with every reflection of `payload` removed, so reflected probes compare
    /// fairly against each other.
    fn len_without(&self, payload: &str) -> usize {
        if payload.is_empty() {
            self.body.len()
        } else {
            self.body.len() - self.body.matches(payload).count() * payload.len()
        }
    }
}

struct Baseline {
    probe: Probe,
    /// Both baseline fetches returned the same status and near-identical length.
    stable: bool,
    slowest_ms: u64,
    /// Why the server refused the request as it was, on either fetch: a single-use token is
    /// accepted once only.
    refusal: Option<TryReason>,
    /// Either fetch got `400` or `422`.
    rejected: bool,
}

fn similar(a: &Probe, a_payload: &str, b: &Probe, b_payload: &str) -> bool {
    let (la, lb) = (a.len_without(a_payload), b.len_without(b_payload));
    a.status == b.status && la.abs_diff(lb) <= SIMILARITY_SLACK_BYTES.max(la.max(lb) / 50)
}

/// Budgeted, scope-checked, paced sender shared by the audit-style engines.
pub(crate) struct Scan<'a, 'c> {
    ctx: AttackContext<'a>,
    /// Every request but the visitor's goes as this account.
    account: Option<&'a AuditAccount>,
    control: &'c AttackControl,
    budget: usize,
    pub(crate) sent: usize,
    /// Requests that got a response.
    answered: usize,
    /// A request was due and the budget had none left.
    exhausted: bool,
    /// What ended the scan early: History failed or a refusal. Nothing more is sent after it.
    pub(crate) halted: Option<ScanEnding>,
    /// Why the last request that got no response got none. Whoever works through the inputs
    /// takes it after each one.
    pub(crate) missed: Option<UntestedReason>,
    /// Why the last request that did not go out was refused.
    refused: Option<String>,
    /// What the check that is running sees, when its answer is to be recorded.
    watch: Option<tries::Watch>,
    /// Why a login could not sign in; nothing more is sent after it.
    pub(crate) signed_out: Option<String>,
    /// The header or cookie the next request tests, which no session fills.
    tested: Vec<Slot>,
    /// The next request goes without the login: it stands for a visitor.
    anonymous: bool,
    /// An answer failed the login's check and was not cleared: nothing is clean from it.
    pub(crate) dead: bool,
}

impl<'a, 'c> Scan<'a, 'c> {
    pub(crate) const fn new(
        ctx: AttackContext<'a>,
        control: &'c AttackControl,
        budget: usize,
    ) -> Self {
        Self {
            ctx,
            account: None,
            control,
            budget,
            sent: 0,
            answered: 0,
            exhausted: false,
            halted: None,
            missed: None,
            refused: None,
            watch: None,
            signed_out: None,
            tested: Vec::new(),
            anonymous: false,
            dead: false,
        }
    }
}

impl<'a> Scan<'a, '_> {
    /// Why no further request goes out, once none does.
    pub(crate) fn over(&self) -> Option<UntestedReason> {
        match &self.halted {
            Some(ScanEnding::Refused { .. }) => Some(UntestedReason::NotSent),
            Some(_) => Some(UntestedReason::Stopped),
            None if self.signed_out.is_some() => Some(UntestedReason::SignInFailed),
            None if self.exhausted => Some(UntestedReason::BudgetSpent),
            None if self.control.is_stopped() => Some(UntestedReason::Stopped),
            None => None,
        }
    }

    pub(crate) fn ending(&self) -> ScanEnding {
        match &self.halted {
            Some(ending) => ending.clone(),
            None if self.exhausted => ScanEnding::BudgetSpent,
            None if self.control.is_stopped() => ScanEnding::Stopped,
            None => ScanEnding::Completed,
        }
    }

    /// [`Self::failure`] for a test whose report has no place to list a request as untested:
    /// a dead session is said, not read as "nothing accepted".
    pub(crate) fn dead_failure(&self) -> Option<String> {
        if self.dead {
            return Some(
                "The session was dead: requests were answered as signed out, so the results say \
                 nothing."
                    .into(),
            );
        }
        self.failure()
    }

    /// What went wrong, when History failed or the run was refused.
    pub(crate) fn failure(&self) -> Option<String> {
        self.ending().error().map(str::to_string)
    }

    /// Why nothing could be compared: what stopped or refused the send.
    pub(crate) fn no_baseline(&self) -> String {
        match (self.failure(), &self.refused) {
            (Some(failure), _) => failure,
            (None, Some(refused)) => format!("The baseline request was not sent: {refused}"),
            (None, None) => "The baseline request failed or is out of scope".to_string(),
        }
    }

    /// Whether one of `probes` took a time that is not its request's own, because a sign-in
    /// came in between. Such a time proves nothing, so the check is not a clean one.
    fn untimed(&mut self, probes: &[&Probe]) -> bool {
        let untimed = probes.iter().any(|probe| !probe.timed);
        if untimed && let Some(watch) = &mut self.watch {
            watch.unstable = true;
        }
        untimed
    }

    /// Send `req`; without a response, `missed` says why.
    pub(crate) async fn send(&mut self, req: &AuditRequest) -> Option<Probe> {
        // Boxed: every probe of every check is a copy of this future in its caller's frame.
        match Box::pin(self.answer(req)).await {
            Ok(probe) => {
                self.answered += 1;
                self.dead |= probe.dead;
                if let Some(watch) = &mut self.watch {
                    watch.attacks.push(probe.traffic_id);
                    if probe.dead {
                        watch.unheard = Some(TryReason::SessionExpired);
                    } else if let Some(reason) = unanswered(
                        &req.url,
                        probe.status,
                        probe.header("location").unwrap_or_default(),
                    ) {
                        watch.unheard = Some(reason);
                    }
                }
                Some(probe)
            }
            Err(reason) => {
                self.missed = Some(reason);
                if let Some(watch) = &mut self.watch {
                    watch.missed = Some(reason);
                }
                None
            }
        }
    }

    async fn answer(&mut self, req: &AuditRequest) -> Result<Probe, UntestedReason> {
        if let Some(reason) = self.over() {
            return Err(reason);
        }
        if self.account.is_some()
            && !self.anonymous
            && Url::parse(&req.url).is_ok_and(|url| {
                request_unsafe_to_follow(&req.method, &url, &req.headers, req.body.as_bytes())
            })
        {
            return Err(UntestedReason::UnsafeAsAccount);
        }
        if self.sent >= self.budget {
            self.exhausted = true;
            return Err(UntestedReason::BudgetSpent);
        }
        if !self.control.proceed().await {
            return Err(UntestedReason::Stopped);
        }
        if let PolicyDecision::Deny { reason } | PolicyDecision::RequireApproval { reason } =
            self.ctx.policy.evaluate_url(&req.url, ActionRisk::Active)
        {
            self.refused = Some(reason);
            return Err(UntestedReason::NotSent);
        }
        let host = Url::parse(&req.url)
            .ok()
            .and_then(|u| u.host_str().map(str::to_string))
            .unwrap_or_default();
        let Some(_slot) = self.control.paced(self.ctx.pacer, &host).await else {
            return Err(UntestedReason::Stopped);
        };
        let acting = match self.account.filter(|_| !self.anonymous) {
            Some(account) => Some((account, self.login_of(account, &req.url)?)),
            None => None,
        };
        let mut replay = ReplayRequest {
            method: req.method.clone(),
            url: req.url.clone(),
            headers: req.headers.clone(),
            body: req.body.clone().into_bytes(),
        };
        // The visitor beside an account carries nobody's session.
        if self.anonymous
            && self.account.is_some()
            && let Err(why) = strip_all_sessions(self.ctx.store, &mut replay)
        {
            self.refused = Some(why);
            return Err(UntestedReason::NotSent);
        }
        self.sent += 1;
        let dead = AtomicBool::new(false);
        let options = ReplayOptions {
            blobs: self.ctx.blobs,
            bus: self.ctx.bus,
            tool_source: ToolSource::Scanner,
            foreign_host: ForeignHost::IfInScope,
            sessions: self.ctx.sessions,
            login: if self.anonymous {
                LoginUse::Off
            } else {
                LoginUse::Rules
            },
            tested: &self.tested,
            dead_answer: Some(&dead),
            ..ReplayOptions::default()
        };
        let mut timed = true;
        let sent = match acting {
            None => {
                self.control
                    .in_flight(replay_with_options(
                        &replay,
                        self.ctx.policy,
                        self.ctx.store,
                        options,
                    ))
                    .await
            }
            Some((account, (sessions, login))) => {
                let send = AccountSend {
                    ctx: LoginContext {
                        policy: self.ctx.policy,
                        store: self.ctx.store,
                        blobs: self.ctx.blobs,
                        bus: self.ctx.bus,
                        vault_broker: None,
                    },
                    sessions,
                    caller: Caller::Run(Arc::clone(&account.budget)),
                    sign_in: SignInMode::May,
                    refused: &|_| false,
                    tested: &self.tested,
                };
                let answer = self
                    .control
                    .in_flight(send_as(&login, &replay, send, options))
                    .await;
                match answer {
                    Ok(answer)
                        if matches!(answer.standing, Some(Standing::Dead | Standing::Unknown)) =>
                    {
                        // A refusal that may be the session's says nothing of the input.
                        return Err(UntestedReason::SignInFailed);
                    }
                    Ok(answer) => {
                        timed = !(answer.signed_in_again || answer.sent_twice);
                        Ok(answer.response)
                    }
                    Err(error) => Err(error),
                }
            }
        };
        let resp = match sent {
            Ok(resp) => resp,
            Err(err @ ReplayError::Unrecorded { .. }) => {
                self.halted = Some(ScanEnding::HistoryFailed {
                    reason: err.to_string(),
                });
                return Err(UntestedReason::Stopped);
            }
            Err(err @ (ReplayError::Vault(_) | ReplayError::Upstream(_))) => {
                self.halted = Some(ScanEnding::Refused {
                    reason: err.to_string(),
                });
                return Err(UntestedReason::NotSent);
            }
            Err(_) if self.control.is_stopped() => return Err(UntestedReason::Stopped),
            Err(ReplayError::SignIn {
                account,
                why,
                answer,
            }) => {
                self.signed_out = Some(format!("cannot sign in as {account}: {why}"));
                if let (Some(watch), Some(answer)) = (&mut self.watch, answer) {
                    watch.attacks.push(answer.traffic_id);
                }
                return Err(UntestedReason::SignInFailed);
            }
            Err(ReplayError::PolicyDenied(reason)) => {
                self.refused = Some(reason);
                return Err(UntestedReason::NotSent);
            }
            Err(ReplayError::InvalidUrl(..) | ReplayError::Store(_)) => {
                return Err(UntestedReason::NotSent);
            }
            Err(ReplayError::Dns(_) | ReplayError::Transport(_)) => {
                return Err(UntestedReason::NoAnswer);
            }
        };
        if let Some(host) = Url::parse(&req.url)
            .ok()
            .and_then(|u| u.host_str().map(str::to_string))
        {
            self.ctx
                .pacer
                .record_status(&host, resp.status_code, resp.headers.get("retry-after"));
        }
        let mut body = resp.body_utf8;
        if body.len() > MAX_BODY_FOR_ANALYSIS {
            let mut cut = MAX_BODY_FOR_ANALYSIS;
            while !body.is_char_boundary(cut) {
                cut -= 1;
            }
            body.truncate(cut);
        }
        Ok(Probe {
            status: resp.status_code,
            headers: resp.headers,
            body,
            duration_ms: resp.duration_ms,
            traffic_id: resp.traffic_id,
            dead: dead.into_inner(),
            timed,
        })
    }

    /// The account's login for `url`, and where its session is kept. An account that cannot
    /// be used ends the audit.
    fn login_of(
        &mut self,
        account: &AuditAccount,
        url: &str,
    ) -> Result<(&'a SessionRegistry, AccountLogin), UntestedReason> {
        let parsed = Url::parse(url).map_err(|_| UntestedReason::NotSent)?;
        let why = match (
            self.ctx.sessions,
            account_login(self.ctx.store, &account.name, &parsed),
        ) {
            (Some(sessions), Ok(Some(login))) => return Ok((sessions, login)),
            (_, Err(why @ NotUsable::Host)) => {
                self.refused = Some(format!("cannot act as {}: {why}", account.name));
                return Err(UntestedReason::NotSent);
            }
            (_, Err(why)) => why.to_string(),
            (_, Ok(None)) => "no enabled login names it".to_string(),
            (None, Ok(Some(_))) => "nothing keeps its session here".to_string(),
        };
        self.signed_out = Some(format!("cannot act as {}: {why}", account.name));
        Err(UntestedReason::SignInFailed)
    }

    async fn probe(
        &mut self,
        req: &AuditRequest,
        point: &InsertionPoint,
        value: &str,
    ) -> Option<Probe> {
        let injected = inject(req, point, value)?;
        self.send_testing(&injected, tested_slot(point.kind, &point.name))
            .await
    }

    /// Send `req`, in which `tested` is under test.
    pub(crate) async fn send_testing(
        &mut self,
        req: &AuditRequest,
        tested: Vec<Slot>,
    ) -> Option<Probe> {
        self.tested = tested;
        let probe = self.send(req).await;
        self.tested.clear();
        probe
    }

    async fn baseline(&mut self, req: &AuditRequest) -> Option<Baseline> {
        let first = self.send(req).await?;
        let second = self.send(req).await?;
        let refused = |probe: &Probe| {
            let location = probe.header("location").unwrap_or_default();
            baseline_refusal(&req.url, probe.status, location)
        };
        Some(Baseline {
            refusal: refused(&first).or_else(|| refused(&second)),
            rejected: [&first, &second]
                .iter()
                .any(|probe| matches!(probe.status, 400 | 422)),
            stable: similar(&first, "", &second, ""),
            slowest_ms: first.duration_ms.max(second.duration_ms),
            probe: first,
        })
    }
}

/// What a probe at this point must keep a session from filling.
fn tested_slot(kind: InsertionKind, name: &str) -> Vec<Slot> {
    match kind {
        InsertionKind::Header => vec![Slot::Header(name.to_string())],
        InsertionKind::Cookie => vec![Slot::Cookie(name.to_string())],
        InsertionKind::Query
        | InsertionKind::Form
        | InsertionKind::Json
        | InsertionKind::Xml
        | InsertionKind::PathSegment => Vec::new(),
    }
}

struct Found {
    confidence: Confidence,
    payload: String,
    evidence: Vec<String>,
    detail: String,
    exchanges: Vec<ProofExchange>,
}

/// The marker for `seed`: the same for as long as Penta runs, and random to anyone else.
pub(crate) fn canary(seed: &str) -> String {
    static KEY: LazyLock<String> = LazyLock::new(policy::generate_run_nonce);
    let digest = Sha256::digest(format!("{}{seed}", *KEY));
    format!("x{}", &hex::encode(digest)[..10])
}

/// Whether `text` has the shape [`canary`] gives.
pub(crate) fn is_canary(text: &str) -> bool {
    text.strip_prefix('x')
        .is_some_and(|hex| hex.len() == 10 && hex.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// Different for every run.
fn run_id() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos())
}

/// A callback a probe may cause, and what to report when it comes.
struct OastToken {
    token: String,
    check: CheckId,
    /// Index of the request probed.
    request: usize,
    /// The exchange that carried the token.
    traffic_id: i64,
    point: InsertionPoint,
    payload: String,
    moved: Option<MovedFrom>,
}

/// The request a moved input makes, and what an issue says of the move.
#[derive(Clone)]
struct MovedFrom {
    req: AuditRequest,
    note: String,
}

/// The callbacks an audit waits for.
struct OastWatch {
    /// Makes the tokens of this run its own: a callback an earlier run caused confirms nothing.
    run: u128,
    /// Index of the request being probed.
    request: usize,
    tokens: Vec<OastToken>,
    /// The input being probed, when it was moved.
    moved: Option<MovedFrom>,
}

impl OastWatch {
    fn new() -> Self {
        Self {
            run: run_id(),
            request: 0,
            tokens: Vec::new(),
            moved: None,
        }
    }

    fn expect(
        &mut self,
        token: String,
        check: CheckId,
        traffic_id: i64,
        point: &InsertionPoint,
        payload: String,
    ) {
        self.tokens.push(OastToken {
            token,
            check,
            request: self.request,
            traffic_id,
            point: point.clone(),
            payload,
            moved: self.moved.clone(),
        });
    }
}

/// Run one check against one insertion point.
async fn run_check(
    scan: &mut Scan<'_, '_>,
    check: CheckId,
    cfg: &ActiveAuditConfig,
    req: &AuditRequest,
    point: &InsertionPoint,
    base: &Baseline,
    oast: &mut OastWatch,
) -> Option<Found> {
    let sigs = &*SIGNATURES;
    let v = &point.base_value;
    match check {
        CheckId::SqlError => sql_error_check(scan, req, point, base).await,
        CheckId::SqlBoolean => {
            if !base.stable {
                if let Some(watch) = &mut scan.watch {
                    watch.unstable = true;
                }
                return None;
            }
            let pairs: [(&str, &str); 4] = [
                (" AND 7=7", " AND 7=8"),
                ("' AND '7'='7", "' AND '7'='8"),
                ("\" AND \"7\"=\"7", "\" AND \"7\"=\"8"),
                ("' AND 7=7-- -", "' AND 7=8-- -"),
            ];
            for (t, f) in pairs {
                let (tp, fp) = (format!("{v}{t}"), format!("{v}{f}"));
                let truthy = scan.probe(req, point, &tp).await?;
                if !similar(&truthy, &tp, &base.probe, "") {
                    continue;
                }
                let falsy = scan.probe(req, point, &fp).await?;
                if similar(&truthy, &tp, &falsy, &fp) {
                    continue;
                }
                // Confirm both outcomes repeat before reporting.
                let truthy2 = scan.probe(req, point, &tp).await?;
                let falsy2 = scan.probe(req, point, &fp).await?;
                if similar(&truthy2, &tp, &truthy, &tp) && similar(&falsy2, &fp, &falsy, &fp) {
                    return Some(Found {
                        confidence: Confidence::Firm,
                        payload: format!("{tp} / {fp}"),
                        evidence: Vec::new(),
                        detail: format!(
                            "A true condition returned the normal response ({} bytes, status {}); a false condition changed it ({} bytes, status {}), reproducibly.",
                            truthy.len_without(&tp),
                            truthy.status,
                            falsy.len_without(&fp),
                            falsy.status
                        ),
                        exchanges: vec![
                            ProofExchange::attack(falsy.traffic_id),
                            ProofExchange::control(truthy.traffic_id),
                            ProofExchange::repeat(falsy2.traffic_id),
                            ProofExchange::repeat(truthy2.traffic_id),
                        ],
                    });
                }
            }
            None
        }
        CheckId::SqlTime => {
            confirmed_delay(
                scan,
                cfg,
                req,
                point,
                base,
                &[
                    "' AND SLEEP({d})-- -",
                    " AND SLEEP({d})",
                    "' AND (SELECT 1 FROM PG_SLEEP({d}))::text='1",
                    "'||(SELECT PG_SLEEP({d}))||'",
                    "'; WAITFOR DELAY '0:0:{d}'-- -",
                    " WAITFOR DELAY '0:0:{d}'",
                ],
                "",
            )
            .await
        }
        CheckId::XssReflected => {
            let token = canary(&format!("xss{}{}", req.url, point.name));
            let tag = format!("<{token}x>");
            let payload = format!("{v}{tag}");
            let probe = scan.probe(req, point, &payload).await?;
            if probe.is_html() && probe.body.contains(&tag) {
                return Some(Found {
                    confidence: Confidence::Firm,
                    payload,
                    evidence: vec![tag],
                    detail: "An arbitrary HTML tag sent in this parameter is returned unencoded in an HTML response.".into(),
                    exchanges: vec![ProofExchange::attack(probe.traffic_id)],
                });
            }
            let script_break = format!("'\"-{token}-\"'");
            let payload = format!("{v}{script_break}");
            let probe = scan.probe(req, point, &payload).await?;
            if probe.is_html()
                && probe.body.contains(&script_break)
                && script_context(&probe.body, &script_break)
            {
                return Some(Found {
                    confidence: Confidence::Tentative,
                    payload,
                    evidence: vec![script_break],
                    detail: "Quote characters are reflected unescaped inside a <script> block."
                        .into(),
                    exchanges: vec![ProofExchange::attack(probe.traffic_id)],
                });
            }
            None
        }
        CheckId::PathTraversal => {
            let looks_like_file = point.kind == InsertionKind::PathSegment
                || v.contains(['.', '/', '\\'])
                || [
                    "file", "path", "page", "doc", "template", "include", "dir", "download", "img",
                    "image", "load", "name", "folder",
                ]
                .iter()
                .any(|hint| point.name.to_ascii_lowercase().contains(hint));
            if !looks_like_file && cfg.strategy != AuditStrategy::Thorough {
                return None;
            }
            let payloads = [
                "../../../../../../../../../../etc/passwd",
                "....//....//....//....//....//....//etc/passwd",
                "/etc/passwd",
                "..%2f..%2f..%2f..%2f..%2f..%2f..%2fetc%2fpasswd",
                "..\\..\\..\\..\\..\\..\\..\\windows\\win.ini",
                "C:\\Windows\\win.ini",
            ];
            for payload in payloads {
                let probe = scan.probe(req, point, payload).await?;
                for re in [&sigs.unix_passwd, &sigs.win_ini] {
                    if let Some(m) = re.find(&probe.body)
                        && !re.is_match(&base.probe.body)
                    {
                        return Some(Found {
                            confidence: Confidence::Certain,
                            payload: payload.to_string(),
                            evidence: vec![m.as_str().to_string()],
                            detail: "The response contains the content of a well-known operating system file.".into(),
                            exchanges: vec![ProofExchange::attack(probe.traffic_id)],
                        });
                    }
                }
            }
            None
        }
        CheckId::CommandInjection => {
            // The marker only appears if the shell evaluated the arithmetic.
            let word = canary(&format!("cmd{}{}", req.url, point.name));
            let expected = format!("{word}1337");
            let command = format!("echo {word}$((7*191))");
            for sep in [";", "|", "&&", "\n", "$(", "`"] {
                let payload = match sep {
                    "$(" => format!("{v}$({command})"),
                    "`" => format!("{v}`{command}`"),
                    _ => format!("{v}{sep}{command}{sep}"),
                };
                // A header cannot hold a line break; the other payloads still can run in one.
                if inject(req, point, &payload).is_none() {
                    continue;
                }
                let probe = scan.probe(req, point, &payload).await?;
                if probe.body.contains(&expected) && !base.probe.body.contains(&expected) {
                    return Some(Found {
                        confidence: Confidence::Certain,
                        payload,
                        evidence: vec![expected],
                        detail: "A shell arithmetic expression sent in this parameter was evaluated and its result returned.".into(),
                        exchanges: vec![ProofExchange::attack(probe.traffic_id)],
                    });
                }
            }
            if cfg.strategy == AuditStrategy::Fast {
                return None;
            }
            let delay = cfg.time_delay_secs.clamp(2, 20);
            let threshold = base.slowest_ms + delay * 1000 * 9 / 10;
            for template in [
                ";sleep {d};",
                "|sleep {d}|",
                "$(sleep {d})",
                "&ping -n {n} 127.0.0.1&",
            ] {
                let render = |d: u64| {
                    template
                        .replace("{d}", &d.to_string())
                        .replace("{n}", &(d + 1).to_string())
                };
                let slow = format!("{v}{}", render(delay));
                let probe = scan.probe(req, point, &slow).await?;
                if scan.untimed(&[&probe]) {
                    return None;
                }
                if probe.duration_ms < threshold {
                    continue;
                }
                let control = scan.probe(req, point, &format!("{v}{}", render(0))).await?;
                if scan.untimed(&[&control]) {
                    return None;
                }
                if control.duration_ms < threshold {
                    return Some(Found {
                        confidence: Confidence::Firm,
                        payload: slow,
                        evidence: Vec::new(),
                        detail: format!(
                            "A {delay}s sleep command took {} ms; a 0s sleep took {} ms.",
                            probe.duration_ms, control.duration_ms
                        ),
                        exchanges: vec![
                            ProofExchange::attack(probe.traffic_id),
                            ProofExchange::control(control.traffic_id),
                        ],
                    });
                }
            }
            None
        }
        CheckId::TemplateInjection => {
            let expected = "1337";
            if !base.probe.body.contains(expected) {
                for template in [
                    "{{7*191}}",
                    "${7*191}",
                    "<%= 7*191 %>",
                    "#{7*191}",
                    "${{7*191}}",
                ] {
                    let payload = format!("{v}{template}");
                    let probe = scan.probe(req, point, &payload).await?;
                    if probe.body.contains(expected) {
                        return Some(Found {
                            confidence: Confidence::Firm,
                            payload,
                            evidence: vec![expected.to_string()],
                            detail: "A template expression sent in this parameter was evaluated by the server.".into(),
                            exchanges: vec![ProofExchange::attack(probe.traffic_id)],
                        });
                    }
                }
            }
            // Error-based: a syntax polyglot that breaks every common engine's parser.
            let payload = format!("{v}${{{{<%[%'\"}}}}%\\.");
            let probe = scan.probe(req, point, &payload).await?;
            if let Some(m) = SIGNATURES
                .template_errors
                .iter()
                .filter(|re| !re.is_match(&base.probe.body))
                .find_map(|re| re.find(&probe.body))
            {
                return Some(Found {
                    confidence: Confidence::Firm,
                    payload,
                    evidence: vec![m.as_str().to_string()],
                    detail: "Template syntax sent in this parameter made the server report a template engine parse error, so the value is compiled as a template.".into(),
                    exchanges: vec![ProofExchange::attack(probe.traffic_id)],
                });
            }
            if cfg.strategy == AuditStrategy::Fast {
                return None;
            }
            // Blind: engine-specific sleeps, confirmed against the same expression with 0s.
            confirmed_delay(
                scan,
                cfg,
                req,
                point,
                base,
                &[
                    "{{cycler.__init__.__globals__.os.popen('sleep {d}').read()}}",
                    "${__import__('time').sleep({d})}",
                    "<%= sleep({d}) %>",
                    "{{['sleep {d}']|filter('system')}}",
                    "${\"freemarker.template.utility.Execute\"?new()(\"sleep {d}\")}",
                    "{system('sleep {d}')}",
                    "<%= global.process.mainModule.require('child_process').execSync('sleep {d}') %>",
                    "#{T(java.lang.Thread).sleep({d}000)}",
                ],
                "Blind template injection: ",
            )
            .await
        }
        CheckId::OpenRedirect => {
            let lower = point.name.to_ascii_lowercase();
            let redirect_like = v.starts_with("http")
                || v.starts_with('/')
                || [
                    "url", "redirect", "next", "return", "dest", "continue", "goto", "target",
                    "callback", "forward",
                ]
                .iter()
                .any(|hint| lower.contains(hint));
            if !redirect_like {
                return None;
            }
            let host = format!(
                "{}.invalid",
                canary(&format!("redirect{}{}", req.url, point.name))
            );
            for payload in [format!("https://{host}/"), format!("//{host}/")] {
                let probe = scan.probe(req, point, &payload).await?;
                let location = probe.header("location").unwrap_or("");
                let meta = probe.body.contains(&host)
                    && probe
                        .body
                        .to_ascii_lowercase()
                        .contains("http-equiv=\"refresh\"");
                if ((300..400).contains(&probe.status)
                    && location.trim_start().starts_with(&payload))
                    || meta
                {
                    return Some(Found {
                        confidence: Confidence::Firm,
                        evidence: vec![if meta { host } else { location.to_string() }],
                        payload,
                        detail: "The application redirects to an arbitrary external host taken from this parameter.".into(),
                        exchanges: vec![ProofExchange::attack(probe.traffic_id)],
                    });
                }
            }
            None
        }
        CheckId::HeaderInjection => {
            if matches!(
                point.kind,
                InsertionKind::Header
                    | InsertionKind::Cookie
                    | InsertionKind::Json
                    | InsertionKind::Xml
            ) {
                return None;
            }
            let token = canary(&format!("crlf{}{}", req.url, point.name));
            let payload = format!("{v}\r\n{token}: {token}");
            let probe = scan.probe(req, point, &payload).await?;
            if probe.header(&token).is_some_and(|h| h.contains(&token)) {
                return Some(Found {
                    confidence: Confidence::Certain,
                    payload,
                    evidence: vec![format!("{token}: {token}")],
                    detail: "Line breaks sent in this parameter create a new response header."
                        .into(),
                    exchanges: vec![ProofExchange::attack(probe.traffic_id)],
                });
            }
            None
        }
        CheckId::XxeFile => {
            if point.kind != InsertionKind::Xml {
                return None;
            }
            let body = with_external_entity(&req.body, point, "file:///etc/passwd")?;
            let probe = scan
                .send(&AuditRequest {
                    body,
                    ..req.clone()
                })
                .await?;
            if let Some(m) = sigs.unix_passwd.find(&probe.body) {
                return Some(Found {
                    confidence: Confidence::Certain,
                    payload: "<!ENTITY x SYSTEM \"file:///etc/passwd\">".into(),
                    evidence: vec![m.as_str().to_string()],
                    detail: "An external entity declared in the XML body was resolved and its file content returned.".into(),
                    exchanges: vec![ProofExchange::attack(probe.traffic_id)],
                });
            }
            None
        }
        CheckId::CachePoisoning | CheckId::Custom => None,
        CheckId::OutOfBand => {
            let zone = cfg
                .oast_dns_zone
                .as_deref()
                .map(|z| z.trim().trim_matches('.'))
                .filter(|z| !z.is_empty());
            let token = canary(&format!(
                "oob{}{}{}{}",
                oast.run,
                req.url,
                point.name,
                oast.tokens.len()
            ));
            // A host under the DNS zone shows a fetch as a lookup even when HTTP egress is blocked.
            let url = match (zone, cfg.oast_callback_base.as_deref()) {
                (Some(zone), _) => format!("http://{token}.{zone}/"),
                (None, Some(base)) => format!("{}/{token}", base.trim_end_matches('/')),
                (None, None) => return None,
            };
            if let Some(zone) = zone
                && point.kind != InsertionKind::Xml
            {
                for (at, (before, after)) in [("|", "|"), ("$(", ")"), ("&", "&")]
                    .into_iter()
                    .enumerate()
                {
                    let lookup = canary(&format!("{token}cmd{at}"));
                    let payload = format!("{v}{before}nslookup {lookup}.{zone}{after}");
                    let probe = scan.probe(req, point, &payload).await?;
                    oast.expect(
                        lookup,
                        CheckId::CommandInjection,
                        probe.traffic_id,
                        point,
                        payload,
                    );
                }
            }
            if point.kind == InsertionKind::Xml {
                let body = with_external_entity(&req.body, point, &url)?;
                let probe = scan
                    .send(&AuditRequest {
                        body,
                        ..req.clone()
                    })
                    .await?;
                oast.expect(token, CheckId::XxeFile, probe.traffic_id, point, url);
            } else {
                let probe = scan.probe(req, point, &url).await?;
                oast.expect(token, CheckId::OutOfBand, probe.traffic_id, point, url);
            }
            None
        }
    }
}

/// Break the query with a quote, then close it: an injection when only the first is an error and
/// both repeat. A syntax error the closed quote causes too is a lead ([`is_sql_lead`]), and a
/// value the database could not convert is nothing: a bound parameter does that.
async fn sql_error_check(
    scan: &mut Scan<'_, '_>,
    req: &AuditRequest,
    point: &InsertionPoint,
    base: &Baseline,
) -> Option<Found> {
    let v = &point.base_value;
    let error_in = |probe: &Probe| sql_error::find(&probe.body, &base.probe.body);
    let mut lead = None;
    for (open, closed) in [("'", "''"), ("\"", "\"\""), ("')", "'')"), ("\\", "\\\\")] {
        let (open, closed) = (format!("{v}{open}"), format!("{v}{closed}"));
        // Without an answer the point is listed as not tested; a lead already seen still counts.
        let Some(attack) = scan.probe(req, point, &open).await else {
            break;
        };
        let Some((kind, text)) = error_in(&attack) else {
            continue;
        };
        if kind == SqlErrorKind::Conversion {
            continue;
        }
        let Some(control) = scan.probe(req, point, &closed).await else {
            break;
        };
        let control_failed = error_in(&control).is_some();
        if control_failed && (kind != SqlErrorKind::Syntax || lead.is_some()) {
            continue;
        }
        let Some(again) = scan.probe(req, point, &open).await else {
            break;
        };
        if error_in(&again).is_none_or(|(again, _)| again != kind) {
            continue;
        }
        let mut exchanges = vec![
            ProofExchange::attack(attack.traffic_id),
            ProofExchange::control(control.traffic_id),
            ProofExchange::repeat(again.traffic_id),
        ];
        if control_failed {
            lead = Some(Found {
                confidence: Confidence::Tentative,
                payload: open,
                evidence: vec![text],
                detail: format!(
                    "A quote in this input makes the database report a syntax error, and so does `{closed}`, where the quote is closed."
                ),
                exchanges,
            });
            continue;
        }
        let Some(control_again) = scan.probe(req, point, &closed).await else {
            break;
        };
        if error_in(&control_again).is_some() {
            continue;
        }
        exchanges.push(ProofExchange::repeat(control_again.traffic_id));
        return Some(Found {
            confidence: Confidence::Firm,
            payload: open,
            evidence: vec![text],
            detail: format!(
                "A quote in this input makes the database report an error, and `{closed}`, where the quote is closed, does not. Both repeat."
            ),
            exchanges,
        });
    }
    lead
}

/// Try each template (`{d}` = delay seconds) appended to the value; report the first whose delay
/// shows twice while the same template with 0 does not.
#[allow(clippy::too_many_arguments)]
async fn confirmed_delay(
    scan: &mut Scan<'_, '_>,
    cfg: &ActiveAuditConfig,
    req: &AuditRequest,
    point: &InsertionPoint,
    base: &Baseline,
    templates: &[&str],
    detail_prefix: &str,
) -> Option<Found> {
    let v = &point.base_value;
    let delay = cfg.time_delay_secs.clamp(2, 20);
    let threshold = base.slowest_ms + delay * 1000 * 9 / 10;
    for template in templates {
        let slow = format!("{v}{}", template.replace("{d}", &delay.to_string()));
        let probe = scan.probe(req, point, &slow).await?;
        if scan.untimed(&[&probe]) {
            return None;
        }
        if probe.duration_ms < threshold {
            continue;
        }
        let quick = format!("{v}{}", template.replace("{d}", "0"));
        let control = scan.probe(req, point, &quick).await?;
        let again = scan.probe(req, point, &slow).await?;
        if scan.untimed(&[&control, &again]) {
            return None;
        }
        if control.duration_ms < threshold && again.duration_ms >= threshold {
            return Some(Found {
                confidence: Confidence::Firm,
                payload: slow,
                evidence: Vec::new(),
                detail: format!(
                    "{detail_prefix}A {delay}s delay instruction took {} ms and {} ms; the same instruction with 0s took {} ms (baseline up to {} ms).",
                    probe.duration_ms, again.duration_ms, control.duration_ms, base.slowest_ms
                ),
                exchanges: vec![
                    ProofExchange::attack(probe.traffic_id),
                    ProofExchange::control(control.traffic_id),
                    ProofExchange::repeat(again.traffic_id),
                ],
            });
        }
    }
    None
}

/// Headers caches commonly leave out of the key that apps use to build absolute URLs.
const UNKEYED_HEADERS: [&str; 5] = [
    "X-Forwarded-Host",
    "X-Host",
    "X-Forwarded-Server",
    "X-Original-Host",
    "Forwarded",
];

/// Query parameters caches commonly strip from the key.
const UNKEYED_PARAMS: [&str; 3] = ["utm_content", "utm_source", "fbclid"];

/// Request-level cache poisoning probe. Each candidate input gets its own cache-buster so a
/// poisoned entry is never one real users get: send the input with a canary; if it is reflected,
/// request the same busted URL without it. The canary coming back proves the response was
/// cached with the unkeyed input.
async fn cache_poisoning(
    scan: &mut Scan<'_, '_>,
    req: &AuditRequest,
) -> Option<(Found, InsertionPoint)> {
    if !req.method.eq_ignore_ascii_case("GET") {
        return None;
    }
    // Fresh cache keys and tokens per run, so a response cached by an earlier run cannot
    // confirm this one.
    let run = run_id();
    let buster = canary(&format!("cb{run}"));
    let busted = |tag: &str, extra: Option<(&str, &str)>| -> Option<String> {
        let mut url = Url::parse(&req.url).ok()?;
        {
            let mut pairs = url.query_pairs_mut();
            pairs.append_pair(&buster, &canary(&format!("cb{run}{}{tag}", req.url)));
            if let Some((k, v)) = extra {
                pairs.append_pair(k, v);
            }
        }
        Some(url.into())
    };
    let mut candidates: Vec<(InsertionKind, &str)> = UNKEYED_HEADERS
        .iter()
        .map(|h| (InsertionKind::Header, *h))
        .collect();
    candidates.extend(UNKEYED_PARAMS.iter().map(|p| (InsertionKind::Query, *p)));
    for (kind, name) in candidates {
        let token = canary(&format!("cp{run}{}{name}", req.url));
        let host = format!("{token}.example");
        let mut poisoned = req.clone();
        let (value, clean_url) = match kind {
            InsertionKind::Header => {
                let value = if name == "Forwarded" {
                    format!("host={host}")
                } else {
                    host.clone()
                };
                poisoned.url = busted(name, None)?;
                poisoned.headers.set(name, value.clone());
                (value, poisoned.url.clone())
            }
            _ => {
                poisoned.url = busted(name, Some((name, &host)))?;
                (host.clone(), busted(name, None)?)
            }
        };
        let probe = scan
            .send_testing(&poisoned, tested_slot(kind, name))
            .await?;
        let reflected = |p: &Probe| {
            p.body.contains(&token) || p.headers.iter().any(|(_, v)| v.contains(&token))
        };
        if !reflected(&probe) {
            continue;
        }
        let clean = AuditRequest {
            url: clean_url,
            ..req.clone()
        };
        // What a visitor gets from the cache, so without the login.
        scan.anonymous = true;
        let hit = scan.send(&clean).await;
        scan.anonymous = false;
        let hit = hit?;
        if !reflected(&hit) {
            continue;
        }
        let cache_headers: Vec<String> = [
            "age",
            "x-cache",
            "cf-cache-status",
            "x-cache-status",
            "cache-control",
        ]
        .iter()
        .filter_map(|h| hit.header(h).map(|v| format!("{h}: {v}")))
        .collect();
        let point = InsertionPoint {
            kind,
            name: name.to_string(),
            base_value: String::new(),
            position: 0,
        };
        return Some((
            Found {
                confidence: Confidence::Certain,
                payload: format!("{name}: {value}"),
                evidence: std::iter::once(token).chain(cache_headers).collect(),
                detail: format!(
                    "{name} is not part of the cache key: a response built with it was cached, and a later request for {} without it got the injected value back. An attacker can serve that response to every visitor of the URL.",
                    clean.url
                ),
                // The visitor's request is the attack's effect; nothing here is a control.
                exchanges: vec![
                    ProofExchange::attack(probe.traffic_id),
                    ProofExchange::attack(hit.traffic_id),
                ],
            },
            point,
        ));
    }
    None
}

/// Counts the unproven low and info alerts of a run by what makes two of them the same: the
/// origin, the check, the input's name whatever the page, and a custom check's evidence.
struct Noise {
    max: usize,
    seen: BTreeMap<Alert, usize>,
}

/// What two alerts of one kind share.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct Alert {
    origin: String,
    class: String,
    severity: String,
    kind: InsertionKind,
    parameter: String,
    evidence: Vec<String>,
}

impl Noise {
    /// The origin and input `issue` repeats past the limit, when it is only to be counted.
    fn folds(&mut self, store: &WorkspaceStore, issue: &AuditIssue) -> Option<(String, String)> {
        // A proven or a graver issue is always reported.
        if self.max == 0
            || issue.confidence == Confidence::Certain
            || !["low", "info"]
                .iter()
                .any(|low| issue.severity.eq_ignore_ascii_case(low))
        {
            return None;
        }
        let url = Url::parse(&issue.url).ok()?;
        let origin = url.origin().ascii_serialization();
        // A request-level check names its input after the page.
        let parameter = if url.path() == "/" {
            issue.insertion_point.name.clone()
        } else {
            issue.insertion_point.name.replace(url.path(), "{path}")
        };
        // A built-in check's evidence carries a marker of its own on every page.
        let evidence = if issue.custom_id.is_some() {
            issue.evidence.clone()
        } else {
            Vec::new()
        };
        let seen = self
            .seen
            .entry(Alert {
                origin: origin.clone(),
                class: issue.class(),
                severity: issue.severity.clone(),
                kind: issue.insertion_point.kind,
                parameter: parameter.clone(),
                evidence,
            })
            .or_default();
        *seen += 1;
        // One the workspace already holds is told it was seen again.
        let known = || {
            let (_, fingerprint) = fingerprint_of(issue)?;
            store.find_finding_by_fingerprint(&fingerprint).ok()?
        };
        (*seen > self.max && known().is_none()).then_some((origin, parameter))
    }
}

/// The asset and fingerprint `issue` is stored under.
fn fingerprint_of(issue: &AuditIssue) -> Option<(String, String)> {
    let parsed = Url::parse(&issue.url).ok()?;
    let asset = parsed.host_str().unwrap_or_default().to_string();
    let fingerprint = parameter_fingerprint(
        &issue.class(),
        &asset,
        &format!("{} {}", issue.method, parsed.path()),
        &issue.insertion_point.name,
    );
    Some((asset, fingerprint))
}

/// Store and announce `issue`, or count it when it is one repeat too many.
fn emit_issue(
    ctx: AttackContext<'_>,
    on_event: &mut impl FnMut(AuditEvent),
    report: &mut AuditReport,
    noise: &mut Noise,
    mut issue: AuditIssue,
    account: Option<&AuditAccount>,
) -> Option<String> {
    if let Some((origin, parameter)) = noise.folds(ctx.store, &issue) {
        match report
            .folded
            .iter_mut()
            .find(|f| f.title == issue.title && f.origin == origin && f.parameter == parameter)
        {
            Some(folded) => folded.count += 1,
            None => report.folded.push(FoldedAlert {
                title: issue.title,
                origin,
                parameter,
                count: 1,
            }),
        }
        return None;
    }
    if let Some(account) = account {
        issue
            .detail
            .push_str(&format!(" Found signed in as {}.", account.name));
    }
    let stored = persist(ctx, &issue);
    issue.finding_id = stored.as_ref().map(|(id, _)| id.clone());
    on_event(AuditEvent::Issue {
        issue: Box::new(issue.clone()),
    });
    if let Some((finding_id, Err(err))) = stored {
        on_event(AuditEvent::EvidenceNotStored {
            finding_id,
            reason: err.to_string(),
        });
    }
    let finding = issue.finding_id.clone();
    report.issues.push(issue);
    finding
}

fn scope_of(tpl: &AuditTemplate) -> ActiveScope {
    tpl.active.as_ref().map(|a| a.scope).unwrap_or_default()
}

fn template_matches(tpl: &AuditTemplate, random: &str, probe: &Probe) -> (bool, String) {
    evaluate_yaml_template(
        &tpl.with_random(random),
        probe.status,
        &probe.headers,
        &probe.body,
    )
    .map_or_else(|e| (false, e), |r| (r.matched, r.evidence))
}

/// Run one custom active check on `req` (request scope) or one insertion point; every probe is
/// appended to `steps`. Returns the first match.
async fn custom_check(
    scan: &mut Scan<'_, '_>,
    tpl: &AuditTemplate,
    req: &AuditRequest,
    point: Option<&InsertionPoint>,
    base: &Baseline,
    steps: &mut Vec<CustomCheckStep>,
) -> Option<(Found, InsertionPoint)> {
    let active = tpl.active.as_ref()?;
    if active.baseline_must_not_match
        && template_matches(tpl, &canary(&format!("{}baseline", tpl.id)), &base.probe).0
    {
        return None;
    }
    let seed = format!(
        "{}{}{}",
        tpl.id,
        req.url,
        point.map_or("", |p| p.name.as_str())
    );
    let probes: Vec<(AuditRequest, String, String, InsertionPoint)> = match (active.scope, point) {
        (ActiveScope::InsertionPoint, Some(point)) => active
            .payloads
            .iter()
            .enumerate()
            .filter_map(|(i, payload)| {
                let random = canary(&format!("{seed}{i}"));
                let value = payload
                    .replace("{{base}}", &point.base_value)
                    .replace("{{random}}", &random);
                Some((inject(req, point, &value)?, value, random, point.clone()))
            })
            .collect(),
        (ActiveScope::Request, None) => {
            let url = Url::parse(&req.url).ok()?;
            active
                .requests
                .iter()
                .enumerate()
                .map(|(i, spec)| {
                    let random = canary(&format!("{seed}{i}"));
                    let path = spec
                        .path
                        .replace("{{path}}", url.path())
                        .replace("{{random}}", &random);
                    let mut target = url.clone();
                    let (p, q) = path
                        .split_once('?')
                        .map_or((path.as_str(), None), |(p, q)| (p, Some(q)));
                    target.set_path(p);
                    target.set_query(q);
                    let mut headers = req.headers.clone();
                    headers.remove("content-length");
                    for (k, v) in &spec.headers {
                        headers.set(k, v.replace("{{random}}", &random));
                    }
                    let probe = AuditRequest {
                        method: spec.method.clone().unwrap_or_else(|| req.method.clone()),
                        url: target.into(),
                        headers,
                        body: spec
                            .body
                            .as_ref()
                            .map_or_else(|| req.body.clone(), |b| b.replace("{{random}}", &random)),
                    };
                    let point = InsertionPoint {
                        kind: InsertionKind::PathSegment,
                        // Not the filled path: a finding is known by this name after a restart too.
                        name: spec.path.replace("{{path}}", url.path()),
                        base_value: String::new(),
                        position: 0,
                    };
                    (probe, path, random, point)
                })
                .collect()
        }
        _ => return None,
    };
    for (probe_req, payload, random, point) in probes {
        let tested = match active.scope {
            ActiveScope::InsertionPoint => tested_slot(point.kind, &point.name),
            ActiveScope::Request => probe_req
                .headers
                .iter()
                .filter(|(name, value)| req.headers.get(name) != Some(*value))
                .map(|(name, _)| Slot::Header(name.to_string()))
                .collect(),
        };
        let probe = scan.send_testing(&probe_req, tested).await;
        let (matched, evidence) = probe.as_ref().map_or((false, String::new()), |p| {
            template_matches(tpl, &random, p)
        });
        steps.push(CustomCheckStep {
            insertion_point: (active.scope == ActiveScope::InsertionPoint)
                .then(|| point.name.clone()),
            payload: payload.clone(),
            method: probe_req.method.clone(),
            url: probe_req.url.clone(),
            status: probe.as_ref().map(|p| p.status),
            length: probe.as_ref().map_or(0, |p| p.body.len()),
            matched,
            evidence: evidence.clone(),
            traffic_id: probe.as_ref().map(|p| p.traffic_id),
        });
        let probe = probe?;
        if matched {
            return Some((
                Found {
                    confidence: Confidence::Firm,
                    payload,
                    evidence: vec![evidence],
                    detail: if tpl.description.is_empty() {
                        format!("Custom check '{}' matched the probe response.", tpl.name)
                    } else {
                        tpl.description.clone()
                    },
                    exchanges: vec![ProofExchange::attack(probe.traffic_id)],
                },
                point,
            ));
        }
    }
    None
}

/// Test bench: run one custom active check against one request and report every probe. Nothing
/// is stored as a finding.
pub async fn test_custom_check(
    tpl: &AuditTemplate,
    req: &AuditRequest,
    test_headers: &[String],
    ctx: AttackContext<'_>,
    control: &AttackControl,
) -> CustomCheckTestReport {
    let _work = policy::stop::begin(policy::stop::WorkKind::Scan);
    let mut report = CustomCheckTestReport::default();
    if tpl.active.is_none() {
        report.error =
            Some("This check has no active section; it only runs over recorded traffic.".into());
        return report;
    }
    if let PolicyDecision::Deny { reason } | PolicyDecision::RequireApproval { reason } = ctx
        .policy
        .evaluate_action_risk(ActionRisk::Active, "custom_check_test")
    {
        report.error = Some(reason);
        return report;
    }
    let mut scan = Scan::new(ctx, control, 500);
    let Some(base) = scan.baseline(req).await else {
        report.error = Some(scan.no_baseline());
        return report;
    };
    report.baseline_status = Some(base.probe.status);
    report.baseline_matched =
        template_matches(tpl, &canary(&format!("{}baseline", tpl.id)), &base.probe).0;
    let points: Vec<Option<InsertionPoint>> = if scope_of(tpl) == ActiveScope::Request {
        vec![None]
    } else {
        insertion_points(req, test_headers, usize::MAX)
            .into_iter()
            .map(Some)
            .collect()
    };
    for point in points {
        if scan.over().is_some() {
            break;
        }
        if let Some((found, point)) = custom_check(
            &mut scan,
            tpl,
            req,
            point.as_ref(),
            &base,
            &mut report.steps,
        )
        .await
        {
            report
                .issues
                .push(AuditIssue::custom(tpl, req, point, found));
        }
    }
    report.requests_sent = scan.sent;
    report.error = scan.dead_failure();
    report
}

fn script_context(body: &str, needle: &str) -> bool {
    let Some(at) = body.find(needle) else {
        return false;
    };
    let before = body[..at].to_ascii_lowercase();
    match (before.rfind("<script"), before.rfind("</script")) {
        (Some(open), Some(close)) => open > close,
        (Some(_), None) => true,
        _ => false,
    }
}

fn with_external_entity(body: &str, point: &InsertionPoint, system_id: &str) -> Option<String> {
    let start = point.position;
    let end = start + point.base_value.len();
    let with_ref = format!("{}&x;{}", body.get(..start)?, body.get(end..)?);
    let decl = format!("<!DOCTYPE x [<!ENTITY x SYSTEM \"{system_id}\">]>");
    Some(match with_ref.find("?>") {
        Some(i) if with_ref.trim_start().starts_with("<?xml") => {
            format!("{}{decl}{}", &with_ref[..i + 2], &with_ref[i + 2..])
        }
        _ => format!("{decl}{with_ref}"),
    })
}

/// Fingerprint of a finding in one parameter of a page. The parameter rides in the query, so two
/// vulnerable parameters on one path stay separate; the query the page was asked with does not
/// count. `host` is without its port.
#[must_use]
pub fn parameter_fingerprint(class: &str, host: &str, path: &str, parameter: &str) -> String {
    let path = path.split('?').next().unwrap_or(path);
    let parameter: String = url::form_urlencoded::byte_serialize(parameter.as_bytes()).collect();
    compute_finding_fingerprint(class, host, &format!("{path}?{parameter}="))
}

/// In the summary of every finding this scan writes, and of no other.
const SCAN_SUMMARY: &str = "\nInsertion point: ";

/// Store `issue` as a finding, or as one more sighting of the finding it repeats, and attach its
/// exchanges. The finding's id, and whether its evidence could be stored.
fn persist(ctx: AttackContext<'_>, issue: &AuditIssue) -> Option<(String, Result<(), StoreError>)> {
    let (asset, fingerprint) = fingerprint_of(issue)?;
    let class = issue.class();
    let id = format!("scan-{}", fingerprint_id(&fingerprint));
    let title = format!("{} in `{}`", issue.title, issue.insertion_point.name);
    let lead_title = format!("{SQL_LEAD_TITLE} in `{}`", issue.insertion_point.name);
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX));
    // Every SQL check has the same class: a lead and the injection it turns out to be are one
    // finding, which keeps the first title unless told.
    let known = ctx
        .store
        .find_finding_by_fingerprint(&fingerprint)
        .ok()
        .flatten()
        .and_then(|id| ctx.store.get_finding(&id).ok().flatten());
    // What an agent or a proof wrote stays as it is, and so does a severity set on it: the scan
    // only adds its evidence. An agent may have written over a scan's own finding, which keeps
    // its id. One that nobody but the proof gate dismissed is reopened below.
    if let Some(known) = &known
        && (!known.id.starts_with("scan-")
            || !known.summary.contains(SCAN_SUMMARY)
            || known.status == "verified")
        && !ctx.store.dismissed_by_gate(&known.id).ok()?
    {
        let stored = seen_again(ctx.store, &known.id, issue, now_ms)
            .and(attach_evidence(ctx.store, &known.id, issue, now_ms));
        return Some((known.id.clone(), stored));
    }
    let known_is_lead = known
        .as_ref()
        .is_some_and(|known| known.title == lead_title);
    if issue.is_sql_lead()
        && !known_is_lead
        && let Some(proven) = known
    {
        let noted = seen_again(ctx.store, &proven.id, issue, now_ms);
        return Some((proven.id, noted));
    }
    let summary = format!(
        "{}\n\nURL: {} {}{SCAN_SUMMARY}{:?} `{}`\nPayload: {}\nConfidence: {:?}\nEvidence: {}\nProof traffic: {}",
        issue.detail,
        issue.method,
        issue.url,
        issue.insertion_point.kind,
        issue.insertion_point.name,
        issue.payload,
        issue.confidence,
        if issue.evidence.is_empty() {
            "differential timing/length (see proof requests)".into()
        } else {
            issue.evidence.join(" | ")
        },
        issue
            .exchanges
            .iter()
            .map(|exchange| format!("#{} ({})", exchange.traffic_id, exchange.role.label()))
            .collect::<Vec<_>>()
            .join(", "),
    );
    let record = FindingRecord {
        id,
        title,
        severity: issue.severity.clone(),
        vuln_class: class,
        status: "candidate".into(),
        asset_id: Some(asset),
        traffic_id: issue.proof(),
        summary,
        poc_script: None,
        created_at_ms: now_ms,
    };
    let (id, _) = ctx
        .store
        .upsert_finding_dedup_with_fingerprint(&record, &fingerprint, VerdictSource::Scan)
        .ok()?;
    let retitled = if known_is_lead && !issue.is_sql_lead() {
        ctx.store.get_finding(&id).and_then(|merged| {
            merged.map_or(Ok(()), |merged| {
                ctx.store.upsert_finding(
                    &FindingRecord {
                        title: record.title,
                        ..merged
                    },
                    VerdictSource::Scan,
                )
            })
        })
    } else {
        Ok(())
    };
    let stored = attach_evidence(ctx.store, &id, issue, now_ms).and(retitled);
    Some((id, stored))
}

/// Note that the scan came to the known finding `finding_id` again: a person who called it fixed
/// is shown that.
fn seen_again(
    store: &WorkspaceStore,
    finding_id: &str,
    issue: &AuditIssue,
    now_ms: i64,
) -> Result<(), StoreError> {
    store
        .note_machine_result(
            finding_id,
            MachineResult::Found,
            VerdictSource::Scan,
            &issue.title,
            now_ms,
        )
        .map(drop)
}

/// Attach the issue's exchanges to the finding as claims (L1), unless the same check did before.
fn attach_evidence(
    store: &WorkspaceStore,
    finding_id: &str,
    issue: &AuditIssue,
    now_ms: i64,
) -> Result<(), StoreError> {
    let check = format!("{}: ", issue.title);
    if store
        .list_finding_evidence(Some(finding_id))?
        .iter()
        .any(|row| row.note.starts_with(&check))
    {
        return Ok(());
    }
    for exchange in &issue.exchanges {
        store.bind_finding_evidence(&FindingEvidenceRecord {
            id: 0,
            finding_id: finding_id.to_string(),
            traffic_id: exchange.traffic_id,
            poe_level: "L1".into(),
            note: format!("{check}{}", exchange.role.label()),
            created_at_ms: now_ms,
        })?;
    }
    Ok(())
}

/// What an audit did with an exact request, for the next one like it.
#[derive(Default)]
struct Audited {
    /// Its points by kind, name and position. A cookie has no position: the order they come in
    /// says nothing.
    points: BTreeSet<(InsertionKind, String, usize)>,
    seen: bool,
    done: bool,
}

/// An out-of-band check whose answer waits for callbacks.
struct Waiting {
    request: usize,
    point: InsertionPoint,
    base: i64,
    refusal: Option<TryReason>,
    role: Role,
    watch: Watch,
    /// A callback came for it: what it found is recorded already.
    answered: bool,
}

/// Write the tries of a request, keeping the first reason one could not be.
fn write(ledger: &mut RequestTries, store: &WorkspaceStore, unwritten: &mut Option<String>) {
    if let Err(why) = ledger.write(store) {
        unwritten.get_or_insert(why);
    }
}

/// Audit every base request. Issues are stored as findings (deduplicated) and streamed through
/// `on_event` as they are confirmed. An input that is not tested, whatever the ending, is in
/// [`AuditReport::untested`].
pub async fn run_active_audit<F>(
    requests: &[AuditRequest],
    cfg: &ActiveAuditConfig,
    ctx: AttackContext<'_>,
    control: &AttackControl,
    mut on_event: F,
) -> AuditReport
where
    F: FnMut(AuditEvent),
{
    let _work = policy::stop::begin(policy::stop::WorkKind::Scan);
    let mut report = AuditReport {
        items_total: requests.len(),
        items_done: 0,
        requests_sent: 0,
        issues: Vec::new(),
        untested: Untested::default(),
        ending: ScanEnding::Completed,
        warning: None,
        folded: Vec::new(),
    };
    let mut noise = Noise {
        max: cfg.max_repeats,
        seen: BTreeMap::new(),
    };
    // A header the relocation would refuse on every request is said once.
    let refused_places: Vec<String> = cfg
        .relocations
        .iter()
        .filter_map(|place| match place {
            RelocationPlace::Header(name) => validate_custom_header_name(name).err(),
            RelocationPlace::Query | RelocationPlace::Form | RelocationPlace::Json => None,
        })
        .map(|why| format!("Parameters were not moved: {why}."))
        .collect();
    let exec = AuditExecutionConfig::for_strategy(cfg.strategy).clamped();
    let mut frequent = FrequentInsertionPointTracker::new(exec.max_frequent_param_occurrences);
    let checks: Vec<CheckId> = CheckId::ALL
        .into_iter()
        .filter(|c| cfg.checks.is_empty() || cfg.checks.contains(c))
        .filter(|c| !(c.is_timing() && cfg.strategy == AuditStrategy::Fast))
        .collect();
    let mut scan = Scan::new(ctx, control, cfg.max_requests.clamp(1, MAX_AUDIT_REQUESTS));
    scan.account = cfg.account.as_ref();
    if let PolicyDecision::Deny { reason } | PolicyDecision::RequireApproval { reason } = ctx
        .policy
        .evaluate_action_risk(ActionRisk::Active, "active_audit")
    {
        scan.halted = Some(ScanEnding::Refused { reason });
    }
    let mut oast = OastWatch::new();
    let (request_checks, point_checks): (Vec<&AuditTemplate>, Vec<&AuditTemplate>) = cfg
        .custom_checks
        .iter()
        .filter(|t| t.active.is_some())
        .partition(|t| scope_of(t) == ActiveScope::Request);
    let mut audited: BTreeMap<(&str, &str, &str), Audited> = BTreeMap::new();
    let unsent = Refusals::default();
    let run = format!("scan-{}", oast.run);
    let mut unwritten: Option<String> = None;
    let identities = SavedIdentities::load(ctx.store);
    // Out-of-band checks say nothing until their callbacks had time to come.
    let mut waiting: Vec<Waiting> = Vec::new();

    // Once the scan is over, the requests left are still gone through, to list their inputs.
    for (index, req) in requests.iter().enumerate() {
        // The request before this one had answers that say nothing: it was not tested to the end.
        if std::mem::take(&mut scan.dead) {
            report
                .untested
                .add_request(&requests[index - 1], UntestedReason::SignInFailed);
        }
        let (mut points, mut over_limit) = limited_points(req, &cfg.test_headers);
        // Identical method + URL + body is audited once: only an input the earlier request did
        // not carry (another cookie) is left to test.
        let earlier = audited
            .entry((&req.method, &req.url, &req.body))
            .or_default();
        let identity = |p: &InsertionPoint| {
            let position = match p.kind {
                InsertionKind::Cookie => 0,
                _ => p.position,
            };
            (p.kind, p.name.clone(), position)
        };
        points.retain(|p| !earlier.points.contains(&identity(p)));
        over_limit.retain(|p| !earlier.points.contains(&identity(p)));
        earlier.points.extend(over_limit.iter().map(identity));
        report
            .untested
            .add(req, &over_limit, UntestedReason::OverRequestLimit);
        if earlier.seen && points.is_empty() {
            report.items_done += usize::from(earlier.done);
            continue;
        }
        // What the earlier request did not finish leaves this one unfinished too.
        let mut done = !earlier.seen || earlier.done;
        earlier.seen = true;
        earlier.done = false;
        earlier.points.extend(points.iter().map(identity));
        let mut ledger = RequestTries::new(req, &run, &identities);
        ledger.not_run(&over_limit, UntestedReason::OverRequestLimit);

        let inputs = points.len();
        let kept = inputs.min(exec.max_insertion_points_per_request);
        report
            .untested
            .add(req, &points[kept..], UntestedReason::OverRequestLimit);
        ledger.not_run(&points[kept..], UntestedReason::OverRequestLimit);
        points.truncate(kept);
        let route = Url::parse(&req.url)
            .ok()
            .map(|url| AuditRoute::new(&req.method, &url));
        if let Some(route) = &route {
            points.retain(|p| match frequent.skip(route, p) {
                Some(reason) => {
                    report.untested.add(req, std::slice::from_ref(p), reason);
                    ledger.not_run(std::slice::from_ref(p), reason);
                    false
                }
                None => true,
            });
        }
        let mut moved: Vec<Moved> = Vec::new();
        for (source, point) in points.iter().enumerate() {
            for place in &cfg.relocations {
                if let Some((to, at)) = relocate(req, point, place)
                    && !moved.iter().any(|m| m.req == to && m.point == at)
                {
                    let note = format!(
                        " Reached by moving `{}` from {} to {} (`{}`).",
                        point.name,
                        place_name(point.kind),
                        place_name(at.kind),
                        at.name
                    );
                    moved.push(Moved {
                        req: to,
                        point: at,
                        source,
                        note,
                    });
                }
            }
        }
        // Moved parameters share the strategy's limit of inputs in one request.
        let room = exec.max_insertion_points_per_request - points.len();
        for over in moved.drain(room.min(moved.len())..) {
            report.untested.add(
                &over.req,
                std::slice::from_ref(&over.point),
                UntestedReason::OverRequestLimit,
            );
        }
        let whole_request = !request_checks.is_empty()
            || (checks.contains(&CheckId::CachePoisoning)
                && req.method.eq_ignore_ascii_case("GET"));
        if points.is_empty() && inputs > 0 && !whole_request {
            earlier.done = done;
            report.items_done += usize::from(done);
            write(&mut ledger, ctx.store, &mut unwritten);
            continue;
        }
        if let Some(reason) = scan.over() {
            if points.is_empty() {
                report.untested.add_request(req, reason);
                ledger.request_not_run(reason);
            }
            report.untested.add(req, &points, reason);
            ledger.not_run(&points, reason);
            for m in &moved {
                report
                    .untested
                    .add(&m.req, std::slice::from_ref(&m.point), reason);
            }
            write(&mut ledger, ctx.store, &mut unwritten);
            continue;
        }

        oast.request = index;
        on_event(AuditEvent::Item {
            index,
            total: requests.len(),
            url: req.url.clone(),
            insertion_points: points.len() + moved.len(),
        });
        scan.missed = None;
        scan.refused = None;
        let Some(base) = scan.baseline(req).await else {
            if let Some(refused) = scan.refused.take() {
                unsent.note(refused);
            }
            let reason = scan.missed.take().unwrap_or(UntestedReason::NoAnswer);
            if points.is_empty() {
                report.untested.add_request(req, reason);
                ledger.request_not_run(reason);
            }
            report.untested.add(req, &points, reason);
            ledger.not_run(&points, reason);
            for m in &moved {
                report
                    .untested
                    .add(&m.req, std::slice::from_ref(&m.point), reason);
            }
            write(&mut ledger, ctx.store, &mut unwritten);
            for point in &points {
                if let Some(route) = &route {
                    frequent.not_tested(route, point);
                }
            }
            continue;
        };
        ledger.base = Some(base.probe.traffic_id);
        // What went out, with what session rules and the vault put on it.
        if let Ok(Some(sent)) = ctx.store.get_traffic_by_id(base.probe.traffic_id)
            && let Ok(headers) = HeaderList::from_json(&sent.request_headers_json)
        {
            ledger.role = request_role(
                &req.method,
                &req.url,
                &headers,
                req.body.as_bytes(),
                &identities,
            );
        }
        ledger.refusal = if base.probe.dead {
            Some(TryReason::SessionExpired)
        } else {
            base.refusal.clone().or_else(|| {
                (base.rejected && cfg.form_requests.contains(req))
                    .then_some(TryReason::BaselineRejected)
            })
        };
        // A sign-in that is over is said as such, when the next request is reached. A page
        // that is not there was answered: nothing turned the sender away.
        let refused =
            !base.probe.dead && !matches!(ledger.refusal, None | Some(TryReason::BaselineNotFound));
        if refused {
            done = false;
            if points.is_empty() {
                report.untested.add_request(req, UntestedReason::Refused);
            }
        }
        if checks.contains(&CheckId::CachePoisoning) {
            scan.watch = Some(Watch::default());
            let found = cache_poisoning(&mut scan, req).await;
            let watch = scan.watch.take().unwrap_or_default();
            let name = CheckId::CachePoisoning.slug();
            match found {
                Some((found, point)) => {
                    ledger.issue(None, name, false, &found.exchanges);
                    ledger.found(emit_issue(
                        ctx,
                        &mut on_event,
                        &mut report,
                        &mut noise,
                        AuditIssue::new(CheckId::CachePoisoning, req, point, found),
                        cfg.account.as_ref(),
                    ));
                }
                None => ledger.clean(None, name, &watch),
            }
        }
        for tpl in &request_checks {
            scan.watch = Some(Watch::default());
            let found = custom_check(&mut scan, tpl, req, None, &base, &mut Vec::new()).await;
            let watch = scan.watch.take().unwrap_or_default();
            match found {
                Some((found, point)) => {
                    ledger.issue(None, &tpl.id, false, &found.exchanges);
                    ledger.found(emit_issue(
                        ctx,
                        &mut on_event,
                        &mut report,
                        &mut noise,
                        AuditIssue::custom(tpl, req, point, found),
                        cfg.account.as_ref(),
                    ));
                }
                None => ledger.clean(None, &tpl.id, &watch),
            }
        }
        if let Some(reason) = scan.missed.take() {
            done = false;
            report.untested.add_request(req, reason);
        }
        // A check proven on a parameter is not tried again where it was moved to.
        let mut proven: Vec<(usize, &str)> = Vec::new();
        for at in 0..points.len() + moved.len() {
            let relocated = at.checked_sub(points.len()).map(|i| &moved[i]);
            if let Some(reason) = scan.over() {
                done = false;
                let rest = &points[at.min(points.len())..];
                report.untested.add(req, rest, reason);
                ledger.not_run(rest, reason);
                for m in &moved[at.saturating_sub(points.len())..] {
                    report
                        .untested
                        .add(&m.req, std::slice::from_ref(&m.point), reason);
                }
                break;
            }
            let (source, req, point) = match relocated {
                Some(m) => (m.source, &m.req, &m.point),
                None => (at, req, &points[at]),
            };
            let note = relocated.map_or("", |m| m.note.as_str());
            oast.moved = relocated.map(|m| MovedFrom {
                req: m.req.clone(),
                note: m.note.clone(),
            });
            // A moved parameter makes another request, compared with its own unchanged answer.
            let moved_base;
            let base = if relocated.is_some() {
                let Some(answer) = scan.baseline(req).await else {
                    done = false;
                    let reason = scan.missed.take().unwrap_or(UntestedReason::NoAnswer);
                    report
                        .untested
                        .add(req, std::slice::from_ref(point), reason);
                    continue;
                };
                moved_base = answer;
                &moved_base
            } else {
                &base
            };
            let answered = scan.answered;
            // A lead waits for the checks that may prove it.
            let mut lead = None;
            let mut flagged = false;
            for &check in &checks {
                if relocated.is_some() && proven.contains(&(source, check.slug())) {
                    continue;
                }
                scan.watch = Some(Watch::default());
                let found = run_check(&mut scan, check, cfg, req, point, base, &mut oast).await;
                let watch = scan.watch.take().unwrap_or_default();
                // Coverage is kept for the inputs the request has, not the places tried.
                if found.is_none() && relocated.is_none() {
                    if check == CheckId::OutOfBand && !watch.attacks.is_empty() {
                        waiting.push(Waiting {
                            request: index,
                            point: point.clone(),
                            base: base.probe.traffic_id,
                            refusal: ledger.refusal.clone(),
                            role: ledger.role.clone(),
                            watch,
                            answered: false,
                        });
                    } else {
                        ledger.clean(Some(point), check.slug(), &watch);
                    }
                }
                if let Some(mut found) = found {
                    flagged = true;
                    found.detail.push_str(note);
                    let is_lead = is_sql_lead(check, found.confidence);
                    ledger.issue(Some(point), check.slug(), is_lead, &found.exchanges);
                    let issue = AuditIssue::new(check, req, point.clone(), found);
                    if is_lead {
                        lead = Some(issue);
                        continue;
                    }
                    if matches!(check, CheckId::SqlBoolean | CheckId::SqlTime) {
                        lead = None;
                    }
                    proven.push((source, check.slug()));
                    ledger.found(emit_issue(
                        ctx,
                        &mut on_event,
                        &mut report,
                        &mut noise,
                        issue,
                        cfg.account.as_ref(),
                    ));
                }
            }
            if let Some(lead) = lead {
                emit_issue(
                    ctx,
                    &mut on_event,
                    &mut report,
                    &mut noise,
                    lead,
                    cfg.account.as_ref(),
                );
            }
            for tpl in &point_checks {
                if relocated.is_some() && proven.contains(&(source, tpl.id.as_str())) {
                    continue;
                }
                scan.watch = Some(Watch::default());
                let found =
                    custom_check(&mut scan, tpl, req, Some(point), base, &mut Vec::new()).await;
                let watch = scan.watch.take().unwrap_or_default();
                match found {
                    Some((mut found, at)) => {
                        flagged = true;
                        found.detail.push_str(note);
                        proven.push((source, tpl.id.as_str()));
                        ledger.issue(Some(point), &tpl.id, false, &found.exchanges);
                        ledger.found(emit_issue(
                            ctx,
                            &mut on_event,
                            &mut report,
                            &mut noise,
                            AuditIssue::custom(tpl, req, at, found),
                            cfg.account.as_ref(),
                        ));
                    }
                    None if relocated.is_none() => ledger.clean(Some(point), &tpl.id, &watch),
                    None => {}
                }
            }
            // Where nothing was found on a refused request, nothing was tested either.
            let unheard =
                (refused && !flagged && relocated.is_none()).then_some(UntestedReason::Refused);
            if let Some(reason) = scan.missed.take().or(unheard) {
                done = false;
                report
                    .untested
                    .add(req, std::slice::from_ref(point), reason);
                // One answered in part was a try, or a target that drops some probes would lift
                // the limit.
                if (scan.answered == answered || reason == UntestedReason::Refused)
                    && relocated.is_none()
                    && let Some(route) = &route
                {
                    frequent.not_tested(route, point);
                }
            }
            on_event(AuditEvent::Progress {
                requests_sent: scan.sent,
            });
        }
        earlier.done = done;
        report.items_done += usize::from(done);
        write(&mut ledger, ctx.store, &mut unwritten);
    }
    if std::mem::take(&mut scan.dead)
        && let Some(last) = requests.last()
    {
        report
            .untested
            .add_request(last, UntestedReason::SignInFailed);
    }

    // Out-of-band callbacks arrive asynchronously; give late ones a moment, then match tokens.
    if !oast.tokens.is_empty() {
        if !control.is_stopped() {
            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        }
        let callbacks = ctx.store.list_oast_callbacks(1_000);
        if callbacks.is_err() {
            // Nobody knows who called, so none of those waiting is clean.
            for waited in &mut waiting {
                waited.watch.missed = Some(UntestedReason::NoAnswer);
            }
        }
        if let Ok(callbacks) = callbacks {
            // A command that ran in more than one form is one issue.
            let mut called: Vec<(CheckId, usize, InsertionPoint)> = Vec::new();
            for expected in oast.tokens {
                let of = (expected.check, expected.request, expected.point.clone());
                if called.contains(&of) {
                    continue;
                }
                let token = expected.token;
                let Some(hit) = callbacks
                    .iter()
                    .find(|cb| cb.token == token || cb.path.contains(&token))
                else {
                    continue;
                };
                called.push(of);
                let mut late = RequestTries::new(&requests[expected.request], &run, &identities);
                if let Some(waited) = waiting
                    .iter_mut()
                    .find(|w| w.request == expected.request && w.point == expected.point)
                {
                    late.base = Some(waited.base);
                    late.role = waited.role.clone();
                    waited.answered |= expected.check == CheckId::OutOfBand;
                }
                late.issue(
                    Some(&expected.point),
                    expected.check.slug(),
                    false,
                    &[ProofExchange::attack(expected.traffic_id)],
                );
                let detail = if hit.label == "dns" {
                    format!(
                        "The server looked up {} ({}) at the DNS callback catcher from {}.",
                        hit.path, hit.method, hit.remote_addr
                    )
                } else {
                    format!(
                        "The server made a {} request for {} to the callback catcher from {}.",
                        hit.method, hit.path, hit.remote_addr
                    )
                } + expected.moved.as_ref().map_or("", |m| m.note.as_str());
                late.found(emit_issue(
                    ctx,
                    &mut on_event,
                    &mut report,
                    &mut noise,
                    AuditIssue::new(
                        expected.check,
                        expected
                            .moved
                            .as_ref()
                            .map_or(&requests[expected.request], |m| &m.req),
                        expected.point,
                        Found {
                            confidence: Confidence::Certain,
                            payload: expected.payload,
                            evidence: vec![token],
                            detail,
                            exchanges: vec![ProofExchange::attack(expected.traffic_id)],
                        },
                    ),
                    cfg.account.as_ref(),
                ));
                write(&mut late, ctx.store, &mut unwritten);
            }
        }
    }

    // No callback came for what is still waiting.
    for waited in waiting.into_iter().filter(|waited| !waited.answered) {
        let mut late = RequestTries::new(&requests[waited.request], &run, &identities);
        late.base = Some(waited.base);
        late.role = waited.role;
        late.refusal = waited.refusal;
        let mut watch = waited.watch;
        if control.is_stopped() {
            watch.missed = Some(UntestedReason::Stopped);
        }
        late.clean(Some(&waited.point), CheckId::OutOfBand.slug(), &watch);
        write(&mut late, ctx.store, &mut unwritten);
    }

    report.requests_sent = scan.sent;
    report.ending = scan.ending();
    let unsent = match (unsent.warning(), &scan.signed_out) {
        (warning, None) => warning,
        (None, Some(why)) => Some(why.clone()),
        (Some(warning), Some(why)) => Some(format!("{why}. {warning}")),
    };
    report.warning = match (unsent, unwritten) {
        (warning, None) => warning,
        (warning, Some(why)) => {
            let lost = format!("What was tried could not be recorded: {why}");
            Some(warning.map_or_else(|| lost.clone(), |w| format!("{w} {lost}")))
        }
    };
    if !refused_places.is_empty() {
        let refused = refused_places.join(" ");
        report.warning = Some(match report.warning.take() {
            Some(warning) => format!("{refused} {warning}"),
            None => refused,
        });
    }
    on_event(AuditEvent::Progress {
        requests_sent: scan.sent,
    });
    report
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_json_field_is_moved_only_when_it_can_be_taken_out() {
        let json = &[("Content-Type", "application/json")];
        let request = req(
            "POST",
            "http://a.test/x",
            json,
            r#"{"a":[{"b":"1"}],"c":"2"}"#,
        );
        let moved = |name: &str, place: &RelocationPlace| {
            let point = InsertionPoint {
                kind: InsertionKind::Json,
                name: name.into(),
                base_value: "1".into(),
                position: 0,
            };
            relocate(&request, &point, place)
        };
        let header = RelocationPlace::Header("X-Term".into());
        for place in [&header, &RelocationPlace::Form, &RelocationPlace::Query] {
            assert!(moved("/a/0/b", place).is_none(), "{place:?}");
        }
        assert!(moved("/c", &header).is_some_and(|(out, _)| !out.body.contains("\"c\"")));
    }

    #[test]
    fn only_unproven_low_alerts_are_folded() -> Result<(), Box<dyn std::error::Error>> {
        let store = WorkspaceStore::open_in_memory()?;
        let mut noise = Noise {
            max: 1,
            seen: BTreeMap::new(),
        };
        let issue = |confidence, path: &str| {
            let request = req("GET", &format!("http://a.test/{path}?next=x"), &[], "");
            AuditIssue::new(
                CheckId::OpenRedirect,
                &request,
                InsertionPoint {
                    kind: InsertionKind::Query,
                    name: "next".into(),
                    base_value: "x".into(),
                    position: 0,
                },
                Found {
                    confidence,
                    payload: String::new(),
                    evidence: Vec::new(),
                    detail: String::new(),
                    exchanges: Vec::new(),
                },
            )
        };
        assert!(noise.folds(&store, &issue(Confidence::Firm, "a")).is_none());
        assert!(noise.folds(&store, &issue(Confidence::Firm, "b")).is_some());
        assert!(
            noise
                .folds(&store, &issue(Confidence::Certain, "c"))
                .is_none()
        );
        let mut graver = issue(Confidence::Firm, "d");
        graver.severity = "medium".into();
        assert!(noise.folds(&store, &graver).is_none());
        Ok(())
    }

    fn req(method: &str, url: &str, headers: &[(&str, &str)], body: &str) -> AuditRequest {
        AuditRequest {
            method: method.into(),
            url: url.into(),
            headers: headers
                .iter()
                .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
                .collect(),
            body: body.into(),
        }
    }

    #[test]
    fn insertion_points_cover_every_surface_in_order() {
        let r = req(
            "POST",
            "http://t/shop/items?id=7&q=a+b",
            &[
                ("Cookie", "sid=abc; theme=dark"),
                ("Content-Type", "application/json"),
            ],
            r#"{"name":"bob","tags":["x"],"n":3}"#,
        );
        let points = insertion_points(&r, &["User-Agent".into()], 100);
        let summary: Vec<(InsertionKind, &str, &str)> = points
            .iter()
            .map(|p| (p.kind, p.name.as_str(), p.base_value.as_str()))
            .collect();
        assert_eq!(
            summary,
            [
                (InsertionKind::Query, "id", "7"),
                (InsertionKind::Query, "q", "a b"),
                (InsertionKind::Json, "/n", "3"),
                (InsertionKind::Json, "/name", "bob"),
                (InsertionKind::Json, "/tags/0", "x"),
                (InsertionKind::Cookie, "sid", "abc"),
                (InsertionKind::Cookie, "theme", "dark"),
                (InsertionKind::Header, "User-Agent", ""),
                (InsertionKind::PathSegment, "path[1]", "shop"),
                (InsertionKind::PathSegment, "path[2]", "items"),
            ]
        );
    }

    #[test]
    fn inject_places_values_only_at_the_chosen_point() {
        let r = req(
            "POST",
            "http://t/a/b?x=1&y=2",
            &[("Cookie", "s=1; t=2")],
            "u=alice&p=secret",
        );
        let points = insertion_points(&r, &[], 100);
        let find = |kind: InsertionKind, name: &str| {
            points
                .iter()
                .find(|p| p.kind == kind && p.name == name)
                .cloned()
                .unwrap_or_else(|| unreachable!("point {name} exists"))
        };
        let q =
            inject(&r, &find(InsertionKind::Query, "y"), "a'b&c").unwrap_or_else(|| unreachable!());
        assert_eq!(q.url, "http://t/a/b?x=1&y=a%27b%26c");
        let f =
            inject(&r, &find(InsertionKind::Form, "p"), "x y").unwrap_or_else(|| unreachable!());
        assert_eq!(f.body, "u=alice&p=x+y");
        let c =
            inject(&r, &find(InsertionKind::Cookie, "t"), "v;w").unwrap_or_else(|| unreachable!());
        assert_eq!(c.headers.get("Cookie"), Some("s=1; t=v%3Bw"));
        let s = inject(&r, &find(InsertionKind::PathSegment, "path[1]"), "../etc")
            .unwrap_or_else(|| unreachable!());
        assert_eq!(s.url, "http://t/..%2Fetc/b?x=1&y=2");
        let header = InsertionPoint {
            kind: InsertionKind::Header,
            name: "Referer".into(),
            base_value: String::new(),
            position: 0,
        };
        assert!(inject(&r, &header, "a\r\nb").is_none());
    }

    #[test]
    fn xml_entity_is_declared_after_the_prolog() {
        let r = req(
            "POST",
            "http://t/x",
            &[("Content-Type", "text/xml")],
            "<?xml version=\"1.0\"?><a><b>hi</b></a>",
        );
        let points = insertion_points(&r, &[], 100);
        let xml = points
            .iter()
            .find(|p| p.kind == InsertionKind::Xml)
            .cloned()
            .unwrap_or_else(|| unreachable!());
        assert_eq!(xml.base_value, "hi");
        assert_eq!(
            with_external_entity(&r.body, &xml, "file:///etc/passwd").as_deref(),
            Some(
                "<?xml version=\"1.0\"?><!DOCTYPE x [<!ENTITY x SYSTEM \"file:///etc/passwd\">]><a><b>&x;</b></a>"
            )
        );
    }

    #[test]
    fn script_context_requires_an_open_script_block() {
        assert!(script_context("<script>var a='X';", "X"));
        assert!(!script_context("<script></script><p>X</p>", "X"));
        assert!(!script_context("<p>X</p>", "X"));
    }
}

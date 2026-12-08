//! Native active audit engine.
//!
//! Derives insertion points from recorded requests (query, form, JSON, XML, cookies, selected
//! headers, path segments), sends bounded probes through the scope-gated replay path, and turns
//! confirmed differential evidence into findings. Every probe is recorded as Scanner traffic, so
//! each issue links to the exact request and response that prove it.

use std::collections::BTreeMap;
use std::sync::LazyLock;

use penta_core::{FindingRecord, compute_finding_fingerprint};
use penta_policy::{ActionRisk, PolicyDecision};
use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use url::Url;

use crate::audit_config::{
    AuditExecutionConfig, AuditStrategy, FrequentInsertionPointTracker, IssueNoiseReducer,
    NoiseDecision,
};
use crate::intruder::{AttackContext, AttackControl};
use crate::replay::{ReplayOptions, ReplayRequest, replay_with_options};
use crate::suite::ToolSource;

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
    pub headers: BTreeMap<String, String>,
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
}

impl CheckId {
    pub const ALL: [Self; 11] = [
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
            Self::PathTraversal | Self::OutOfBand => "high",
            Self::XssReflected | Self::HeaderInjection => "medium",
            Self::OpenRedirect => "low",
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
    #[serde(default = "default_delay_secs")]
    pub time_delay_secs: u64,
    #[serde(default = "default_max_requests")]
    pub max_requests: usize,
}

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
            time_delay_secs: default_delay_secs(),
            max_requests: default_max_requests(),
        }
    }
}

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
    /// Proof exchanges (probe first, then confirmations).
    pub traffic_ids: Vec<i64>,
    /// Finding id the issue was stored under, when persisted.
    pub finding_id: Option<String>,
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
    Progress {
        requests_sent: usize,
    },
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditReport {
    pub items_total: usize,
    pub items_done: usize,
    pub requests_sent: usize,
    pub issues: Vec<AuditIssue>,
    pub suppressed_issues: u64,
    pub stopped: bool,
    pub error: Option<String>,
}

// ---------------------------------------------------------------------------
// Insertion points
// ---------------------------------------------------------------------------

fn header_value<'a>(headers: &'a BTreeMap<String, String>, name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

fn body_kind(req: &AuditRequest) -> Option<InsertionKind> {
    let body = req.body.trim_start();
    if body.is_empty() {
        return None;
    }
    let ct = header_value(&req.headers, "content-type")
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

fn json_points(value: &Value, pointer: &str, out: &mut Vec<InsertionPoint>) {
    match value {
        Value::Object(map) => {
            for (k, v) in map {
                let escaped = k.replace('~', "~0").replace('/', "~1");
                json_points(v, &format!("{pointer}/{escaped}"), out);
            }
        }
        Value::Array(items) => {
            for (i, v) in items.iter().enumerate().take(8) {
                json_points(v, &format!("{pointer}/{i}"), out);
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
    let mut points = Vec::new();
    let Ok(url) = Url::parse(&req.url) else {
        return points;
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
                json_points(&value, "", &mut points);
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
    if let Some(cookie) = header_value(&req.headers, "cookie") {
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
            base_value: header_value(&req.headers, name).unwrap_or("").to_string(),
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
    points.truncate(max);
    points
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
            let cookie = header_value(&req.headers, "cookie")?;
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
            let key = out
                .headers
                .keys()
                .find(|k| k.eq_ignore_ascii_case("cookie"))?
                .clone();
            out.headers.insert(key, rebuilt.join("; "));
        }
        InsertionKind::Header => {
            if value.contains(['\r', '\n', '\0']) {
                return None;
            }
            let key = out
                .headers
                .keys()
                .find(|k| k.eq_ignore_ascii_case(&point.name))
                .cloned()
                .unwrap_or_else(|| point.name.clone());
            out.headers.insert(key, value.to_string());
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

// ---------------------------------------------------------------------------
// Detection rules (Penta-authored signatures)
// ---------------------------------------------------------------------------

struct Signatures {
    sql_errors: Vec<Regex>,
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
        sql_errors: [
            r"you have an error in your sql syntax",
            r"warning: mysqli?_",
            r"mysql_fetch_(?:array|assoc|row)",
            r"unterminated quoted string at or near",
            r"syntax error at or near",
            r"pg_query\(\)",
            r"PSQLException",
            r"unclosed quotation mark after the character string",
            r"incorrect syntax near",
            r"System\.Data\.SqlClient\.SqlException",
            r"\bORA-\d{5}\b",
            r"quoted string not properly terminated",
            r"SQLITE_ERROR",
            r"sqlite3\.OperationalError",
            r"unrecognized token: ",
            r"SQLSTATE\[\w+\]",
            r"org\.hibernate\.(?:QueryException|exception\.SQLGrammarException)",
            r"com\.mysql\.jdbc",
            r"Npgsql\.PostgresException",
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

struct Probe {
    status: u16,
    headers: BTreeMap<String, String>,
    body: String,
    duration_ms: u64,
    traffic_id: i64,
}

impl Probe {
    fn header(&self, name: &str) -> Option<&str> {
        header_value(&self.headers, name)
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
}

fn similar(a: &Probe, a_payload: &str, b: &Probe, b_payload: &str) -> bool {
    let (la, lb) = (a.len_without(a_payload), b.len_without(b_payload));
    a.status == b.status && la.abs_diff(lb) <= SIMILARITY_SLACK_BYTES.max(la.max(lb) / 50)
}

struct Scan<'a, 'c> {
    ctx: AttackContext<'a>,
    control: &'c AttackControl,
    budget: usize,
    sent: usize,
    exhausted: bool,
}

impl Scan<'_, '_> {
    async fn send(&mut self, req: &AuditRequest) -> Option<Probe> {
        if self.sent >= self.budget {
            self.exhausted = true;
            return None;
        }
        if !self.control.proceed().await {
            return None;
        }
        if !matches!(
            self.ctx.policy.evaluate_url(&req.url, ActionRisk::Active),
            PolicyDecision::Allow
        ) {
            return None;
        }
        if let Some(host) = Url::parse(&req.url)
            .ok()
            .and_then(|u| u.host_str().map(str::to_string))
        {
            self.ctx.pacer.acquire(&host).await;
        }
        self.sent += 1;
        let replay = ReplayRequest {
            method: req.method.clone(),
            url: req.url.clone(),
            headers: req.headers.clone(),
            body: req.body.clone().into_bytes(),
        };
        let options = ReplayOptions {
            blobs: self.ctx.blobs,
            bus: self.ctx.bus,
            tool_source: ToolSource::Scanner,
            ..ReplayOptions::default()
        };
        let resp = replay_with_options(&replay, self.ctx.policy, self.ctx.store, options)
            .await
            .ok()?;
        if let Some(host) = Url::parse(&req.url)
            .ok()
            .and_then(|u| u.host_str().map(str::to_string))
        {
            self.ctx.pacer.record_status(&host, resp.status_code);
        }
        let mut body = resp.body_utf8;
        if body.len() > MAX_BODY_FOR_ANALYSIS {
            let mut cut = MAX_BODY_FOR_ANALYSIS;
            while !body.is_char_boundary(cut) {
                cut -= 1;
            }
            body.truncate(cut);
        }
        Some(Probe {
            status: resp.status_code,
            headers: resp.headers,
            body,
            duration_ms: resp.duration_ms,
            traffic_id: resp.traffic_id,
        })
    }

    async fn probe(
        &mut self,
        req: &AuditRequest,
        point: &InsertionPoint,
        value: &str,
    ) -> Option<Probe> {
        let injected = inject(req, point, value)?;
        self.send(&injected).await
    }

    async fn baseline(&mut self, req: &AuditRequest) -> Option<Baseline> {
        let first = self.send(req).await?;
        let second = self.send(req).await?;
        Some(Baseline {
            stable: similar(&first, "", &second, ""),
            slowest_ms: first.duration_ms.max(second.duration_ms),
            probe: first,
        })
    }
}

struct Found {
    confidence: Confidence,
    payload: String,
    evidence: Vec<String>,
    detail: String,
    traffic_ids: Vec<i64>,
}

fn canary(seed: &str) -> String {
    let digest = Sha256::digest(seed.as_bytes());
    format!("pnt{}", &hex::encode(digest)[..8])
}

/// Run one check against one insertion point.
async fn run_check(
    scan: &mut Scan<'_, '_>,
    check: CheckId,
    cfg: &ActiveAuditConfig,
    req: &AuditRequest,
    point: &InsertionPoint,
    base: &Baseline,
    oast_tokens: &mut Vec<(String, CheckId, InsertionPoint, String)>,
) -> Option<Found> {
    let sigs = &*SIGNATURES;
    let v = &point.base_value;
    match check {
        CheckId::SqlError => {
            for suffix in ["'", "\"", "')", "\\"] {
                let payload = format!("{v}{suffix}");
                let probe = scan.probe(req, point, &payload).await?;
                for re in &sigs.sql_errors {
                    if let Some(m) = re.find(&probe.body)
                        && !re.is_match(&base.probe.body)
                    {
                        return Some(Found {
                            confidence: Confidence::Firm,
                            payload,
                            evidence: vec![m.as_str().to_string()],
                            detail: "A quote character produced a database error message that the unmodified request does not.".into(),
                            traffic_ids: vec![probe.traffic_id],
                        });
                    }
                }
            }
            None
        }
        CheckId::SqlBoolean => {
            if !base.stable {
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
                        traffic_ids: vec![
                            truthy.traffic_id,
                            falsy.traffic_id,
                            truthy2.traffic_id,
                            falsy2.traffic_id,
                        ],
                    });
                }
            }
            None
        }
        CheckId::SqlTime => {
            let delay = cfg.time_delay_secs.clamp(2, 20);
            let threshold = base.slowest_ms + delay * 1000 * 9 / 10;
            let templates = [
                "' AND SLEEP({d})-- -",
                " AND SLEEP({d})",
                "' AND (SELECT 1 FROM PG_SLEEP({d}))::text='1",
                "'||(SELECT PG_SLEEP({d}))||'",
                "'; WAITFOR DELAY '0:0:{d}'-- -",
                " WAITFOR DELAY '0:0:{d}'",
            ];
            for template in templates {
                let slow = format!("{v}{}", template.replace("{d}", &delay.to_string()));
                let probe = scan.probe(req, point, &slow).await?;
                if probe.duration_ms < threshold {
                    continue;
                }
                let quick = format!("{v}{}", template.replace("{d}", "0"));
                let control = scan.probe(req, point, &quick).await?;
                let again = scan.probe(req, point, &slow).await?;
                if control.duration_ms < threshold && again.duration_ms >= threshold {
                    return Some(Found {
                        confidence: Confidence::Firm,
                        payload: slow,
                        evidence: Vec::new(),
                        detail: format!(
                            "A {delay}s delay instruction took {} ms and {} ms; the same instruction with 0s took {} ms (baseline up to {} ms).",
                            probe.duration_ms,
                            again.duration_ms,
                            control.duration_ms,
                            base.slowest_ms
                        ),
                        traffic_ids: vec![probe.traffic_id, control.traffic_id, again.traffic_id],
                    });
                }
            }
            None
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
                    traffic_ids: vec![probe.traffic_id],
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
                    traffic_ids: vec![probe.traffic_id],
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
                            traffic_ids: vec![probe.traffic_id],
                        });
                    }
                }
            }
            None
        }
        CheckId::CommandInjection => {
            // The marker only appears if the shell evaluated the arithmetic.
            let expected = "pnt1337";
            for sep in [";", "|", "&&", "\n", "$(", "`"] {
                let command = "echo pnt$((7*191))";
                let payload = match sep {
                    "$(" => format!("{v}$({command})"),
                    "`" => format!("{v}`{command}`"),
                    _ => format!("{v}{sep}{command}{sep}"),
                };
                let probe = scan.probe(req, point, &payload).await?;
                if probe.body.contains(expected) && !base.probe.body.contains(expected) {
                    return Some(Found {
                        confidence: Confidence::Certain,
                        payload,
                        evidence: vec![expected.to_string()],
                        detail: "A shell arithmetic expression sent in this parameter was evaluated and its result returned.".into(),
                        traffic_ids: vec![probe.traffic_id],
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
                if probe.duration_ms < threshold {
                    continue;
                }
                let control = scan.probe(req, point, &format!("{v}{}", render(0))).await?;
                if control.duration_ms < threshold {
                    return Some(Found {
                        confidence: Confidence::Firm,
                        payload: slow,
                        evidence: Vec::new(),
                        detail: format!(
                            "A {delay}s sleep command took {} ms; a 0s sleep took {} ms.",
                            probe.duration_ms, control.duration_ms
                        ),
                        traffic_ids: vec![probe.traffic_id, control.traffic_id],
                    });
                }
            }
            None
        }
        CheckId::TemplateInjection => {
            let expected = "1337";
            if base.probe.body.contains(expected) {
                return None;
            }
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
                        traffic_ids: vec![probe.traffic_id],
                    });
                }
            }
            None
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
            for payload in [
                "https://penta-redirect.invalid/",
                "//penta-redirect.invalid/",
            ] {
                let probe = scan.probe(req, point, payload).await?;
                let location = probe.header("location").unwrap_or("");
                let meta = probe.body.contains("penta-redirect.invalid")
                    && probe
                        .body
                        .to_ascii_lowercase()
                        .contains("http-equiv=\"refresh\"");
                if ((300..400).contains(&probe.status)
                    && location.trim_start().starts_with(payload))
                    || meta
                {
                    return Some(Found {
                        confidence: Confidence::Firm,
                        payload: payload.to_string(),
                        evidence: vec![if meta { "penta-redirect.invalid".into() } else { location.to_string() }],
                        detail: "The application redirects to an arbitrary external host taken from this parameter.".into(),
                        traffic_ids: vec![probe.traffic_id],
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
            let payload = format!("{v}\r\nX-Penta-Probe: {token}");
            let probe = scan.probe(req, point, &payload).await?;
            if probe
                .header("x-penta-probe")
                .is_some_and(|h| h.contains(&token))
            {
                return Some(Found {
                    confidence: Confidence::Certain,
                    payload,
                    evidence: vec![format!("X-Penta-Probe: {token}")],
                    detail: "Line breaks sent in this parameter create a new response header."
                        .into(),
                    traffic_ids: vec![probe.traffic_id],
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
                    payload: "<!ENTITY pntx SYSTEM \"file:///etc/passwd\">".into(),
                    evidence: vec![m.as_str().to_string()],
                    detail: "An external entity declared in the XML body was resolved and its file content returned.".into(),
                    traffic_ids: vec![probe.traffic_id],
                });
            }
            None
        }
        CheckId::OutOfBand => {
            let base_url = cfg.oast_callback_base.as_deref()?.trim_end_matches('/');
            let token = canary(&format!(
                "oob{}{}{}",
                req.url,
                point.name,
                oast_tokens.len()
            ));
            let url = format!("{base_url}/{token}");
            if point.kind == InsertionKind::Xml {
                let body = with_external_entity(&req.body, point, &url)?;
                scan.send(&AuditRequest {
                    body,
                    ..req.clone()
                })
                .await?;
                oast_tokens.push((token, CheckId::XxeFile, point.clone(), url));
            } else {
                scan.probe(req, point, &url).await?;
                oast_tokens.push((token, CheckId::OutOfBand, point.clone(), url));
            }
            None
        }
    }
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
    let with_ref = format!("{}&pntx;{}", body.get(..start)?, body.get(end..)?);
    let decl = format!("<!DOCTYPE pnt [<!ENTITY pntx SYSTEM \"{system_id}\">]>");
    Some(match with_ref.find("?>") {
        Some(i) if with_ref.trim_start().starts_with("<?xml") => {
            format!("{}{decl}{}", &with_ref[..i + 2], &with_ref[i + 2..])
        }
        _ => format!("{decl}{with_ref}"),
    })
}

fn origin_of(url: &str) -> String {
    Url::parse(url).map_or_else(|_| url.to_string(), |u| u.origin().ascii_serialization())
}

fn persist(ctx: AttackContext<'_>, issue: &AuditIssue) -> Option<String> {
    let parsed = Url::parse(&issue.url).ok()?;
    let asset = parsed.host_str().unwrap_or_default().to_string();
    // The parameter rides in the query so two vulnerable parameters on one path stay separate.
    let param: String =
        url::form_urlencoded::byte_serialize(issue.insertion_point.name.as_bytes()).collect();
    let endpoint = format!("{}?{param}=", parsed.path());
    let fingerprint = compute_finding_fingerprint(issue.check.slug(), &asset, &endpoint);
    let id = format!("scan-{}", fingerprint.chars().take(16).collect::<String>());
    let summary = format!(
        "{}\n\nURL: {} {}\nInsertion point: {:?} `{}`\nPayload: {}\nConfidence: {:?}\nEvidence: {}\nProof traffic: {}",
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
            .traffic_ids
            .iter()
            .map(|id| format!("#{id}"))
            .collect::<Vec<_>>()
            .join(", "),
    );
    let record = FindingRecord {
        id,
        title: format!("{} in `{}`", issue.title, issue.insertion_point.name),
        severity: issue.severity.clone(),
        vuln_class: issue.check.slug().to_string(),
        status: "candidate".into(),
        asset_id: Some(asset),
        traffic_id: issue.traffic_ids.first().copied(),
        summary,
        poc_script: None,
        created_at_ms: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX)),
    };
    ctx.store
        .upsert_finding_dedup_with_fingerprint(&record, &fingerprint)
        .ok()
        .map(|(id, _)| id)
}

/// Audit every base request. Issues are stored as findings (deduplicated) and streamed through
/// `on_event` as they are confirmed.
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
    let mut report = AuditReport {
        items_total: requests.len(),
        ..AuditReport::default()
    };
    if let PolicyDecision::Deny { reason } | PolicyDecision::RequireApproval { reason } = ctx
        .policy
        .evaluate_action_risk(ActionRisk::Active, "active_audit")
    {
        report.error = Some(reason);
        return report;
    }
    let exec = AuditExecutionConfig::for_strategy(cfg.strategy).clamped();
    let mut frequent =
        FrequentInsertionPointTracker::from_config(&exec).with_skip_common_defaults(true);
    let mut noise = IssueNoiseReducer::from_config(&exec);
    let checks: Vec<CheckId> = CheckId::ALL
        .into_iter()
        .filter(|c| cfg.checks.is_empty() || cfg.checks.contains(c))
        .filter(|c| !(c.is_timing() && cfg.strategy == AuditStrategy::Fast))
        .collect();
    let mut scan = Scan {
        ctx,
        control,
        budget: cfg.max_requests.clamp(1, MAX_AUDIT_REQUESTS),
        sent: 0,
        exhausted: false,
    };
    let mut oast_tokens = Vec::new();
    let mut seen_requests = std::collections::BTreeSet::new();

    'items: for (index, req) in requests.iter().enumerate() {
        if control.is_stopped() || scan.exhausted {
            break;
        }
        // Identical method + URL + body is audited once.
        if !seen_requests.insert((req.method.clone(), req.url.clone(), req.body.clone())) {
            report.items_done += 1;
            continue;
        }
        let origin = origin_of(&req.url);
        let points: Vec<InsertionPoint> = insertion_points(
            req,
            &cfg.test_headers,
            exec.max_insertion_points_per_request,
        )
        .into_iter()
        .filter(|p| frequent.should_test(&origin, &format!("{:?}:{}", p.kind, p.name)))
        .collect();
        on_event(AuditEvent::Item {
            index,
            total: requests.len(),
            url: req.url.clone(),
            insertion_points: points.len(),
        });
        let Some(base) = scan.baseline(req).await else {
            report.items_done += 1;
            continue;
        };
        for point in &points {
            for &check in &checks {
                if control.is_stopped() || scan.exhausted {
                    break 'items;
                }
                let Some(found) =
                    run_check(&mut scan, check, cfg, req, point, &base, &mut oast_tokens).await
                else {
                    continue;
                };
                if let NoiseDecision::Suppress { .. } = noise.record_alert(&origin, check.slug()) {
                    continue;
                }
                let mut issue = AuditIssue {
                    check,
                    title: check.title().to_string(),
                    severity: check.severity().to_string(),
                    confidence: found.confidence,
                    method: req.method.clone(),
                    url: req.url.clone(),
                    insertion_point: point.clone(),
                    payload: found.payload,
                    evidence: found.evidence,
                    detail: found.detail,
                    traffic_ids: found.traffic_ids,
                    finding_id: None,
                };
                issue.finding_id = persist(ctx, &issue);
                on_event(AuditEvent::Issue {
                    issue: Box::new(issue.clone()),
                });
                report.issues.push(issue);
            }
            on_event(AuditEvent::Progress {
                requests_sent: scan.sent,
            });
        }
        report.items_done += 1;
    }

    // Out-of-band callbacks arrive asynchronously; give late ones a moment, then match tokens.
    if !oast_tokens.is_empty() && !control.is_stopped() {
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        if let Ok(callbacks) = ctx.store.list_oast_callbacks(1_000) {
            for (token, check, point, url) in oast_tokens {
                let Some(hit) = callbacks
                    .iter()
                    .find(|cb| cb.token == token || cb.path.contains(&token))
                else {
                    continue;
                };
                let req = requests
                    .iter()
                    .find(|r| insertion_points(r, &cfg.test_headers, usize::MAX).contains(&point))
                    .cloned()
                    .unwrap_or_else(|| requests[0].clone());
                let mut issue = AuditIssue {
                    check,
                    title: check.title().to_string(),
                    severity: check.severity().to_string(),
                    confidence: Confidence::Certain,
                    method: req.method.clone(),
                    url: req.url.clone(),
                    insertion_point: point,
                    payload: url,
                    evidence: vec![token],
                    detail: format!(
                        "The server made a {} request for {} to the callback catcher from {}.",
                        hit.method, hit.path, hit.remote_addr
                    ),
                    traffic_ids: Vec::new(),
                    finding_id: None,
                };
                issue.finding_id = persist(ctx, &issue);
                on_event(AuditEvent::Issue {
                    issue: Box::new(issue.clone()),
                });
                report.issues.push(issue);
            }
        }
    }

    report.requests_sent = scan.sent;
    report.suppressed_issues = noise.total_suppressed();
    report.stopped = control.is_stopped();
    on_event(AuditEvent::Progress {
        requests_sent: scan.sent,
    });
    report
}

#[cfg(test)]
mod tests {
    use super::*;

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
        assert_eq!(c.headers["Cookie"], "s=1; t=v%3Bw");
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
                "<?xml version=\"1.0\"?><!DOCTYPE pnt [<!ENTITY pntx SYSTEM \"file:///etc/passwd\">]><a><b>&pntx;</b></a>"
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

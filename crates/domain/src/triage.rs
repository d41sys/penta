//! Vulnerability management & bug bounty triage engine (`W14`).
//!
//! Provides strictly bounded intake parsing for HackerOne, Bugcrowd, and SARIF 2.1.0
//! reports, SSRF/XSS/CWE-1236 CSV-injection defenses on all untrusted fields,
//! deterministic CISA KEV + FIRST EPSS priority scoring/sorting, SLA staleness
//! evaluation, and safe CSV/Markdown/HTML exporters.

use std::cmp::Ordering;
use std::collections::BTreeSet;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

/// Maximum raw JSON payload accepted by intake parsers (2 MiB).
pub const MAX_INTAKE_JSON_BYTES: usize = 2 * 1024 * 1024;
/// Maximum number of findings accepted in a single intake batch.
pub const MAX_INTAKE_ITEMS: usize = 1_000;
/// Maximum character length retained for any single untrusted text field.
pub const MAX_FIELD_CHARS: usize = 16_384;
/// Maximum CWE identifiers retained per finding.
pub const MAX_CWE_IDS_PER_ITEM: usize = 32;
/// Maximum CVE identifiers retained per finding.
pub const MAX_CVE_IDS_PER_ITEM: usize = 32;
/// Maximum validated reference URLs retained per finding.
pub const MAX_REFERENCE_URLS_PER_ITEM: usize = 16;

const SECONDS_PER_DAY: i64 = 86_400;

/// Supported external vulnerability and bug bounty intake sources.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IntakeSource {
    HackerOne,
    Bugcrowd,
    Sarif,
}

impl IntakeSource {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HackerOne => "hackerone",
            Self::Bugcrowd => "bugcrowd",
            Self::Sarif => "sarif",
        }
    }
}

impl fmt::Display for IntakeSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Normalized finding severity level ordered from lowest to highest risk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TriageSeverity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl TriageSeverity {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    #[must_use]
    pub const fn base_weight(self) -> u8 {
        match self {
            Self::Info => 4,
            Self::Low => 10,
            Self::Medium => 22,
            Self::High => 36,
            Self::Critical => 50,
        }
    }
}

impl fmt::Display for TriageSeverity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Asset exposure factor used in deterministic priority scoring.
#[derive(
    Debug, Default, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum ExposureFactor {
    LocalOnly,
    InternalNetwork,
    #[default]
    Authenticated,
    ExternalInternet,
}

impl ExposureFactor {
    #[must_use]
    pub const fn points(self) -> u8 {
        match self {
            Self::LocalOnly => 0,
            Self::InternalNetwork => 3,
            Self::Authenticated => 6,
            Self::ExternalInternet => 10,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LocalOnly => "local_only",
            Self::InternalNetwork => "internal_network",
            Self::Authenticated => "authenticated",
            Self::ExternalInternet => "external_internet",
        }
    }
}

/// Deterministic triage priority tier derived from severity, KEV, EPSS, and exposure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PriorityTier {
    P3Low,
    P2Medium,
    P1High,
    P0Critical,
}

impl PriorityTier {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::P0Critical => "P0-Critical",
            Self::P1High => "P1-High",
            Self::P2Medium => "P2-Medium",
            Self::P3Low => "P3-Low",
        }
    }
}

impl fmt::Display for PriorityTier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Validated FIRST EPSS probability in `[0.0, 1.0]`.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "f64")]
pub struct EpssScore(f64);

impl TryFrom<f64> for EpssScore {
    type Error = TriageError;

    fn try_from(value: f64) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl EpssScore {
    /// Validate and construct an EPSS score in `0.0..=1.0`, rejecting `NaN`, `±Inf`,
    /// and out-of-range values.
    pub fn new(value: f64) -> Result<Self, TriageError> {
        validate_epss_value(value)?;
        Ok(Self(value))
    }

    #[must_use]
    pub const fn value(self) -> f64 {
        self.0
    }
}

/// Typed errors returned at intake, URL validation, and scoring boundaries.
#[derive(Debug, Error, Clone, PartialEq)]
pub enum TriageError {
    #[error("intake payload too large: {bytes} bytes exceeds limit of {max_bytes} bytes")]
    InputTooLarge { bytes: usize, max_bytes: usize },
    #[error("intake batch has {count} items, exceeding limit of {max_items}")]
    TooManyItems { count: usize, max_items: usize },
    #[error("intake payload is empty")]
    EmptyInput,
    #[error("invalid intake JSON: {0}")]
    InvalidJson(String),
    #[error("unable to detect intake source format: {0}")]
    UnrecognizedFormat(String),
    #[error("missing required {intake_source} field '{field}'")]
    MissingRequiredField {
        intake_source: IntakeSource,
        field: &'static str,
    },
    #[error("invalid {intake_source} severity value '{value}'")]
    InvalidSeverity {
        intake_source: IntakeSource,
        value: String,
    },
    #[error("invalid EPSS score {0}: must be a finite number in 0.0..=1.0")]
    InvalidEpssScore(f64),
    #[error("invalid timestamp '{0}'")]
    InvalidTimestamp(String),
    #[error("rejected unsafe reference URL '{url}': {reason}")]
    UnsafeUrl { url: String, reason: String },
}

/// Normalized vulnerability or bug bounty finding produced by bounded intake parsing.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TriageFinding {
    pub id: String,
    pub source: IntakeSource,
    pub title: String,
    pub description: String,
    pub severity: TriageSeverity,
    pub cwe_ids: Vec<String>,
    pub cve_ids: Vec<String>,
    pub reporter: Option<String>,
    pub program: Option<String>,
    /// Strictly SSRF-validated `http://` or `https://` URL, if present and safe.
    pub target_url: Option<String>,
    /// Strictly SSRF-validated `http://` or `https://` reference URLs.
    pub reference_urls: Vec<String>,
    pub submitted_at_epoch_secs: Option<i64>,
    pub updated_at_epoch_secs: Option<i64>,
    pub in_kev: bool,
    pub epss_score: Option<f64>,
    pub exposure: ExposureFactor,
    /// Non-sensitive diagnostics recorded when unsafe URLs or oversized values were stripped.
    pub sanitization_warnings: Vec<String>,
}

/// Score breakdown produced by [`compute_triage_priority`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TriagePriority {
    pub score: u8,
    pub tier: PriorityTier,
    pub severity_points: u8,
    pub kev_bonus: u8,
    pub epss_points: u8,
    pub exposure_points: u8,
}

/// Configurable remediation SLA thresholds and staleness window.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlaPolicy {
    pub kev_days: u32,
    pub critical_days: u32,
    pub high_days: u32,
    pub medium_days: u32,
    pub low_days: u32,
    pub info_days: u32,
    pub due_soon_window_days: u32,
    pub stale_without_update_days: u32,
}

impl Default for SlaPolicy {
    fn default() -> Self {
        Self {
            kev_days: 14,
            critical_days: 7,
            high_days: 30,
            medium_days: 90,
            low_days: 180,
            info_days: 365,
            due_soon_window_days: 3,
            stale_without_update_days: 14,
        }
    }
}

/// SLA and triage staleness classification for a finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum SlaStatus {
    OnTrack,
    DueSoon { days_remaining: u32 },
    Breached { overdue_days: u32 },
    Stale { days_since_update: u32 },
}

impl SlaStatus {
    #[must_use]
    pub fn label(self) -> String {
        match self {
            Self::OnTrack => "on_track".to_string(),
            Self::DueSoon { days_remaining } => format!("due_soon({days_remaining}d)"),
            Self::Breached { overdue_days } => format!("breached(+{overdue_days}d)"),
            Self::Stale { days_since_update } => format!("stale({days_since_update}d)"),
        }
    }
}

/// Complete SLA and staleness calculation output for a single finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlaAssessment {
    pub age_days: u32,
    pub sla_deadline_days: u32,
    pub days_remaining: i64,
    pub days_since_update: u32,
    pub status: SlaStatus,
}

/// A finding paired with its deterministic priority score and SLA assessment.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TriageQueueEntry {
    pub finding: TriageFinding,
    pub priority: TriagePriority,
    pub sla: SlaAssessment,
}

/// Validate an EPSS float at system boundaries.
pub fn validate_epss_value(value: f64) -> Result<f64, TriageError> {
    if !value.is_finite() || !(0.0..=1.0).contains(&value) {
        return Err(TriageError::InvalidEpssScore(value));
    }
    Ok(value)
}

/// Escape HTML metacharacters to neutralize XSS payloads in HTML or Markdown contexts.
#[must_use]
pub fn escape_html(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Escape an untrusted value for RFC 4180 CSV export while neutralizing OWASP CWE-1236
/// spreadsheet formula injection (`=`, `+`, `-`, `@`, `\t`, `\r`, or leading whitespace
/// followed by those prefixes) by prepending a single quote (`'`).
#[must_use]
pub fn sanitize_csv_cell(raw: &str) -> String {
    if needs_csv_formula_prefix(raw) {
        return format!("\"'{}\"", raw.replace('"', "\"\""));
    }
    if raw.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", raw.replace('"', "\"\""))
    } else {
        raw.to_string()
    }
}

fn needs_csv_formula_prefix(raw: &str) -> bool {
    if raw.is_empty() {
        return false;
    }
    if raw.starts_with(['=', '+', '-', '@', '\t', '\r']) {
        return true;
    }
    let trimmed = raw.trim_start();
    trimmed.starts_with(['=', '+', '-', '@'])
}

/// Sanitize untrusted text for inclusion in a Markdown table cell (XSS-escaped, single-line,
/// Markdown link/image/code/table-pipe metacharacters escaped).
#[must_use]
pub fn sanitize_markdown_cell(raw: &str) -> String {
    let html_safe = escape_html(raw);
    let mut out = String::with_capacity(html_safe.len());
    for ch in html_safe.chars() {
        match ch {
            '\r' | '\n' | '\t' => out.push(' '),
            '\\' => out.push_str("\\\\"),
            '[' => out.push_str("\\["),
            ']' => out.push_str("\\]"),
            '(' => out.push_str("\\("),
            ')' => out.push_str("\\)"),
            '|' => out.push_str("\\|"),
            '`' => out.push_str("\\`"),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

/// Strictly validate an untrusted URL for safe external `http://` / `https://` reference usage.
///
/// Rejects:
/// - Non-HTTP(S) schemes (`javascript:`, `data:`, `file:`, `gopher:`, `ftp:`, etc.)
/// - Control characters, whitespace, or userinfo `@` authority confusion
/// - Loopback (`127.0.0.0/8`, `::1`, `localhost`), link-local / cloud metadata
///   (`169.254.0.0/16`, `fe80::/10`, `metadata.google.internal`), RFC1918 private,
///   CGNAT, multicast, unspecified, and alternate numeric/hex/octal IPv4 encodings
///   (such as `2130706433`, `0x7f000001`, `0177.0.0.1`, `127.1`).
pub fn validate_safe_reference_url(raw: &str) -> Result<String, TriageError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(TriageError::UnsafeUrl {
            url: String::new(),
            reason: "URL is empty".to_string(),
        });
    }
    if trimmed.len() > 2_048 {
        return Err(TriageError::UnsafeUrl {
            url: truncate_chars(trimmed, 64),
            reason: "URL exceeds maximum length of 2048 bytes".to_string(),
        });
    }
    if trimmed
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '<' | '>' | '"' | '\'' | '\\'))
    {
        return Err(TriageError::UnsafeUrl {
            url: truncate_chars(trimmed, 64),
            reason: "URL contains control, whitespace, or HTML/escape characters".to_string(),
        });
    }

    let Some((scheme_raw, rest)) = trimmed.split_once("://") else {
        return Err(TriageError::UnsafeUrl {
            url: truncate_chars(trimmed, 64),
            reason: "URL must use an explicit http:// or https:// scheme".to_string(),
        });
    };
    let scheme = scheme_raw.to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return Err(TriageError::UnsafeUrl {
            url: truncate_chars(trimmed, 64),
            reason: format!("scheme '{scheme}' is not permitted (only http/https)"),
        });
    }

    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.is_empty() {
        return Err(TriageError::UnsafeUrl {
            url: truncate_chars(trimmed, 64),
            reason: "URL is missing host authority".to_string(),
        });
    }
    if authority.contains('@') {
        return Err(TriageError::UnsafeUrl {
            url: truncate_chars(trimmed, 64),
            reason: "URL userinfo ('@') is forbidden".to_string(),
        });
    }

    let (host, port_opt) =
        parse_authority_host_port(authority).ok_or_else(|| TriageError::UnsafeUrl {
            url: truncate_chars(trimmed, 64),
            reason: "malformed host or port in authority".to_string(),
        })?;

    if let Some(port_str) = port_opt {
        if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
            return Err(TriageError::UnsafeUrl {
                url: truncate_chars(trimmed, 64),
                reason: format!("invalid TCP port '{port_str}'"),
            });
        }
        let port: u16 = port_str.parse().map_err(|_| TriageError::UnsafeUrl {
            url: truncate_chars(trimmed, 64),
            reason: format!("invalid TCP port '{port_str}'"),
        })?;
        if port == 0 {
            return Err(TriageError::UnsafeUrl {
                url: truncate_chars(trimmed, 64),
                reason: "port 0 is forbidden".to_string(),
            });
        }
    }

    validate_public_host(host, trimmed)?;
    Ok(trimmed.to_string())
}

fn parse_authority_host_port(authority: &str) -> Option<(&str, Option<&str>)> {
    if let Some(after_open) = authority.strip_prefix('[') {
        let close_idx = after_open.find(']')?;
        let host = &after_open[..close_idx];
        let remainder = &after_open[close_idx + 1..];
        if remainder.is_empty() {
            return Some((host, None));
        }
        let port = remainder.strip_prefix(':')?;
        if port.is_empty() {
            return None;
        }
        return Some((host, Some(port)));
    }
    if let Some((host, port)) = authority.rsplit_once(':') {
        if host.contains(':') || port.is_empty() {
            return None;
        }
        return Some((host, Some(port)));
    }
    Some((authority, None))
}

fn validate_public_host(host: &str, original: &str) -> Result<(), TriageError> {
    if host.is_empty() || host.contains('%') {
        return Err(TriageError::UnsafeUrl {
            url: truncate_chars(original, 64),
            reason: "empty host or zone identifier is forbidden".to_string(),
        });
    }

    let lower = host.trim_end_matches('.').to_ascii_lowercase();
    if lower.is_empty() {
        return Err(TriageError::UnsafeUrl {
            url: truncate_chars(original, 64),
            reason: "empty host after normalization".to_string(),
        });
    }

    if lower == "localhost"
        || lower.ends_with(".localhost")
        || lower == "localhost.localdomain"
        || lower == "metadata"
        || lower == "metadata.google.internal"
        || lower == "instance-data"
        || lower.ends_with(".internal")
        || lower.ends_with(".local")
    {
        return Err(TriageError::UnsafeUrl {
            url: truncate_chars(original, 64),
            reason: format!("host '{lower}' targets local or cloud metadata infrastructure"),
        });
    }

    if let Ok(ip) = lower.parse::<IpAddr>() {
        return validate_public_ip(ip, original);
    }
    if let Some(ipv4) = parse_nonstandard_ipv4(&lower) {
        return validate_public_ip(IpAddr::V4(ipv4), original);
    }

    if !lower.contains('.') {
        return Err(TriageError::UnsafeUrl {
            url: truncate_chars(original, 64),
            reason: format!("single-label host '{lower}' is not a public domain"),
        });
    }

    for label in lower.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(TriageError::UnsafeUrl {
                url: truncate_chars(original, 64),
                reason: format!("invalid DNS label '{label}'"),
            });
        }
    }
    Ok(())
}

fn validate_public_ip(ip: IpAddr, original: &str) -> Result<(), TriageError> {
    let blocked = match ip {
        IpAddr::V4(v4) => is_non_public_ipv4(v4),
        IpAddr::V6(v6) => is_non_public_ipv6(v6),
    };
    if blocked {
        return Err(TriageError::UnsafeUrl {
            url: truncate_chars(original, 64),
            reason: format!("IP address '{ip}' is non-public (SSRF blocked)"),
        });
    }
    Ok(())
}

fn is_non_public_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_unspecified()
        || ip.is_multicast()
        || a == 0 // 0.0.0.0/8
        || (a == 100 && (64..=127).contains(&b)) // CGNAT 100.64.0.0/10
        || (a == 192 && b == 0 && c == 0) // IETF protocol assignments
        || (a == 198 && (18..=19).contains(&b)) // Benchmarking 198.18.0.0/15
        || a >= 240 // Reserved
}

fn is_non_public_ipv6(ip: Ipv6Addr) -> bool {
    if let Some(mapped) = ip.to_ipv4_mapped() {
        return is_non_public_ipv4(mapped);
    }
    let segs = ip.segments();
    // NAT64 well-known prefix 64:ff9b::/96
    if segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2..6] == [0, 0, 0, 0] {
        let embedded = Ipv4Addr::from(((u32::from(segs[6])) << 16) | u32::from(segs[7]));
        return is_non_public_ipv4(embedded);
    }
    // IPv4-compatible deprecated ::a.b.c.d
    if segs[0..6] == [0, 0, 0, 0, 0, 0] && (segs[6] != 0 || segs[7] > 1) {
        let embedded = Ipv4Addr::from(((u32::from(segs[6])) << 16) | u32::from(segs[7]));
        return is_non_public_ipv4(embedded);
    }
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || ip.is_unique_local()
        || ip.is_unicast_link_local()
        || (segs[0] == 0x2001 && segs[1] == 0x0db8) // Documentation
}

/// Detect legacy/obfuscated IPv4 notations (`2130706433`, `0x7f000001`, `0177.0.0.1`, `127.1`).
fn parse_nonstandard_ipv4(host: &str) -> Option<Ipv4Addr> {
    let parts: Vec<&str> = host.split('.').collect();
    if parts.is_empty() || parts.len() > 4 {
        return None;
    }
    let mut values = Vec::with_capacity(parts.len());
    for part in &parts {
        values.push(parse_ipv4_part(part)?);
    }
    let addr: u32 = match values.as_slice() {
        [a] => *a,
        [a, b] => {
            if *a > 0xff || *b > 0x00ff_ffff {
                return None;
            }
            (*a << 24) | *b
        }
        [a, b, c] => {
            if *a > 0xff || *b > 0xff || *c > 0xffff {
                return None;
            }
            (*a << 24) | (*b << 16) | *c
        }
        [a, b, c, d] => {
            if *a > 0xff || *b > 0xff || *c > 0xff || *d > 0xff {
                return None;
            }
            (*a << 24) | (*b << 16) | (*c << 8) | *d
        }
        _ => return None,
    };
    Some(Ipv4Addr::from(addr))
}

fn parse_ipv4_part(part: &str) -> Option<u32> {
    if part.is_empty() {
        return None;
    }
    if let Some(hex) = part.strip_prefix("0x").or_else(|| part.strip_prefix("0X")) {
        return u32::from_str_radix(hex, 16).ok();
    }
    if part.len() > 1 && part.starts_with('0') && part.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
        return u32::from_str_radix(part, 8).ok();
    }
    if part.bytes().all(|b| b.is_ascii_digit()) {
        return part.parse::<u32>().ok();
    }
    None
}

/// Auto-detect whether a parsed JSON document represents HackerOne, Bugcrowd, or SARIF 2.1.0.
pub fn detect_intake_source(value: &Value) -> Result<IntakeSource, TriageError> {
    if let Some(obj) = value.as_object() {
        if obj.get("runs").is_some_and(Value::is_array) {
            return Ok(IntakeSource::Sarif);
        }
        if obj.get("submissions").is_some_and(Value::is_array) {
            return Ok(IntakeSource::Bugcrowd);
        }
        if obj.contains_key("vrt_id")
            || obj.contains_key("bugcrowd_id")
            || (obj.contains_key("priority") && obj.contains_key("description"))
        {
            return Ok(IntakeSource::Bugcrowd);
        }
        if obj.contains_key("vulnerability_information")
            || obj.contains_key("severity_rating")
            || obj
                .get("data")
                .and_then(|d| d.get("attributes"))
                .and_then(|a| a.get("vulnerability_information"))
                .is_some()
        {
            return Ok(IntakeSource::HackerOne);
        }
        if let Some(arr) = obj.get("data").and_then(Value::as_array)
            && let Some(first) = arr.first()
        {
            return detect_intake_source(first);
        }
    } else if let Some(arr) = value.as_array()
        && let Some(first) = arr.first()
    {
        return detect_intake_source(first);
    }

    Err(TriageError::UnrecognizedFormat(
        "expected HackerOne report, Bugcrowd submission, or SARIF 2.1.0 log".to_string(),
    ))
}

/// Parse untrusted HackerOne, Bugcrowd, or SARIF 2.1.0 JSON with strict size and item bounds.
///
/// Pass `Some(source)` to enforce an explicit intake schema, or `None` to auto-detect.
pub fn parse_intake_json(
    source: Option<IntakeSource>,
    raw_json: &str,
) -> Result<Vec<TriageFinding>, TriageError> {
    let value = parse_bounded_json(raw_json)?;
    let resolved_source = match source {
        Some(explicit) => explicit,
        None => detect_intake_source(&value)?,
    };
    match resolved_source {
        IntakeSource::HackerOne => parse_hackerone_value(&value),
        IntakeSource::Bugcrowd => parse_bugcrowd_value(&value),
        IntakeSource::Sarif => parse_sarif_value(&value),
    }
}

/// Parse HackerOne report JSON (single report, JSON:API `{ "data": ... }`, or report array).
pub fn parse_hackerone_json(raw_json: &str) -> Result<Vec<TriageFinding>, TriageError> {
    let value = parse_bounded_json(raw_json)?;
    parse_hackerone_value(&value)
}

/// Parse Bugcrowd submission JSON (single submission, `{ "submissions": [...] }`, or array).
pub fn parse_bugcrowd_json(raw_json: &str) -> Result<Vec<TriageFinding>, TriageError> {
    let value = parse_bounded_json(raw_json)?;
    parse_bugcrowd_value(&value)
}

/// Parse OASIS SARIF 2.1.0 JSON results into normalized [`TriageFinding`] entries.
pub fn parse_sarif_json(raw_json: &str) -> Result<Vec<TriageFinding>, TriageError> {
    let value = parse_bounded_json(raw_json)?;
    parse_sarif_value(&value)
}

fn parse_bounded_json(raw_json: &str) -> Result<Value, TriageError> {
    if raw_json.len() > MAX_INTAKE_JSON_BYTES {
        return Err(TriageError::InputTooLarge {
            bytes: raw_json.len(),
            max_bytes: MAX_INTAKE_JSON_BYTES,
        });
    }
    if raw_json.trim().is_empty() {
        return Err(TriageError::EmptyInput);
    }
    serde_json::from_str::<Value>(raw_json).map_err(|e| TriageError::InvalidJson(e.to_string()))
}

fn parse_hackerone_value(value: &Value) -> Result<Vec<TriageFinding>, TriageError> {
    let items: Vec<&Value> = if let Some(arr) = value.as_array() {
        arr.iter().collect()
    } else if let Some(data) = value.get("data") {
        if let Some(arr) = data.as_array() {
            arr.iter().collect()
        } else if data.is_object() {
            vec![data]
        } else {
            return Err(TriageError::InvalidJson(
                "HackerOne 'data' field must be an object or array".to_string(),
            ));
        }
    } else if value.is_object() {
        vec![value]
    } else {
        return Err(TriageError::InvalidJson(
            "HackerOne payload must be a JSON object or array".to_string(),
        ));
    };

    if items.is_empty() {
        return Err(TriageError::EmptyInput);
    }
    if items.len() > MAX_INTAKE_ITEMS {
        return Err(TriageError::TooManyItems {
            count: items.len(),
            max_items: MAX_INTAKE_ITEMS,
        });
    }

    let mut out = Vec::with_capacity(items.len());
    for item in items {
        out.push(parse_single_hackerone(item)?);
    }
    Ok(out)
}

fn parse_single_hackerone(item: &Value) -> Result<TriageFinding, TriageError> {
    let attrs = item.get("attributes").unwrap_or(item);
    let rels = item.get("relationships");

    let title_raw = str_field(attrs, "title").ok_or(TriageError::MissingRequiredField {
        intake_source: IntakeSource::HackerOne,
        field: "title",
    })?;
    let title = clean_text(title_raw, MAX_FIELD_CHARS);
    if title.is_empty() {
        return Err(TriageError::MissingRequiredField {
            intake_source: IntakeSource::HackerOne,
            field: "title",
        });
    }

    let severity_raw = str_field(attrs, "severity_rating")
        .or_else(|| attrs.pointer("/severity/rating").and_then(Value::as_str))
        .or_else(|| {
            rels.and_then(|r| r.pointer("/severity/data/attributes/rating"))
                .and_then(Value::as_str)
        })
        .ok_or(TriageError::MissingRequiredField {
            intake_source: IntakeSource::HackerOne,
            field: "severity_rating",
        })?;
    let severity = parse_named_severity(IntakeSource::HackerOne, severity_raw)?;

    let description = str_field(attrs, "vulnerability_information")
        .or_else(|| str_field(attrs, "description"))
        .map(|s| clean_text(s, MAX_FIELD_CHARS))
        .unwrap_or_default();

    let mut cwe_set = BTreeSet::new();
    for candidate in [
        str_field(attrs, "cwe"),
        attrs
            .pointer("/weakness/external_id")
            .and_then(Value::as_str),
        attrs.pointer("/weakness/cwe").and_then(Value::as_str),
        rels.and_then(|r| r.pointer("/weakness/data/attributes/external_id"))
            .and_then(Value::as_str),
    ]
    .into_iter()
    .flatten()
    {
        collect_normalized_cwe(candidate, &mut cwe_set);
    }

    let mut cve_set = BTreeSet::new();
    collect_cves_from_value(attrs.get("cve_ids"), &mut cve_set);
    collect_cves_from_value(attrs.get("cve"), &mut cve_set);

    let reporter = str_field(attrs, "reporter")
        .or_else(|| attrs.pointer("/reporter/username").and_then(Value::as_str))
        .or_else(|| {
            rels.and_then(|r| r.pointer("/reporter/data/attributes/username"))
                .and_then(Value::as_str)
        })
        .map(|s| clean_text(s, 256))
        .filter(|s| !s.is_empty());

    let program = str_field(attrs, "program")
        .or_else(|| attrs.pointer("/program/handle").and_then(Value::as_str))
        .or_else(|| {
            rels.and_then(|r| r.pointer("/program/data/attributes/handle"))
                .and_then(Value::as_str)
        })
        .map(|s| clean_text(s, 256))
        .filter(|s| !s.is_empty());

    let mut warnings = Vec::new();
    let target_raw = str_field(attrs, "target_url")
        .or_else(|| str_field(attrs, "target"))
        .or_else(|| str_field(attrs, "asset_url"))
        .or_else(|| {
            rels.and_then(|r| r.pointer("/structured_scope/data/attributes/asset_identifier"))
                .and_then(Value::as_str)
        });
    let target_url = sanitize_optional_url("target_url", target_raw, &mut warnings);

    let reference_urls = sanitize_url_array(
        attrs
            .get("reference_urls")
            .or_else(|| attrs.get("references")),
        &mut warnings,
    );

    let submitted_at_epoch_secs = parse_optional_timestamp(
        attrs
            .get("submitted_at")
            .or_else(|| attrs.get("created_at")),
    )?;
    let updated_at_epoch_secs = parse_optional_timestamp(
        attrs
            .get("updated_at")
            .or_else(|| attrs.get("last_activity_at")),
    )?;

    let in_kev = attrs
        .get("in_kev")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let epss_score = parse_optional_epss(attrs.get("epss_score").or_else(|| attrs.get("epss")))?;
    let exposure = parse_optional_exposure(attrs.get("exposure"));

    let id = extract_id_string(item.get("id").or_else(|| attrs.get("id")))
        .unwrap_or_else(|| fallback_finding_id(IntakeSource::HackerOne, &title, &description));

    Ok(TriageFinding {
        id,
        source: IntakeSource::HackerOne,
        title,
        description,
        severity,
        cwe_ids: cwe_set.into_iter().take(MAX_CWE_IDS_PER_ITEM).collect(),
        cve_ids: cve_set.into_iter().take(MAX_CVE_IDS_PER_ITEM).collect(),
        reporter,
        program,
        target_url,
        reference_urls,
        submitted_at_epoch_secs,
        updated_at_epoch_secs,
        in_kev,
        epss_score,
        exposure,
        sanitization_warnings: warnings,
    })
}

fn parse_bugcrowd_value(value: &Value) -> Result<Vec<TriageFinding>, TriageError> {
    let items: Vec<&Value> = if let Some(arr) = value.as_array() {
        arr.iter().collect()
    } else if let Some(arr) = value.get("submissions").and_then(Value::as_array) {
        arr.iter().collect()
    } else if let Some(arr) = value.get("data").and_then(Value::as_array) {
        arr.iter().collect()
    } else if value.is_object() {
        vec![value]
    } else {
        return Err(TriageError::InvalidJson(
            "Bugcrowd payload must be a JSON object or array".to_string(),
        ));
    };

    if items.is_empty() {
        return Err(TriageError::EmptyInput);
    }
    if items.len() > MAX_INTAKE_ITEMS {
        return Err(TriageError::TooManyItems {
            count: items.len(),
            max_items: MAX_INTAKE_ITEMS,
        });
    }

    let mut out = Vec::with_capacity(items.len());
    for item in items {
        out.push(parse_single_bugcrowd(item)?);
    }
    Ok(out)
}

fn parse_single_bugcrowd(item: &Value) -> Result<TriageFinding, TriageError> {
    let attrs = item.get("attributes").unwrap_or(item);

    let title_raw = str_field(attrs, "title")
        .or_else(|| str_field(attrs, "caption"))
        .ok_or(TriageError::MissingRequiredField {
            intake_source: IntakeSource::Bugcrowd,
            field: "title",
        })?;
    let title = clean_text(title_raw, MAX_FIELD_CHARS);
    if title.is_empty() {
        return Err(TriageError::MissingRequiredField {
            intake_source: IntakeSource::Bugcrowd,
            field: "title",
        });
    }

    let severity = if let Some(prio_val) = attrs.get("priority").or_else(|| attrs.get("severity")) {
        parse_bugcrowd_priority(prio_val)?
    } else {
        return Err(TriageError::MissingRequiredField {
            intake_source: IntakeSource::Bugcrowd,
            field: "priority",
        });
    };

    let description = str_field(attrs, "description")
        .map(|s| clean_text(s, MAX_FIELD_CHARS))
        .unwrap_or_default();

    let mut cwe_set = BTreeSet::new();
    for candidate in [
        str_field(attrs, "cwe"),
        str_field(attrs, "vrt_id"),
        str_field(attrs, "weakness"),
    ]
    .into_iter()
    .flatten()
    {
        collect_normalized_cwe(candidate, &mut cwe_set);
    }

    let mut cve_set = BTreeSet::new();
    collect_cves_from_value(attrs.get("cve_ids"), &mut cve_set);
    collect_cves_from_value(attrs.get("cve"), &mut cve_set);

    let reporter = str_field(attrs, "researcher")
        .or_else(|| str_field(attrs, "reporter"))
        .map(|s| clean_text(s, 256))
        .filter(|s| !s.is_empty());
    let program = str_field(attrs, "program")
        .or_else(|| str_field(attrs, "bounty_code"))
        .map(|s| clean_text(s, 256))
        .filter(|s| !s.is_empty());

    let mut warnings = Vec::new();
    let target_raw = str_field(attrs, "target")
        .or_else(|| str_field(attrs, "target_url"))
        .or_else(|| str_field(attrs, "bug_url"));
    let target_url = sanitize_optional_url("target", target_raw, &mut warnings);
    let reference_urls = sanitize_url_array(
        attrs
            .get("reference_urls")
            .or_else(|| attrs.get("references")),
        &mut warnings,
    );

    let submitted_at_epoch_secs = parse_optional_timestamp(
        attrs
            .get("submitted_at")
            .or_else(|| attrs.get("created_at")),
    )?;
    let updated_at_epoch_secs = parse_optional_timestamp(attrs.get("updated_at"))?;

    let in_kev = attrs
        .get("in_kev")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let epss_score = parse_optional_epss(attrs.get("epss_score").or_else(|| attrs.get("epss")))?;
    let exposure = parse_optional_exposure(attrs.get("exposure"));

    let id = extract_id_string(
        item.get("uuid")
            .or_else(|| item.get("id"))
            .or_else(|| attrs.get("uuid"))
            .or_else(|| attrs.get("id")),
    )
    .unwrap_or_else(|| fallback_finding_id(IntakeSource::Bugcrowd, &title, &description));

    Ok(TriageFinding {
        id,
        source: IntakeSource::Bugcrowd,
        title,
        description,
        severity,
        cwe_ids: cwe_set.into_iter().take(MAX_CWE_IDS_PER_ITEM).collect(),
        cve_ids: cve_set.into_iter().take(MAX_CVE_IDS_PER_ITEM).collect(),
        reporter,
        program,
        target_url,
        reference_urls,
        submitted_at_epoch_secs,
        updated_at_epoch_secs,
        in_kev,
        epss_score,
        exposure,
        sanitization_warnings: warnings,
    })
}

fn parse_sarif_value(value: &Value) -> Result<Vec<TriageFinding>, TriageError> {
    if let Some(version) = value.get("version").and_then(Value::as_str)
        && !version.starts_with("2.1")
    {
        return Err(TriageError::InvalidJson(format!(
            "unsupported SARIF version '{version}' (expected 2.1.0)"
        )));
    }

    let runs =
        value
            .get("runs")
            .and_then(Value::as_array)
            .ok_or(TriageError::MissingRequiredField {
                intake_source: IntakeSource::Sarif,
                field: "runs",
            })?;

    let mut out = Vec::new();
    for (run_idx, run) in runs.iter().enumerate() {
        let tool_name = run
            .pointer("/tool/driver/name")
            .and_then(Value::as_str)
            .map(|s| clean_text(s, 256))
            .filter(|s| !s.is_empty());

        let rules = run.pointer("/tool/driver/rules").and_then(Value::as_array);

        let results = run.get("results").and_then(Value::as_array).ok_or(
            TriageError::MissingRequiredField {
                intake_source: IntakeSource::Sarif,
                field: "runs[].results",
            },
        )?;

        for (res_idx, result) in results.iter().enumerate() {
            if out.len() >= MAX_INTAKE_ITEMS {
                return Err(TriageError::TooManyItems {
                    count: out.len() + 1,
                    max_items: MAX_INTAKE_ITEMS,
                });
            }

            let rule_id = str_field(result, "ruleId")
                .map(|s| clean_text(s, 256))
                .filter(|s| !s.is_empty())
                .ok_or(TriageError::MissingRequiredField {
                    intake_source: IntakeSource::Sarif,
                    field: "results[].ruleId",
                })?;

            let msg_text = result
                .pointer("/message/text")
                .and_then(Value::as_str)
                .map(|s| clean_text(s, MAX_FIELD_CHARS))
                .filter(|s| !s.is_empty())
                .ok_or(TriageError::MissingRequiredField {
                    intake_source: IntakeSource::Sarif,
                    field: "results[].message.text",
                })?;

            let matching_rule = rules.and_then(|arr| {
                arr.iter()
                    .find(|r| r.get("id").and_then(Value::as_str) == Some(rule_id.as_str()))
            });

            let props = result.get("properties");
            let rule_props = matching_rule.and_then(|r| r.get("properties"));
            let level = str_field(result, "level").unwrap_or("warning");
            let security_severity =
                extract_security_severity(props).or_else(|| extract_security_severity(rule_props));
            let severity = parse_sarif_severity(level, security_severity)?;

            let mut cwe_set = BTreeSet::new();
            let mut cve_set = BTreeSet::new();
            collect_sarif_identifiers(props, &mut cwe_set, &mut cve_set);
            collect_sarif_identifiers(rule_props, &mut cwe_set, &mut cve_set);

            let mut warnings = Vec::new();
            let mut location_note = None;
            let mut target_url = None;
            if let Some(uri) = result
                .pointer("/locations/0/physicalLocation/artifactLocation/uri")
                .and_then(Value::as_str)
            {
                if uri.contains("://") || uri.to_ascii_lowercase().starts_with("javascript:") {
                    target_url = sanitize_optional_url("location.uri", Some(uri), &mut warnings);
                } else {
                    let line = result
                        .pointer("/locations/0/physicalLocation/region/startLine")
                        .and_then(Value::as_u64);
                    let clean_uri = clean_text(uri, 512);
                    location_note = Some(match line {
                        Some(ln) => format!("{clean_uri}:{ln}"),
                        None => clean_uri,
                    });
                }
            }

            let reference_urls = sanitize_url_array(
                props
                    .and_then(|p| p.get("references").or_else(|| p.get("reference_urls")))
                    .or_else(|| matching_rule.and_then(|r| r.get("helpUri"))),
                &mut warnings,
            );

            let in_kev = props
                .and_then(|p| p.get("in_kev"))
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let epss_score = parse_optional_epss(
                props.and_then(|p| p.get("epss_score").or_else(|| p.get("epss"))),
            )?;
            let exposure = parse_optional_exposure(props.and_then(|p| p.get("exposure")));

            let submitted_at_epoch_secs = parse_optional_timestamp(
                props.and_then(|p| p.get("submitted_at").or_else(|| p.get("created_at"))),
            )?;
            let updated_at_epoch_secs =
                parse_optional_timestamp(props.and_then(|p| p.get("updated_at")))?;

            let title = matching_rule
                .and_then(|r| r.pointer("/shortDescription/text").and_then(Value::as_str))
                .map(|s| format!("{rule_id}: {}", clean_text(s, 512)))
                .unwrap_or_else(|| format!("{rule_id}: {}", truncate_chars(&msg_text, 160)));

            let description = match location_note {
                Some(loc) => format!("{msg_text} ({loc})"),
                None => msg_text,
            };

            let id = format!("sarif-{run_idx}-{res_idx}-{rule_id}");
            out.push(TriageFinding {
                id,
                source: IntakeSource::Sarif,
                title,
                description,
                severity,
                cwe_ids: cwe_set.into_iter().take(MAX_CWE_IDS_PER_ITEM).collect(),
                cve_ids: cve_set.into_iter().take(MAX_CVE_IDS_PER_ITEM).collect(),
                reporter: tool_name.clone(),
                program: None,
                target_url,
                reference_urls,
                submitted_at_epoch_secs,
                updated_at_epoch_secs,
                in_kev,
                epss_score,
                exposure,
                sanitization_warnings: warnings,
            });
        }
    }

    if out.is_empty() {
        return Err(TriageError::EmptyInput);
    }
    Ok(out)
}

/// Deterministically score a finding using severity, CISA KEV status, FIRST EPSS probability,
/// and exposure factor into `0..=100` and a [`PriorityTier`].
pub fn compute_triage_priority(
    severity: TriageSeverity,
    in_kev: bool,
    epss_score: Option<f64>,
    exposure: ExposureFactor,
) -> Result<TriagePriority, TriageError> {
    let epss_points = match epss_score {
        Some(raw) => {
            let valid = validate_epss_value(raw)?;
            (valid * 15.0).round() as u8
        }
        None => 0,
    };
    let severity_points = severity.base_weight();
    let kev_bonus = if in_kev { 25 } else { 0 };
    let exposure_points = exposure.points();
    let score = severity_points
        .saturating_add(kev_bonus)
        .saturating_add(epss_points)
        .saturating_add(exposure_points)
        .min(100);

    let tier = if score >= 80 || (in_kev && severity >= TriageSeverity::High) {
        PriorityTier::P0Critical
    } else if score >= 60 {
        PriorityTier::P1High
    } else if score >= 35 {
        PriorityTier::P2Medium
    } else {
        PriorityTier::P3Low
    };

    Ok(TriagePriority {
        score,
        tier,
        severity_points,
        kev_bonus,
        epss_points,
        exposure_points,
    })
}

/// EPSS probability at or above which exploitation is treated as having a public proof of
/// concept (SSVC "poc"). A policy choice, not a standard value.
pub const SSVC_EPSS_POC_THRESHOLD: f64 = 0.10;

/// SSVC exploitation state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Exploitation {
    None,
    Poc,
    Active,
}

/// SSVC decision, lowest to highest urgency.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum SsvcDecision {
    Track,
    #[serde(rename = "Track*")]
    TrackStar,
    Attend,
    Act,
}

impl SsvcDecision {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Track => "Track",
            Self::TrackStar => "Track*",
            Self::Attend => "Attend",
            Self::Act => "Act",
        }
    }

    const fn lowered(self) -> Self {
        match self {
            Self::Act => Self::Attend,
            Self::Attend => Self::TrackStar,
            Self::TrackStar | Self::Track => Self::Track,
        }
    }
}

/// Facts that drive [`compute_priority`].
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct PriorityInputs {
    /// Computed CVSS v4.0 base score; `None` when the finding has no stored metrics.
    pub cvss: Option<f64>,
    pub in_kev: bool,
    pub epss: Option<EpssScore>,
    pub exposure: ExposureFactor,
    /// Exploitable remotely with no preconditions and no user, so a script can run it at scale.
    pub automatable: bool,
    /// Total control or total disclosure of the vulnerable system.
    pub technical_impact_total: bool,
}

/// Deterministic priority: tier from the weighted score, decision from the SSVC-style table.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Priority {
    /// `None` when the finding has no CVSS score: it is unscored, not low priority.
    pub tier: Option<PriorityTier>,
    pub ssvc: SsvcDecision,
    pub exploitation: Exploitation,
    pub score: u8,
    pub inputs: PriorityInputs,
}

fn severity_for_cvss(score: Option<f64>) -> TriageSeverity {
    match score {
        Some(s) if s >= 9.0 => TriageSeverity::Critical,
        Some(s) if s >= 7.0 => TriageSeverity::High,
        Some(s) if s >= 4.0 => TriageSeverity::Medium,
        Some(s) if s > 0.0 => TriageSeverity::Low,
        _ => TriageSeverity::Info,
    }
}

/// A fixed decision table in the spirit of CISA's SSVC over exploitation, automatable and
/// technical impact. It is this project's own table, not CISA's published tree: some cells
/// differ, and "technical impact total" means all three of C/I/A at High. Exposure then lowers
/// the decision one step for a target that is only reachable locally.
const fn ssvc_decision(
    exploitation: Exploitation,
    automatable: bool,
    total_impact: bool,
    exposure: ExposureFactor,
) -> SsvcDecision {
    let base = match (exploitation, automatable, total_impact) {
        (Exploitation::Active, true, true) => SsvcDecision::Act,
        (Exploitation::Active, true, false)
        | (Exploitation::Active | Exploitation::Poc, false, true)
        | (Exploitation::Poc, true, true) => SsvcDecision::Attend,
        (Exploitation::Active, false, false)
        | (Exploitation::Poc, true, false)
        | (Exploitation::None, true, true) => SsvcDecision::TrackStar,
        (Exploitation::Poc, false, false)
        | (Exploitation::None, true, false)
        | (Exploitation::None, false, _) => SsvcDecision::Track,
    };
    match exposure {
        ExposureFactor::LocalOnly => base.lowered(),
        _ => base,
    }
}

/// Combine CVSS, KEV listing, EPSS and exposure into a tier and an SSVC decision. Pure: the same
/// inputs give the same answer. KEV listing means active exploitation; EPSS at or above
/// [`SSVC_EPSS_POC_THRESHOLD`] stands in for "a proof of concept is public", which is a local
/// heuristic and not a fact about the vulnerability. Without a CVSS score the tier is `None`.
#[must_use]
pub fn compute_priority(inputs: &PriorityInputs) -> Priority {
    let exploitation = if inputs.in_kev {
        Exploitation::Active
    } else if inputs
        .epss
        .is_some_and(|e| e.value() >= SSVC_EPSS_POC_THRESHOLD)
    {
        Exploitation::Poc
    } else {
        Exploitation::None
    };
    let ssvc = ssvc_decision(
        exploitation,
        inputs.automatable,
        inputs.technical_impact_total,
        inputs.exposure,
    );
    let epss_points = inputs.epss.map_or(0, |e| (e.value() * 15.0).round() as u8);
    let severity = severity_for_cvss(inputs.cvss);
    let score = severity
        .base_weight()
        .saturating_add(if inputs.in_kev { 25 } else { 0 })
        .saturating_add(epss_points)
        .saturating_add(inputs.exposure.points())
        .min(100);
    let by_score = if score >= 80 || (inputs.in_kev && severity >= TriageSeverity::High) {
        PriorityTier::P0Critical
    } else if score >= 60 {
        PriorityTier::P1High
    } else if score >= 35 {
        PriorityTier::P2Medium
    } else {
        PriorityTier::P3Low
    };
    let floor = match ssvc {
        SsvcDecision::Act => PriorityTier::P0Critical,
        SsvcDecision::Attend => PriorityTier::P1High,
        SsvcDecision::TrackStar | SsvcDecision::Track => PriorityTier::P3Low,
    };
    Priority {
        tier: inputs.cvss.map(|_| by_score.max(floor)),
        ssvc,
        exploitation,
        score,
        inputs: *inputs,
    }
}

/// Compute SLA deadline, age, and staleness state for a finding at `now_epoch_secs`.
#[must_use]
pub fn evaluate_sla_staleness(
    item: &TriageFinding,
    now_epoch_secs: i64,
    policy: &SlaPolicy,
) -> SlaAssessment {
    let submitted = item.submitted_at_epoch_secs.unwrap_or(now_epoch_secs);
    let last_updated = item.updated_at_epoch_secs.unwrap_or(submitted);

    let age_secs = now_epoch_secs.saturating_sub(submitted).max(0);
    let age_days = u32::try_from(age_secs / SECONDS_PER_DAY).unwrap_or(u32::MAX);

    let update_age_secs = now_epoch_secs.saturating_sub(last_updated).max(0);
    let days_since_update = u32::try_from(update_age_secs / SECONDS_PER_DAY).unwrap_or(u32::MAX);

    let severity_deadline = match item.severity {
        TriageSeverity::Critical => policy.critical_days,
        TriageSeverity::High => policy.high_days,
        TriageSeverity::Medium => policy.medium_days,
        TriageSeverity::Low => policy.low_days,
        TriageSeverity::Info => policy.info_days,
    };
    let sla_deadline_days = if item.in_kev {
        policy.kev_days.min(severity_deadline)
    } else {
        severity_deadline
    };

    let days_remaining = i64::from(sla_deadline_days) - i64::from(age_days);
    let status = if days_remaining < 0 {
        let overdue_days = u32::try_from(-days_remaining).unwrap_or(u32::MAX);
        SlaStatus::Breached { overdue_days }
    } else if days_since_update >= policy.stale_without_update_days {
        SlaStatus::Stale { days_since_update }
    } else {
        let rem_u32 = u32::try_from(days_remaining).unwrap_or(u32::MAX);
        if rem_u32 <= policy.due_soon_window_days {
            SlaStatus::DueSoon {
                days_remaining: rem_u32,
            }
        } else {
            SlaStatus::OnTrack
        }
    };

    SlaAssessment {
        age_days,
        sla_deadline_days,
        days_remaining,
        days_since_update,
        status,
    }
}

/// Score, evaluate SLA staleness, and deterministically sort a batch of findings into a queue.
pub fn build_triage_queue(
    findings: Vec<TriageFinding>,
    now_epoch_secs: i64,
    policy: &SlaPolicy,
) -> Result<Vec<TriageQueueEntry>, TriageError> {
    let mut entries = Vec::with_capacity(findings.len());
    for finding in findings {
        let priority = compute_triage_priority(
            finding.severity,
            finding.in_kev,
            finding.epss_score,
            finding.exposure,
        )?;
        let sla = evaluate_sla_staleness(&finding, now_epoch_secs, policy);
        entries.push(TriageQueueEntry {
            finding,
            priority,
            sla,
        });
    }
    sort_triage_queue(&mut entries);
    Ok(entries)
}

/// Deterministic total-order sort for triage queue entries:
/// 1. Priority score descending
/// 2. CISA KEV status descending (`true` before `false`)
/// 3. EPSS probability descending
/// 4. Severity descending
/// 5. Oldest submission timestamp first
/// 6. Finding ID ascending
pub fn sort_triage_queue(entries: &mut [TriageQueueEntry]) {
    entries.sort_by(compare_triage_entries);
}

fn compare_triage_entries(a: &TriageQueueEntry, b: &TriageQueueEntry) -> Ordering {
    b.priority
        .score
        .cmp(&a.priority.score)
        .then_with(|| b.finding.in_kev.cmp(&a.finding.in_kev))
        .then_with(|| {
            let ea = a.finding.epss_score.unwrap_or(-1.0);
            let eb = b.finding.epss_score.unwrap_or(-1.0);
            eb.total_cmp(&ea)
        })
        .then_with(|| b.finding.severity.cmp(&a.finding.severity))
        .then_with(|| {
            let ta = a.finding.submitted_at_epoch_secs.unwrap_or(i64::MAX);
            let tb = b.finding.submitted_at_epoch_secs.unwrap_or(i64::MAX);
            ta.cmp(&tb)
        })
        .then_with(|| a.finding.id.cmp(&b.finding.id))
}

/// Export a triage queue to RFC 4180 CSV with OWASP CWE-1236 formula neutralization on every cell.
#[must_use]
pub fn export_triage_queue_csv(entries: &[TriageQueueEntry]) -> String {
    let mut out = String::from(
        "id,source,tier,priority_score,severity,in_kev,epss,sla_status,age_days,sla_deadline_days,title,cwe_ids,cve_ids,reporter,program,target_url\n",
    );
    for entry in entries {
        let f = &entry.finding;
        let epss = f.epss_score.map(|v| format!("{v:.4}")).unwrap_or_default();
        let safe_target = f
            .target_url
            .as_deref()
            .and_then(|u| validate_safe_reference_url(u).ok())
            .unwrap_or_default();
        let row = [
            sanitize_csv_cell(&f.id),
            sanitize_csv_cell(f.source.as_str()),
            sanitize_csv_cell(entry.priority.tier.as_str()),
            entry.priority.score.to_string(),
            sanitize_csv_cell(f.severity.as_str()),
            if f.in_kev { "true" } else { "false" }.to_string(),
            epss,
            sanitize_csv_cell(&entry.sla.status.label()),
            entry.sla.age_days.to_string(),
            entry.sla.sla_deadline_days.to_string(),
            sanitize_csv_cell(&f.title),
            sanitize_csv_cell(&f.cwe_ids.join(";")),
            sanitize_csv_cell(&f.cve_ids.join(";")),
            sanitize_csv_cell(f.reporter.as_deref().unwrap_or("")),
            sanitize_csv_cell(f.program.as_deref().unwrap_or("")),
            sanitize_csv_cell(&safe_target),
        ];
        out.push_str(&row.join(","));
        out.push('\n');
    }
    out
}

/// Export a triage queue to sanitized Markdown (XSS-neutralized, table-safe, SSRF-safe URLs only).
#[must_use]
pub fn export_triage_queue_markdown(entries: &[TriageQueueEntry]) -> String {
    let mut out = String::from(
        "# Vulnerability & Bug Bounty Triage Queue\n\n| Priority | Score | Severity | KEV | EPSS | SLA | Source | ID | Title | Target |\n| :--- | :---: | :--- | :---: | :---: | :--- | :--- | :--- | :--- | :--- |\n",
    );
    for entry in entries {
        let f = &entry.finding;
        let epss = f
            .epss_score
            .map(|v| format!("{v:.2}"))
            .unwrap_or_else(|| "-".to_string());
        let safe_target = f
            .target_url
            .as_deref()
            .and_then(|u| validate_safe_reference_url(u).ok())
            .map(|u| sanitize_markdown_cell(&u))
            .unwrap_or_else(|| "-".to_string());
        out.push_str(&format!(
            "| {} | {} | {} | {} | {} | {} | {} | {} | {} | {} |\n",
            entry.priority.tier.as_str(),
            entry.priority.score,
            f.severity.as_str(),
            if f.in_kev { "YES" } else { "no" },
            epss,
            sanitize_markdown_cell(&entry.sla.status.label()),
            f.source.as_str(),
            sanitize_markdown_cell(&f.id),
            sanitize_markdown_cell(&f.title),
            safe_target,
        ));
    }
    out
}

/// Export a triage queue to XSS-escaped HTML table rows with strictly validated reference links.
#[must_use]
pub fn export_triage_queue_html(entries: &[TriageQueueEntry]) -> String {
    let mut out = String::from(
        "<table class=\"penta-triage-queue\"><thead><tr><th>Tier</th><th>Score</th><th>Severity</th><th>KEV</th><th>EPSS</th><th>SLA</th><th>ID</th><th>Title</th><th>Reporter</th><th>Target</th></tr></thead><tbody>",
    );
    for entry in entries {
        let f = &entry.finding;
        let epss = f
            .epss_score
            .map(|v| format!("{v:.2}"))
            .unwrap_or_else(|| "-".to_string());
        let target_cell = f
            .target_url
            .as_deref()
            .and_then(|u| validate_safe_reference_url(u).ok())
            .map(|u| {
                let escaped = escape_html(&u);
                format!("<a href=\"{escaped}\" rel=\"noopener noreferrer\">{escaped}</a>")
            })
            .unwrap_or_else(|| "-".to_string());
        out.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
            escape_html(entry.priority.tier.as_str()),
            entry.priority.score,
            escape_html(f.severity.as_str()),
            if f.in_kev { "YES" } else { "no" },
            epss,
            escape_html(&entry.sla.status.label()),
            escape_html(&f.id),
            escape_html(&f.title),
            escape_html(f.reporter.as_deref().unwrap_or("-")),
            target_cell,
        ));
    }
    out.push_str("</tbody></table>");
    out
}

// --- Internal helpers ---

fn str_field<'a>(obj: &'a Value, key: &str) -> Option<&'a str> {
    obj.get(key).and_then(Value::as_str)
}

fn extract_id_string(val: Option<&Value>) -> Option<String> {
    match val? {
        Value::String(s) => {
            let cleaned = clean_text(s, 128);
            if cleaned.is_empty() {
                None
            } else {
                Some(cleaned)
            }
        }
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn fallback_finding_id(source: IntakeSource, title: &str, description: &str) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(source.as_str().as_bytes());
    hasher.update(b":");
    hasher.update(title.as_bytes());
    hasher.update(b":");
    hasher.update(description.as_bytes());
    let hex = hasher.finalize().to_hex().to_string();
    format!("{}-{}", source.as_str(), &hex[..12])
}

fn clean_text(raw: &str, max_chars: usize) -> String {
    let trimmed = raw.trim();
    let mut out = String::with_capacity(trimmed.len().min(max_chars));
    for ch in trimmed.chars().take(max_chars) {
        if ch == '\0' {
            continue;
        }
        out.push(ch);
    }
    out
}

fn truncate_chars(raw: &str, max_chars: usize) -> String {
    raw.chars().take(max_chars).collect()
}

fn sanitize_optional_url(
    field_name: &str,
    raw: Option<&str>,
    warnings: &mut Vec<String>,
) -> Option<String> {
    let candidate = raw?.trim();
    if candidate.is_empty() {
        return None;
    }
    match validate_safe_reference_url(candidate) {
        Ok(valid) => Some(valid),
        Err(TriageError::UnsafeUrl { reason, .. }) => {
            warnings.push(format!("stripped unsafe {field_name}: {reason}"));
            None
        }
        Err(_) => None,
    }
}

fn sanitize_url_array(val: Option<&Value>, warnings: &mut Vec<String>) -> Vec<String> {
    let mut urls = Vec::new();
    let mut seen = BTreeSet::new();
    let Some(val) = val else {
        return urls;
    };
    let candidates: Vec<&str> = match val {
        Value::String(s) => vec![s.as_str()],
        Value::Array(arr) => arr.iter().filter_map(Value::as_str).collect(),
        _ => Vec::new(),
    };
    for candidate in candidates {
        if urls.len() >= MAX_REFERENCE_URLS_PER_ITEM {
            break;
        }
        if let Some(valid) = sanitize_optional_url("reference_url", Some(candidate), warnings)
            && seen.insert(valid.clone())
        {
            urls.push(valid);
        }
    }
    urls
}

fn parse_named_severity(source: IntakeSource, raw: &str) -> Result<TriageSeverity, TriageError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "critical" | "crit" | "p1" => Ok(TriageSeverity::Critical),
        "high" | "p2" => Ok(TriageSeverity::High),
        "medium" | "moderate" | "med" | "p3" => Ok(TriageSeverity::Medium),
        "low" | "p4" => Ok(TriageSeverity::Low),
        "none" | "info" | "informational" | "p5" => Ok(TriageSeverity::Info),
        other => Err(TriageError::InvalidSeverity {
            intake_source: source,
            value: truncate_chars(other, 64),
        }),
    }
}

fn parse_bugcrowd_priority(val: &Value) -> Result<TriageSeverity, TriageError> {
    match val {
        Value::Number(n) => match n.as_u64() {
            Some(1) => Ok(TriageSeverity::Critical),
            Some(2) => Ok(TriageSeverity::High),
            Some(3) => Ok(TriageSeverity::Medium),
            Some(4) => Ok(TriageSeverity::Low),
            Some(5) => Ok(TriageSeverity::Info),
            _ => Err(TriageError::InvalidSeverity {
                intake_source: IntakeSource::Bugcrowd,
                value: n.to_string(),
            }),
        },
        Value::String(s) => match s.trim().to_ascii_lowercase().as_str() {
            "1" | "p1" | "critical" => Ok(TriageSeverity::Critical),
            "2" | "p2" | "high" => Ok(TriageSeverity::High),
            "3" | "p3" | "medium" | "moderate" => Ok(TriageSeverity::Medium),
            "4" | "p4" | "low" => Ok(TriageSeverity::Low),
            "5" | "p5" | "info" | "informational" | "none" => Ok(TriageSeverity::Info),
            other => Err(TriageError::InvalidSeverity {
                intake_source: IntakeSource::Bugcrowd,
                value: truncate_chars(other, 64),
            }),
        },
        other => Err(TriageError::InvalidSeverity {
            intake_source: IntakeSource::Bugcrowd,
            value: truncate_chars(&other.to_string(), 64),
        }),
    }
}

fn extract_security_severity(props: Option<&Value>) -> Option<f64> {
    let val = props?.get("security-severity")?;
    match val {
        Value::Number(n) => n.as_f64().filter(|v| v.is_finite()),
        Value::String(s) => s.trim().parse::<f64>().ok().filter(|v| v.is_finite()),
        _ => None,
    }
}

fn parse_sarif_severity(
    level: &str,
    security_severity: Option<f64>,
) -> Result<TriageSeverity, TriageError> {
    if let Some(score) = security_severity {
        return Ok(if score >= 9.0 {
            TriageSeverity::Critical
        } else if score >= 7.0 {
            TriageSeverity::High
        } else if score >= 4.0 {
            TriageSeverity::Medium
        } else if score > 0.0 {
            TriageSeverity::Low
        } else {
            TriageSeverity::Info
        });
    }
    match level.trim().to_ascii_lowercase().as_str() {
        "error" => Ok(TriageSeverity::High),
        "warning" => Ok(TriageSeverity::Medium),
        "note" => Ok(TriageSeverity::Low),
        "none" => Ok(TriageSeverity::Info),
        other => Err(TriageError::InvalidSeverity {
            intake_source: IntakeSource::Sarif,
            value: truncate_chars(other, 64),
        }),
    }
}

fn collect_sarif_identifiers(
    props: Option<&Value>,
    cwe_set: &mut BTreeSet<String>,
    cve_set: &mut BTreeSet<String>,
) {
    let Some(props) = props else {
        return;
    };
    if let Some(cwe) = props.get("cwe").and_then(Value::as_str) {
        collect_normalized_cwe(cwe, cwe_set);
    }
    collect_cves_from_value(props.get("cve"), cve_set);
    collect_cves_from_value(props.get("cve_ids"), cve_set);
    if let Some(tags) = props.get("tags").and_then(Value::as_array) {
        for tag in tags.iter().filter_map(Value::as_str) {
            collect_normalized_cwe(tag, cwe_set);
            collect_normalized_cve(tag, cve_set);
        }
    }
}

fn collect_normalized_cwe(raw: &str, set: &mut BTreeSet<String>) {
    let upper = raw.to_ascii_uppercase();
    if let Some(idx) = upper.find("CWE-") {
        let rest = &upper[idx + 4..];
        let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
        if !digits.is_empty() {
            set.insert(format!("CWE-{digits}"));
            return;
        }
    }
    // Keep structured Bugcrowd VRT IDs (alphanumeric + '.' + '_' + '-') if non-empty
    let trimmed = raw.trim();
    if !trimmed.is_empty()
        && trimmed.len() <= 96
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        && trimmed.contains('.')
    {
        set.insert(trimmed.to_string());
    }
}

fn collect_cves_from_value(val: Option<&Value>, set: &mut BTreeSet<String>) {
    let Some(val) = val else {
        return;
    };
    match val {
        Value::String(s) => collect_normalized_cve(s, set),
        Value::Array(arr) => {
            for item in arr.iter().filter_map(Value::as_str) {
                collect_normalized_cve(item, set);
            }
        }
        _ => {}
    }
}

fn collect_normalized_cve(raw: &str, set: &mut BTreeSet<String>) {
    let upper = raw.to_ascii_uppercase();
    if let Some(idx) = upper.find("CVE-") {
        let rest = &upper[idx + 4..];
        let mut parts = rest.split('-');
        let Some(year) = parts.next() else {
            return;
        };
        let Some(seq_raw) = parts.next() else {
            return;
        };
        let seq: String = seq_raw.chars().take_while(|c| c.is_ascii_digit()).collect();
        if year.len() == 4 && year.bytes().all(|b| b.is_ascii_digit()) && seq.len() >= 4 {
            set.insert(format!("CVE-{year}-{seq}"));
        }
    }
}

fn parse_optional_epss(val: Option<&Value>) -> Result<Option<f64>, TriageError> {
    let Some(val) = val else {
        return Ok(None);
    };
    if val.is_null() {
        return Ok(None);
    }
    let parsed = match val {
        Value::Number(n) => n.as_f64().ok_or(TriageError::InvalidEpssScore(f64::NAN))?,
        Value::String(s) => s
            .trim()
            .parse::<f64>()
            .map_err(|_| TriageError::InvalidEpssScore(f64::NAN))?,
        _ => return Err(TriageError::InvalidEpssScore(f64::NAN)),
    };
    validate_epss_value(parsed).map(Some)
}

fn parse_optional_exposure(val: Option<&Value>) -> ExposureFactor {
    let Some(s) = val.and_then(Value::as_str) else {
        return ExposureFactor::default();
    };
    match s.trim().to_ascii_lowercase().as_str() {
        "external" | "external_internet" | "internet" | "public" => {
            ExposureFactor::ExternalInternet
        }
        "internal" | "internal_network" | "private" => ExposureFactor::InternalNetwork,
        "local" | "local_only" => ExposureFactor::LocalOnly,
        _ => ExposureFactor::Authenticated,
    }
}

fn parse_optional_timestamp(val: Option<&Value>) -> Result<Option<i64>, TriageError> {
    let Some(val) = val else {
        return Ok(None);
    };
    if val.is_null() {
        return Ok(None);
    }
    match val {
        Value::Number(n) => n
            .as_i64()
            .map(Some)
            .ok_or_else(|| TriageError::InvalidTimestamp(n.to_string())),
        Value::String(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                return Ok(None);
            }
            if let Ok(epoch) = trimmed.parse::<i64>() {
                return Ok(Some(epoch));
            }
            parse_iso8601_utc(trimmed)
                .map(Some)
                .ok_or_else(|| TriageError::InvalidTimestamp(truncate_chars(trimmed, 64)))
        }
        other => Err(TriageError::InvalidTimestamp(truncate_chars(
            &other.to_string(),
            64,
        ))),
    }
}

fn is_ascii_digits(s: &str, len_range: std::ops::RangeInclusive<usize>) -> bool {
    len_range.contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit())
}

/// Parse UTC ISO-8601 date/time (`YYYY-MM-DD` or `YYYY-MM-DDTHH:MM:SS[.fff]Z`) into Unix epoch seconds.
fn parse_iso8601_utc(raw: &str) -> Option<i64> {
    let (date_part, time_part) = match raw.split_once('T').or_else(|| raw.split_once(' ')) {
        Some((d, t)) => (d, Some(t)),
        None => (raw, None),
    };
    let mut d_parts = date_part.split('-');
    let year_str = d_parts.next()?;
    let month_str = d_parts.next()?;
    let day_str = d_parts.next()?;
    if d_parts.next().is_some()
        || !is_ascii_digits(year_str, 4..=4)
        || !is_ascii_digits(month_str, 1..=2)
        || !is_ascii_digits(day_str, 1..=2)
    {
        return None;
    }
    let year: i64 = year_str.parse().ok()?;
    let month: u32 = month_str.parse().ok()?;
    let day: u32 = day_str.parse().ok()?;
    if !(1..=9999).contains(&year) || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    if day > days_in_month(year, month) {
        return None;
    }

    let (hour, minute, second) = if let Some(tp) = time_part {
        let stripped = tp
            .strip_suffix('Z')
            .or_else(|| tp.strip_suffix('z'))
            .or_else(|| tp.strip_suffix("+00:00"))?;
        let (core, frac_opt) = match stripped.split_once('.') {
            Some((c, f)) => (c, Some(f)),
            None => (stripped, None),
        };
        if let Some(frac) = frac_opt
            && (frac.is_empty() || !frac.bytes().all(|b| b.is_ascii_digit()))
        {
            return None;
        }
        let mut t_parts = core.split(':');
        let h_str = t_parts.next()?;
        let m_str = t_parts.next()?;
        let s_str = t_parts.next()?;
        if t_parts.next().is_some()
            || !is_ascii_digits(h_str, 1..=2)
            || !is_ascii_digits(m_str, 1..=2)
            || !is_ascii_digits(s_str, 1..=2)
        {
            return None;
        }
        let h: u32 = h_str.parse().ok()?;
        let m: u32 = m_str.parse().ok()?;
        let s: u32 = s_str.parse().ok()?;
        if h > 23 || m > 59 || s > 60 {
            return None;
        }
        (h, m, s.min(59))
    } else {
        (0, 0, 0)
    };

    let days = days_from_civil(year, month, day)?;
    days.checked_mul(SECONDS_PER_DAY)?
        .checked_add(i64::from(hour).checked_mul(3600)?)?
        .checked_add(i64::from(minute).checked_mul(60)?)?
        .checked_add(i64::from(second))
}

fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(year) => 29,
        2 => 28,
        _ => 0,
    }
}

/// Howard Hinnant's civil-to-days algorithm (days since 1970-01-01).
fn days_from_civil(year: i64, month: u32, day: u32) -> Option<i64> {
    let y = year.checked_sub(if month <= 2 { 1 } else { 0 })?;
    let era = if y >= 0 { y } else { y.checked_sub(399)? } / 400;
    let yoe = y.checked_sub(era.checked_mul(400)?)?;
    let m = i64::from(month);
    let d = i64::from(day);
    let m_adj = if m > 2 {
        m.checked_sub(3)?
    } else {
        m.checked_add(9)?
    };
    let doy = 153_i64
        .checked_mul(m_adj)?
        .checked_add(2)?
        .checked_div(5)?
        .checked_add(d)?
        .checked_sub(1)?;
    let doe = yoe
        .checked_mul(365)?
        .checked_add(yoe / 4)?
        .checked_sub(yoe / 100)?
        .checked_add(doy)?;
    era.checked_mul(146_097)?
        .checked_add(doe)?
        .checked_sub(719_468)
}

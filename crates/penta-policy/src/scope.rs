//! Fail-closed target scope allowlist/denylist and IPv4/IPv6 SSRF guard.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use url::Url;

/// Maximum URL path byte length accepted by path-scope normalization (64 KiB, CWE-400 bound).
pub const MAX_SCOPE_PATH_BYTES: usize = 64 * 1024;

/// Canonical, normalized URL path guaranteed to start with `'/'`, contain no dot segments,
/// no backslashes, no repeated slashes, no control characters, and no double-percent encoding.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CanonicalPath(String);

impl CanonicalPath {
    /// Borrow the canonical path string (always `"/"` or `"/seg1/seg2/..."` without trailing `'/'`).
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Iterate over non-empty path segments (empty iterator for root `"/"`).
    pub fn segments(&self) -> impl Iterator<Item = &str> {
        let trimmed = self.0.strip_prefix('/').unwrap_or(&self.0);
        trimmed.split('/').filter(|s| !s.is_empty())
    }

    /// Strict case-sensitive segment-boundary prefix match (used for `allow_paths`).
    ///
    /// Example: `"/api/v1"` matches `"/api/v1"` and `"/api/v1/users"`,
    /// but NOT `"/api/v10/users"`, `"/api/v1_admin"`, or `"/API/v1/users"`.
    #[must_use]
    pub fn matches_prefix(&self, prefix: &Self) -> bool {
        let mut path_segs = self.segments();
        for prefix_seg in prefix.segments() {
            match path_segs.next() {
                Some(seg) if seg == prefix_seg => {}
                _ => return false,
            }
        }
        true
    }

    /// Case-insensitive segment-boundary prefix match with matrix-parameter stripping
    /// (used for `deny_paths` to prevent case-bypass and `;param` bypasses fail-closed).
    ///
    /// Example: `"/api/v1/admin"` denies `"/api/v1/admin"`, `"/api/v1/ADMIN/users"`,
    /// and `"/api/v1/admin;v=1/users"`, but does NOT deny `"/api/v1/administrator"`.
    #[must_use]
    pub fn matches_prefix_ignore_ascii_case(&self, prefix: &Self) -> bool {
        let mut path_segs = self.segments();
        for prefix_seg in prefix.segments() {
            match path_segs.next() {
                Some(seg)
                    if seg.eq_ignore_ascii_case(prefix_seg)
                        || strip_segment_matrix_suffix(seg).eq_ignore_ascii_case(prefix_seg) => {}
                _ => return false,
            }
        }
        true
    }
}

/// Fail-closed errors returned when normalizing a URL path or scope path rule.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PathNormalizationError {
    #[error("path is empty")]
    EmptyPath,
    #[error("path must start with '/'")]
    MissingLeadingSlash,
    #[error("path length {len} exceeds maximum bound {max} bytes")]
    TooLong { len: usize, max: usize },
    #[error("path contains forbidden NUL byte")]
    NullByte,
    #[error("path contains forbidden ASCII control character")]
    ControlCharacter,
    #[error("path contains invalid or truncated percent-encoding")]
    InvalidPercentEncoding,
    #[error("path contains forbidden double percent-encoding")]
    DoublePercentEncoding,
    #[error("decoded path is not valid UTF-8")]
    InvalidUtf8,
    #[error("path contains forbidden dot-segment path parameter traversal")]
    PathParameterTraversal,
    #[error("path rule must not contain query or fragment delimiters")]
    RuleContainsQueryOrFragment,
    #[error("path rule must not contain backslash separators")]
    RuleContainsBackslash,
    #[error("path rule must not contain dot traversal segments")]
    RuleContainsDotSegment,
}

/// Normalize a raw HTTP URL path (with optional `?query` / `#fragment`) in strict `O(N)` time.
///
/// Fails closed on overlong inputs (`> MAX_SCOPE_PATH_BYTES`), NUL bytes (`\0` / `%00`),
/// ASCII control characters, invalid/truncated `%XX` escapes, double-percent encoding
/// (`%252e`, `%252f`, `%255c`, `%25%32%65`, etc.), invalid/overlong UTF-8 (`%c0%af`),
/// and Tomcat/Spring `;` or encoded `?`/`#` empty-base/dot-segment traversal (`..;foo`, `.;bar`, `;foo`, `..%3f`, `..%23`).
/// Resolves `.`, `..`, `%2e`/`%2E`, `%2f`/`%2F`, `%5c`/`%5C`, repeated slashes (`//`),
/// and backslashes (`\`) into a canonical segment-clean path.
pub fn normalize_url_path(raw_path: &str) -> Result<CanonicalPath, PathNormalizationError> {
    if raw_path.len() > MAX_SCOPE_PATH_BYTES {
        return Err(PathNormalizationError::TooLong {
            len: raw_path.len(),
            max: MAX_SCOPE_PATH_BYTES,
        });
    }
    let path_part = raw_path.split(['?', '#']).next().unwrap_or("");
    if path_part.is_empty() {
        return Err(PathNormalizationError::EmptyPath);
    }
    if !path_part.starts_with('/') && !path_part.starts_with('\\') {
        return Err(PathNormalizationError::MissingLeadingSlash);
    }
    canonicalize_path_slice(path_part, false)
}

fn normalize_path_rule(raw_rule: &str) -> Result<CanonicalPath, PathNormalizationError> {
    if raw_rule.len() > MAX_SCOPE_PATH_BYTES {
        return Err(PathNormalizationError::TooLong {
            len: raw_rule.len(),
            max: MAX_SCOPE_PATH_BYTES,
        });
    }
    let trimmed = raw_rule.trim_matches(' ');
    if trimmed.is_empty() {
        return Err(PathNormalizationError::EmptyPath);
    }
    if trimmed.contains(['?', '#']) {
        return Err(PathNormalizationError::RuleContainsQueryOrFragment);
    }
    if trimmed.contains('\\') {
        return Err(PathNormalizationError::RuleContainsBackslash);
    }
    if !trimmed.starts_with('/') {
        return Err(PathNormalizationError::MissingLeadingSlash);
    }
    canonicalize_path_slice(trimmed, true)
}

fn canonicalize_path_slice(
    path_part: &str,
    reject_dot_and_backslash: bool,
) -> Result<CanonicalPath, PathNormalizationError> {
    let bytes = path_part.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut i = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        if b == 0 {
            return Err(PathNormalizationError::NullByte);
        }
        if b < 0x20 || b == 0x7f {
            return Err(PathNormalizationError::ControlCharacter);
        }
        if b == b'%' {
            if i + 2 >= bytes.len() {
                return Err(PathNormalizationError::InvalidPercentEncoding);
            }
            let Some(hi) = hex_nibble(bytes[i + 1]) else {
                return Err(PathNormalizationError::InvalidPercentEncoding);
            };
            let Some(lo) = hex_nibble(bytes[i + 2]) else {
                return Err(PathNormalizationError::InvalidPercentEncoding);
            };
            let val = (hi << 4) | lo;
            if val == 0 {
                return Err(PathNormalizationError::NullByte);
            }
            if val < 0x20 || val == 0x7f {
                return Err(PathNormalizationError::ControlCharacter);
            }
            if reject_dot_and_backslash && val == b'\\' {
                return Err(PathNormalizationError::RuleContainsBackslash);
            }
            decoded.push(val);
            i += 3;
        } else {
            decoded.push(b);
            i += 1;
        }
    }

    // Any '%' surviving in `decoded` came from '%25'. If followed by two ASCII hex digits
    // (including via '%25%32%65' -> '%2e'), fail closed as double percent-encoding.
    for idx in 0..decoded.len() {
        if decoded[idx] == b'%'
            && idx + 2 < decoded.len()
            && decoded[idx + 1].is_ascii_hexdigit()
            && decoded[idx + 2].is_ascii_hexdigit()
        {
            return Err(PathNormalizationError::DoublePercentEncoding);
        }
    }

    let decoded_str =
        std::str::from_utf8(&decoded).map_err(|_| PathNormalizationError::InvalidUtf8)?;

    let mut segments: Vec<&str> = Vec::new();
    for seg in decoded_str.split(['/', '\\']) {
        if seg.is_empty() {
            continue;
        }
        if seg == "." || seg == ".." {
            if reject_dot_and_backslash {
                return Err(PathNormalizationError::RuleContainsDotSegment);
            }
            if seg == ".." {
                segments.pop();
            }
            continue;
        }
        if seg.contains([';', '?', '#']) {
            let base = strip_segment_matrix_suffix(seg);
            if base.is_empty() || base == "." || base == ".." {
                return Err(PathNormalizationError::PathParameterTraversal);
            }
        }
        segments.push(seg);
    }

    if segments.is_empty() {
        return Ok(CanonicalPath("/".to_string()));
    }

    let mut out = String::with_capacity(decoded_str.len().min(MAX_SCOPE_PATH_BYTES) + 1);
    for seg in segments {
        out.push('/');
        out.push_str(seg);
    }
    Ok(CanonicalPath(out))
}

#[inline]
const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[inline]
fn strip_segment_matrix_suffix(seg: &str) -> &str {
    seg.split([';', '?', '#']).next().unwrap_or(seg)
}

/// Extract the raw path substring from `raw_url` BEFORE `url::Url::parse` normalizes dot
/// segments, backslashes, or silently strips `\t`/`\r`/`\n` per WHATWG URL parsing.
fn extract_raw_url_path(raw_url: &str) -> Option<&str> {
    let scheme_end = raw_url.find("://")?;
    let after_scheme = &raw_url[scheme_end + 3..];
    let bytes = after_scheme.as_bytes();
    for (idx, &b) in bytes.iter().enumerate() {
        match b {
            b'/' | b'\\' => {
                let tail = &after_scheme[idx..];
                let end = tail.find(['?', '#']).unwrap_or(tail.len());
                return Some(&tail[..end]);
            }
            b'?' | b'#' => return Some("/"),
            _ => {}
        }
    }
    Some("/")
}

/// Risk tier declared on every tool action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionRisk {
    Passive,
    Active,
    Intrusive,
}

impl ActionRisk {
    /// Classify an HTTP method into its default `ActionRisk` tier.
    /// Read-only methods (`GET`, `HEAD`, `OPTIONS`) are `Passive`; all mutating or
    /// unknown methods fail closed to `Active`.
    #[must_use]
    pub fn from_http_method(method: &str) -> Self {
        match method.trim().to_ascii_uppercase().as_str() {
            "GET" | "HEAD" | "OPTIONS" => Self::Passive,
            _ => Self::Active,
        }
    }
}

/// Decision returned by the Policy Gate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum PolicyDecision {
    Allow,
    RequireApproval { reason: String },
    Deny { reason: String },
}

/// Fail-closed target scope allowlist/denylist.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ScopePolicy {
    allow_hosts: Vec<String>,
    deny_hosts: Vec<String>,
    allow_loopback_lab: bool,
    /// Hard NIST SP 800-82 Rev. 3 passive-only safety lock (denies all Active/Intrusive actions).
    #[serde(default)]
    passive_only_lock: bool,
    /// Optional URL path prefix allowlist (normalized segment-boundary prefixes; empty = allow all paths on allowed hosts).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    allow_paths: Vec<String>,
    /// Optional URL path prefix denylist (normalized segment-boundary prefixes; always takes precedence over `allow_paths`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    deny_paths: Vec<String>,
}

impl ScopePolicy {
    #[must_use]
    pub fn new(
        allow_hosts: Vec<String>,
        deny_hosts: Vec<String>,
        allow_loopback_lab: bool,
    ) -> Self {
        Self {
            allow_hosts: allow_hosts
                .into_iter()
                .map(|h| normalize_host_rule(&h))
                .collect(),
            deny_hosts: deny_hosts
                .into_iter()
                .map(|h| normalize_host_rule(&h))
                .collect(),
            allow_loopback_lab,
            passive_only_lock: false,
            allow_paths: Vec::new(),
            deny_paths: Vec::new(),
        }
    }

    #[must_use]
    pub const fn with_passive_only_lock(mut self, locked: bool) -> Self {
        self.passive_only_lock = locked;
        self
    }

    /// Attach normalized URL path prefix allowlist and denylist rules.
    ///
    /// Valid rules are canonicalized (e.g. `"/api/v1/"` -> `"/api/v1"`). Invalid rules are
    /// retained verbatim so evaluation fails closed rather than silently dropping a rule.
    #[must_use]
    pub fn with_path_rules(mut self, allow_paths: Vec<String>, deny_paths: Vec<String>) -> Self {
        self.allow_paths = canonicalize_rule_list(allow_paths);
        self.deny_paths = canonicalize_rule_list(deny_paths);
        self
    }

    /// Attach URL path prefix allowlist rules.
    #[must_use]
    pub fn with_allow_paths(mut self, allow_paths: Vec<String>) -> Self {
        self.allow_paths = canonicalize_rule_list(allow_paths);
        self
    }

    /// Attach URL path prefix denylist rules (takes precedence over `allow_paths`).
    #[must_use]
    pub fn with_deny_paths(mut self, deny_paths: Vec<String>) -> Self {
        self.deny_paths = canonicalize_rule_list(deny_paths);
        self
    }

    #[must_use]
    pub const fn passive_only_lock(&self) -> bool {
        self.passive_only_lock
    }

    #[must_use]
    pub const fn allow_loopback_lab(&self) -> bool {
        self.allow_loopback_lab
    }

    #[must_use]
    pub fn allow_hosts(&self) -> &[String] {
        &self.allow_hosts
    }

    #[must_use]
    pub fn deny_hosts(&self) -> &[String] {
        &self.deny_hosts
    }

    #[must_use]
    pub fn allow_paths(&self) -> &[String] {
        &self.allow_paths
    }

    #[must_use]
    pub fn deny_paths(&self) -> &[String] {
        &self.deny_paths
    }

    #[must_use]
    pub fn has_path_rules(&self) -> bool {
        !self.allow_paths.is_empty() || !self.deny_paths.is_empty()
    }

    /// Evaluate a raw URL path against configured `deny_paths` and `allow_paths`.
    ///
    /// When neither `allow_paths` nor `deny_paths` is configured, returns `PolicyDecision::Allow`
    /// for backwards compatibility with host-only policies. When any path rule is configured,
    /// normalization and rule matching fail closed, with `deny_paths` taking strict precedence.
    #[must_use]
    pub fn evaluate_path(&self, raw_path: &str) -> PolicyDecision {
        if !self.has_path_rules() {
            return PolicyDecision::Allow;
        }
        let canonical = match normalize_url_path(raw_path) {
            Ok(p) => p,
            Err(err) => {
                return PolicyDecision::Deny {
                    reason: format!("URL path rejected by scope normalizer (fail-closed): {err}"),
                };
            }
        };

        for raw_deny in &self.deny_paths {
            let deny_rule = match normalize_path_rule(raw_deny) {
                Ok(rule) => rule,
                Err(err) => {
                    return PolicyDecision::Deny {
                        reason: format!(
                            "invalid deny_paths scope rule '{raw_deny}' (fail-closed): {err}"
                        ),
                    };
                }
            };
            if canonical.matches_prefix_ignore_ascii_case(&deny_rule) {
                return PolicyDecision::Deny {
                    reason: format!(
                        "path '{}' matches workspace path denylist '{}'",
                        canonical.as_str(),
                        deny_rule.as_str()
                    ),
                };
            }
        }

        if !self.allow_paths.is_empty() {
            let mut matched = false;
            for raw_allow in &self.allow_paths {
                let allow_rule = match normalize_path_rule(raw_allow) {
                    Ok(rule) => rule,
                    Err(err) => {
                        return PolicyDecision::Deny {
                            reason: format!(
                                "invalid allow_paths scope rule '{raw_allow}' (fail-closed): {err}"
                            ),
                        };
                    }
                };
                if canonical.matches_prefix(&allow_rule) {
                    matched = true;
                }
            }
            if !matched {
                return PolicyDecision::Deny {
                    reason: format!(
                        "path '{}' is outside workspace path allowlist",
                        canonical.as_str()
                    ),
                };
            }
        }

        PolicyDecision::Allow
    }

    /// Evaluate an HTTP request targeting `(host, raw_path)` using `method` against host scope,
    /// path prefix rules, and HTTP method risk (`passive_only_lock`).
    #[must_use]
    pub fn evaluate_http_request(
        &self,
        host: &str,
        raw_path: &str,
        method: &str,
    ) -> PolicyDecision {
        let risk = ActionRisk::from_http_method(method);
        let host_decision = self.evaluate_host(host, risk);
        if matches!(host_decision, PolicyDecision::Deny { .. }) {
            return host_decision;
        }
        if let PolicyDecision::Deny { reason } = self.evaluate_path(raw_path) {
            return PolicyDecision::Deny { reason };
        }
        host_decision
    }

    /// Evaluate an action's risk tier against policy (enforcing `passive_only_lock` fail-closed
    /// even when no target host is attached to the action).
    #[must_use]
    pub fn evaluate_action_risk(&self, risk: ActionRisk, subject: &str) -> PolicyDecision {
        let label = subject.trim();
        let display = if label.is_empty() { "action" } else { label };
        if self.passive_only_lock && risk != ActionRisk::Passive {
            return PolicyDecision::Deny {
                reason: format!(
                    "passive_only_lock is active (NIST SP 800-82 safety lock): {risk:?} action against '{display}' denied"
                ),
            };
        }
        match risk {
            ActionRisk::Passive | ActionRisk::Active => PolicyDecision::Allow,
            ActionRisk::Intrusive => PolicyDecision::RequireApproval {
                reason: format!(
                    "intrusive action against '{display}' requires explicit operator approval"
                ),
            },
        }
    }

    /// Evaluate an HTTP request targeting `host` using `method` (fail-closed for mutating or
    /// unknown methods under `passive_only_lock`).
    #[must_use]
    pub fn evaluate_http_method(&self, host: &str, method: &str) -> PolicyDecision {
        let risk = ActionRisk::from_http_method(method);
        self.evaluate_host(host, risk)
    }

    /// Evaluate whether an action targeting `host` at `risk` is permitted.
    /// Empty allowlist fails closed.
    #[must_use]
    pub fn evaluate_host(&self, host: &str, risk: ActionRisk) -> PolicyDecision {
        self.evaluate_host_internal(host, risk).decision
    }

    fn evaluate_host_internal(&self, host: &str, risk: ActionRisk) -> HostEvalResult {
        let normalized = normalize_host_rule(host);
        if normalized.is_empty() {
            return HostEvalResult {
                decision: PolicyDecision::Deny {
                    reason: "empty target host rejected (fail-closed)".to_string(),
                },
                not_in_allowlist_only: false,
            };
        }
        if self.allow_hosts.is_empty() {
            return HostEvalResult {
                decision: PolicyDecision::Deny {
                    reason: "workspace scope allowlist is empty (fail-closed)".to_string(),
                },
                not_in_allowlist_only: false,
            };
        }
        if self.deny_hosts.iter().any(|d| host_matches(&normalized, d)) {
            return HostEvalResult {
                decision: PolicyDecision::Deny {
                    reason: format!("target '{normalized}' matches workspace denylist"),
                },
                not_in_allowlist_only: false,
            };
        }
        if !self
            .allow_hosts
            .iter()
            .any(|a| host_matches(&normalized, a))
        {
            return HostEvalResult {
                decision: PolicyDecision::Deny {
                    reason: format!("target '{normalized}' is outside workspace scope"),
                },
                not_in_allowlist_only: true,
            };
        }
        HostEvalResult {
            decision: self.evaluate_action_risk(risk, &normalized),
            not_in_allowlist_only: false,
        }
    }

    /// Evaluate a full URL (scheme + host + optional port + normalized URL path prefix rules)
    /// against scope policy.
    #[must_use]
    pub fn evaluate_url(&self, raw_url: &str, risk: ActionRisk) -> PolicyDecision {
        if self.has_path_rules() && raw_url.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return PolicyDecision::Deny {
                reason: "target URL contains forbidden control characters (fail-closed)"
                    .to_string(),
            };
        }
        let Ok(parsed) = Url::parse(raw_url) else {
            return PolicyDecision::Deny {
                reason: format!("malformed target URL '{raw_url}'"),
            };
        };
        if !matches!(parsed.scheme(), "http" | "https" | "ws" | "wss") {
            return PolicyDecision::Deny {
                reason: format!("disallowed URL scheme '{}'", parsed.scheme()),
            };
        }
        let Some(host) = parsed.host_str() else {
            return PolicyDecision::Deny {
                reason: "URL missing host".to_string(),
            };
        };
        let effective_port = parsed.port().or_else(|| parsed.port_or_known_default());
        let host_with_port = match effective_port {
            Some(p) if host.contains(':') && !host.starts_with('[') => format!("[{host}]:{p}"),
            Some(p) => format!("{host}:{p}"),
            None => host.to_string(),
        };
        let eval = self.evaluate_host_internal(&host_with_port, risk);
        let host_decision = if eval.not_in_allowlist_only && effective_port.is_some() {
            // Only fall back to bare host when denial was solely "outside allowlist"
            // (NEVER bypass an explicit port-specific denylist match!).
            self.evaluate_host(host, risk)
        } else {
            eval.decision
        };
        if matches!(host_decision, PolicyDecision::Deny { .. }) {
            return host_decision;
        }
        if self.has_path_rules() {
            let Some(raw_path) = extract_raw_url_path(raw_url) else {
                return PolicyDecision::Deny {
                    reason: format!("unable to extract URL path from '{raw_url}' (fail-closed)"),
                };
            };
            if let PolicyDecision::Deny { reason } = self.evaluate_path(raw_path) {
                return PolicyDecision::Deny { reason };
            }
            if let PolicyDecision::Deny { reason } = self.evaluate_path(parsed.path()) {
                return PolicyDecision::Deny { reason };
            }
        }
        host_decision
    }

    /// Validate a dial-time resolved IP address against SSRF/metadata/private ranges.
    #[must_use]
    pub fn is_dial_ip_allowed(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => self.is_ipv4_allowed(v4),
            IpAddr::V6(v6) => self.is_ipv6_allowed(v6),
        }
    }

    fn is_ipv4_allowed(&self, ip: Ipv4Addr) -> bool {
        if ip.is_loopback() {
            return self.allow_loopback_lab;
        }
        let octets = ip.octets();
        !(octets[0] == 0
            || ip.is_private()
            || ip.is_link_local()
            || ip.is_unspecified()
            || ip.is_broadcast()
            || ip.is_multicast()
            || (octets[0] == 100 && (octets[1] & 0b1100_0000) == 64)
            || (octets[0] == 192 && octets[1] == 0 && octets[2] == 0)
            || (octets[0] == 192 && octets[1] == 0 && octets[2] == 2)
            || (octets[0] == 198 && (octets[1] == 18 || octets[1] == 19))
            || (octets[0] == 198 && octets[1] == 51 && octets[2] == 100)
            || (octets[0] == 203 && octets[1] == 0 && octets[2] == 113)
            || octets[0] >= 240)
    }

    fn is_ipv6_allowed(&self, ip: Ipv6Addr) -> bool {
        if ip.is_loopback() {
            return self.allow_loopback_lab;
        }
        if ip.is_unspecified() {
            return false;
        }
        if let Some(mapped) = ip.to_ipv4_mapped() {
            return self.is_ipv4_allowed(mapped);
        }
        let segs = ip.segments();
        // Deprecated IPv4-compatible IPv6 ::a.b.c.d (first 96 bits zero; :: and ::1 handled above)
        if segs[0..6] == [0, 0, 0, 0, 0, 0] {
            let embedded = Ipv4Addr::new(
                (segs[6] >> 8) as u8,
                (segs[6] & 0xff) as u8,
                (segs[7] >> 8) as u8,
                (segs[7] & 0xff) as u8,
            );
            return self.is_ipv4_allowed(embedded);
        }
        // NAT64 well-known prefix 64:ff9b::/96 -> embedded IPv4 in low 32 bits
        if segs[0] == 0x0064
            && segs[1] == 0xff9b
            && segs[2] == 0
            && segs[3] == 0
            && segs[4] == 0
            && segs[5] == 0
        {
            let embedded = Ipv4Addr::new(
                (segs[6] >> 8) as u8,
                (segs[6] & 0xff) as u8,
                (segs[7] >> 8) as u8,
                (segs[7] & 0xff) as u8,
            );
            return self.is_ipv4_allowed(embedded);
        }
        // NAT64 local-use prefix 64:ff9b:1::/48 -> block completely as private translation range
        if segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2] == 0x0001 {
            return false;
        }
        // 6to4 prefix 2002::/16 -> embedded IPv4 in bits 16..48
        if segs[0] == 0x2002 {
            let embedded = Ipv4Addr::new(
                (segs[1] >> 8) as u8,
                (segs[1] & 0xff) as u8,
                (segs[2] >> 8) as u8,
                (segs[2] & 0xff) as u8,
            );
            return self.is_ipv4_allowed(embedded);
        }
        // Teredo 2001:0000::/32
        if segs[0] == 0x2001 && segs[1] == 0x0000 {
            return false;
        }
        // Discard-Only 100::/64
        if segs[0] == 0x0100 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0 {
            return false;
        }
        // Documentation 2001:db8::/32
        if segs[0] == 0x2001 && segs[1] == 0x0db8 {
            return false;
        }
        // Deprecated Site-Local fec0::/10
        if (segs[0] & 0xffc0) == 0xfec0 {
            return false;
        }
        !(ip.is_multicast() || (segs[0] & 0xfe00) == 0xfc00 || (segs[0] & 0xffc0) == 0xfe80)
    }
}

struct HostEvalResult {
    decision: PolicyDecision,
    not_in_allowlist_only: bool,
}

fn canonicalize_rule_list(rules: Vec<String>) -> Vec<String> {
    rules
        .into_iter()
        .map(|raw| match normalize_path_rule(&raw) {
            Ok(canonical) => canonical.0,
            Err(_) => raw,
        })
        .collect()
}

fn normalize_host_rule(raw: &str) -> String {
    raw.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn rule_has_port(rule: &str) -> bool {
    if rule.starts_with('[') {
        rule.contains("]:")
    } else {
        rule.bytes().filter(|&b| b == b':').count() == 1
    }
}

fn host_matches(host: &str, rule: &str) -> bool {
    if let Some(suffix) = rule.strip_prefix("*.") {
        let host_no_port = strip_port(host);
        host_no_port == suffix || host_no_port.ends_with(&format!(".{suffix}"))
    } else if rule_has_port(rule) {
        host == rule
    } else {
        strip_port(host) == strip_port(rule)
    }
}

fn strip_port(host: &str) -> &str {
    if let Some(rest) = host.strip_prefix('[') {
        rest.split(']').next().unwrap_or(host)
    } else if host.bytes().filter(|&b| b == b':').count() == 1 {
        host.split(':').next().unwrap_or(host)
    } else {
        host
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strip_port_preserves_bare_ipv6_and_unwraps_bracketed_ipv6() {
        assert_eq!(strip_port("::1"), "::1");
        assert_eq!(strip_port("fd00:ec2::254"), "fd00:ec2::254");
        assert_eq!(strip_port("[::1]:8080"), "::1");
        assert_eq!(strip_port("[::1]"), "::1");
        assert_eq!(strip_port("example.com:8443"), "example.com");
        assert_eq!(strip_port("example.com"), "example.com");
    }

    #[test]
    fn port_denylist_precedes_host_allowlist_for_explicit_and_default_ports() {
        let policy = ScopePolicy::new(
            vec!["app.example.com".to_string()],
            vec![
                "app.example.com:8443".to_string(),
                "app.example.com:80".to_string(),
            ],
            false,
        );
        assert!(matches!(
            policy.evaluate_url("https://app.example.com:8443/admin", ActionRisk::Passive),
            PolicyDecision::Deny { .. }
        ));
        assert!(matches!(
            policy.evaluate_url("http://app.example.com/plain", ActionRisk::Passive),
            PolicyDecision::Deny { .. }
        ));
        assert_eq!(
            policy.evaluate_url("https://app.example.com/ok", ActionRisk::Passive),
            PolicyDecision::Allow
        );
    }
}

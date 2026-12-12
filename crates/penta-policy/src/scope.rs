//! Fail-closed target scope allowlist/denylist, advanced include/exclude URL rules, and an
//! IPv4/IPv6 SSRF guard.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};
use url::Url;

/// Compiled-size cap for operator-written scope regexes.
const RULE_REGEX_SIZE_LIMIT: usize = 1 << 20;

/// Schemes an advanced [`ScopeRule`] covers. `Http` also covers `ws`, `Https` also covers `wss`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScopeProtocol {
    #[default]
    Any,
    Http,
    Https,
}

impl ScopeProtocol {
    fn covers(self, scheme: &str) -> bool {
        match self {
            Self::Any => true,
            Self::Http => scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("ws"),
            Self::Https => {
                scheme.eq_ignore_ascii_case("https") || scheme.eq_ignore_ascii_case("wss")
            }
        }
    }
}

/// Whether an advanced rule adds URLs to scope or removes them from it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScopeRuleKind {
    Include,
    Exclude,
}

/// One advanced scope rule as the operator writes it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopeRuleSpec {
    pub kind: ScopeRuleKind,
    #[serde(default = "default_enabled")]
    pub enabled: bool,
    #[serde(default)]
    pub protocol: ScopeProtocol,
    /// Exact host (a leading `*.` also matches subdomains), or with `host_regex` a regex that
    /// must match the whole host, case-insensitively.
    pub host: String,
    #[serde(default)]
    pub host_regex: bool,
    /// Port the URL must use (explicit or the scheme default); `None` matches any port.
    #[serde(default)]
    pub port: Option<u16>,
    /// Regex matched from the start of the URL path (query excluded); empty matches every path.
    #[serde(default)]
    pub path: String,
}

const fn default_enabled() -> bool {
    true
}

/// Why a [`ScopeRuleSpec`] was rejected.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ScopeRuleError {
    #[error("scope rule host is empty")]
    EmptyHost,
    #[error("scope rule port must be between 1 and 65535")]
    ZeroPort,
    #[error("invalid host regex: {0}")]
    HostRegex(String),
    #[error("invalid path regex: {0}")]
    PathRegex(String),
}

#[derive(Debug, Clone)]
enum HostMatcher {
    Exact(String),
    Pattern(Regex),
}

/// A validated [`ScopeRuleSpec`] with its regexes compiled. (De)serializes as the spec.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(try_from = "ScopeRuleSpec", into = "ScopeRuleSpec")]
pub struct ScopeRule {
    spec: ScopeRuleSpec,
    host: HostMatcher,
    path: Option<Regex>,
}

impl TryFrom<ScopeRuleSpec> for ScopeRule {
    type Error = ScopeRuleError;

    fn try_from(mut spec: ScopeRuleSpec) -> Result<Self, Self::Error> {
        spec.host = spec.host.trim().to_string();
        spec.path = spec.path.trim().to_string();
        if spec.host.is_empty() {
            return Err(ScopeRuleError::EmptyHost);
        }
        if spec.port == Some(0) {
            return Err(ScopeRuleError::ZeroPort);
        }
        let host = if spec.host_regex {
            HostMatcher::Pattern(
                compile_rule_regex(&format!("^(?:{})$", spec.host), true)
                    .map_err(ScopeRuleError::HostRegex)?,
            )
        } else {
            HostMatcher::Exact(strip_port(&normalize_host_rule(&spec.host)).to_string())
        };
        let path = if spec.path.is_empty() {
            None
        } else {
            Some(
                compile_rule_regex(&format!("^(?:{})", spec.path), false)
                    .map_err(ScopeRuleError::PathRegex)?,
            )
        };
        Ok(Self { spec, host, path })
    }
}

impl From<ScopeRule> for ScopeRuleSpec {
    fn from(rule: ScopeRule) -> Self {
        rule.spec
    }
}

impl ScopeRule {
    #[must_use]
    pub const fn spec(&self) -> &ScopeRuleSpec {
        &self.spec
    }

    /// Whether the rule applies to `target`. Unknown URL parts (host-only checks such as a
    /// proxy CONNECT) let an include match, since some URL on that origin may be in scope,
    /// but never let an exclude match, since some URL may not be excluded.
    fn matches(&self, target: &RuleTarget<'_>) -> bool {
        if !self.spec.enabled {
            return false;
        }
        let include = self.spec.kind == ScopeRuleKind::Include;
        let protocol_ok = match target.scheme {
            Some(scheme) => self.spec.protocol.covers(scheme),
            None => include || self.spec.protocol == ScopeProtocol::Any,
        };
        let port_ok = self.spec.port.is_none_or(|want| target.port == Some(want));
        let host_ok = match &self.host {
            HostMatcher::Exact(rule) => host_matches(target.host, rule),
            HostMatcher::Pattern(re) => re.is_match(target.host),
        };
        let path_ok = match (&self.path, target.path) {
            (None, _) => true,
            (Some(re), Some(path)) => re.is_match(path),
            (Some(_), None) => include,
        };
        protocol_ok && port_ok && host_ok && path_ok
    }
}

fn compile_rule_regex(pattern: &str, case_insensitive: bool) -> Result<Regex, String> {
    RegexBuilder::new(pattern)
        .case_insensitive(case_insensitive)
        .size_limit(RULE_REGEX_SIZE_LIMIT)
        .build()
        .map_err(|e| e.to_string())
}

/// The URL parts an advanced rule inspects; `None` means the caller only knows the host.
struct RuleTarget<'a> {
    scheme: Option<&'a str>,
    host: &'a str,
    port: Option<u16>,
    path: Option<&'a str>,
}

/// Scheme, effective port and path of a parsed URL under evaluation.
struct UrlParts<'a> {
    scheme: &'a str,
    port: Option<u16>,
    path: &'a str,
}

/// Where a target sits relative to the configured scope, before risk and operator rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Membership {
    Denylisted,
    Excluded,
    /// No host allowlist and no enabled include rule: the scope says nothing yet.
    Unscoped,
    Outside,
    Inside,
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

/// Fail-closed target scope: host allowlist/denylist plus ordered advanced include/exclude rules.
///
/// A target is in scope when it matches the host allowlist or an enabled include rule, and
/// matches neither the denylist nor an enabled exclude rule. With no allowlist entry and no
/// include rule, automated tools fail closed and the operator policy allows every host.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ScopePolicy {
    allow_hosts: Vec<String>,
    deny_hosts: Vec<String>,
    allow_loopback_lab: bool,
    /// Hard NIST SP 800-82 Rev. 3 passive-only safety lock (denies all Active/Intrusive actions).
    #[serde(default)]
    passive_only_lock: bool,
    #[serde(default)]
    rules: Vec<ScopeRule>,
    /// Set by [`Self::for_operator`]; never persisted.
    #[serde(skip)]
    operator: bool,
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
            rules: Vec::new(),
            operator: false,
        }
    }

    /// Policy for traffic a person drives by hand: their own browser through the proxy and
    /// Repeater. An empty allowlist allows every host, and dial-time private/loopback address
    /// checks are off, because the operator can reach those addresses directly anyway.
    /// The denylist and `passive_only_lock` still apply. Automated tools keep the fail-closed policy.
    #[must_use]
    pub fn for_operator(&self) -> Self {
        Self {
            operator: true,
            ..self.clone()
        }
    }

    /// Whether `host` (optionally `host:port`) matches the denylist.
    #[must_use]
    pub fn denies(&self, host: &str) -> bool {
        let normalized = normalize_host_rule(host);
        self.deny_hosts.iter().any(|d| host_matches(&normalized, d))
    }

    /// Whether `host` (optionally `host:port`) is inside the workspace scope, ignoring action risk.
    /// Include rules with a path or protocol count here, since some URL on the host may match.
    #[must_use]
    pub fn in_scope(&self, host: &str) -> bool {
        let normalized = normalize_host_rule(host);
        if normalized.is_empty() {
            return false;
        }
        self.membership_allows(self.classify(&normalized, None))
    }

    /// Whether a full URL is inside the workspace scope, ignoring action risk. Path, protocol
    /// and port of advanced rules all apply. Malformed or non-HTTP(S)/WS URLs are out of scope.
    #[must_use]
    pub fn url_in_scope(&self, raw_url: &str) -> bool {
        let Ok(parsed) = parse_scope_url(raw_url) else {
            return false;
        };
        let host = parsed.host_str().unwrap_or_default();
        let port = parsed.port_or_known_default();
        let parts = UrlParts {
            scheme: parsed.scheme(),
            port,
            path: parsed.path(),
        };
        let with_port = normalize_host_rule(&join_host_port(host, port));
        let mut membership = self.classify(&with_port, Some(&parts));
        if membership == Membership::Outside && port.is_some() {
            membership = self.classify(&normalize_host_rule(host), Some(&parts));
        }
        self.membership_allows(membership)
    }

    /// Replace the advanced include/exclude rules, keeping their order.
    #[must_use]
    pub fn with_rules(mut self, rules: Vec<ScopeRule>) -> Self {
        self.rules = rules;
        self
    }

    #[must_use]
    pub fn rules(&self) -> &[ScopeRule] {
        &self.rules
    }

    /// No host allowlist entry and no enabled include rule.
    fn is_unscoped(&self) -> bool {
        self.allow_hosts.is_empty()
            && !self
                .rules
                .iter()
                .any(|r| r.spec.enabled && r.spec.kind == ScopeRuleKind::Include)
    }

    const fn membership_allows(&self, membership: Membership) -> bool {
        match membership {
            Membership::Inside => true,
            Membership::Unscoped => self.operator,
            Membership::Denylisted | Membership::Excluded | Membership::Outside => false,
        }
    }

    /// Classify a normalized `host[:port]`; `url` carries the rest of the URL when known.
    fn classify(&self, normalized: &str, url: Option<&UrlParts<'_>>) -> Membership {
        if self.deny_hosts.iter().any(|d| host_matches(normalized, d)) {
            return Membership::Denylisted;
        }
        let target = RuleTarget {
            scheme: url.map(|u| u.scheme),
            host: strip_port(normalized),
            port: url.map_or_else(|| port_of(normalized), |u| u.port),
            path: url.map(|u| u.path),
        };
        let matching = |kind: ScopeRuleKind| {
            self.rules
                .iter()
                .any(|r| r.spec.kind == kind && r.matches(&target))
        };
        if matching(ScopeRuleKind::Exclude) {
            return Membership::Excluded;
        }
        if self.is_unscoped() {
            return Membership::Unscoped;
        }
        if self.allow_hosts.iter().any(|a| host_matches(normalized, a))
            || matching(ScopeRuleKind::Include)
        {
            Membership::Inside
        } else {
            Membership::Outside
        }
    }

    #[must_use]
    pub const fn with_passive_only_lock(mut self, locked: bool) -> Self {
        self.passive_only_lock = locked;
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
        self.evaluate_internal(host, None, risk).decision
    }

    fn evaluate_internal(
        &self,
        host: &str,
        url: Option<&UrlParts<'_>>,
        risk: ActionRisk,
    ) -> HostEvalResult {
        let normalized = normalize_host_rule(host);
        let deny = |reason: String, not_in_allowlist_only: bool| HostEvalResult {
            decision: PolicyDecision::Deny { reason },
            not_in_allowlist_only,
        };
        if normalized.is_empty() {
            return deny(
                "empty target host rejected (fail-closed)".to_string(),
                false,
            );
        }
        if self.is_unscoped() && !self.operator {
            return deny(
                "workspace scope allowlist is empty (fail-closed)".to_string(),
                false,
            );
        }
        match self.classify(&normalized, url) {
            Membership::Denylisted => deny(
                format!("target '{normalized}' matches workspace denylist"),
                false,
            ),
            Membership::Excluded => deny(
                format!("target '{normalized}' matches a scope exclude rule"),
                false,
            ),
            Membership::Outside => deny(
                format!("target '{normalized}' is outside workspace scope"),
                true,
            ),
            Membership::Unscoped | Membership::Inside => HostEvalResult {
                decision: self.evaluate_action_risk(risk, &normalized),
                not_in_allowlist_only: false,
            },
        }
    }

    /// Evaluate a full URL (scheme + host + optional port + path) against scope policy.
    #[must_use]
    pub fn evaluate_url(&self, raw_url: &str, risk: ActionRisk) -> PolicyDecision {
        let parsed = match parse_scope_url(raw_url) {
            Ok(parsed) => parsed,
            Err(reason) => return PolicyDecision::Deny { reason },
        };
        let host = parsed.host_str().unwrap_or_default();
        let effective_port = parsed.port_or_known_default();
        let parts = UrlParts {
            scheme: parsed.scheme(),
            port: effective_port,
            path: parsed.path(),
        };
        let eval =
            self.evaluate_internal(&join_host_port(host, effective_port), Some(&parts), risk);
        if eval.not_in_allowlist_only && effective_port.is_some() {
            // Only fall back to bare host when denial was solely "outside allowlist"
            // (NEVER bypass an explicit port-specific denylist match!).
            return self.evaluate_internal(host, Some(&parts), risk).decision;
        }
        eval.decision
    }

    /// Validate a dial-time resolved IP address against SSRF/metadata/private ranges.
    #[must_use]
    pub fn is_dial_ip_allowed(&self, ip: IpAddr) -> bool {
        if self.operator {
            return !ip.is_unspecified();
        }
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

/// Lowercase a `host[:port]` and drop the DNS root dot, so `Example.com.:443` and
/// `example.com:443` are the same target.
fn normalize_host_rule(raw: &str) -> String {
    let lower = raw.trim().to_ascii_lowercase();
    if rule_has_port(&lower)
        && let Some((host, port)) = lower.rsplit_once(':')
    {
        return format!("{}:{port}", host.trim_end_matches('.'));
    }
    lower.trim_end_matches('.').to_string()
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

/// Parse a URL for scope checks: HTTP(S)/WS(S) with a host, or the deny reason.
fn parse_scope_url(raw_url: &str) -> Result<Url, String> {
    let parsed = Url::parse(raw_url).map_err(|_| format!("malformed target URL '{raw_url}'"))?;
    if !matches!(parsed.scheme(), "http" | "https" | "ws" | "wss") {
        return Err(format!("disallowed URL scheme '{}'", parsed.scheme()));
    }
    if parsed.host_str().is_none() {
        return Err("URL missing host".to_string());
    }
    Ok(parsed)
}

fn join_host_port(host: &str, port: Option<u16>) -> String {
    match port {
        Some(p) if host.contains(':') && !host.starts_with('[') => format!("[{host}]:{p}"),
        Some(p) => format!("{host}:{p}"),
        None => host.to_string(),
    }
}

/// Port of a `host:port` or `[v6]:port` string, if it carries one.
fn port_of(host: &str) -> Option<u16> {
    let port = if host.starts_with('[') {
        host.rsplit_once("]:")?.1
    } else if host.bytes().filter(|&b| b == b':').count() == 1 {
        host.split_once(':')?.1
    } else {
        return None;
    };
    port.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_root_dot_does_not_bypass_the_denylist() {
        let operator =
            ScopePolicy::new(vec![], vec!["ads.example".to_string()], false).for_operator();
        assert!(operator.denies("ads.example.:443"));
        assert!(!operator.in_scope("ADS.example.:443"));
        for url in [
            "http://ads.example./",
            "https://ads.example.:8443/x",
            "wss://user@ads.example./",
        ] {
            assert!(!operator.url_in_scope(url), "{url} in scope");
            assert!(
                matches!(
                    operator.evaluate_url(url, ActionRisk::Passive),
                    PolicyDecision::Deny { .. }
                ),
                "{url} not denied"
            );
        }
        assert!(operator.url_in_scope("https://other.example./"));
    }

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

    #[test]
    fn operator_policy_opens_empty_scope_and_loopback_but_keeps_denylist_and_lock() {
        let empty = ScopePolicy::new(vec![], vec!["ads.example".to_string()], false);
        assert!(!empty.in_scope("localhost:3000"));
        assert!(matches!(
            empty.evaluate_host("localhost:3000", ActionRisk::Passive),
            PolicyDecision::Deny { .. }
        ));
        let loopback = IpAddr::V4(Ipv4Addr::LOCALHOST);
        assert!(!empty.is_dial_ip_allowed(loopback));

        let operator = empty.for_operator();
        assert!(operator.in_scope("localhost:3000"));
        assert!(!operator.in_scope("ads.example:443"));
        assert_eq!(
            operator.evaluate_host("localhost:3000", ActionRisk::Active),
            PolicyDecision::Allow
        );
        assert!(operator.is_dial_ip_allowed(loopback));
        assert!(operator.is_dial_ip_allowed(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10))));

        let scoped = ScopePolicy::new(vec!["shop.test".to_string()], vec![], false).for_operator();
        assert!(scoped.in_scope("shop.test:443"));
        assert!(!scoped.in_scope("cdn.other.test:443"));
        assert!(matches!(
            scoped.evaluate_host("cdn.other.test:443", ActionRisk::Passive),
            PolicyDecision::Deny { .. }
        ));

        let locked = operator.with_passive_only_lock(true);
        assert!(matches!(
            locked.evaluate_host("localhost:3000", ActionRisk::Active),
            PolicyDecision::Deny { .. }
        ));
    }

    fn rule(
        kind: ScopeRuleKind,
        protocol: ScopeProtocol,
        host: &str,
        port: Option<u16>,
        path: &str,
    ) -> ScopeRule {
        let spec = ScopeRuleSpec {
            kind,
            enabled: true,
            protocol,
            host: host.to_string(),
            host_regex: false,
            port,
            path: path.to_string(),
        };
        match ScopeRule::try_from(spec) {
            Ok(rule) => rule,
            Err(err) => panic!("invalid test rule: {err}"),
        }
    }

    fn rules_only(rules: Vec<ScopeRule>) -> ScopePolicy {
        ScopePolicy::new(vec![], vec![], false).with_rules(rules)
    }

    #[test]
    fn include_rule_matches_protocol_port_and_path_prefix() {
        let policy = rules_only(vec![rule(
            ScopeRuleKind::Include,
            ScopeProtocol::Https,
            "shop.test",
            Some(443),
            "/api/",
        )]);
        assert!(policy.url_in_scope("https://shop.test/api/users?id=1"));
        assert!(policy.url_in_scope("wss://shop.test/api/live"));
        assert!(
            !policy.url_in_scope("http://shop.test/api/users"),
            "protocol"
        );
        assert!(
            !policy.url_in_scope("https://shop.test:8443/api/users"),
            "port"
        );
        assert!(
            !policy.url_in_scope("https://shop.test/static/app.js"),
            "path"
        );
        assert!(
            !policy.url_in_scope("https://shop.test/v2/api/"),
            "path is a prefix match"
        );
        assert!(!policy.url_in_scope("https://other.test/api/"), "host");
        // Automated tools now have an explicit scope instead of failing closed.
        assert_eq!(
            policy.evaluate_url("https://shop.test/api/x", ActionRisk::Passive),
            PolicyDecision::Allow
        );
        assert!(matches!(
            policy.evaluate_url("https://shop.test/static/x", ActionRisk::Passive),
            PolicyDecision::Deny { .. }
        ));
        // A host-only check (proxy CONNECT) cannot see the path, so the origin counts.
        assert!(policy.in_scope("shop.test:443"));
        assert!(!policy.in_scope("shop.test:8443"));
    }

    #[test]
    fn exclude_rule_wins_over_include_and_allowlist() {
        let policy =
            ScopePolicy::new(vec!["*.shop.test".to_string()], vec![], false).with_rules(vec![
                rule(
                    ScopeRuleKind::Include,
                    ScopeProtocol::Any,
                    "shop.test",
                    None,
                    "",
                ),
                rule(
                    ScopeRuleKind::Exclude,
                    ScopeProtocol::Any,
                    "shop.test",
                    None,
                    "/logout",
                ),
                rule(
                    ScopeRuleKind::Exclude,
                    ScopeProtocol::Http,
                    "cdn.shop.test",
                    None,
                    "",
                ),
            ]);
        assert!(policy.url_in_scope("https://shop.test/account"));
        assert!(!policy.url_in_scope("https://shop.test/logout?next=/"));
        assert!(matches!(
            policy.evaluate_url("https://shop.test/logout", ActionRisk::Passive),
            PolicyDecision::Deny { .. }
        ));
        assert!(
            policy.url_in_scope("https://cdn.shop.test/a.js"),
            "exclude is http only"
        );
        assert!(!policy.url_in_scope("http://cdn.shop.test/a.js"));
        // A path- or protocol-limited exclude never removes a whole host from a host-only check.
        assert!(policy.in_scope("shop.test:443"));
        assert!(policy.in_scope("cdn.shop.test:443"));

        let host_wide = policy.with_rules(vec![rule(
            ScopeRuleKind::Exclude,
            ScopeProtocol::Any,
            "cdn.shop.test",
            None,
            "",
        )]);
        assert!(!host_wide.in_scope("cdn.shop.test:443"));
        assert!(host_wide.in_scope("www.shop.test:443"));
    }

    #[test]
    fn host_regex_rule_and_disabled_rules() {
        let Ok(regex_rule) = ScopeRule::try_from(ScopeRuleSpec {
            kind: ScopeRuleKind::Include,
            enabled: true,
            protocol: ScopeProtocol::Any,
            host: r"(api|www)\.shop\.test".to_string(),
            host_regex: true,
            port: None,
            path: String::new(),
        }) else {
            panic!("host regex rule should compile");
        };
        let mut disabled = rule(
            ScopeRuleKind::Exclude,
            ScopeProtocol::Any,
            "api.shop.test",
            None,
            "",
        );
        disabled.spec.enabled = false;
        let policy = rules_only(vec![regex_rule, disabled]);
        assert!(policy.url_in_scope("https://API.shop.test/x"));
        assert!(policy.url_in_scope("http://www.shop.test:8080/"));
        assert!(
            !policy.url_in_scope("https://evilapi.shop.test/"),
            "host regex is anchored"
        );
        assert!(!policy.url_in_scope("https://api.shop.test.evil/"));
    }

    #[test]
    fn rules_keep_denylist_precedence_and_operator_defaults() {
        let policy = ScopePolicy::new(vec![], vec!["shop.test:8443".to_string()], false)
            .with_rules(vec![rule(
                ScopeRuleKind::Include,
                ScopeProtocol::Any,
                "shop.test",
                None,
                "",
            )]);
        assert!(!policy.url_in_scope("https://shop.test:8443/"));
        assert!(!policy.for_operator().in_scope("shop.test:8443"));
        // Include rules make the operator scope explicit: other hosts are no longer open.
        assert!(!policy.for_operator().in_scope("other.test:443"));
        assert!(
            ScopePolicy::default()
                .for_operator()
                .url_in_scope("https://other.test/")
        );
        assert!(!ScopePolicy::default().url_in_scope("https://other.test/"));
    }

    #[test]
    fn rule_specs_round_trip_and_reject_bad_regexes() {
        let policy = rules_only(vec![rule(
            ScopeRuleKind::Exclude,
            ScopeProtocol::Https,
            "a.test",
            Some(8443),
            "/x",
        )]);
        let Ok(json) = serde_json::to_string(policy.rules()) else {
            panic!("rules serialize");
        };
        let Ok(back) = serde_json::from_str::<Vec<ScopeRule>>(&json) else {
            panic!("rules deserialize");
        };
        assert_eq!(back[0].spec(), policy.rules()[0].spec());
        let bad = r#"[{"kind":"include","host":"a.test","path":"(unclosed"}]"#;
        assert!(serde_json::from_str::<Vec<ScopeRule>>(bad).is_err());
        let empty_host = r#"[{"kind":"include","host":"  "}]"#;
        assert!(serde_json::from_str::<Vec<ScopeRule>>(empty_host).is_err());
    }
}

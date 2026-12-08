//! Fail-closed target scope allowlist/denylist and IPv4/IPv6 SSRF guard.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};
use url::Url;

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
    #[must_use]
    pub fn in_scope(&self, host: &str) -> bool {
        let normalized = normalize_host_rule(host);
        if normalized.is_empty() || self.denies(&normalized) {
            return false;
        }
        if self.allow_hosts.is_empty() {
            return self.operator;
        }
        self.allow_hosts
            .iter()
            .any(|a| host_matches(&normalized, a))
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
        if self.allow_hosts.is_empty() && !self.operator {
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
        if !self.allow_hosts.is_empty()
            && !self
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

    /// Evaluate a full URL (scheme + host + optional port) against scope policy.
    #[must_use]
    pub fn evaluate_url(&self, raw_url: &str, risk: ActionRisk) -> PolicyDecision {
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
        if eval.not_in_allowlist_only && effective_port.is_some() {
            // Only fall back to bare host when denial was solely "outside allowlist"
            // (NEVER bypass an explicit port-specific denylist match!).
            return self.evaluate_host(host, risk);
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
}

//! Unified policy choke point for Penta.
//!
//! Every manual command, plugin execution, MCP tool call, and HTTP probe passes through
//! this crate before touching the network or execution runtime.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Risk tier declared on every tool action.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActionRisk {
    Passive,
    Active,
    Intrusive,
}

/// Decision returned by the Policy Gate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyDecision {
    Allow,
    RequireApproval { reason: String },
    Deny { reason: String },
}

/// Fail-closed target scope allowlist/denylist.
#[derive(Debug, Clone, Default)]
pub struct ScopePolicy {
    allow_hosts: Vec<String>,
    deny_hosts: Vec<String>,
    allow_loopback_lab: bool,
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
                .map(|h| h.to_ascii_lowercase())
                .collect(),
            deny_hosts: deny_hosts
                .into_iter()
                .map(|h| h.to_ascii_lowercase())
                .collect(),
            allow_loopback_lab,
        }
    }

    /// Evaluate whether an action targeting `host` at `risk` is permitted.
    /// Empty allowlist fails closed.
    #[must_use]
    pub fn evaluate_host(&self, host: &str, risk: ActionRisk) -> PolicyDecision {
        let normalized = host.trim().to_ascii_lowercase();
        if normalized.is_empty() {
            return PolicyDecision::Deny {
                reason: "empty target host rejected (fail-closed)".to_string(),
            };
        }
        if self.allow_hosts.is_empty() {
            return PolicyDecision::Deny {
                reason: "workspace scope allowlist is empty (fail-closed)".to_string(),
            };
        }
        if self.deny_hosts.iter().any(|d| host_matches(&normalized, d)) {
            return PolicyDecision::Deny {
                reason: format!("target '{normalized}' matches workspace denylist"),
            };
        }
        if !self
            .allow_hosts
            .iter()
            .any(|a| host_matches(&normalized, a))
        {
            return PolicyDecision::Deny {
                reason: format!("target '{normalized}' is outside workspace scope"),
            };
        }
        match risk {
            ActionRisk::Passive | ActionRisk::Active => PolicyDecision::Allow,
            ActionRisk::Intrusive => PolicyDecision::RequireApproval {
                reason: format!(
                    "intrusive action against '{normalized}' requires explicit operator approval"
                ),
            },
        }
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
        // Block private, link-local (includes 169.254.169.254 metadata), CGNAT, IETF protocol, benchmarking, multicast, unspecified, broadcast.
        if ip.is_private()
            || ip.is_link_local()
            || ip.is_unspecified()
            || ip.is_broadcast()
            || ip.is_multicast()
            || (octets[0] == 100 && (octets[1] & 0b1100_0000) == 64) // 100.64.0.0/10 CGNAT
            || (octets[0] == 192 && octets[1] == 0 && octets[2] == 0) // 192.0.0.0/24
            || (octets[0] == 198 && (octets[1] == 18 || octets[1] == 19))
        // 198.18.0.0/15
        {
            return false;
        }
        true
    }

    fn is_ipv6_allowed(&self, ip: Ipv6Addr) -> bool {
        if ip.is_loopback() {
            return self.allow_loopback_lab;
        }
        if let Some(mapped) = ip.to_ipv4_mapped() {
            return self.is_ipv4_allowed(mapped);
        }
        let segs = ip.segments();
        // NAT64 well-known prefix 64:ff9b::/96 -> extract embedded IPv4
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
        // 6to4 prefix 2002::/16 -> extract embedded IPv4
        if segs[0] == 0x2002 {
            let embedded = Ipv4Addr::new(
                (segs[1] >> 8) as u8,
                (segs[1] & 0xff) as u8,
                (segs[2] >> 8) as u8,
                (segs[2] & 0xff) as u8,
            );
            return self.is_ipv4_allowed(embedded);
        }
        // Block ULA fc00::/7, link-local fe80::/10, multicast, unspecified.
        if ip.is_unspecified()
            || ip.is_multicast()
            || (segs[0] & 0xfe00) == 0xfc00
            || (segs[0] & 0xffc0) == 0xfe80
        {
            return false;
        }
        true
    }
}

fn host_matches(host: &str, rule: &str) -> bool {
    if let Some(suffix) = rule.strip_prefix("*.") {
        host == suffix || host.ends_with(&format!(".{suffix}"))
    } else {
        host == rule
    }
}

/// Frames untrusted target or tool output with a per-run nonce so hostile target responses
/// cannot spoof system instructions inside LLM prompts.
#[must_use]
pub fn frame_untrusted_output(nonce: &str, source: &str, content: &str) -> String {
    format!(
        "<untrusted_data nonce=\"{nonce}\" source=\"{source}\">\n{content}\n</untrusted_data nonce=\"{nonce}\">"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_scope_fails_closed() {
        let policy = ScopePolicy::default();
        assert!(matches!(
            policy.evaluate_host("example.com", ActionRisk::Passive),
            PolicyDecision::Deny { .. }
        ));
    }

    #[test]
    fn intrusive_action_requires_operator_approval() {
        let policy = ScopePolicy::new(vec!["*.lab.local".to_string()], vec![], false);
        assert_eq!(
            policy.evaluate_host("api.lab.local", ActionRisk::Passive),
            PolicyDecision::Allow
        );
        assert!(matches!(
            policy.evaluate_host("api.lab.local", ActionRisk::Intrusive),
            PolicyDecision::RequireApproval { .. }
        ));
    }

    #[test]
    fn ssrf_guard_blocks_metadata_and_embedded_ipv6_forms() {
        let policy = ScopePolicy::new(vec!["example.com".to_string()], vec![], false);
        // Cloud metadata IPv4
        assert!(!policy.is_dial_ip_allowed(IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))));
        // IPv4-mapped IPv6 loopback
        assert!(
            !policy.is_dial_ip_allowed(IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0x7f00, 1)))
        );
        // NAT64 embedded metadata 64:ff9b::169.254.169.254
        assert!(!policy.is_dial_ip_allowed(IpAddr::V6(Ipv6Addr::new(
            0x0064, 0xff9b, 0, 0, 0, 0, 0xa9fe, 0xa9fe
        ))));
        // 6to4 embedded RFC1918 2002:0a00:0001::
        assert!(!policy.is_dial_ip_allowed(IpAddr::V6(Ipv6Addr::new(
            0x2002, 0x0a00, 0x0001, 0, 0, 0, 0, 1
        ))));
        // Public IPv4 allowed
        assert!(policy.is_dial_ip_allowed(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))));
    }

    #[test]
    fn loopback_allowed_only_when_lab_enabled() {
        let locked = ScopePolicy::new(vec!["127.0.0.1".to_string()], vec![], false);
        let lab = ScopePolicy::new(vec!["127.0.0.1".to_string()], vec![], true);
        assert!(!locked.is_dial_ip_allowed(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        assert!(lab.is_dial_ip_allowed(IpAddr::V4(Ipv4Addr::LOCALHOST)));
    }
}

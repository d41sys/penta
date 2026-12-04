//! Built-in MITM HTTP/HTTPS recording proxy contract for Penta.

use penta_policy::{ActionRisk, PolicyDecision, ScopePolicy};

/// Configuration for the per-workspace local MITM recording proxy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyConfig {
    pub listen_addr: String,
    pub record_bodies: bool,
    pub max_body_bytes: usize,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            listen_addr: "127.0.0.1:8788".to_string(),
            record_bodies: true,
            max_body_bytes: 8 * 1024 * 1024,
        }
    }
}

/// Summary metadata for a captured HTTP exchange stored in SQLite (raw bodies live in `blobs/`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrafficExchange {
    pub id: u64,
    pub method: String,
    pub host: String,
    pub path: String,
    pub status_code: u16,
    pub request_blob_hash: Option<String>,
    pub response_blob_hash: Option<String>,
}

/// Enforce workspace scope before forwarding an outbound proxied request.
#[must_use]
pub fn check_proxy_target(policy: &ScopePolicy, host: &str, method: &str) -> PolicyDecision {
    let risk = match method.to_ascii_uppercase().as_str() {
        "GET" | "HEAD" | "OPTIONS" => ActionRisk::Passive,
        _ => ActionRisk::Active,
    };
    policy.evaluate_host(host, risk)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxy_blocks_out_of_scope_hosts() {
        let policy = ScopePolicy::new(vec!["127.0.0.1".to_string()], vec![], true);
        assert_eq!(
            check_proxy_target(&policy, "127.0.0.1", "GET"),
            PolicyDecision::Allow
        );
        assert!(matches!(
            check_proxy_target(&policy, "evil.example.com", "GET"),
            PolicyDecision::Deny { .. }
        ));
    }
}

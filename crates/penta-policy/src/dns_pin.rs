//! Dial-time DNS resolution & IP pinning via `hickory-resolver` to block DNS rebinding & SSRF.

use std::net::{IpAddr, SocketAddr};

use hickory_resolver::TokioResolver;
use thiserror::Error;
use url::Url;

use crate::scope::{ActionRisk, PolicyDecision, ScopePolicy};

#[derive(Debug, Error)]
pub enum DnsPinError {
    #[error("scope denied target '{host}': {reason}")]
    ScopeDenied { host: String, reason: String },
    #[error("DNS resolution failed for '{host}': {message}")]
    ResolveFailed { host: String, message: String },
    #[error("resolved IP {ip} for '{host}' is forbidden by SSRF/egress policy")]
    ForbiddenIp { host: String, ip: IpAddr },
    #[error("no addresses resolved for '{host}'")]
    NoAddresses { host: String },
}

/// Resolves hostnames at dial time and pins connections strictly to verified IP addresses.
#[derive(Debug, Clone)]
pub struct PinnedResolver {
    resolver: TokioResolver,
}

impl PinnedResolver {
    pub fn from_system() -> Result<Self, DnsPinError> {
        let resolver = TokioResolver::builder_tokio()
            .map_err(|e| DnsPinError::ResolveFailed {
                host: "<system>".to_string(),
                message: e.to_string(),
            })?
            .build();
        Ok(Self { resolver })
    }

    /// Resolve `host:port`, validate scope AND every returned IP address, and return pinned `SocketAddr`s.
    /// Rejects the entire lookup if ANY returned IP violates SSRF policy (prevents split-answer rebinding).
    pub async fn resolve_and_pin(
        &self,
        policy: &ScopePolicy,
        host: &str,
        port: u16,
        risk: ActionRisk,
    ) -> Result<Vec<SocketAddr>, DnsPinError> {
        let host_port = format!("{host}:{port}");
        if let PolicyDecision::Deny { reason } = policy.evaluate_host(&host_port, risk) {
            return Err(DnsPinError::ScopeDenied {
                host: host_port,
                reason,
            });
        }

        if let Ok(ip) = host.trim_matches(['[', ']']).parse::<IpAddr>() {
            if !policy.is_dial_ip_allowed(ip) {
                return Err(DnsPinError::ForbiddenIp {
                    host: host.to_string(),
                    ip,
                });
            }
            return Ok(vec![SocketAddr::new(ip, port)]);
        }

        let lookup =
            self.resolver
                .lookup_ip(host)
                .await
                .map_err(|e| DnsPinError::ResolveFailed {
                    host: host.to_string(),
                    message: e.to_string(),
                })?;

        let mut addrs = Vec::new();
        for ip in lookup.iter() {
            if !policy.is_dial_ip_allowed(ip) {
                return Err(DnsPinError::ForbiddenIp {
                    host: host.to_string(),
                    ip,
                });
            }
            addrs.push(SocketAddr::new(ip, port));
        }
        if addrs.is_empty() {
            return Err(DnsPinError::NoAddresses {
                host: host.to_string(),
            });
        }
        Ok(addrs)
    }

    /// Re-validate an HTTP redirect destination URL at hop time.
    pub async fn validate_redirect(
        &self,
        policy: &ScopePolicy,
        location_url: &str,
        risk: ActionRisk,
    ) -> Result<Vec<SocketAddr>, DnsPinError> {
        let parsed = Url::parse(location_url).map_err(|e| DnsPinError::ScopeDenied {
            host: location_url.to_string(),
            reason: format!("invalid redirect URL: {e}"),
        })?;
        let host = parsed.host_str().ok_or_else(|| DnsPinError::ScopeDenied {
            host: location_url.to_string(),
            reason: "redirect URL missing host".to_string(),
        })?;
        let port = parsed
            .port_or_known_default()
            .ok_or_else(|| DnsPinError::ScopeDenied {
                host: location_url.to_string(),
                reason: "redirect URL missing known port".to_string(),
            })?;
        self.resolve_and_pin(policy, host, port, risk).await
    }
}

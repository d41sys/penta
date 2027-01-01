//! Dial-time DNS resolution & IP pinning via `hickory-resolver` to block DNS rebinding & SSRF.

use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use hickory_resolver::TokioResolver;
use hickory_resolver::config::{LookupIpStrategy, NameServerConfig, ResolveHosts, ResolverConfig};
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use thiserror::Error;
use url::Url;

use crate::host_policy::{is_denied_metadata_hostname, is_denied_metadata_ip};
use crate::risk::{AssetInterceptRule, check_asset_intercept_rules};
use crate::scope::{ActionRisk, PolicyDecision, ScopePolicy};

/// Hard upper bound on HTTP redirect hops enforced by `validate_redirect_hop`.
pub const MAX_REDIRECT_HOPS: usize = 10;

/// Longest one name may take to resolve. The system's own limit is per question, and one lookup
/// asks several (each search domain, IPv4 and IPv6, retries), which adds up to minutes when a
/// DNS server does not answer.
const LOOKUP_DEADLINE: Duration = Duration::from_secs(10);

#[derive(Debug, Error)]
pub enum DnsPinError {
    #[error("scope denied target '{host}': {reason}")]
    ScopeDenied { host: String, reason: String },
    #[error("redirect URL '{url}' uses disallowed scheme '{scheme}' (only http/https permitted)")]
    DisallowedScheme { url: String, scheme: String },
    #[error("redirect hop count {hops} exceeds maximum allowed {max_hops}")]
    RedirectLimitExceeded { hops: usize, max_hops: usize },
    #[error("redirect loop detected for '{url}'")]
    RedirectLoop { url: String },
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
        // IPv4 addresses when there are any, else IPv6: callers that dial only the first
        // address would otherwise lose `localhost` services and IPv4-only networks to `::1`
        // and AAAA answers.
        let resolver = TokioResolver::builder_tokio()
            .and_then(|mut builder| {
                builder.options_mut().ip_strategy = LookupIpStrategy::Ipv4thenIpv6;
                builder.build()
            })
            .map_err(|e| DnsPinError::ResolveFailed {
                host: "<system>".to_string(),
                message: e.to_string(),
            })?;
        Ok(Self { resolver })
    }

    /// A resolver that asks only the DNS server at `at`, never the system's settings or hosts
    /// file: for a test that decides what a name resolves to.
    ///
    /// # Errors
    /// The resolver cannot be built.
    pub fn asking(at: SocketAddr) -> Result<Self, DnsPinError> {
        let mut server = NameServerConfig::udp(at.ip());
        for connection in &mut server.connections {
            connection.port = at.port();
        }
        let mut builder = TokioResolver::builder_with_config(
            ResolverConfig::from_parts(None, Vec::new(), vec![server]),
            TokioRuntimeProvider::default(),
        );
        builder.options_mut().use_hosts_file = ResolveHosts::Never;
        builder
            .build()
            .map(|resolver| Self { resolver })
            .map_err(|e| DnsPinError::ResolveFailed {
                host: at.to_string(),
                message: e.to_string(),
            })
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
        let host_port = format_host_port(host, port);
        if let PolicyDecision::Deny { reason } = policy.evaluate_host(&host_port, risk) {
            return Err(DnsPinError::ScopeDenied {
                host: host_port,
                reason,
            });
        }

        self.pin(policy, host, port, |ip| {
            if policy.is_dial_ip_allowed(ip) {
                Ok(())
            } else {
                Err(DnsPinError::ForbiddenIp {
                    host: host.to_string(),
                    ip,
                })
            }
        })
        .await
    }

    /// Resolve a destination a person's own browser asks for outside the scope, relayed
    /// untouched by the proxy. No allowlist membership is needed, but the denylist and the
    /// asset rules apply to the name and every address, and private, link-local, metadata and
    /// (without the loopback lab) loopback addresses are refused even for an operator policy.
    ///
    /// # Errors
    /// The refusal, or [`DnsPinError::ResolveFailed`] when the name does not resolve.
    pub async fn resolve_for_authorized_browsing(
        &self,
        policy: &ScopePolicy,
        asset_rules: &[AssetInterceptRule],
        host: &str,
        port: u16,
    ) -> Result<Vec<SocketAddr>, DnsPinError> {
        let host_port = format_host_port(host, port);
        let denied = |reason: String| DnsPinError::ScopeDenied {
            host: host_port.clone(),
            reason,
        };
        if policy.denies(&host_port) {
            return Err(denied(format!(
                "target '{host_port}' matches workspace denylist"
            )));
        }
        if is_denied_metadata_hostname(host) {
            return Err(denied(format!("'{host}' is a cloud metadata hostname")));
        }
        check_asset_intercept_rules(asset_rules, &host_port, None).map_err(denied)?;
        self.pin(policy, host, port, |ip| {
            if !policy.is_public_or_lab_ip(ip) {
                return Err(DnsPinError::ForbiddenIp {
                    host: host.to_string(),
                    ip,
                });
            }
            check_asset_intercept_rules(asset_rules, &host_port, Some(ip)).map_err(denied)
        })
        .await
    }

    /// Resolve an upstream proxy the workspace saved, which the traffic is routed through. Its
    /// host needs no allowlist entry, and it may be a private or loopback address: a person
    /// typed it in, and a proxy on this machine or the office network is the ordinary case.
    /// The denylist applies, and cloud metadata names and addresses, link-local, unspecified,
    /// multicast and broadcast addresses are refused. An IPv6 address that embeds an IPv4 one
    /// follows that address's rule.
    ///
    /// # Errors
    /// The refusal, or [`DnsPinError::ResolveFailed`] when the name does not resolve.
    pub async fn resolve_and_pin_proxy(
        &self,
        policy: &ScopePolicy,
        host: &str,
        port: u16,
    ) -> Result<Vec<SocketAddr>, DnsPinError> {
        let host_port = format_host_port(host, port);
        if policy.denies(&host_port) || is_denied_metadata_hostname(host.trim_matches(['[', ']'])) {
            return Err(DnsPinError::ScopeDenied {
                host: host_port,
                reason: "host is denylisted or a cloud metadata name".to_string(),
            });
        }
        self.pin(policy, host, port, |ip| {
            if is_denied_metadata_ip(ip) {
                Err(DnsPinError::ForbiddenIp {
                    host: host.to_string(),
                    ip,
                })
            } else {
                Ok(())
            }
        })
        .await
    }

    /// Resolve the proxy a client of Penta is told to send through, which is normally Penta's
    /// own loopback listener: loopback is allowed. Its host needs no allowlist entry, but the
    /// denylist applies, and private, link-local and metadata addresses are refused.
    ///
    /// # Errors
    /// As [`Self::resolve_and_pin_proxy`].
    pub async fn resolve_and_pin_client_proxy(
        &self,
        policy: &ScopePolicy,
        host: &str,
        port: u16,
    ) -> Result<Vec<SocketAddr>, DnsPinError> {
        let bare_host = host.trim_matches(['[', ']']);
        let hop = ScopePolicy::new(
            vec![bare_host.to_string()],
            policy.deny_hosts().to_vec(),
            true,
        );
        self.resolve_and_pin(&hop, host, port, ActionRisk::Passive)
            .await
    }

    /// Every address of `host`, each off the denylist and accepted by `check`; one refusal
    /// rejects the whole answer (prevents split-answer rebinding).
    async fn pin(
        &self,
        policy: &ScopePolicy,
        host: &str,
        port: u16,
        check: impl Fn(IpAddr) -> Result<(), DnsPinError>,
    ) -> Result<Vec<SocketAddr>, DnsPinError> {
        let bare_host = host.trim_matches(['[', ']']);
        let check = |ip: IpAddr| {
            if policy.denies(&format_host_port(&ip.to_string(), port)) {
                return Err(DnsPinError::ScopeDenied {
                    host: format_host_port(host, port),
                    reason: format!("address {ip} matches workspace denylist"),
                });
            }
            check(ip)
        };
        if let Ok(ip) = bare_host.parse::<IpAddr>() {
            check(ip)?;
            return Ok(vec![SocketAddr::new(ip, port)]);
        }

        let failed = |message: String| DnsPinError::ResolveFailed {
            host: host.to_string(),
            message,
        };
        let lookup = tokio::time::timeout(LOOKUP_DEADLINE, self.resolver.lookup_ip(bare_host))
            .await
            .map_err(|_| {
                failed(format!(
                    "DNS did not answer within {} seconds",
                    LOOKUP_DEADLINE.as_secs()
                ))
            })?
            .map_err(|e| failed(e.to_string()))?;

        let mut addrs = Vec::new();
        for ip in lookup.iter() {
            check(ip)?;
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
    /// Strictly requires `http` or `https` scheme before scope + dial-time IP validation.
    pub async fn validate_redirect(
        &self,
        policy: &ScopePolicy,
        location_url: &str,
        risk: ActionRisk,
    ) -> Result<Vec<SocketAddr>, DnsPinError> {
        let parsed = parse_http_redirect_url(location_url)?;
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

    /// Validate an HTTP redirect hop with explicit hop-count cap (`MAX_REDIRECT_HOPS`) and loop detection.
    pub async fn validate_redirect_hop(
        &self,
        next_url: &str,
        policy: &ScopePolicy,
        risk: ActionRisk,
        hop_count: usize,
        max_hops: usize,
        visited: &mut HashSet<String>,
    ) -> Result<Vec<SocketAddr>, DnsPinError> {
        let effective_max = max_hops.min(MAX_REDIRECT_HOPS);
        if effective_max == 0 || hop_count > effective_max {
            return Err(DnsPinError::RedirectLimitExceeded {
                hops: hop_count,
                max_hops: effective_max,
            });
        }
        let mut parsed = parse_http_redirect_url(next_url)?;
        parsed.set_fragment(None);
        let canonical = parsed.to_string();
        if !visited.insert(canonical) {
            return Err(DnsPinError::RedirectLoop {
                url: next_url.to_string(),
            });
        }
        self.validate_redirect(policy, next_url, risk).await
    }
}

fn format_host_port(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

fn parse_http_redirect_url(location_url: &str) -> Result<Url, DnsPinError> {
    let parsed = Url::parse(location_url).map_err(|e| DnsPinError::ScopeDenied {
        host: location_url.to_string(),
        reason: format!("invalid redirect URL: {e}"),
    })?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(DnsPinError::DisallowedScheme {
            url: location_url.to_string(),
            scheme: parsed.scheme().to_string(),
        });
    }
    Ok(parsed)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Against a DNS server that never answers: addresses and `localhost` are not asked of it,
    /// and another name fails after [`LOOKUP_DEADLINE`], not after every retry has run out.
    #[tokio::test(start_paused = true)]
    async fn a_silent_dns_server_holds_up_only_real_names_and_not_for_long()
    -> Result<(), Box<dyn std::error::Error>> {
        let silent = std::net::UdpSocket::bind("127.0.0.1:0")?;
        silent.set_nonblocking(true)?;
        let at = silent.local_addr()?;
        let mut server = NameServerConfig::udp(at.ip());
        for connection in &mut server.connections {
            connection.port = at.port();
        }
        let mut builder = TokioResolver::builder_with_config(
            ResolverConfig::from_parts(None, vec!["corp.test.".parse()?], vec![server]),
            TokioRuntimeProvider::default(),
        );
        builder.options_mut().use_hosts_file = ResolveHosts::Never;
        builder.options_mut().timeout = Duration::from_secs(60);
        let resolver = PinnedResolver {
            resolver: builder.build()?,
        };
        let policy = ScopePolicy::new(vec![], vec![], true).for_operator();
        let asked = || silent.recv(&mut [0; 512]).is_ok();

        for host in ["127.0.0.1", "::1", "[::1]", "localhost"] {
            resolver
                .resolve_and_pin(&policy, host, 80, ActionRisk::Passive)
                .await?;
            assert!(!asked(), "{host} was asked of DNS");
        }

        let started = tokio::time::Instant::now();
        let got = resolver
            .resolve_and_pin(&policy, "shop.example", 80, ActionRisk::Passive)
            .await;
        assert!(asked(), "the silent server was never asked");
        assert!(started.elapsed() < LOOKUP_DEADLINE + Duration::from_secs(1));
        assert_eq!(
            got.map_err(|e| e.to_string()),
            Err(
                "DNS resolution failed for 'shop.example': DNS did not answer within 10 seconds"
                    .to_string()
            )
        );
        Ok(())
    }

    #[test]
    fn format_host_port_brackets_bare_ipv6_literals() {
        assert_eq!(format_host_port("::1", 8080), "[::1]:8080");
        assert_eq!(format_host_port("[::1]", 8080), "[::1]:8080");
        assert_eq!(format_host_port("127.0.0.1", 8080), "127.0.0.1:8080");
        assert_eq!(format_host_port("example.com", 443), "example.com:443");
    }

    #[tokio::test]
    async fn localhost_pins_ipv4_first() -> Result<(), Box<dyn std::error::Error>> {
        let policy = ScopePolicy::new(vec!["localhost".to_string()], vec![], true);
        let pinned = PinnedResolver::from_system()?
            .resolve_and_pin(&policy, "localhost", 8080, ActionRisk::Passive)
            .await?;
        // Several clients dial the first address alone, and a local service may listen on
        // IPv4 only.
        assert_eq!(pinned.first(), Some(&"127.0.0.1:8080".parse()?));
        Ok(())
    }

    #[tokio::test]
    async fn validate_redirect_hop_blocks_loops_excess_hops_and_bad_schemes()
    -> Result<(), Box<dyn std::error::Error>> {
        let resolver = PinnedResolver::from_system()?;
        let policy = ScopePolicy::new(
            vec!["127.0.0.1".to_string(), "::1".to_string()],
            vec![],
            true,
        );

        // Bare IPv6 literal resolution works cleanly when bracketed
        let v6_addrs = resolver
            .resolve_and_pin(&policy, "::1", 8080, ActionRisk::Passive)
            .await?;
        assert_eq!(v6_addrs.len(), 1);

        // Scheme allowlist enforced
        assert!(matches!(
            resolver
                .validate_redirect(&policy, "gopher://127.0.0.1:70/_", ActionRisk::Passive)
                .await,
            Err(DnsPinError::DisallowedScheme { .. })
        ));

        // Loop detection
        let mut visited = HashSet::new();
        assert!(
            resolver
                .validate_redirect_hop(
                    "http://127.0.0.1:8080/step1",
                    &policy,
                    ActionRisk::Passive,
                    1,
                    5,
                    &mut visited
                )
                .await
                .is_ok()
        );
        assert!(matches!(
            resolver
                .validate_redirect_hop(
                    "http://127.0.0.1:8080/step1#frag",
                    &policy,
                    ActionRisk::Passive,
                    2,
                    5,
                    &mut visited
                )
                .await,
            Err(DnsPinError::RedirectLoop { .. })
        ));

        // Hop cap enforced even if caller requests > MAX_REDIRECT_HOPS
        assert!(matches!(
            resolver
                .validate_redirect_hop(
                    "http://127.0.0.1:8080/step11",
                    &policy,
                    ActionRisk::Passive,
                    MAX_REDIRECT_HOPS + 1,
                    99,
                    &mut visited
                )
                .await,
            Err(DnsPinError::RedirectLimitExceeded { .. })
        ));
        Ok(())
    }
}

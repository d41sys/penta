//! Dial-time DNS resolution & IP pinning via `hickory-resolver` to block DNS rebinding & SSRF.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::Mutex;

use hickory_resolver::TokioResolver;
use thiserror::Error;
use url::Url;

use crate::scope::{ActionRisk, PolicyDecision, ScopePolicy};

/// Hard upper bound on HTTP redirect hops enforced by `validate_redirect_hop`.
pub const MAX_REDIRECT_HOPS: usize = 10;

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
    #[error("DNS answer for '{host}' changed address class during the job: {detail}")]
    Rebound { host: String, detail: String },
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
        let host_port = format_host_port(host, port);
        if let PolicyDecision::Deny { reason } = policy.evaluate_host(&host_port, risk) {
            return Err(DnsPinError::ScopeDenied {
                host: host_port,
                reason,
            });
        }

        let bare_host = host.trim_matches(['[', ']']);
        if let Ok(ip) = bare_host.parse::<IpAddr>() {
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
                .lookup_ip(bare_host)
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

    /// [`Self::resolve_and_pin`], then hold the answer to what this job saw first for `host`
    /// (see [`JobPins`]). A name allowed only through a `*.` rule must resolve to public
    /// addresses.
    pub async fn resolve_and_pin_for_job(
        &self,
        pins: &JobPins,
        policy: &ScopePolicy,
        host: &str,
        port: u16,
        risk: ActionRisk,
    ) -> Result<Vec<SocketAddr>, DnsPinError> {
        let addrs = self.resolve_and_pin(policy, host, port, risk).await?;
        let ips: Vec<IpAddr> = addrs.iter().map(SocketAddr::ip).collect();
        pins.check(host, &ips, policy.matched_only_by_wildcard(host))?;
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

/// What one job saw when it first resolved a name.
#[derive(Debug)]
struct PinEntry {
    internal_class: bool,
    addrs: BTreeSet<IpAddr>,
}

/// Private, loopback, link-local or unspecified: an address inside the host or its network.
fn is_internal_class(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback() || v4.is_private() || v4.is_link_local() || v4.is_unspecified()
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || (v6.segments()[0] & 0xfe00) == 0xfc00
                || (v6.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

/// The DNS answers a job has seen, per name. The first answer fixes whether the name is
/// public or internal; a later answer that changes that class (a public name turning private
/// is the rebinding attack) is refused, as is any internal address for a wildcard-allowed
/// name. Addresses within the same class may rotate (CDNs do) and are added to the pin.
#[derive(Debug, Default)]
pub struct JobPins {
    by_name: Mutex<HashMap<String, PinEntry>>,
}

impl JobPins {
    /// Check `ips`, the answer for `host`, against the pin, and record it.
    pub fn check(&self, host: &str, ips: &[IpAddr], public_only: bool) -> Result<(), DnsPinError> {
        let rebound = |detail: &str| DnsPinError::Rebound {
            host: host.to_string(),
            detail: detail.to_string(),
        };
        let any_internal = ips.iter().any(|ip| is_internal_class(*ip));
        let all_internal = !ips.is_empty() && ips.iter().all(|ip| is_internal_class(*ip));
        if public_only && any_internal {
            return Err(rebound(
                "a name allowed by a wildcard rule resolved to an internal address",
            ));
        }
        if any_internal && !all_internal {
            return Err(rebound("the answer mixes public and internal addresses"));
        }
        let mut by_name = self
            .by_name
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let key = host.trim_matches(['[', ']']).to_ascii_lowercase();
        match by_name.get_mut(&key) {
            None => {
                by_name.insert(
                    key,
                    PinEntry {
                        internal_class: all_internal,
                        addrs: ips.iter().copied().collect(),
                    },
                );
            }
            Some(entry) if entry.internal_class != all_internal => {
                return Err(rebound(if all_internal {
                    "a public name now resolves to an internal address"
                } else {
                    "an internal name now resolves to a public address"
                }));
            }
            Some(entry) => entry.addrs.extend(ips.iter().copied()),
        }
        Ok(())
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
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().expect("ip literal")
    }

    #[test]
    fn job_pins_refuse_a_public_name_turning_internal() {
        let pins = JobPins::default();
        assert!(
            pins.check("api.example", &[ip("93.184.216.34")], false)
                .is_ok()
        );
        for bad in ["127.0.0.1", "10.0.0.7", "169.254.169.254", "::1", "fd00::1"] {
            assert!(
                matches!(
                    pins.check("API.example", &[ip(bad)], false),
                    Err(DnsPinError::Rebound { .. })
                ),
                "{bad}"
            );
        }
        assert!(matches!(
            pins.check("api.example", &[ip("93.184.216.34"), ip("10.0.0.7")], false),
            Err(DnsPinError::Rebound { .. })
        ));
    }

    #[test]
    fn job_pins_allow_rotation_within_a_class_and_keep_names_apart() {
        let pins = JobPins::default();
        assert!(
            pins.check("cdn.example", &[ip("93.184.216.34")], false)
                .is_ok()
        );
        assert!(
            pins.check("cdn.example", &[ip("93.184.216.99")], false)
                .is_ok()
        );
        // A lab name that is internal from the start stays internal.
        assert!(pins.check("lab.example", &[ip("127.0.0.1")], false).is_ok());
        assert!(pins.check("lab.example", &[ip("127.0.0.1")], false).is_ok());
        assert!(matches!(
            pins.check("lab.example", &[ip("93.184.216.34")], false),
            Err(DnsPinError::Rebound { .. })
        ));
    }

    #[test]
    fn wildcard_allowed_names_must_be_public() {
        let pins = JobPins::default();
        assert!(matches!(
            pins.check("x.corp.example", &[ip("127.0.0.1")], true),
            Err(DnsPinError::Rebound { .. })
        ));
        assert!(
            pins.check("x.corp.example", &[ip("93.184.216.34")], true)
                .is_ok()
        );
    }

    #[test]
    fn format_host_port_brackets_bare_ipv6_literals() {
        assert_eq!(format_host_port("::1", 8080), "[::1]:8080");
        assert_eq!(format_host_port("[::1]", 8080), "[::1]:8080");
        assert_eq!(format_host_port("127.0.0.1", 8080), "127.0.0.1:8080");
        assert_eq!(format_host_port("example.com", 443), "example.com:443");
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

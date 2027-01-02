//! Fail-closed remote host policy gate for SSH/remote host profiles and tunnels.
//!
//! Enforces strict input hygiene (no OpenSSH option/flag injection, no control characters,
//! no alternate IPv4 encodings, canonical IPv6 parsing, valid port), unconditional cloud
//! metadata IP and hostname denial, full jump-host scope/metadata evaluation, and
//! `ScopePolicy` enforcement (including denylist, exclude rules, and `passive_only_lock`).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::scope::{ActionRisk, PolicyDecision, ScopePolicy};

/// Maximum RFC 1035 hostname length.
pub const MAX_HOSTNAME_LEN: usize = 253;
/// Maximum username length accepted for remote host profiles.
pub const MAX_USERNAME_LEN: usize = 64;

/// Structured rejection reason when a remote host configuration fails policy checks.
#[derive(Debug, Error, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum HostPolicyError {
    #[error("hostname cannot be empty")]
    EmptyHostname,
    #[error("hostname exceeds {MAX_HOSTNAME_LEN} characters")]
    HostnameTooLong,
    #[error("hostname `{0}` starts with `-` (option injection blocked)")]
    OptionInjection(String),
    #[error("hostname `{0}` contains forbidden characters or non-canonical IP syntax")]
    InvalidHostnameChars(String),
    #[error("port must be between 1 and 65535")]
    InvalidPort,
    #[error("username `{0}` is invalid or contains forbidden characters")]
    InvalidUsername(String),
    #[error("jump host `{0}` is invalid")]
    InvalidJumpHost(String),
    #[error("metadata or link-local endpoint `{0}` is unconditionally denied")]
    MetadataDenied(String),
    #[error("remote host `{host}` denied by scope policy: {reason}")]
    ScopeDenied { host: String, reason: String },
}

/// Decision returned alongside canonicalized host fields by [`evaluate_remote_host`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum HostPolicyDecision {
    Allow,
    RequireApproval { reason: String },
}

/// Canonicalized, policy-evaluated remote host parameters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidatedRemoteHost {
    pub decision: HostPolicyDecision,
    pub hostname: String,
    pub port: u16,
    pub username: String,
    pub jump_host: Option<String>,
}

fn contains_control_or_newline(raw: &str) -> bool {
    raw.chars().any(char::is_control)
}

/// Returns `true` if a hostname label looks like a decimal, octal, or hex numeric IP component.
fn is_numeric_ip_label(label: &str) -> bool {
    if label.is_empty() {
        return false;
    }
    if let Some(hex) = label
        .strip_prefix("0x")
        .or_else(|| label.strip_prefix("0X"))
    {
        return !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit());
    }
    label.bytes().all(|b| b.is_ascii_digit())
}

/// Validate hostname syntax strictly:
/// - Rejects control chars before trimming.
/// - Accepts canonical IPv4, canonical IPv6, or `[IPv6]` (never `[IPv4]`), returning canonical `ip.to_string()`.
/// - Rejects alternate non-canonical IPv4 encodings (decimal integer, octal, hex, 2/3-part shorthand).
/// - Rejects leading `-` (OpenSSH flag injection), whitespace, and URI/shell metacharacters.
pub fn validate_hostname(raw: &str) -> Result<String, HostPolicyError> {
    if contains_control_or_newline(raw) {
        return Err(HostPolicyError::InvalidHostnameChars(raw.to_string()));
    }
    let host = raw.trim();
    if host.is_empty() {
        return Err(HostPolicyError::EmptyHostname);
    }
    if host.len() > MAX_HOSTNAME_LEN {
        return Err(HostPolicyError::HostnameTooLong);
    }
    if host.starts_with('-') {
        return Err(HostPolicyError::OptionInjection(host.to_string()));
    }
    if let Some(inner) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        return inner
            .parse::<Ipv6Addr>()
            .map(|v6| v6.to_string())
            .map_err(|_| HostPolicyError::InvalidHostnameChars(host.to_string()));
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(ip.to_string());
    }
    if !host
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
        || host.starts_with('.')
        || host.ends_with('.')
        || host.contains("..")
    {
        return Err(HostPolicyError::InvalidHostnameChars(host.to_string()));
    }
    // Reject non-canonical IPv4 encodings (e.g., `2852039166`, `0251.0376.0251.0376`, `0xa9fea9fe`, `169.254.43518`).
    let labels: Vec<&str> = host.split('.').collect();
    if labels.iter().all(|l| is_numeric_ip_label(l)) {
        return Err(HostPolicyError::InvalidHostnameChars(host.to_string()));
    }
    // RFC 1123/3696: multi-label DNS TLD must not be all-numeric or hex-prefixed.
    if let Some(tld) = labels.last()
        && is_numeric_ip_label(tld)
    {
        return Err(HostPolicyError::InvalidHostnameChars(host.to_string()));
    }
    Ok(host.to_ascii_lowercase())
}

/// Validate an optional SSH username against control chars, flag injection, and shell metacharacters.
pub fn validate_username(raw: &str) -> Result<String, HostPolicyError> {
    if contains_control_or_newline(raw) {
        return Err(HostPolicyError::InvalidUsername(raw.to_string()));
    }
    let user = raw.trim();
    if user.is_empty() {
        return Ok(String::new());
    }
    if user.len() > MAX_USERNAME_LEN
        || user.starts_with('-')
        || !user
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        return Err(HostPolicyError::InvalidUsername(user.to_string()));
    }
    Ok(user.to_string())
}

/// Returns `true` if `host` matches an unconditionally denied cloud metadata hostname.
pub fn is_denied_metadata_hostname(host: &str) -> bool {
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    matches!(
        h.as_str(),
        "metadata"
            | "metadata.google.internal"
            | "metadata.goog"
            | "instance-data"
            | "instance-data.ec2.internal"
            | "metadata.azure.internal"
            | "metadata.azure.com"
            | "metadata.packet.net"
            | "metadata.platformequinix.com"
            | "metadata.tencentyun.com"
            | "metadata.aliyun.com"
    ) || h.ends_with(".metadata.google.internal")
        || h.ends_with(".metadata.goog")
        || h.ends_with(".instance-data.ec2.internal")
}

/// Returns `true` if `ip` is a cloud metadata, link-local, unspecified, multicast, or
/// IPv4-embedding SSRF bypass address that must never be dialed.
pub fn is_denied_metadata_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_denied_metadata_v4(v4),
        IpAddr::V6(v6) => {
            if v6.is_unspecified() || v6.is_multicast() {
                return true;
            }
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_denied_metadata_v4(mapped);
            }
            let segs = v6.segments();
            // Link-local fe80::/10 and deprecated site-local fec0::/10
            if (segs[0] & 0xffc0) == 0xfe80 || (segs[0] & 0xffc0) == 0xfec0 {
                return true;
            }
            // AWS EC2 metadata/internal ULA block fd00:ec2::/32
            if segs[0] == 0xfd00 && segs[1] == 0x0ec2 {
                return true;
            }
            // Google Cloud metadata fd20:ce::254
            if segs == [0xfd20, 0x00ce, 0, 0, 0, 0, 0, 0x0254] {
                return true;
            }
            // Oracle Cloud metadata fd00:c1::a9fe:a9fe
            if segs == [0xfd00, 0x00c1, 0, 0, 0, 0, 0xa9fe, 0xa9fe] {
                return true;
            }
            // NAT64 local-use 64:ff9b:1::/48 and Teredo 2001:0000::/32
            if (segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2] == 0x0001)
                || (segs[0] == 0x2001 && segs[1] == 0x0000)
            {
                return true;
            }
            // Deprecated IPv4-compatible ::/96 (excluding ::1 loopback)
            if segs[0..6] == [0, 0, 0, 0, 0, 0] && !v6.is_loopback() {
                let embedded = Ipv4Addr::new(
                    (segs[6] >> 8) as u8,
                    (segs[6] & 0xff) as u8,
                    (segs[7] >> 8) as u8,
                    (segs[7] & 0xff) as u8,
                );
                return is_denied_metadata_v4(embedded);
            }
            // IPv4-translated SIIT ::ffff:0:0:0/96
            if segs[0..6] == [0, 0, 0, 0, 0xffff, 0] {
                let embedded = Ipv4Addr::new(
                    (segs[6] >> 8) as u8,
                    (segs[6] & 0xff) as u8,
                    (segs[7] >> 8) as u8,
                    (segs[7] & 0xff) as u8,
                );
                return is_denied_metadata_v4(embedded);
            }
            // NAT64 well-known 64:ff9b::/96
            if segs[0..6] == [0x0064, 0xff9b, 0, 0, 0, 0] {
                let embedded = Ipv4Addr::new(
                    (segs[6] >> 8) as u8,
                    (segs[6] & 0xff) as u8,
                    (segs[7] >> 8) as u8,
                    (segs[7] & 0xff) as u8,
                );
                return is_denied_metadata_v4(embedded);
            }
            // 6to4 2002::/16 embeds IPv4 in segs[1..3]
            if segs[0] == 0x2002 {
                let embedded = Ipv4Addr::new(
                    (segs[1] >> 8) as u8,
                    (segs[1] & 0xff) as u8,
                    (segs[2] >> 8) as u8,
                    (segs[2] & 0xff) as u8,
                );
                return is_denied_metadata_v4(embedded);
            }
            false
        }
    }
}

fn is_denied_metadata_v4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    // Link-local & AWS/GCP/Azure IMDS 169.254.0.0/16
    (o[0] == 169 && o[1] == 254)
        // Alibaba Cloud metadata 100.100.100.200
        || o == [100, 100, 100, 200]
        // IETF protocol assignments / Oracle secondary metadata 192.0.0.0/24
        || (o[0] == 192 && o[1] == 0 && o[2] == 0)
        // Unspecified 0.0.0.0/8, multicast, broadcast, reserved >= 240.0.0.0
        || o[0] == 0
        || v4.is_multicast()
        || v4.is_broadcast()
        || o[0] >= 240
}

fn is_private_or_loopback(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_private(),
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || ((v6.segments()[0] & 0xfe00) == 0xfc00
                    && !(v6.segments()[0] == 0xfd00 && v6.segments()[1] == 0x0ec2))
                || v6
                    .to_ipv4_mapped()
                    .is_some_and(|v4| v4.is_loopback() || v4.is_private())
        }
    }
}

fn parse_strict_port(raw: &str) -> Result<u16, HostPolicyError> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(HostPolicyError::InvalidPort);
    }
    match raw.parse::<u16>() {
        Ok(p) if p > 0 => Ok(p),
        _ => Err(HostPolicyError::InvalidPort),
    }
}

fn format_host_port(clean_host: &str, port: u16) -> String {
    if clean_host.contains(':') {
        format!("[{clean_host}]:{port}")
    } else {
        format!("{clean_host}:{port}")
    }
}

/// Strictly parse and canonicalize a single jump-host specification (`[user@]host[:port]`).
fn parse_jump_host(raw: &str) -> Result<(Option<String>, String, u16), HostPolicyError> {
    if raw.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(HostPolicyError::InvalidJumpHost(raw.to_string()));
    }
    if raw.contains(',') {
        return Err(HostPolicyError::InvalidJumpHost(raw.to_string()));
    }
    let (user, host_port) = match raw.split_once('@') {
        Some((u, rest)) => {
            if u.is_empty() || rest.is_empty() || rest.contains('@') {
                return Err(HostPolicyError::InvalidJumpHost(raw.to_string()));
            }
            let clean_u = validate_username(u)
                .map_err(|_| HostPolicyError::InvalidJumpHost(raw.to_string()))?;
            (Some(clean_u), rest)
        }
        None => (None, raw),
    };

    let (clean_host, port) = if let Some(after_open) = host_port.strip_prefix('[') {
        let Some((v6_str, tail)) = after_open.split_once(']') else {
            return Err(HostPolicyError::InvalidJumpHost(raw.to_string()));
        };
        let v6 = v6_str
            .parse::<Ipv6Addr>()
            .map_err(|_| HostPolicyError::InvalidJumpHost(raw.to_string()))?;
        let port = if tail.is_empty() {
            22
        } else if let Some(p_str) = tail.strip_prefix(':') {
            parse_strict_port(p_str)
                .map_err(|_| HostPolicyError::InvalidJumpHost(raw.to_string()))?
        } else {
            return Err(HostPolicyError::InvalidJumpHost(raw.to_string()));
        };
        (v6.to_string(), port)
    } else if let Ok(v6) = host_port.parse::<Ipv6Addr>() {
        (v6.to_string(), 22)
    } else {
        let colon_count = host_port.bytes().filter(|b| *b == b':').count();
        match colon_count {
            0 => {
                let h = validate_hostname(host_port)
                    .map_err(|_| HostPolicyError::InvalidJumpHost(raw.to_string()))?;
                (h, 22)
            }
            1 => {
                let Some((h_str, p_str)) = host_port.split_once(':') else {
                    return Err(HostPolicyError::InvalidJumpHost(raw.to_string()));
                };
                let h = validate_hostname(h_str)
                    .map_err(|_| HostPolicyError::InvalidJumpHost(raw.to_string()))?;
                let p = parse_strict_port(p_str)
                    .map_err(|_| HostPolicyError::InvalidJumpHost(raw.to_string()))?;
                (h, p)
            }
            _ => return Err(HostPolicyError::InvalidJumpHost(raw.to_string())),
        }
    };

    Ok((user, clean_host, port))
}

fn evaluate_single_endpoint(
    scope: &ScopePolicy,
    clean_host: &str,
    port: u16,
    allow_private_lab: bool,
) -> Result<HostPolicyDecision, HostPolicyError> {
    if is_denied_metadata_hostname(clean_host) {
        return Err(HostPolicyError::MetadataDenied(clean_host.to_string()));
    }
    if let Ok(ip) = clean_host.parse::<IpAddr>()
        && is_denied_metadata_ip(ip)
    {
        return Err(HostPolicyError::MetadataDenied(clean_host.to_string()));
    }

    // Always honor explicit denylist, exclude rules, and passive_only_lock — never short-circuit past them.
    let authority = format_host_port(clean_host, port);
    let port_decision = scope.evaluate_host(&authority, ActionRisk::Active);
    let bare_decision = scope.evaluate_host(clean_host, ActionRisk::Active);

    // A private lab address is let through below without being in scope; one that is in scope
    // is held to the signed scope's dates.
    if (scope.in_scope(&authority) || scope.in_scope(clean_host))
        && let Some(reason) = scope.signed_refusal()
    {
        return Err(HostPolicyError::ScopeDenied {
            host: authority,
            reason,
        });
    }

    let is_explicit_deny = |d: &PolicyDecision| match d {
        PolicyDecision::Deny { reason } => {
            let lower = reason.to_ascii_lowercase();
            lower.contains("deny")
                || lower.contains("exclude")
                || lower.contains("passive")
                || lower.contains("blocked")
                || lower.contains("forbidden")
        }
        _ => false,
    };

    if is_explicit_deny(&port_decision)
        && let PolicyDecision::Deny { reason } = port_decision
    {
        return Err(HostPolicyError::ScopeDenied {
            host: authority,
            reason,
        });
    }
    if is_explicit_deny(&bare_decision)
        && let PolicyDecision::Deny { reason } = bare_decision
    {
        return Err(HostPolicyError::ScopeDenied {
            host: clean_host.to_string(),
            reason,
        });
    }

    // If explicitly permitted by scope (port-qualified or bare), respect Allow or RequireApproval.
    match (&port_decision, &bare_decision) {
        (PolicyDecision::Allow, _) | (_, PolicyDecision::Allow) => {
            return Ok(HostPolicyDecision::Allow);
        }
        (PolicyDecision::RequireApproval { reason }, _)
        | (_, PolicyDecision::RequireApproval { reason }) => {
            return Ok(HostPolicyDecision::RequireApproval {
                reason: reason.clone(),
            });
        }
        _ => {}
    }

    // Private lab convenience only satisfies missing allowlist membership (never overrides deny/passive lock).
    if allow_private_lab {
        let is_lab_ip = clean_host
            .parse::<IpAddr>()
            .is_ok_and(is_private_or_loopback);
        let is_lab_name = clean_host == "localhost"
            || clean_host.ends_with(".local")
            || clean_host.ends_with(".lab");
        if is_lab_ip || is_lab_name {
            return Ok(HostPolicyDecision::Allow);
        }
    }

    match bare_decision {
        PolicyDecision::Deny { reason } => Err(HostPolicyError::ScopeDenied {
            host: clean_host.to_string(),
            reason,
        }),
        PolicyDecision::RequireApproval { reason } => {
            Ok(HostPolicyDecision::RequireApproval { reason })
        }
        PolicyDecision::Allow => Ok(HostPolicyDecision::Allow),
    }
}

/// Evaluate whether a remote host profile (and optional jump host) may be added or connected
/// under `scope`, returning canonicalized fields alongside the policy decision.
pub fn evaluate_remote_host(
    scope: &ScopePolicy,
    hostname: &str,
    port: u16,
    username: &str,
    jump_host: Option<&str>,
    allow_private_lab: bool,
) -> Result<ValidatedRemoteHost, HostPolicyError> {
    if port == 0 {
        return Err(HostPolicyError::InvalidPort);
    }
    let clean_host = validate_hostname(hostname)?;
    let clean_user = validate_username(username)?;
    let mut decision = evaluate_single_endpoint(scope, &clean_host, port, allow_private_lab)?;

    let clean_jump = if let Some(jump_raw) = jump_host.filter(|s| !s.is_empty()) {
        let (j_user, j_host, j_port) = parse_jump_host(jump_raw)?;
        let j_decision = evaluate_single_endpoint(scope, &j_host, j_port, allow_private_lab)?;
        if matches!(j_decision, HostPolicyDecision::RequireApproval { .. }) {
            decision = j_decision;
        }
        let host_part = if j_port == 22 && !j_host.contains(':') {
            j_host
        } else {
            format_host_port(&j_host, j_port)
        };
        let formatted = match j_user {
            Some(u) => format!("{u}@{host_part}"),
            None => host_part,
        };
        Some(formatted)
    } else {
        None
    };

    Ok(ValidatedRemoteHost {
        decision,
        hostname: clean_host,
        port,
        username: clean_user,
        jump_host: clean_jump,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_option_injection_control_chars_and_alt_ipv4() {
        let scope = ScopePolicy::new(vec!["*.lab.test".to_string()], vec![], true);
        assert!(matches!(
            evaluate_remote_host(&scope, "-oProxyCommand=id", 22, "root", None, true),
            Err(HostPolicyError::OptionInjection(_))
        ));
        assert!(matches!(
            evaluate_remote_host(&scope, "box.lab.test", 0, "root", None, true),
            Err(HostPolicyError::InvalidPort)
        ));
        assert!(matches!(
            evaluate_remote_host(&scope, "box.lab.test", 22, "-evil", None, true),
            Err(HostPolicyError::InvalidUsername(_))
        ));
        // Alternate IPv4 encodings must be rejected.
        for alt in [
            "2852039166",
            "0251.0376.0251.0376",
            "0xa9fea9fe",
            "169.254.43518",
            "[10.0.0.1]",
            "box.lab.test\n",
        ] {
            assert!(
                validate_hostname(alt).is_err(),
                "expected `{alt}` to be rejected"
            );
        }
        // Jump host whitespace/newline/empty-user/plus-port injection must fail.
        for bad_jump in [
            "-oBad=1",
            "user\r\n@bastion.local",
            "@bastion.local",
            "bastion.local:+22",
            "a.local,b.local",
        ] {
            assert!(
                evaluate_remote_host(&scope, "box.lab.test", 22, "ops", Some(bad_jump), true)
                    .is_err(),
                "expected jump `{bad_jump}` to be rejected"
            );
        }
    }

    #[test]
    fn unconditionally_denies_cloud_metadata_ips_and_hostnames() {
        let scope = ScopePolicy::new(vec!["*".to_string()], vec![], true);
        for endpoint in [
            "169.254.169.254",
            "::ffff:169.254.169.254",
            "::a9fe:a9fe",
            "2002:a9fe:a9fe::1",
            "64:ff9b::169.254.169.254",
            "64:ff9b:1::1",
            "2001:0::1",
            "fd00:ec2::254",
            "fd00:ec2::1",
            "192.0.0.192",
            "metadata.google.internal",
            "instance-data.ec2.internal",
            "metadata.goog",
        ] {
            assert!(
                matches!(
                    evaluate_remote_host(&scope, endpoint, 22, "ops", None, true),
                    Err(HostPolicyError::MetadataDenied(_))
                ),
                "expected metadata endpoint `{endpoint}` to be denied"
            );
        }
    }

    #[test]
    fn enforces_scope_denylist_jump_scope_and_lab_boundaries() {
        // Explicit denylist cannot be bypassed by allow_private_lab.
        let denied = ScopePolicy::new(
            vec!["10.0.0.0/8".to_string()],
            vec!["10.0.0.5".to_string()],
            true,
        );
        assert!(matches!(
            evaluate_remote_host(&denied, "10.0.0.5", 22, "ops", None, true),
            Err(HostPolicyError::ScopeDenied { .. })
        ));

        // Jump host is also scope-checked (cannot pivot through out-of-scope attacker.com).
        let empty = ScopePolicy::default();
        assert!(matches!(
            evaluate_remote_host(&empty, "10.0.0.5", 22, "ops", Some("attacker.com"), true),
            Err(HostPolicyError::ScopeDenied { .. })
        ));
        assert!(matches!(
            evaluate_remote_host(&empty, "foo.internal", 22, "ops", None, true),
            Err(HostPolicyError::ScopeDenied { .. })
        ));

        // Valid lab host with valid lab jump host succeeds with canonicalized output.
        let ok = evaluate_remote_host(
            &empty,
            "10.0.0.5",
            22,
            "ops",
            Some("admin@[fd00::1]:2222"),
            true,
        );
        assert!(ok.is_ok());
        if let Ok(v) = ok {
            assert_eq!(v.decision, HostPolicyDecision::Allow);
            assert_eq!(v.jump_host.as_deref(), Some("admin@[fd00::1]:2222"));
        }
    }
}

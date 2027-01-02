//! Deterministic pending-call risk scorer (0-100), asset-level interception rules
//! (`domain_suffix`, `ip`, `cidr`, `host`), and per-host stateful mutation lease guard
//! inspired by ARTEX (`intercept/risk.go`, `db/asset_intercept.go`, `intercept/stateful_guard.go`).

use std::collections::HashMap;
use std::fs::{File, TryLockError};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::scope::{PolicyDecision, unembed_ipv4};
use crate::shared::SharedDir;
use crate::shell_ast::{evaluate_shell_command, parse_shell_commands};

/// Scores from which a command is `medium`, `high` and `critical` risk. From [`HIGH_RISK_SCORE`]
/// the operator is asked, whatever a saved rule or grant says.
const MEDIUM_RISK_SCORE: u8 = 25;
const HIGH_RISK_SCORE: u8 = 55;
const CRITICAL_RISK_SCORE: u8 = 80;

/// What the risk of `command` alone calls for: a saved `Allow` never weighs less than this.
#[must_use]
pub fn command_risk_decision(command: &str) -> PolicyDecision {
    let risk = score_command_risk(command);
    let reason = || {
        format!(
            "{} risk ({}/100): {}",
            risk.tier,
            risk.score,
            risk.reasons.join("; ")
        )
    };
    match risk.recommended_decision.as_str() {
        "allow" => PolicyDecision::Allow,
        "deny" => PolicyDecision::Deny { reason: reason() },
        _ => PolicyDecision::RequireApproval { reason: reason() },
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RiskAssessment {
    pub score: u8,
    pub tier: String,
    pub reasons: Vec<String>,
    pub recommended_decision: String,
}

/// Compute a deterministic 0-100 risk score and human-readable reasons for any shell command.
#[must_use]
pub fn score_command_risk(command: &str) -> RiskAssessment {
    let mut score: u16 = 5;
    let mut reasons = Vec::new();
    let lower = command.to_ascii_lowercase();

    let ast_decision = evaluate_shell_command(command);
    match &ast_decision {
        PolicyDecision::Deny { reason } => {
            score = score.saturating_add(85);
            reasons.push(format!("Blocked by shell AST policy: {reason}"));
        }
        PolicyDecision::RequireApproval { reason } => {
            score = score.saturating_add(50);
            reasons.push(format!("Requires approval: {reason}"));
        }
        PolicyDecision::Allow => {}
    }

    if let Ok(cmds) = parse_shell_commands(command) {
        if cmds.len() > 1 {
            score = score.saturating_add(12);
            reasons.push(format!(
                "Compound command pipeline ({} segments)",
                cmds.len()
            ));
        }
        for c in &cmds {
            let bin = command_basename(&c.program);
            if is_dynamic_interpreter(&bin) {
                score = score.saturating_add(25);
                reasons.push(format!("Dynamic script interpreter invoked: {bin}"));
            }
            if is_privileged_utility(&bin) {
                score = score.saturating_add(30);
                reasons.push(format!("Privileged/system utility invoked: {bin}"));
            }
        }
    }

    if lower.contains("curl ") || lower.contains("wget ") {
        if lower.contains("-x post")
            || lower.contains("-x put")
            || lower.contains("-x delete")
            || lower.contains("--data")
            || lower.contains(" -d ")
        {
            score = score.saturating_add(20);
            reasons.push("State-changing HTTP write request".to_string());
        } else {
            score = score.saturating_add(5);
            reasons.push("Read-only network probe".to_string());
        }
    }

    if lower.contains("/etc/") || lower.contains(".ssh/") || lower.contains("id_rsa") {
        score = score.saturating_add(35);
        reasons.push("References sensitive host system/credential path".to_string());
    }

    let final_score = u8::try_from(score.min(100)).unwrap_or(100);
    let tier = if final_score >= CRITICAL_RISK_SCORE {
        "critical"
    } else if final_score >= HIGH_RISK_SCORE {
        "high"
    } else if final_score >= MEDIUM_RISK_SCORE {
        "medium"
    } else {
        "low"
    }
    .to_string();

    let recommended_decision = match ast_decision {
        PolicyDecision::Deny { .. } => "deny",
        PolicyDecision::RequireApproval { .. } => "ask",
        PolicyDecision::Allow if final_score >= HIGH_RISK_SCORE => "ask",
        PolicyDecision::Allow => "allow",
    }
    .to_string();

    if reasons.is_empty() {
        reasons.push("Passive low-impact command".to_string());
    }

    RiskAssessment {
        score: final_score,
        tier,
        reasons,
        recommended_decision,
    }
}

fn command_basename(program: &str) -> String {
    let base = program
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(program)
        .trim()
        .to_ascii_lowercase();
    base.strip_suffix(".exe").unwrap_or(&base).to_string()
}

fn is_dynamic_interpreter(bin: &str) -> bool {
    if matches!(
        bin,
        "bash"
            | "sh"
            | "zsh"
            | "dash"
            | "fish"
            | "pwsh"
            | "powershell"
            | "python"
            | "python3"
            | "perl"
            | "ruby"
            | "node"
            | "php"
            | "lua"
            | "eval"
            | "awk"
            | "gawk"
            | "mawk"
    ) {
        return true;
    }
    ["python", "ruby", "perl", "php", "lua"]
        .iter()
        .any(|family| {
            bin.strip_prefix(family)
                .is_some_and(|rest| !rest.is_empty() && rest.as_bytes()[0].is_ascii_digit())
        })
}

fn is_privileged_utility(bin: &str) -> bool {
    matches!(
        bin,
        "sudo" | "su" | "doas" | "chmod" | "chown" | "systemctl" | "docker" | "podman" | "kubectl"
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AssetMatchKind {
    Host,
    DomainSuffix,
    Ip,
    Cidr,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AssetInterceptAction {
    Allow,
    Ask,
    Block,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetInterceptRule {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub match_kind: AssetMatchKind,
    pub pattern: String,
    pub action: AssetInterceptAction,
}

impl AssetInterceptRule {
    /// A rule from its saved words: kind `host`, `domain_suffix`, `ip` or `cidr`, action
    /// `allow`, `ask` or `block`.
    ///
    /// # Errors
    /// A kind or action that is not one of those, or a pattern that can never match its kind.
    pub fn parse(
        id: &str,
        name: &str,
        enabled: bool,
        kind: &str,
        pattern: &str,
        action: &str,
    ) -> Result<Self, String> {
        let match_kind = match kind {
            "host" => AssetMatchKind::Host,
            "domain_suffix" => AssetMatchKind::DomainSuffix,
            "ip" => AssetMatchKind::Ip,
            "cidr" => AssetMatchKind::Cidr,
            other => return Err(format!("unknown rule kind '{other}'")),
        };
        let action = match action {
            "allow" => AssetInterceptAction::Allow,
            "ask" => AssetInterceptAction::Ask,
            "block" => AssetInterceptAction::Block,
            other => return Err(format!("unknown rule action '{other}'")),
        };
        let pattern = pattern.trim();
        let address = |text: &str| text.trim_matches(['[', ']']).parse::<IpAddr>().ok();
        let matched = match match_kind {
            // A URL or a wildcard would be saved, shown as on, and match nothing.
            AssetMatchKind::Host => host_pattern(pattern),
            AssetMatchKind::DomainSuffix => host_name(pattern),
            AssetMatchKind::Ip => address(pattern).map(|_| pattern.to_string()),
            AssetMatchKind::Cidr => cidr(pattern),
        };
        let Some(matched) = matched.filter(|_| !pattern.contains(char::is_whitespace)) else {
            return Err(format!(
                "'{pattern}' is not a {} pattern",
                kind.replace('_', " ")
            ));
        };
        Ok(Self {
            id: id.to_string(),
            name: name.to_string(),
            enabled,
            match_kind,
            pattern: matched,
            action,
        })
    }
}

/// The host a `host` rule names. A port after it is dropped: the rule is for the host.
fn host_pattern(text: &str) -> Option<String> {
    let bare = normalize_host_or_ip(text);
    if bare.parse::<IpAddr>().is_ok() {
        return Some(bare);
    }
    match text.split_once(':') {
        Some((name, port)) => port.parse::<u16>().ok().and_then(|_| host_name(name)),
        None => host_name(text),
    }
}

/// `text` as requests spell it (`xn--` for a name in another script), when it is a host name.
fn host_name(text: &str) -> Option<String> {
    let name = text.trim_matches('.');
    let plain = |c: char| c.is_alphanumeric() || matches!(c, '.' | '-' | '_');
    if name.is_empty() || !name.chars().all(plain) {
        return None;
    }
    if name.is_ascii() {
        return Some(name.to_ascii_lowercase());
    }
    match url::Host::parse(name) {
        Ok(url::Host::Domain(ascii)) => Some(ascii),
        _ => None,
    }
}

/// Evaluate asset interception rules against a target host and optional resolved IP.
/// Block takes precedence over Ask, which takes precedence over Allow.
#[must_use]
pub fn evaluate_asset_intercept_rules(
    rules: &[AssetInterceptRule],
    host: &str,
    resolved_ip: Option<IpAddr>,
) -> Option<(AssetInterceptAction, String)> {
    let norm_host = normalize_host_or_ip(host);
    // Address rules apply to the address as spelled and to the IPv4 one it stands for.
    let target_ips = resolved_ip
        .or_else(|| norm_host.parse::<IpAddr>().ok())
        .map(|ip| [ip, unembed_ipv4(ip)]);
    let is_target = |rule_ip: IpAddr| {
        target_ips.is_some_and(|ips| ips.map(unembed_ipv4).contains(&unembed_ipv4(rule_ip)))
    };

    let mut matched: Option<(AssetInterceptAction, String)> = None;
    for rule in rules {
        if !rule.enabled {
            continue;
        }
        let pat = rule.pattern.trim().to_ascii_lowercase();
        if pat.is_empty() {
            continue;
        }
        let is_match = match rule.match_kind {
            AssetMatchKind::Host => {
                let norm_pat = normalize_host_or_ip(&pat);
                if norm_pat.is_empty() {
                    false
                } else if norm_host == norm_pat {
                    true
                } else {
                    norm_pat.parse().is_ok_and(is_target)
                }
            }
            AssetMatchKind::DomainSuffix => {
                let suffix = pat.trim_matches('.');
                if suffix.is_empty() {
                    false
                } else {
                    norm_host == suffix || norm_host.ends_with(&format!(".{suffix}"))
                }
            }
            AssetMatchKind::Ip => {
                let ip_pat = pat.trim_start_matches('[').trim_end_matches(']');
                ip_pat.parse().is_ok_and(is_target)
            }
            AssetMatchKind::Cidr => {
                target_ips.is_some_and(|ips| ips.iter().any(|&ip| ip_in_cidr(ip, &pat)))
            }
        };
        if is_match {
            let rank = action_rank(rule.action);
            if matched.as_ref().is_none_or(|(a, _)| rank > action_rank(*a)) {
                matched = Some((rule.action, rule.name.clone()));
            }
        }
    }
    matched
}

/// [`evaluate_asset_intercept_rules`] as an egress gate: `Block` and `Ask` both refuse.
///
/// # Errors
/// The reason, naming the rule that refused.
pub fn check_asset_intercept_rules(
    rules: &[AssetInterceptRule],
    host: &str,
    resolved_ip: Option<IpAddr>,
) -> Result<(), String> {
    match evaluate_asset_intercept_rules(rules, host, resolved_ip) {
        Some((AssetInterceptAction::Block, name)) => {
            Err(format!("blocked by asset intercept rule '{name}'"))
        }
        Some((AssetInterceptAction::Ask, name)) => Err(format!(
            "approval required by asset intercept rule '{name}' (fail-closed)"
        )),
        Some((AssetInterceptAction::Allow, _)) | None => Ok(()),
    }
}

/// Strip optional `:port` (safely handling bracketed `[::1]:8080` and bare IPv6 `fd00::1`),
/// trim trailing DNS root dots, and lowercase.
fn normalize_host_or_ip(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Some(after_open) = trimmed.strip_prefix('[')
        && let Some((inside, _rest)) = after_open.split_once(']')
    {
        return inside.trim().to_ascii_lowercase();
    }
    if trimmed.parse::<IpAddr>().is_ok() {
        return trimmed.to_ascii_lowercase();
    }
    let without_port = if trimmed.matches(':').count() == 1 {
        trimmed.split(':').next().unwrap_or(trimmed)
    } else {
        trimmed
    };
    without_port.trim_end_matches('.').to_ascii_lowercase()
}

fn action_rank(a: AssetInterceptAction) -> u8 {
    match a {
        AssetInterceptAction::Allow => 1,
        AssetInterceptAction::Ask => 2,
        AssetInterceptAction::Block => 3,
    }
}

/// `text` as `network/prefix`, when it is a range of addresses. An IPv6 network may stand in
/// brackets.
pub(crate) fn cidr(text: &str) -> Option<String> {
    let (net, prefix) = text.split_once('/')?;
    let net: IpAddr = net.trim_matches(['[', ']']).parse().ok()?;
    let prefix: u8 = prefix.parse().ok()?;
    (prefix <= if net.is_ipv4() { 32 } else { 128 }).then(|| format!("{net}/{prefix}"))
}

pub(crate) fn ip_in_cidr(ip: IpAddr, cidr: &str) -> bool {
    let Some((net_str, prefix_str)) = cidr.split_once('/') else {
        return false;
    };
    let Ok(prefix) = prefix_str.parse::<u32>() else {
        return false;
    };
    let Ok(net_ip) = net_str.trim().parse::<IpAddr>() else {
        return false;
    };
    match (ip, net_ip) {
        (IpAddr::V4(addr), IpAddr::V4(net)) if prefix <= 32 => ipv4_match(addr, net, prefix),
        (IpAddr::V6(addr), IpAddr::V6(net)) if prefix <= 128 => ipv6_match(addr, net, prefix),
        (IpAddr::V6(addr), IpAddr::V4(net)) if prefix <= 32 => addr
            .to_ipv4_mapped()
            .is_some_and(|v4| ipv4_match(v4, net, prefix)),
        (IpAddr::V4(addr), IpAddr::V6(net)) if prefix <= 128 => {
            ipv6_match(addr.to_ipv6_mapped(), net, prefix)
        }
        _ => false,
    }
}

fn ipv4_match(addr: Ipv4Addr, net: Ipv4Addr, prefix: u32) -> bool {
    if prefix == 0 {
        return true;
    }
    let mask = !0_u32 << (32 - prefix);
    (u32::from(addr) & mask) == (u32::from(net) & mask)
}

fn ipv6_match(addr: Ipv6Addr, net: Ipv6Addr, prefix: u32) -> bool {
    if prefix == 0 {
        return true;
    }
    let mask = !0_u128 << (128 - prefix);
    (u128::from(addr) & mask) == (u128::from(net) & mask)
}

#[derive(Debug, Clone)]
struct LeaseEntry {
    owner: String,
    expires_at: Instant,
    /// How many of the owner's requests hold it.
    held: u32,
    /// The lock that keeps other processes of the workspace off the host.
    _file: Option<Arc<File>>,
}

/// Why [`StatefulLeaseRegistry::take`] gave no lease.
#[derive(Debug, thiserror::Error)]
pub enum LeaseRefused {
    /// Another owner, here or in another process of the workspace, has the host.
    #[error("another worker is changing things on '{0}'")]
    Held(String),
    /// Whether another process has the host cannot be told.
    #[error("cannot tell whether another process is changing things on '{host}' ({why})")]
    Unknown { host: String, why: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeaseSnapshot {
    pub host: String,
    pub owner: String,
    pub remaining_ms: u64,
}

/// Per-host stateful target mutation lease guard preventing concurrent worker collisions.
#[derive(Debug, Clone, Default)]
pub struct StatefulLeaseRegistry {
    leases: Arc<Mutex<HashMap<String, LeaseEntry>>>,
    shared: Option<Arc<SharedDir>>,
}

impl StatefulLeaseRegistry {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// A registry whose leases every process of the workspace folder `workspace` keeps to.
    /// A process that dies lets go of its own.
    #[must_use]
    pub fn shared(workspace: &Path) -> Self {
        Self {
            shared: Some(SharedDir::of(workspace)),
            ..Self::default()
        }
    }

    /// Acquire or renew a host mutation lease for `owner`. Returns `false` if held by another
    /// owner or if `ttl` overflows `Instant`.
    pub fn acquire(&self, host: &str, owner: &str, ttl: Duration) -> bool {
        self.take(host, owner, ttl).is_ok()
    }

    /// [`Self::acquire`], saying why not.
    ///
    /// # Errors
    /// The host is held, or whether it is cannot be told: nothing may be changed on it then.
    pub fn take(&self, host: &str, owner: &str, ttl: Duration) -> Result<(), LeaseRefused> {
        let key = normalize_host_or_ip(host);
        let now = Instant::now();
        let Some(expires_at) = now.checked_add(ttl) else {
            return Err(LeaseRefused::Held(key));
        };
        let mut guard = self
            .leases
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.retain(|_, entry| entry.expires_at > now);
        let (held, file) = match guard.get_mut(&key) {
            Some(existing) if existing.owner != owner => return Err(LeaseRefused::Held(key)),
            Some(existing) => (existing.held.saturating_add(1), existing._file.take()),
            None => (1, self.lock_host(&key)?),
        };
        guard.insert(
            key,
            LeaseEntry {
                owner: owner.to_string(),
                expires_at,
                held,
                _file: file,
            },
        );
        Ok(())
    }

    /// Lock the host against other processes, when the leases are shared with them.
    fn lock_host(&self, key: &str) -> Result<Option<Arc<File>>, LeaseRefused> {
        let Some(dir) = &self.shared else {
            return Ok(None);
        };
        let unknown = |why: std::io::Error| LeaseRefused::Unknown {
            host: key.to_string(),
            why: why.to_string(),
        };
        let file = dir.file(key, "lease").map_err(unknown)?;
        match file.try_lock() {
            Ok(()) => Ok(Some(Arc::new(file))),
            Err(TryLockError::WouldBlock) => Err(LeaseRefused::Held(key.to_string())),
            Err(TryLockError::Error(e)) => Err(unknown(e)),
        }
    }

    /// Give up one of `owner`'s holds; the host is free after the last.
    pub fn release(&self, host: &str, owner: &str) {
        let key = normalize_host_or_ip(host);
        let mut guard = self
            .leases
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(entry) = guard.get_mut(&key)
            && entry.owner == owner
        {
            entry.held = entry.held.saturating_sub(1);
            if entry.held == 0 {
                guard.remove(&key);
            }
        }
    }

    #[must_use]
    pub fn active_leases(&self) -> Vec<LeaseSnapshot> {
        let now = Instant::now();
        let mut guard = self
            .leases
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.retain(|_, entry| entry.expires_at > now);
        guard
            .iter()
            .map(|(host, e)| LeaseSnapshot {
                host: host.clone(),
                owner: e.owner.clone(),
                remaining_ms: u64::try_from(
                    e.expires_at.saturating_duration_since(now).as_millis(),
                )
                .unwrap_or(0),
            })
            .collect()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn risk_scorer_and_asset_cidr_and_leases_work() {
        let benign = score_command_risk("curl -sI http://127.0.0.1:3000");
        assert!(benign.score < 25);
        assert_eq!(benign.recommended_decision, "allow");

        let dangerous = score_command_risk("rm -rf /");
        assert!(dangerous.score >= 80);
        assert_eq!(dangerous.recommended_decision, "deny");

        let rules = vec![
            AssetInterceptRule {
                id: "r1".to_string(),
                name: "Block Prod CIDR".to_string(),
                enabled: true,
                match_kind: AssetMatchKind::Cidr,
                pattern: "10.20.0.0/16".to_string(),
                action: AssetInterceptAction::Block,
            },
            AssetInterceptRule {
                id: "r2".to_string(),
                name: "Ask Payment Subdomain".to_string(),
                enabled: true,
                match_kind: AssetMatchKind::DomainSuffix,
                pattern: "payments.example.com".to_string(),
                action: AssetInterceptAction::Ask,
            },
        ];
        assert_eq!(
            evaluate_asset_intercept_rules(
                &rules,
                "internal.corp",
                Some(IpAddr::V4(Ipv4Addr::new(10, 20, 5, 9)))
            ),
            Some((AssetInterceptAction::Block, "Block Prod CIDR".to_string()))
        );
        assert_eq!(
            evaluate_asset_intercept_rules(&rules, "api.payments.example.com", None),
            Some((
                AssetInterceptAction::Ask,
                "Ask Payment Subdomain".to_string()
            ))
        );

        let reg = StatefulLeaseRegistry::new();
        assert!(reg.acquire("api.lab.local", "worker-1", Duration::from_secs(30)));
        assert!(!reg.acquire("api.lab.local", "worker-2", Duration::from_secs(30)));
        reg.release("api.lab.local", "worker-1");
        assert!(reg.acquire("api.lab.local", "worker-2", Duration::from_secs(30)));
    }

    #[test]
    fn ipv6_host_ip_cidr_and_ipv4_mapped_ipv6_cannot_bypass_block_rules() {
        let rules = vec![
            AssetInterceptRule {
                id: "v6-host".to_string(),
                name: "Block Loopback V6 Host".to_string(),
                enabled: true,
                match_kind: AssetMatchKind::Host,
                pattern: "::1".to_string(),
                action: AssetInterceptAction::Block,
            },
            AssetInterceptRule {
                id: "v6-ip".to_string(),
                name: "Block Expanded V6 IP".to_string(),
                enabled: true,
                match_kind: AssetMatchKind::Ip,
                pattern: "2001:0db8:0000:0000:0000:0000:0000:0001".to_string(),
                action: AssetInterceptAction::Block,
            },
            AssetInterceptRule {
                id: "v6-cidr".to_string(),
                name: "Block ULA CIDR".to_string(),
                enabled: true,
                match_kind: AssetMatchKind::Cidr,
                pattern: "fd00::/8".to_string(),
                action: AssetInterceptAction::Block,
            },
            AssetInterceptRule {
                id: "v4-cidr".to_string(),
                name: "Block Internal V4".to_string(),
                enabled: true,
                match_kind: AssetMatchKind::Cidr,
                pattern: "10.20.0.0/16".to_string(),
                action: AssetInterceptAction::Block,
            },
            AssetInterceptRule {
                id: "bad-dot".to_string(),
                name: "Empty Suffix".to_string(),
                enabled: true,
                match_kind: AssetMatchKind::DomainSuffix,
                pattern: ".".to_string(),
                action: AssetInterceptAction::Block,
            },
            AssetInterceptRule {
                id: "fqdn".to_string(),
                name: "Block Trailing Dot Suffix".to_string(),
                enabled: true,
                match_kind: AssetMatchKind::DomainSuffix,
                pattern: "corp.internal.".to_string(),
                action: AssetInterceptAction::Block,
            },
        ];

        assert_eq!(
            evaluate_asset_intercept_rules(&rules, "[::1]:8080", None),
            Some((
                AssetInterceptAction::Block,
                "Block Loopback V6 Host".to_string()
            ))
        );
        assert_eq!(
            evaluate_asset_intercept_rules(&rules, "fd00::1", None),
            Some((AssetInterceptAction::Block, "Block ULA CIDR".to_string()))
        );
        assert_eq!(
            evaluate_asset_intercept_rules(&rules, "[2001:db8::1]:443", None),
            Some((
                AssetInterceptAction::Block,
                "Block Expanded V6 IP".to_string()
            ))
        );
        // IPv4-mapped IPv6 ::ffff:10.20.5.9 must still match 10.20.0.0/16
        let mapped = IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0x0a14, 0x0509));
        assert_eq!(
            evaluate_asset_intercept_rules(&rules, "dualstack.example", Some(mapped)),
            Some((AssetInterceptAction::Block, "Block Internal V4".to_string()))
        );
        // Trailing-dot FQDN matches suffix and "." never matches arbitrary hosts
        assert_eq!(
            evaluate_asset_intercept_rules(&rules, "api.corp.internal.:443", None),
            Some((
                AssetInterceptAction::Block,
                "Block Trailing Dot Suffix".to_string()
            ))
        );
        assert_eq!(
            evaluate_asset_intercept_rules(&rules, "public.example.org", None),
            None
        );
    }

    #[test]
    fn a_range_written_in_brackets_blocks_what_it_holds() {
        let rule = AssetInterceptRule::parse("r", "ULA", true, "cidr", "[fd00::]/8", "block");
        assert_eq!(
            evaluate_asset_intercept_rules(&[rule.unwrap()], "[fd00::1]:443", None),
            Some((AssetInterceptAction::Block, "ULA".to_string()))
        );
    }

    #[test]
    fn score_command_risk_extracts_basenames_for_absolute_paths() {
        let py = score_command_risk("/usr/bin/python3 -c 'print(1)'");
        assert!(
            py.reasons
                .iter()
                .any(|r| r.contains("Dynamic script interpreter")),
            "expected absolute python3 path to be scored: {py:?}"
        );
        assert!(py.score >= 30);

        let bash = score_command_risk("/bin/bash -c 'echo ok'");
        assert!(
            bash.reasons
                .iter()
                .any(|r| r.contains("Dynamic script interpreter")),
            "expected /bin/bash to be scored: {bash:?}"
        );

        let sudo = score_command_risk("/usr/bin/sudo id");
        assert!(
            sudo.reasons
                .iter()
                .any(|r| r.contains("Privileged/system utility")),
            "expected /usr/bin/sudo to be scored: {sudo:?}"
        );
    }

    #[test]
    fn lease_registry_handles_overflow_ttl_and_prunes_expired_leases() {
        let reg = StatefulLeaseRegistry::new();
        assert!(
            !reg.acquire("api.lab.local", "w1", Duration::MAX),
            "overflowing TTL must return false cleanly without panicking"
        );
        assert!(reg.acquire("expired.lab.local", "w1", Duration::from_millis(5)));
        std::thread::sleep(Duration::from_millis(15));
        assert!(reg.active_leases().is_empty());
        // Expired lease is pruned on next acquire too
        assert!(reg.acquire("expired.lab.local", "w2", Duration::from_secs(10)));
        assert_eq!(reg.active_leases().len(), 1);
    }

    #[test]
    fn a_lease_holds_in_every_process_of_the_workspace() -> std::io::Result<()> {
        let folder = tempfile::tempdir()?;
        let ttl = Duration::from_secs(30);
        let [one, two] = [(), ()].map(|()| StatefulLeaseRegistry::shared(folder.path()));
        assert!(one.acquire("api.lab.local", "mcp", ttl));
        assert!(one.acquire("api.lab.local", "mcp", ttl));
        let refused = two.take("api.lab.local:443", "mcp", ttl);
        assert!(matches!(refused, Err(LeaseRefused::Held(_))), "{refused:?}");
        one.release("api.lab.local", "mcp");
        assert!(!two.acquire("api.lab.local", "mcp", ttl));
        drop(one);
        assert!(two.acquire("api.lab.local", "mcp", ttl), "a gone process");

        let nowhere = StatefulLeaseRegistry::shared(&folder.path().join("missing/folder"));
        let refused = nowhere.take("api.lab.local", "mcp", ttl);
        assert!(
            matches!(refused, Err(LeaseRefused::Unknown { .. })),
            "{refused:?}"
        );
        Ok(())
    }
}

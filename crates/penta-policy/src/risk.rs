//! Deterministic pending-call risk scorer (0-100), asset-level interception rules
//! (`domain_suffix`, `ip`, `cidr`, `host`), and per-host stateful mutation lease guard
//! inspired by ARTEX (`intercept/risk.go`, `db/asset_intercept.go`, `intercept/stateful_guard.go`).

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::scope::PolicyDecision;
use crate::shell_ast::{evaluate_shell_command, parse_shell_commands};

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
            let bin = c.program.to_ascii_lowercase();
            if matches!(
                bin.as_str(),
                "bash" | "sh" | "zsh" | "python" | "python3" | "perl" | "ruby" | "node" | "eval"
            ) {
                score = score.saturating_add(25);
                reasons.push(format!("Dynamic script interpreter invoked: {bin}"));
            }
            if matches!(
                bin.as_str(),
                "sudo" | "su" | "doas" | "chmod" | "chown" | "systemctl" | "docker" | "kubectl"
            ) {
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
    let tier = if final_score >= 80 {
        "critical"
    } else if final_score >= 55 {
        "high"
    } else if final_score >= 25 {
        "medium"
    } else {
        "low"
    }
    .to_string();

    let recommended_decision = match ast_decision {
        PolicyDecision::Deny { .. } => "deny",
        PolicyDecision::RequireApproval { .. } => "ask",
        PolicyDecision::Allow if final_score >= 55 => "ask",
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

/// Evaluate asset interception rules against a target host and optional resolved IP.
/// Block takes precedence over Ask, which takes precedence over Allow.
#[must_use]
pub fn evaluate_asset_intercept_rules(
    rules: &[AssetInterceptRule],
    host: &str,
    resolved_ip: Option<IpAddr>,
) -> Option<(AssetInterceptAction, String)> {
    let norm_host = host
        .trim()
        .split(':')
        .next()
        .unwrap_or(host)
        .to_ascii_lowercase();
    let parsed_host_ip = resolved_ip.or_else(|| norm_host.parse::<IpAddr>().ok());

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
            AssetMatchKind::Host => norm_host == pat,
            AssetMatchKind::DomainSuffix => {
                let suffix = pat.trim_start_matches('.');
                norm_host == suffix || norm_host.ends_with(&format!(".{suffix}"))
            }
            AssetMatchKind::Ip => parsed_host_ip.is_some_and(|ip| ip.to_string() == pat),
            AssetMatchKind::Cidr => parsed_host_ip.is_some_and(|ip| ip_in_cidr(ip, &pat)),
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

fn action_rank(a: AssetInterceptAction) -> u8 {
    match a {
        AssetInterceptAction::Allow => 1,
        AssetInterceptAction::Ask => 2,
        AssetInterceptAction::Block => 3,
    }
}

fn ip_in_cidr(ip: IpAddr, cidr: &str) -> bool {
    let Some((net_str, prefix_str)) = cidr.split_once('/') else {
        return false;
    };
    let Ok(prefix) = prefix_str.parse::<u32>() else {
        return false;
    };
    match (ip, net_str.parse::<IpAddr>()) {
        (IpAddr::V4(addr), Ok(IpAddr::V4(net))) if prefix <= 32 => ipv4_match(addr, net, prefix),
        (IpAddr::V6(addr), Ok(IpAddr::V6(net))) if prefix <= 128 => ipv6_match(addr, net, prefix),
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
}

impl StatefulLeaseRegistry {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Acquire or renew a host mutation lease for `owner`. Returns `false` if held by another owner.
    pub fn acquire(&self, host: &str, owner: &str, ttl: Duration) -> bool {
        let key = host.trim().to_ascii_lowercase();
        let now = Instant::now();
        let mut guard = self
            .leases
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(existing) = guard.get(&key)
            && existing.expires_at > now
            && existing.owner != owner
        {
            return false;
        }
        guard.insert(
            key,
            LeaseEntry {
                owner: owner.to_string(),
                expires_at: now + ttl,
            },
        );
        true
    }

    pub fn release(&self, host: &str, owner: &str) {
        let key = host.trim().to_ascii_lowercase();
        let mut guard = self
            .leases
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.get(&key).is_some_and(|e| e.owner == owner) {
            guard.remove(&key);
        }
    }

    #[must_use]
    pub fn active_leases(&self) -> Vec<LeaseSnapshot> {
        let now = Instant::now();
        let guard = self
            .leases
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .iter()
            .filter(|(_, e)| e.expires_at > now)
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
}

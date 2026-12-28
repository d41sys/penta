//! The operator's saved approval rules, applied wherever Penta runs something on their behalf:
//! terminal and plugin commands, custom tool runs, agent tool calls and ACP permission requests.
//! Every gated action lands in the command audit that Analytics shows.

use agent::redact_acp_payload;
use domain::{ApprovalRuleRecord, CommandAuditRecord, WorkspaceStore};
use policy::{
    ApprovalMatchKind, ApprovalRule, ApprovalRuleAction, ApprovalRuleMatch, PolicyDecision,
    command_risk_decision, evaluate_approval_rules, evaluate_shell_command,
    evaluate_tool_call_rules, parse_approval_rule, score_command_risk,
};
use protect::{AgentVaultBroker, SecretScanner};
use serde_json::Value;

use crate::host::now_ms;

/// Save a rule the operator submitted.
pub fn save_rule(
    store: &WorkspaceStore,
    id: String,
    name: String,
    enabled: bool,
    match_kind: &str,
    pattern: String,
    action: &str,
) -> Result<ApprovalRuleRecord, String> {
    let rule = parse_approval_rule(id, name, enabled, match_kind, pattern, action)
        .map_err(|e| e.to_string())?;
    let rec = ApprovalRuleRecord {
        id: rule.id,
        name: rule.name,
        enabled: rule.enabled,
        match_kind: match_kind.to_string(),
        pattern: rule.pattern,
        action: action.to_string(),
        created_at_ms: now_ms(),
    };
    store
        .upsert_approval_rule(&rec)
        .map_err(|e| e.to_string())?;
    Ok(rec)
}

fn load_rules(store: &WorkspaceStore) -> Result<Vec<ApprovalRule>, String> {
    let rows = store.list_approval_rules().map_err(|e| e.to_string())?;
    Ok(rows
        .into_iter()
        .map(|r| ApprovalRule {
            match_kind: r.match_kind.parse().unwrap_or(ApprovalMatchKind::String),
            action: r.action.parse().unwrap_or(ApprovalRuleAction::Ask),
            id: r.id,
            name: r.name,
            enabled: r.enabled,
            pattern: r.pattern,
        })
        .collect())
}

fn rules_unreadable(err: &str) -> PolicyDecision {
    PolicyDecision::RequireApproval {
        reason: format!("approval rules could not be read ({err}); asking instead"),
    }
}

fn rule_decision(m: ApprovalRuleMatch) -> PolicyDecision {
    match m.action {
        ApprovalRuleAction::Deny => PolicyDecision::Deny { reason: m.reason },
        ApprovalRuleAction::Ask => PolicyDecision::RequireApproval { reason: m.reason },
        ApprovalRuleAction::Allow => PolicyDecision::Allow,
    }
}

const fn decision_label(decision: Option<&PolicyDecision>) -> &'static str {
    match decision {
        Some(PolicyDecision::Allow) => "allow",
        Some(PolicyDecision::RequireApproval { .. }) => "ask",
        Some(PolicyDecision::Deny { .. }) => "deny",
        None => "no rule",
    }
}

/// Record a gated action in the command audit Analytics shows (with secrets scrubbed).
pub fn audit(
    store: &WorkspaceStore,
    command: String,
    decision: Option<&PolicyDecision>,
    actor: &str,
) {
    let (command, _) = SecretScanner::new().redact_readable(&command);
    let risk = score_command_risk(&command);
    let _ = store.record_command_audit(&CommandAuditRecord {
        id: 0,
        timestamp_ms: now_ms(),
        command,
        risk_score: risk.score,
        risk_reasons: risk.reasons,
        decision: decision_label(decision).to_string(),
        actor: actor.to_string(),
    });
}

/// The saved rules' answer on a shell command, never weaker than its risk; `None` when no rule
/// matched and the command is not high-risk.
fn command_rule_decision(
    store: &WorkspaceStore,
    command: &str,
    base: &PolicyDecision,
) -> Option<PolicyDecision> {
    if matches!(base, PolicyDecision::Deny { .. }) {
        return Some(base.clone());
    }
    let ruled = match load_rules(store) {
        Ok(rules) => evaluate_approval_rules(command, &rules).map(rule_decision),
        Err(e) => Some(rules_unreadable(&e)),
    };
    let risk = command_risk_decision(command);
    match ruled {
        Some(ruled) => Some(ruled.strictest(risk)),
        None => (risk != PolicyDecision::Allow).then_some(risk),
    }
}

/// Decide a shell command: built-in shell policy denies first, then saved rules, else built-in.
/// `Deny` > `Ask` > `Allow`: a high-risk command asks even where a rule allows it.
pub fn decide_command(store: &WorkspaceStore, command: &str) -> PolicyDecision {
    let base = evaluate_shell_command(command);
    command_rule_decision(store, command, &base).unwrap_or(base)
}

/// [`decide_command`], recorded in the command audit.
pub fn gate_command(store: &WorkspaceStore, command: &str, actor: &str) -> PolicyDecision {
    let decision = decide_command(store, command);
    audit(store, command.to_string(), Some(&decision), actor);
    decision
}

/// Decide an ACP `execute` shell command without the built-in fallback. The rules see the
/// command as it is; the audit gets it with the secrets of `vault` masked.
pub fn gate_agent_command(
    store: &WorkspaceStore,
    vault: &AgentVaultBroker,
    command: &str,
    actor: &str,
) -> Option<PolicyDecision> {
    let decision = command_rule_decision(store, command, &evaluate_shell_command(command));
    audit(
        store,
        vault.redact_tracked(command),
        decision.as_ref(),
        actor,
    );
    decision
}

/// The tool-call subject the audit shows: name, then JSON input.
pub fn tool_call_subject(tool_name: &str, input: &str) -> String {
    format!("{tool_name} {input}")
}

/// Decide a tool call by the saved rules; `None` when no rule matched.
pub fn decide_tool_call(
    store: &WorkspaceStore,
    tool_name: &str,
    input: &str,
) -> Option<PolicyDecision> {
    match load_rules(store) {
        Ok(rules) => evaluate_tool_call_rules(tool_name, input, &rules).map(rule_decision),
        Err(e) => Some(rules_unreadable(&e)),
    }
}

/// [`decide_tool_call`], recorded in the command audit with credential fields redacted.
pub fn gate_tool_call(
    store: &WorkspaceStore,
    vault: &AgentVaultBroker,
    tool_name: &str,
    arguments: &Value,
    actor: &str,
) -> Option<PolicyDecision> {
    let decision = decide_tool_call(store, tool_name, &arguments.to_string());
    audit(
        store,
        vault.redact_tracked(&tool_call_subject(
            tool_name,
            &redact_acp_payload(arguments).to_string(),
        )),
        decision.as_ref(),
        actor,
    );
    decision
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use domain::{ApprovalRuleRecord, WorkspaceStore};
    use policy::PolicyDecision;
    use serde_json::json;

    use super::{AgentVaultBroker, gate_command, gate_tool_call, save_rule as save_validated};

    fn save_rule(store: &WorkspaceStore, id: &str, kind: &str, pattern: &str, action: &str) {
        store
            .upsert_approval_rule(&ApprovalRuleRecord {
                id: id.to_string(),
                name: id.to_string(),
                enabled: true,
                match_kind: kind.to_string(),
                pattern: pattern.to_string(),
                action: action.to_string(),
                created_at_ms: 1,
            })
            .expect("save rule");
    }

    #[test]
    fn saved_rules_decide_agent_tool_calls_and_terminal_commands_and_fill_the_audit() {
        let store = WorkspaceStore::open_in_memory().expect("store");
        let vault = AgentVaultBroker::ephemeral();
        let args = json!({ "method": "DELETE", "url": "http://127.0.0.1:3000/api/users/1" });
        assert_eq!(
            gate_tool_call(&store, &vault, "http_request", &args, "agent"),
            None
        );

        save_rule(&store, "no-delete", "string", "\"DELETE\"", "deny");
        save_rule(&store, "ask-http", "string", "http_request", "ask");
        assert!(matches!(
            gate_tool_call(&store, &vault, "http_request", &args, "agent"),
            Some(PolicyDecision::Deny { .. })
        ));
        assert!(matches!(
            gate_tool_call(
                &store,
                &vault,
                "http_request",
                &json!({ "method": "GET" }),
                "agent"
            ),
            Some(PolicyDecision::RequireApproval { .. })
        ));

        save_rule(
            &store,
            "allow-httpx",
            "argv_prefix",
            "httpx -silent",
            "allow",
        );
        assert_eq!(
            gate_command(&store, "httpx -silent -u http://127.0.0.1:3000", "operator"),
            PolicyDecision::Allow
        );

        let audits = store.list_command_audits(10).expect("audits");
        let rows: Vec<(&str, &str)> = audits
            .iter()
            .map(|a| (a.actor.as_str(), a.decision.as_str()))
            .collect();
        assert_eq!(
            rows,
            [
                ("operator", "allow"),
                ("agent", "ask"),
                ("agent", "deny"),
                ("agent", "no rule"),
            ]
        );
    }

    #[test]
    fn a_high_risk_command_asks_whatever_a_saved_allow_rule_says() {
        let store = WorkspaceStore::open_in_memory().expect("store");
        let vault = AgentVaultBroker::ephemeral();
        save_rule(
            &store,
            "allow-systemctl",
            "argv_prefix",
            "systemctl",
            "allow",
        );
        let risky = "systemctl disable --root=/etc/ sshd";
        assert!(matches!(
            gate_command(&store, "systemctl status sshd", "operator"),
            PolicyDecision::Allow
        ));
        for decision in [
            gate_command(&store, risky, "operator"),
            super::gate_agent_command(&store, &vault, risky, "acp").expect("decided"),
        ] {
            assert!(
                matches!(&decision, PolicyDecision::RequireApproval { reason } if reason.contains("risk")),
                "{decision:?}"
            );
        }
        save_rule(&store, "no-systemctl", "string", "systemctl", "deny");
        assert!(matches!(
            gate_command(&store, risky, "operator"),
            PolicyDecision::Deny { .. }
        ));
    }

    #[test]
    fn typo_rules_are_refused_and_valid_rules_are_saved() {
        let store = WorkspaceStore::open_in_memory().expect("store");
        let save = |kind: &str, pattern: &str, action: &str| {
            save_validated(
                &store,
                "r1".into(),
                "rule".into(),
                true,
                kind,
                pattern.into(),
                action,
            )
        };
        assert!(save("string", "hello", "dney").is_err());
        assert!(save("regx", "hello", "deny").is_err());
        assert!(save("regex", "hel(", "deny").is_err());
        assert!(save("string", "  ", "deny").is_err());
        save("string", "hello", "deny").expect("valid rule");
        assert!(matches!(
            gate_command(&store, "echo hello", "operator"),
            PolicyDecision::Deny { .. }
        ));
    }
}

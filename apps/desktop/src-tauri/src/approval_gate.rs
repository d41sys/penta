//! The operator's saved approval rules, applied wherever Penta runs something on their behalf:
//! terminal and plugin commands, custom tool runs, agent tool calls and ACP permission requests
//! (ARTEX `guard.go` / `server/customtool.go`). Every gated action lands in the command audit
//! that Analytics shows.

use penta_agent::redact_acp_payload;
use penta_core::{ApprovalRuleRecord, CommandAuditRecord, WorkspaceStore};
use penta_policy::{
    ApprovalMatchKind, ApprovalRule, ApprovalRuleAction, ApprovalRuleMatch, PolicyDecision,
    evaluate_approval_rules, evaluate_shell_command, evaluate_tool_call_rules, parse_approval_rule,
    score_command_risk,
};
use serde_json::Value;

use crate::now_ms;

/// Save a rule the operator submitted. An unknown kind or action, an empty name or pattern, a
/// regex that does not compile, or a denylisted always-allow prefix is refused with the reason,
/// instead of being stored and then silently skipped by the evaluator.
pub(crate) fn save_rule(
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

/// Saved rules; an unknown match kind reads as a plain substring and an unknown action as Ask,
/// so a damaged row never widens what runs unprompted. A store read failure is an error so the
/// caller can ask instead of running with the operator's deny rules missing.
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

/// Record a gated action in the command audit Analytics shows. The stored subject has secrets
/// scrubbed (keys, bearer tokens, ...): the audit is listed in Analytics and goes into workspace
/// archives, while decisions are always made on the raw input before it gets here.
pub(crate) fn audit(
    store: &WorkspaceStore,
    command: String,
    decision: Option<&PolicyDecision>,
    actor: &str,
) {
    let command = crate::redact_stream_credentials(&command);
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

/// The shell policy's Deny, else the saved rules' decision for `command` with shell semantics
/// (Allow only for one plain command, argv-prefix Deny/Ask on every part of a compound
/// command); `None` when no rule matched.
fn command_rule_decision(
    store: &WorkspaceStore,
    command: &str,
    base: &PolicyDecision,
) -> Option<PolicyDecision> {
    if matches!(base, PolicyDecision::Deny { .. }) {
        return Some(base.clone());
    }
    match load_rules(store) {
        Ok(rules) => evaluate_approval_rules(command, &rules).map(rule_decision),
        Err(e) => Some(rules_unreadable(&e)),
    }
}

/// Decide a shell command: the built-in shell policy denies first, then the saved rules decide,
/// else the built-in decision stands.
pub(crate) fn decide_command(store: &WorkspaceStore, command: &str) -> PolicyDecision {
    let base = evaluate_shell_command(command);
    command_rule_decision(store, command, &base).unwrap_or(base)
}

/// [`decide_command`], recorded in the command audit.
pub(crate) fn gate_command(store: &WorkspaceStore, command: &str, actor: &str) -> PolicyDecision {
    let decision = decide_command(store, command);
    audit(store, command.to_string(), Some(&decision), actor);
    decision
}

/// A shell command another agent wants to run (an ACP `execute` permission request), decided
/// like a terminal command but without the built-in fallback: `None` when neither the shell
/// policy denied it nor a saved rule matched, so the caller asks the operator. Recorded in the
/// command audit.
pub(crate) fn gate_agent_command(
    store: &WorkspaceStore,
    command: &str,
    actor: &str,
) -> Option<PolicyDecision> {
    let decision = command_rule_decision(store, command, &evaluate_shell_command(command));
    audit(store, command.to_string(), decision.as_ref(), actor);
    decision
}

/// The tool-call subject the audit shows: name, then JSON input.
pub(crate) fn tool_call_subject(tool_name: &str, input: &str) -> String {
    format!("{tool_name} {input}")
}

/// Decide a tool call by the saved rules; `None` when no rule matched.
pub(crate) fn decide_tool_call(
    store: &WorkspaceStore,
    tool_name: &str,
    input: &str,
) -> Option<PolicyDecision> {
    match load_rules(store) {
        Ok(rules) => evaluate_tool_call_rules(tool_name, input, &rules).map(rule_decision),
        Err(e) => Some(rules_unreadable(&e)),
    }
}

/// [`decide_tool_call`], recorded in the command audit; `None` when no rule matched, so the
/// caller's own approval mode applies. Rules see the raw arguments; the audit stores them with
/// credential fields and secret patterns redacted.
pub(crate) fn gate_tool_call(
    store: &WorkspaceStore,
    tool_name: &str,
    arguments: &Value,
    actor: &str,
) -> Option<PolicyDecision> {
    let decision = decide_tool_call(store, tool_name, &arguments.to_string());
    audit(
        store,
        tool_call_subject(tool_name, &redact_acp_payload(arguments).to_string()),
        decision.as_ref(),
        actor,
    );
    decision
}

#[cfg(test)]
mod tests {
    use penta_core::{ApprovalRuleRecord, WorkspaceStore};
    use penta_policy::PolicyDecision;
    use serde_json::json;

    use super::{gate_command, gate_tool_call, save_rule as save_validated};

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
        let args = json!({ "method": "DELETE", "url": "http://127.0.0.1:3000/api/users/1" });
        assert_eq!(gate_tool_call(&store, "http_request", &args, "agent"), None);

        save_rule(&store, "no-delete", "string", "\"DELETE\"", "deny");
        save_rule(&store, "ask-http", "string", "http_request", "ask");
        assert!(matches!(
            gate_tool_call(&store, "http_request", &args, "agent"),
            Some(PolicyDecision::Deny { .. })
        ));
        assert!(matches!(
            gate_tool_call(&store, "http_request", &json!({ "method": "GET" }), "agent"),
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

        let err = save("string", "hello", "dney").expect_err("typo action");
        assert!(err.contains("'allow', 'ask', or 'deny'"), "{err}");
        let err = save("regx", "hello", "deny").expect_err("typo kind");
        assert!(err.contains("'string', 'regex', or 'argv_prefix'"), "{err}");
        assert!(save("regex", "hel(", "deny").is_err(), "uncompilable regex");
        assert!(save("string", "  ", "deny").is_err(), "empty pattern");
        assert!(store.list_approval_rules().expect("list").is_empty());

        save("string", "hello", "deny").expect("valid rule");
        assert!(matches!(
            gate_command(&store, "echo hello", "operator"),
            PolicyDecision::Deny { .. }
        ));
    }
}

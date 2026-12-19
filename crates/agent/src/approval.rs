//! Which agent tool calls ask the operator: the chat's approval mode and the operator's saved
//! approval rules. Shared by the desktop's interactive runs and by jobs in the daemon.

use std::collections::BTreeSet;

use domain::WorkspaceStore;
use policy::{
    ApprovalMatchKind, ApprovalRule, ApprovalRuleAction, ApprovalRuleMatch, PolicyDecision,
    evaluate_tool_call_rules,
};
use serde::{Deserialize, Serialize};

use crate::autonomous::tool_reaches_target;

/// How much of a run the operator wants to confirm.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalMode {
    /// Ask before tools that can send traffic to the target.
    #[default]
    AskTargets,
    AskAll,
    Auto,
}

impl ApprovalMode {
    pub const ALL: [ApprovalMode; 3] = [Self::AskTargets, Self::AskAll, Self::Auto];

    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::AskTargets => "Ask targets",
            Self::AskAll => "Ask all",
            Self::Auto => "Auto",
        }
    }

    #[must_use]
    pub const fn hint(self) -> &'static str {
        match self {
            Self::AskTargets => "Ask before a tool reaches the target",
            Self::AskAll => "Ask before every tool",
            Self::Auto => "Run tools without asking",
        }
    }
}

/// Outcome of evaluating a tool call against saved approval rules and the approval mode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ToolGateOutcome {
    Allow,
    Ask,
    Deny(String),
}

/// Pure gate decision for an autonomous tool call.
///
/// Saved approval rules can only tighten: `Deny` rejects immediately and `RequireApproval`
/// always asks. An `Allow` rule does not skip the approval mode because arguments are generated
/// by the model and may be steered by target responses.
///
/// `tainted` is set for a call that can change state in a run where a tool result held
/// instruction-like content. It asks whatever the approval mode or an earlier "always allow"
/// says; a saved `Deny` still wins.
#[must_use]
pub fn evaluate_tool_gate(
    ruled: Option<PolicyDecision>,
    approval_mode: ApprovalMode,
    always_allowed: &BTreeSet<String>,
    tool_name: &str,
    tainted: bool,
) -> ToolGateOutcome {
    match ruled {
        Some(PolicyDecision::Deny { reason }) => ToolGateOutcome::Deny(format!(
            "Blocked by the operator's approval rules: {reason}"
        )),
        Some(PolicyDecision::RequireApproval { .. }) => ToolGateOutcome::Ask,
        Some(PolicyDecision::Allow) | None if tainted => ToolGateOutcome::Ask,
        Some(PolicyDecision::Allow) | None => {
            let needs_prompt = match approval_mode {
                ApprovalMode::Auto => false,
                ApprovalMode::AskAll => true,
                ApprovalMode::AskTargets => tool_reaches_target(tool_name),
            };
            if needs_prompt && !always_allowed.contains(tool_name) {
                ToolGateOutcome::Ask
            } else {
                ToolGateOutcome::Allow
            }
        }
    }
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

fn rule_decision(m: ApprovalRuleMatch) -> PolicyDecision {
    match m.action {
        ApprovalRuleAction::Deny => PolicyDecision::Deny { reason: m.reason },
        ApprovalRuleAction::Ask => PolicyDecision::RequireApproval { reason: m.reason },
        ApprovalRuleAction::Allow => PolicyDecision::Allow,
    }
}

/// Decide a tool call by the saved rules; `None` when no rule matched. Rules that cannot be
/// read ask instead of letting the call through.
#[must_use]
pub fn decide_tool_call(
    store: &WorkspaceStore,
    tool_name: &str,
    input: &str,
) -> Option<PolicyDecision> {
    match load_rules(store) {
        Ok(rules) => evaluate_tool_call_rules(tool_name, input, &rules).map(rule_decision),
        Err(e) => Some(PolicyDecision::RequireApproval {
            reason: format!("approval rules could not be read ({e}); asking instead"),
        }),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use domain::ApprovalRuleRecord;
    use serde_json::json;

    use super::*;

    fn gate(
        ruled: Option<PolicyDecision>,
        mode: ApprovalMode,
        always: &BTreeSet<String>,
        tool: &str,
    ) -> ToolGateOutcome {
        evaluate_tool_gate(ruled, mode, always, tool, false)
    }

    #[test]
    fn approval_mode_and_saved_rules_gate_tool_calls() {
        let empty = BTreeSet::new();
        let allowed_set = BTreeSet::from(["http_request".to_string()]);

        assert_eq!(
            gate(None, ApprovalMode::Auto, &empty, "http_request"),
            ToolGateOutcome::Allow
        );
        assert_eq!(
            gate(None, ApprovalMode::AskTargets, &empty, "http_request"),
            ToolGateOutcome::Ask
        );
        assert_eq!(
            gate(None, ApprovalMode::AskTargets, &empty, "search_traffic"),
            ToolGateOutcome::Allow
        );
        assert_eq!(
            gate(None, ApprovalMode::AskTargets, &allowed_set, "http_request"),
            ToolGateOutcome::Allow
        );
        assert_eq!(
            gate(None, ApprovalMode::AskAll, &empty, "search_traffic"),
            ToolGateOutcome::Ask
        );

        // Saved rules can only tighten: Deny always blocks, Ask always asks (even in Auto or
        // always_allowed), and Allow never overrides AskTargets/AskAll.
        assert!(matches!(
            gate(
                Some(PolicyDecision::Deny {
                    reason: "no deletes".into()
                }),
                ApprovalMode::Auto,
                &allowed_set,
                "http_request",
            ),
            ToolGateOutcome::Deny(_)
        ));
        assert_eq!(
            gate(
                Some(PolicyDecision::RequireApproval {
                    reason: "confirm".into()
                }),
                ApprovalMode::Auto,
                &allowed_set,
                "http_request",
            ),
            ToolGateOutcome::Ask
        );
        assert_eq!(
            gate(
                Some(PolicyDecision::Allow),
                ApprovalMode::AskAll,
                &empty,
                "http_request",
            ),
            ToolGateOutcome::Ask
        );
    }

    #[test]
    fn a_saved_deny_rule_rejects_without_a_prompt_and_a_require_rule_always_asks() {
        let store = WorkspaceStore::open_in_memory().expect("store");
        let rule = |id: &str, pattern: &str, action: &str| ApprovalRuleRecord {
            id: id.into(),
            name: id.into(),
            enabled: true,
            match_kind: "string".into(),
            pattern: pattern.into(),
            action: action.into(),
            created_at_ms: 1,
        };
        store
            .upsert_approval_rule(&rule("deny-delete", "\"DELETE\"", "deny"))
            .unwrap();
        store
            .upsert_approval_rule(&rule("ask-get", "\"GET\"", "ask"))
            .unwrap();
        let delete = json!({ "method": "DELETE", "url": "http://127.0.0.1:3000/items/1" });
        let get = json!({ "method": "GET", "url": "http://127.0.0.1:3000/items/1" });
        assert!(matches!(
            gate(
                decide_tool_call(&store, "http_request", &delete.to_string()),
                ApprovalMode::Auto,
                &BTreeSet::new(),
                "http_request"
            ),
            ToolGateOutcome::Deny(_)
        ));
        assert_eq!(
            gate(
                decide_tool_call(&store, "http_request", &get.to_string()),
                ApprovalMode::Auto,
                &BTreeSet::new(),
                "http_request"
            ),
            ToolGateOutcome::Ask
        );
    }
}

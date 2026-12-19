//! The approver of a background job. It never waits for a person: a call that needs an answer
//! is parked in the workspace's approval inbox and the job goes on.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use agent::{
    ApprovalMode, ToolApproval, ToolApprover, ToolCall, ToolDecision, ToolGateOutcome,
    decide_tool_call, effect_ask_reason, evaluate_tool_gate, tool_effect,
};
use domain::ApprovalState;
use policy::{ApprovalRuleAction, Engagement, PolicyDecision, ScopePolicy};

use crate::runtime::WorkspaceRuntime;

pub(crate) fn parse_mode(raw: Option<&str>) -> ApprovalMode {
    match raw {
        Some("ask_all") => ApprovalMode::AskAll,
        Some("auto") => ApprovalMode::Auto,
        _ => ApprovalMode::AskTargets,
    }
}

pub(crate) struct JobApprover {
    pub runtime: Arc<WorkspaceRuntime>,
    pub job_id: String,
    pub mode: ApprovalMode,
    /// `None` never expires.
    pub ttl: Option<Duration>,
    pub engagement: Option<Arc<Engagement>>,
    pub scope: ScopePolicy,
}

impl JobApprover {
    pub(crate) fn into_approver(self) -> ToolApprover {
        let me = Arc::new(self);
        Arc::new(move |approval: ToolApproval| {
            let me = Arc::clone(&me);
            Box::pin(async move { me.decide(&approval) })
        })
    }

    fn decide(&self, approval: &ToolApproval) -> ToolDecision {
        let call = &approval.call;
        let ruled = decide_tool_call(&self.runtime.store, &call.name, &call.arguments.to_string());
        let rule_action = match &ruled {
            Some(PolicyDecision::Allow) => Some(ApprovalRuleAction::Allow),
            Some(PolicyDecision::Deny { .. }) => Some(ApprovalRuleAction::Deny),
            Some(PolicyDecision::RequireApproval { .. }) | None => None,
        };
        let rule_reason = match &ruled {
            Some(PolicyDecision::RequireApproval { reason }) => Some(reason.clone()),
            _ => None,
        };
        // A run tainted by instruction-like tool output asks for every call that changes state,
        // whatever the mode or a saved Allow rule says; only a Deny rule is final.
        let tainted = approval.taint.as_ref().map(|t| {
            format!(
                "the run is tainted: a result of `{}` held instruction-like content ({}: {})",
                t.tool,
                t.rule.as_str(),
                t.excerpt
            )
        });
        let outcome = match (
            evaluate_tool_gate(ruled, self.mode, &BTreeSet::new(), &call.name),
            &tainted,
        ) {
            (ToolGateOutcome::Allow, Some(_)) => ToolGateOutcome::Ask,
            (outcome, _) => outcome,
        };
        let rule_reason = rule_reason.or(tainted.clone());
        match outcome {
            ToolGateOutcome::Deny(message) => ToolDecision::Reject {
                message: Some(message),
            },
            ToolGateOutcome::Ask => match rule_reason {
                Some(reason) => self.park(call, &reason, "rule"),
                None => self.park(call, self.mode.hint(), "mode"),
            },
            // Even a run that asks for nothing asks when the engagement says to.
            ToolGateOutcome::Allow => match self
                .engagement
                .as_deref()
                .and_then(|e| effect_ask_reason(call, e, &self.scope, rule_action))
            {
                Some(reason) => self.park(call, &reason, "effect"),
                None => ToolDecision::Allow,
            },
        }
    }

    fn park(&self, call: &ToolCall, reason: &str, origin: &str) -> ToolDecision {
        let requested = self.runtime.inbox.request(
            &self.job_id,
            call,
            reason,
            origin,
            tool_effect(call),
            self.ttl,
        );
        let requested = match requested {
            Ok(r) => r,
            // A request that cannot be recorded is not a yes.
            Err(e) => {
                return ToolDecision::Reject {
                    message: Some(format!("the approval request could not be recorded: {e}")),
                };
            }
        };
        match requested.row.state {
            ApprovalState::Pending => ToolDecision::Deferred {
                approval_id: requested.row.id,
                already_pending: requested.duplicate,
            },
            // The same call was asked before (a restart replayed it) and answered.
            ApprovalState::Approved => ToolDecision::Allow,
            ApprovalState::Rejected | ApprovalState::Expired | ApprovalState::Cancelled => {
                ToolDecision::Reject {
                    message: Some(requested.row.message.unwrap_or_else(|| {
                        format!("the request was {}", requested.row.state.as_str())
                    })),
                }
            }
        }
    }
}

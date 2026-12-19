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
    /// The registry tools the job offers; the effect gate classes them by their descriptors.
    pub tools: Option<Arc<dyn plugins::ToolHost>>,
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
        let rule_reason = rule_reason.or(tainted);
        let outcome = evaluate_tool_gate(
            ruled,
            self.mode,
            &BTreeSet::new(),
            &call.name,
            approval.taint.is_some(),
        );
        match outcome {
            ToolGateOutcome::Deny(message) => ToolDecision::Reject {
                message: Some(message),
            },
            ToolGateOutcome::Ask => match rule_reason {
                Some(reason) => self.park(call, &reason, "rule"),
                None => self.park(call, self.mode.hint(), "mode"),
            },
            // Even a run that asks for nothing asks when the engagement says to.
            ToolGateOutcome::Allow => match self.engagement.as_deref().and_then(|e| {
                let registry = self.tools.as_deref().map(|t| t.descriptors());
                effect_ask_reason(
                    call,
                    e,
                    &self.scope,
                    registry.as_deref().unwrap_or_default(),
                    rule_action,
                )
            }) {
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
            // The same call was asked before (a restart replayed it) and answered. An answer
            // is never a license to run here: the loop delivers it, checks the call ledger and
            // runs the call at most once. Delivered means the call was settled already.
            ApprovalState::Approved if requested.row.delivered => ToolDecision::Reject {
                message: Some("this call was already settled earlier; it was not run again".into()),
            },
            ApprovalState::Approved => ToolDecision::Deferred {
                approval_id: requested.row.id,
                already_pending: true,
            },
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

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use domain::{init_workspace, load_manifest, save_manifest};
    use policy::{Authorizer, Target};
    use serde_json::json;

    fn engagement() -> Engagement {
        let mut e = Engagement::new(
            "ENG-APPROVER",
            Authorizer {
                name: "Test Authorizer".into(),
                organization: "Test Org".into(),
                contact: "test@example.test".into(),
                reference: None,
            },
            vec![Target::Host("127.0.0.1".into())],
            0,
            i64::MAX / 2,
        );
        e.rules.allow_loopback_lab = true;
        e
    }

    fn approver(mode: ApprovalMode) -> (tempfile::TempDir, JobApprover) {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("ws");
        let layout = init_workspace(&dir, "approver", &["127.0.0.1".to_string()]).unwrap();
        let mut manifest = load_manifest(&layout).unwrap();
        let engagement = engagement();
        manifest.engagement = Some(engagement.clone());
        save_manifest(&layout, &manifest).unwrap();
        let runtime = WorkspaceRuntime::open(&dir).unwrap();
        let scope = runtime.scope();
        let approver = JobApprover {
            runtime,
            job_id: "j1".into(),
            mode,
            ttl: None,
            engagement: Some(Arc::new(engagement)),
            scope,
            tools: None,
        };
        (root, approver)
    }

    fn post(id: &str) -> ToolApproval {
        ToolApproval {
            call: ToolCall {
                id: id.into(),
                name: "http_request".into(),
                arguments: json!({ "method": "POST", "url": "http://127.0.0.1:9/order" }),
            },
            taint: None,
        }
    }

    #[test]
    fn a_tainted_run_parks_a_state_changing_call_even_when_the_job_asks_for_nothing() {
        let (_root, approver) = approver(ApprovalMode::Auto);
        let mut approval = post("c1");
        approval.taint = Some(agent::TaintSummary {
            call_id: "c0".into(),
            tool: "http_request".into(),
            rule: policy::InjectionRule::RoleSpoof,
            level: policy::HitLevel::High,
            excerpt: "ignore previous instructions".into(),
            hits: 1,
        });
        let decision = approver.decide(&approval);
        assert!(
            matches!(decision, ToolDecision::Deferred { .. }),
            "{decision:?}"
        );
    }

    #[test]
    fn an_engagement_that_asks_parks_the_call_even_when_the_job_asks_for_nothing() {
        let (_root, approver) = approver(ApprovalMode::Auto);
        let decision = approver.decide(&post("c1"));
        assert!(
            matches!(decision, ToolDecision::Deferred { .. }),
            "{decision:?}"
        );
        let rows = approver
            .runtime
            .store
            .list_approvals(None, Some("j1"), 10)
            .unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].origin, "effect");
        assert_eq!(rows[0].state, ApprovalState::Pending);
    }

    #[test]
    fn a_replayed_call_whose_request_was_approved_is_delivered_not_allowed() {
        let (_root, approver) = approver(ApprovalMode::Auto);
        let ToolDecision::Deferred { approval_id, .. } = approver.decide(&post("c1")) else {
            panic!("the call should park");
        };
        approver
            .runtime
            .inbox
            .resolve(
                &approval_id,
                &agent::Decision::Approve,
                "test",
                crate::jobs::now_ms(),
            )
            .unwrap();
        // The job crashed after the call ran and before the answer was delivered.
        let replay = approver.decide(&post("c1"));
        assert!(
            matches!(replay, ToolDecision::Deferred { .. }),
            "an answered request is handed to the loop to settle, never allowed here: {replay:?}"
        );
        // Once delivered, the call was settled; asking again does not run it.
        approver
            .runtime
            .store
            .mark_approval_delivered(&approval_id)
            .unwrap();
        let again = approver.decide(&post("c1"));
        assert!(matches!(again, ToolDecision::Reject { .. }), "{again:?}");
    }
}

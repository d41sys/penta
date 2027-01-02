//! Whether one tool call of a run may change or delete data, decided before it runs. The
//! answer travels as the call's [`ScopePolicy`] to the senders, which check each request
//! against it ([`ScopePolicy::check_agent_send`]).

use std::sync::Arc;

use domain::WorkspaceStore;
use policy::{
    AgentGrants, ApprovalRuleAction, Effect, ScopePolicy, evaluate_tool_call_rules, request_doubt,
    request_effect, rule_grants_write,
};
use serde_json::Value;

use crate::autonomous::{ToolCall, ToolDecision, tool_reaches_target};

/// The headers and body of the request `args` names.
fn parts(args: &Value) -> (impl Iterator<Item = (&str, &str)>, &str) {
    let headers = args
        .get("headers")
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
        .filter_map(|(name, value)| Some((name.as_str(), value.as_str()?)));
    let body = args.get("body").and_then(Value::as_str).unwrap_or_default();
    (headers, body)
}

/// The request `args` names, when they name a URL: its effect, method and that URL.
fn request(args: &Value) -> Option<(Effect, &str, &str)> {
    let url = args.get("url")?.as_str()?;
    let method = args.get("method").and_then(Value::as_str).unwrap_or("GET");
    let (headers, body) = parts(args);
    Some((
        request_effect(method, url, headers, body.as_bytes()),
        method,
        url,
    ))
}

/// The requests a call's arguments hold, or the arguments themselves.
fn argument_sets(call: &ToolCall) -> impl Iterator<Item = &Value> {
    ["attack", "control"]
        .iter()
        .filter_map(|key| call.arguments.get(*key))
        .chain([&call.arguments])
}

/// Why a request `call` asks for could not be read, when one could not: what a person is told
/// with the question.
#[must_use]
pub fn tool_call_doubt(call: &ToolCall) -> Option<String> {
    argument_sets(call).find_map(|args| {
        let (headers, body) = parts(args);
        request_doubt(headers, body.as_bytes())
    })
}

/// What a call's arguments ask to send: each request's effect, method and URL.
#[must_use]
pub fn call_requests(call: &ToolCall) -> Vec<(Effect, &str, &str)> {
    argument_sets(call).filter_map(request).collect()
}

/// Whether `call` asks for a request that deletes data. An approver answers such a call with
/// [`ToolDecision::AllowDestroy`] only when a person allowed exactly that.
#[must_use]
pub fn tool_call_deletes(call: &ToolCall) -> bool {
    call_requests(call)
        .iter()
        .any(|(effect, ..)| *effect == Effect::Destroy)
}

/// The policy the sends of `call` run under, or why the call may not run at all. `decision` is
/// the approver's yes, `None` when the run has no approver.
pub(crate) fn call_policy(
    policy: &ScopePolicy,
    grants: &AgentGrants,
    store: &WorkspaceStore,
    call: &ToolCall,
    decision: Option<&ToolDecision>,
) -> Result<ScopePolicy, String> {
    let rules: Arc<[_]> = match plugins::load_approval_rules(store) {
        Ok(rules) => rules.into(),
        Err(e) if tool_reaches_target(&call.name) => {
            return Err(format!(
                "Not run: the approval rules could not be read ({e})."
            ));
        }
        Err(_) => Arc::from([]),
    };
    let matched = evaluate_tool_call_rules(&call.name, &call.arguments.to_string(), &rules);
    if let Some(m) = &matched
        && m.action == ApprovalRuleAction::Deny
    {
        return Err(format!(
            "Blocked by the operator's approval rules: {}. The tool did not run.",
            m.reason
        ));
    }
    let mut gated = policy.with_agent_gate(&call.name, Arc::clone(&rules), grants.clone());
    let requests = call_requests(call);
    let allow = |gated: &mut ScopePolicy, up_to: Effect| {
        for (effect, _, url) in &requests {
            if *effect <= up_to {
                gated.agent_allow(*effect, url);
            }
        }
    };
    match (decision, matched.map(|m| (m.action, m.reason))) {
        (Some(ToolDecision::AllowDestroy), _) => allow(&mut gated, Effect::Destroy),
        (Some(_), _) => allow(&mut gated, Effect::Write),
        // The rule wants a person's yes: only a grant given for this run stands in for one.
        (None, Some((ApprovalRuleAction::Ask, reason)))
            if requests.is_empty()
                || requests.iter().any(|(effect, _, url)| {
                    *effect == Effect::Read || !gated.agent_granted(*effect, url)
                }) =>
        {
            return Err(format!(
                "Not run: {reason}, and nobody can be asked in this run."
            ));
        }
        // With nobody to ask, allow rules grant a write only by the requests themselves, and
        // only when they cover every one that changes data: a grant is for a whole host.
        (None, _) => {
            let ruled = requests.iter().all(|(effect, method, url)| {
                *effect != Effect::Write || rule_grants_write(method, url, &rules)
            });
            if ruled {
                allow(&mut gated, Effect::Write);
            }
        }
    }
    Ok(gated)
}

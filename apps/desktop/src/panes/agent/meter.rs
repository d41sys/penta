//! The context meter: what the next message would send, counted from the request itself (the
//! messages and tool definitions `agent::preview_request` builds for it, as the provider
//! gets them), against what one run may spend (Settings > Agents > Run limits).

use std::sync::Arc;

use agent::{
    AgentMessage, LlmProviderKind, ModelLimits, ReasoningEffort, RequestPreview,
    estimate_request_tokens, preview_request, request_body,
};

use super::autonomous::{FALLBACK_MODEL, RunPlan, plan_for, run_config};
use super::limits::RunLimits;
use super::model::Backend;
use crate::App;
use crate::host::Host;

/// What the next request weighs, in tokens (a quarter of its bytes), by what it holds.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Meter {
    /// `None` when there is nothing to count: an ACP agent keeps its own context, or no model is
    /// linked.
    pub used: Option<u64>,
    /// What one run may spend: the token limit of Settings > Agents > Run limits.
    pub limit: u64,
    /// The share of `used` by what holds it; the parts add up to it.
    pub parts: Vec<(&'static str, u64)>,
    /// The workspace's data stays local, which the composer says.
    pub local_only: bool,
    generation: u64,
}

/// The model's side of the count: who is called, with what.
#[derive(Debug, Clone)]
pub struct Target {
    pub kind: LlmProviderKind,
    pub model: String,
    pub limits: agent::ModelLimits,
    pub effort: Option<ReasoningEffort>,
}

/// The catalog key of a part's name.
pub fn part_key(name: &str) -> &'static str {
    match name {
        "Instructions" => "agent.meter.instructions",
        "Tool definitions" => "agent.meter.tools",
        "Conversation" => "agent.meter.conversation",
        "Attachments" => "agent.meter.attachments",
        _ => "agent.meter.overhead",
    }
}

/// Counts the request `plan` would send to `target`.
pub fn count(host: &Host, plan: &RunPlan, target: &Target) -> Meter {
    let goal_mode = plan.goal.is_some() && plan.setup.mode.acts();
    let config = run_config(host, "meter".to_string(), goal_mode);
    let options = plan.options(&host.workspace_dir);
    let RequestPreview { messages, tools } = preview_request(
        &config,
        &plan.objective,
        &host.store,
        &options,
        Some(&host.vault),
    );
    let weigh = |messages: &[AgentMessage], tools: &[agent::ToolSchema]| {
        estimate_request_tokens(&request_body(
            target.kind,
            &target.model,
            target.limits,
            target.effort,
            messages,
            tools,
        ))
    };
    let used = weigh(&messages, &tools);
    let base = weigh(&[], &[]);
    let (system, rest) = match messages.split_first() {
        Some((first @ AgentMessage::System { .. }, rest)) => (std::slice::from_ref(first), rest),
        _ => (&[][..], &messages[..]),
    };
    let system_tokens = weigh(system, &[]).saturating_sub(base);
    let conversation = weigh(rest, &[]).saturating_sub(base);
    let tool_tokens = weigh(&[], &tools).saturating_sub(base);
    let attached: u64 = options
        .context_documents
        .iter()
        .map(|d| (d.name.len() + d.text.len()) as u64)
        .sum::<u64>()
        .div_ceil(4)
        .min(system_tokens);
    let counted = system_tokens + conversation + tool_tokens;
    let parts = vec![
        ("Instructions", system_tokens - attached),
        ("Tool definitions", tool_tokens),
        ("Conversation", conversation),
        ("Attachments", attached),
        ("Request overhead", used.saturating_sub(counted)),
    ];
    // Rounding each part up can put them over the total; the total is what is counted.
    let sum: u64 = parts.iter().map(|(_, n)| n).sum();
    let mut parts = parts;
    if sum > used
        && let Some(overhead) = parts.last_mut()
    {
        overhead.1 = 0;
        let rest: u64 = parts.iter().map(|(_, n)| n).sum();
        if rest > used
            && let Some(conv) = parts.iter_mut().find(|(name, _)| *name == "Conversation")
        {
            conv.1 = conv.1.saturating_sub(rest - used);
        }
    }
    let limits = RunLimits::load(&host.store).unwrap_or_default();
    Meter {
        used: Some(used),
        limit: if goal_mode {
            limits.goal_tokens
        } else {
            limits.tokens
        },
        parts,
        local_only: host.store.local_only().on,
        generation: 0,
    }
}

/// Counts the next request again, off the UI thread: the setup, the attachments, the thread or
/// the words in the composer changed. A count that comes back after a newer one started is
/// dropped.
pub fn refresh(app: &mut App) {
    let a = &mut app.agent.autonomous;
    a.meter.generation += 1;
    let generation = a.meter.generation;
    let setup = a.setup().clone();
    let effort = setup.effort.reasoning();
    // With no provider linked a send falls back to local Ollama; the count is of that request.
    let target = (!setup.backend.as_ref().is_some_and(Backend::is_acp)).then(|| {
        app.agent
            .linked
            .provider_for(setup.backend.as_ref())
            .map_or_else(
                || Target {
                    kind: LlmProviderKind::Ollama,
                    model: FALLBACK_MODEL.to_string(),
                    limits: ModelLimits::for_model(LlmProviderKind::Ollama, FALLBACK_MODEL),
                    effort,
                },
                |p| Target {
                    kind: p.profile_kind(),
                    model: p.model.clone(),
                    limits: ModelLimits::for_model(p.profile_kind(), &p.model),
                    effort,
                },
            )
    });
    let (Some(target), Some(host)) = (target, app.host.clone()) else {
        let a = &mut app.agent.autonomous;
        a.meter.used = None;
        a.meter.parts.clear();
        return;
    };
    let plan = plan_for(app, &app.agent.autonomous.prompt_text);
    app.spawn(
        async move {
            let host: Arc<Host> = host;
            tokio::task::spawn_blocking(move || count(&host, &plan, &target))
                .await
                .ok()
        },
        move |app, _, counted| {
            let m = &mut app.agent.autonomous.meter;
            if m.generation == generation
                && let Some(counted) = counted
            {
                *m = Meter {
                    generation,
                    ..counted
                };
            }
        },
    );
}

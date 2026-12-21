//! The independent reviewer and the model of each specialist, as the desktop picks them from
//! Settings > Agents.

use std::sync::Arc;

use agent::{
    AutonomousContext, AutonomousRunOptions, BackendFactory, LlmBackend, LlmPoolEntry, ModelRole,
    RefuteOptions, RefutePolicy, RefuterConfig, review_stored_finding,
};
use domain::FindingRefutationRecord;

use super::autonomous::resolve_provider;
use super::model::Backend;
use super::settings;
use crate::host::Host;

/// The pool entry of the linked provider `id`; an error when it is no longer linked.
fn entry_of(host: &Host, id: &str) -> Result<LlmPoolEntry, String> {
    resolve_provider(host, Some(&Backend::Provider(id.to_string()))).map(|r| r.entry)
}

/// The reviewer of a run whose finder uses `finder`: the provider chosen in Settings, else the
/// finder's own model. `None` when the review policy is off.
pub(crate) fn reviewer_options(
    host: &Host,
    finder: &LlmPoolEntry,
) -> Result<Option<Arc<RefuteOptions>>, String> {
    let policy = RefutePolicy::load(&host.store).map_err(|e| e.to_string())?;
    if policy == RefutePolicy::Off {
        return Ok(None);
    }
    Ok(Some(Arc::new(options_with(host, finder, policy)?)))
}

fn options_with(
    host: &Host,
    finder: &LlmPoolEntry,
    policy: RefutePolicy,
) -> Result<RefuteOptions, String> {
    // The reviewer thinks hard: its own provider, else the reasoning one, else the finder's.
    let saved = settings::load_settings(host)?;
    let entry = match [&saved.reviewer_provider, &saved.reasoning_provider]
        .into_iter()
        .find(|id| !id.is_empty())
    {
        Some(id) => entry_of(host, id)?,
        None => finder.clone(),
    };
    let pool = settings::llm_pool(host, vec![entry], ModelRole::Reasoning);
    pool.check_role(ModelRole::Reasoning)
        .map_err(|e| format!("The reviewer model cannot be used: {e}"))?;
    Ok(RefuteOptions {
        reviewer: Arc::new(pool),
        config: RefuterConfig {
            policy,
            ..RefuterConfig::default()
        },
    })
}

/// Have the reviewer try to refute the stored finding `finding_id` now. An explicit challenge
/// runs even when the policy is off.
pub(crate) async fn challenge(
    host: Arc<Host>,
    finding_id: String,
) -> Result<FindingRefutationRecord, String> {
    let engagement = super::autonomous::engagement_refusal(&host);
    if let Some(why) = engagement {
        return Err(why);
    }
    let finder = {
        let host = Arc::clone(&host);
        tokio::task::spawn_blocking(move || {
            let finder = resolve_provider(&host, None)?.entry;
            let policy = match RefutePolicy::load(&host.store).map_err(|e| e.to_string())? {
                RefutePolicy::Off => RefutePolicy::Advisory,
                other => other,
            };
            options_with(&host, &finder, policy)
        })
        .await
        .map_err(|e| e.to_string())??
    };
    let policy = host.scope.lock().await.clone();
    let vault = host.vault.lock().await.clone();
    let pacer = Arc::new(host.pacer.lock().await.clone());
    // Like an agent run, the review goes out through its own port on the recording proxy. With
    // the proxy running and no port to be had, it does not go out at all.
    let job = host
        .job_port(
            &format!("review-{finding_id}-{}", crate::host::now_ms()),
            &[],
        )
        .await;
    if job.is_none() && host.proxy.lock().await.is_some() {
        return Err(
            "The recording proxy is running but a port for this review could not be opened, so the review would bypass it. Try again."
                .to_string(),
        );
    }
    let proxy_url = job
        .as_ref()
        .and_then(|j| j.addr())
        .map(|a| format!("http://{a}"));
    let ctx = AutonomousContext {
        policy: &policy,
        store: &host.store,
        blobs: Some(&host.blobs),
        bus: &host.bus,
        vault: &vault,
        vault_broker: None,
        proxy_url: proxy_url.as_deref(),
    };
    let inherit = AutonomousRunOptions {
        engagement: crate::host::workspace_engagement(&host.workspace_dir),
        pacer: Some(pacer),
        ..AutonomousRunOptions::default()
    };
    review_stored_finding(&finder, &ctx, &inherit, &finding_id)
        .await
        .map_err(|e| e.to_string())
}

/// Opens each specialist's model: the reasoning provider for the roles that think hardest, the
/// run's own model for the rest.
pub(super) fn specialist_backends(
    host: Arc<Host>,
    run_entry: LlmPoolEntry,
    effort: Option<agent::ReasoningEffort>,
) -> Result<BackendFactory, String> {
    let saved = settings::load_settings(&host)?;
    let pick = |id: &str| (!id.is_empty()).then(|| entry_of(&host, id)).transpose();
    let reasoning_entry = pick(&saved.reasoning_provider)?;
    let smol_entry = pick(&saved.smol_provider)?;
    Ok(Arc::new(move |profile| {
        let primary = match (profile.model_role, &reasoning_entry, &smol_entry) {
            (ModelRole::Reasoning, Some(entry), _) | (ModelRole::Smol, _, Some(entry)) => {
                entry.clone()
            }
            _ => run_entry.clone(),
        };
        let pool = settings::llm_pool(
            &host,
            settings::llm_pool_entries(&host, primary),
            profile.model_role,
        )
        .with_reasoning_effort(effort);
        pool.check_role(profile.model_role)?;
        Ok(Arc::new(pool) as Arc<dyn LlmBackend>)
    }))
}

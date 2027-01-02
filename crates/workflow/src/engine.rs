//! Checkpointed Hybrid DAG + Bounded AI Workflow Execution Engine.
//!
//! Features:
//! - Topological DAG execution with pause/resume checkpoints (`WorkflowRunState`)
//! - Hard `passive_only_lock` enforcement (NIST SP 800-82 Rev. 3)
//! - White-Box source/route correlation + live Black-Box Tier-0/PoC verification (*Shannon*/*Strix* pattern)
//! - Mandatory `SecretScanner` Export Redaction Gate (`penta-protect`)
//! - Guaranteed `cleanup_hook` execution even on block, pause, or failure

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use agent::{AutonomousConfig, LlmBackend, ProxyRoute, list_playbook_skills, run_autonomous_loop};
use domain::{
    Actor, AssetKind, AssetNode, BlobStore, EventBus, EventKind, ExplorationKind, ExplorationNode,
    ExplorationStatus, WorkflowRunRow, WorkspaceStore,
};
use plugins::{PluginRegistry, RunnerError, run_tier0_http_probe};
use policy::{ActionRisk, PolicyDecision, ScopePolicy, generate_run_nonce};
use protect::{AgentVaultBroker, PathScan, ScanSurface, SecretScanner};
use proxy::Upstream;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::json;
use thiserror::Error;

use crate::diff::{ReconDeltaReport, ReconSnapshot, compute_recon_delta};
use crate::distiller::{DEFAULT_MAX_EXCERPT_CHARS, distill_tool_output};
use crate::spec::{WorkflowMode, WorkflowNodeKind, WorkflowSpec, WorkflowSpecError};

#[derive(Debug, Error)]
pub enum WorkflowEngineError {
    #[error("{0}")]
    Stopped(#[from] policy::stop::Stopped),
    #[error("invalid workflow spec: {0}")]
    Spec(#[from] WorkflowSpecError),
    #[error("storage error: {0}")]
    Store(String),
    #[error(
        "checkpoint workflow_id mismatch: checkpoint belongs to '{checkpoint_workflow_id}', expected '{spec_workflow_id}'"
    )]
    WorkflowIdMismatch {
        checkpoint_workflow_id: String,
        spec_workflow_id: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkflowRunStatus {
    Queued,
    Running,
    WaitingApproval,
    Completed,
    Blocked,
    Failed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeExecutionStatus {
    Pending,
    Completed,
    WaitingApproval,
    Blocked,
    Skipped,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeExecutionRecord {
    pub node_id: String,
    pub kind: WorkflowNodeKind,
    pub status: NodeExecutionStatus,
    pub summary: String,
    pub finished_at_ms: u64,
}

/// Resumable checkpoint snapshot for a workflow execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkflowRunState {
    pub run_id: String,
    pub workflow_id: String,
    pub status: WorkflowRunStatus,
    pub pending_approval_node: Option<String>,
    pub passive_only_enforced: bool,
    pub cleanup_executed: bool,
    pub discovered_routes: usize,
    pub secret_hits_count: usize,
    pub verified_findings_count: usize,
    pub redacted_report_markdown: Option<String>,
    pub delta_report: Option<ReconDeltaReport>,
    pub node_records: BTreeMap<String, NodeExecutionRecord>,
}

/// Runtime inputs supplied to execute or resume a workflow DAG.
#[derive(Debug, Clone, Default)]
pub struct WorkflowRunContext {
    pub target_url: Option<String>,
    pub source_repo_dir: Option<PathBuf>,
    pub workspace_dir: Option<PathBuf>,
    pub proxy_url: Option<String>,
    pub baseline_snapshot: Option<ReconSnapshot>,
    pub current_snapshot: Option<ReconSnapshot>,
    /// Node IDs explicitly approved by the operator to cross `ApprovalGate` or intrusive boundaries.
    pub approved_nodes: BTreeSet<String>,
}

/// Typed cleanup callback invoked by the engine's mandatory `cleanup_hook` on every
/// terminal exit, early store error, or future cancellation/drop.
#[derive(Clone)]
pub struct WorkflowCleanupHook {
    callback: Arc<dyn Fn(&WorkflowRunState) + Send + Sync>,
}

impl std::fmt::Debug for WorkflowCleanupHook {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WorkflowCleanupHook")
            .field("callback", &"<fn(&WorkflowRunState)>")
            .finish()
    }
}

impl WorkflowCleanupHook {
    #[must_use]
    pub fn new<F>(callback: F) -> Self
    where
        F: Fn(&WorkflowRunState) + Send + Sync + 'static,
    {
        Self {
            callback: Arc::new(callback),
        }
    }

    pub fn invoke(&self, state: &WorkflowRunState) {
        (self.callback)(state);
    }
}

/// Bundled runtime dependencies for executing a workflow DAG with optional LLM backend,
/// Zero-Leak Vault Broker, plugin registry, and mandatory cleanup rollback callback.
pub struct WorkflowRuntime<'a> {
    pub policy: &'a ScopePolicy,
    pub store: &'a WorkspaceStore,
    pub blobs: Option<&'a BlobStore>,
    pub bus: &'a EventBus,
    pub vault: &'a AgentVaultBroker,
    pub llm_backend: Option<&'a dyn LlmBackend>,
    pub registry: Option<&'a PluginRegistry>,
    pub cleanup_hook: Option<WorkflowCleanupHook>,
}

impl std::fmt::Debug for WorkflowRuntime<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WorkflowRuntime")
            .field("policy", &self.policy)
            .field("has_blobs", &self.blobs.is_some())
            .field("has_llm_backend", &self.llm_backend.is_some())
            .field("has_registry", &self.registry.is_some())
            .field("cleanup_hook", &self.cleanup_hook)
            .finish_non_exhaustive()
    }
}

/// RAII rollback guard ensuring `cleanup_hook` executes on normal completion, node failure,
/// policy denial, timeout, early `?` store error, AND future cancellation/drop.
struct CleanupGuard<'a> {
    spec_id: &'a str,
    cleanup_hook_name: &'a str,
    bus: &'a EventBus,
    hook: Option<&'a WorkflowCleanupHook>,
    state: WorkflowRunState,
    armed: bool,
}

impl<'a> CleanupGuard<'a> {
    fn new(
        spec_id: &'a str,
        cleanup_hook_name: &'a str,
        bus: &'a EventBus,
        hook: Option<&'a WorkflowCleanupHook>,
        state: WorkflowRunState,
    ) -> Self {
        Self {
            spec_id,
            cleanup_hook_name,
            bus,
            hook,
            state,
            armed: true,
        }
    }

    fn run_cleanup(&mut self) {
        if !self.armed {
            return;
        }
        self.armed = false;
        self.state.cleanup_executed = true;
        if let Some(hook) = self.hook {
            hook.invoke(&self.state);
        }
        self.bus.publish_with_payload(
            Actor::System,
            EventKind::WorkflowCleanupFinished,
            format!(
                "Executed cleanup hook '{}' for workflow '{}' (status={:?})",
                self.cleanup_hook_name, self.spec_id, self.state.status
            ),
            json!({
                "run_id": self.state.run_id,
                "cleanup_hook": self.cleanup_hook_name,
                "status": self.state.status,
            }),
        );
    }

    fn disarm_for_pause(&mut self) {
        self.armed = false;
    }

    fn finish(mut self) -> WorkflowRunState {
        if self.armed {
            self.run_cleanup();
        }
        self.state.clone()
    }
}

impl Drop for CleanupGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            if self.state.status == WorkflowRunStatus::Running {
                self.state.status = WorkflowRunStatus::Failed;
            }
            self.run_cleanup();
        }
    }
}

/// Execute (or resume from `prior_state`) a validated `WorkflowSpec` DAG against a scoped workspace.
#[allow(clippy::too_many_arguments)]
pub async fn run_workflow(
    spec: &WorkflowSpec,
    ctx: &WorkflowRunContext,
    policy: &ScopePolicy,
    store: &WorkspaceStore,
    blobs: Option<&BlobStore>,
    bus: &EventBus,
    vault: &AgentVaultBroker,
    registry: Option<&PluginRegistry>,
    prior_state: Option<WorkflowRunState>,
) -> Result<WorkflowRunState, WorkflowEngineError> {
    let runtime = WorkflowRuntime {
        policy,
        store,
        blobs,
        bus,
        vault,
        llm_backend: None,
        registry,
        cleanup_hook: None,
    };
    run_workflow_with_hooks(spec, ctx, &runtime, prior_state).await
}

/// Execute or resume a validated `WorkflowSpec` DAG using `WorkflowRuntime` (including optional
/// `WorkflowCleanupHook` rollback callback, per-node SQLite checkpointing, safety enforcement,
/// and RAII Drop-guarded cleanup).
pub async fn run_workflow_with_hooks(
    spec: &WorkflowSpec,
    ctx: &WorkflowRunContext,
    runtime: &WorkflowRuntime<'_>,
    prior_state: Option<WorkflowRunState>,
) -> Result<WorkflowRunState, WorkflowEngineError> {
    let run = run_nodes(spec, ctx, runtime, prior_state);
    policy::stop::run(policy::stop::WorkKind::Workflow, run).await?
}

async fn run_nodes(
    spec: &WorkflowSpec,
    ctx: &WorkflowRunContext,
    runtime: &WorkflowRuntime<'_>,
    prior_state: Option<WorkflowRunState>,
) -> Result<WorkflowRunState, WorkflowEngineError> {
    let order = spec.validate()?;

    if let Some(ref prior) = prior_state
        && prior.workflow_id != spec.id
    {
        return Err(WorkflowEngineError::WorkflowIdMismatch {
            checkpoint_workflow_id: prior.workflow_id.clone(),
            spec_workflow_id: spec.id.clone(),
        });
    }

    let passive_locked = runtime.policy.passive_only_lock()
        || spec.safety.passive_only_lock
        || spec.mode == WorkflowMode::PassiveOnly;
    let effective_policy = runtime
        .policy
        .clone()
        .with_passive_only_lock(passive_locked);

    let mut initial_state = prior_state.unwrap_or_else(|| WorkflowRunState {
        run_id: format!("wf-{}-{}", spec.id, now_ms()),
        workflow_id: spec.id.clone(),
        status: WorkflowRunStatus::Running,
        pending_approval_node: None,
        passive_only_enforced: effective_policy.passive_only_lock(),
        cleanup_executed: false,
        discovered_routes: 0,
        secret_hits_count: 0,
        verified_findings_count: 0,
        redacted_report_markdown: None,
        delta_report: None,
        node_records: BTreeMap::new(),
    });
    initial_state.status = WorkflowRunStatus::Running;
    initial_state.pending_approval_node = None;
    initial_state.passive_only_enforced = effective_policy.passive_only_lock();

    let mut guard = CleanupGuard::new(
        &spec.id,
        &spec.cleanup_hook,
        runtime.bus,
        runtime.cleanup_hook.as_ref(),
        initial_state,
    );

    runtime.bus.publish_with_payload(
        Actor::System,
        EventKind::WorkflowStarted,
        format!("Started workflow '{}' ({})", spec.id, spec.name),
        json!({
            "run_id": guard.state.run_id,
            "workflow_id": spec.id,
            "suite": spec.suite.as_str(),
            "passive_only_lock": guard.state.passive_only_enforced,
        }),
    );

    persist_checkpoint(runtime.store, &guard.state)?;

    let run_started = Instant::now();
    let wall_timeout = Duration::from_secs(spec.safety.wall_clock_timeout_sec);
    let run_nonce = generate_run_nonce();
    let node_map: BTreeMap<&str, &crate::spec::WorkflowNodeSpec> =
        spec.nodes.iter().map(|n| (n.id.as_str(), n)).collect();

    for node_id in order {
        // Resume support: skip nodes already completed in a prior checkpoint without modifying them
        if let Some(prev) = guard.state.node_records.get(&node_id)
            && prev.status == NodeExecutionStatus::Completed
        {
            continue;
        }
        let Some(node) = node_map.get(node_id.as_str()).copied() else {
            continue;
        };

        // Enforce wall-clock timeout before starting each node
        if spec.safety.wall_clock_timeout_sec == 0 || run_started.elapsed() >= wall_timeout {
            let reason = format!(
                "workflow wall-clock timeout ({}s) exceeded before node '{}'",
                spec.safety.wall_clock_timeout_sec, node.id
            );
            guard.state.node_records.insert(
                node.id.clone(),
                NodeExecutionRecord {
                    node_id: node.id.clone(),
                    kind: node.kind,
                    status: NodeExecutionStatus::Failed,
                    summary: reason,
                    finished_at_ms: now_ms(),
                },
            );
            mark_downstream_skipped(
                spec,
                &node_map,
                &mut guard.state,
                &node.id,
                NodeExecutionStatus::Failed,
            );
            guard.state.status = WorkflowRunStatus::Failed;
            persist_checkpoint(runtime.store, &guard.state)?;
            break;
        }

        // Hard NIST SP 800-82 passive_only_lock enforcement BEFORE executing any node
        if guard.state.passive_only_enforced && !matches!(node.risk, ActionRisk::Passive) {
            let reason = format!(
                "passive_only_lock active: blocked {:?} node '{}'",
                node.risk, node.id
            );
            guard.state.node_records.insert(
                node.id.clone(),
                NodeExecutionRecord {
                    node_id: node.id.clone(),
                    kind: node.kind,
                    status: NodeExecutionStatus::Blocked,
                    summary: reason,
                    finished_at_ms: now_ms(),
                },
            );
            mark_downstream_skipped(
                spec,
                &node_map,
                &mut guard.state,
                &node.id,
                NodeExecutionStatus::Blocked,
            );
            guard.state.status = WorkflowRunStatus::Blocked;
            persist_checkpoint(runtime.store, &guard.state)?;
            break;
        }

        // Enforce workflow safety max_risk ceiling
        if node.risk > spec.safety.max_risk {
            let reason = format!(
                "workflow safety max_risk ({:?}) exceeded by {:?} node '{}'",
                spec.safety.max_risk, node.risk, node.id
            );
            guard.state.node_records.insert(
                node.id.clone(),
                NodeExecutionRecord {
                    node_id: node.id.clone(),
                    kind: node.kind,
                    status: NodeExecutionStatus::Blocked,
                    summary: reason,
                    finished_at_ms: now_ms(),
                },
            );
            mark_downstream_skipped(
                spec,
                &node_map,
                &mut guard.state,
                &node.id,
                NodeExecutionStatus::Blocked,
            );
            guard.state.status = WorkflowRunStatus::Blocked;
            persist_checkpoint(runtime.store, &guard.state)?;
            break;
        }

        // Enforce explicit approval on intrusive nodes unless already approved
        if matches!(node.risk, ActionRisk::Intrusive) && !ctx.approved_nodes.contains(&node.id) {
            let msg = format!(
                "Intrusive workflow node '{}' requires explicit operator approval",
                node.id
            );
            guard.state.node_records.insert(
                node.id.clone(),
                NodeExecutionRecord {
                    node_id: node.id.clone(),
                    kind: node.kind,
                    status: NodeExecutionStatus::WaitingApproval,
                    summary: msg.clone(),
                    finished_at_ms: now_ms(),
                },
            );
            guard.state.status = WorkflowRunStatus::WaitingApproval;
            guard.state.pending_approval_node = Some(node.id.clone());
            runtime.bus.publish_with_payload(
                Actor::System,
                EventKind::WorkflowPausedForApproval,
                msg,
                json!({ "run_id": guard.state.run_id, "node_id": node.id }),
            );
            persist_checkpoint(runtime.store, &guard.state)?;
            break;
        }

        let remaining = wall_timeout.saturating_sub(run_started.elapsed());

        let outcome = match node.kind {
            WorkflowNodeKind::PolicyLock => {
                if effective_policy.allow_hosts().is_empty() && ctx.source_repo_dir.is_none() {
                    Err((
                        NodeExecutionStatus::Blocked,
                        "fail-closed: empty ScopePolicy allowlist and no local repo target"
                            .to_string(),
                    ))
                } else if let Some(ref target) = ctx.target_url
                    && let PolicyDecision::Deny { reason } =
                        effective_policy.evaluate_url(target, ActionRisk::Passive)
                {
                    Err((NodeExecutionStatus::Blocked, reason))
                } else {
                    Ok(format!(
                        "Policy locked (hosts={}, passive_only={})",
                        effective_policy.allow_hosts().len(),
                        effective_policy.passive_only_lock()
                    ))
                }
            }
            WorkflowNodeKind::WhiteBoxCorrelate => {
                if let Some(ref repo_dir) = ctx.source_repo_dir {
                    match fs::metadata(repo_dir) {
                        Ok(_) => {
                            let count = correlate_whitebox_repo(repo_dir, runtime.store);
                            guard.state.discovered_routes += count;
                            Ok(format!(
                                "Correlated {count} white-box route/endpoint node(s) from {}",
                                repo_dir.display()
                            ))
                        }
                        Err(e) => Err((
                            NodeExecutionStatus::Failed,
                            format!(
                                "the source repo '{}' cannot be read: {e}",
                                repo_dir.display()
                            ),
                        )),
                    }
                } else {
                    Ok(
                        "No local source repo attached; skipped white-box route correlation"
                            .to_string(),
                    )
                }
            }
            WorkflowNodeKind::BaselineDiff => {
                if let (Some(base), Some(cur)) = (&ctx.baseline_snapshot, &ctx.current_snapshot) {
                    let delta = compute_recon_delta(base, cur, Some(runtime.bus));
                    let signals = delta.total_signals();
                    guard.state.delta_report = Some(delta);
                    Ok(format!(
                        "Computed recon delta: {signals} high-signal change(s)"
                    ))
                } else {
                    Ok(
                        "No baseline/current snapshot pair supplied; delta diff skipped"
                            .to_string(),
                    )
                }
            }
            WorkflowNodeKind::ProtectScan => {
                let scanner = SecretScanner::new();
                let mut total_hits = 0usize;
                let mut not_read = String::new();
                let mut unreadable = None;
                if let Some(ref repo_dir) = ctx.source_repo_dir {
                    let PathScan { hits, skipped } =
                        match scanner.scan_path(repo_dir, Some(runtime.bus), None) {
                            Ok(scan) => scan,
                            Err(e) => {
                                unreadable = Some(format!(
                                    "the source repo '{}' cannot be scanned: {e}",
                                    repo_dir.display()
                                ));
                                PathScan::default()
                            }
                        };
                    if let Some(first) = skipped.first() {
                        not_read = format!(
                            "; {} file(s) or folder(s) were not read, such as {:?}: {}",
                            skipped.len(),
                            first.path,
                            first.why
                        );
                    }
                    for h in &hits {
                        let asset_id = format!(
                            "secret:{}:{}",
                            h.detector_id,
                            &h.fingerprint_blake3[..12.min(h.fingerprint_blake3.len())]
                        );
                        let _ = runtime.store.upsert_asset(
                            &AssetNode {
                                id: asset_id,
                                kind: AssetKind::ExposedSecret,
                                label: format!("{} ({})", h.title, h.masked_preview),
                                metadata: json!({
                                    "detector": h.detector_id,
                                    "severity": h.severity,
                                    "location": h.location,
                                    "line": h.line,
                                    "fingerprint": h.fingerprint_blake3,
                                }),
                            },
                            i64::try_from(now_ms()).unwrap_or(0),
                        );
                    }
                    total_hits += hits.len();
                }
                if let Ok(traffic) = runtime.store.list_traffic(200) {
                    for t in traffic {
                        if let Some(hash) = t.response_blob_hash.as_deref()
                            && let Some(b) = runtime.blobs
                            && let Ok(bytes) = b.get(hash)
                            && let Ok(txt) = std::str::from_utf8(&bytes)
                        {
                            let hits = scanner.scan_text(
                                txt,
                                ScanSurface::HttpProxyTraffic,
                                &format!("{}{}", t.host, t.path),
                                Some(runtime.bus),
                                None,
                            );
                            total_hits += hits.len();
                        }
                    }
                }
                guard.state.secret_hits_count += total_hits;
                match unreadable {
                    Some(why) => Err((NodeExecutionStatus::Failed, why)),
                    None => Ok(format!(
                        "3-stage secret/PII scan complete ({total_hits} hit(s), zero raw secrets stored){not_read}"
                    )),
                }
            }
            WorkflowNodeKind::Tier0Probe => {
                if let Some(ref target) = ctx.target_url {
                    match tokio::time::timeout(remaining, async {
                        let upstream =
                            Upstream::load(runtime.store).map_err(RunnerError::Invalid)?;
                        run_tier0_http_probe(
                            &effective_policy,
                            &upstream,
                            target,
                            ctx.proxy_url.as_deref(),
                        )
                        .await
                    })
                    .await
                    {
                        Ok(Ok(probe)) => {
                            let origin_id = format!("origin:{}", target.trim_end_matches('/'));
                            let _ = runtime.store.upsert_asset(
                                &AssetNode {
                                    id: origin_id,
                                    kind: AssetKind::Origin,
                                    label: target.clone(),
                                    metadata: json!({
                                        "status": probe.status_code,
                                        "title": probe.title,
                                        "tech": probe.detected_tech,
                                    }),
                                },
                                i64::try_from(now_ms()).unwrap_or(0),
                            );
                            let raw_summary = format!(
                                "HTTP {} {} tech={:?}",
                                probe.status_code,
                                probe.title.as_deref().unwrap_or(""),
                                probe.detected_tech
                            );
                            let distilled = distill_tool_output(
                                "tier0-probe",
                                &raw_summary,
                                &run_nonce,
                                runtime.blobs,
                                DEFAULT_MAX_EXCERPT_CHARS,
                            );
                            Ok(format!(
                                "Tier-0 probe HTTP {} (distilled {} bytes)",
                                probe.status_code, distilled.raw_bytes
                            ))
                        }
                        Ok(Err(e)) => Err((NodeExecutionStatus::Failed, e.to_string())),
                        Err(_) => Err((
                            NodeExecutionStatus::Failed,
                            format!(
                                "workflow wall-clock timeout ({}s) exceeded during node '{}'",
                                spec.safety.wall_clock_timeout_sec, node.id
                            ),
                        )),
                    }
                } else {
                    Ok("No live target_url supplied; Tier-0 HTTP probe skipped".to_string())
                }
            }
            WorkflowNodeKind::AgentIntent => {
                let loaded_skills = list_playbook_skills(ctx.workspace_dir.as_deref());
                let matched_count = loaded_skills
                    .iter()
                    .filter(|s| node.skills.is_empty() || node.skills.contains(&s.id))
                    .count();
                let exp_id = format!("intent:{}:{}", guard.state.run_id, node.id);
                let _ = runtime.store.upsert_exploration_node(
                    &ExplorationNode {
                        id: exp_id,
                        kind: ExplorationKind::Intent,
                        title: format!("{} ({matched_count} playbook skill(s))", node.title),
                        status: ExplorationStatus::Completed,
                        asset_anchor: ctx.target_url.clone(),
                    },
                    i64::try_from(now_ms()).unwrap_or(0),
                );
                if let Some(backend) = runtime.llm_backend {
                    let mut cfg =
                        AutonomousConfig::new(format!("{}-{}", guard.state.run_id, node.id));
                    cfg.max_total_tokens = spec.safety.token_budget;
                    let objective = format!(
                        "Workflow '{}' ({}): execute {} against target {:?}",
                        spec.id, spec.name, node.title, ctx.target_url
                    );
                    match Upstream::load(runtime.store) {
                        Err(e) => Err((NodeExecutionStatus::Failed, e)),
                        Ok(saved) => match tokio::time::timeout(
                            remaining,
                            run_autonomous_loop(
                                backend,
                                &cfg,
                                &objective,
                                &effective_policy,
                                runtime.store,
                                runtime.blobs,
                                runtime.bus,
                                runtime.vault,
                                ctx.proxy_url
                                    .as_deref()
                                    .map(|url| ProxyRoute::External(url, &saved)),
                            ),
                        )
                        .await
                        {
                            Ok(Ok(summary)) => {
                                guard.state.verified_findings_count = guard
                                    .state
                                    .verified_findings_count
                                    .max(summary.verified_findings.len());
                                Ok(format!(
                                    "Executed live AI intent ({} turn(s), {} tool call(s), {} verified finding(s))",
                                    summary.turns_executed,
                                    summary.tool_calls_executed,
                                    summary.verified_findings.len()
                                ))
                            }
                            Ok(Err(e)) => Err((NodeExecutionStatus::Failed, e.to_string())),
                            Err(_) => Err((
                                NodeExecutionStatus::Failed,
                                format!(
                                    "workflow wall-clock timeout ({}s) exceeded during node '{}'",
                                    spec.safety.wall_clock_timeout_sec, node.id
                                ),
                            )),
                        },
                    }
                } else {
                    Ok(format!(
                        "Recorded bounded intent with {matched_count} progressive-disclosure skill(s) (deterministic mode)"
                    ))
                }
            }
            WorkflowNodeKind::ApprovalGate => {
                if ctx.approved_nodes.contains(&node.id) {
                    Ok(format!("Operator approved gate '{}'", node.id))
                } else {
                    guard.state.node_records.insert(
                        node.id.clone(),
                        NodeExecutionRecord {
                            node_id: node.id.clone(),
                            kind: node.kind,
                            status: NodeExecutionStatus::WaitingApproval,
                            summary: format!("Paused at approval gate '{}'", node.id),
                            finished_at_ms: now_ms(),
                        },
                    );
                    guard.state.status = WorkflowRunStatus::WaitingApproval;
                    guard.state.pending_approval_node = Some(node.id.clone());
                    runtime.bus.publish_with_payload(
                        Actor::System,
                        EventKind::WorkflowPausedForApproval,
                        format!(
                            "Workflow '{}' paused at approval gate '{}'",
                            spec.id, node.id
                        ),
                        json!({ "run_id": guard.state.run_id, "node_id": node.id }),
                    );
                    persist_checkpoint(runtime.store, &guard.state)?;
                    break;
                }
            }
            WorkflowNodeKind::VerifyPoc => {
                let verified = runtime
                    .store
                    .list_findings()
                    .map_err(|e| WorkflowEngineError::Store(e.to_string()))?
                    .into_iter()
                    .filter(|f| f.status.eq_ignore_ascii_case("verified"))
                    .count();
                guard.state.verified_findings_count = verified;
                Ok(format!("{verified} verified finding(s) in ledger"))
            }
            WorkflowNodeKind::ExportReport => {
                let findings = runtime
                    .store
                    .list_findings()
                    .map_err(|e| WorkflowEngineError::Store(e.to_string()))?;
                let mut md = format!(
                    "# Penta Workflow Report — {}\n\n- **Workflow ID:** `{}`\n- **Suite:** `{}`\n- **Standards:** {}\n- **Verified Findings:** {}\n- **Secret/PII Hits:** {}\n\n",
                    spec.name,
                    spec.id,
                    spec.suite.as_str(),
                    spec.standards.join(", "),
                    findings.len(),
                    guard.state.secret_hits_count
                );
                for f in &findings {
                    md.push_str(&format!(
                        "## {} — {} [{} / {}]\n\n{}\n\n",
                        f.id,
                        f.title,
                        f.severity.to_uppercase(),
                        f.status,
                        f.summary
                    ));
                }
                let (redacted_md, scrubbed) = SecretScanner::new().redact_safe(&md);
                guard.state.redacted_report_markdown = Some(redacted_md);
                Ok(format!(
                    "Generated redacted Markdown report ({scrubbed} secret/PII item(s) scrubbed)"
                ))
            }
        };

        match outcome {
            Ok(summary) => {
                guard.state.node_records.insert(
                    node.id.clone(),
                    NodeExecutionRecord {
                        node_id: node.id.clone(),
                        kind: node.kind,
                        status: NodeExecutionStatus::Completed,
                        summary: summary.clone(),
                        finished_at_ms: now_ms(),
                    },
                );
                persist_checkpoint(runtime.store, &guard.state)?;
                runtime.bus.publish_with_payload(
                    Actor::System,
                    EventKind::WorkflowNodeCompleted,
                    format!("[{}] {} -> {}", spec.id, node.id, summary),
                    json!({
                        "run_id": guard.state.run_id,
                        "node_id": node.id,
                        "summary": summary
                    }),
                );
            }
            Err((err_status, reason)) => {
                guard.state.node_records.insert(
                    node.id.clone(),
                    NodeExecutionRecord {
                        node_id: node.id.clone(),
                        kind: node.kind,
                        status: err_status,
                        summary: reason,
                        finished_at_ms: now_ms(),
                    },
                );
                mark_downstream_skipped(spec, &node_map, &mut guard.state, &node.id, err_status);
                guard.state.status = match err_status {
                    NodeExecutionStatus::Blocked => WorkflowRunStatus::Blocked,
                    _ => WorkflowRunStatus::Failed,
                };
                persist_checkpoint(runtime.store, &guard.state)?;
                break;
            }
        }
    }

    if guard.state.status == WorkflowRunStatus::Running {
        guard.state.status = WorkflowRunStatus::Completed;
    }

    // Mandatory cleanup_hook runs on EVERY terminal exit (Completed, Blocked, Failed).
    // Paused (WaitingApproval) runs disarm the guard after persisting their resumable checkpoint.
    if matches!(
        guard.state.status,
        WorkflowRunStatus::Completed | WorkflowRunStatus::Blocked | WorkflowRunStatus::Failed
    ) {
        guard.run_cleanup();
    } else if guard.state.status == WorkflowRunStatus::WaitingApproval {
        persist_checkpoint(runtime.store, &guard.state)?;
        guard.disarm_for_pause();
        return Ok(guard.finish());
    }

    if guard.state.status == WorkflowRunStatus::Completed {
        runtime.bus.publish_with_payload(
            Actor::System,
            EventKind::WorkflowCompleted,
            format!("Workflow '{}' completed cleanly", spec.id),
            json!({
                "run_id": guard.state.run_id,
                "verified_findings": guard.state.verified_findings_count,
                "secret_hits": guard.state.secret_hits_count,
            }),
        );
    }

    persist_checkpoint(runtime.store, &guard.state)?;
    Ok(guard.finish())
}

fn persist_checkpoint(
    store: &WorkspaceStore,
    state: &WorkflowRunState,
) -> Result<(), WorkflowEngineError> {
    let state_json = serde_json::to_string(state)
        .map_err(|e| WorkflowEngineError::Store(format!("serialize workflow checkpoint: {e}")))?;
    store
        .upsert_workflow_run_row(&WorkflowRunRow {
            run_id: state.run_id.clone(),
            workflow_id: state.workflow_id.clone(),
            status: format!("{:?}", state.status).to_ascii_lowercase(),
            state_json,
            updated_at_ms: i64::try_from(now_ms()).unwrap_or(0),
        })
        .map_err(|e| WorkflowEngineError::Store(e.to_string()))
}

fn mark_downstream_skipped(
    spec: &WorkflowSpec,
    node_map: &BTreeMap<&str, &crate::spec::WorkflowNodeSpec>,
    state: &mut WorkflowRunState,
    failed_node_id: &str,
    failed_status: NodeExecutionStatus,
) {
    let ts = now_ms();
    for dep_id in spec.downstream_dependents(failed_node_id) {
        if state
            .node_records
            .get(&dep_id)
            .is_some_and(|r| r.status == NodeExecutionStatus::Completed)
        {
            continue;
        }
        if let Some(dep_node) = node_map.get(dep_id.as_str()) {
            state.node_records.insert(
                dep_id.clone(),
                NodeExecutionRecord {
                    node_id: dep_id,
                    kind: dep_node.kind,
                    status: NodeExecutionStatus::Skipped,
                    summary: format!(
                        "Skipped because upstream node '{failed_node_id}' ended with {failed_status:?}"
                    ),
                    finished_at_ms: ts,
                },
            );
        }
    }
}

/// Load a previously persisted resumable `WorkflowRunState` checkpoint from SQLite WAL.
pub fn load_workflow_checkpoint(
    store: &WorkspaceStore,
    run_id: &str,
) -> Result<Option<WorkflowRunState>, WorkflowEngineError> {
    let row = store
        .get_workflow_run_row(run_id)
        .map_err(|e| WorkflowEngineError::Store(e.to_string()))?;
    match row {
        Some(r) => {
            let parsed: WorkflowRunState = serde_json::from_str(&r.state_json)
                .map_err(|e| WorkflowEngineError::Store(e.to_string()))?;
            Ok(Some(parsed))
        }
        None => Ok(None),
    }
}

/// Extract API route paths from local source code (White-Box + Black-Box correlation).
fn correlate_whitebox_repo(repo_dir: &Path, store: &WorkspaceStore) -> usize {
    static ROUTE_RE: OnceLock<Option<Regex>> = OnceLock::new();
    let Some(re) = ROUTE_RE
        .get_or_init(|| Regex::new(r#"["'](/api/[a-zA-Z0-9_./:{}-]{1,96})["']"#).ok())
        .as_ref()
    else {
        return 0;
    };

    let repo_id = format!("repo:{}", repo_dir.display());
    let ts = i64::try_from(now_ms()).unwrap_or(0);
    let _ = store.upsert_asset(
        &AssetNode {
            id: repo_id.clone(),
            kind: AssetKind::Repository,
            label: repo_dir.display().to_string(),
            metadata: json!({ "source": "whitebox" }),
        },
        ts,
    );

    let mut routes = BTreeSet::new();
    let mut files_scanned = 0usize;
    collect_routes_recursive(repo_dir, 0, &mut files_scanned, re, &mut routes);
    for route in &routes {
        let ep_id = format!("endpoint:{route}");
        let _ = store.upsert_asset(
            &AssetNode {
                id: ep_id.clone(),
                kind: AssetKind::Endpoint,
                label: route.clone(),
                metadata: json!({ "source": "whitebox_code" }),
            },
            ts,
        );
        let _ = store.add_asset_edge(&repo_id, &ep_id, "defines_route");
    }
    routes.len()
}

const MAX_ROUTE_WALK_DEPTH: usize = 32;
const MAX_ROUTE_WALK_FILES: usize = 10_000;
const MAX_ROUTE_FILE_BYTES: usize = 2 * 1024 * 1024;

fn collect_routes_recursive(
    path: &Path,
    depth: usize,
    files_scanned: &mut usize,
    re: &Regex,
    out: &mut BTreeSet<String>,
) {
    if *files_scanned >= MAX_ROUTE_WALK_FILES {
        return;
    }
    let Ok(meta) = fs::symlink_metadata(path) else {
        return;
    };
    let ft = meta.file_type();
    if ft.is_symlink() {
        return;
    }
    if ft.is_file() {
        if meta.len() > MAX_ROUTE_FILE_BYTES as u64 {
            return;
        }
        *files_scanned += 1;
        let Ok(file) = fs::File::open(path) else {
            return;
        };
        let mut bytes = Vec::new();
        if file
            .take((MAX_ROUTE_FILE_BYTES as u64).saturating_add(1))
            .read_to_end(&mut bytes)
            .is_err()
        {
            return;
        }
        if bytes.len() > MAX_ROUTE_FILE_BYTES || bytes.contains(&0) {
            return;
        }
        if let Ok(txt) = std::str::from_utf8(&bytes) {
            for cap in re.captures_iter(txt) {
                if let Some(m) = cap.get(1) {
                    out.insert(m.as_str().to_string());
                }
            }
        }
        return;
    }
    if !ft.is_dir() || depth >= MAX_ROUTE_WALK_DEPTH {
        return;
    }
    let Ok(entries) = fs::read_dir(path) else {
        return;
    };
    let mut children = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let s = name.to_string_lossy();
        if matches!(s.as_ref(), ".git" | "target" | "node_modules" | "dist") {
            continue;
        }
        children.push(entry.path());
    }
    children.sort();
    for child in children {
        if *files_scanned >= MAX_ROUTE_WALK_FILES {
            break;
        }
        collect_routes_recursive(&child, depth + 1, files_scanned, re, out);
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::spec::{SuiteId, WorkflowMode, WorkflowNodeSpec, WorkflowSafety};

    #[tokio::test]
    async fn a_repo_that_cannot_be_read_fails_the_step_that_reads_it()
    -> Result<(), Box<dyn std::error::Error>> {
        let store = WorkspaceStore::open_in_memory()?;
        let bus = EventBus::new();
        let vault = AgentVaultBroker::ephemeral();
        let policy = ScopePolicy::new(vec!["127.0.0.1".to_string()], vec![], true);
        let folder = tempfile::tempdir()?;
        for kind in [
            WorkflowNodeKind::ProtectScan,
            WorkflowNodeKind::WhiteBoxCorrelate,
        ] {
            let spec = WorkflowSpec {
                api_version: "penta/workflow/v1".to_string(),
                id: "repo-test".to_string(),
                name: "Repo".to_string(),
                suite: SuiteId::AppWeb,
                mode: WorkflowMode::Hybrid,
                standards: vec!["OWASP WSTG v4.2".to_string()],
                summary: "Reads a repo".to_string(),
                safety: WorkflowSafety::default(),
                cleanup_hook: "revoke_test_leases".to_string(),
                nodes: vec![WorkflowNodeSpec {
                    id: "read".to_string(),
                    kind,
                    title: "Read".to_string(),
                    risk: ActionRisk::Passive,
                    skills: Vec::new(),
                    next: Vec::new(),
                    params: BTreeMap::new(),
                }],
            };
            for (repo, status) in [
                (folder.path().to_path_buf(), WorkflowRunStatus::Completed),
                (folder.path().join("mistyped"), WorkflowRunStatus::Failed),
            ] {
                let ctx = WorkflowRunContext {
                    source_repo_dir: Some(repo),
                    ..WorkflowRunContext::default()
                };
                let state =
                    run_workflow(&spec, &ctx, &policy, &store, None, &bus, &vault, None, None)
                        .await?;
                assert_eq!(state.status, status, "{:?}", state.node_records);
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn approval_gate_pauses_resumes_and_cleanup_always_runs()
    -> Result<(), Box<dyn std::error::Error>> {
        let spec = WorkflowSpec {
            api_version: "penta/workflow/v1".to_string(),
            id: "gated-test".to_string(),
            name: "Gated Workflow".to_string(),
            suite: SuiteId::AppWeb,
            mode: WorkflowMode::Hybrid,
            standards: vec!["OWASP WSTG v4.2".to_string()],
            summary: "Tests pause & resume".to_string(),
            safety: WorkflowSafety::default(),
            cleanup_hook: "revoke_test_leases".to_string(),
            nodes: vec![
                WorkflowNodeSpec {
                    id: "lock".to_string(),
                    kind: WorkflowNodeKind::PolicyLock,
                    title: "Lock".to_string(),
                    risk: ActionRisk::Passive,
                    skills: Vec::new(),
                    next: vec!["gate".to_string()],
                    params: BTreeMap::new(),
                },
                WorkflowNodeSpec {
                    id: "gate".to_string(),
                    kind: WorkflowNodeKind::ApprovalGate,
                    title: "Human Approval".to_string(),
                    risk: ActionRisk::Passive,
                    skills: Vec::new(),
                    next: vec!["export".to_string()],
                    params: BTreeMap::new(),
                },
                WorkflowNodeSpec {
                    id: "export".to_string(),
                    kind: WorkflowNodeKind::ExportReport,
                    title: "Export".to_string(),
                    risk: ActionRisk::Passive,
                    skills: Vec::new(),
                    next: Vec::new(),
                    params: BTreeMap::new(),
                },
            ],
        };

        let store = WorkspaceStore::open_in_memory()?;
        let bus = EventBus::new();
        let vault = AgentVaultBroker::ephemeral();
        let policy = ScopePolicy::new(vec!["127.0.0.1".to_string()], vec![], true);

        store.upsert_finding(
            &domain::FindingRecord {
                id: "F-1".to_string(),
                title: "Token accepted".to_string(),
                severity: "high".to_string(),
                vuln_class: "CWE-287".to_string(),
                status: "verified".to_string(),
                asset_id: None,
                traffic_id: None,
                summary: "Sent Authorization: Bearer opaquecredentialvalue".to_string(),
                poc_script: None,
                created_at_ms: 1,
            },
            domain::VerdictSource::Scan,
        )?;

        // First run pauses at ApprovalGate
        let ctx1 = WorkflowRunContext::default();
        let paused = run_workflow(
            &spec, &ctx1, &policy, &store, None, &bus, &vault, None, None,
        )
        .await?;
        assert_eq!(paused.status, WorkflowRunStatus::WaitingApproval);
        assert_eq!(paused.pending_approval_node.as_deref(), Some("gate"));
        assert!(!paused.cleanup_executed);

        // Resume with operator approval -> finishes and runs mandatory cleanup hook
        let mut ctx2 = WorkflowRunContext::default();
        ctx2.approved_nodes.insert("gate".to_string());
        let done = run_workflow(
            &spec,
            &ctx2,
            &policy,
            &store,
            None,
            &bus,
            &vault,
            None,
            Some(paused),
        )
        .await?;
        assert_eq!(done.status, WorkflowRunStatus::Completed);
        assert!(done.cleanup_executed);
        // An opaque credential has no token rule; the report leaves the workspace without it.
        let report = done.redacted_report_markdown.unwrap_or_default();
        assert!(
            report.contains("Sent Authorization: Bearer [REDACTED]"),
            "{report}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn sqlite_resume_skips_completed_nodes_and_rejects_mismatched_workflow()
    -> Result<(), Box<dyn std::error::Error>> {
        let spec = WorkflowSpec {
            api_version: "penta/workflow/v1".to_string(),
            id: "resume-check".to_string(),
            name: "Resume Check".to_string(),
            suite: SuiteId::AppWeb,
            mode: WorkflowMode::Hybrid,
            standards: Vec::new(),
            summary: String::new(),
            safety: WorkflowSafety::default(),
            cleanup_hook: "cleanup_resume".to_string(),
            nodes: vec![
                WorkflowNodeSpec {
                    id: "lock".to_string(),
                    kind: WorkflowNodeKind::PolicyLock,
                    title: "Lock".to_string(),
                    risk: ActionRisk::Passive,
                    skills: Vec::new(),
                    next: vec!["gate".to_string()],
                    params: BTreeMap::new(),
                },
                WorkflowNodeSpec {
                    id: "gate".to_string(),
                    kind: WorkflowNodeKind::ApprovalGate,
                    title: "Gate".to_string(),
                    risk: ActionRisk::Passive,
                    skills: Vec::new(),
                    next: vec!["export".to_string()],
                    params: BTreeMap::new(),
                },
                WorkflowNodeSpec {
                    id: "export".to_string(),
                    kind: WorkflowNodeKind::ExportReport,
                    title: "Export".to_string(),
                    risk: ActionRisk::Passive,
                    skills: Vec::new(),
                    next: Vec::new(),
                    params: BTreeMap::new(),
                },
            ],
        };

        let store = WorkspaceStore::open_in_memory()?;
        let bus = EventBus::new();
        let vault = AgentVaultBroker::ephemeral();
        let policy = ScopePolicy::new(vec!["127.0.0.1".to_string()], vec![], true);

        let paused = run_workflow(
            &spec,
            &WorkflowRunContext::default(),
            &policy,
            &store,
            None,
            &bus,
            &vault,
            None,
            None,
        )
        .await?;
        let loaded =
            load_workflow_checkpoint(&store, &paused.run_id)?.ok_or("missing SQLite checkpoint")?;
        assert_eq!(loaded.status, WorkflowRunStatus::WaitingApproval);
        let lock_ts = loaded
            .node_records
            .get("lock")
            .ok_or("missing lock record")?
            .finished_at_ms;

        // Mismatched workflow spec must be rejected cleanly with WorkflowIdMismatch
        let mut wrong_spec = spec.clone();
        wrong_spec.id = "different-workflow".to_string();
        assert!(matches!(
            run_workflow(
                &wrong_spec,
                &WorkflowRunContext::default(),
                &policy,
                &store,
                None,
                &bus,
                &vault,
                None,
                Some(loaded.clone()),
            )
            .await,
            Err(WorkflowEngineError::WorkflowIdMismatch { .. })
        ));

        tokio::time::sleep(Duration::from_millis(10)).await;
        let mut ctx2 = WorkflowRunContext::default();
        ctx2.approved_nodes.insert("gate".to_string());
        let resumed = run_workflow(
            &spec,
            &ctx2,
            &policy,
            &store,
            None,
            &bus,
            &vault,
            None,
            Some(loaded),
        )
        .await?;
        assert_eq!(resumed.status, WorkflowRunStatus::Completed);
        assert!(resumed.cleanup_executed);
        // Proof that `lock` was truly skipped on resume (finished_at_ms untouched)
        let resumed_lock_ts = resumed
            .node_records
            .get("lock")
            .ok_or("missing resumed lock record")?
            .finished_at_ms;
        assert_eq!(resumed_lock_ts, lock_ts);
        Ok(())
    }

    #[tokio::test]
    async fn enforces_mode_passive_only_max_risk_timeout_and_marks_downstream_skipped()
    -> Result<(), Box<dyn std::error::Error>> {
        let store = WorkspaceStore::open_in_memory()?;
        let bus = EventBus::new();
        let vault = AgentVaultBroker::ephemeral();
        let policy = ScopePolicy::new(vec!["127.0.0.1".to_string()], vec![], true);

        // 1. WorkflowMode::PassiveOnly auto-enforces passive_only_lock even if safety.passive_only_lock == false
        let passive_mode_spec = WorkflowSpec {
            api_version: "penta/workflow/v1".to_string(),
            id: "passive-mode-auto".to_string(),
            name: "Passive Mode Auto".to_string(),
            suite: SuiteId::DfirPurple,
            mode: WorkflowMode::PassiveOnly,
            standards: Vec::new(),
            summary: String::new(),
            safety: WorkflowSafety {
                passive_only_lock: false,
                max_risk: ActionRisk::Active,
                ..WorkflowSafety::default()
            },
            cleanup_hook: "auto_lock_cleanup".to_string(),
            nodes: vec![
                WorkflowNodeSpec {
                    id: "lock".to_string(),
                    kind: WorkflowNodeKind::PolicyLock,
                    title: "Lock".to_string(),
                    risk: ActionRisk::Passive,
                    skills: Vec::new(),
                    next: vec!["active_step".to_string()],
                    params: BTreeMap::new(),
                },
                WorkflowNodeSpec {
                    id: "active_step".to_string(),
                    kind: WorkflowNodeKind::VerifyPoc,
                    title: "Active".to_string(),
                    risk: ActionRisk::Active,
                    skills: Vec::new(),
                    next: vec!["export".to_string()],
                    params: BTreeMap::new(),
                },
                WorkflowNodeSpec {
                    id: "export".to_string(),
                    kind: WorkflowNodeKind::ExportReport,
                    title: "Export".to_string(),
                    risk: ActionRisk::Passive,
                    skills: Vec::new(),
                    next: Vec::new(),
                    params: BTreeMap::new(),
                },
            ],
        };
        let s1 = run_workflow(
            &passive_mode_spec,
            &WorkflowRunContext::default(),
            &policy,
            &store,
            None,
            &bus,
            &vault,
            None,
            None,
        )
        .await?;
        assert_eq!(s1.status, WorkflowRunStatus::Blocked);
        assert!(s1.passive_only_enforced);
        assert!(s1.cleanup_executed);
        assert_eq!(
            s1.node_records.get("export").map(|r| r.status),
            Some(NodeExecutionStatus::Skipped)
        );

        // 2. max_risk blocks Intrusive node when max_risk == Active and marks downstream Skipped
        let mut max_risk_spec = passive_mode_spec.clone();
        max_risk_spec.id = "max-risk-test".to_string();
        max_risk_spec.mode = WorkflowMode::Hybrid;
        max_risk_spec.safety.max_risk = ActionRisk::Active;
        max_risk_spec.nodes[1].risk = ActionRisk::Intrusive;
        let s2 = run_workflow(
            &max_risk_spec,
            &WorkflowRunContext::default(),
            &policy,
            &store,
            None,
            &bus,
            &vault,
            None,
            None,
        )
        .await?;
        assert_eq!(s2.status, WorkflowRunStatus::Blocked);
        assert!(s2.cleanup_executed);
        assert_eq!(
            s2.node_records.get("active_step").map(|r| r.status),
            Some(NodeExecutionStatus::Blocked)
        );
        assert_eq!(
            s2.node_records.get("export").map(|r| r.status),
            Some(NodeExecutionStatus::Skipped)
        );

        // 3. wall_clock_timeout_sec == 0 triggers clean timeout with downstream Skipped and cleanup executed
        let mut timeout_spec = passive_mode_spec;
        timeout_spec.id = "timeout-test".to_string();
        timeout_spec.mode = WorkflowMode::Hybrid;
        timeout_spec.safety.wall_clock_timeout_sec = 0;
        timeout_spec.nodes[1].risk = ActionRisk::Passive;
        let s3 = run_workflow(
            &timeout_spec,
            &WorkflowRunContext::default(),
            &policy,
            &store,
            None,
            &bus,
            &vault,
            None,
            None,
        )
        .await?;
        assert_eq!(s3.status, WorkflowRunStatus::Failed);
        assert!(s3.cleanup_executed);
        assert_eq!(
            s3.node_records.get("lock").map(|r| r.status),
            Some(NodeExecutionStatus::Failed)
        );
        assert_eq!(
            s3.node_records.get("active_step").map(|r| r.status),
            Some(NodeExecutionStatus::Skipped)
        );
        assert_eq!(
            s3.node_records.get("export").map(|r| r.status),
            Some(NodeExecutionStatus::Skipped)
        );
        Ok(())
    }

    #[tokio::test]
    async fn cleanup_hook_executes_on_future_cancellation_via_drop_guard()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let stall_server = tokio::spawn(async move {
            if let Ok((_sock, _)) = listener.accept().await {
                tokio::time::sleep(Duration::from_secs(10)).await;
            }
        });

        let spec = WorkflowSpec {
            api_version: "penta/workflow/v1".to_string(),
            id: "cancel-cleanup-test".to_string(),
            name: "Cancel Cleanup Test".to_string(),
            suite: SuiteId::AppWeb,
            mode: WorkflowMode::Deterministic,
            standards: Vec::new(),
            summary: String::new(),
            safety: WorkflowSafety::default(),
            cleanup_hook: "revoke_on_cancel".to_string(),
            nodes: vec![
                WorkflowNodeSpec {
                    id: "lock".to_string(),
                    kind: WorkflowNodeKind::PolicyLock,
                    title: "Lock".to_string(),
                    risk: ActionRisk::Passive,
                    skills: Vec::new(),
                    next: vec!["probe".to_string()],
                    params: BTreeMap::new(),
                },
                WorkflowNodeSpec {
                    id: "probe".to_string(),
                    kind: WorkflowNodeKind::Tier0Probe,
                    title: "Slow Probe".to_string(),
                    risk: ActionRisk::Passive,
                    skills: Vec::new(),
                    next: Vec::new(),
                    params: BTreeMap::new(),
                },
            ],
        };

        let store = WorkspaceStore::open_in_memory()?;
        let bus = EventBus::new();
        let vault = AgentVaultBroker::ephemeral();
        let policy = ScopePolicy::new(vec!["127.0.0.1".to_string()], vec![], true);
        let cleanup_calls = Arc::new(AtomicUsize::new(0));
        let calls_ref = Arc::clone(&cleanup_calls);
        let runtime = WorkflowRuntime {
            policy: &policy,
            store: &store,
            blobs: None,
            bus: &bus,
            vault: &vault,
            llm_backend: None,
            registry: None,
            cleanup_hook: Some(WorkflowCleanupHook::new(move |st| {
                assert!(st.cleanup_executed);
                calls_ref.fetch_add(1, Ordering::SeqCst);
            })),
        };
        let ctx = WorkflowRunContext {
            target_url: Some(format!("http://{addr}/slow")),
            ..WorkflowRunContext::default()
        };

        let cancelled = tokio::time::timeout(
            Duration::from_millis(80),
            run_workflow_with_hooks(&spec, &ctx, &runtime, None),
        )
        .await;
        stall_server.abort();

        assert!(
            cancelled.is_err(),
            "expected workflow future to be cancelled"
        );
        assert_eq!(cleanup_calls.load(Ordering::SeqCst), 1);
        assert!(
            bus.snapshot()
                .iter()
                .any(|e| e.kind == EventKind::WorkflowCleanupFinished)
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn collect_routes_skips_symlink_cycles_and_external_file_symlinks()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::symlink;

        let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let base = std::env::temp_dir().join(format!("penta-routes-sym-{nanos}"));
        let repo = base.join("repo");
        let sub = repo.join("sub");
        let outside = base.join("outside");
        fs::create_dir_all(&sub)?;
        fs::create_dir_all(&outside)?;

        fs::write(repo.join("routes.rs"), "app.route(\"/api/v1/items\");\n")?;
        let outside_file = outside.join("external.rs");
        fs::write(&outside_file, "app.route(\"/api/v1/secret-external\");\n")?;

        symlink(&repo, sub.join("cycle_to_root"))?;
        symlink(&outside_file, repo.join("linked_external.rs"))?;

        let store = WorkspaceStore::open_in_memory()?;
        let found = correlate_whitebox_repo(&repo, &store);
        let _ = fs::remove_dir_all(&base);

        let endpoints: Vec<String> = store
            .load_asset_graph()?
            .export_snapshot()
            .nodes
            .into_iter()
            .filter(|a| a.kind == AssetKind::Endpoint)
            .map(|a| a.label)
            .collect();
        assert_eq!(found, 1);
        assert!(endpoints.contains(&"/api/v1/items".to_string()));
        assert!(
            !endpoints.contains(&"/api/v1/secret-external".to_string()),
            "external symlinked file must be skipped: {endpoints:?}"
        );
        Ok(())
    }

    #[test]
    fn collect_routes_enforces_depth_and_file_size_bounds() -> Result<(), Box<dyn std::error::Error>>
    {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let root = std::env::temp_dir().join(format!("penta-routes-bounds-{nanos}"));
        let mut deep = root.clone();
        for idx in 0..=MAX_ROUTE_WALK_DEPTH {
            deep = deep.join(format!("d{idx}"));
        }
        fs::create_dir_all(&deep)?;

        fs::write(deep.join("deep.rs"), "app.route(\"/api/v1/too-deep\");\n")?;
        let mut oversized = " ".repeat(MAX_ROUTE_FILE_BYTES + 16);
        oversized.push_str("app.route(\"/api/v1/oversized\");\n");
        fs::write(root.join("big.rs"), oversized)?;
        fs::write(root.join("ok.rs"), "app.route(\"/api/v1/in-bounds\");\n")?;

        let store = WorkspaceStore::open_in_memory()?;
        let found = correlate_whitebox_repo(&root, &store);
        let _ = fs::remove_dir_all(&root);

        let endpoints: Vec<String> = store
            .load_asset_graph()?
            .export_snapshot()
            .nodes
            .into_iter()
            .filter(|a| a.kind == AssetKind::Endpoint)
            .map(|a| a.label)
            .collect();
        assert_eq!(found, 1);
        assert!(endpoints.contains(&"/api/v1/in-bounds".to_string()));
        assert!(!endpoints.contains(&"/api/v1/too-deep".to_string()));
        assert!(!endpoints.contains(&"/api/v1/oversized".to_string()));
        Ok(())
    }
}

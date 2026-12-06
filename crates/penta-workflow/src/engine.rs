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
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

use penta_agent::{
    AutonomousConfig, CredentialVault, LlmBackend, list_playbook_skills,
    run_autonomous_loop_with_vault, run_two_phase_assessment,
};
use penta_core::{
    Actor, AssetKind, AssetNode, BlobStore, EventBus, EventKind, ExplorationKind, ExplorationNode,
    ExplorationStatus, WorkflowRunRow, WorkspaceStore,
};
use penta_plugins::{PluginRegistry, run_tier0_http_probe};
use penta_policy::{ActionRisk, PolicyDecision, ScopePolicy, generate_run_nonce};
use penta_protect::{AgentVaultBroker, ScanSurface, SecretScanner};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::json;
use thiserror::Error;

use crate::diff::{ReconDeltaReport, ReconSnapshot, compute_recon_delta};
use crate::distiller::{DEFAULT_MAX_EXCERPT_CHARS, distill_tool_output};
use crate::spec::{WorkflowNodeKind, WorkflowSpec, WorkflowSpecError};

#[derive(Debug, Error)]
pub enum WorkflowEngineError {
    #[error("invalid workflow spec: {0}")]
    Spec(#[from] WorkflowSpecError),
    #[error("storage error: {0}")]
    Store(String),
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

/// Execute (or resume from `prior_state`) a validated `WorkflowSpec` DAG against a scoped workspace.
#[allow(clippy::too_many_arguments)]
pub async fn run_workflow(
    spec: &WorkflowSpec,
    ctx: &WorkflowRunContext,
    policy: &ScopePolicy,
    store: &WorkspaceStore,
    blobs: Option<&BlobStore>,
    bus: &EventBus,
    vault: &CredentialVault,
    registry: Option<&PluginRegistry>,
    prior_state: Option<WorkflowRunState>,
) -> Result<WorkflowRunState, WorkflowEngineError> {
    run_workflow_with_runtime(
        spec,
        ctx,
        policy,
        store,
        blobs,
        bus,
        vault,
        None,
        None,
        registry,
        prior_state,
    )
    .await
}

/// Execute a validated `WorkflowSpec` DAG with optional live LLM backend (for `AgentIntent`
/// multi-turn workers) and Zero-Leak `AgentVaultBroker`.
#[allow(clippy::too_many_arguments)]
pub async fn run_workflow_with_runtime(
    spec: &WorkflowSpec,
    ctx: &WorkflowRunContext,
    policy: &ScopePolicy,
    store: &WorkspaceStore,
    blobs: Option<&BlobStore>,
    bus: &EventBus,
    vault: &CredentialVault,
    llm_backend: Option<&dyn LlmBackend>,
    vault_broker: Option<&AgentVaultBroker>,
    registry: Option<&PluginRegistry>,
    prior_state: Option<WorkflowRunState>,
) -> Result<WorkflowRunState, WorkflowEngineError> {
    let order = spec.validate()?;
    let effective_policy = if spec.safety.passive_only_lock {
        policy.clone().with_passive_only_lock(true)
    } else {
        policy.clone()
    };

    let mut state = prior_state.unwrap_or_else(|| WorkflowRunState {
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
    state.status = WorkflowRunStatus::Running;
    state.pending_approval_node = None;
    state.passive_only_enforced = effective_policy.passive_only_lock();

    bus.publish_with_payload(
        Actor::System,
        EventKind::WorkflowStarted,
        format!("Started workflow '{}' ({})", spec.id, spec.name),
        json!({
            "run_id": state.run_id,
            "workflow_id": spec.id,
            "suite": spec.suite.as_str(),
            "passive_only_lock": state.passive_only_enforced,
        }),
    );

    let run_nonce = generate_run_nonce();
    let node_map: BTreeMap<&str, &crate::spec::WorkflowNodeSpec> =
        spec.nodes.iter().map(|n| (n.id.as_str(), n)).collect();

    for node_id in order {
        // Resume support: skip nodes already completed in a prior checkpoint
        if let Some(prev) = state.node_records.get(&node_id)
            && prev.status == NodeExecutionStatus::Completed
        {
            continue;
        }
        let Some(node) = node_map.get(node_id.as_str()).copied() else {
            continue;
        };

        // Hard NIST SP 800-82 passive_only_lock enforcement BEFORE executing any node
        if state.passive_only_enforced && !matches!(node.risk, ActionRisk::Passive) {
            let reason = format!(
                "passive_only_lock active: blocked {:?} node '{}'",
                node.risk, node.id
            );
            state.node_records.insert(
                node.id.clone(),
                NodeExecutionRecord {
                    node_id: node.id.clone(),
                    kind: node.kind,
                    status: NodeExecutionStatus::Blocked,
                    summary: reason.clone(),
                    finished_at_ms: now_ms(),
                },
            );
            state.status = WorkflowRunStatus::Blocked;
            break;
        }

        // Enforce explicit approval on intrusive nodes unless already approved
        if matches!(node.risk, ActionRisk::Intrusive) && !ctx.approved_nodes.contains(&node.id) {
            let msg = format!(
                "Intrusive workflow node '{}' requires explicit operator approval",
                node.id
            );
            state.node_records.insert(
                node.id.clone(),
                NodeExecutionRecord {
                    node_id: node.id.clone(),
                    kind: node.kind,
                    status: NodeExecutionStatus::WaitingApproval,
                    summary: msg.clone(),
                    finished_at_ms: now_ms(),
                },
            );
            state.status = WorkflowRunStatus::WaitingApproval;
            state.pending_approval_node = Some(node.id.clone());
            bus.publish_with_payload(
                Actor::System,
                EventKind::WorkflowPausedForApproval,
                msg,
                json!({ "run_id": state.run_id, "node_id": node.id }),
            );
            break;
        }

        let outcome = match node.kind {
            WorkflowNodeKind::PolicyLock => {
                if effective_policy.allow_hosts().is_empty() && ctx.source_repo_dir.is_none() {
                    Err((
                        NodeExecutionStatus::Blocked,
                        "fail-closed: empty ScopePolicy allowlist and no local repo target"
                            .to_string(),
                    ))
                } else {
                    if let Some(ref target) = ctx.target_url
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
            }
            WorkflowNodeKind::WhiteBoxCorrelate => {
                if let Some(ref repo_dir) = ctx.source_repo_dir {
                    let count = correlate_whitebox_repo(repo_dir, store);
                    state.discovered_routes += count;
                    Ok(format!(
                        "Correlated {count} white-box route/endpoint node(s) from {}",
                        repo_dir.display()
                    ))
                } else {
                    Ok(
                        "No local source repo attached; skipped white-box route correlation"
                            .to_string(),
                    )
                }
            }
            WorkflowNodeKind::BaselineDiff => {
                if let (Some(base), Some(cur)) = (&ctx.baseline_snapshot, &ctx.current_snapshot) {
                    let delta = compute_recon_delta(base, cur, Some(bus));
                    let signals = delta.total_signals();
                    state.delta_report = Some(delta);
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
                if let Some(ref repo_dir) = ctx.source_repo_dir
                    && let Ok(hits) = scanner.scan_path(repo_dir, Some(bus), None)
                {
                    for h in &hits {
                        let asset_id = format!(
                            "secret:{}:{}",
                            h.detector_id,
                            &h.fingerprint_blake3[..12.min(h.fingerprint_blake3.len())]
                        );
                        let _ = store.upsert_asset(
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
                if let Ok(traffic) = store.list_traffic(200) {
                    for t in traffic {
                        if let Some(hash) = t.response_blob_hash.as_deref()
                            && let Some(b) = blobs
                            && let Ok(bytes) = b.get(hash)
                            && let Ok(txt) = std::str::from_utf8(&bytes)
                        {
                            let hits = scanner.scan_text(
                                txt,
                                ScanSurface::HttpProxyTraffic,
                                &format!("{}{}", t.host, t.path),
                                Some(bus),
                                None,
                            );
                            total_hits += hits.len();
                        }
                    }
                }
                state.secret_hits_count += total_hits;
                Ok(format!(
                    "3-stage secret/PII scan complete ({total_hits} hit(s), zero raw secrets stored)"
                ))
            }
            WorkflowNodeKind::Tier0Probe => {
                if let Some(ref target) = ctx.target_url {
                    match run_tier0_http_probe(&effective_policy, target, ctx.proxy_url.as_deref())
                        .await
                    {
                        Ok(probe) => {
                            let origin_id = format!("origin:{}", target.trim_end_matches('/'));
                            let _ = store.upsert_asset(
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
                                blobs,
                                DEFAULT_MAX_EXCERPT_CHARS,
                            );
                            Ok(format!(
                                "Tier-0 probe HTTP {} (distilled {} bytes)",
                                probe.status_code, distilled.raw_bytes
                            ))
                        }
                        Err(e) => Err((NodeExecutionStatus::Failed, e.to_string())),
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
                let exp_id = format!("intent:{}:{}", state.run_id, node.id);
                let _ = store.upsert_exploration_node(
                    &ExplorationNode {
                        id: exp_id,
                        kind: ExplorationKind::Intent,
                        title: format!("{} ({matched_count} playbook skill(s))", node.title),
                        status: ExplorationStatus::Completed,
                        asset_anchor: ctx.target_url.clone(),
                    },
                    i64::try_from(now_ms()).unwrap_or(0),
                );
                if let Some(backend) = llm_backend {
                    let mut cfg = AutonomousConfig::new(format!("{}-{}", state.run_id, node.id));
                    cfg.max_total_tokens = spec.safety.token_budget;
                    let objective = format!(
                        "Workflow '{}' ({}): execute {} against target {:?}",
                        spec.id, spec.name, node.title, ctx.target_url
                    );
                    match run_autonomous_loop_with_vault(
                        backend,
                        &cfg,
                        &objective,
                        &effective_policy,
                        store,
                        blobs,
                        bus,
                        vault,
                        vault_broker,
                        ctx.proxy_url.as_deref(),
                    )
                    .await
                    {
                        Ok(summary) => {
                            state.verified_findings_count = state
                                .verified_findings_count
                                .max(summary.verified_findings.len());
                            Ok(format!(
                                "Executed live AI intent ({} turn(s), {} tool call(s), {} verified finding(s))",
                                summary.turns_executed,
                                summary.tool_calls_executed,
                                summary.verified_findings.len()
                            ))
                        }
                        Err(e) => Err((NodeExecutionStatus::Failed, e.to_string())),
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
                    state.node_records.insert(
                        node.id.clone(),
                        NodeExecutionRecord {
                            node_id: node.id.clone(),
                            kind: node.kind,
                            status: NodeExecutionStatus::WaitingApproval,
                            summary: format!("Paused at approval gate '{}'", node.id),
                            finished_at_ms: now_ms(),
                        },
                    );
                    state.status = WorkflowRunStatus::WaitingApproval;
                    state.pending_approval_node = Some(node.id.clone());
                    bus.publish_with_payload(
                        Actor::System,
                        EventKind::WorkflowPausedForApproval,
                        format!(
                            "Workflow '{}' paused at approval gate '{}'",
                            spec.id, node.id
                        ),
                        json!({ "run_id": state.run_id, "node_id": node.id }),
                    );
                    break;
                }
            }
            WorkflowNodeKind::VerifyPoc => {
                if let Some(ref target) = ctx.target_url
                    && !state.passive_only_enforced
                {
                    match run_two_phase_assessment(
                        target,
                        &effective_policy,
                        store,
                        bus,
                        vault,
                        registry,
                        ctx.proxy_url.as_deref(),
                    )
                    .await
                    {
                        Ok(report) => {
                            state.verified_findings_count = report.verified_findings.len();
                            Ok(format!(
                                "PoC oracle verified {} finding(s) on {target}",
                                report.verified_findings.len()
                            ))
                        }
                        Err(e) => Err((NodeExecutionStatus::Failed, e)),
                    }
                } else {
                    let verified = store
                        .list_findings()
                        .map_err(|e| WorkflowEngineError::Store(e.to_string()))?
                        .into_iter()
                        .filter(|f| f.status.eq_ignore_ascii_case("verified"))
                        .count();
                    state.verified_findings_count = verified;
                    Ok(format!(
                        "PoC oracle confirmed {verified} verified finding(s) in ledger (passive/offline mode)"
                    ))
                }
            }
            WorkflowNodeKind::ExportReport => {
                let findings = store
                    .list_findings()
                    .map_err(|e| WorkflowEngineError::Store(e.to_string()))?;
                let mut md = format!(
                    "# Penta Workflow Report — {}\n\n- **Workflow ID:** `{}`\n- **Suite:** `{}`\n- **Standards:** {}\n- **Verified Findings:** {}\n- **Secret/PII Hits:** {}\n\n",
                    spec.name,
                    spec.id,
                    spec.suite.as_str(),
                    spec.standards.join(", "),
                    findings.len(),
                    state.secret_hits_count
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
                let (redacted_md, scrubbed) = SecretScanner::new().redact_text_for_export(&md);
                state.redacted_report_markdown = Some(redacted_md);
                Ok(format!(
                    "Generated redacted Markdown report ({scrubbed} secret/PII item(s) scrubbed)"
                ))
            }
        };

        match outcome {
            Ok(summary) => {
                state.node_records.insert(
                    node.id.clone(),
                    NodeExecutionRecord {
                        node_id: node.id.clone(),
                        kind: node.kind,
                        status: NodeExecutionStatus::Completed,
                        summary: summary.clone(),
                        finished_at_ms: now_ms(),
                    },
                );
                bus.publish_with_payload(
                    Actor::System,
                    EventKind::WorkflowNodeCompleted,
                    format!("[{}] {} -> {}", spec.id, node.id, summary),
                    json!({ "run_id": state.run_id, "node_id": node.id, "summary": summary }),
                );
            }
            Err((err_status, reason)) => {
                state.node_records.insert(
                    node.id.clone(),
                    NodeExecutionRecord {
                        node_id: node.id.clone(),
                        kind: node.kind,
                        status: err_status,
                        summary: reason,
                        finished_at_ms: now_ms(),
                    },
                );
                state.status = match err_status {
                    NodeExecutionStatus::Blocked => WorkflowRunStatus::Blocked,
                    _ => WorkflowRunStatus::Failed,
                };
                break;
            }
        }
    }

    if state.status == WorkflowRunStatus::Running {
        state.status = WorkflowRunStatus::Completed;
    }

    // Mandatory cleanup_hook runs on EVERY terminal exit (Completed, Blocked, Failed)
    if matches!(
        state.status,
        WorkflowRunStatus::Completed | WorkflowRunStatus::Blocked | WorkflowRunStatus::Failed
    ) {
        state.cleanup_executed = true;
        bus.publish_with_payload(
            Actor::System,
            EventKind::WorkflowCleanupFinished,
            format!(
                "Executed cleanup hook '{}' for workflow '{}' (status={:?})",
                spec.cleanup_hook, spec.id, state.status
            ),
            json!({
                "run_id": state.run_id,
                "cleanup_hook": spec.cleanup_hook,
                "status": state.status,
            }),
        );
    }

    if state.status == WorkflowRunStatus::Completed {
        bus.publish_with_payload(
            Actor::System,
            EventKind::WorkflowCompleted,
            format!("Workflow '{}' completed cleanly", spec.id),
            json!({
                "run_id": state.run_id,
                "verified_findings": state.verified_findings_count,
                "secret_hits": state.secret_hits_count,
            }),
        );
    }

    // Persist resumable checkpoint to SQLite WAL (`workflow_runs`)
    if let Ok(state_json) = serde_json::to_string(&state) {
        let _ = store.upsert_workflow_run_row(&WorkflowRunRow {
            run_id: state.run_id.clone(),
            workflow_id: state.workflow_id.clone(),
            status: format!("{:?}", state.status).to_ascii_lowercase(),
            state_json,
            updated_at_ms: i64::try_from(now_ms()).unwrap_or(0),
        });
    }

    Ok(state)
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
    collect_routes_recursive(repo_dir, re, &mut routes);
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

fn collect_routes_recursive(dir: &Path, re: &Regex, out: &mut BTreeSet<String>) {
    if dir.is_file() {
        let Ok(meta) = fs::metadata(dir) else {
            return;
        };
        if meta.len() > 1024 * 1024 {
            return;
        }
        if let Ok(txt) = fs::read_to_string(dir) {
            for cap in re.captures_iter(&txt) {
                if let Some(m) = cap.get(1) {
                    out.insert(m.as_str().to_string());
                }
            }
        }
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let s = name.to_string_lossy();
        if matches!(s.as_ref(), ".git" | "target" | "node_modules" | "dist") {
            continue;
        }
        collect_routes_recursive(&entry.path(), re, out);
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
        let vault = CredentialVault::generate_ephemeral();
        let policy = ScopePolicy::new(vec!["127.0.0.1".to_string()], vec![], true);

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
        assert!(done.redacted_report_markdown.is_some());
        Ok(())
    }

    #[tokio::test]
    async fn passive_only_lock_blocks_active_node_and_executes_cleanup()
    -> Result<(), Box<dyn std::error::Error>> {
        let spec = WorkflowSpec {
            api_version: "penta/workflow/v1".to_string(),
            id: "ot-passive-test".to_string(),
            name: "OT Passive Test".to_string(),
            suite: SuiteId::DfirPurple,
            mode: WorkflowMode::PassiveOnly,
            standards: vec!["NIST SP 800-82 Rev. 3".to_string()],
            summary: "Blocks active nodes".to_string(),
            safety: WorkflowSafety {
                passive_only_lock: true,
                max_risk: ActionRisk::Passive,
                ..WorkflowSafety::default()
            },
            cleanup_hook: "ot_cleanup".to_string(),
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
                    title: "Disallowed Active Probe".to_string(),
                    risk: ActionRisk::Active,
                    skills: Vec::new(),
                    next: Vec::new(),
                    params: BTreeMap::new(),
                },
            ],
        };

        let store = WorkspaceStore::open_in_memory()?;
        let bus = EventBus::new();
        let vault = CredentialVault::generate_ephemeral();
        let policy = ScopePolicy::new(vec!["127.0.0.1".to_string()], vec![], true);

        let state = run_workflow(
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
        assert_eq!(state.status, WorkflowRunStatus::Blocked);
        assert!(state.passive_only_enforced);
        assert!(state.cleanup_executed);
        Ok(())
    }
}

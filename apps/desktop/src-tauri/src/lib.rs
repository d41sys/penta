//! Tauri v2 native IPC bridge linking all pure-Rust `penta-*` crates directly in-process.
//!
//! Zero localhost HTTP API port, zero JWT in JS storage, zero CORS surface.
//! Streams live PTY bytes (`pty://output`) and EventBus notifications (`penta://event`) over
//! private native IPC.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use penta_agent::{
    AssessmentReport, AuthRole, AutonomousConfig, AutonomousRunSummary, BreakerRegistry,
    BreakerStatus, CredentialVault, HttpLlmBackend, KnowledgeEntry, LlmPoolEntry, LlmProviderKind,
    MentorCard, MentorLens, ModelProfile, PlaybookSkill, SideQuestionResponse,
    answer_side_question, compute_finding_fingerprint, list_playbook_skills, run_autonomous_loop,
    run_two_phase_assessment, save_playbook_skill, search_knowledge,
};
use penta_core::{
    Actor, AlertChannelConfig, AlertSnapshot, ApprovalRuleRecord, AssetKind, AssetNode, BlobStore,
    CoverageEntryRecord, EventBus, EventKind, ExplorationKind, ExplorationNode, ExplorationStatus,
    FindingRecord, FindingRetestRecord, GraphSnapshot, HypothesisRecord, IntegrityReport,
    PersistedRewriteRule, TrafficRecord, TrafficSearchHit, WebSocketFrameRecord, WorkspaceStore,
    export_traffic_har, render_alert_payload,
};
use penta_lab::{LabScenario, RunningLab, STARTER_LABS, start_practice_lab};
use penta_plugins::{
    PluginManifest, PluginRegistry, RemoteMcpProbeResult, RemoteMcpServerConfig, Tier0ProbeResult,
    probe_remote_mcp_tools, run_luau_http_hook, run_tier0_http_probe,
};
use penta_policy::{
    ApprovalMatchKind, ApprovalRule, ApprovalRuleAction, NoiseProfile, NoiseProfileSpec,
    PolicyDecision, ScopePolicy, WorkspaceRoot, evaluate_approval_rules, evaluate_shell_command,
    validate_always_allow_prefix,
};
use penta_proxy::{
    AssetEnrichmentResult, InterceptResolution, PendingIntercept, ProxyConfig, ReplayRequest,
    ReplayResponse, RewriteRule, RoleDiffResult, RunningProxy, RunningSocks5Proxy,
    diff_role_replay, enrich_asset_target, replay_request, start_proxy, start_socks5_proxy,
};
use penta_pty::{PtyConfig, PtySession};
use serde::Serialize;
use serde_json::{Value, json};
use tauri::{AppHandle, Emitter};
use tokio::sync::Mutex;

const MAX_PTY_SCROLLBACK_BYTES: usize = 131_072;

#[derive(Debug)]
struct PtyEntry {
    session: PtySession,
    scrollback: Arc<Mutex<Vec<u8>>>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PtyOutputEvent {
    pub session_id: String,
    pub data: String,
}

#[derive(Debug, Serialize)]
pub struct PtyEnsurePayload {
    pub session_id: String,
    pub replay_utf8: String,
    pub existed: bool,
}

#[derive(Debug)]
struct DesktopState {
    workspace_dir: PathBuf,
    store: WorkspaceStore,
    blobs: BlobStore,
    bus: EventBus,
    scope: Mutex<ScopePolicy>,
    vault: Mutex<CredentialVault>,
    vault_roles: Mutex<Vec<VaultRoleSummary>>,
    mentor: Mutex<MentorLens>,
    active_lab: Mutex<Option<RunningLab>>,
    active_proxy: Mutex<Option<RunningProxy>>,
    active_socks5: Mutex<Option<RunningSocks5Proxy>>,
    llm_breakers: BreakerRegistry,
    pty_sessions: Mutex<BTreeMap<String, PtyEntry>>,
}

#[derive(Debug, Clone, Serialize)]
pub struct VaultRoleSummary {
    pub id: String,
    pub role: String,
    pub header_name: String,
}

#[derive(Debug, Serialize)]
pub struct WorkspaceInfoPayload {
    pub workspace_dir: String,
    pub allow_hosts: Vec<String>,
    pub deny_hosts: Vec<String>,
    pub allow_loopback_lab: bool,
    pub proxy_addr: Option<String>,
    pub lab_base_url: Option<String>,
    pub intercept_enabled: bool,
    pub vault_roles: Vec<VaultRoleSummary>,
}

#[derive(Debug, Serialize)]
pub struct LabLaunchResult {
    pub base_url: String,
    pub scope_host: String,
    pub scenarios: Vec<LabScenario>,
}

#[derive(Debug, Serialize)]
pub struct ProxyLaunchResult {
    pub listen_addr: String,
    pub ca_pem: String,
}

#[derive(Debug, Serialize)]
pub struct DualGraphPayload {
    pub assets: GraphSnapshot<AssetNode>,
    pub exploration: GraphSnapshot<ExplorationNode>,
}

#[derive(Debug, Serialize)]
pub struct TrafficDetailPayload {
    pub record: TrafficRecord,
    pub request_body: String,
    pub response_body: String,
}

#[derive(Debug, Serialize)]
pub struct RegistryPluginPayload {
    pub id: String,
    pub name: String,
    pub version: String,
    pub summary: String,
    pub tier: u8,
    pub risk: String,
    pub capabilities: Vec<String>,
    pub ephemeral_supported: bool,
    pub installed_on_path: bool,
    pub guide_markdown: String,
}

#[tauri::command]
fn list_starter_labs() -> Vec<LabScenario> {
    STARTER_LABS.to_vec()
}

#[tauri::command]
async fn get_workspace_info(
    state: tauri::State<'_, Arc<DesktopState>>,
) -> Result<WorkspaceInfoPayload, String> {
    let scope = state.scope.lock().await.clone();
    let proxy_guard = state.active_proxy.lock().await;
    let proxy_addr = proxy_guard.as_ref().map(|p| p.addr.to_string());
    let intercept_enabled = proxy_guard
        .as_ref()
        .is_some_and(|p| p.intercept.is_enabled());
    drop(proxy_guard);
    let lab_base_url = state
        .active_lab
        .lock()
        .await
        .as_ref()
        .map(RunningLab::base_url);
    let vault_roles = state.vault_roles.lock().await.clone();

    Ok(WorkspaceInfoPayload {
        workspace_dir: state.workspace_dir.display().to_string(),
        allow_hosts: scope.allow_hosts().to_vec(),
        deny_hosts: scope.deny_hosts().to_vec(),
        allow_loopback_lab: scope.allow_loopback_lab(),
        proxy_addr,
        lab_base_url,
        intercept_enabled,
        vault_roles,
    })
}

#[tauri::command]
async fn update_scope_config(
    state: tauri::State<'_, Arc<DesktopState>>,
    allow_hosts: Vec<String>,
    deny_hosts: Vec<String>,
    allow_loopback_lab: bool,
) -> Result<(), String> {
    let clean_allow: Vec<String> = allow_hosts
        .into_iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    let clean_deny: Vec<String> = deny_hosts
        .into_iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    *state.scope.lock().await = ScopePolicy::new(clean_allow, clean_deny, allow_loopback_lab);
    state
        .bus
        .publish(Actor::Operator, EventKind::AssetUpdated, "Updated workspace scope policy");
    Ok(())
}

#[tauri::command]
fn load_notes(state: tauri::State<'_, Arc<DesktopState>>) -> Result<String, String> {
    let root = WorkspaceRoot::open(&state.workspace_dir).map_err(|e| e.to_string())?;
    match root.read_to_string("notes.md") {
        Ok(text) => Ok(text),
        Err(_) => Ok(
            "# Penta Engagement Notes\n\n- Click **1-Click Practice Lab** to boot the local legal target (zero Docker).\n- Every terminal run, proxy exchange, and verified PoC is persisted in SQLite WAL + BLAKE3 blobs.\n"
                .to_string(),
        ),
    }
}

#[tauri::command]
fn save_notes(
    state: tauri::State<'_, Arc<DesktopState>>,
    content: String,
) -> Result<(), String> {
    let root = WorkspaceRoot::open(&state.workspace_dir).map_err(|e| e.to_string())?;
    root.write_bytes("notes.md", content.as_bytes())
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn list_vault_roles(
    state: tauri::State<'_, Arc<DesktopState>>,
) -> Result<Vec<VaultRoleSummary>, String> {
    Ok(state.vault_roles.lock().await.clone())
}

#[tauri::command]
async fn store_vault_role_secret(
    state: tauri::State<'_, Arc<DesktopState>>,
    role: String,
    header_name: String,
    secret_value: String,
) -> Result<Vec<VaultRoleSummary>, String> {
    let parsed_role = parse_auth_role(&role)?;
    let id = format!("role-{role}");
    state
        .vault
        .lock()
        .await
        .store_role_secret(&id, parsed_role, &header_name, &secret_value)
        .map_err(|e| e.to_string())?;

    let mut roles = state.vault_roles.lock().await;
    roles.retain(|r| r.role != role);
    roles.push(VaultRoleSummary {
        id,
        role,
        header_name,
    });
    Ok(roles.clone())
}

#[tauri::command]
fn list_registry_plugins() -> Result<Vec<RegistryPluginPayload>, String> {
    let candidates = [
        PathBuf::from("registry/registry.json"),
        PathBuf::from("../../registry/registry.json"),
        PathBuf::from("../../../registry/registry.json"),
    ];
    for reg_path in candidates {
        if let Ok(reg) = PluginRegistry::load(&reg_path) {
            let root = reg_path
                .parent()
                .and_then(|p| p.parent())
                .map_or_else(|| PathBuf::from("."), PathBuf::from);
            let mut out = Vec::with_capacity(reg.plugins.len());
            for entry in reg.plugins {
                let manifest_dir = root.join(&entry.manifest_path);
                let guide_markdown = manifest_dir
                    .parent()
                    .and_then(|d| PluginManifest::load_from_dir(d).ok())
                    .map(|(_, g)| g)
                    .unwrap_or_else(|| format!("# {}\n\n{}", entry.name, entry.summary));
                let installed_on_path = is_binary_on_path(&entry.id);
                out.push(RegistryPluginPayload {
                    id: entry.id,
                    name: entry.name,
                    version: entry.version,
                    summary: entry.summary,
                    tier: entry.tier,
                    risk: format!("{:?}", entry.risk).to_ascii_lowercase(),
                    capabilities: entry.capabilities,
                    ephemeral_supported: entry.ephemeral_supported,
                    installed_on_path,
                    guide_markdown,
                });
            }
            return Ok(out);
        }
    }
    Ok(Vec::new())
}

#[tauri::command]
async fn run_tier0_probe(
    state: tauri::State<'_, Arc<DesktopState>>,
    url: String,
) -> Result<Tier0ProbeResult, String> {
    let policy = state.scope.lock().await.clone();
    let proxy_url = state
        .active_proxy
        .lock()
        .await
        .as_ref()
        .map(|p| format!("http://{}", p.addr));
    let res = run_tier0_http_probe(&policy, &url, proxy_url.as_deref())
        .await
        .map_err(|e| e.to_string())?;

    let origin_id = format!("origin:{}", res.url);
    let _ = state.store.upsert_asset(
        &AssetNode {
            id: origin_id.clone(),
            kind: AssetKind::Origin,
            label: res.url.clone(),
            metadata: json!({
                "status": res.status_code,
                "title": res.title,
                "tech": res.detected_tech,
            }),
        },
        now_ms(),
    );
    state.bus.publish_with_payload(
        Actor::Operator,
        EventKind::AssetDiscovered,
        format!("Tier-0 probe {} -> HTTP {}", res.url, res.status_code),
        json!({ "asset_id": origin_id, "status": res.status_code }),
    );
    Ok(res)
}

#[tauri::command]
async fn start_lab_session(
    state: tauri::State<'_, Arc<DesktopState>>,
) -> Result<LabLaunchResult, String> {
    let lab = start_practice_lab(0).await.map_err(|e| e.to_string())?;
    let base_url = lab.base_url();
    let scope_host = lab.addr.to_string();

    *state.scope.lock().await = ScopePolicy::new(vec![scope_host.clone()], vec![], true);

    // Seed default lab credentials into AES-256-GCM vault
    {
        let mut vault = state.vault.lock().await;
        let _ = vault.store_role_secret(
            "role-user_a",
            AuthRole::UserA,
            "Authorization",
            "Bearer demo-token-alice",
        );
        let _ = vault.store_role_secret(
            "role-user_b",
            AuthRole::UserB,
            "Authorization",
            "Bearer demo-token-bob",
        );
    }
    {
        let mut roles = state.vault_roles.lock().await;
        roles.clear();
        roles.push(VaultRoleSummary {
            id: "role-user_a".to_string(),
            role: "user_a".to_string(),
            header_name: "Authorization".to_string(),
        });
        roles.push(VaultRoleSummary {
            id: "role-user_b".to_string(),
            role: "user_b".to_string(),
            header_name: "Authorization".to_string(),
        });
    }

    let mut guard = state.active_lab.lock().await;
    if let Some(prev) = guard.take() {
        prev.shutdown();
    }
    *guard = Some(lab);

    state.bus.publish_with_payload(
        Actor::System,
        EventKind::AssetDiscovered,
        format!("Practice Lab started at {base_url} (127.0.0.1 loopback only)"),
        json!({ "base_url": base_url, "scope_host": scope_host }),
    );

    Ok(LabLaunchResult {
        base_url,
        scope_host,
        scenarios: STARTER_LABS.to_vec(),
    })
}

#[tauri::command]
async fn start_proxy_session(
    state: tauri::State<'_, Arc<DesktopState>>,
    listen_addr: Option<String>,
) -> Result<ProxyLaunchResult, String> {
    let policy = state.scope.lock().await.clone();
    let cfg = ProxyConfig {
        listen_addr: listen_addr.unwrap_or_else(|| "127.0.0.1:8788".to_string()),
        ..ProxyConfig::default()
    };
    let running = start_proxy(
        cfg,
        policy,
        state.store.clone(),
        state.blobs.clone(),
        state.bus.clone(),
        "penta-desktop",
    )
    .await
    .map_err(|e| e.to_string())?;

    let res = ProxyLaunchResult {
        listen_addr: running.addr.to_string(),
        ca_pem: running.ca_pem.clone(),
    };
    let mut guard = state.active_proxy.lock().await;
    if let Some(prev) = guard.take() {
        prev.shutdown();
    }
    *guard = Some(running);
    Ok(res)
}

#[tauri::command]
async fn stop_proxy_session(state: tauri::State<'_, Arc<DesktopState>>) -> Result<(), String> {
    if let Some(prev) = state.active_proxy.lock().await.take() {
        prev.shutdown();
    }
    Ok(())
}

#[tauri::command]
async fn set_intercept_enabled(
    state: tauri::State<'_, Arc<DesktopState>>,
    enabled: bool,
) -> Result<bool, String> {
    let guard = state.active_proxy.lock().await;
    if let Some(proxy) = guard.as_ref() {
        proxy.intercept.set_enabled(enabled);
        Ok(proxy.intercept.is_enabled())
    } else {
        Err("Start the MITM proxy first before enabling intercept.".to_string())
    }
}

#[tauri::command]
async fn list_pending_intercepts(
    state: tauri::State<'_, Arc<DesktopState>>,
) -> Result<Vec<PendingIntercept>, String> {
    let guard = state.active_proxy.lock().await;
    Ok(guard
        .as_ref()
        .map_or_else(Vec::new, |p| p.intercept.list_pending()))
}

#[tauri::command]
async fn resolve_intercept(
    state: tauri::State<'_, Arc<DesktopState>>,
    id: u64,
    resolution: InterceptResolution,
) -> Result<bool, String> {
    let guard = state.active_proxy.lock().await;
    let proxy = guard
        .as_ref()
        .ok_or_else(|| "proxy is not running".to_string())?;
    Ok(proxy.intercept.resolve(id, resolution))
}

#[tauri::command]
async fn upsert_rewrite_rule(
    state: tauri::State<'_, Arc<DesktopState>>,
    rule: RewriteRule,
) -> Result<(), String> {
    if let Some(proxy) = state.active_proxy.lock().await.as_ref() {
        proxy.rewrite.upsert_rule(rule.clone()).map_err(|e| e.to_string())?;
    }
    let rule_json = serde_json::to_string(&rule).map_err(|e| e.to_string())?;
    state
        .store
        .upsert_rewrite_rule(&PersistedRewriteRule {
            id: rule.id,
            name: rule.name,
            enabled: rule.enabled,
            priority: rule.priority,
            rule_json,
            updated_at_ms: now_ms(),
        })
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn list_rewrite_rules(
    state: tauri::State<'_, Arc<DesktopState>>,
) -> Result<Vec<RewriteRule>, String> {
    let rows = state.store.list_rewrite_rules().map_err(|e| e.to_string())?;
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        if let Ok(rule) = serde_json::from_str::<RewriteRule>(&row.rule_json) {
            out.push(rule);
        }
    }
    Ok(out)
}

#[tauri::command]
async fn delete_rewrite_rule(
    state: tauri::State<'_, Arc<DesktopState>>,
    id: String,
) -> Result<bool, String> {
    if let Some(proxy) = state.active_proxy.lock().await.as_ref() {
        proxy.rewrite.remove_rule(&id);
    }
    state.store.delete_rewrite_rule(&id).map_err(|e| e.to_string())
}

#[tauri::command]
async fn run_lab_assessment(
    state: tauri::State<'_, Arc<DesktopState>>,
    base_url: String,
    scope_host: String,
) -> Result<AssessmentReport, String> {
    let policy = ScopePolicy::new(vec![scope_host], vec![], true);
    let vault = state.vault.lock().await.clone();

    let proxy_url = state
        .active_proxy
        .lock()
        .await
        .as_ref()
        .map(|p| format!("http://{}", p.addr));

    // Record Exploration Graph Goal + Intents
    let ts = now_ms();
    let _ = state.store.upsert_exploration_node(
        &ExplorationNode {
            id: "goal:assessment".to_string(),
            kind: ExplorationKind::Goal,
            title: format!("Assess {base_url}"),
            status: ExplorationStatus::Running,
            asset_anchor: Some(format!("origin:{base_url}")),
        },
        ts,
    );
    let _ = state.store.upsert_exploration_node(
        &ExplorationNode {
            id: "intent:tier0".to_string(),
            kind: ExplorationKind::Intent,
            title: "Phase 1 · Tier-0 HTTP Fingerprint".to_string(),
            status: ExplorationStatus::Completed,
            asset_anchor: Some(format!("origin:{base_url}")),
        },
        ts,
    );
    let _ = state
        .store
        .add_exploration_edge("goal:assessment", "intent:tier0", "decompose");

    let report = run_two_phase_assessment(
        &base_url,
        &policy,
        &state.store,
        &state.bus,
        &vault,
        None,
        proxy_url.as_deref(),
    )
    .await?;

    for f in &report.verified_findings {
        let node_id = format!("finding:{}", f.id);
        let _ = state.store.upsert_exploration_node(
            &ExplorationNode {
                id: node_id.clone(),
                kind: ExplorationKind::Finding,
                title: format!("{}: {}", f.id, f.title),
                status: ExplorationStatus::Completed,
            asset_anchor: f.asset_id.clone(),
        },
        now_ms(),
    );
    let _ = state
        .store
        .add_exploration_edge("intent:tier0", &node_id, "verified");
    }
    let _ = state.store.upsert_exploration_node(
        &ExplorationNode {
            id: "goal:assessment".to_string(),
            kind: ExplorationKind::Goal,
            title: format!("Assessed {base_url} ({} verified)", report.verified_findings.len()),
            status: ExplorationStatus::Completed,
            asset_anchor: Some(format!("origin:{base_url}")),
        },
        now_ms(),
    );

    Ok(report)
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn run_autonomous_agent(
    state: tauri::State<'_, Arc<DesktopState>>,
    objective: String,
    provider: String,
    base_url: String,
    model: String,
    api_key: Option<String>,
) -> Result<AutonomousRunSummary, String> {
    let policy = state.scope.lock().await.clone();
    let vault = state.vault.lock().await.clone();
    let proxy_url = state
        .active_proxy
        .lock()
        .await
        .as_ref()
        .map(|p| format!("http://{}", p.addr));
    let kind = match provider.to_ascii_lowercase().as_str() {
        "anthropic" => LlmProviderKind::Anthropic,
        "ollama" => LlmProviderKind::Ollama,
        _ => LlmProviderKind::OpenAiCompatible,
    };
    let backend = HttpLlmBackend::new(
        ModelProfile {
            id: "desktop-llm".to_string(),
            provider: kind,
            base_url,
            model,
        },
        api_key.filter(|k| !k.trim().is_empty()),
    );
    let cfg = AutonomousConfig::new(format!("desktop-{}", now_ms()));
    run_autonomous_loop(
        &backend,
        &cfg,
        &objective,
        &policy,
        &state.store,
        Some(&state.blobs),
        &state.bus,
        &vault,
        proxy_url.as_deref(),
    )
    .await
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn replay_http_request(
    state: tauri::State<'_, Arc<DesktopState>>,
    method: String,
    url: String,
    headers: BTreeMap<String, String>,
    body_utf8: String,
) -> Result<ReplayResponse, String> {
    let policy = state.scope.lock().await.clone();
    let req = ReplayRequest {
        method,
        url,
        headers,
        body: body_utf8.into_bytes(),
    };
    replay_request(
        &req,
        &policy,
        &state.store,
        Some(&state.blobs),
        Some(&state.bus),
    )
    .await
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn diff_auth_roles_request(
    state: tauri::State<'_, Arc<DesktopState>>,
    method: String,
    url: String,
    baseline_role: String,
    test_role: String,
) -> Result<RoleDiffResult, String> {
    let policy = state.scope.lock().await.clone();
    let vault = state.vault.lock().await.clone();
    let base_hdr = parse_auth_role(&baseline_role)
        .ok()
        .and_then(|r| vault.header_for_role(r).ok());
    let test_hdr = parse_auth_role(&test_role)
        .ok()
        .and_then(|r| vault.header_for_role(r).ok());
    let req = ReplayRequest {
        method,
        url,
        headers: BTreeMap::new(),
        body: Vec::new(),
    };
    diff_role_replay(
        &req,
        &baseline_role,
        base_hdr.as_ref().map(|(k, v)| (k.as_str(), v.as_str())),
        &test_role,
        test_hdr.as_ref().map(|(k, v)| (k.as_str(), v.as_str())),
        &policy,
        &state.store,
        Some(&state.blobs),
        Some(&state.bus),
    )
    .await
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn pty_ensure(
    app: AppHandle,
    state: tauri::State<'_, Arc<DesktopState>>,
    session_id: Option<String>,
    cols: Option<u16>,
    rows: Option<u16>,
) -> Result<PtyEnsurePayload, String> {
    let sid = session_id.unwrap_or_else(|| "shell-1".to_string());
    {
        let sessions = state.pty_sessions.lock().await;
        if let Some(existing) = sessions.get(&sid) {
            if let (Some(c), Some(r)) = (cols, rows) {
                let _ = existing.session.resize(c, r);
            }
            let buf = existing.scrollback.lock().await;
            let replay_utf8 = String::from_utf8_lossy(&buf).into_owned();
            return Ok(PtyEnsurePayload {
                session_id: sid,
                replay_utf8,
                existed: true,
            });
        }
    }

    let proxy_url = state
        .active_proxy
        .lock()
        .await
        .as_ref()
        .map(|p| format!("http://{}", p.addr));
    let mut cfg = PtyConfig::for_workspace(state.workspace_dir.clone(), proxy_url);
    if let Some(c) = cols {
        cfg.cols = c;
    }
    if let Some(r) = rows {
        cfg.rows = r;
    }
    let (session, mut rx) = PtySession::spawn(&cfg, state.bus.clone()).map_err(|e| e.to_string())?;
    let scrollback = Arc::new(Mutex::new(Vec::<u8>::new()));
    let entry = PtyEntry {
        session,
        scrollback: Arc::clone(&scrollback),
    };
    state.pty_sessions.lock().await.insert(sid.clone(), entry);

    let emit_sid = sid.clone();
    tokio::spawn(async move {
        while let Some(chunk) = rx.recv().await {
            {
                let mut buf = scrollback.lock().await;
                buf.extend_from_slice(&chunk);
                if buf.len() > MAX_PTY_SCROLLBACK_BYTES {
                    let excess = buf.len() - MAX_PTY_SCROLLBACK_BYTES;
                    buf.drain(..excess);
                }
            }
            let text = String::from_utf8_lossy(&chunk).into_owned();
            let _ = app.emit(
                "pty://output",
                PtyOutputEvent {
                    session_id: emit_sid.clone(),
                    data: text,
                },
            );
        }
    });

    Ok(PtyEnsurePayload {
        session_id: sid,
        replay_utf8: String::new(),
        existed: false,
    })
}

#[tauri::command]
async fn pty_spawn(
    app: AppHandle,
    state: tauri::State<'_, Arc<DesktopState>>,
    session_id: Option<String>,
    cols: Option<u16>,
    rows: Option<u16>,
) -> Result<PtyEnsurePayload, String> {
    pty_ensure(app, state, session_id, cols, rows).await
}

#[tauri::command]
async fn pty_close(
    state: tauri::State<'_, Arc<DesktopState>>,
    session_id: String,
) -> Result<bool, String> {
    Ok(state.pty_sessions.lock().await.remove(&session_id).is_some())
}

#[tauri::command]
async fn list_pty_sessions(
    state: tauri::State<'_, Arc<DesktopState>>,
) -> Result<Vec<String>, String> {
    Ok(state.pty_sessions.lock().await.keys().cloned().collect())
}

#[tauri::command]
async fn pty_write(
    state: tauri::State<'_, Arc<DesktopState>>,
    session_id: Option<String>,
    data: String,
) -> Result<(), String> {
    let sid = session_id.unwrap_or_else(|| "shell-1".to_string());
    let guard = state.pty_sessions.lock().await;
    let pty = guard
        .get(&sid)
        .ok_or_else(|| format!("PTY session '{sid}' is not running"))?;
    pty.session
        .write_input(data.as_bytes())
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn pty_paste_for_review(
    state: tauri::State<'_, Arc<DesktopState>>,
    session_id: Option<String>,
    command: String,
) -> Result<(), String> {
    let sid = session_id.unwrap_or_else(|| "shell-1".to_string());
    let guard = state.pty_sessions.lock().await;
    let pty = guard
        .get(&sid)
        .ok_or_else(|| format!("PTY session '{sid}' is not running"))?;
    pty.session
        .paste_command_for_review(&command)
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn pty_resize(
    state: tauri::State<'_, Arc<DesktopState>>,
    session_id: Option<String>,
    cols: u16,
    rows: u16,
) -> Result<(), String> {
    let sid = session_id.unwrap_or_else(|| "shell-1".to_string());
    let guard = state.pty_sessions.lock().await;
    if let Some(pty) = guard.get(&sid) {
        pty.session.resize(cols, rows).map_err(|e| e.to_string())?;
    }
    Ok(())
}

#[tauri::command]
fn evaluate_terminal_command(
    state: tauri::State<'_, Arc<DesktopState>>,
    command: String,
) -> PolicyDecision {
    let base = evaluate_shell_command(&command);
    if matches!(base, PolicyDecision::Deny { .. }) {
        return base;
    }
    let persisted = state.store.list_approval_rules().unwrap_or_default();
    let rules: Vec<ApprovalRule> = persisted
        .into_iter()
        .map(|r| ApprovalRule {
            id: r.id,
            name: r.name,
            enabled: r.enabled,
            match_kind: match r.match_kind.as_str() {
                "regex" => ApprovalMatchKind::Regex,
                "argv_prefix" => ApprovalMatchKind::ArgvPrefix,
                _ => ApprovalMatchKind::String,
            },
            pattern: r.pattern,
            action: match r.action.as_str() {
                "allow" => ApprovalRuleAction::Allow,
                "deny" => ApprovalRuleAction::Deny,
                _ => ApprovalRuleAction::Ask,
            },
        })
        .collect();
    if let Some(m) = evaluate_approval_rules(&command, &rules) {
        return match m.action {
            ApprovalRuleAction::Deny => PolicyDecision::Deny { reason: m.reason },
            ApprovalRuleAction::Ask => PolicyDecision::RequireApproval { reason: m.reason },
            ApprovalRuleAction::Allow => PolicyDecision::Allow,
        };
    }
    base
}

#[tauri::command]
fn load_dual_graphs(
    state: tauri::State<'_, Arc<DesktopState>>,
) -> Result<DualGraphPayload, String> {
    let assets = state
        .store
        .load_asset_graph()
        .map_err(|e| e.to_string())?
        .export_snapshot();
    let exploration = state
        .store
        .load_exploration_graph()
        .map_err(|e| e.to_string())?
        .export_snapshot();
    Ok(DualGraphPayload {
        assets,
        exploration,
    })
}

#[tauri::command]
fn list_traffic(
    state: tauri::State<'_, Arc<DesktopState>>,
    limit: usize,
) -> Result<Vec<TrafficDetailPayload>, String> {
    let records = state.store.list_traffic(limit).map_err(|e| e.to_string())?;
    Ok(records
        .into_iter()
        .map(|record| {
            let request_body = record
                .request_blob_hash
                .as_deref()
                .and_then(|h| state.blobs.get(h).ok())
                .map(|b| String::from_utf8_lossy(&b).into_owned())
                .unwrap_or_default();
            let response_body = record
                .response_blob_hash
                .as_deref()
                .and_then(|h| state.blobs.get(h).ok())
                .map(|b| String::from_utf8_lossy(&b).into_owned())
                .unwrap_or_default();
            TrafficDetailPayload {
                record,
                request_body,
                response_body,
            }
        })
        .collect())
}

#[tauri::command]
fn search_traffic_fts(
    state: tauri::State<'_, Arc<DesktopState>>,
    query: String,
    limit: usize,
) -> Result<Vec<TrafficSearchHit>, String> {
    state
        .store
        .search_traffic_fts(&query, limit)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn list_ws_frames(
    state: tauri::State<'_, Arc<DesktopState>>,
    limit: usize,
) -> Result<Vec<WebSocketFrameRecord>, String> {
    state
        .store
        .list_ws_frames(None, limit)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn export_traffic_har_json(
    state: tauri::State<'_, Arc<DesktopState>>,
    limit: usize,
) -> Result<String, String> {
    let records = state.store.list_traffic(limit).map_err(|e| e.to_string())?;
    let har = export_traffic_har(&records, Some(&state.blobs));
    serde_json::to_string_pretty(&har).map_err(|e| e.to_string())
}

#[tauri::command]
fn export_findings_report(
    state: tauri::State<'_, Arc<DesktopState>>,
    format: String,
) -> Result<String, String> {
    let findings = state.store.list_findings().map_err(|e| e.to_string())?;
    if format.eq_ignore_ascii_case("sarif") {
        let results: Vec<Value> = findings
            .iter()
            .map(|f| {
                let level = match f.severity.to_ascii_lowercase().as_str() {
                    "critical" | "high" => "error",
                    "medium" => "warning",
                    _ => "note",
                };
                json!({
                    "ruleId": f.vuln_class,
                    "level": level,
                    "message": { "text": format!("{}: {}", f.title, f.summary) },
                    "properties": { "id": f.id, "status": f.status, "poc": f.poc_script }
                })
            })
            .collect();
        let sarif = json!({
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [{
                "tool": { "driver": { "name": "Penta", "version": env!("CARGO_PKG_VERSION") } },
                "results": results
            }]
        });
        return serde_json::to_string_pretty(&sarif).map_err(|e| e.to_string());
    }

    let mut md = String::from("# Penta Verified Findings Report\n\n");
    for f in findings {
        md.push_str(&format!(
            "## {} — {} [{} · {}]\n\n- **Class:** {}\n- **Asset:** {}\n\n{}\n",
            f.id,
            f.title,
            f.severity.to_uppercase(),
            f.status,
            f.vuln_class,
            f.asset_id.as_deref().unwrap_or("unassigned"),
            f.summary
        ));
        if let Some(poc) = f.poc_script {
            md.push_str(&format!("\n```bash\n{poc}\n```\n\n"));
        }
    }
    Ok(md)
}

#[tauri::command]
fn verify_workspace_integrity(
    state: tauri::State<'_, Arc<DesktopState>>,
) -> Result<IntegrityReport, String> {
    state
        .store
        .verify_workspace_integrity(&state.blobs)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn list_findings(
    state: tauri::State<'_, Arc<DesktopState>>,
) -> Result<Vec<FindingRecord>, String> {
    state.store.list_findings().map_err(|e| e.to_string())
}

#[tauri::command]
async fn latest_mentor_cards(
    state: tauri::State<'_, Arc<DesktopState>>,
) -> Result<Vec<MentorCard>, String> {
    let events = state.bus.snapshot();
    let mut mentor = state.mentor.lock().await;
    let mut cards = Vec::new();
    for ev in &events {
        if let Some(card) = mentor.explain_event(ev)
            && !cards.iter().any(|c: &MentorCard| c.concept_key == card.concept_key)
        {
            cards.push(card);
        }
    }
    Ok(cards)
}

#[derive(Debug, Serialize)]
pub struct AlwaysAllowCheckPayload {
    pub eligible: bool,
    pub prefix: Option<String>,
    pub reason: Option<String>,
}

#[tauri::command]
fn check_always_allow_prefix(command: String) -> AlwaysAllowCheckPayload {
    match validate_always_allow_prefix(&command) {
        Ok(argv) => {
            let prefix = argv.into_iter().take(2).collect::<Vec<_>>().join(" ");
            AlwaysAllowCheckPayload {
                eligible: true,
                prefix: Some(prefix),
                reason: None,
            }
        }
        Err(err) => AlwaysAllowCheckPayload {
            eligible: false,
            prefix: None,
            reason: Some(err.to_string()),
        },
    }
}

#[tauri::command]
fn list_approval_rules(
    state: tauri::State<'_, Arc<DesktopState>>,
) -> Result<Vec<ApprovalRuleRecord>, String> {
    state.store.list_approval_rules().map_err(|e| e.to_string())
}

#[tauri::command]
fn upsert_approval_rule(
    state: tauri::State<'_, Arc<DesktopState>>,
    id: String,
    name: String,
    enabled: bool,
    match_kind: String,
    pattern: String,
    action: String,
) -> Result<ApprovalRuleRecord, String> {
    if action == "allow" && match_kind == "argv_prefix" {
        validate_always_allow_prefix(&pattern).map_err(|e| e.to_string())?;
    }
    let rec = ApprovalRuleRecord {
        id,
        name,
        enabled,
        match_kind,
        pattern,
        action,
        created_at_ms: now_ms(),
    };
    state
        .store
        .upsert_approval_rule(&rec)
        .map_err(|e| e.to_string())?;
    Ok(rec)
}

#[tauri::command]
fn delete_approval_rule(
    state: tauri::State<'_, Arc<DesktopState>>,
    id: String,
) -> Result<bool, String> {
    state
        .store
        .delete_approval_rule(&id)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn get_noise_profile(
    state: tauri::State<'_, Arc<DesktopState>>,
) -> Result<NoiseProfileSpec, String> {
    let raw = state
        .store
        .get_kv("noise_profile")
        .map_err(|e| e.to_string())?
        .unwrap_or_else(|| "balanced".to_string());
    Ok(NoiseProfile::from_str_lossy(&raw).spec())
}

#[tauri::command]
fn set_noise_profile(
    state: tauri::State<'_, Arc<DesktopState>>,
    profile: String,
) -> Result<NoiseProfileSpec, String> {
    let parsed = NoiseProfile::from_str_lossy(&profile);
    state
        .store
        .set_kv("noise_profile", parsed.as_str(), now_ms())
        .map_err(|e| e.to_string())?;
    Ok(parsed.spec())
}

#[tauri::command]
fn list_coverage_entries(
    state: tauri::State<'_, Arc<DesktopState>>,
) -> Result<Vec<CoverageEntryRecord>, String> {
    state
        .store
        .list_coverage_entries()
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn upsert_coverage_entry(
    state: tauri::State<'_, Arc<DesktopState>>,
    id: String,
    surface: String,
    risk_area: String,
    outcome: String,
    evidence: String,
    reason: String,
) -> Result<CoverageEntryRecord, String> {
    let rec = CoverageEntryRecord {
        id,
        surface,
        risk_area,
        outcome,
        evidence,
        reason,
        updated_at_ms: now_ms(),
    };
    state
        .store
        .upsert_coverage_entry(&rec)
        .map_err(|e| e.to_string())?;
    Ok(rec)
}

#[tauri::command]
fn compute_finding_fingerprint_cmd(
    vuln_class: String,
    asset: String,
    path_or_url: String,
) -> String {
    compute_finding_fingerprint(&vuln_class, &asset, &path_or_url)
}

#[tauri::command]
async fn retest_finding(
    state: tauri::State<'_, Arc<DesktopState>>,
    finding_id: String,
    method: String,
    url: String,
) -> Result<FindingRetestRecord, String> {
    let scope = state.scope.lock().await.clone();
    let req = ReplayRequest {
        method,
        url,
        headers: BTreeMap::new(),
        body: Vec::new(),
    };
    let ts = now_ms();
    let (verdict, status_code, summary) = match replay_request(
        &req,
        &scope,
        &state.store,
        Some(&state.blobs),
        Some(&state.bus),
    )
    .await {
        Ok(resp) => {
            if resp.status_code >= 400 {
                (
                    "fixed".to_string(),
                    Some(resp.status_code),
                    format!(
                        "Retest returned HTTP {} ({} bytes in {} ms) — vulnerability no longer reproduces.",
                        resp.status_code,
                        resp.body_utf8.len(),
                        resp.duration_ms
                    ),
                )
            } else {
                (
                    "reproduced".to_string(),
                    Some(resp.status_code),
                    format!(
                        "Retest still succeeded with HTTP {} ({} bytes in {} ms).",
                        resp.status_code,
                        resp.body_utf8.len(),
                        resp.duration_ms
                    ),
                )
            }
        }
        Err(err) => (
            "inconclusive".to_string(),
            None,
            format!("Retest inconclusive: {err}"),
        ),
    };
    let row_id = state
        .store
        .record_finding_retest(&finding_id, ts, &verdict, status_code, &summary, None)
        .map_err(|e| e.to_string())?;
    Ok(FindingRetestRecord {
        id: row_id,
        finding_id,
        timestamp_ms: ts,
        verdict,
        status_code,
        summary,
        evidence_blob_hash: None,
    })
}

#[tauri::command]
fn list_finding_retests(
    state: tauri::State<'_, Arc<DesktopState>>,
    finding_id: Option<String>,
) -> Result<Vec<FindingRetestRecord>, String> {
    state
        .store
        .list_finding_retests(finding_id.as_deref())
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn search_knowledge_base(
    query: String,
    framework: Option<String>,
    limit: Option<usize>,
) -> Vec<KnowledgeEntry> {
    search_knowledge(&query, framework.as_deref(), limit.unwrap_or(20))
}

#[tauri::command]
fn list_playbook_skills_cmd(
    state: tauri::State<'_, Arc<DesktopState>>,
) -> Vec<PlaybookSkill> {
    list_playbook_skills(Some(&state.workspace_dir))
}

#[tauri::command]
fn save_playbook_skill_cmd(
    state: tauri::State<'_, Arc<DesktopState>>,
    id: String,
    markdown: String,
) -> Result<PlaybookSkill, String> {
    save_playbook_skill(&state.workspace_dir, &id, &markdown)
}

#[tauri::command]
async fn ask_side_question_cmd(
    state: tauri::State<'_, Arc<DesktopState>>,
    question: String,
    provider: Option<String>,
    base_url: Option<String>,
    model: Option<String>,
    api_key: Option<String>,
) -> Result<SideQuestionResponse, String> {
    let scope = state.scope.lock().await.clone();
    let profile = match (provider, base_url, model) {
        (Some(p), Some(url), Some(m)) if !url.trim().is_empty() && !m.trim().is_empty() => {
            let kind = match p.to_ascii_lowercase().as_str() {
                "anthropic" => LlmProviderKind::Anthropic,
                "ollama" => LlmProviderKind::Ollama,
                _ => LlmProviderKind::OpenAiCompatible,
            };
            Some(ModelProfile {
                id: "side-question".to_string(),
                provider: kind,
                base_url: url,
                model: m,
            })
        }
        _ => None,
    };
    Ok(answer_side_question(&question, &state.store, &scope, profile, api_key).await)
}

#[tauri::command]
fn list_llm_pool_profiles(
    state: tauri::State<'_, Arc<DesktopState>>,
) -> Result<Vec<LlmPoolEntry>, String> {
    let raw = state
        .store
        .get_kv("llm_pool_profiles_json")
        .map_err(|e| e.to_string())?;
    match raw {
        Some(json_str) => serde_json::from_str(&json_str).map_err(|e| e.to_string()),
        None => Ok(Vec::new()),
    }
}

#[tauri::command]
fn save_llm_pool_profiles(
    state: tauri::State<'_, Arc<DesktopState>>,
    profiles: Vec<LlmPoolEntry>,
) -> Result<Vec<LlmPoolEntry>, String> {
    let json_str = serde_json::to_string(&profiles).map_err(|e| e.to_string())?;
    state
        .store
        .set_kv("llm_pool_profiles_json", &json_str, now_ms())
        .map_err(|e| e.to_string())?;
    Ok(profiles)
}

#[tauri::command]
fn list_llm_breaker_status(
    state: tauri::State<'_, Arc<DesktopState>>,
    profile_ids: Vec<String>,
) -> Vec<BreakerStatus> {
    state.llm_breakers.snapshot(&profile_ids, now_ms())
}

#[tauri::command]
fn reset_llm_breaker(state: tauri::State<'_, Arc<DesktopState>>, profile_id: String) -> bool {
    state.llm_breakers.reset(&profile_id);
    true
}

#[tauri::command]
async fn enrich_asset_host_cmd(
    state: tauri::State<'_, Arc<DesktopState>>,
    target: String,
) -> Result<AssetEnrichmentResult, String> {
    let scope = state.scope.lock().await.clone();
    enrich_asset_target(&target, &scope, &state.store, Some(&state.bus)).await
}

#[derive(Debug, Serialize)]
pub struct Socks5StatusPayload {
    pub running: bool,
    pub listen_addr: Option<String>,
    pub connections_total: u64,
}

#[tauri::command]
async fn get_socks5_status(
    state: tauri::State<'_, Arc<DesktopState>>,
) -> Result<Socks5StatusPayload, String> {
    let guard = state.active_socks5.lock().await;
    if let Some(s) = guard.as_ref() {
        Ok(Socks5StatusPayload {
            running: true,
            listen_addr: Some(s.listen_addr.to_string()),
            connections_total: s
                .connections_total
                .load(std::sync::atomic::Ordering::Relaxed),
        })
    } else {
        Ok(Socks5StatusPayload {
            running: false,
            listen_addr: None,
            connections_total: 0,
        })
    }
}

#[tauri::command]
async fn start_socks5_session(
    state: tauri::State<'_, Arc<DesktopState>>,
    listen_addr: Option<String>,
) -> Result<Socks5StatusPayload, String> {
    let mut guard = state.active_socks5.lock().await;
    if let Some(existing) = guard.as_ref() {
        return Ok(Socks5StatusPayload {
            running: true,
            listen_addr: Some(existing.listen_addr.to_string()),
            connections_total: existing
                .connections_total
                .load(std::sync::atomic::Ordering::Relaxed),
        });
    }
    let scope = Arc::new(state.scope.lock().await.clone());
    let addr = listen_addr.unwrap_or_else(|| "127.0.0.1:10808".to_string());
    let running = start_socks5_proxy(&addr, scope, state.bus.clone())
        .await
        .map_err(|e| e.to_string())?;
    let payload = Socks5StatusPayload {
        running: true,
        listen_addr: Some(running.listen_addr.to_string()),
        connections_total: 0,
    };
    *guard = Some(running);
    Ok(payload)
}

#[tauri::command]
async fn stop_socks5_session(state: tauri::State<'_, Arc<DesktopState>>) -> Result<bool, String> {
    let mut guard = state.active_socks5.lock().await;
    if let Some(mut s) = guard.take() {
        s.shutdown();
        return Ok(true);
    }
    Ok(false)
}

#[tauri::command]
fn test_luau_http_hook(
    script: String,
    fn_name: String,
    payload: Value,
) -> Result<Value, String> {
    run_luau_http_hook(&script, &fn_name, &payload).map_err(|e| e.to_string())
}

#[tauri::command]
fn list_remote_mcp_servers(
    state: tauri::State<'_, Arc<DesktopState>>,
) -> Result<Vec<RemoteMcpServerConfig>, String> {
    let raw = state
        .store
        .get_kv("remote_mcp_servers_json")
        .map_err(|e| e.to_string())?;
    match raw {
        Some(json_str) => serde_json::from_str(&json_str).map_err(|e| e.to_string()),
        None => Ok(Vec::new()),
    }
}

#[tauri::command]
fn save_remote_mcp_servers(
    state: tauri::State<'_, Arc<DesktopState>>,
    servers: Vec<RemoteMcpServerConfig>,
) -> Result<Vec<RemoteMcpServerConfig>, String> {
    let json_str = serde_json::to_string(&servers).map_err(|e| e.to_string())?;
    state
        .store
        .set_kv("remote_mcp_servers_json", &json_str, now_ms())
        .map_err(|e| e.to_string())?;
    Ok(servers)
}

#[tauri::command]
async fn probe_remote_mcp_server_cmd(
    server: RemoteMcpServerConfig,
) -> Result<RemoteMcpProbeResult, String> {
    probe_remote_mcp_tools(&server)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn list_alert_channels(
    state: tauri::State<'_, Arc<DesktopState>>,
) -> Result<Vec<AlertChannelConfig>, String> {
    let raw = state
        .store
        .get_kv("alert_channels_json")
        .map_err(|e| e.to_string())?;
    match raw {
        Some(json_str) => serde_json::from_str(&json_str).map_err(|e| e.to_string()),
        None => Ok(Vec::new()),
    }
}

#[tauri::command]
fn save_alert_channels(
    state: tauri::State<'_, Arc<DesktopState>>,
    channels: Vec<AlertChannelConfig>,
) -> Result<Vec<AlertChannelConfig>, String> {
    let json_str = serde_json::to_string(&channels).map_err(|e| e.to_string())?;
    state
        .store
        .set_kv("alert_channels_json", &json_str, now_ms())
        .map_err(|e| e.to_string())?;
    Ok(channels)
}

#[tauri::command]
fn preview_alert_channel_payload(
    channel: AlertChannelConfig,
) -> Value {
    let sample = AlertSnapshot {
        title: "Sample Verified Finding".to_string(),
        severity: if channel.min_severity.is_empty() {
            "high".to_string()
        } else {
            channel.min_severity.clone()
        },
        vuln_class: "CWE-639".to_string(),
        asset: "lab.local".to_string(),
        summary: "Test alert rendered by Penta outbound alert dispatcher.".to_string(),
    };
    render_alert_payload(channel.kind, &sample)
}

#[tauri::command]
fn list_hypotheses_cmd(
    state: tauri::State<'_, Arc<DesktopState>>,
) -> Result<Vec<HypothesisRecord>, String> {
    state.store.list_hypotheses().map_err(|e| e.to_string())
}

#[tauri::command]
fn upsert_hypothesis_cmd(
    state: tauri::State<'_, Arc<DesktopState>>,
    id: String,
    hypothesis: String,
    direction: String,
    status: String,
    close_reason: String,
    new_evidence: String,
    reopen_reason: String,
) -> Result<HypothesisRecord, String> {
    if status == "closed" && close_reason.trim().is_empty() {
        return Err("closing a hypothesis requires a close_reason".to_string());
    }
    let rec = HypothesisRecord {
        id,
        hypothesis,
        direction,
        status,
        close_reason,
        new_evidence,
        reopen_reason,
        updated_at_ms: now_ms(),
    };
    state
        .store
        .upsert_hypothesis(&rec)
        .map_err(|e| e.to_string())?;
    Ok(rec)
}

fn parse_auth_role(raw: &str) -> Result<AuthRole, String> {
    match raw.to_ascii_lowercase().as_str() {
        "anon" => Ok(AuthRole::Anon),
        "user_a" | "usera" => Ok(AuthRole::UserA),
        "user_b" | "userb" => Ok(AuthRole::UserB),
        "admin" => Ok(AuthRole::Admin),
        other => Err(format!("unknown auth role '{other}'")),
    }
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(0))
        .unwrap_or(0)
}

fn is_binary_on_path(bin: &str) -> bool {
    let Some(path_var) = std::env::var_os("PATH") else {
        return false;
    };
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(bin);
        if candidate.is_file() {
            return true;
        }
        #[cfg(windows)]
        {
            if dir.join(format!("{bin}.exe")).is_file() {
                return true;
            }
        }
    }
    false
}

fn default_workspace_dir() -> PathBuf {
    if let Some(home) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")) {
        let p = PathBuf::from(home).join(".penta").join("workspace");
        if std::fs::create_dir_all(&p).is_ok() {
            return p;
        }
    }
    let fallback = std::env::temp_dir().join("penta-desktop-workspace");
    let _ = std::fs::create_dir_all(&fallback);
    fallback
}

/// Launch the Tauri v2 desktop application with live EventBus forwarding.
pub fn run() {
    let workspace_dir = default_workspace_dir();
    let Ok(blobs) = BlobStore::open(workspace_dir.join("blobs")) else {
        eprintln!("failed to initialize Penta blob store");
        return;
    };
    let Ok(store) = WorkspaceStore::open(workspace_dir.join("workspace.db")) else {
        eprintln!("failed to initialize Penta workspace store");
        return;
    };

    let bus = EventBus::new();
    let state = Arc::new(DesktopState {
        workspace_dir,
        store,
        blobs,
        bus: bus.clone(),
        scope: Mutex::new(ScopePolicy::default()),
        vault: Mutex::new(CredentialVault::generate_ephemeral()),
        vault_roles: Mutex::new(Vec::new()),
        mentor: Mutex::new(MentorLens::new()),
        active_lab: Mutex::new(None),
        active_proxy: Mutex::new(None),
        active_socks5: Mutex::new(None),
        llm_breakers: BreakerRegistry::new(),
        pty_sessions: Mutex::new(BTreeMap::new()),
    });

    let _ = tauri::Builder::default()
        .manage(state)
        .setup(move |app| {
            let handle = app.handle().clone();
            let mut rx = bus.subscribe();
            tauri::async_runtime::spawn(async move {
                while let Ok(ev) = rx.recv().await {
                    let _ = handle.emit("penta://event", &ev);
                }
            });
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            list_starter_labs,
            get_workspace_info,
            update_scope_config,
            load_notes,
            save_notes,
            list_vault_roles,
            store_vault_role_secret,
            list_registry_plugins,
            run_tier0_probe,
            start_lab_session,
            start_proxy_session,
            stop_proxy_session,
            set_intercept_enabled,
            list_pending_intercepts,
            resolve_intercept,
            upsert_rewrite_rule,
            list_rewrite_rules,
            delete_rewrite_rule,
            run_lab_assessment,
            run_autonomous_agent,
            replay_http_request,
            diff_auth_roles_request,
            pty_ensure,
            pty_spawn,
            pty_close,
            list_pty_sessions,
            pty_write,
            pty_paste_for_review,
            pty_resize,
            evaluate_terminal_command,
            load_dual_graphs,
            list_traffic,
            search_traffic_fts,
            list_ws_frames,
            export_traffic_har_json,
            export_findings_report,
            verify_workspace_integrity,
            list_findings,
            latest_mentor_cards,
            check_always_allow_prefix,
            list_approval_rules,
            upsert_approval_rule,
            delete_approval_rule,
            get_noise_profile,
            set_noise_profile,
            list_coverage_entries,
            upsert_coverage_entry,
            compute_finding_fingerprint_cmd,
            retest_finding,
            list_finding_retests,
            search_knowledge_base,
            list_playbook_skills_cmd,
            save_playbook_skill_cmd,
            ask_side_question_cmd,
            list_llm_pool_profiles,
            save_llm_pool_profiles,
            list_llm_breaker_status,
            reset_llm_breaker,
            enrich_asset_host_cmd,
            get_socks5_status,
            start_socks5_session,
            stop_socks5_session,
            test_luau_http_hook,
            list_remote_mcp_servers,
            save_remote_mcp_servers,
            probe_remote_mcp_server_cmd,
            list_alert_channels,
            save_alert_channels,
            preview_alert_channel_payload,
            list_hypotheses_cmd,
            upsert_hypothesis_cmd,
        ])
        .run(tauri::generate_context!());
}

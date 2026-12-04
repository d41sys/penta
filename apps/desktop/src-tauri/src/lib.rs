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
    AssessmentReport, AuthRole, CredentialVault, MentorCard, MentorLens, run_two_phase_assessment,
};
use penta_core::{
    AssetNode, BlobStore, EventBus, ExplorationNode, FindingRecord, GraphSnapshot,
    PersistedRewriteRule, TrafficRecord, TrafficSearchHit, WorkspaceStore, export_traffic_har,
};
use penta_lab::{LabScenario, RunningLab, STARTER_LABS, start_practice_lab};
use penta_policy::{PolicyDecision, ScopePolicy, evaluate_shell_command};
use penta_proxy::{
    InterceptResolution, PendingIntercept, ProxyConfig, ReplayRequest, ReplayResponse, RewriteRule,
    RunningProxy, replay_request, start_proxy,
};
use penta_pty::{PtyConfig, PtySession};
use serde::Serialize;
use tauri::{AppHandle, Emitter};
use tokio::sync::Mutex;

#[derive(Debug)]
struct DesktopState {
    workspace_dir: PathBuf,
    store: WorkspaceStore,
    blobs: BlobStore,
    bus: EventBus,
    scope: Mutex<ScopePolicy>,
    mentor: Mutex<MentorLens>,
    active_lab: Mutex<Option<RunningLab>>,
    active_proxy: Mutex<Option<RunningProxy>>,
    active_pty: Mutex<Option<PtySession>>,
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

#[tauri::command]
fn list_starter_labs() -> Vec<LabScenario> {
    STARTER_LABS.to_vec()
}

#[tauri::command]
async fn start_lab_session(
    state: tauri::State<'_, Arc<DesktopState>>,
) -> Result<LabLaunchResult, String> {
    let lab = start_practice_lab(0).await.map_err(|e| e.to_string())?;
    let base_url = lab.base_url();
    let scope_host = lab.addr.to_string();

    *state.scope.lock().await = ScopePolicy::new(vec![scope_host.clone()], vec![], true);

    let mut guard = state.active_lab.lock().await;
    if let Some(prev) = guard.take() {
        prev.shutdown();
    }
    *guard = Some(lab);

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
        Err("proxy is not running".to_string())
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
    let mut vault = CredentialVault::generate_ephemeral();
    vault
        .store_role_secret(
            "alice",
            AuthRole::UserA,
            "Authorization",
            "Bearer demo-token-alice",
        )
        .map_err(|e| e.to_string())?;

    let proxy_url = state
        .active_proxy
        .lock()
        .await
        .as_ref()
        .map(|p| format!("http://{}", p.addr));

    run_two_phase_assessment(
        &base_url,
        &policy,
        &state.store,
        &state.bus,
        &vault,
        None,
        proxy_url.as_deref(),
    )
    .await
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
async fn pty_spawn(
    app: AppHandle,
    state: tauri::State<'_, Arc<DesktopState>>,
    cols: Option<u16>,
    rows: Option<u16>,
) -> Result<(), String> {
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
    *state.active_pty.lock().await = Some(session);

    tokio::spawn(async move {
        while let Some(chunk) = rx.recv().await {
            let text = String::from_utf8_lossy(&chunk).into_owned();
            let _ = app.emit("pty://output", text);
        }
    });
    Ok(())
}

#[tauri::command]
async fn pty_write(
    state: tauri::State<'_, Arc<DesktopState>>,
    data: String,
) -> Result<(), String> {
    let guard = state.active_pty.lock().await;
    let pty = guard
        .as_ref()
        .ok_or_else(|| "PTY session is not running".to_string())?;
    pty.write_input(data.as_bytes()).map_err(|e| e.to_string())
}

#[tauri::command]
async fn pty_paste_for_review(
    state: tauri::State<'_, Arc<DesktopState>>,
    command: String,
) -> Result<(), String> {
    let guard = state.active_pty.lock().await;
    let pty = guard
        .as_ref()
        .ok_or_else(|| "PTY session is not running".to_string())?;
    pty.paste_command_for_review(&command)
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn pty_resize(
    state: tauri::State<'_, Arc<DesktopState>>,
    cols: u16,
    rows: u16,
) -> Result<(), String> {
    let guard = state.active_pty.lock().await;
    if let Some(pty) = guard.as_ref() {
        pty.resize(cols, rows).map_err(|e| e.to_string())?;
    }
    Ok(())
}

#[tauri::command]
fn evaluate_terminal_command(command: String) -> PolicyDecision {
    evaluate_shell_command(&command)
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
fn export_traffic_har_json(
    state: tauri::State<'_, Arc<DesktopState>>,
    limit: usize,
) -> Result<String, String> {
    let records = state.store.list_traffic(limit).map_err(|e| e.to_string())?;
    let har = export_traffic_har(&records, Some(&state.blobs));
    serde_json::to_string_pretty(&har).map_err(|e| e.to_string())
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

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(0))
        .unwrap_or(0)
}

/// Launch the Tauri v2 desktop application with live EventBus forwarding.
pub fn run() {
    let workspace_dir = std::env::temp_dir().join("penta-desktop-workspace");
    let _ = std::fs::create_dir_all(&workspace_dir);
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
        mentor: Mutex::new(MentorLens::new()),
        active_lab: Mutex::new(None),
        active_proxy: Mutex::new(None),
        active_pty: Mutex::new(None),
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
            replay_http_request,
            pty_spawn,
            pty_write,
            pty_paste_for_review,
            pty_resize,
            evaluate_terminal_command,
            load_dual_graphs,
            list_traffic,
            search_traffic_fts,
            export_traffic_har_json,
            list_findings,
            latest_mentor_cards,
        ])
        .run(tauri::generate_context!());
}

//! Tauri v2 native IPC bridge linking `penta-*` crates directly in-process.
//!
//! Zero localhost HTTP API port, zero JWT in JS storage, zero CORS surface.

use std::sync::Arc;

use penta_agent::{
    AssessmentReport, AuthRole, CredentialVault, MentorCard, MentorLens, run_two_phase_assessment,
};
use penta_core::{
    AssetNode, EventBus, ExplorationNode, FindingRecord, GraphSnapshot, TrafficRecord,
    WorkspaceStore,
};
use penta_lab::{LabScenario, RunningLab, STARTER_LABS, start_practice_lab};
use penta_policy::{PolicyDecision, ScopePolicy, evaluate_shell_command};
use serde::Serialize;
use tokio::sync::Mutex;

#[derive(Debug)]
struct DesktopState {
    store: WorkspaceStore,
    bus: EventBus,
    mentor: Mutex<MentorLens>,
    active_lab: Mutex<Option<RunningLab>>,
}

#[derive(Debug, Serialize)]
pub struct LabLaunchResult {
    pub base_url: String,
    pub scope_host: String,
    pub scenarios: Vec<LabScenario>,
}

#[derive(Debug, Serialize)]
pub struct DualGraphPayload {
    pub assets: GraphSnapshot<AssetNode>,
    pub exploration: GraphSnapshot<ExplorationNode>,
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

    run_two_phase_assessment(
        &base_url,
        &policy,
        &state.store,
        &state.bus,
        &vault,
        None,
        None,
    )
    .await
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
) -> Result<Vec<TrafficRecord>, String> {
    state.store.list_traffic(limit).map_err(|e| e.to_string())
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

/// Launch the Tauri v2 desktop application.
pub fn run() {
    let Ok(store) = WorkspaceStore::open_in_memory() else {
        eprintln!("failed to initialize Penta workspace store");
        return;
    };
    let state = Arc::new(DesktopState {
        store,
        bus: EventBus::new(),
        mentor: Mutex::new(MentorLens::new()),
        active_lab: Mutex::new(None),
    });

    let _ = tauri::Builder::default()
        .manage(state)
        .invoke_handler(tauri::generate_handler![
            list_starter_labs,
            start_lab_session,
            run_lab_assessment,
            evaluate_terminal_command,
            load_dual_graphs,
            list_traffic,
            list_findings,
            latest_mentor_cards,
        ])
        .run(tauri::generate_context!());
}

//! Authorization pane: replay captured requests as other identities and without a session,
//! either over saved history on demand or live for each new in-scope proxied request.

use penta_core::HeaderList;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex};

use penta_core::store::{TrafficPage, TrafficQueryFilter, TrafficSort};
use penta_core::{EventKind, TrafficRecord, TrafficTool, WorkspaceStore};
use penta_proxy::ReplayRequest;
use penta_proxy::authz::{
    AuthzConfig, AuthzIdentity, AuthzOriginal, AuthzResult, check_authorization,
};
use penta_proxy::intruder::{AttackContext, AttackControl};
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter};
use tokio::sync::mpsc;

use crate::{DesktopState, now_ms, parse_auth_role, traffic_detail};

const SETTINGS_KV: &str = "authz_settings";
const RESULTS_KV: &str = "authz_results";
const AUTHZ_EVENT: &str = "penta://authz";
const MAX_RESULTS: usize = 2_000;
const MAX_RUN_EXCHANGES: usize = 5_000;
const MAX_RUNS: usize = 32;
const LIVE_QUEUE: usize = 256;
const PAGE: usize = 200;
/// Responses for these are page furniture, not access-controlled resources.
const STATIC_EXTENSIONS: &[&str] = &[
    "js", "css", "png", "jpg", "jpeg", "gif", "svg", "ico", "woff", "woff2", "ttf", "map", "webp",
];
const SKIPPED_REQUEST_HEADERS: &[&str] = &[
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "content-encoding",
];

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct AuthzSettings {
    pub config: AuthzConfig,
    /// Vault-stored identities added at run time; their secrets never leave the vault store.
    pub vault_roles: Vec<String>,
    pub live: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthzRunSpec {
    #[serde(default)]
    pub traffic_ids: Vec<i64>,
    #[serde(default)]
    pub hosts: Vec<String>,
    pub limit: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthzRunState {
    Running,
    Finished,
    Stopped,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthzRunSummary {
    pub id: u64,
    pub state: AuthzRunState,
    pub total: usize,
    pub done: usize,
    /// Exchanges that produced a result (the rest were skipped: not 2xx, method, static).
    pub tested: usize,
    pub started_at_ms: i64,
    pub finished_at_ms: Option<i64>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum AuthzEvent<'a> {
    Run { run: &'a AuthzRunSummary },
    Result { result: &'a AuthzResult },
    Cleared,
}

struct RunEntry {
    summary: AuthzRunSummary,
    control: Arc<AttackControl>,
}

static RUNS: LazyLock<Mutex<BTreeMap<u64, RunEntry>>> = LazyLock::new(Mutex::default);
static NEXT_RUN: AtomicU64 = AtomicU64::new(1);
static LIVE: AtomicBool = AtomicBool::new(false);
/// Serializes read-modify-write of the stored results.
static RESULTS_WRITE: Mutex<()> = Mutex::new(());

fn runs() -> std::sync::MutexGuard<'static, BTreeMap<u64, RunEntry>> {
    RUNS.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn load_settings(store: &WorkspaceStore) -> AuthzSettings {
    store
        .get_kv(SETTINGS_KV)
        .ok()
        .flatten()
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default()
}

fn load_results(store: &WorkspaceStore) -> Vec<AuthzResult> {
    store
        .get_kv(RESULTS_KV)
        .ok()
        .flatten()
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default()
}

/// Store `result` newest-first, keeping at most [`MAX_RESULTS`]; a newer check of the same
/// original exchange replaces the older one.
fn store_result(store: &WorkspaceStore, result: &AuthzResult) {
    let _guard = RESULTS_WRITE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut all = load_results(store);
    if result.original_traffic_id.is_some() {
        all.retain(|r| r.original_traffic_id != result.original_traffic_id);
    }
    all.insert(0, result.clone());
    all.truncate(MAX_RESULTS);
    if let Ok(raw) = serde_json::to_string(&all) {
        let _ = store.set_kv(RESULTS_KV, &raw, now_ms());
    }
}

fn is_static(path: &str) -> bool {
    let path = path.split(['?', '#']).next().unwrap_or_default();
    path.rsplit_once('.').is_some_and(|(_, ext)| {
        STATIC_EXTENSIONS
            .iter()
            .any(|s| s.eq_ignore_ascii_case(ext))
    })
}

/// Identities from the settings plus the selected vault roles that have a stored secret.
async fn identities(state: &DesktopState, settings: &AuthzSettings) -> Vec<AuthzIdentity> {
    let vault = state.vault.lock().await;
    let mut out = settings.config.identities.clone();
    for role in &settings.vault_roles {
        if let Ok((name, value)) =
            parse_auth_role(role).and_then(|r| vault.header_for_role(r).map_err(|e| e.to_string()))
        {
            out.push(AuthzIdentity {
                name: role.clone(),
                headers: BTreeMap::from([(name, value)]),
            });
        }
    }
    out
}

/// The captured request and response of `record`, ready to replay.
fn original(state: &DesktopState, record: TrafficRecord) -> (ReplayRequest, u16, Vec<u8>, i64) {
    let scheme = record.scheme.as_http_str().unwrap_or("http");
    let url = format!("{scheme}://{}{}", record.host, record.path);
    let detail = traffic_detail(state, record);
    let headers = HeaderList::from_json(&detail.record.request_headers_json)
        .unwrap_or_default()
        .into_iter()
        .filter(|(k, _)| {
            !SKIPPED_REQUEST_HEADERS
                .iter()
                .any(|skip| k.eq_ignore_ascii_case(skip))
        })
        .collect();
    let request = ReplayRequest {
        method: detail.record.method,
        url,
        headers,
        body: detail.request_body_raw,
    };
    (
        request,
        detail.record.status_code,
        detail.response_body.into_bytes(),
        detail.record.id,
    )
}

/// Check one stored exchange; stores and broadcasts the result. `None` when it was skipped.
async fn check_record(
    app: &AppHandle,
    state: &DesktopState,
    record: TrafficRecord,
    identities: &[AuthzIdentity],
    config: &AuthzConfig,
    control: &AttackControl,
) -> Option<AuthzResult> {
    if is_static(&record.path) {
        return None;
    }
    let (request, status, body, id) = original(state, record);
    let policy = state.scope.lock().await.clone();
    let pacer = state.pacer.lock().await.clone();
    let ctx = AttackContext {
        policy: &policy,
        pacer: &pacer,
        store: &state.store,
        blobs: Some(&state.blobs),
        bus: Some(&state.bus),
    };
    let result = check_authorization(
        AuthzOriginal {
            request: &request,
            status,
            body: &body,
            traffic_id: Some(id),
        },
        identities,
        config,
        ctx,
        control,
    )
    .await?;
    store_result(&state.store, &result);
    let _ = app.emit(AUTHZ_EVENT, AuthzEvent::Result { result: &result });
    Some(result)
}

fn update_run(app: &AppHandle, id: u64, change: impl FnOnce(&mut AuthzRunSummary)) {
    let summary = {
        let mut guard = runs();
        let Some(entry) = guard.get_mut(&id) else {
            return;
        };
        change(&mut entry.summary);
        entry.summary.clone()
    };
    let _ = app.emit(AUTHZ_EVENT, AuthzEvent::Run { run: &summary });
}

/// The exchanges a run covers: the given ids, or the newest proxied 2xx exchanges.
fn run_records(
    store: &WorkspaceStore,
    spec: &AuthzRunSpec,
    config: &AuthzConfig,
) -> Result<Vec<TrafficRecord>, String> {
    let filter = if spec.traffic_ids.is_empty() {
        TrafficQueryFilter {
            hosts: (!spec.hosts.is_empty()).then(|| spec.hosts.clone()),
            tools: vec![TrafficTool::Proxy],
            status_classes: vec![2],
            hide_extensions: STATIC_EXTENSIONS.iter().map(|s| (*s).to_string()).collect(),
            methods: if config.include_unsafe_methods {
                Vec::new()
            } else {
                vec!["GET".into(), "HEAD".into(), "OPTIONS".into()]
            },
            ..TrafficQueryFilter::default()
        }
    } else {
        TrafficQueryFilter {
            ids: Some(spec.traffic_ids.clone()),
            ..TrafficQueryFilter::default()
        }
    };
    let limit = if spec.traffic_ids.is_empty() {
        spec.limit.clamp(1, MAX_RUN_EXCHANGES)
    } else {
        spec.traffic_ids.len().min(MAX_RUN_EXCHANGES)
    };
    let mut out = Vec::new();
    while out.len() < limit {
        let page = store
            .query_traffic(
                &filter,
                TrafficSort::default(),
                TrafficPage {
                    offset: out.len() as u64,
                    limit: PAGE.min(limit - out.len()),
                },
            )
            .map_err(|e| e.to_string())?;
        if page.rows.is_empty() {
            break;
        }
        out.extend(page.rows.into_iter().map(|row| row.record));
    }
    Ok(out)
}

#[tauri::command]
pub(crate) fn get_authz_settings(state: tauri::State<'_, Arc<DesktopState>>) -> AuthzSettings {
    load_settings(&state.store)
}

#[tauri::command]
pub(crate) fn save_authz_settings(
    state: tauri::State<'_, Arc<DesktopState>>,
    settings: AuthzSettings,
) -> Result<AuthzSettings, String> {
    if !(0.0..=1.0).contains(&settings.config.similarity_threshold) {
        return Err("Similarity must be between 0 and 1.".into());
    }
    if let Some(identity) = settings
        .config
        .identities
        .iter()
        .find(|i| i.name.trim().is_empty() || i.headers.is_empty())
    {
        return Err(format!(
            "Identity \"{}\" needs a name and at least one header.",
            identity.name
        ));
    }
    let raw = serde_json::to_string(&settings).map_err(|e| e.to_string())?;
    state
        .store
        .set_kv(SETTINGS_KV, &raw, now_ms())
        .map_err(|e| e.to_string())?;
    LIVE.store(settings.live, Ordering::Relaxed);
    Ok(settings)
}

#[tauri::command]
pub(crate) async fn start_authz_run(
    app: AppHandle,
    state: tauri::State<'_, Arc<DesktopState>>,
    spec: AuthzRunSpec,
) -> Result<u64, String> {
    let settings = load_settings(&state.store);
    let identities = identities(&state, &settings).await;
    if identities.is_empty() && !settings.config.test_unauthenticated {
        return Err("Add an identity or turn on the unauthenticated check first.".into());
    }
    let records = run_records(&state.store, &spec, &settings.config)?;
    if records.is_empty() {
        return Err("No matching requests in history.".into());
    }
    let id = NEXT_RUN.fetch_add(1, Ordering::Relaxed);
    let control = Arc::new(AttackControl::default());
    let summary = AuthzRunSummary {
        id,
        state: AuthzRunState::Running,
        total: records.len(),
        done: 0,
        tested: 0,
        started_at_ms: now_ms(),
        finished_at_ms: None,
    };
    {
        let mut guard = runs();
        while guard.len() >= MAX_RUNS {
            let Some(oldest) = guard
                .iter()
                .find(|(_, e)| e.summary.state != AuthzRunState::Running)
                .map(|(k, _)| *k)
            else {
                return Err("Too many authorization runs are in progress.".into());
            };
            guard.remove(&oldest);
        }
        guard.insert(
            id,
            RunEntry {
                summary: summary.clone(),
                control: Arc::clone(&control),
            },
        );
    }
    let _ = app.emit(AUTHZ_EVENT, AuthzEvent::Run { run: &summary });
    let state = Arc::clone(&state);
    tauri::async_runtime::spawn(async move {
        for record in records {
            if control.is_stopped() {
                break;
            }
            let tested = check_record(
                &app,
                &state,
                record,
                &identities,
                &settings.config,
                &control,
            )
            .await
            .is_some();
            update_run(&app, id, |s| {
                s.done += 1;
                s.tested += usize::from(tested);
            });
        }
        update_run(&app, id, |s| {
            s.finished_at_ms = Some(now_ms());
            s.state = if control.is_stopped() {
                AuthzRunState::Stopped
            } else {
                AuthzRunState::Finished
            };
        });
    });
    Ok(id)
}

#[tauri::command]
pub(crate) fn stop_authz_run(run_id: u64) {
    if let Some(entry) = runs().get(&run_id) {
        entry.control.stop();
    }
}

#[tauri::command]
pub(crate) fn list_authz_runs() -> Vec<AuthzRunSummary> {
    runs().values().map(|e| e.summary.clone()).collect()
}

#[tauri::command]
pub(crate) fn list_authz_results(state: tauri::State<'_, Arc<DesktopState>>) -> Vec<AuthzResult> {
    load_results(&state.store)
}

#[tauri::command]
pub(crate) fn clear_authz_results(
    app: AppHandle,
    state: tauri::State<'_, Arc<DesktopState>>,
) -> Result<(), String> {
    let _guard = RESULTS_WRITE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    state
        .store
        .set_kv(RESULTS_KV, "[]", now_ms())
        .map_err(|e| e.to_string())?;
    let _ = app.emit(AUTHZ_EVENT, AuthzEvent::Cleared);
    Ok(())
}

/// Check each newly captured in-scope proxy exchange while live mode is on. Captures are queued
/// and checked one at a time; when the queue is full, new captures are skipped.
pub(crate) fn spawn_live_checker(app: AppHandle, state: Arc<DesktopState>) {
    LIVE.store(load_settings(&state.store).live, Ordering::Relaxed);
    let (tx, mut rx) = mpsc::channel::<i64>(LIVE_QUEUE);
    let mut events = state.bus.subscribe();
    tauri::async_runtime::spawn(async move {
        loop {
            let event = match events.recv().await {
                Ok(event) => event,
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
            };
            if event.kind != EventKind::TrafficExchangeCaptured || !LIVE.load(Ordering::Relaxed) {
                continue;
            }
            if let Some(id) = event.payload.get("traffic_id").and_then(|v| v.as_i64()) {
                let _ = tx.try_send(id);
            }
        }
    });
    tauri::async_runtime::spawn(async move {
        let control = AttackControl::default();
        while let Some(id) = rx.recv().await {
            if !LIVE.load(Ordering::Relaxed) {
                continue;
            }
            let Ok(Some(record)) = state.store.get_traffic_by_id(id) else {
                continue;
            };
            if record.tool != TrafficTool::Proxy {
                continue;
            }
            let in_scope = {
                let scheme = record.scheme.as_http_str().unwrap_or("http");
                state
                    .scope
                    .lock()
                    .await
                    .url_in_scope(&format!("{scheme}://{}{}", record.host, record.path))
            };
            if !in_scope {
                continue;
            }
            let settings = load_settings(&state.store);
            let identities = identities(&state, &settings).await;
            if identities.is_empty() && !settings.config.test_unauthenticated {
                continue;
            }
            check_record(
                &app,
                &state,
                record,
                &identities,
                &settings.config,
                &control,
            )
            .await;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use penta_core::TrafficScheme;

    fn record(method: &str, path: &str, status: u16, tool: TrafficTool) -> TrafficRecord {
        TrafficRecord {
            id: 0,
            timestamp_ms: 1,
            method: method.into(),
            host: "shop.test:443".into(),
            path: path.into(),
            status_code: status,
            request_blob_hash: None,
            response_blob_hash: None,
            request_headers_json: "{}".into(),
            response_headers_json: "{}".into(),
            scheme: TrafficScheme::Https,
            tool,
            http_version: String::new(),
            state: penta_core::TrafficState::Complete,
            state_reason: String::new(),
        }
    }

    #[test]
    fn history_runs_pick_successful_proxied_reads_unless_ids_are_given() -> Result<(), String> {
        let store = WorkspaceStore::open_in_memory().map_err(|e| e.to_string())?;
        let mut ids = Vec::new();
        for r in [
            record("GET", "/api/orders/7", 200, TrafficTool::Proxy),
            record("POST", "/api/orders", 201, TrafficTool::Proxy),
            record("GET", "/app.js", 200, TrafficTool::Proxy),
            record("GET", "/login", 302, TrafficTool::Proxy),
            record("GET", "/api/orders/8", 200, TrafficTool::Scanner),
        ] {
            ids.push(store.record_traffic(&r).map_err(|e| e.to_string())?);
        }
        let spec = AuthzRunSpec {
            traffic_ids: Vec::new(),
            hosts: Vec::new(),
            limit: 100,
        };
        let picked = run_records(&store, &spec, &AuthzConfig::default())?;
        let paths: Vec<_> = picked.iter().map(|r| r.path.as_str()).collect();
        assert_eq!(paths, ["/api/orders/7"]);

        let unsafe_too = AuthzConfig {
            include_unsafe_methods: true,
            ..AuthzConfig::default()
        };
        assert_eq!(run_records(&store, &spec, &unsafe_too)?.len(), 2);

        let chosen = AuthzRunSpec {
            traffic_ids: vec![ids[4], ids[3]],
            ..spec
        };
        assert_eq!(
            run_records(&store, &chosen, &AuthzConfig::default())?.len(),
            2
        );
        Ok(())
    }

    #[test]
    fn static_resources_are_not_checked() {
        assert!(is_static("/app/main.js?v=3"));
        assert!(is_static("/img/Logo.PNG"));
        assert!(!is_static("/api/orders/7"));
        assert!(!is_static("/api/v1.2/orders"));
    }
}

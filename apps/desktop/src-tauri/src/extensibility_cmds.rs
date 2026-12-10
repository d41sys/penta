//! Extensions pane: a workspace Luau script library run against one message, and custom YAML
//! checks run offline over saved history.

use penta_core::HeaderList;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Instant;

use penta_core::store::{TrafficPage, TrafficQueryFilter, TrafficSort};
use penta_core::{BlobStore, WorkspaceStore};
use penta_plugins::run_luau_http_hook;
use penta_proxy::active::{CustomCheckTestReport, test_custom_check};
use penta_proxy::intruder::{AttackContext, AttackControl};
use penta_proxy::templates::{AuditTemplate, sample_active_template_yaml};
use penta_proxy::{evaluate_yaml_template, parse_yaml_template};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tauri::{AppHandle, Emitter};

use crate::repeater_cmds::WireRequest;
use crate::{DesktopState, now_ms, traffic_detail_from};

const SCRIPTS_KV: &str = "extensibility_scripts";
const CHECK_RESULTS_KV: &str = "extensibility_check_results";
const CHECK_EVENT: &str = "penta://custom-checks";
const MAX_SCRIPTS: usize = 200;
const MAX_SCRIPT_BYTES: usize = 64 * 1024;
const MAX_CHECK_EXCHANGES: usize = 20_000;
const MAX_STORED_MATCHES: usize = 5_000;
const CHECK_PAGE: usize = 200;
const PROGRESS_EVERY: usize = 25;
const MAX_RUNS: usize = 32;

// ---------------------------------------------------------------------------------------------
// Script library

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScriptRecord {
    pub id: String,
    pub name: String,
    pub source: String,
    pub updated_at_ms: i64,
}

fn load_scripts(store: &WorkspaceStore) -> Result<Vec<ScriptRecord>, String> {
    match store.get_kv(SCRIPTS_KV).map_err(|e| e.to_string())? {
        Some(raw) => serde_json::from_str(&raw).map_err(|e| e.to_string()),
        None => Ok(Vec::new()),
    }
}

fn save_scripts(store: &WorkspaceStore, scripts: &[ScriptRecord]) -> Result<(), String> {
    let raw = serde_json::to_string(scripts).map_err(|e| e.to_string())?;
    store
        .set_kv(SCRIPTS_KV, &raw, now_ms())
        .map_err(|e| e.to_string())
}

/// Serializes read-modify-write of the script list and the stored check matches.
static KV_WRITE: Mutex<()> = Mutex::new(());

fn kv_write() -> std::sync::MutexGuard<'static, ()> {
    KV_WRITE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[tauri::command]
pub(crate) fn list_scripts(
    state: tauri::State<'_, Arc<DesktopState>>,
) -> Result<Vec<ScriptRecord>, String> {
    load_scripts(&state.store)
}

/// Create a script (no `id`) or replace the named one.
#[tauri::command]
pub(crate) fn save_script(
    state: tauri::State<'_, Arc<DesktopState>>,
    id: Option<String>,
    name: String,
    source: String,
) -> Result<ScriptRecord, String> {
    upsert_script(&state.store, id, &name, source)
}

fn upsert_script(
    store: &WorkspaceStore,
    id: Option<String>,
    name: &str,
    source: String,
) -> Result<ScriptRecord, String> {
    let name = name.trim();
    if name.is_empty() {
        return Err("Name the script.".into());
    }
    if source.len() > MAX_SCRIPT_BYTES {
        return Err(format!(
            "Scripts are limited to {} KiB.",
            MAX_SCRIPT_BYTES / 1024
        ));
    }
    let _guard = kv_write();
    let mut scripts = load_scripts(store)?;
    let now = now_ms();
    let record = match id.and_then(|id| scripts.iter_mut().find(|s| s.id == id)) {
        Some(existing) => {
            existing.name = name.to_string();
            existing.source = source;
            existing.updated_at_ms = now;
            existing.clone()
        }
        None => {
            if scripts.len() >= MAX_SCRIPTS {
                return Err(format!("The library holds at most {MAX_SCRIPTS} scripts."));
            }
            let mut seq = now;
            while scripts.iter().any(|s| s.id == format!("script-{seq}")) {
                seq += 1;
            }
            let record = ScriptRecord {
                id: format!("script-{seq}"),
                name: name.to_string(),
                source,
                updated_at_ms: now,
            };
            scripts.push(record.clone());
            record
        }
    };
    save_scripts(store, &scripts)?;
    Ok(record)
}

#[tauri::command]
pub(crate) fn delete_script(
    state: tauri::State<'_, Arc<DesktopState>>,
    id: String,
) -> Result<bool, String> {
    let _guard = kv_write();
    let mut scripts = load_scripts(&state.store)?;
    let before = scripts.len();
    scripts.retain(|s| s.id != id);
    if scripts.len() == before {
        return Ok(false);
    }
    save_scripts(&state.store, &scripts)?;
    Ok(true)
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScriptRunOutput {
    pub output: Value,
    pub duration_ms: u64,
}

/// Run `entry` (default `run`) from `source` in the sandboxed Luau runtime with `message` as
/// its only argument. Nothing is sent; the script sees and returns plain data.
#[tauri::command]
pub(crate) async fn run_script(
    source: String,
    entry: Option<String>,
    message: Value,
) -> Result<ScriptRunOutput, String> {
    let entry = entry
        .map(|e| e.trim().to_string())
        .filter(|e| !e.is_empty())
        .unwrap_or_else(|| "run".to_string());
    tauri::async_runtime::spawn_blocking(move || {
        let started = Instant::now();
        let output = run_luau_http_hook(&source, &entry, &message).map_err(|e| e.to_string())?;
        Ok(ScriptRunOutput {
            output,
            duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        })
    })
    .await
    .map_err(|e| e.to_string())?
}

// ---------------------------------------------------------------------------------------------
// Custom checks over saved history

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CheckRunSpec {
    pub template_ids: Vec<String>,
    /// Exact `host[:port]` values; empty means every host.
    #[serde(default)]
    pub hosts: Vec<String>,
    /// Newest exchanges first, at most this many.
    pub limit: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CheckMatch {
    pub run_id: u64,
    pub template_id: String,
    pub template_name: String,
    pub severity: String,
    pub traffic_id: i64,
    pub method: String,
    pub host: String,
    pub path: String,
    pub status_code: u16,
    pub evidence: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckRunState {
    Running,
    Finished,
    Stopped,
    Failed,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CheckRunSummary {
    pub id: u64,
    pub state: CheckRunState,
    pub started_at_ms: i64,
    pub finished_at_ms: Option<i64>,
    pub template_ids: Vec<String>,
    pub hosts: Vec<String>,
    pub total: usize,
    pub done: usize,
    pub matches: usize,
    pub error: Option<String>,
}

struct RunEntry {
    summary: CheckRunSummary,
    cancel: Arc<AtomicBool>,
}

static RUNS: LazyLock<Mutex<BTreeMap<u64, RunEntry>>> = LazyLock::new(Mutex::default);

fn runs() -> std::sync::MutexGuard<'static, BTreeMap<u64, RunEntry>> {
    RUNS.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn load_matches(store: &WorkspaceStore) -> Vec<CheckMatch> {
    store
        .get_kv(CHECK_RESULTS_KV)
        .ok()
        .flatten()
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default()
}

fn save_matches(store: &WorkspaceStore, matches: &[CheckMatch]) -> Result<(), String> {
    let raw = serde_json::to_string(matches).map_err(|e| e.to_string())?;
    store
        .set_kv(CHECK_RESULTS_KV, &raw, now_ms())
        .map_err(|e| e.to_string())
}

/// Keep the newest matches when the stored list would exceed its cap.
fn append_matches(store: &WorkspaceStore, new: &[CheckMatch]) -> Result<(), String> {
    if new.is_empty() {
        return Ok(());
    }
    let _guard = kv_write();
    let mut all = load_matches(store);
    all.extend_from_slice(new);
    let excess = all.len().saturating_sub(MAX_STORED_MATCHES);
    all.drain(..excess);
    save_matches(store, &all)
}

fn update_run(app: &AppHandle, id: u64, change: impl FnOnce(&mut CheckRunSummary)) {
    let summary = {
        let mut guard = runs();
        let Some(entry) = guard.get_mut(&id) else {
            return;
        };
        change(&mut entry.summary);
        entry.summary.clone()
    };
    let _ = app.emit(CHECK_EVENT, summary);
}

struct CheckPass {
    matches: Vec<CheckMatch>,
    done: usize,
    stopped: bool,
}

/// Evaluate `templates` against up to `spec.limit` saved exchanges, newest first.
/// `progress` gets `(done, total, matches)` every few exchanges.
fn evaluate_history(
    store: &WorkspaceStore,
    blobs: &BlobStore,
    templates: &[penta_proxy::templates::AuditTemplate],
    spec: &CheckRunSpec,
    run_id: u64,
    cancel: &AtomicBool,
    mut progress: impl FnMut(usize, usize, usize),
) -> Result<CheckPass, String> {
    let filter = TrafficQueryFilter {
        hosts: (!spec.hosts.is_empty()).then(|| spec.hosts.clone()),
        hide_without_response: true,
        ..TrafficQueryFilter::default()
    };
    let limit = spec.limit.clamp(1, MAX_CHECK_EXCHANGES);
    let mut matches = Vec::new();
    let mut done = 0_usize;
    let mut total = limit;
    let mut offset = 0_u64;
    while done < total {
        let page = store
            .query_traffic(
                &filter,
                TrafficSort::default(),
                TrafficPage {
                    offset,
                    limit: CHECK_PAGE.min(total - done),
                },
            )
            .map_err(|e| e.to_string())?;
        total = total.min(usize::try_from(page.total).unwrap_or(usize::MAX));
        if page.rows.is_empty() {
            break;
        }
        offset += page.rows.len() as u64;
        for row in page.rows {
            if cancel.load(Ordering::Relaxed) {
                return Ok(CheckPass {
                    matches,
                    done,
                    stopped: true,
                });
            }
            let detail = traffic_detail_from(blobs, row.record);
            let headers =
                HeaderList::from_json(&detail.record.response_headers_json).unwrap_or_default();
            for tpl in templates {
                let result = evaluate_yaml_template(
                    tpl,
                    detail.record.status_code,
                    &headers,
                    &detail.response_body,
                )?;
                if result.matched {
                    matches.push(CheckMatch {
                        run_id,
                        template_id: tpl.id.clone(),
                        template_name: tpl.name.clone(),
                        severity: tpl.severity.clone(),
                        traffic_id: detail.record.id,
                        method: detail.record.method.clone(),
                        host: detail.record.host.clone(),
                        path: detail.record.path.clone(),
                        status_code: detail.record.status_code,
                        evidence: result.evidence,
                    });
                }
            }
            done += 1;
            if done.is_multiple_of(PROGRESS_EVERY) {
                progress(done, total, matches.len());
            }
        }
    }
    Ok(CheckPass {
        matches,
        done,
        stopped: false,
    })
}

fn next_run_id() -> u64 {
    let base = u64::try_from(now_ms()).unwrap_or_default();
    let guard = runs();
    guard
        .keys()
        .next_back()
        .map_or(base, |last| base.max(last + 1))
}

/// Start a read-only pass of saved custom checks over saved history; no requests are sent.
#[tauri::command]
pub(crate) fn start_custom_check_run(
    app: AppHandle,
    state: tauri::State<'_, Arc<DesktopState>>,
    spec: CheckRunSpec,
) -> Result<CheckRunSummary, String> {
    let wanted: BTreeSet<&str> = spec.template_ids.iter().map(String::as_str).collect();
    if wanted.is_empty() {
        return Err("Select at least one check.".into());
    }
    let templates = state
        .store
        .list_audit_templates()
        .map_err(|e| e.to_string())?
        .into_iter()
        .filter(|t| wanted.contains(t.id.as_str()))
        .map(|t| parse_yaml_template(&t.yaml_text).map_err(|e| format!("Check '{}': {e}", t.name)))
        .collect::<Result<Vec<_>, _>>()?
        .into_iter()
        // Active checks send probes during scans; their matchers describe probe responses.
        .filter(|t| t.active.is_none())
        .collect::<Vec<_>>();
    if templates.is_empty() {
        return Err("None of the selected checks is passive; active checks run in scans.".into());
    }
    let id = next_run_id();
    let cancel = Arc::new(AtomicBool::new(false));
    let summary = CheckRunSummary {
        id,
        state: CheckRunState::Running,
        started_at_ms: now_ms(),
        finished_at_ms: None,
        template_ids: templates.iter().map(|t| t.id.clone()).collect(),
        hosts: spec.hosts.clone(),
        total: spec.limit.clamp(1, MAX_CHECK_EXCHANGES),
        done: 0,
        matches: 0,
        error: None,
    };
    {
        let mut guard = runs();
        // Drop the oldest finished runs; their matches stay stored until cleared.
        while guard.len() >= MAX_RUNS {
            let Some(oldest) = guard
                .iter()
                .find(|(_, e)| e.summary.state != CheckRunState::Running)
                .map(|(id, _)| *id)
            else {
                return Err(format!("{MAX_RUNS} check runs are active; stop one first."));
            };
            guard.remove(&oldest);
        }
        guard.insert(
            id,
            RunEntry {
                summary: summary.clone(),
                cancel: Arc::clone(&cancel),
            },
        );
    }
    let _ = app.emit(CHECK_EVENT, summary.clone());
    let state = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        let outcome = evaluate_history(
            &state.store,
            &state.blobs,
            &templates,
            &spec,
            id,
            &cancel,
            |done, total, n| {
                update_run(&app, id, |s| {
                    s.done = done;
                    s.total = total;
                    s.matches = n;
                });
            },
        )
        .and_then(|pass| {
            append_matches(&state.store, &pass.matches)?;
            Ok(pass)
        });
        update_run(&app, id, |s| {
            s.finished_at_ms = Some(now_ms());
            match outcome {
                Ok(pass) => {
                    s.matches = pass.matches.len();
                    s.done = pass.done;
                    if pass.stopped {
                        s.state = CheckRunState::Stopped;
                    } else {
                        s.state = CheckRunState::Finished;
                        s.total = pass.done;
                    }
                }
                Err(err) => {
                    s.state = CheckRunState::Failed;
                    s.error = Some(err);
                }
            }
        });
    });
    Ok(summary)
}

#[tauri::command]
pub(crate) fn list_custom_check_runs() -> Vec<CheckRunSummary> {
    runs().values().rev().map(|e| e.summary.clone()).collect()
}

#[tauri::command]
pub(crate) fn stop_custom_check_run(run_id: u64) {
    if let Some(entry) = runs().get(&run_id) {
        entry.cancel.store(true, Ordering::Relaxed);
    }
}

#[tauri::command]
pub(crate) fn list_custom_check_results(
    state: tauri::State<'_, Arc<DesktopState>>,
    run_id: Option<u64>,
) -> Vec<CheckMatch> {
    let mut matches = load_matches(&state.store);
    if let Some(run_id) = run_id {
        matches.retain(|m| m.run_id == run_id);
    }
    matches
}

/// Delete stored matches for one run, or all of them; finished runs leave the run list too.
#[tauri::command]
pub(crate) fn clear_custom_check_results(
    state: tauri::State<'_, Arc<DesktopState>>,
    run_id: Option<u64>,
) -> Result<usize, String> {
    let removed = {
        let _guard = kv_write();
        let mut matches = load_matches(&state.store);
        let before = matches.len();
        matches.retain(|m| run_id.is_some_and(|id| m.run_id != id));
        save_matches(&state.store, &matches)?;
        before - matches.len()
    };
    runs().retain(|id, e| {
        e.summary.state == CheckRunState::Running || run_id.is_some_and(|run| run != *id)
    });
    Ok(removed)
}

#[tauri::command]
pub(crate) fn list_check_hosts(
    state: tauri::State<'_, Arc<DesktopState>>,
) -> Result<Vec<String>, String> {
    let mut hosts = state
        .store
        .list_traffic_hosts()
        .map_err(|e| e.to_string())?;
    hosts.sort();
    Ok(hosts)
}

#[cfg(test)]
mod tests {
    use super::*;
    use penta_core::{TrafficRecord, TrafficScheme, TrafficTool};
    use serde_json::json;

    fn record(blobs: &BlobStore, path: &str, body: &str) -> TrafficRecord {
        TrafficRecord {
            id: 0,
            timestamp_ms: 1,
            method: "GET".into(),
            host: "shop.test:443".into(),
            path: path.into(),
            status_code: 500,
            request_blob_hash: None,
            response_blob_hash: Some(blobs.put(body.as_bytes()).expect("blob")),
            request_headers_json: "{}".into(),
            response_headers_json: "{}".into(),
            scheme: TrafficScheme::Https,
            tool: TrafficTool::Proxy,
            http_version: String::new(),
            state: penta_core::TrafficState::Complete,
            state_reason: String::new(),
        }
    }

    #[test]
    fn custom_check_runs_over_saved_history_and_stops_on_cancel() {
        let dir = std::env::temp_dir().join(format!("penta-ext-{}", std::process::id()));
        let store = WorkspaceStore::open_in_memory().expect("store");
        let blobs = BlobStore::open(dir.join("blobs")).expect("blobs");
        let hit = store
            .record_traffic(&record(&blobs, "/debug", "Error: Werkzeug Debugger active"))
            .expect("hit");
        store
            .record_traffic(&record(&blobs, "/clean", "Normal page"))
            .expect("miss");
        let tpl = parse_yaml_template(penta_proxy::sample_audit_template_yaml()).expect("tpl");
        let spec = CheckRunSpec {
            template_ids: vec![tpl.id.clone()],
            hosts: vec![],
            limit: 100,
        };

        let pass = evaluate_history(
            &store,
            &blobs,
            std::slice::from_ref(&tpl),
            &spec,
            7,
            &AtomicBool::new(false),
            |_, _, _| {},
        )
        .expect("run");
        assert!(!pass.stopped);
        assert_eq!(pass.done, 2);
        assert_eq!(pass.matches.len(), 1);
        assert_eq!(pass.matches[0].traffic_id, hit);
        assert_eq!(pass.matches[0].path, "/debug");

        let other_host = CheckRunSpec {
            hosts: vec!["other.test:443".into()],
            ..spec.clone()
        };
        let pass = evaluate_history(
            &store,
            &blobs,
            std::slice::from_ref(&tpl),
            &other_host,
            8,
            &AtomicBool::new(false),
            |_, _, _| {},
        )
        .expect("run");
        assert_eq!((pass.done, pass.matches.len()), (0, 0));

        let pass = evaluate_history(
            &store,
            &blobs,
            &[tpl],
            &spec,
            9,
            &AtomicBool::new(true),
            |_, _, _| {},
        )
        .expect("run");
        assert!(pass.stopped);
        assert_eq!(pass.done, 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn script_library_saves_replaces_and_rejects_bad_input() {
        let store = WorkspaceStore::open_in_memory().expect("store");
        let first =
            upsert_script(&store, None, " Hash body ", "function run(m) end".into()).expect("save");
        assert_eq!(first.name, "Hash body");
        let renamed = upsert_script(&store, Some(first.id.clone()), "Renamed", "-- v2".into())
            .expect("replace");
        assert_eq!(renamed.id, first.id);
        let stored = load_scripts(&store).expect("load");
        assert_eq!(stored.len(), 1);
        assert_eq!(stored[0].source, "-- v2");
        assert!(upsert_script(&store, None, "  ", String::new()).is_err());
        assert!(upsert_script(&store, None, "big", "x".repeat(MAX_SCRIPT_BYTES + 1)).is_err());
    }

    #[tokio::test]
    async fn script_runs_against_a_message_and_returns_its_value() {
        let output = run_script(
            "function run(msg) return { url = msg.url, n = #msg.body } end".into(),
            None,
            json!({ "url": "https://shop.test/a", "method": "GET", "headers": {}, "body": "abc" }),
        )
        .await
        .expect("run");
        assert_eq!(output.output["url"], "https://shop.test/a");
        assert_eq!(output.output["n"], 3);
    }
}

// ---------------------------------------------------------------------------------------------
// Active custom checks

/// Enabled custom checks with an `active` section, for active audits.
pub(crate) fn enabled_active_checks(store: &WorkspaceStore) -> Vec<AuditTemplate> {
    store
        .list_audit_templates()
        .unwrap_or_default()
        .into_iter()
        .filter(|t| t.enabled)
        .filter_map(|t| parse_yaml_template(&t.yaml_text).ok())
        .filter(|t| t.active.is_some())
        .collect()
}

#[tauri::command]
pub(crate) fn get_sample_active_check() -> String {
    sample_active_template_yaml().to_string()
}

/// Test bench: run an active check (saved or not) against one request; every probe is listed
/// and lands in History, but nothing is stored as a finding.
#[tauri::command]
pub(crate) async fn test_active_check(
    state: tauri::State<'_, Arc<DesktopState>>,
    yaml_text: String,
    request: WireRequest,
    test_headers: Option<Vec<String>>,
) -> Result<CustomCheckTestReport, String> {
    let tpl = parse_yaml_template(&yaml_text)?;
    let policy = state.scope.lock().await.for_operator();
    let pacer = state.pacer.lock().await.clone();
    let ctx = AttackContext {
        policy: &policy,
        pacer: &pacer,
        store: &state.store,
        blobs: Some(&state.blobs),
        bus: Some(&state.bus),
    };
    let report = test_custom_check(
        &tpl,
        &request.into_audit()?,
        &test_headers.unwrap_or_default(),
        ctx,
        &AttackControl::default(),
    )
    .await;
    match report.error {
        Some(error) => Err(error),
        None => Ok(report),
    }
}

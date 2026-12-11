//! Target commands: advanced include/exclude scope rules, the site map row feed, and the
//! choice whether the operator proxy records out-of-scope traffic.

use std::collections::HashMap;
use std::sync::Arc;

use penta_core::{Actor, EventKind, TrafficRecord, TrafficScheme, TrafficTool, WorkspaceStore};
use penta_policy::{ScopePolicy, ScopeRule, ScopeRuleSpec};
use serde::{Deserialize, Serialize};

use crate::{DesktopState, now_ms, save_desktop_scope};

/// Newest exchanges the site map reads; matches the store's query cap.
const SITE_MAP_ROW_LIMIT: usize = 10_000;
const DESKTOP_CAPTURE_KV: &str = "desktop_capture";

/// Operator answer to "stop recording out-of-scope traffic?". `None` until asked.
#[derive(Debug, Default, Serialize, Deserialize)]
struct CapturePrefs {
    record_out_of_scope: Option<bool>,
}

fn load_capture_prefs(store: &WorkspaceStore) -> CapturePrefs {
    store
        .get_kv(DESKTOP_CAPTURE_KV)
        .ok()
        .flatten()
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default()
}

/// Scope handed to the operator proxy. By default out-of-scope traffic passes through
/// unrecorded; when the operator chose to keep recording it, the proxy gets an open operator
/// scope that still honours the denylist and the passive-only lock.
pub(crate) fn proxy_scope(store: &WorkspaceStore, scope: &ScopePolicy) -> ScopePolicy {
    if load_capture_prefs(store).record_out_of_scope == Some(true) {
        ScopePolicy::new(
            Vec::new(),
            scope.deny_hosts().to_vec(),
            scope.allow_loopback_lab(),
        )
        .with_passive_only_lock(scope.passive_only_lock())
        .for_operator()
    } else {
        scope.for_operator()
    }
}

/// Recorded traffic with no scheme predates scheme capture; port 443 is the best evidence.
fn record_scheme(record: &TrafficRecord) -> &'static str {
    match record.scheme {
        TrafficScheme::Https => "https",
        TrafficScheme::Http => "http",
        TrafficScheme::Unknown if record.host.ends_with(":443") => "https",
        TrafficScheme::Unknown => "http",
    }
}

fn record_url(record: &TrafficRecord) -> String {
    format!("{}://{}{}", record_scheme(record), record.host, record.path)
}

#[derive(Debug, Serialize)]
pub(crate) struct SiteMapRow {
    id: i64,
    timestamp_ms: i64,
    method: String,
    scheme: &'static str,
    /// `host:port` as recorded.
    host: String,
    /// Path with query, as recorded.
    path: String,
    status_code: u16,
    tool: TrafficTool,
    in_scope: bool,
    findings: u32,
}

#[derive(Debug, Serialize)]
pub(crate) struct ScopeCaptureStatus {
    record_out_of_scope: Option<bool>,
    out_of_scope_requests: usize,
}

#[tauri::command]
pub(crate) async fn list_site_map_rows(
    state: tauri::State<'_, Arc<DesktopState>>,
) -> Result<Vec<SiteMapRow>, String> {
    let scope = state.scope.lock().await.for_operator();
    let traffic = state
        .store
        .list_traffic(SITE_MAP_ROW_LIMIT)
        .map_err(|e| e.to_string())?;
    let mut findings: HashMap<i64, u32> = HashMap::new();
    for finding in state.store.list_findings().map_err(|e| e.to_string())? {
        if let Some(id) = finding.traffic_id {
            *findings.entry(id).or_default() += 1;
        }
    }
    Ok(traffic
        .into_iter()
        .map(|record| SiteMapRow {
            in_scope: scope.url_in_scope(&record_url(&record)),
            findings: findings.get(&record.id).copied().unwrap_or(0),
            scheme: record_scheme(&record),
            id: record.id,
            timestamp_ms: record.timestamp_ms,
            method: record.method,
            host: record.host,
            path: record.path,
            status_code: record.status_code,
            tool: record.tool,
        })
        .collect())
}

#[tauri::command]
pub(crate) async fn get_scope_rules(
    state: tauri::State<'_, Arc<DesktopState>>,
) -> Result<Vec<ScopeRuleSpec>, String> {
    Ok(state
        .scope
        .lock()
        .await
        .rules()
        .iter()
        .map(|rule| rule.spec().clone())
        .collect())
}

/// Replace the ordered include/exclude rules, apply them to the running proxy and persist them.
#[tauri::command]
pub(crate) async fn set_scope_rules(
    state: tauri::State<'_, Arc<DesktopState>>,
    rules: Vec<ScopeRuleSpec>,
) -> Result<Vec<ScopeRuleSpec>, String> {
    let compiled = rules
        .into_iter()
        .enumerate()
        .map(|(i, spec)| ScopeRule::try_from(spec).map_err(|e| format!("Rule {}: {e}", i + 1)))
        .collect::<Result<Vec<_>, _>>()?;
    let saved = {
        let mut scope_guard = state.scope.lock().await;
        *scope_guard = scope_guard.clone().with_rules(compiled);
        if let Some(proxy) = state.active_proxy.lock().await.as_ref() {
            proxy.update_scope(proxy_scope(&state.store, &scope_guard));
        }
        let lab_host = state
            .active_lab
            .lock()
            .await
            .as_ref()
            .map(|lab| lab.addr.to_string());
        save_desktop_scope(&state.store, &scope_guard, lab_host.as_deref())?;
        scope_guard
            .rules()
            .iter()
            .map(|rule| rule.spec().clone())
            .collect()
    };
    state.bus.publish(
        Actor::Operator,
        EventKind::AssetUpdated,
        "Updated workspace scope rules",
    );
    Ok(saved)
}

#[tauri::command]
pub(crate) async fn get_scope_capture_status(
    state: tauri::State<'_, Arc<DesktopState>>,
) -> Result<ScopeCaptureStatus, String> {
    let scope = state.scope.lock().await.for_operator();
    let traffic = state
        .store
        .list_traffic(SITE_MAP_ROW_LIMIT)
        .map_err(|e| e.to_string())?;
    Ok(ScopeCaptureStatus {
        record_out_of_scope: load_capture_prefs(&state.store).record_out_of_scope,
        out_of_scope_requests: traffic
            .iter()
            .filter(|record| !scope.url_in_scope(&record_url(record)))
            .count(),
    })
}

/// Persist whether the proxy records out-of-scope traffic and apply it to the running proxy.
#[tauri::command]
pub(crate) async fn set_record_out_of_scope(
    state: tauri::State<'_, Arc<DesktopState>>,
    record: bool,
) -> Result<(), String> {
    let raw = serde_json::to_string(&CapturePrefs {
        record_out_of_scope: Some(record),
    })
    .map_err(|e| e.to_string())?;
    state
        .store
        .set_kv(DESKTOP_CAPTURE_KV, &raw, now_ms())
        .map_err(|e| e.to_string())?;
    let scope = state.scope.lock().await;
    if let Some(proxy) = state.active_proxy.lock().await.as_ref() {
        proxy.update_scope(proxy_scope(&state.store, &scope));
    }
    Ok(())
}

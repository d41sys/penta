//! HTTP History and Logger grid queries.

use std::sync::Arc;

use penta_core::store::{TrafficPage, TrafficQueryFilter, TrafficQueryResult, TrafficSort};

use crate::DesktopState;

/// Filter, sort and page stored traffic. `in_scope_only` keeps hosts the current workspace
/// scope allows, intersected with any explicit `filter.hosts`.
#[tauri::command]
pub(crate) async fn query_traffic_cmd(
    state: tauri::State<'_, Arc<DesktopState>>,
    mut filter: TrafficQueryFilter,
    in_scope_only: bool,
    sort: TrafficSort,
    page: TrafficPage,
) -> Result<TrafficQueryResult, String> {
    if in_scope_only {
        let scope = state.scope.lock().await.clone();
        let mut in_scope = state
            .store
            .list_traffic_hosts()
            .map_err(|e| e.to_string())?;
        in_scope.retain(|host| scope.in_scope(host));
        if let Some(explicit) = &filter.hosts {
            in_scope.retain(|host| explicit.contains(host));
        }
        filter.hosts = Some(in_scope);
    }
    let store = state.store.clone();
    tauri::async_runtime::spawn_blocking(move || store.query_traffic(&filter, sort, page))
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())
}

//! HTTP History and Logger grid queries.

use std::sync::Arc;

use penta_core::store::{
    TrafficAnnotationPatch, TrafficPage, TrafficQueryFilter, TrafficQueryResult, TrafficSort,
};

use crate::DesktopState;

/// Filter, sort and page stored traffic. `in_scope_only` keeps exchanges whose full URL the
/// current workspace scope allows, so path and protocol rules apply as well as hosts.
#[tauri::command]
pub(crate) async fn query_traffic_cmd(
    state: tauri::State<'_, Arc<DesktopState>>,
    filter: TrafficQueryFilter,
    in_scope_only: bool,
    sort: TrafficSort,
    page: TrafficPage,
) -> Result<TrafficQueryResult, String> {
    let scope = if in_scope_only {
        Some(state.scope.lock().await.clone())
    } else {
        None
    };
    let store = state.store.clone();
    tauri::async_runtime::spawn_blocking(move || match &scope {
        Some(scope) => {
            let keep = |url: &str| scope.url_in_scope(url);
            store.query_traffic_where(&filter, sort, page, Some(&keep))
        }
        None => store.query_traffic(&filter, sort, page),
    })
    .await
    .map_err(|e| e.to_string())?
    .map_err(|e| e.to_string())
}

/// Set the highlight colour, note and/or bookmark of exchanges (History and Logger rows),
/// keeping the fields the patch leaves out.
#[tauri::command]
pub(crate) async fn patch_traffic_annotations_cmd(
    state: tauri::State<'_, Arc<DesktopState>>,
    traffic_ids: Vec<i64>,
    patch: TrafficAnnotationPatch,
) -> Result<(), String> {
    let store = state.store.clone();
    let now = crate::now_ms();
    tauri::async_runtime::spawn_blocking(move || {
        store.patch_traffic_annotations(&traffic_ids, &patch, now)
    })
    .await
    .map_err(|e| e.to_string())?
    .map_err(|e| e.to_string())
}

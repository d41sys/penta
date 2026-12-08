//! Organizer commands: stash request/response evidence into named collections.
//!
//! Stashing writes the raw message bytes to the blob store under their own references, so the
//! items outlive the traffic history they were copied from.

use std::sync::Arc;

use penta_core::store::{
    NewOrganizerItem, OrganizerCollection, OrganizerFilter, OrganizerItem, OrganizerStatus,
};
use serde::{Deserialize, Serialize};

use crate::DesktopState;

/// Most items one listing returns.
const ORGANIZER_LIST_LIMIT: usize = 5_000;

/// A message to stash, as raw HTTP text.
#[derive(Debug, Deserialize)]
pub(crate) struct StashInput {
    collection_id: i64,
    tool: String,
    method: String,
    url: String,
    request_raw: String,
    response_raw: Option<String>,
    source_traffic_id: Option<i64>,
}

#[derive(Debug, Serialize)]
pub(crate) struct OrganizerItemDetail {
    item: OrganizerItem,
    request_raw: String,
    response_raw: Option<String>,
}

/// Status code from a raw response's status line (`HTTP/1.1 404 Not Found`).
fn response_status(raw: &str) -> Option<u16> {
    let line = raw.lines().next()?;
    let mut parts = line.split_whitespace();
    parts
        .next()
        .filter(|version| version.starts_with("HTTP/"))?;
    parts.next()?.parse().ok()
}

#[tauri::command]
pub(crate) async fn organizer_list_collections(
    state: tauri::State<'_, Arc<DesktopState>>,
) -> Result<Vec<OrganizerCollection>, String> {
    state
        .store
        .organizer_collections()
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub(crate) async fn organizer_create_collection(
    state: tauri::State<'_, Arc<DesktopState>>,
    name: String,
) -> Result<OrganizerCollection, String> {
    state
        .store
        .create_organizer_collection(&name)
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub(crate) async fn organizer_rename_collection(
    state: tauri::State<'_, Arc<DesktopState>>,
    id: i64,
    name: String,
) -> Result<bool, String> {
    state
        .store
        .rename_organizer_collection(id, &name)
        .map_err(|e| e.to_string())
}

/// Deletes the collection; its items move to the default collection. Returns how many moved.
#[tauri::command]
pub(crate) async fn organizer_delete_collection(
    state: tauri::State<'_, Arc<DesktopState>>,
    id: i64,
) -> Result<usize, String> {
    state
        .store
        .delete_organizer_collection(id)
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub(crate) async fn organizer_clear_collection(
    state: tauri::State<'_, Arc<DesktopState>>,
    id: i64,
) -> Result<usize, String> {
    state
        .store
        .clear_organizer_collection(id)
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub(crate) async fn organizer_stash(
    state: tauri::State<'_, Arc<DesktopState>>,
    item: StashInput,
) -> Result<OrganizerItem, String> {
    let request_blob_hash = state
        .blobs
        .put(item.request_raw.as_bytes())
        .map_err(|e| e.to_string())?;
    let response_blob_hash = item
        .response_raw
        .as_deref()
        .map(|raw| state.blobs.put(raw.as_bytes()))
        .transpose()
        .map_err(|e| e.to_string())?;
    let response = item.response_raw.as_deref();
    state
        .store
        .stash_organizer_item(&NewOrganizerItem {
            collection_id: item.collection_id,
            tool: item.tool,
            method: item.method,
            url: item.url,
            status_code: response.and_then(response_status),
            response_len: response.and_then(|raw| i64::try_from(raw.len()).ok()),
            request_blob_hash,
            response_blob_hash,
            source_traffic_id: item.source_traffic_id,
        })
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub(crate) async fn organizer_list_items(
    state: tauri::State<'_, Arc<DesktopState>>,
    filter: OrganizerFilter,
) -> Result<Vec<OrganizerItem>, String> {
    state
        .store
        .list_organizer_items(&filter, ORGANIZER_LIST_LIMIT)
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub(crate) async fn organizer_get_item(
    state: tauri::State<'_, Arc<DesktopState>>,
    id: i64,
) -> Result<OrganizerItemDetail, String> {
    let item = state
        .store
        .organizer_item(id)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("Organizer item #{id} no longer exists."))?;
    let text = |hash: &str| {
        state
            .blobs
            .get(hash)
            .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
            .map_err(|e| e.to_string())
    };
    let request_raw = text(&item.request_blob_hash)?;
    let response_raw = item.response_blob_hash.as_deref().map(text).transpose()?;
    Ok(OrganizerItemDetail {
        item,
        request_raw,
        response_raw,
    })
}

#[tauri::command]
pub(crate) async fn organizer_update_item(
    state: tauri::State<'_, Arc<DesktopState>>,
    id: i64,
    status: Option<OrganizerStatus>,
    notes: Option<String>,
) -> Result<OrganizerItem, String> {
    state
        .store
        .update_organizer_item(id, status, notes.as_deref())
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("Organizer item #{id} no longer exists."))
}

#[tauri::command]
pub(crate) async fn organizer_move_items(
    state: tauri::State<'_, Arc<DesktopState>>,
    ids: Vec<i64>,
    collection_id: i64,
) -> Result<usize, String> {
    state
        .store
        .move_organizer_items(&ids, collection_id)
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub(crate) async fn organizer_delete_items(
    state: tauri::State<'_, Arc<DesktopState>>,
    ids: Vec<i64>,
) -> Result<usize, String> {
    state
        .store
        .delete_organizer_items(&ids)
        .map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::response_status;

    #[test]
    fn status_code_comes_from_the_response_status_line() {
        assert_eq!(
            response_status("HTTP/1.1 302 Found\r\nLocation: /\r\n\r\n"),
            Some(302)
        );
        assert_eq!(response_status("HTTP/2 404\r\n\r\n"), Some(404));
        assert_eq!(response_status(""), None);
        assert_eq!(response_status("garbage line"), None);
    }
}

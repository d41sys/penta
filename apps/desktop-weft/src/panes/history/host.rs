//! The calls History makes besides the shared ones in `crate::host`, each the Rust behind a
//! Tauri command React's History uses: `purge_traffic_cmd`, `export_traffic_har_json` and the
//! exchange detail with its exact body bytes for the Hex view.

use penta_core::export_traffic_har;

use super::detail::DetailView;
use crate::host::{Detail, Host};

/// Most exchanges a HAR export holds, as React's HAR button asks (`limit: 500`).
const HAR_LIMIT: usize = 500;

/// A read exchange with the views of both sides made ready off the UI thread.
#[derive(Clone)]
pub struct HistoryDetail {
    pub detail: Detail,
    pub view: std::sync::Arc<DetailView>,
}

impl Host {
    /// Exchange `id` as [`Host::traffic_detail`] reads it, plus the stored response body bytes,
    /// laid out for the Pretty, Headers, Raw and Hex views.
    pub fn history_detail(
        &self,
        id: i64,
    ) -> impl Future<Output = Result<HistoryDetail, String>> + Send + 'static {
        let read = self.traffic_detail(id);
        let blobs = self.blobs.clone();
        async move {
            let detail = read.await?;
            tokio::task::spawn_blocking(move || {
                let response_body = detail
                    .record
                    .response_blob_hash
                    .as_deref()
                    .and_then(|h| blobs.get(h).ok())
                    .unwrap_or_default();
                let view = std::sync::Arc::new(DetailView::new(&detail, &response_body));
                HistoryDetail { detail, view }
            })
            .await
            .map_err(|e| e.to_string())
        }
    }

    /// Delete the exchanges of `host` (`host[:port]` as recorded), or all of them; resolves to
    /// how many went. As the Tauri host's `purge_traffic_cmd`.
    pub fn purge_traffic(
        &self,
        host: Option<String>,
    ) -> impl Future<Output = Result<usize, String>> + Send + 'static {
        let store = self.store.clone();
        async move {
            tokio::task::spawn_blocking(move || match host.filter(|h| !h.trim().is_empty()) {
                Some(h) => store.purge_traffic_by_host(h.trim()),
                None => store.purge_all_traffic(),
            })
            .await
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string())
        }
    }

    /// HAR 1.2 JSON with secrets redacted, as the Tauri host's `export_traffic_har_json`: the
    /// newest [`HAR_LIMIT`] exchanges, or exactly `ids` when given.
    pub fn export_har(
        &self,
        ids: Option<Vec<i64>>,
    ) -> impl Future<Output = Result<String, String>> + Send + 'static {
        let store = self.store.clone();
        let blobs = self.blobs.clone();
        async move {
            tokio::task::spawn_blocking(move || {
                let records = match ids {
                    Some(ids) => {
                        let mut out = Vec::with_capacity(ids.len());
                        for id in ids {
                            if let Some(r) =
                                store.get_traffic_by_id(id).map_err(|e| e.to_string())?
                            {
                                out.push(r);
                            }
                        }
                        out
                    }
                    None => store.list_traffic(HAR_LIMIT).map_err(|e| e.to_string())?,
                };
                let har = export_traffic_har(&records, Some(&blobs));
                let raw = serde_json::to_string_pretty(&har).map_err(|e| e.to_string())?;
                Ok(penta_protect::SecretScanner::new()
                    .redact_text_for_export(&raw)
                    .0)
            })
            .await
            .map_err(|e| e.to_string())?
        }
    }

    /// A saved History setting (filters, columns), `None` when never saved.
    pub fn history_setting(
        &self,
        key: String,
    ) -> impl Future<Output = Result<Option<String>, String>> + Send + 'static {
        let store = self.store.clone();
        async move {
            tokio::task::spawn_blocking(move || store.get_kv(&key))
                .await
                .map_err(|e| e.to_string())?
                .map_err(|e| e.to_string())
        }
    }

    pub fn save_history_setting(
        &self,
        key: String,
        value: String,
    ) -> impl Future<Output = Result<(), String>> + Send + 'static {
        let store = self.store.clone();
        async move {
            let now = super::now_ms();
            tokio::task::spawn_blocking(move || store.set_kv(&key, &value, now))
                .await
                .map_err(|e| e.to_string())?
                .map_err(|e| e.to_string())
        }
    }
}

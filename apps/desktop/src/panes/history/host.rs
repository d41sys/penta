//! The calls History makes besides the shared ones in `crate::host`, each the Rust behind a
//! Tauri command React's History uses: `purge_traffic_cmd`, `export_traffic_har_json` and the
//! exchange detail with its exact body bytes for the Hex view.

use penta_core::store::DeletedTraffic;
use penta_core::{BlobStore, HeaderList, TrafficRecord, WorkspaceStore, export_traffic_har};

use crate::host::{Detail, Host};
use crate::panes::editor::view::DetailView;

/// The workspace folder exports and saved items are written to.
pub const EXPORT_DIR: &str = "exports";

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

    /// Delete the exchanges of `host` (`host[:port]` as recorded), or all of them, as
    /// [`Self::delete_traffic`] does: evidence stays, bodies nothing references go.
    pub fn purge_traffic(
        &self,
        host: Option<String>,
    ) -> impl Future<Output = Result<DeletedTraffic, String>> + Send + 'static {
        let store = self.store.clone();
        let blobs = self.blobs.clone();
        async move {
            tokio::task::spawn_blocking(move || match host.filter(|h| !h.trim().is_empty()) {
                Some(h) => store.purge_traffic_by_host(h.trim(), &blobs),
                None => store.purge_all_traffic(&blobs),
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

    /// Delete exchanges `ids` (the Delete of History, Logger and the Site map), with their
    /// annotations and the body blobs nothing else references. Exchanges a finding or a goal
    /// names stay ([`DeletedTraffic::kept`]); blobs that could not be removed are listed in
    /// [`DeletedTraffic::blob_failures`], the rows being gone either way.
    pub fn delete_traffic(
        &self,
        ids: Vec<i64>,
    ) -> impl Future<Output = Result<DeletedTraffic, String>> + Send + 'static {
        let store = self.store.clone();
        let blobs = self.blobs.clone();
        async move {
            tokio::task::spawn_blocking(move || {
                store
                    .delete_traffic(&ids, &blobs)
                    .map_err(|e| e.to_string())
            })
            .await
            .map_err(|e| e.to_string())?
        }
    }

    /// Save exchanges `ids` as raw files in the workspace's `exports` folder, as Open Suite
    /// does: the request's bytes, a blank line, the response's bytes, one `item-<id>.txt` each
    /// (in a folder of their own when there are several). Secrets are redacted as in every
    /// export; a body that is not text is kept as its bytes. Resolves to the path written.
    pub fn save_traffic_items(
        &self,
        ids: Vec<i64>,
    ) -> impl Future<Output = Result<String, String>> + Send + 'static {
        let store = self.store.clone();
        let blobs = self.blobs.clone();
        let workspace_dir = self.workspace_dir.clone();
        async move {
            tokio::task::spawn_blocking(move || {
                let root = penta_policy::WorkspaceRoot::open(&workspace_dir)
                    .map_err(|e| format!("open workspace folder: {e}"))?;
                let folder = match ids.as_slice() {
                    [_] => std::path::PathBuf::from(EXPORT_DIR),
                    _ => std::path::Path::new(EXPORT_DIR)
                        .join(format!("history-items-{}", super::now_ms())),
                };
                for &id in &ids {
                    let bytes = raw_item(&store, &blobs, id)?;
                    let rel = folder.join(format!("item-{id}.txt"));
                    root.write_bytes(&rel, &bytes)
                        .map_err(|e| format!("write {}: {e}", rel.display()))?;
                }
                let shown = match ids.as_slice() {
                    [id] => folder.join(format!("item-{id}.txt")),
                    _ => folder,
                };
                Ok(workspace_dir.join(shown).display().to_string())
            })
            .await
            .map_err(|e| e.to_string())?
        }
    }

    /// Write `content` to `exports/<file_name>` in the workspace, redacted of secrets as every
    /// export is; resolves to the path written.
    pub fn save_export(
        &self,
        file_name: String,
        content: String,
    ) -> impl Future<Output = Result<String, String>> + Send + 'static {
        let workspace_dir = self.workspace_dir.clone();
        async move {
            tokio::task::spawn_blocking(move || {
                let root = penta_policy::WorkspaceRoot::open(&workspace_dir)
                    .map_err(|e| format!("open workspace folder: {e}"))?;
                let rel = std::path::Path::new(EXPORT_DIR).join(&file_name);
                let (safe, _) =
                    penta_protect::SecretScanner::new().redact_text_for_export(&content);
                root.write_bytes(&rel, safe.as_bytes())
                    .map_err(|e| format!("write {}: {e}", rel.display()))?;
                Ok(workspace_dir.join(rel).display().to_string())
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

/// Exchange `id` as Open Suite's Save item writes it: the raw request, `\n\n`, the raw response
/// (nothing after the blank line when there is none).
fn raw_item(store: &WorkspaceStore, blobs: &BlobStore, id: i64) -> Result<Vec<u8>, String> {
    let r = store
        .get_traffic_by_id(id)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("#{id} is no longer in History"))?;
    let body = |hash: Option<&str>| -> Result<Vec<u8>, String> {
        hash.map_or(Ok(Vec::new()), |h| blobs.get(h).map_err(|e| e.to_string()))
    };
    let mut out = raw_message(
        &format!("{} {} {}", r.method, r.path, version(&r)),
        &r.request_headers_json,
        &body(r.request_blob_hash.as_deref())?,
    );
    out.extend_from_slice(b"\n\n");
    if r.status_code > 0 {
        out.extend(raw_message(
            &format!("{} {}", version(&r), r.status_code),
            &r.response_headers_json,
            &body(r.response_blob_hash.as_deref())?,
        ));
    }
    Ok(out)
}

fn version(r: &TrafficRecord) -> &str {
    if r.http_version.is_empty() {
        "HTTP/1.1"
    } else {
        &r.http_version
    }
}

/// `first`, the header lines, a blank line and `body`, CRLF-separated as on the wire, with
/// secrets redacted (the head always, the body when it is text).
fn raw_message(first: &str, headers_json: &str, body: &[u8]) -> Vec<u8> {
    let scanner = penta_protect::SecretScanner::new();
    let mut head = format!("{first}\r\n");
    for (name, value) in HeaderList::from_json(headers_json)
        .unwrap_or_default()
        .iter()
    {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    head.push_str("\r\n");
    let mut out = scanner.redact_text_for_export(&head).0.into_bytes();
    match std::str::from_utf8(body) {
        Ok(text) => out.extend(scanner.redact_text_for_export(text).0.into_bytes()),
        Err(_) => out.extend_from_slice(body),
    }
    out
}

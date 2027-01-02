//! The calls History makes besides the shared ones in `crate::host`, each the Rust behind a
//! Tauri command React's History uses: `purge_traffic_cmd` and the exchange detail with its
//! exact body bytes for the Hex view.

use domain::store::{CompiledRule, DeletedTraffic, Found};
use domain::{BlobStore, ExportRedactor, HeaderList, TrafficRecord, WorkspaceStore};

use crate::host::{Detail, Host};
use crate::panes::editor::view::DetailView;

/// The workspace folder exports and saved items are written to.
pub const EXPORT_DIR: &str = "exports";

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
                let response_body = std::sync::Arc::new(response_body);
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
        let vault = self.vault.clone();
        async move {
            tokio::task::spawn_blocking(move || {
                let held = protect::HeldSecrets::of(&vault);
                let root = policy::WorkspaceRoot::open(&workspace_dir)
                    .map_err(|e| format!("open workspace folder: {e}"))?;
                let folder = match ids.as_slice() {
                    [_] => std::path::PathBuf::from(EXPORT_DIR),
                    _ => std::path::Path::new(EXPORT_DIR)
                        .join(format!("history-items-{}", super::now_ms())),
                };
                for &id in &ids {
                    // The vault's own secrets too, which no pattern may know.
                    let bytes = held.redact_bytes(&raw_item(&store, &blobs, id)?).0;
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

    /// Write `content` to `exports/<file_name>` in the workspace, for its owner only and redacted
    /// of secrets as every export is; resolves to the path written.
    pub fn save_export(
        &self,
        file_name: String,
        content: String,
    ) -> impl Future<Output = Result<String, String>> + Send + 'static {
        let workspace_dir = self.workspace_dir.clone();
        let vault = self.vault.clone();
        async move {
            tokio::task::spawn_blocking(move || {
                let root = policy::WorkspaceRoot::open(&workspace_dir)
                    .map_err(|e| format!("open workspace folder: {e}"))?;
                let rel = std::path::Path::new(EXPORT_DIR).join(&file_name);
                let content = protect::HeldSecrets::of(&vault).redact(&content).0;
                let scanner = protect::SecretScanner::new();
                let safe = if rel.extension().is_some_and(|e| e == "json") {
                    // Value by value: masking the finished file could break its syntax.
                    let tree: serde_json::Value =
                        serde_json::from_str(&content).map_err(|e| e.to_string())?;
                    let (safe, _) = scanner
                        .redact_safe_strings(&tree)
                        .map_err(|e| e.to_string())?;
                    serde_json::to_string_pretty(&safe).map_err(|e| e.to_string())?
                } else {
                    scanner.redact_safe_file(&rel, &content).0
                };
                root.write_private_atomic(&rel, safe.as_bytes())
                    .map_err(|e| format!("write {}: {e}", rel.display()))?;
                Ok(workspace_dir.join(rel).display().to_string())
            })
            .await
            .map_err(|e| e.to_string())?
        }
    }

    /// What each rule finds in each exchange of `ids`.
    pub fn exchange_values(
        &self,
        ids: Vec<i64>,
        rules: Vec<CompiledRule>,
    ) -> impl Future<Output = Result<Vec<(i64, Vec<Found>)>, String>> + Send + 'static {
        let store = self.store.clone();
        async move {
            tokio::task::spawn_blocking(move || store.exchange_values(&ids, &rules))
                .await
                .map_err(|e| e.to_string())?
                .map_err(|e| e.to_string())
        }
    }

    /// The accounts whose browsers History has exchanges from, and the paired devices.
    pub fn history_senders(
        &self,
    ) -> impl Future<Output = Result<(Vec<String>, Vec<String>), String>> + Send + 'static {
        let store = self.store.clone();
        async move {
            tokio::task::spawn_blocking(move || {
                Ok((
                    store.list_traffic_accounts()?,
                    store.list_traffic_devices()?,
                ))
            })
            .await
            .map_err(|e| e.to_string())?
            .map_err(|e: domain::StoreError| e.to_string())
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
        if r.response_body_cut() {
            out.extend(format!("\n\n[{}]", r.state_reason).bytes());
        }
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
/// secrets redacted (in a body that is not text, in the text it holds). A compressed body is written
/// unpacked, so that it can be searched; one that cannot be unpacked is left out.
fn raw_message(first: &str, headers_json: &str, body: &[u8]) -> Vec<u8> {
    let scanner = protect::SecretScanner::new();
    let mut head = format!("{first}\r\n");
    let mut headers = HeaderList::from_json(headers_json).unwrap_or_default();
    let mut body = body.to_vec();
    if let Some(encoding) = headers.get_joined("content-encoding")
        && !body.is_empty()
    {
        if let Some(unpacked) = proxy::unpack_for_export(&encoding, &body) {
            body = unpacked;
            headers.remove("content-encoding");
            headers.remove("transfer-encoding");
            headers.set("content-length", body.len().to_string());
        } else if std::str::from_utf8(&body).is_err() {
            body = b"[Body left out: Penta cannot unpack it to check it for secrets.]".to_vec();
        }
    }
    // Credential headers go by name, whatever their value looks like.
    for (name, value) in protect::ModelVisibleScrubber::new(None)
        .scrub_headers(&headers)
        .iter()
    {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    head.push_str("\r\n");
    let mut out = scanner.redact_safe(&head).0.into_bytes();
    let redact = |text: &str| scanner.redact_safe(text).0;
    out.extend(redact.redact_bytes(&body).0);
    out
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::super::HarRows;
    use super::*;

    #[test]
    fn a_saved_item_holds_a_compressed_body_unpacked_or_not_at_all() {
        // A stored deflate block: its text stands in the bytes, after a non-UTF-8 header.
        let text = format!("key=AKIA{}&page=1", "Z9Q2M8K7P4W1X6R3");
        let len = u8::try_from(text.len()).unwrap_or(0);
        let mut packed = vec![1, len, 0, !len, 0xff];
        packed.extend_from_slice(text.as_bytes());
        let item = |encoding: &str| {
            let headers = format!(r#"{{"Content-Encoding":"{encoding}"}}"#);
            String::from_utf8_lossy(&raw_message("HTTP/1.1 200", &headers, &packed)).into_owned()
        };
        let unpacked = item("deflate");
        assert!(unpacked.contains("page=1"), "{unpacked}");
        assert!(!unpacked.contains("AKIA"), "{unpacked}");
        assert!(!unpacked.to_ascii_lowercase().contains("content-encoding"));
        // Text that is not UTF-8 is searched all the same.
        let latin = format!("caf\u{e9} AKIA{}", "Z9Q2M8K7P4W1X6R3");
        let latin: Vec<u8> = latin.chars().filter_map(|c| u8::try_from(c).ok()).collect();
        let saved = raw_message("HTTP/1.1 200", "{}", &latin);
        assert!(!String::from_utf8_lossy(&saved).contains("AKIA"));
        let left_out = item("zstd");
        assert!(left_out.contains("[Body left out"), "{left_out}");
        assert!(!left_out.contains("page=1"), "{left_out}");
    }

    #[test]
    fn a_saved_item_masks_every_credential_header_whatever_its_value_looks_like() {
        let headers: HeaderList = [
            ("Api-Key", "opaqueopaqueopaque"),
            ("x-auth-token", "abcdefghijklmnop"),
            ("Cookie", "sid=onlyletterscookie"),
            ("Accept", "text/plain"),
        ]
        .into_iter()
        .collect();
        let raw = raw_message("GET / HTTP/1.1", &headers.to_json(), b"");
        assert_eq!(
            String::from_utf8_lossy(&raw),
            "GET / HTTP/1.1\r\nApi-Key: [REDACTED]\r\nx-auth-token: [REDACTED]\r\n\
             Cookie: sid=[REDACTED]\r\nAccept: text/plain\r\n\r\n"
        );
    }

    #[test]
    fn every_history_export_masks_an_opaque_credential_header_written_in_text() {
        let dir = tempfile::tempdir().unwrap();
        let host = Host::open(dir.path()).unwrap();
        let text = "Authorization: Bearer opaquecredentialvalue\r\n";
        let hash = host
            .blobs
            .put(text.as_bytes(), &domain::blobs::pin())
            .unwrap();
        let id = host
            .store
            .record_traffic(&TrafficRecord {
                request_body_missing: false,
                id: 0,
                timestamp_ms: 1,
                method: "GET".to_string(),
                host: "127.0.0.1".to_string(),
                path: "/".to_string(),
                status_code: 200,
                request_blob_hash: None,
                response_blob_hash: Some(hash),
                request_headers_json: "[]".to_string(),
                response_headers_json: "[]".to_string(),
                scheme: Default::default(),
                tool: Default::default(),
                http_version: String::new(),
                state: Default::default(),
                state_reason: String::new(),
            })
            .unwrap();
        let (har, saved, export) = host.runtime().block_on(async {
            let har = host.export_har(HarRows::Chosen(vec![id])).await.unwrap();
            let har = std::fs::read_to_string(har.path).unwrap();
            let item = host.save_traffic_items(vec![id]).await.unwrap();
            let export = host
                .save_export("notes.txt".to_string(), text.to_string())
                .await
                .unwrap();
            (
                har,
                std::fs::read_to_string(item).unwrap(),
                std::fs::read_to_string(export).unwrap(),
            )
        });
        let head = raw_message(&format!("GET / HTTP/1.1\r\n{text}"), "[]", b"");
        let head = String::from_utf8_lossy(&head).into_owned();
        for copy in [har, saved, export, head] {
            assert!(copy.contains("Bearer [REDACTED]"), "{copy}");
            assert!(!copy.contains("opaquecredential"), "{copy}");
        }
    }
}

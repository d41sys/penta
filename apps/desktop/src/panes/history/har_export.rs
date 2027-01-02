//! History's HAR export: the chosen exchanges, or every one the filter matches, written to the
//! workspace's `exports` folder as it is read, so that none is left out.

use domain::store::{ScopeCheck, TrafficQueryFilter, TrafficSort};
use domain::{ExportRedactor, export_traffic_har_redacted, save_traffic_har};

use super::host::EXPORT_DIR;
use crate::host::{Host, now_ms};

/// Which exchanges a HAR export holds.
pub enum HarRows {
    Chosen(Vec<i64>),
    Matching {
        filter: Box<TrafficQueryFilter>,
        in_scope_only: bool,
        sort: TrafficSort,
    },
}

/// What a HAR export wrote.
pub struct HarSaved {
    pub path: String,
    pub entries: usize,
    pub unreadable_bodies: usize,
    /// Chosen exchanges deleted before they were written.
    pub missing: usize,
    /// Exchanges the search could not judge because a body could not be read; not written.
    pub unread: u64,
}

impl Host {
    /// Write `rows` as HAR 1.2, secrets redacted, to `exports/history-<time>.har`.
    pub fn export_har(
        &self,
        rows: HarRows,
    ) -> impl Future<Output = Result<HarSaved, String>> + Send + 'static {
        let store = self.store.clone();
        let blobs = self.blobs.clone();
        let scope = std::sync::Arc::clone(&self.scope);
        let folder = self.workspace_dir.join(EXPORT_DIR);
        let vault = self.vault.clone();
        async move {
            let scope = scope.lock().await.clone();
            tokio::task::spawn_blocking(move || {
                let mut unread = 0;
                let ids = match rows {
                    HarRows::Chosen(ids) => ids,
                    HarRows::Matching {
                        filter,
                        in_scope_only,
                        sort,
                    } => {
                        let keep = |url: &str| scope.url_in_scope(url);
                        let check = ScopeCheck {
                            contains: &keep,
                            only: in_scope_only,
                        };
                        let (ids, unjudged) = store
                            .matching_traffic_ids(&filter, sort, Some(check))
                            .map_err(|e| e.to_string())?;
                        unread = unjudged;
                        ids
                    }
                };
                if std::fs::symlink_metadata(&folder).is_ok_and(|m| m.file_type().is_symlink()) {
                    return Err(format!("{} is a symlink", folder.display()));
                }
                std::fs::create_dir_all(&folder)
                    .map_err(|e| format!("create {}: {e}", folder.display()))?;
                let path = folder.join(format!("history-{}.har", now_ms()));
                let held = protect::HeldSecrets::of(&vault);
                let scanner = protect::SecretScanner::new();
                let redact = |text: &str| scanner.redact_safe(&held.redact(text).0).0;
                let written = save_traffic_har(&store, &ids, &path, |record| {
                    export_traffic_har_redacted(
                        std::slice::from_ref(record),
                        Some(&blobs),
                        &redact as &dyn ExportRedactor,
                        proxy::unpack_for_export,
                    )
                    .0
                })
                .map_err(|e| e.to_string())?;
                Ok(HarSaved {
                    path: path.display().to_string(),
                    entries: written.entries,
                    unreadable_bodies: written.unreadable_bodies,
                    missing: written.missing,
                    unread,
                })
            })
            .await
            .map_err(|e| e.to_string())?
        }
    }
}

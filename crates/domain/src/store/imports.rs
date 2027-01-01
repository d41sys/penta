//! Exchanges taken in from a file (HAR, Burp): each is stored once, keyed by what it holds
//! (`0030_import_identity`).

use rusqlite::{OptionalExtension, params};

use super::{StoreError, TrafficRecord, WorkspaceStore, insert_exchange};

pub(super) const MIGRATION_0030_NAME: &str = "0030_import_identity";
/// The key goes with its row, so purged traffic can be imported again.
pub(super) const MIGRATION_0030_SQL: &str = r#"
CREATE TABLE import_identity (
    key TEXT PRIMARY KEY,
    traffic_id INTEGER NOT NULL
);
CREATE INDEX idx_import_identity_traffic ON import_identity(traffic_id);
CREATE TRIGGER import_identity_gone AFTER DELETE ON traffic_exchanges BEGIN
    DELETE FROM import_identity WHERE traffic_id = OLD.id;
END;
"#;

impl WorkspaceStore {
    /// Store an imported exchange, its FTS row and its identity `key` in one transaction.
    /// `false`, and nothing written, when an exchange with that key is already stored.
    pub(crate) fn record_imported_traffic(
        &self,
        key: &str,
        record: &TrafficRecord,
        req_body_text: &str,
        resp_body_text: &str,
    ) -> Result<bool, StoreError> {
        let mut conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let tx = conn.transaction()?;
        let known = tx
            .query_row(
                "SELECT 1 FROM import_identity WHERE key = ?1",
                params![key],
                |_| Ok(()),
            )
            .optional()?;
        if known.is_some() {
            return Ok(false);
        }
        let id = insert_exchange(&tx, record, req_body_text, resp_body_text, None, None, None)?;
        tx.execute(
            "INSERT INTO import_identity (key, traffic_id) VALUES (?1, ?2)",
            params![key, id],
        )?;
        tx.commit()?;
        Ok(true)
    }
}

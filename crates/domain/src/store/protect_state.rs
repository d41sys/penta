//! What the protect crate keeps in a workspace: its sealed documents (encryption keys, machine
//! identities with their leases, the private CA) and the audit log's anchor, which stands
//! outside the workspace.

use std::fs;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::sync::PoisonError;

use rusqlite::{OptionalExtension as _, TransactionBehavior, params};
use serde::{Deserialize, Serialize};

use super::{StoreError, WorkspaceStore};

/// One sealed document per row. The tables it takes over from are empty in every workspace: the
/// code that wrote them, in 0.1.0 and 0.1.1, was called by no command, screen or service.
pub(super) const PROTECT_SEALED_MIGRATION: &str = "0047_protect_sealed";
pub(super) const PROTECT_SEALED_SQL: &str = r#"
CREATE TABLE protect_sealed (
    name TEXT PRIMARY KEY,
    sealed_json TEXT NOT NULL,
    updated_at_ms INTEGER NOT NULL
);
DROP TABLE IF EXISTS kms_keys;
DROP TABLE IF EXISTS pam_machine_identities;
DROP TABLE IF EXISTS pam_dynamic_leases;
DROP TABLE IF EXISTS pam_elevations;
DROP TABLE IF EXISTS pki_certificates;
"#;

const ANCHOR_DIR: &str = "audit-anchors";

/// The last entry this computer saw in a workspace's protection audit log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditAnchor {
    pub seq: i64,
    pub entry_hash: String,
}

impl WorkspaceStore {
    /// The sealed document `name`, as it was stored.
    ///
    /// # Errors
    /// The database cannot be read.
    pub fn sealed_document(&self, name: &str) -> Result<Option<String>, StoreError> {
        let conn = self.conn.lock().unwrap_or_else(PoisonError::into_inner);
        Ok(conn
            .query_row(
                "SELECT sealed_json FROM protect_sealed WHERE name = ?1",
                params![name],
                |row| row.get(0),
            )
            .optional()?)
    }

    /// Write the sealed document `name` only if the stored one is still `expected` (`None`: there
    /// is none yet). `false`, with nothing written, when another writer came first.
    ///
    /// # Errors
    /// The database cannot be written.
    pub fn swap_sealed_document(
        &self,
        name: &str,
        expected: Option<&str>,
        sealed_json: &str,
        now_ms: i64,
    ) -> Result<bool, StoreError> {
        let conn = self.conn.lock().unwrap_or_else(PoisonError::into_inner);
        let changed = match expected {
            None => conn.execute(
                "INSERT INTO protect_sealed (name, sealed_json, updated_at_ms) VALUES (?1, ?2, ?3)
                 ON CONFLICT(name) DO NOTHING",
                params![name, sealed_json, now_ms],
            )?,
            Some(old) => conn.execute(
                "UPDATE protect_sealed SET sealed_json = ?2, updated_at_ms = ?3
                 WHERE name = ?1 AND sealed_json = ?4",
                params![name, sealed_json, now_ms, old],
            )?,
        };
        Ok(changed == 1)
    }

    /// How many things are sealed under the workspace's vault key: a new key could open none.
    ///
    /// # Errors
    /// The database cannot be read.
    pub fn sealed_item_count(&self) -> Result<usize, StoreError> {
        let conn = self.conn.lock().unwrap_or_else(PoisonError::into_inner);
        let count: i64 = conn.query_row(
            "SELECT (SELECT COUNT(*) FROM vault_secrets) + (SELECT COUNT(*) FROM protect_sealed)",
            [],
            |row| row.get(0),
        )?;
        Ok(usize::try_from(count).unwrap_or(usize::MAX))
    }

    /// Where this computer keeps the anchor of this workspace's audit log; `None` for a database
    /// that is no file.
    fn anchor_file(&self) -> Option<PathBuf> {
        let key = self.local_key()?;
        let name = blake3::hash(key.as_bytes()).to_hex();
        Some(
            os::penta_home()?
                .join(ANCHOR_DIR)
                .join(format!("{name}.json")),
        )
    }

    /// The last entry of the audit log this computer wrote down outside the workspace.
    ///
    /// # Errors
    /// There is a record and it cannot be read.
    pub fn protection_audit_anchor(&self) -> Result<Option<AuditAnchor>, StoreError> {
        match self.anchor_file() {
            Some(file) => Ok(read_anchor(&file)?),
            None => Ok(None),
        }
    }

    /// Write down the log's last entry outside the workspace. An anchor the log no longer holds
    /// stays as it is, so that entries added after a cut do not hide it.
    pub(super) fn advance_audit_anchor(&self) -> Result<(), StoreError> {
        self.write_anchor(false)
    }

    /// Take the log as it is now for the whole one, after a backup was restored on purpose.
    ///
    /// # Errors
    /// The log cannot be read or the record not written.
    pub fn reset_protection_audit_anchor(&self) -> Result<(), StoreError> {
        self.write_anchor(true)
    }

    fn write_anchor(&self, over_a_cut: bool) -> Result<(), StoreError> {
        let Some(file) = self.anchor_file() else {
            return Ok(());
        };
        let mut conn = self.conn.lock().unwrap_or_else(PoisonError::into_inner);
        // Held against other writers, so that an older tip never replaces a newer one.
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if !over_a_cut && let Some(anchor) = read_anchor(&file)? {
            let held: Option<String> = tx
                .query_row(
                    "SELECT entry_hash FROM protection_audit_log WHERE seq = ?1",
                    params![anchor.seq],
                    |row| row.get(0),
                )
                .optional()?;
            if held.as_deref() != Some(anchor.entry_hash.as_str()) {
                return Ok(());
            }
        }
        let last = tx
            .query_row(
                "SELECT seq, entry_hash FROM protection_audit_log ORDER BY seq DESC LIMIT 1",
                [],
                |row| {
                    Ok(AuditAnchor {
                        seq: row.get(0)?,
                        entry_hash: row.get(1)?,
                    })
                },
            )
            .optional()?;
        match last {
            Some(last) => save_anchor(&file, &last)?,
            None if over_a_cut => match fs::remove_file(&file) {
                Err(err) if err.kind() != io::ErrorKind::NotFound => return Err(err.into()),
                _ => {}
            },
            None => {}
        }
        Ok(())
    }
}

fn read_anchor(file: &Path) -> io::Result<Option<AuditAnchor>> {
    match fs::read(file) {
        Ok(raw) => serde_json::from_slice(&raw)
            .map(Some)
            .map_err(io::Error::other),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err),
    }
}

fn save_anchor(file: &Path, anchor: &AuditAnchor) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
        builder.mode(0o700);
        options.mode(0o600);
    }
    if let Some(dir) = file.parent() {
        builder.create(dir)?;
    }
    let tmp = file.with_extension("tmp");
    let mut written = options.open(&tmp)?;
    written.write_all(&serde_json::to_vec(anchor)?)?;
    // Renamed unsynced, it could be an empty file after a power cut.
    written.sync_all()?;
    drop(written);
    fs::rename(tmp, file)
}

//! What was sent to a model, or refused: one row for each send, written before it goes. The
//! content is not kept here. The table is append-only, and the database holds it to that.

use std::collections::BTreeSet;

use rusqlite::{Row, params};
use serde::{Deserialize, Serialize};

use super::{StoreError, WorkspaceStore, unix_ms};
use crate::text_enum::text_enum;

pub(super) const MIGRATION_0036_NAME: &str = "0036_model_sends";
pub(super) const MIGRATION_0036_SQL: &str = r#"
CREATE TABLE model_sends (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    at_ms INTEGER NOT NULL,
    outcome TEXT NOT NULL,
    reason TEXT NOT NULL,
    feature TEXT NOT NULL,
    run TEXT NOT NULL,
    provider TEXT NOT NULL,
    host TEXT NOT NULL,
    address TEXT NOT NULL,
    model TEXT NOT NULL,
    bytes INTEGER NOT NULL,
    sha256 TEXT NOT NULL,
    refs_json TEXT NOT NULL,
    local_only INTEGER NOT NULL
);
CREATE TRIGGER trg_model_sends_no_update BEFORE UPDATE ON model_sends
BEGIN SELECT RAISE(ABORT, 'the record of sends is append-only'); END;
CREATE TRIGGER trg_model_sends_no_delete BEFORE DELETE ON model_sends
BEGIN SELECT RAISE(ABORT, 'the record of sends is append-only'); END;
"#;

/// Said wherever a purge removed History: the record still names what left.
pub const MODEL_SENDS_KEPT: &str =
    "The record of sends to a model is kept, and still names what was in them.";

text_enum! {
    /// What became of a send.
    SendOutcome {
        /// About to be handed to the network: written first. Not that anything left, and not
        /// that it arrived.
        Attempted = "attempted",
        /// Stopped before anything went.
        Refused = "refused",
        /// An agent outside Penta was let at the workspace: what it sends is not seen.
        OutsideAgent = "outside_agent",
    }
}

/// What Penta itself put into a send, by id. Never guessed out of text.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SentRefs {
    pub history_ids: BTreeSet<i64>,
    pub finding_ids: BTreeSet<String>,
    pub files: BTreeSet<String>,
    /// Whether these are all of it. A tool's answer may quote more than the ids it was asked.
    pub complete: bool,
}

/// One send, or one refusal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ModelSend {
    pub id: i64,
    pub at_ms: i64,
    pub outcome: SendOutcome,
    /// Why it was refused.
    pub reason: String,
    /// The part of Penta that sent: the agent, code review, ...
    pub feature: String,
    pub run: String,
    pub provider: String,
    /// `host:port` it was for.
    pub host: String,
    /// The addresses it was held to, when the workspace keeps its data local.
    pub address: String,
    pub model: String,
    pub bytes: u64,
    /// SHA-256 of the body as it went on the wire.
    pub sha256: String,
    pub refs: SentRefs,
    /// Whether the workspace's data was to stay local.
    pub local_only: bool,
}

fn row(row: &Row<'_>) -> rusqlite::Result<ModelSend> {
    let bytes: i64 = row.get(10)?;
    Ok(ModelSend {
        id: row.get(0)?,
        at_ms: row.get(1)?,
        outcome: SendOutcome::from_stored(&row.get::<_, String>(2)?),
        reason: row.get(3)?,
        feature: row.get(4)?,
        run: row.get(5)?,
        provider: row.get(6)?,
        host: row.get(7)?,
        address: row.get(8)?,
        model: row.get(9)?,
        bytes: u64::try_from(bytes).unwrap_or(0),
        sha256: row.get(11)?,
        refs: serde_json::from_str(&row.get::<_, String>(12)?).unwrap_or_default(),
        local_only: row.get(13)?,
    })
}

impl WorkspaceStore {
    /// Write `send`; its `id` and `at_ms` are given here.
    ///
    /// # Errors
    /// The row could not be written. Nothing may be sent then.
    pub fn record_model_send(&self, send: &ModelSend) -> Result<(), StoreError> {
        let refs = serde_json::to_string(&send.refs)?;
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        conn.prepare_cached(
            "INSERT INTO model_sends (at_ms, outcome, reason, feature, run, provider, host,
                 address, model, bytes, sha256, refs_json, local_only)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
        )?
        .execute(params![
            unix_ms(),
            send.outcome.as_str(),
            send.reason,
            send.feature,
            send.run,
            send.provider,
            send.host,
            send.address,
            send.model,
            i64::try_from(send.bytes).unwrap_or(i64::MAX),
            send.sha256,
            refs,
            send.local_only,
        ])?;
        Ok(())
    }

    /// The newest `limit` rows, newest first; only the refusals when `refused_only`.
    ///
    /// # Errors
    /// The record cannot be read.
    pub fn model_sends(
        &self,
        limit: usize,
        refused_only: bool,
    ) -> Result<Vec<ModelSend>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut stmt = conn.prepare(
            "SELECT id, at_ms, outcome, reason, feature, run, provider, host, address, model,
                    bytes, sha256, refs_json, local_only
             FROM model_sends WHERE ?2 = 0 OR outcome = 'refused' ORDER BY id DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map(
            params![i64::try_from(limit).unwrap_or(i64::MAX), refused_only],
            row,
        )?;
        Ok(rows.collect::<Result<_, _>>()?)
    }
}

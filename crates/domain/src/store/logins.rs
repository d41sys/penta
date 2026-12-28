//! Sign-ins the session rules made: the attempts, the failures in a row that stop a login, and
//! where the secrets of a workspace that is no file are kept.

use std::sync::Mutex;

use rusqlite::{OptionalExtension, TransactionBehavior, params};

use super::{StoreError, WorkspaceStore};

pub(super) const MIGRATION_0039_NAME: &str = "0039_session_logins";
pub(super) const MIGRATION_0039_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS login_attempts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    login_key TEXT NOT NULL,
    at_ms INTEGER NOT NULL,
    outcome TEXT NOT NULL CHECK (outcome IN ('open', 'ok', 'failed', 'cut'))
);
CREATE INDEX IF NOT EXISTS login_attempts_by_key ON login_attempts (login_key, at_ms);
CREATE TABLE IF NOT EXISTS login_state (
    login_key TEXT PRIMARY KEY,
    failures_in_a_row INTEGER NOT NULL,
    stopped_at_ms INTEGER
);
"#;

/// Failed logins in a row after which a login is stopped.
pub const LOGIN_STOPS_AFTER: u32 = 3;
const HOUR_MS: i64 = 3_600_000;
const ATTEMPTS_KEPT_MS: i64 = 24 * HOUR_MS;

/// Whether a login may be attempted now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoginGate {
    /// The attempt is written down; say how it ended with [`WorkspaceStore::finish_login`].
    Open(i64),
    /// Another one is under way.
    Busy,
    /// Stopped after [`LOGIN_STOPS_AFTER`] failures in a row.
    Stopped,
    /// The hour's limit is reached until `until_ms`.
    HourlyLimit { until_ms: i64 },
}

/// How an attempt ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoginOutcome {
    Ok,
    /// Counts towards the stop.
    Failed,
    /// Ended before the secret was sent: it counts only towards the hour.
    Cut,
}

/// What the attempts so far say about a login.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoginRecord {
    pub failures_in_a_row: u32,
    pub stopped: bool,
    /// Until when the hour's limit holds it.
    pub wait_until_ms: Option<i64>,
}

fn add_failure(conn: &rusqlite::Connection, key: &str, now_ms: i64) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT INTO login_state (login_key, failures_in_a_row, stopped_at_ms)
         VALUES (?1, 1, NULL)
         ON CONFLICT(login_key) DO UPDATE SET
             failures_in_a_row = failures_in_a_row + 1,
             stopped_at_ms = CASE WHEN failures_in_a_row + 1 >= ?2 THEN ?3 ELSE stopped_at_ms END",
        params![key, LOGIN_STOPS_AFTER, now_ms],
    )?;
    Ok(())
}

fn record_in(
    conn: &rusqlite::Connection,
    key: &str,
    now_ms: i64,
    max_per_hour: u32,
) -> rusqlite::Result<LoginRecord> {
    let (failures_in_a_row, stopped) = conn
        .query_row(
            "SELECT failures_in_a_row, stopped_at_ms IS NOT NULL FROM login_state
             WHERE login_key = ?1",
            [key],
            |row| Ok((row.get::<_, u32>(0)?, row.get::<_, bool>(1)?)),
        )
        .optional()?
        .unwrap_or((0, false));
    // The oldest of the newest `max_per_hour` attempts is the one whose hour must pass.
    let wait_until_ms = conn
        .query_row(
            "SELECT at_ms FROM login_attempts WHERE login_key = ?1 AND at_ms > ?2
             ORDER BY at_ms DESC LIMIT 1 OFFSET ?3",
            params![key, now_ms - HOUR_MS, max_per_hour.saturating_sub(1)],
            |row| row.get::<_, i64>(0),
        )
        .optional()?
        .map(|at| at + HOUR_MS);
    Ok(LoginRecord {
        failures_in_a_row,
        stopped,
        wait_until_ms,
    })
}

impl WorkspaceStore {
    /// Write down an attempt to sign in as `key` before anything is sent. An attempt left open
    /// for `open_ms` belongs to a process that ended, and counts as failed. `test` is a
    /// person's Test login, which a stop does not refuse.
    pub fn begin_login(
        &self,
        key: &str,
        now_ms: i64,
        open_ms: i64,
        max_per_hour: u32,
        test: bool,
    ) -> Result<LoginGate, StoreError> {
        let mut conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "DELETE FROM login_attempts WHERE at_ms <= ?1",
            [now_ms - ATTEMPTS_KEPT_MS],
        )?;
        let open = tx
            .query_row(
                "SELECT id, at_ms FROM login_attempts
                 WHERE login_key = ?1 AND outcome = 'open' ORDER BY at_ms DESC LIMIT 1",
                [key],
                |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?)),
            )
            .optional()?;
        if let Some((id, at_ms)) = open {
            // One dated far ahead was written before the clock was set back.
            if now_ms.saturating_sub(at_ms).abs() < open_ms {
                return Ok(LoginGate::Busy);
            }
            tx.execute(
                "UPDATE login_attempts SET outcome = 'failed' WHERE id = ?1",
                [id],
            )?;
            add_failure(&tx, key, now_ms)?;
        }
        let record = record_in(&tx, key, now_ms, max_per_hour)?;
        let gate = if record.stopped && !test {
            LoginGate::Stopped
        } else if let Some(until_ms) = record.wait_until_ms {
            LoginGate::HourlyLimit { until_ms }
        } else {
            tx.execute(
                "INSERT INTO login_attempts (login_key, at_ms, outcome) VALUES (?1, ?2, 'open')",
                params![key, now_ms],
            )?;
            LoginGate::Open(tx.last_insert_rowid())
        };
        tx.commit()?;
        Ok(gate)
    }

    /// Say how the attempt `id` ended.
    pub fn finish_login(
        &self,
        id: i64,
        key: &str,
        outcome: LoginOutcome,
        now_ms: i64,
    ) -> Result<(), StoreError> {
        let mut conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let text = match outcome {
            LoginOutcome::Ok => "ok",
            LoginOutcome::Failed => "failed",
            LoginOutcome::Cut => "cut",
        };
        let closed = tx.execute(
            "UPDATE login_attempts SET outcome = ?2 WHERE id = ?1 AND outcome = 'open'",
            params![id, text],
        )?;
        if closed > 0 && outcome == LoginOutcome::Failed {
            add_failure(&tx, key, now_ms)?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Count a failure that is no attempt: a login that looked good and was not.
    pub fn count_failed_login(&self, key: &str, now_ms: i64) -> Result<(), StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        add_failure(&conn, key, now_ms)?;
        Ok(())
    }

    /// The login is proven to work, or was changed: no failures, no stop.
    pub fn reset_login(&self, key: &str) -> Result<(), StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        conn.execute("DELETE FROM login_state WHERE login_key = ?1", [key])?;
        Ok(())
    }

    pub fn login_record(
        &self,
        key: &str,
        now_ms: i64,
        max_per_hour: u32,
    ) -> Result<LoginRecord, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Ok(record_in(&conn, key, now_ms, max_per_hour)?)
    }

    /// The secrets file of a workspace that is no file, which lives and ends with it.
    #[must_use]
    pub fn secrets_in_memory(&self) -> &Mutex<Vec<u8>> {
        &self.secrets
    }

    /// Fold the write-ahead log into the database and empty it, so that what was just
    /// overwritten is in neither.
    pub fn empty_log(&self) -> Result<(), StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))?;
        Ok(())
    }
}

//! The approval inbox (`0032_agent_approvals`): one durable row per tool call a job parked
//! behind an operator decision. The row survives restarts; a decision is single-shot and refused
//! after the row expires; an expiry is a rejection, never an approval.

use rusqlite::{OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use super::{StoreError, WorkspaceStore};

pub(super) const MIGRATION_0032_NAME: &str = "0032_agent_approvals";
pub(super) const MIGRATION_0032_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS agent_approvals (
    id TEXT PRIMARY KEY,
    job_id TEXT NOT NULL,
    call_id TEXT NOT NULL,
    tool TEXT NOT NULL,
    args_hash TEXT NOT NULL,
    args_json TEXT NOT NULL,
    summary TEXT NOT NULL,
    reason TEXT NOT NULL,
    origin TEXT NOT NULL CHECK (origin IN ('mode', 'rule', 'effect')),
    effect TEXT NOT NULL DEFAULT 'mutating',
    truncated INTEGER NOT NULL DEFAULT 0 CHECK (truncated IN (0, 1)),
    state TEXT NOT NULL CHECK (state IN ('pending', 'approved', 'rejected', 'expired', 'cancelled')),
    created_ms INTEGER NOT NULL,
    expires_ms INTEGER,
    decided_ms INTEGER,
    decided_by TEXT,
    message TEXT,
    delivered INTEGER NOT NULL DEFAULT 0 CHECK (delivered IN (0, 1)),
    notified_ms INTEGER,
    UNIQUE (job_id, call_id)
);
CREATE INDEX IF NOT EXISTS idx_agent_approvals_state ON agent_approvals(state, created_ms);
CREATE INDEX IF NOT EXISTS idx_agent_approvals_job ON agent_approvals(job_id, state);
"#;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalState {
    Pending,
    Approved,
    Rejected,
    Expired,
    Cancelled,
}

impl ApprovalState {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Approved => "approved",
            Self::Rejected => "rejected",
            Self::Expired => "expired",
            Self::Cancelled => "cancelled",
        }
    }

    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        Some(match raw {
            "pending" => Self::Pending,
            "approved" => Self::Approved,
            "rejected" => Self::Rejected,
            "expired" => Self::Expired,
            "cancelled" => Self::Cancelled,
            _ => return None,
        })
    }
}

/// Why a decision was refused.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ApprovalRefusal {
    #[error("no approval with id '{0}'")]
    Unknown(String),
    /// Already decided, expired or cancelled; carries the state it is in.
    #[error("approval '{id}' is not pending (it is {state})")]
    NotPending { id: String, state: &'static str },
    #[error("approval '{0}' expired before it was answered")]
    Expired(String),
    #[error("approval '{0}' shows a cut-off call and cannot be approved")]
    Truncated(String),
}

#[derive(Debug, Error)]
pub enum ApprovalError {
    #[error(transparent)]
    Refused(#[from] ApprovalRefusal),
    #[error(transparent)]
    Store(#[from] StoreError),
}

impl From<rusqlite::Error> for ApprovalError {
    fn from(e: rusqlite::Error) -> Self {
        Self::Store(e.into())
    }
}

/// A stored approval request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalRow {
    pub id: String,
    pub job_id: String,
    pub call_id: String,
    pub tool: String,
    pub args_hash: String,
    /// Full arguments as the model sent them; credential fields are redacted for display only.
    pub args_json: String,
    /// What the operator reads: the call's own arguments, invisible characters escaped.
    pub summary: String,
    pub reason: String,
    /// `mode` when the approval mode asks, `rule` when a saved rule requires it.
    pub origin: String,
    pub effect: String,
    /// The summary shows less than what would run, so the call cannot be approved.
    pub truncated: bool,
    pub state: ApprovalState,
    pub created_ms: i64,
    pub expires_ms: Option<i64>,
    pub decided_ms: Option<i64>,
    pub decided_by: Option<String>,
    pub message: Option<String>,
    pub delivered: bool,
    pub notified_ms: Option<i64>,
}

const COLUMNS: &str = "id, job_id, call_id, tool, args_hash, args_json, summary, reason, origin,
    effect, truncated, state, created_ms, expires_ms, decided_ms, decided_by, message, delivered,
    notified_ms";

fn approval_from_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<ApprovalRow> {
    let state: String = r.get(11)?;
    Ok(ApprovalRow {
        id: r.get(0)?,
        job_id: r.get(1)?,
        call_id: r.get(2)?,
        tool: r.get(3)?,
        args_hash: r.get(4)?,
        args_json: r.get(5)?,
        summary: r.get(6)?,
        reason: r.get(7)?,
        origin: r.get(8)?,
        effect: r.get(9)?,
        truncated: r.get::<_, i64>(10)? != 0,
        // An unreadable state must never read as pending.
        state: ApprovalState::parse(&state).unwrap_or(ApprovalState::Cancelled),
        created_ms: r.get(12)?,
        expires_ms: r.get(13)?,
        decided_ms: r.get(14)?,
        decided_by: r.get(15)?,
        message: r.get(16)?,
        delivered: r.get::<_, i64>(17)? != 0,
        notified_ms: r.get(18)?,
    })
}

impl WorkspaceStore {
    /// Store a pending request. A request for the same `(job, call)` returns the stored row;
    /// the bool is `true` when this call created it.
    pub fn insert_approval(&self, row: &ApprovalRow) -> Result<(ApprovalRow, bool), StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let inserted = conn.execute(
            &format!(
                "INSERT OR IGNORE INTO agent_approvals ({COLUMNS})
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,'pending',?12,?13,NULL,NULL,NULL,0,NULL)"
            ),
            params![
                row.id,
                row.job_id,
                row.call_id,
                row.tool,
                row.args_hash,
                row.args_json,
                row.summary,
                row.reason,
                row.origin,
                row.effect,
                i64::from(row.truncated),
                row.created_ms,
                row.expires_ms,
            ],
        )? == 1;
        let stored = conn.query_row(
            &format!("SELECT {COLUMNS} FROM agent_approvals WHERE job_id = ?1 AND call_id = ?2"),
            params![row.job_id, row.call_id],
            approval_from_row,
        )?;
        Ok((stored, inserted))
    }

    pub fn get_approval(&self, id: &str) -> Result<Option<ApprovalRow>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Ok(conn
            .query_row(
                &format!("SELECT {COLUMNS} FROM agent_approvals WHERE id = ?1"),
                params![id],
                approval_from_row,
            )
            .optional()?)
    }

    /// The pending request of `job_id` for the same tool and arguments, if any.
    pub fn pending_approval_for_args(
        &self,
        job_id: &str,
        tool: &str,
        args_hash: &str,
    ) -> Result<Option<ApprovalRow>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Ok(conn
            .query_row(
                &format!(
                    "SELECT {COLUMNS} FROM agent_approvals
                     WHERE job_id = ?1 AND tool = ?2 AND args_hash = ?3 AND state = 'pending'
                     ORDER BY created_ms ASC LIMIT 1"
                ),
                params![job_id, tool, args_hash],
                approval_from_row,
            )
            .optional()?)
    }

    /// Requests newest first; `state` `None` lists every state; `job_id` `None` every job. A
    /// swarm job's requests are filed under `{job_id}/{agent}` and belong to it.
    pub fn list_approvals(
        &self,
        state: Option<ApprovalState>,
        job_id: Option<&str>,
        limit: usize,
    ) -> Result<Vec<ApprovalRow>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut stmt = conn.prepare(&format!(
            "SELECT {COLUMNS} FROM agent_approvals
             WHERE (?1 IS NULL OR state = ?1)
               AND (?2 IS NULL OR job_id = ?2 OR substr(job_id, 1, length(?2) + 1) = ?2 || '/')
             ORDER BY created_ms DESC, id DESC LIMIT ?3"
        ))?;
        let rows = stmt.query_map(
            params![
                state.map(ApprovalState::as_str),
                job_id,
                i64::try_from(limit.clamp(1, 1_000)).unwrap_or(1_000)
            ],
            approval_from_row,
        )?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// Decide a pending request. Succeeds only while the row is `pending` and not past its
    /// expiry; a late answer is refused and the row is left for the sweep to expire.
    pub fn decide_approval(
        &self,
        id: &str,
        state: ApprovalState,
        by: &str,
        message: Option<&str>,
        now_ms: i64,
    ) -> Result<ApprovalRow, ApprovalError> {
        let mut conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let current = tx
            .query_row(
                &format!("SELECT {COLUMNS} FROM agent_approvals WHERE id = ?1"),
                params![id],
                approval_from_row,
            )
            .optional()?
            .ok_or_else(|| ApprovalRefusal::Unknown(id.to_string()))?;
        if current.state != ApprovalState::Pending {
            return Err(ApprovalRefusal::NotPending {
                id: id.to_string(),
                state: current.state.as_str(),
            }
            .into());
        }
        if current.expires_ms.is_some_and(|end| end <= now_ms) {
            return Err(ApprovalRefusal::Expired(id.to_string()).into());
        }
        if state == ApprovalState::Approved && current.truncated {
            return Err(ApprovalRefusal::Truncated(id.to_string()).into());
        }
        tx.execute(
            "UPDATE agent_approvals SET state = ?2, decided_ms = ?3, decided_by = ?4, message = ?5
             WHERE id = ?1 AND state = 'pending'",
            params![id, state.as_str(), now_ms, by, message],
        )?;
        let row = tx.query_row(
            &format!("SELECT {COLUMNS} FROM agent_approvals WHERE id = ?1"),
            params![id],
            approval_from_row,
        )?;
        tx.commit()?;
        Ok(row)
    }

    /// Turn every pending request past its expiry into `expired`; returns the rows.
    pub fn expire_approvals(&self, now_ms: i64) -> Result<Vec<ApprovalRow>, StoreError> {
        let mut conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "UPDATE agent_approvals SET state = 'expired', decided_ms = ?1, decided_by = 'timeout'
             WHERE state = 'pending' AND expires_ms IS NOT NULL AND expires_ms <= ?1",
            params![now_ms],
        )?;
        let rows = {
            let mut stmt = tx.prepare(&format!(
                "SELECT {COLUMNS} FROM agent_approvals
                 WHERE state = 'expired' AND decided_ms = ?1 AND decided_by = 'timeout'
                   AND delivered = 0"
            ))?;
            let rows = stmt.query_map(params![now_ms], approval_from_row)?;
            rows.collect::<Result<Vec<_>, _>>()?
        };
        tx.commit()?;
        Ok(rows)
    }

    /// Cancel every pending request of `job_id` and of the agents of a swarm job (their jobs
    /// are named `{job_id}/{agent}`); returns the rows.
    pub fn cancel_job_approvals(
        &self,
        job_id: &str,
        reason: &str,
        now_ms: i64,
    ) -> Result<Vec<ApprovalRow>, StoreError> {
        let mut conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let rows = {
            let mut stmt = tx.prepare(&format!(
                "SELECT {COLUMNS} FROM agent_approvals
                 WHERE (job_id = ?1 OR substr(job_id, 1, length(?1) + 1) = ?1 || '/')
                   AND state = 'pending'"
            ))?;
            let rows = stmt.query_map(params![job_id], approval_from_row)?;
            rows.collect::<Result<Vec<_>, _>>()?
        };
        tx.execute(
            "UPDATE agent_approvals SET state = 'cancelled', decided_ms = ?2, decided_by = 'job',
                    message = ?3, delivered = 1
             WHERE (job_id = ?1 OR substr(job_id, 1, length(?1) + 1) = ?1 || '/')
               AND state = 'pending'",
            params![job_id, now_ms, reason],
        )?;
        tx.commit()?;
        Ok(rows
            .into_iter()
            .map(|mut r| {
                r.state = ApprovalState::Cancelled;
                r.decided_ms = Some(now_ms);
                r.message = Some(reason.to_string());
                r
            })
            .collect())
    }

    /// Decided requests of `job_id` whose outcome has not been given to the model yet.
    pub fn undelivered_approvals(&self, job_id: &str) -> Result<Vec<ApprovalRow>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut stmt = conn.prepare(&format!(
            "SELECT {COLUMNS} FROM agent_approvals
             WHERE job_id = ?1 AND state != 'pending' AND delivered = 0
             ORDER BY decided_ms ASC, id ASC"
        ))?;
        let rows = stmt.query_map(params![job_id], approval_from_row)?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    pub fn mark_approval_delivered(&self, id: &str) -> Result<(), StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        conn.execute(
            "UPDATE agent_approvals SET delivered = 1 WHERE id = ?1",
            params![id],
        )?;
        Ok(())
    }

    pub fn count_pending_approvals(&self, job_id: &str) -> Result<usize, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let n: i64 = conn.query_row(
            "SELECT COUNT(*) FROM agent_approvals
             WHERE (job_id = ?1 OR substr(job_id, 1, length(?1) + 1) = ?1 || '/')
               AND state = 'pending'",
            params![job_id],
            |r| r.get(0),
        )?;
        Ok(usize::try_from(n).unwrap_or(0))
    }

    /// Record that the operator was notified of `id`.
    pub fn mark_approval_notified(&self, id: &str, now_ms: i64) -> Result<(), StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        conn.execute(
            "UPDATE agent_approvals SET notified_ms = ?2 WHERE id = ?1 AND notified_ms IS NULL",
            params![id, now_ms],
        )?;
        Ok(())
    }

    /// Delete decided and delivered requests decided before `before_ms`; returns how many.
    pub fn prune_decided_approvals(&self, before_ms: i64) -> Result<usize, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Ok(conn.execute(
            "DELETE FROM agent_approvals
             WHERE state != 'pending' AND delivered = 1 AND decided_ms < ?1",
            params![before_ms],
        )?)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn row(id: &str, call: &str, expires: Option<i64>) -> ApprovalRow {
        ApprovalRow {
            id: id.into(),
            job_id: "j".into(),
            call_id: call.into(),
            tool: "http_request".into(),
            args_hash: "h".into(),
            args_json: "{}".into(),
            summary: "POST /x".into(),
            reason: "asks".into(),
            origin: "mode".into(),
            effect: "mutating".into(),
            truncated: false,
            state: ApprovalState::Pending,
            created_ms: 1,
            expires_ms: expires,
            decided_ms: None,
            decided_by: None,
            message: None,
            delivered: false,
            notified_ms: None,
        }
    }

    #[test]
    fn a_swarm_jobs_approvals_count_and_list_under_the_job() {
        let store = WorkspaceStore::open_in_memory().unwrap();
        for (id, job) in [
            ("a", "j"),
            ("b", "j/a1"),
            ("c", "j/a2"),
            ("d", "j2/a1"),
            ("e", "jx"),
        ] {
            let mut r = row(id, id, None);
            r.job_id = job.into();
            store.insert_approval(&r).unwrap();
        }
        assert_eq!(store.count_pending_approvals("j").unwrap(), 3);
        let listed = store.list_approvals(None, Some("j"), 10).unwrap();
        let mut ids: Vec<_> = listed.iter().map(|r| r.id.as_str()).collect();
        ids.sort_unstable();
        assert_eq!(ids, ["a", "b", "c"]);
        assert_eq!(store.count_pending_approvals("j/a1").unwrap(), 1);
    }

    #[test]
    fn a_decision_is_single_shot() {
        let store = WorkspaceStore::open_in_memory().unwrap();
        store.insert_approval(&row("a", "c1", None)).unwrap();
        let ok = store
            .decide_approval("a", ApprovalState::Approved, "cli", None, 5)
            .unwrap();
        assert_eq!(ok.state, ApprovalState::Approved);
        let again = store.decide_approval("a", ApprovalState::Rejected, "cli", None, 6);
        assert!(matches!(
            again,
            Err(ApprovalError::Refused(ApprovalRefusal::NotPending { .. }))
        ));
    }

    #[test]
    fn a_late_approval_is_refused_and_the_sweep_expires_the_row() {
        let store = WorkspaceStore::open_in_memory().unwrap();
        store.insert_approval(&row("a", "c1", Some(10))).unwrap();
        let late = store.decide_approval("a", ApprovalState::Approved, "cli", None, 10);
        assert!(matches!(
            late,
            Err(ApprovalError::Refused(ApprovalRefusal::Expired(_)))
        ));
        let expired = store.expire_approvals(11).unwrap();
        assert_eq!(expired.len(), 1);
        assert_eq!(
            store.get_approval("a").unwrap().unwrap().state,
            ApprovalState::Expired
        );
    }

    #[test]
    fn a_truncated_call_cannot_be_approved_but_can_be_rejected() {
        let store = WorkspaceStore::open_in_memory().unwrap();
        let mut cut = row("a", "c1", None);
        cut.truncated = true;
        store.insert_approval(&cut).unwrap();
        assert!(matches!(
            store.decide_approval("a", ApprovalState::Approved, "cli", None, 2),
            Err(ApprovalError::Refused(ApprovalRefusal::Truncated(_)))
        ));
        assert!(
            store
                .decide_approval("a", ApprovalState::Rejected, "cli", Some("no"), 2)
                .is_ok()
        );
    }

    #[test]
    fn the_same_call_does_not_create_a_second_row() {
        let store = WorkspaceStore::open_in_memory().unwrap();
        let (_, first) = store.insert_approval(&row("a", "c1", None)).unwrap();
        let (stored, second) = store.insert_approval(&row("b", "c1", None)).unwrap();
        assert!(first && !second);
        assert_eq!(stored.id, "a");
    }

    #[test]
    fn cancel_and_delivery_bookkeeping() {
        let store = WorkspaceStore::open_in_memory().unwrap();
        store.insert_approval(&row("a", "c1", None)).unwrap();
        store.insert_approval(&row("b", "c2", None)).unwrap();
        store
            .decide_approval("a", ApprovalState::Approved, "cli", None, 3)
            .unwrap();
        assert_eq!(store.count_pending_approvals("j").unwrap(), 1);
        assert_eq!(store.undelivered_approvals("j").unwrap().len(), 1);
        store.mark_approval_delivered("a").unwrap();
        assert!(store.undelivered_approvals("j").unwrap().is_empty());
        let cancelled = store.cancel_job_approvals("j", "job finished", 4).unwrap();
        assert_eq!(cancelled.len(), 1);
        assert_eq!(store.count_pending_approvals("j").unwrap(), 0);
        assert_eq!(store.prune_decided_approvals(100).unwrap(), 2);
    }
}

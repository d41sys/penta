//! Durable agent jobs (`0031_agent_jobs`): the job record, its per-sequence event log, the
//! conversation checkpoint, the per-call ledger, and the stored watches that spawn jobs.
//!
//! A job lives in the store of the workspace it works in, so its findings, traffic, ledger and
//! checkpoint stay together. The store holds one SQLite connection behind a mutex, which makes
//! every method here atomic with respect to the others (a claim cannot be taken twice).
//!
//! Durability: the connection runs WAL with `synchronous = NORMAL`. A process crash loses
//! nothing that was committed; a power cut can lose the last transaction, which for the ledger
//! means one tool call may be re-run as "started, outcome unknown" instead of "done".

use rusqlite::{OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};

use super::{StoreError, WorkspaceStore};

pub(super) const MIGRATION_0034_NAME: &str = "0034_job_taint";
pub(super) const MIGRATION_0034_SQL: &str =
    "ALTER TABLE agent_job_checkpoints ADD COLUMN taint_json TEXT;";

pub(super) const MIGRATION_0031_NAME: &str = "0031_agent_jobs";
pub(super) const MIGRATION_0031_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS agent_jobs (
    id TEXT PRIMARY KEY,
    parent_id TEXT,
    kind_json TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN
        ('queued', 'running', 'waiting_approval', 'paused', 'done', 'failed', 'cancelled')),
    pause_reason TEXT,
    priority INTEGER NOT NULL DEFAULT 0,
    created_ms INTEGER NOT NULL,
    not_before_ms INTEGER NOT NULL DEFAULT 0,
    started_ms INTEGER,
    finished_ms INTEGER,
    attempt INTEGER NOT NULL DEFAULT 0,
    lease_owner TEXT,
    lease_until_ms INTEGER,
    scope_hash TEXT NOT NULL,
    objective_hash TEXT NOT NULL,
    limits_json TEXT NOT NULL,
    spent_json TEXT NOT NULL DEFAULT '{}',
    active_ms INTEGER NOT NULL DEFAULT 0,
    stop_reason TEXT
);
CREATE INDEX IF NOT EXISTS idx_agent_jobs_state ON agent_jobs(state, priority, created_ms);

CREATE TABLE IF NOT EXISTS agent_job_events (
    job_id TEXT NOT NULL,
    seq INTEGER NOT NULL,
    ts_ms INTEGER NOT NULL,
    kind TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    PRIMARY KEY (job_id, seq)
);

CREATE TABLE IF NOT EXISTS agent_job_checkpoints (
    job_id TEXT PRIMARY KEY,
    turn INTEGER NOT NULL,
    messages_json TEXT NOT NULL,
    nonce TEXT NOT NULL,
    objective_idx INTEGER NOT NULL,
    written_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS agent_job_calls (
    job_id TEXT NOT NULL,
    call_id TEXT NOT NULL,
    turn INTEGER NOT NULL,
    name TEXT NOT NULL,
    args_hash TEXT NOT NULL,
    effect TEXT NOT NULL CHECK (effect IN ('local', 'idempotent', 'mutating')),
    status TEXT NOT NULL CHECK (status IN ('started', 'done', 'rejected', 'deferred')),
    result TEXT,
    started_ms INTEGER NOT NULL,
    finished_ms INTEGER,
    PRIMARY KEY (job_id, call_id)
);

CREATE TABLE IF NOT EXISTS watches (
    id TEXT PRIMARY KEY,
    spec_json TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    next_run_ms INTEGER NOT NULL,
    last_run_ms INTEGER,
    active_job_id TEXT
);

CREATE TABLE IF NOT EXISTS watch_baselines (
    watch_id TEXT NOT NULL,
    label TEXT NOT NULL,
    captured_ms INTEGER NOT NULL,
    snapshot_json TEXT NOT NULL,
    PRIMARY KEY (watch_id, label)
);
"#;

/// Where a job is in its life. `Running` and `WaitingApproval` hold a lease; the others do not.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JobState {
    Queued,
    Running,
    /// Every tool call the model wanted is parked behind an operator decision and the model has
    /// nothing else to do. Spends no time or money.
    WaitingApproval,
    /// Stopped with its conversation checkpointed; `resume` continues it.
    Paused,
    Done,
    Failed,
    Cancelled,
}

impl JobState {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Running => "running",
            Self::WaitingApproval => "waiting_approval",
            Self::Paused => "paused",
            Self::Done => "done",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
        }
    }

    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        Some(match raw {
            "queued" => Self::Queued,
            "running" => Self::Running,
            "waiting_approval" => Self::WaitingApproval,
            "paused" => Self::Paused,
            "done" => Self::Done,
            "failed" => Self::Failed,
            "cancelled" => Self::Cancelled,
            _ => return None,
        })
    }

    /// Whether the job can still change state on its own.
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Done | Self::Failed | Self::Cancelled)
    }

    /// Whether a runner holds the job.
    #[must_use]
    pub const fn is_leased(self) -> bool {
        matches!(self, Self::Running | Self::WaitingApproval)
    }
}

/// A stored job. `kind_json` is the submitter's spec, opaque to the store.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobRow {
    pub id: String,
    pub parent_id: Option<String>,
    pub kind_json: String,
    pub state: JobState,
    pub pause_reason: Option<String>,
    pub priority: i64,
    pub created_ms: i64,
    pub not_before_ms: i64,
    pub started_ms: Option<i64>,
    pub finished_ms: Option<i64>,
    pub attempt: i64,
    pub lease_owner: Option<String>,
    pub lease_until_ms: Option<i64>,
    pub scope_hash: String,
    pub objective_hash: String,
    pub limits_json: String,
    pub spent_json: String,
    pub active_ms: i64,
    pub stop_reason: Option<String>,
}

impl JobRow {
    /// A queued job, runnable from `not_before_ms`.
    #[must_use]
    pub fn queued(
        id: impl Into<String>,
        kind_json: String,
        limits_json: String,
        scope_hash: String,
        objective_hash: String,
        priority: i64,
        now_ms: i64,
    ) -> Self {
        Self {
            id: id.into(),
            parent_id: None,
            kind_json,
            state: JobState::Queued,
            pause_reason: None,
            priority,
            created_ms: now_ms,
            not_before_ms: now_ms,
            started_ms: None,
            finished_ms: None,
            attempt: 0,
            lease_owner: None,
            lease_until_ms: None,
            scope_hash,
            objective_hash,
            limits_json,
            spent_json: "{}".to_string(),
            active_ms: 0,
            stop_reason: None,
        }
    }
}

/// One entry of a job's event log. `seq` starts at 1 and has no gaps.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobEventRow {
    pub job_id: String,
    pub seq: i64,
    pub ts_ms: i64,
    pub kind: String,
    pub payload_json: String,
}

/// The conversation as of the last tool call that started or finished.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobCheckpoint {
    pub job_id: String,
    pub turn: i64,
    pub messages_json: String,
    /// The nonce the run framed tool output with; a resumed run keeps using it.
    pub nonce: String,
    pub objective_idx: i64,
    pub written_ms: i64,
    /// What the job has spent as of this snapshot, stored with it in the same transaction so a
    /// kill cannot lose spend the conversation already contains. `None` leaves it as it was.
    pub spent: Option<(String, i64)>,
    /// The job whose row `spent` is written to, when it is not `job_id` (an agent of a swarm
    /// job checkpoints under its own id but spends from the job's).
    pub spent_job_id: Option<String>,
    /// The hits that tainted the run, as JSON; `None` for a checkpoint from before they were saved.
    pub taint_json: Option<String>,
}

/// What a tool call can do to the world, which decides whether a restart may run it again.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CallEffect {
    /// Reads or writes only the workspace.
    Local,
    /// Reaches the target but is a read.
    Idempotent,
    /// May change the target or send something that cannot be taken back.
    Mutating,
}

impl CallEffect {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Idempotent => "idempotent",
            Self::Mutating => "mutating",
        }
    }

    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        Some(match raw {
            "local" => Self::Local,
            "idempotent" => Self::Idempotent,
            "mutating" => Self::Mutating,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CallStatus {
    Started,
    Done,
    Rejected,
    /// Parked behind an operator decision; the call has not run.
    Deferred,
}

impl CallStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Started => "started",
            Self::Done => "done",
            Self::Rejected => "rejected",
            Self::Deferred => "deferred",
        }
    }

    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        Some(match raw {
            "started" => Self::Started,
            "done" => Self::Done,
            "rejected" => Self::Rejected,
            "deferred" => Self::Deferred,
            _ => return None,
        })
    }
}

/// One row of the call ledger.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobCallRow {
    pub job_id: String,
    pub call_id: String,
    pub turn: i64,
    pub name: String,
    pub args_hash: String,
    pub effect: CallEffect,
    pub status: CallStatus,
    pub result: Option<String>,
    pub started_ms: i64,
    pub finished_ms: Option<i64>,
}

/// A stored watch. `spec_json` is the submitter's schedule and job spec.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchRow {
    pub id: String,
    pub spec_json: String,
    pub enabled: bool,
    pub next_run_ms: i64,
    pub last_run_ms: Option<i64>,
    pub active_job_id: Option<String>,
}

const JOB_COLUMNS: &str = "id, parent_id, kind_json, state, pause_reason, priority, created_ms,
    not_before_ms, started_ms, finished_ms, attempt, lease_owner, lease_until_ms, scope_hash,
    objective_hash, limits_json, spent_json, active_ms, stop_reason";

fn job_from_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<JobRow> {
    let state: String = r.get(3)?;
    Ok(JobRow {
        id: r.get(0)?,
        parent_id: r.get(1)?,
        kind_json: r.get(2)?,
        state: JobState::parse(&state).unwrap_or(JobState::Failed),
        pause_reason: r.get(4)?,
        priority: r.get(5)?,
        created_ms: r.get(6)?,
        not_before_ms: r.get(7)?,
        started_ms: r.get(8)?,
        finished_ms: r.get(9)?,
        attempt: r.get(10)?,
        lease_owner: r.get(11)?,
        lease_until_ms: r.get(12)?,
        scope_hash: r.get(13)?,
        objective_hash: r.get(14)?,
        limits_json: r.get(15)?,
        spent_json: r.get(16)?,
        active_ms: r.get(17)?,
        stop_reason: r.get(18)?,
    })
}

fn call_from_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<JobCallRow> {
    let effect: String = r.get(5)?;
    let status: String = r.get(6)?;
    Ok(JobCallRow {
        job_id: r.get(0)?,
        call_id: r.get(1)?,
        turn: r.get(2)?,
        name: r.get(3)?,
        args_hash: r.get(4)?,
        // An unreadable effect is treated as the most dangerous one.
        effect: CallEffect::parse(&effect).unwrap_or(CallEffect::Mutating),
        status: CallStatus::parse(&status).unwrap_or(CallStatus::Started),
        result: r.get(7)?,
        started_ms: r.get(8)?,
        finished_ms: r.get(9)?,
    })
}

/// Seconds a retry waits after its `attempt`th failed start: 5 s doubling to 5 minutes.
#[must_use]
pub fn retry_backoff_ms(attempt: i64) -> i64 {
    let exp = u32::try_from(attempt.clamp(0, 6)).unwrap_or(6);
    (5_000_i64 << exp).min(300_000)
}

impl WorkspaceStore {
    /// Insert a job. Fails if the id exists.
    pub fn insert_job(&self, job: &JobRow) -> Result<(), StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        conn.execute(
            &format!(
                "INSERT INTO agent_jobs ({JOB_COLUMNS})
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19)"
            ),
            params![
                job.id,
                job.parent_id,
                job.kind_json,
                job.state.as_str(),
                job.pause_reason,
                job.priority,
                job.created_ms,
                job.not_before_ms,
                job.started_ms,
                job.finished_ms,
                job.attempt,
                job.lease_owner,
                job.lease_until_ms,
                job.scope_hash,
                job.objective_hash,
                job.limits_json,
                job.spent_json,
                job.active_ms,
                job.stop_reason,
            ],
        )?;
        Ok(())
    }

    pub fn get_job(&self, id: &str) -> Result<Option<JobRow>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Ok(conn
            .query_row(
                &format!("SELECT {JOB_COLUMNS} FROM agent_jobs WHERE id = ?1"),
                params![id],
                job_from_row,
            )
            .optional()?)
    }

    /// Jobs newest first; `states` empty lists every state.
    pub fn list_jobs(&self, states: &[JobState], limit: usize) -> Result<Vec<JobRow>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let filter = if states.is_empty() {
            String::new()
        } else {
            let list = states
                .iter()
                .map(|s| format!("'{}'", s.as_str()))
                .collect::<Vec<_>>()
                .join(",");
            format!("WHERE state IN ({list})")
        };
        let mut stmt = conn.prepare(&format!(
            "SELECT {JOB_COLUMNS} FROM agent_jobs {filter} ORDER BY created_ms DESC, id DESC LIMIT ?1"
        ))?;
        let rows = stmt.query_map(
            params![i64::try_from(limit.clamp(1, 1_000)).unwrap_or(1_000)],
            job_from_row,
        )?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// Take the best runnable queued job: highest priority, then oldest. Sets it `running` with
    /// a lease for `owner` until `lease_until_ms`. `None` when nothing is runnable.
    pub fn claim_next_job(
        &self,
        now_ms: i64,
        owner: &str,
        lease_until_ms: i64,
    ) -> Result<Option<JobRow>, StoreError> {
        let mut conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let id: Option<String> = tx
            .query_row(
                "SELECT id FROM agent_jobs WHERE state = 'queued' AND not_before_ms <= ?1
                 ORDER BY priority DESC, created_ms ASC, id ASC LIMIT 1",
                params![now_ms],
                |r| r.get(0),
            )
            .optional()?;
        let Some(id) = id else {
            return Ok(None);
        };
        tx.execute(
            "UPDATE agent_jobs SET state = 'running', lease_owner = ?2, lease_until_ms = ?3,
                    pause_reason = NULL, started_ms = COALESCE(started_ms, ?4)
             WHERE id = ?1",
            params![id, owner, lease_until_ms, now_ms],
        )?;
        let job = tx.query_row(
            &format!("SELECT {JOB_COLUMNS} FROM agent_jobs WHERE id = ?1"),
            params![id],
            job_from_row,
        )?;
        tx.commit()?;
        Ok(Some(job))
    }

    /// Extend the lease of a job `owner` holds. `false` when the lease was lost.
    pub fn extend_job_lease(
        &self,
        id: &str,
        owner: &str,
        lease_until_ms: i64,
    ) -> Result<bool, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let rows = conn.execute(
            "UPDATE agent_jobs SET lease_until_ms = ?3
             WHERE id = ?1 AND lease_owner = ?2 AND state IN ('running', 'waiting_approval')",
            params![id, owner, lease_until_ms],
        )?;
        Ok(rows == 1)
    }

    /// Put jobs whose lease ran out (the runner died) back in the queue with `attempt + 1` and
    /// a backoff. Returns their ids.
    pub fn reclaim_stale_jobs(&self, now_ms: i64) -> Result<Vec<String>, StoreError> {
        let mut conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let stale: Vec<(String, i64)> = {
            let mut stmt = tx.prepare(
                "SELECT id, attempt FROM agent_jobs
                 WHERE state IN ('running', 'waiting_approval')
                   AND (lease_until_ms IS NULL OR lease_until_ms < ?1)",
            )?;
            let rows = stmt.query_map(params![now_ms], |r| Ok((r.get(0)?, r.get(1)?)))?;
            rows.collect::<Result<_, _>>()?
        };
        let mut ids = Vec::with_capacity(stale.len());
        for (id, attempt) in stale {
            tx.execute(
                "UPDATE agent_jobs SET state = 'queued', lease_owner = NULL, lease_until_ms = NULL,
                        attempt = attempt + 1, not_before_ms = ?2
                 WHERE id = ?1",
                params![id, now_ms.saturating_add(retry_backoff_ms(attempt))],
            )?;
            ids.push(id);
        }
        tx.commit()?;
        Ok(ids)
    }

    /// Move a job to `state`. A terminal state records `finished_ms` and drops the lease; any
    /// state but running drops the lease. Refuses to leave a terminal state.
    pub fn set_job_state(
        &self,
        id: &str,
        state: JobState,
        pause_reason: Option<&str>,
        stop_reason: Option<&str>,
        now_ms: i64,
    ) -> Result<bool, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let finished = state.is_terminal().then_some(now_ms);
        let keep_lease = state.is_leased();
        let rows = conn.execute(
            "UPDATE agent_jobs SET state = ?2, pause_reason = ?3, stop_reason = COALESCE(?4, stop_reason),
                    finished_ms = COALESCE(?5, finished_ms),
                    lease_owner = CASE WHEN ?6 THEN lease_owner ELSE NULL END,
                    lease_until_ms = CASE WHEN ?6 THEN lease_until_ms ELSE NULL END
             WHERE id = ?1 AND state NOT IN ('done', 'failed', 'cancelled')",
            params![
                id,
                state.as_str(),
                pause_reason,
                stop_reason,
                finished,
                keep_lease
            ],
        )?;
        Ok(rows == 1)
    }

    /// Queue a paused job again (a resume) with new limits.
    pub fn requeue_job(
        &self,
        id: &str,
        limits_json: &str,
        now_ms: i64,
    ) -> Result<bool, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let rows = conn.execute(
            "UPDATE agent_jobs SET state = 'queued', pause_reason = NULL, limits_json = ?2,
                    not_before_ms = ?3, lease_owner = NULL, lease_until_ms = NULL
             WHERE id = ?1 AND state = 'paused'",
            params![id, limits_json, now_ms],
        )?;
        Ok(rows == 1)
    }

    /// Replace the frozen scope and objective hashes (the operator accepted a scope change on
    /// resume).
    pub fn rebind_job_scope(&self, id: &str, scope_hash: &str) -> Result<(), StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        conn.execute(
            "UPDATE agent_jobs SET scope_hash = ?2 WHERE id = ?1",
            params![id, scope_hash],
        )?;
        Ok(())
    }

    /// Save what the job has spent so far.
    pub fn update_job_spent(
        &self,
        id: &str,
        spent_json: &str,
        active_ms: i64,
    ) -> Result<(), StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        conn.execute(
            "UPDATE agent_jobs SET spent_json = ?2, active_ms = ?3 WHERE id = ?1",
            params![id, spent_json, active_ms],
        )?;
        Ok(())
    }

    /// Append an event to the job's log and return its sequence number.
    pub fn append_job_event(
        &self,
        job_id: &str,
        ts_ms: i64,
        kind: &str,
        payload_json: &str,
    ) -> Result<i64, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let seq: i64 = conn.query_row(
            "INSERT INTO agent_job_events (job_id, seq, ts_ms, kind, payload_json)
             VALUES (?1, (SELECT COALESCE(MAX(seq), 0) + 1 FROM agent_job_events WHERE job_id = ?1),
                     ?2, ?3, ?4)
             RETURNING seq",
            params![job_id, ts_ms, kind, payload_json],
            |r| r.get(0),
        )?;
        Ok(seq)
    }

    /// Highest sequence number logged for the job; `None` when it logged nothing.
    pub fn last_job_event_seq(&self, job_id: &str) -> Result<Option<i64>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Ok(conn.query_row(
            "SELECT MAX(seq) FROM agent_job_events WHERE job_id = ?1",
            params![job_id],
            |r| r.get(0),
        )?)
    }

    /// Events of the job with `seq > since_seq`, oldest first.
    pub fn job_events_since(
        &self,
        job_id: &str,
        since_seq: i64,
        limit: usize,
    ) -> Result<Vec<JobEventRow>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut stmt = conn.prepare(
            "SELECT job_id, seq, ts_ms, kind, payload_json FROM agent_job_events
             WHERE job_id = ?1 AND seq > ?2 ORDER BY seq ASC LIMIT ?3",
        )?;
        let rows = stmt.query_map(
            params![
                job_id,
                since_seq,
                i64::try_from(limit.clamp(1, 10_000)).unwrap_or(10_000)
            ],
            |r| {
                Ok(JobEventRow {
                    job_id: r.get(0)?,
                    seq: r.get(1)?,
                    ts_ms: r.get(2)?,
                    kind: r.get(3)?,
                    payload_json: r.get(4)?,
                })
            },
        )?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    pub fn load_job_checkpoint(&self, job_id: &str) -> Result<Option<JobCheckpoint>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Ok(conn
            .query_row(
                "SELECT job_id, turn, messages_json, nonce, objective_idx, written_ms, taint_json
                 FROM agent_job_checkpoints WHERE job_id = ?1",
                params![job_id],
                |r| {
                    Ok(JobCheckpoint {
                        job_id: r.get(0)?,
                        turn: r.get(1)?,
                        messages_json: r.get(2)?,
                        nonce: r.get(3)?,
                        objective_idx: r.get(4)?,
                        written_ms: r.get(5)?,
                        taint_json: r.get(6)?,
                        spent: None,
                        spent_job_id: None,
                    })
                },
            )
            .optional()?)
    }

    /// Save the conversation without a ledger change (a pause at a turn boundary).
    pub fn save_job_checkpoint(&self, checkpoint: &JobCheckpoint) -> Result<(), StoreError> {
        let mut conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        write_checkpoint(&tx, checkpoint)?;
        tx.commit()?;
        Ok(())
    }

    /// Record that a call is about to run and save the conversation that contains it, in one
    /// transaction: after a crash the ledger row and the snapshot agree.
    pub fn begin_job_call(
        &self,
        call: &JobCallRow,
        checkpoint: &JobCheckpoint,
    ) -> Result<(), StoreError> {
        let mut conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT INTO agent_job_calls
                (job_id, call_id, turn, name, args_hash, effect, status, result, started_ms, finished_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'started', NULL, ?7, NULL)
             ON CONFLICT(job_id, call_id) DO UPDATE SET
                status = 'started', effect = excluded.effect, started_ms = excluded.started_ms,
                finished_ms = NULL, result = NULL",
            params![
                call.job_id,
                call.call_id,
                call.turn,
                call.name,
                call.args_hash,
                call.effect.as_str(),
                call.started_ms
            ],
        )?;
        write_checkpoint(&tx, checkpoint)?;
        tx.commit()?;
        Ok(())
    }

    /// Record a call's outcome and save the conversation that contains its result, in one
    /// transaction. `status` is `Done`, `Rejected` or `Deferred`. A call with no `begin` row
    /// (a rejection or a parked call) gets one.
    pub fn finish_job_call(
        &self,
        call: &JobCallRow,
        checkpoint: &JobCheckpoint,
    ) -> Result<(), StoreError> {
        let mut conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT INTO agent_job_calls
                (job_id, call_id, turn, name, args_hash, effect, status, result, started_ms, finished_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
             ON CONFLICT(job_id, call_id) DO UPDATE SET
                status = excluded.status, result = excluded.result, finished_ms = excluded.finished_ms",
            params![
                call.job_id,
                call.call_id,
                call.turn,
                call.name,
                call.args_hash,
                call.effect.as_str(),
                call.status.as_str(),
                call.result,
                call.started_ms,
                call.finished_ms
            ],
        )?;
        write_checkpoint(&tx, checkpoint)?;
        tx.commit()?;
        Ok(())
    }

    pub fn job_calls(&self, job_id: &str) -> Result<Vec<JobCallRow>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut stmt = conn.prepare(
            "SELECT job_id, call_id, turn, name, args_hash, effect, status, result, started_ms, finished_ms
             FROM agent_job_calls WHERE job_id = ?1 ORDER BY started_ms ASC, call_id ASC",
        )?;
        let rows = stmt.query_map(params![job_id], call_from_row)?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    pub fn upsert_watch(&self, watch: &WatchRow) -> Result<(), StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        conn.execute(
            "INSERT INTO watches (id, spec_json, enabled, next_run_ms, last_run_ms, active_job_id)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(id) DO UPDATE SET spec_json = excluded.spec_json,
                enabled = excluded.enabled, next_run_ms = excluded.next_run_ms,
                last_run_ms = excluded.last_run_ms, active_job_id = excluded.active_job_id",
            params![
                watch.id,
                watch.spec_json,
                i64::from(watch.enabled),
                watch.next_run_ms,
                watch.last_run_ms,
                watch.active_job_id
            ],
        )?;
        Ok(())
    }

    pub fn list_watches(&self) -> Result<Vec<WatchRow>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut stmt = conn.prepare(
            "SELECT id, spec_json, enabled, next_run_ms, last_run_ms, active_job_id
             FROM watches ORDER BY id ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(WatchRow {
                id: r.get(0)?,
                spec_json: r.get(1)?,
                enabled: r.get::<_, i64>(2)? != 0,
                next_run_ms: r.get(3)?,
                last_run_ms: r.get(4)?,
                active_job_id: r.get(5)?,
            })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// Remove a watch and its baselines. `false` when it did not exist.
    pub fn delete_watch(&self, id: &str) -> Result<bool, StoreError> {
        let mut conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let tx = conn.transaction()?;
        tx.execute(
            "DELETE FROM watch_baselines WHERE watch_id = ?1",
            params![id],
        )?;
        let rows = tx.execute("DELETE FROM watches WHERE id = ?1", params![id])?;
        tx.commit()?;
        Ok(rows == 1)
    }

    pub fn save_watch_baseline(
        &self,
        watch_id: &str,
        label: &str,
        captured_ms: i64,
        snapshot_json: &str,
    ) -> Result<(), StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        conn.execute(
            "INSERT INTO watch_baselines (watch_id, label, captured_ms, snapshot_json)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(watch_id, label) DO UPDATE SET captured_ms = excluded.captured_ms,
                snapshot_json = excluded.snapshot_json",
            params![watch_id, label, captured_ms, snapshot_json],
        )?;
        Ok(())
    }

    pub fn load_watch_baseline(
        &self,
        watch_id: &str,
        label: &str,
    ) -> Result<Option<String>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Ok(conn
            .query_row(
                "SELECT snapshot_json FROM watch_baselines WHERE watch_id = ?1 AND label = ?2",
                params![watch_id, label],
                |r| r.get(0),
            )
            .optional()?)
    }
}

fn write_checkpoint(
    tx: &rusqlite::Transaction<'_>,
    checkpoint: &JobCheckpoint,
) -> Result<(), StoreError> {
    tx.execute(
        "INSERT INTO agent_job_checkpoints
            (job_id, turn, messages_json, nonce, objective_idx, written_ms, taint_json)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
         ON CONFLICT(job_id) DO UPDATE SET turn = excluded.turn,
            messages_json = excluded.messages_json, nonce = excluded.nonce,
            objective_idx = excluded.objective_idx, written_ms = excluded.written_ms,
            taint_json = excluded.taint_json",
        params![
            checkpoint.job_id,
            checkpoint.turn,
            checkpoint.messages_json,
            checkpoint.nonce,
            checkpoint.objective_idx,
            checkpoint.written_ms,
            checkpoint.taint_json
        ],
    )?;
    if let Some((spent_json, active_ms)) = &checkpoint.spent {
        tx.execute(
            "UPDATE agent_jobs SET spent_json = ?2, active_ms = ?3 WHERE id = ?1",
            params![
                checkpoint
                    .spent_job_id
                    .as_deref()
                    .unwrap_or(&checkpoint.job_id),
                spent_json,
                active_ms
            ],
        )?;
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn job(id: &str, priority: i64, now: i64) -> JobRow {
        JobRow::queued(
            id,
            "{}".into(),
            "{}".into(),
            "scope".into(),
            "obj".into(),
            priority,
            now,
        )
    }

    #[test]
    fn claims_by_priority_then_age_and_never_twice() {
        let store = WorkspaceStore::open_in_memory().unwrap();
        store.insert_job(&job("a", 0, 1)).unwrap();
        store.insert_job(&job("b", 5, 2)).unwrap();
        store.insert_job(&job("c", 5, 3)).unwrap();
        let order: Vec<String> = (0..4)
            .filter_map(|_| store.claim_next_job(10, "w", 100).unwrap())
            .map(|j| j.id)
            .collect();
        assert_eq!(order, ["b", "c", "a"]);
    }

    #[test]
    fn a_job_not_yet_due_is_not_claimed() {
        let store = WorkspaceStore::open_in_memory().unwrap();
        let mut later = job("later", 0, 1);
        later.not_before_ms = 500;
        store.insert_job(&later).unwrap();
        assert!(store.claim_next_job(100, "w", 200).unwrap().is_none());
        assert!(store.claim_next_job(500, "w", 700).unwrap().is_some());
    }

    #[test]
    fn an_expired_lease_requeues_with_attempt_and_backoff() {
        let store = WorkspaceStore::open_in_memory().unwrap();
        store.insert_job(&job("a", 0, 1)).unwrap();
        store.claim_next_job(10, "w", 50).unwrap().unwrap();
        assert!(store.reclaim_stale_jobs(40).unwrap().is_empty());
        assert_eq!(store.reclaim_stale_jobs(60).unwrap(), ["a"]);
        let row = store.get_job("a").unwrap().unwrap();
        assert_eq!(row.state, JobState::Queued);
        assert_eq!(row.attempt, 1);
        assert_eq!(row.not_before_ms, 60 + retry_backoff_ms(0));
        assert!(store.claim_next_job(61, "w", 90).unwrap().is_none());
    }

    #[test]
    fn a_lease_extension_from_a_stale_owner_is_refused() {
        let store = WorkspaceStore::open_in_memory().unwrap();
        store.insert_job(&job("a", 0, 1)).unwrap();
        store.claim_next_job(10, "w1", 50).unwrap().unwrap();
        assert!(store.extend_job_lease("a", "w1", 90).unwrap());
        assert!(!store.extend_job_lease("a", "w2", 90).unwrap());
    }

    #[test]
    fn a_terminal_job_cannot_be_revived() {
        let store = WorkspaceStore::open_in_memory().unwrap();
        store.insert_job(&job("a", 0, 1)).unwrap();
        assert!(
            store
                .set_job_state("a", JobState::Cancelled, None, Some("operator"), 5)
                .unwrap()
        );
        assert!(
            !store
                .set_job_state("a", JobState::Running, None, None, 6)
                .unwrap()
        );
        assert_eq!(
            store.get_job("a").unwrap().unwrap().state,
            JobState::Cancelled
        );
    }

    #[test]
    fn events_get_gapless_sequences_per_job() {
        let store = WorkspaceStore::open_in_memory().unwrap();
        for _ in 0..3 {
            store.append_job_event("a", 1, "x", "{}").unwrap();
        }
        assert_eq!(store.append_job_event("b", 1, "x", "{}").unwrap(), 1);
        let rows = store.job_events_since("a", 1, 10).unwrap();
        assert_eq!(rows.iter().map(|r| r.seq).collect::<Vec<_>>(), [2, 3]);
    }

    #[test]
    fn begin_and_finish_save_the_snapshot_with_the_ledger_row() {
        let store = WorkspaceStore::open_in_memory().unwrap();
        let call = JobCallRow {
            job_id: "a".into(),
            call_id: "c1".into(),
            turn: 2,
            name: "http_request".into(),
            args_hash: "h".into(),
            effect: CallEffect::Mutating,
            status: CallStatus::Started,
            result: None,
            started_ms: 7,
            finished_ms: None,
        };
        let cp = |json: &str| JobCheckpoint {
            job_id: "a".into(),
            turn: 2,
            messages_json: json.into(),
            nonce: "n".into(),
            objective_idx: 1,
            written_ms: 7,
            taint_json: None,
            spent: None,
            spent_job_id: None,
        };
        store.begin_job_call(&call, &cp("[1]")).unwrap();
        assert_eq!(store.job_calls("a").unwrap()[0].status, CallStatus::Started);
        assert_eq!(
            store
                .load_job_checkpoint("a")
                .unwrap()
                .unwrap()
                .messages_json,
            "[1]"
        );
        let done = JobCallRow {
            status: CallStatus::Done,
            result: Some("ok".into()),
            finished_ms: Some(9),
            ..call
        };
        store.finish_job_call(&done, &cp("[1,2]")).unwrap();
        let rows = store.job_calls("a").unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].status, CallStatus::Done);
        assert_eq!(rows[0].result.as_deref(), Some("ok"));
        assert_eq!(
            store
                .load_job_checkpoint("a")
                .unwrap()
                .unwrap()
                .messages_json,
            "[1,2]"
        );
    }

    #[test]
    fn deleting_a_watch_drops_its_baselines() {
        let store = WorkspaceStore::open_in_memory().unwrap();
        store
            .upsert_watch(&WatchRow {
                id: "w".into(),
                spec_json: "{}".into(),
                enabled: true,
                next_run_ms: 5,
                last_run_ms: None,
                active_job_id: None,
            })
            .unwrap();
        store.save_watch_baseline("w", "rolling", 1, "{}").unwrap();
        assert!(store.delete_watch("w").unwrap());
        assert!(store.load_watch_baseline("w", "rolling").unwrap().is_none());
        assert!(!store.delete_watch("w").unwrap());
    }
}

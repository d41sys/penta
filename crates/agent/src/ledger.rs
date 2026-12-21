//! The per-call ledger and checkpoint of a job run, and the state a resumed run starts from.
//!
//! Before a tool runs, a `started` row and the conversation are saved in one transaction; after
//! it returns, the result and the conversation with it are saved in one. A crash therefore
//! leaves a row `started` only for a call whose outcome is unknown. A resumed run never runs
//! such a call again unless it only reads; the model is told it may have happened.

use std::collections::{BTreeMap, BTreeSet};

use domain::{CallStatus, JobCallRow, JobCheckpoint, WorkspaceStore};
use serde_json::Value;
use sha2::{Digest, Sha256};

pub use domain::CallEffect as Effect;

use crate::autonomous::{AgentLoopError, AgentMessage, ToolCall, now_ms};
use crate::taint::TaintHit;

/// The conversation at a point of the run.
#[derive(Debug, Clone, Copy)]
pub struct Snapshot<'a> {
    pub turn: usize,
    pub nonce: &'a str,
    pub objective_idx: usize,
    /// Every message including the system prompt.
    pub messages: &'a [AgentMessage],
}

/// How a call ended.
#[derive(Debug, Clone, Copy)]
pub enum CallOutcome<'a> {
    Done(&'a str),
    /// Refused before it ran (rules, the operator, a cancel).
    Rejected(&'a str),
    /// Parked behind an operator decision; the text is the placeholder the model got.
    Deferred(&'a str),
}

/// Written by the loop around every tool call.
pub trait CallLedger: Send + Sync {
    /// Save the conversation at a turn boundary, with no call (a run that pauses).
    fn checkpoint(&self, snapshot: &Snapshot<'_>) -> Result<(), AgentLoopError>;

    /// The run's taint changed; the next snapshot saves it, so a resumed run stays tainted.
    fn set_taint(&self, _hits: &[TaintHit]) {}

    /// How the call stands in the durable record, `None` when it has no row. Read right before
    /// a parked call runs, so a call that already ran is not run twice.
    fn status(&self, _call_id: &str) -> Result<Option<CallStatus>, AgentLoopError> {
        Ok(None)
    }

    /// The call is about to run. Must be durable before it returns.
    fn begin(
        &self,
        call: &ToolCall,
        effect: Effect,
        snapshot: &Snapshot<'_>,
    ) -> Result<(), AgentLoopError>;

    /// The call ended; `snapshot` holds the message that carries its result.
    fn finish(
        &self,
        call: &ToolCall,
        effect: Effect,
        outcome: CallOutcome<'_>,
        snapshot: &Snapshot<'_>,
    ) -> Result<(), AgentLoopError>;
}

/// What a resumed run starts from.
#[derive(Debug, Clone, PartialEq)]
pub struct ResumeState {
    pub messages: Vec<AgentMessage>,
    /// Turn the snapshot belongs to; the run continues in it.
    pub turn: usize,
    pub nonce: String,
    pub objective_idx: usize,
    /// Calls whose outcome (a result or a refusal) is already in the saved conversation or was
    /// delivered to it.
    pub settled: BTreeSet<String>,
    /// Calls that started and have no result, with their effect.
    pub interrupted: BTreeMap<String, Effect>,
    /// The hits that tainted the run when it was last saved.
    pub taint: Vec<TaintHit>,
}

/// Hash of a call's arguments, for the ledger and for spotting a repeated request.
#[must_use]
pub fn args_hash(arguments: &Value) -> String {
    let text = serde_json::to_string(arguments).unwrap_or_default();
    hex::encode(Sha256::digest(text.as_bytes()))
}

/// A ledger over a job's rows in the workspace store.
pub struct StoreLedger {
    store: WorkspaceStore,
    job_id: String,
    spend: Option<SpendReader>,
    /// The job the spend is written to, when it is not this ledger's own id.
    spend_job: Option<String>,
    /// The run's taint as last reported, saved with every snapshot.
    taint: std::sync::Mutex<String>,
}

/// Reads what the job has spent so far.
pub type SpendReader = std::sync::Arc<dyn Fn() -> crate::budget::Spent + Send + Sync>;

impl std::fmt::Debug for StoreLedger {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoreLedger")
            .field("job_id", &self.job_id)
            .finish_non_exhaustive()
    }
}

impl StoreLedger {
    #[must_use]
    pub fn new(store: WorkspaceStore, job_id: impl Into<String>) -> Self {
        Self {
            store,
            job_id: job_id.into(),
            spend: None,
            spend_job: None,
            taint: std::sync::Mutex::new("[]".to_string()),
        }
    }

    /// Stores the job's spend with every snapshot, in the same transaction, so a kill cannot
    /// give a job back money it already spent.
    #[must_use]
    pub fn with_spend(mut self, spend: SpendReader) -> Self {
        self.spend = Some(spend);
        self
    }

    /// Like [`with_spend`](Self::with_spend) for an agent of a job: its snapshots store the
    /// job's spend on the row of `job_id`.
    #[must_use]
    pub fn with_spend_for(mut self, job_id: impl Into<String>, spend: SpendReader) -> Self {
        self.spend = Some(spend);
        self.spend_job = Some(job_id.into());
        self
    }

    fn checkpoint(&self, snapshot: &Snapshot<'_>) -> Result<JobCheckpoint, AgentLoopError> {
        Ok(JobCheckpoint {
            job_id: self.job_id.clone(),
            turn: i64::try_from(snapshot.turn).unwrap_or(i64::MAX),
            messages_json: serde_json::to_string(snapshot.messages)
                .map_err(|e| AgentLoopError::Store(format!("cannot save the conversation: {e}")))?,
            nonce: snapshot.nonce.to_string(),
            objective_idx: i64::try_from(snapshot.objective_idx).unwrap_or(i64::MAX),
            written_ms: now_ms(),
            taint_json: Some(
                self.taint
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .clone(),
            ),
            spent_job_id: self.spend_job.clone(),
            spent: self.spend.as_ref().map(|read| {
                let spent = read();
                (
                    serde_json::to_string(&spent).unwrap_or_else(|_| "{}".into()),
                    i64::try_from(spent.active_ms).unwrap_or(i64::MAX),
                )
            }),
        })
    }

    fn row(
        &self,
        call: &ToolCall,
        effect: Effect,
        snapshot: &Snapshot<'_>,
        status: CallStatus,
        result: Option<&str>,
    ) -> JobCallRow {
        let now = now_ms();
        JobCallRow {
            job_id: self.job_id.clone(),
            call_id: call.id.clone(),
            turn: i64::try_from(snapshot.turn).unwrap_or(i64::MAX),
            name: call.name.clone(),
            args_hash: args_hash(&call.arguments),
            effect,
            status,
            result: result.map(str::to_string),
            started_ms: now,
            finished_ms: (status != CallStatus::Started).then_some(now),
        }
    }

    /// The state to resume job `job_id` from; `None` when it never wrote a checkpoint.
    pub fn resume_state(
        store: &WorkspaceStore,
        job_id: &str,
    ) -> Result<Option<ResumeState>, AgentLoopError> {
        let fail = |what: &str, e: &dyn std::fmt::Display| {
            AgentLoopError::Store(format!("cannot read the job's {what}: {e}"))
        };
        let Some(cp) = store
            .load_job_checkpoint(job_id)
            .map_err(|e| fail("checkpoint", &e))?
        else {
            return Ok(None);
        };
        let messages: Vec<AgentMessage> =
            serde_json::from_str(&cp.messages_json).map_err(|e| fail("checkpoint", &e))?;
        let mut settled = BTreeSet::new();
        let mut interrupted = BTreeMap::new();
        for row in store
            .job_calls(job_id)
            .map_err(|e| fail("call ledger", &e))?
        {
            match row.status {
                CallStatus::Done | CallStatus::Rejected => {
                    settled.insert(row.call_id);
                }
                CallStatus::Started => {
                    interrupted.insert(row.call_id, row.effect);
                }
                CallStatus::Deferred => {}
            }
        }
        Ok(Some(ResumeState {
            messages,
            turn: usize::try_from(cp.turn).unwrap_or(0),
            nonce: cp.nonce,
            objective_idx: usize::try_from(cp.objective_idx).unwrap_or(0),
            settled,
            interrupted,
            taint: cp
                .taint_json
                .as_deref()
                .map(serde_json::from_str)
                .transpose()
                .map_err(|e| fail("taint", &e))?
                .unwrap_or_default(),
        }))
    }
}

impl StoreLedger {
    /// The hits that tainted the run `job_id` when it was last saved; `None` when it saved
    /// nothing. Reads the taint alone, not the conversation.
    ///
    /// # Errors
    /// The store cannot be read or the saved taint cannot be parsed.
    pub fn saved_taint(
        store: &WorkspaceStore,
        job_id: &str,
    ) -> Result<Option<Vec<TaintHit>>, AgentLoopError> {
        let fail = |what: &str, e: &dyn std::fmt::Display| {
            AgentLoopError::Store(format!("cannot read the saved {what}: {e}"))
        };
        let Some(cp) = store
            .load_job_checkpoint(job_id)
            .map_err(|e| fail("checkpoint", &e))?
        else {
            return Ok(None);
        };
        cp.taint_json
            .as_deref()
            .map(serde_json::from_str)
            .transpose()
            .map_err(|e| fail("taint", &e))
            .map(|t| Some(t.unwrap_or_default()))
    }
}

impl CallLedger for StoreLedger {
    fn set_taint(&self, hits: &[TaintHit]) {
        if let Ok(json) = serde_json::to_string(hits) {
            *self
                .taint
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = json;
        }
    }

    fn status(&self, call_id: &str) -> Result<Option<CallStatus>, AgentLoopError> {
        let rows = self
            .store
            .job_calls(&self.job_id)
            .map_err(|e| AgentLoopError::Store(format!("cannot read the call ledger: {e}")))?;
        Ok(rows
            .into_iter()
            .find(|r| r.call_id == call_id)
            .map(|r| r.status))
    }

    fn checkpoint(&self, snapshot: &Snapshot<'_>) -> Result<(), AgentLoopError> {
        self.store
            .save_job_checkpoint(&self.checkpoint(snapshot)?)
            .map_err(|e| AgentLoopError::Store(format!("cannot save the conversation: {e}")))
    }

    fn begin(
        &self,
        call: &ToolCall,
        effect: Effect,
        snapshot: &Snapshot<'_>,
    ) -> Result<(), AgentLoopError> {
        let row = self.row(call, effect, snapshot, CallStatus::Started, None);
        self.store
            .begin_job_call(&row, &self.checkpoint(snapshot)?)
            .map_err(|e| AgentLoopError::Store(format!("cannot record the call: {e}")))
    }

    fn finish(
        &self,
        call: &ToolCall,
        effect: Effect,
        outcome: CallOutcome<'_>,
        snapshot: &Snapshot<'_>,
    ) -> Result<(), AgentLoopError> {
        let (status, text) = match outcome {
            CallOutcome::Done(t) => (CallStatus::Done, t),
            CallOutcome::Rejected(t) => (CallStatus::Rejected, t),
            CallOutcome::Deferred(t) => (CallStatus::Deferred, t),
        };
        let row = self.row(call, effect, snapshot, status, Some(text));
        self.store
            .finish_job_call(&row, &self.checkpoint(snapshot)?)
            .map_err(|e| AgentLoopError::Store(format!("cannot record the call result: {e}")))
    }
}

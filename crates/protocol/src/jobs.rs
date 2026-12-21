//! Wire types for agent jobs, watches and the approval inbox.

use serde::{Deserialize, Serialize};

/// Money, token and active-time limits of a job. `None` is unlimited.
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct LimitsWire {
    #[serde(default)]
    pub max_usd: Option<f64>,
    #[serde(default)]
    pub max_tokens: Option<u64>,
    /// Active wall-clock seconds; time spent waiting for an operator does not count.
    #[serde(default)]
    pub max_active_secs: Option<u64>,
}

/// What a job has used so far.
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct SpentWire {
    #[serde(default)]
    pub usd: f64,
    #[serde(default)]
    pub tokens: u64,
    #[serde(default)]
    pub active_ms: u64,
}

/// USD per million tokens, replacing the built-in price table for one job.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct PriceWire {
    pub input_per_million: f64,
    pub output_per_million: f64,
}

/// A job as its submitter describes it.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct JobSpecWire {
    /// Workspace data directory the job works in (its findings, traffic and ledger land there).
    pub workspace_dir: String,
    pub objective: String,
    /// Keep working until the model calls `finish_goal`.
    #[serde(default)]
    pub goal: Option<String>,
    /// `act`, `ask`, `plan` or `mentor`.
    #[serde(default = "default_mode")]
    pub mode: String,
    /// Saved provider to use; the default provider when absent.
    #[serde(default)]
    pub provider_id: Option<String>,
    #[serde(default)]
    pub limits: LimitsWire,
    #[serde(default)]
    pub price: Option<PriceWire>,
    #[serde(default)]
    pub priority: i32,
    /// Seconds an unanswered approval request waits (default 1800, 0 = never expires).
    #[serde(default)]
    pub approval_ttl_secs: Option<u64>,
    /// `ask_targets` (default), `ask_all` or `auto`.
    #[serde(default)]
    pub approval_mode: Option<String>,
    /// A worker job shares its parent's budget and stops at 90% of it.
    #[serde(default)]
    pub parent_id: Option<String>,
    #[serde(default)]
    pub max_turns: Option<u32>,
    /// Set by the daemon on a job a watch submitted; ignored from a client.
    #[serde(default)]
    pub watch_id: Option<String>,
    /// Run a coordinator that splits the work among specialists instead of one loop (`act`
    /// mode only). The whole tree shares the job's budget and approval inbox, and a resume
    /// continues it where it stopped.
    #[serde(default)]
    pub swarm: bool,
}

fn default_mode() -> String {
    "act".to_string()
}

/// A job as the daemon reports it.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct JobInfo {
    pub id: String,
    pub workspace_dir: String,
    pub parent_id: Option<String>,
    pub objective: String,
    /// `queued`, `running`, `waiting_approval`, `paused`, `done`, `failed` or `cancelled`.
    pub state: String,
    pub pause_reason: Option<String>,
    pub stop_reason: Option<String>,
    pub priority: i64,
    pub attempt: i64,
    pub created_ms: i64,
    pub started_ms: Option<i64>,
    pub finished_ms: Option<i64>,
    pub limits: LimitsWire,
    pub spent: SpentWire,
    pub pending_approvals: usize,
    /// Highest event sequence number logged for the job.
    pub last_seq: u64,
}

/// How often a watch fires.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ScheduleWire {
    Interval {
        secs: u64,
        #[serde(default)]
        jitter_secs: u64,
    },
    /// Five fields: minute hour day-of-month month day-of-week (UTC).
    Cron { expr: String },
}

/// What a watch compares a run's result against.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum BaselineWire {
    /// The previous run.
    #[default]
    Rolling,
    /// A named baseline that is never overwritten.
    Pinned { label: String },
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct WatchSpecWire {
    pub job: JobSpecWire,
    pub schedule: ScheduleWire,
    #[serde(default)]
    pub baseline: BaselineWire,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct WatchInfo {
    pub id: String,
    pub spec: WatchSpecWire,
    pub enabled: bool,
    pub next_run_ms: i64,
    pub last_run_ms: Option<i64>,
    pub active_job_id: Option<String>,
}

/// A tool call waiting for an operator.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ApprovalInfo {
    pub id: String,
    pub workspace_dir: String,
    pub job_id: String,
    pub call_id: String,
    pub tool: String,
    /// What would run, with credential fields redacted and invisible characters escaped.
    pub summary: String,
    pub reason: String,
    /// `local`, `idempotent` or `mutating`.
    pub effect: String,
    /// The summary shows less than what would run; the request can only be rejected.
    pub truncated: bool,
    /// `pending`, `approved`, `rejected`, `expired` or `cancelled`.
    pub state: String,
    pub created_ms: i64,
    pub expires_ms: Option<i64>,
    pub decided_ms: Option<i64>,
    pub decided_by: Option<String>,
    pub message: Option<String>,
    pub notified_ms: Option<i64>,
}

/// How an operator answers a request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum DecisionWire {
    Approve,
    Reject {
        #[serde(default)]
        message: Option<String>,
    },
}

/// Marks a response frame as part of a job's event stream.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamMeta {
    pub job_id: String,
    /// Sequence number of the logged event; `0` for frames that are not logged (heartbeats).
    pub seq: u64,
}

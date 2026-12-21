//! Agent jobs in the daemon: a queue in each workspace's database, a dispatcher that runs them
//! with no window open, schedules that submit them again, and the approval inbox that lets a
//! job go on while one of its calls waits for an operator.

mod approver;
mod attach;
mod provider;
mod queue;
mod runner;
pub mod schedule;
pub mod service;
mod swarm_job;
mod watch;

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use agent::{BudgetLimits, Decision, JobBudget, LlmBackend, Spent};
use domain::{ApprovalError, ApprovalRow, ApprovalState, JobRow, JobState, StoreError, WatchRow};
use protocol::{
    ApprovalInfo, DecisionWire, HostEvent, JobInfo, JobSpecWire, LimitsWire, SpentWire, WatchInfo,
    WatchSpecWire,
};
use tokio::sync::{Notify, broadcast};

pub use attach::{JobStream, LiveFrame, StreamItem};
pub use provider::{provider_entries, provider_pool};

use crate::runtime::{WorkspaceRuntime, scope_hash};

/// How long a decided approval stays in the inbox before it is deleted.
pub(crate) const APPROVAL_RETENTION: Duration = Duration::from_secs(90 * 24 * 3600);
/// Longest objective shown in a job listing.
const MAX_LISTED_OBJECTIVE_CHARS: usize = 300;
/// Capacity of each job's live channel; a slower reader is told it lagged.
pub const LIVE_CHANNEL_CAPACITY: usize = 256;

#[derive(Debug, thiserror::Error)]
pub enum JobError {
    #[error("{0}")]
    Invalid(String),
    #[error("no such {0}")]
    NotFound(String),
    #[error("{0}")]
    State(String),
    #[error(
        "the scope or engagement changed since this job was submitted; resume with the change accepted to continue"
    )]
    ScopeChanged,
    #[error("storage error: {0}")]
    Store(String),
}

impl From<StoreError> for JobError {
    fn from(e: StoreError) -> Self {
        Self::Store(e.to_string())
    }
}

impl From<ApprovalError> for JobError {
    fn from(e: ApprovalError) -> Self {
        match e {
            ApprovalError::Refused(refusal) => Self::State(refusal.to_string()),
            ApprovalError::Store(e) => Self::Store(e.to_string()),
        }
    }
}

/// Builds the model a job talks to. The daemon uses the providers saved in Settings; tests use
/// a scripted one.
pub trait BackendFactory: Send + Sync {
    /// # Errors
    /// The provider is not configured.
    fn backend(
        &self,
        runtime: &WorkspaceRuntime,
        spec: &JobSpecWire,
    ) -> Result<Arc<dyn LlmBackend>, String>;
}

/// Reads the providers saved in Settings > Agents.
#[derive(Debug, Clone)]
pub struct SettingsBackends {
    pub config_dir: PathBuf,
}

impl BackendFactory for SettingsBackends {
    fn backend(
        &self,
        runtime: &WorkspaceRuntime,
        spec: &JobSpecWire,
    ) -> Result<Arc<dyn LlmBackend>, String> {
        let pool = provider_pool(
            &self.config_dir,
            spec.provider_id.as_deref(),
            runtime.breakers.clone(),
        )?;
        Ok(Arc::new(pool))
    }
}

#[derive(Debug, Clone)]
pub struct ManagerConfig {
    /// Where the index of known workspaces is kept.
    pub index_path: PathBuf,
    /// Names this process on the leases it holds.
    pub owner: String,
    /// Jobs running at once across all workspaces.
    pub max_concurrent: usize,
    /// Jobs running at once in one workspace.
    pub per_workspace: usize,
    /// A running job renews its lease every third of this; a job whose lease ran out is
    /// queued again.
    pub lease: Duration,
}

impl ManagerConfig {
    #[must_use]
    pub fn new(index_path: PathBuf) -> Self {
        Self {
            index_path,
            owner: format!(
                "daemon-{}-{:08x}",
                std::process::id(),
                rand::random::<u32>()
            ),
            max_concurrent: 2,
            per_workspace: 1,
            lease: Duration::from_secs(30),
        }
    }
}

/// What an operator asked of a running job.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Intent {
    None,
    Pause,
    Cancel,
    /// The daemon is stopping: checkpoint and queue the job again.
    Requeue,
}

/// A job running in this process.
pub(crate) struct RunningJob {
    pub workspace: PathBuf,
    pub cancel: Arc<AtomicBool>,
    /// The lease was lost to another runner; the job's state is no longer ours to write.
    pub lease_lost: Arc<AtomicBool>,
    pub intent: Mutex<Intent>,
    pub budget: Arc<JobBudget>,
}

pub struct JobManager {
    pub(crate) cfg: ManagerConfig,
    factory: Arc<dyn BackendFactory>,
    runtimes: Mutex<BTreeMap<PathBuf, Arc<WorkspaceRuntime>>>,
    pub(crate) running: Mutex<HashMap<String, Arc<RunningJob>>>,
    channels: Mutex<HashMap<String, broadcast::Sender<LiveFrame>>>,
    push: broadcast::Sender<HostEvent>,
    pub(crate) wake: Notify,
}

impl std::fmt::Debug for JobManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JobManager")
            .field("owner", &self.cfg.owner)
            .finish_non_exhaustive()
    }
}

pub(crate) fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

#[must_use]
pub fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

pub(crate) fn limits_from_wire(w: LimitsWire) -> BudgetLimits {
    BudgetLimits {
        max_usd: w.max_usd,
        max_tokens: w.max_tokens,
        max_active_secs: w.max_active_secs,
    }
}

pub(crate) fn limits_to_wire(l: BudgetLimits) -> LimitsWire {
    LimitsWire {
        max_usd: l.max_usd,
        max_tokens: l.max_tokens,
        max_active_secs: l.max_active_secs,
    }
}

pub(crate) fn spent_to_wire(s: Spent) -> SpentWire {
    SpentWire {
        usd: s.usd,
        tokens: s.tokens,
        active_ms: s.active_ms,
    }
}

pub(crate) fn parse_spec(row: &JobRow) -> Result<JobSpecWire, JobError> {
    serde_json::from_str(&row.kind_json)
        .map_err(|e| JobError::Store(format!("job {} has an unreadable spec: {e}", row.id)))
}

pub(crate) fn parse_limits(row: &JobRow) -> BudgetLimits {
    serde_json::from_str(&row.limits_json).unwrap_or_default()
}

fn new_id(prefix: &str) -> String {
    format!("{prefix}-{}", hex::encode(rand::random::<[u8; 8]>()))
}

pub(crate) fn approval_info(workspace: &Path, row: &ApprovalRow) -> ApprovalInfo {
    ApprovalInfo {
        id: row.id.clone(),
        workspace_dir: workspace.to_string_lossy().into_owned(),
        job_id: row.job_id.clone(),
        call_id: row.call_id.clone(),
        tool: row.tool.clone(),
        summary: row.summary.clone(),
        reason: row.reason.clone(),
        effect: row.effect.clone(),
        truncated: row.truncated,
        state: row.state.as_str().to_string(),
        created_ms: row.created_ms,
        expires_ms: row.expires_ms,
        decided_ms: row.decided_ms,
        decided_by: row.decided_by.clone(),
        message: row.message.clone(),
        notified_ms: row.notified_ms,
    }
}

impl JobManager {
    #[must_use]
    pub fn new(cfg: ManagerConfig, factory: Arc<dyn BackendFactory>) -> Arc<Self> {
        let (push, _) = broadcast::channel(LIVE_CHANNEL_CAPACITY);
        Arc::new(Self {
            cfg,
            factory,
            runtimes: Mutex::new(BTreeMap::new()),
            running: Mutex::new(HashMap::new()),
            channels: Mutex::new(HashMap::new()),
            push,
            wake: Notify::new(),
        })
    }

    /// Events for connections that subscribed: approvals asked and answered, jobs changed.
    #[must_use]
    pub fn subscribe(&self) -> broadcast::Receiver<HostEvent> {
        self.push.subscribe()
    }

    pub(crate) fn publish(&self, event: HostEvent) {
        let _ = self.push.send(event);
    }

    // ---- workspaces -----------------------------------------------------------------------

    fn read_index(&self) -> Vec<PathBuf> {
        std::fs::read_to_string(&self.cfg.index_path)
            .ok()
            .and_then(|raw| serde_json::from_str::<Vec<PathBuf>>(&raw).ok())
            .unwrap_or_default()
    }

    fn write_index(&self, dirs: &[PathBuf]) -> Result<(), JobError> {
        let raw = serde_json::to_string(dirs).map_err(|e| JobError::Store(e.to_string()))?;
        if let Some(parent) = self.cfg.index_path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| JobError::Store(e.to_string()))?;
        }
        let tmp = self.cfg.index_path.with_extension("tmp");
        std::fs::write(&tmp, raw)
            .and_then(|()| std::fs::rename(&tmp, &self.cfg.index_path))
            .map_err(|e| JobError::Store(format!("cannot save the workspace index: {e}")))
    }

    /// Open every workspace a job was ever submitted in, so their queues are served again after
    /// a restart. Workspaces that no longer open are skipped and named in the result.
    pub fn restore_workspaces(self: &Arc<Self>) -> Vec<String> {
        let mut skipped = Vec::new();
        for dir in self.read_index() {
            if let Err(e) = self.runtime(&dir) {
                skipped.push(format!("{}: {e}", dir.display()));
            }
        }
        skipped
    }

    /// The runtime of workspace `dir`, opened on first use.
    ///
    /// # Errors
    /// The folder is not a workspace.
    pub fn runtime(self: &Arc<Self>, dir: &Path) -> Result<Arc<WorkspaceRuntime>, JobError> {
        let dir = dir
            .canonicalize()
            .map_err(|e| JobError::Invalid(format!("cannot open '{}': {e}", dir.display())))?;
        if let Some(rt) = lock(&self.runtimes).get(&dir) {
            return Ok(Arc::clone(rt));
        }
        let rt = WorkspaceRuntime::open(&dir).map_err(JobError::Invalid)?;
        let known: Vec<PathBuf> = {
            let mut map = lock(&self.runtimes);
            if let Some(existing) = map.get(&dir) {
                return Ok(Arc::clone(existing));
            }
            map.insert(dir.clone(), Arc::clone(&rt));
            map.keys().cloned().collect()
        };
        self.write_index(&known)?;
        self.forward_approvals(&rt);
        Ok(rt)
    }

    pub(crate) fn runtimes(&self) -> Vec<Arc<WorkspaceRuntime>> {
        lock(&self.runtimes).values().cloned().collect()
    }

    fn select_runtimes(
        self: &Arc<Self>,
        workspace_dir: Option<&str>,
    ) -> Result<Vec<Arc<WorkspaceRuntime>>, JobError> {
        match workspace_dir {
            Some(dir) => Ok(vec![self.runtime(Path::new(dir))?]),
            None => Ok(self.runtimes()),
        }
    }

    /// The workspace that holds job `job_id`.
    pub(crate) fn runtime_of_job(
        &self,
        job_id: &str,
    ) -> Result<(Arc<WorkspaceRuntime>, JobRow), JobError> {
        for rt in self.runtimes() {
            if let Some(row) = rt.store.get_job(job_id)? {
                return Ok((rt, row));
            }
        }
        Err(JobError::NotFound(format!("job '{job_id}'")))
    }

    fn forward_approvals(self: &Arc<Self>, rt: &Arc<WorkspaceRuntime>) {
        let mut rx = rt.bus.subscribe();
        let weak = Arc::downgrade(self);
        let rt = Arc::clone(rt);
        tokio::spawn(async move {
            loop {
                let event = match rx.recv().await {
                    Ok(event) => event,
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(broadcast::error::RecvError::Closed) => return,
                };
                let requested = match event.kind {
                    domain::EventKind::ApprovalRequested => true,
                    domain::EventKind::ApprovalResolved => false,
                    _ => continue,
                };
                let Some(manager) = weak.upgrade() else {
                    return;
                };
                let Some(id) = event.payload["approval_id"].as_str() else {
                    continue;
                };
                let Ok(Some(row)) = rt.store.get_approval(id) else {
                    continue;
                };
                let approval = Box::new(approval_info(&rt.dir, &row));
                manager.publish(if requested {
                    HostEvent::ApprovalRequested { approval }
                } else {
                    HostEvent::ApprovalResolved { approval }
                });
                if let Ok((_, job)) = manager.runtime_of_job(&row.job_id) {
                    manager.publish_job(&rt, &job);
                }
            }
        });
    }

    // ---- reading --------------------------------------------------------------------------

    pub(crate) fn info(&self, rt: &WorkspaceRuntime, row: &JobRow) -> JobInfo {
        let objective = parse_spec(row).map(|s| s.objective).unwrap_or_default();
        let spent: Spent = serde_json::from_str(&row.spent_json).unwrap_or_default();
        let last_seq = rt
            .store
            .last_job_event_seq(&row.id)
            .ok()
            .flatten()
            .and_then(|s| u64::try_from(s).ok())
            .unwrap_or(0);
        JobInfo {
            id: row.id.clone(),
            workspace_dir: rt.dir.to_string_lossy().into_owned(),
            parent_id: row.parent_id.clone(),
            objective: objective.chars().take(MAX_LISTED_OBJECTIVE_CHARS).collect(),
            state: row.state.as_str().to_string(),
            pause_reason: row.pause_reason.clone(),
            stop_reason: row.stop_reason.clone(),
            priority: row.priority,
            attempt: row.attempt,
            created_ms: row.created_ms,
            started_ms: row.started_ms,
            finished_ms: row.finished_ms,
            limits: limits_to_wire(parse_limits(row)),
            spent: spent_to_wire(Spent {
                active_ms: u64::try_from(row.active_ms)
                    .unwrap_or(0)
                    .max(spent.active_ms),
                ..spent
            }),
            pending_approvals: rt.store.count_pending_approvals(&row.id).unwrap_or(0),
            last_seq,
        }
    }

    pub(crate) fn publish_job(&self, rt: &WorkspaceRuntime, row: &JobRow) {
        let fresh = rt
            .store
            .get_job(&row.id)
            .ok()
            .flatten()
            .unwrap_or_else(|| row.clone());
        self.publish(HostEvent::JobUpdated {
            job: Box::new(self.info(rt, &fresh)),
        });
    }

    /// # Errors
    /// No job has this id.
    pub fn get_job(self: &Arc<Self>, job_id: &str) -> Result<JobInfo, JobError> {
        let (rt, row) = self.runtime_of_job(job_id)?;
        Ok(self.info(&rt, &row))
    }

    /// Jobs of one workspace or all of them, newest first.
    ///
    /// # Errors
    /// The workspace cannot be opened.
    pub fn list_jobs(
        self: &Arc<Self>,
        workspace_dir: Option<&str>,
        states: &[String],
        limit: usize,
    ) -> Result<Vec<JobInfo>, JobError> {
        let states: Vec<JobState> = states
            .iter()
            .map(|s| {
                JobState::parse(s).ok_or_else(|| JobError::Invalid(format!("unknown state '{s}'")))
            })
            .collect::<Result<_, _>>()?;
        let mut out = Vec::new();
        for rt in self.select_runtimes(workspace_dir)? {
            for row in rt.store.list_jobs(&states, limit)? {
                out.push(self.info(&rt, &row));
            }
        }
        out.sort_by_key(|j| std::cmp::Reverse(j.created_ms));
        out.truncate(limit);
        Ok(out)
    }

    // ---- live channels --------------------------------------------------------------------

    pub(crate) fn channel(&self, job_id: &str) -> broadcast::Sender<LiveFrame> {
        lock(&self.channels)
            .entry(job_id.to_string())
            .or_insert_with(|| broadcast::channel(LIVE_CHANNEL_CAPACITY).0)
            .clone()
    }

    pub(crate) fn close_channel(&self, job_id: &str, reason: &'static str) {
        if let Some(tx) = lock(&self.channels).remove(job_id) {
            let _ = tx.send(LiveFrame::End(reason));
        }
    }

    /// Log an event of `job_id` and send it to whoever is attached.
    pub(crate) fn log_event(
        &self,
        rt: &WorkspaceRuntime,
        job_id: &str,
        kind: &str,
        payload: &serde_json::Value,
    ) {
        let ts = now_ms();
        let Ok(seq) = rt
            .store
            .append_job_event(job_id, ts, kind, &payload.to_string())
        else {
            return;
        };
        let _ = self
            .channel(job_id)
            .send(LiveFrame::Event(domain::JobEventRow {
                job_id: job_id.to_string(),
                seq,
                ts_ms: ts,
                kind: kind.to_string(),
                payload_json: payload.to_string(),
            }));
    }

    /// Follow job `job_id` from after `since_seq` (everything when `None`). Detaching is just
    /// dropping the stream; the job does not notice.
    ///
    /// # Errors
    /// No job has this id.
    pub fn attach(
        self: &Arc<Self>,
        job_id: &str,
        since_seq: Option<u64>,
    ) -> Result<JobStream, JobError> {
        let (rt, _) = self.runtime_of_job(job_id)?;
        // Subscribe first so nothing logged while the backlog is read is lost.
        let rx = self.channel(job_id).subscribe();
        let row = rt
            .store
            .get_job(job_id)?
            .ok_or_else(|| JobError::NotFound(format!("job '{job_id}'")))?;
        let end = match row.state {
            JobState::Done | JobState::Failed | JobState::Cancelled => Some("finished"),
            JobState::Paused => Some("paused"),
            _ => None,
        };
        if end.is_some() && !lock(&self.running).contains_key(job_id) {
            lock(&self.channels).remove(job_id);
        }
        Ok(JobStream::new(
            job_id.to_string(),
            rt.store.clone(),
            i64::try_from(since_seq.unwrap_or(0)).unwrap_or(i64::MAX),
            rx,
            end,
        ))
    }

    // ---- submitting and steering ----------------------------------------------------------

    /// Queue a job.
    ///
    /// # Errors
    /// The spec is invalid, the workspace cannot be opened, or an `act` job has no active
    /// engagement.
    pub fn submit(self: &Arc<Self>, spec: JobSpecWire) -> Result<JobInfo, JobError> {
        let (rt, row) = self.insert_job(spec, None)?;
        self.wake.notify_one();
        Ok(self.info(&rt, &row))
    }

    pub(crate) fn insert_job(
        self: &Arc<Self>,
        spec: JobSpecWire,
        watch_id: Option<&str>,
    ) -> Result<(Arc<WorkspaceRuntime>, JobRow), JobError> {
        if spec.objective.trim().is_empty() {
            return Err(JobError::Invalid("a job needs an objective".into()));
        }
        if !matches!(spec.mode.as_str(), "act" | "ask" | "plan" | "mentor") {
            return Err(JobError::Invalid(format!("unknown mode '{}'", spec.mode)));
        }
        if let Some(mode) = &spec.approval_mode
            && !matches!(mode.as_str(), "ask_targets" | "ask_all" | "auto")
        {
            return Err(JobError::Invalid(format!("unknown approval mode '{mode}'")));
        }
        let rt = self.runtime(Path::new(&spec.workspace_dir))?;
        let engagement = rt.engagement();
        if spec.mode == "act" {
            match &engagement {
                None => {
                    return Err(JobError::Invalid(
                        "the workspace has no engagement record; an agent that acts needs one"
                            .into(),
                    ));
                }
                Some(e) => e.check_active(now_ms()).map_err(|e| {
                    JobError::Invalid(format!("the engagement is not active ({e})"))
                })?,
            }
        }
        if let Some(parent) = &spec.parent_id
            && rt.store.get_job(parent)?.is_none()
        {
            return Err(JobError::NotFound(format!("parent job '{parent}'")));
        }
        let mut spec = spec;
        spec.workspace_dir = rt.dir.to_string_lossy().into_owned();
        spec.watch_id = watch_id.map(str::to_string);
        let kind_json = serde_json::to_string(&spec).map_err(|e| JobError::Store(e.to_string()))?;
        let limits = limits_from_wire(spec.limits);
        let limits_json =
            serde_json::to_string(&limits).map_err(|e| JobError::Store(e.to_string()))?;
        let objective = format!(
            "{}\n{}",
            spec.objective,
            spec.goal.as_deref().unwrap_or_default()
        );
        let now = now_ms();
        let mut row = JobRow::queued(
            new_id("job"),
            kind_json,
            limits_json,
            scope_hash(&rt.scope(), engagement.as_deref()),
            blake3::hash(objective.as_bytes()).to_hex().to_string(),
            i64::from(spec.priority),
            now,
        );
        row.parent_id.clone_from(&spec.parent_id);
        rt.store.insert_job(&row)?;
        self.log_event(
            &rt,
            &row.id,
            "submitted",
            &serde_json::json!({ "objective": spec.objective, "mode": spec.mode }),
        );
        self.publish_job(&rt, &row);
        Ok((rt, row))
    }

    fn running_job(&self, id: &str) -> Option<Arc<RunningJob>> {
        lock(&self.running).get(id).cloned()
    }

    /// Cancel a job for good. A running job stops at its next safe point.
    ///
    /// # Errors
    /// No such job, or it already ended.
    pub fn cancel(self: &Arc<Self>, job_id: &str) -> Result<JobInfo, JobError> {
        let (rt, row) = self.runtime_of_job(job_id)?;
        if row.state.is_terminal() {
            return Err(JobError::State(format!(
                "job is already {}",
                row.state.as_str()
            )));
        }
        if let Some(run) = self.running_job(job_id) {
            *lock(&run.intent) = Intent::Cancel;
            run.cancel.store(true, std::sync::atomic::Ordering::SeqCst);
            return Ok(self.info(&rt, &row));
        }
        self.settle(&rt, job_id, JobState::Cancelled, None, Some("cancelled"));
        let fresh = rt.store.get_job(job_id)?.unwrap_or(row);
        Ok(self.info(&rt, &fresh))
    }

    /// Stop a job at its next safe point and keep its checkpoint.
    ///
    /// # Errors
    /// No such job, or it is not queued or running.
    pub fn pause(self: &Arc<Self>, job_id: &str) -> Result<JobInfo, JobError> {
        let (rt, row) = self.runtime_of_job(job_id)?;
        if let Some(run) = self.running_job(job_id) {
            *lock(&run.intent) = Intent::Pause;
            run.cancel.store(true, std::sync::atomic::Ordering::SeqCst);
            return Ok(self.info(&rt, &row));
        }
        if !matches!(row.state, JobState::Queued) {
            return Err(JobError::State(format!(
                "a {} job cannot be paused",
                row.state.as_str()
            )));
        }
        self.settle(&rt, job_id, JobState::Paused, Some("operator"), None);
        let fresh = rt.store.get_job(job_id)?.unwrap_or(row);
        Ok(self.info(&rt, &fresh))
    }

    /// Queue a paused job again, with more room when `raise` sets limits. A job whose scope or
    /// engagement changed since it was submitted only resumes when the operator accepts that.
    ///
    /// # Errors
    /// No such job, it is not paused, or the scope changed and was not accepted.
    pub fn resume(
        self: &Arc<Self>,
        job_id: &str,
        raise: Option<LimitsWire>,
        accept_scope_change: bool,
    ) -> Result<JobInfo, JobError> {
        let (rt, row) = self.runtime_of_job(job_id)?;
        if row.state != JobState::Paused {
            return Err(JobError::State(format!(
                "only a paused job can resume; this one is {}",
                row.state.as_str()
            )));
        }
        let now_hash = scope_hash(&rt.scope(), rt.engagement().as_deref());
        if now_hash != row.scope_hash {
            if !accept_scope_change {
                return Err(JobError::ScopeChanged);
            }
            rt.store.rebind_job_scope(job_id, &now_hash)?;
        }
        let limits = raise.map_or_else(
            || parse_limits(&row),
            |r| parse_limits(&row).raised_by(limits_from_wire(r)),
        );
        let limits_json =
            serde_json::to_string(&limits).map_err(|e| JobError::Store(e.to_string()))?;
        if !rt.store.requeue_job(job_id, &limits_json, now_ms())? {
            return Err(JobError::State("the job is no longer paused".into()));
        }
        self.log_event(
            &rt,
            job_id,
            "resumed",
            &serde_json::json!({ "limits": limits_to_wire(limits), "scope_change_accepted": accept_scope_change }),
        );
        let fresh = rt.store.get_job(job_id)?.unwrap_or(row);
        self.publish_job(&rt, &fresh);
        self.wake.notify_one();
        Ok(self.info(&rt, &fresh))
    }

    /// End a job that no runner holds: set its state, drop its approvals, tell the watchers.
    pub(crate) fn settle(
        &self,
        rt: &WorkspaceRuntime,
        job_id: &str,
        state: JobState,
        pause_reason: Option<&str>,
        stop_reason: Option<&str>,
    ) {
        let _ = rt
            .store
            .set_job_state(job_id, state, pause_reason, stop_reason, now_ms());
        if state.is_terminal() {
            let _ = rt.inbox.cancel_job(job_id, state.as_str());
        }
        self.log_event(
            rt,
            job_id,
            "state",
            &serde_json::json!({ "state": state.as_str(), "reason": pause_reason.or(stop_reason) }),
        );
        if let Ok(Some(row)) = rt.store.get_job(job_id) {
            self.publish_job(rt, &row);
        }
        self.close_channel(
            job_id,
            if state == JobState::Paused {
                "paused"
            } else {
                "finished"
            },
        );
    }

    // ---- approvals ------------------------------------------------------------------------

    /// # Errors
    /// The state is unknown or a workspace cannot be opened.
    pub fn list_approvals(
        self: &Arc<Self>,
        workspace_dir: Option<&str>,
        state: Option<&str>,
        job_id: Option<&str>,
    ) -> Result<Vec<ApprovalInfo>, JobError> {
        let state = state
            .map(|s| {
                ApprovalState::parse(s)
                    .ok_or_else(|| JobError::Invalid(format!("unknown approval state '{s}'")))
            })
            .transpose()?;
        let mut out = Vec::new();
        for rt in self.select_runtimes(workspace_dir)? {
            for row in rt.inbox.list(state, job_id)? {
                out.push(approval_info(&rt.dir, &row));
            }
        }
        out.sort_by_key(|a| a.created_ms);
        Ok(out)
    }

    fn runtime_of_approval(
        &self,
        id: &str,
    ) -> Result<(Arc<WorkspaceRuntime>, ApprovalRow), JobError> {
        for rt in self.runtimes() {
            if let Some(row) = rt.store.get_approval(id)? {
                return Ok((rt, row));
            }
        }
        Err(JobError::NotFound(format!("approval '{id}'")))
    }

    /// Answer a request. An approval runs the call; a late one (the request expired) is refused.
    ///
    /// # Errors
    /// No such request, it was already answered or expired, or its call was cut off for display.
    pub fn resolve_approval(
        self: &Arc<Self>,
        approval_id: &str,
        decision: &DecisionWire,
        by: &str,
    ) -> Result<ApprovalInfo, JobError> {
        let (rt, _) = self.runtime_of_approval(approval_id)?;
        let decision = match decision {
            DecisionWire::Approve => Decision::Approve,
            DecisionWire::Reject { message } => Decision::Reject {
                message: message.clone(),
            },
        };
        let row = rt.inbox.resolve(approval_id, &decision, by, now_ms())?;
        Ok(approval_info(&rt.dir, &row))
    }

    /// Record that the operator was told about a request.
    ///
    /// # Errors
    /// No such request.
    pub fn ack_notified(self: &Arc<Self>, approval_id: &str) -> Result<(), JobError> {
        let (rt, _) = self.runtime_of_approval(approval_id)?;
        rt.store.mark_approval_notified(approval_id, now_ms())?;
        Ok(())
    }

    // ---- watches --------------------------------------------------------------------------

    /// Create or replace a watch.
    ///
    /// # Errors
    /// The schedule or job is invalid.
    pub fn create_watch(
        self: &Arc<Self>,
        id: Option<String>,
        spec: WatchSpecWire,
    ) -> Result<WatchInfo, JobError> {
        let schedule = schedule::Schedule::from_wire(&spec.schedule).map_err(JobError::Invalid)?;
        if spec.job.objective.trim().is_empty() {
            return Err(JobError::Invalid("a watch needs an objective".into()));
        }
        let rt = self.runtime(Path::new(&spec.job.workspace_dir))?;
        let mut spec = spec;
        spec.job.workspace_dir = rt.dir.to_string_lossy().into_owned();
        let id = id.unwrap_or_else(|| new_id("watch"));
        let existing = rt.store.list_watches()?.into_iter().find(|w| w.id == id);
        let now = now_ms();
        let row = WatchRow {
            id,
            spec_json: serde_json::to_string(&spec).map_err(|e| JobError::Store(e.to_string()))?,
            enabled: true,
            next_run_ms: schedule.next_after(now, &spec.job.objective),
            last_run_ms: existing.as_ref().and_then(|w| w.last_run_ms),
            active_job_id: existing.and_then(|w| w.active_job_id),
        };
        rt.store.upsert_watch(&row)?;
        watch_info(&row)
    }

    /// # Errors
    /// A workspace cannot be opened.
    pub fn list_watches(
        self: &Arc<Self>,
        workspace_dir: Option<&str>,
    ) -> Result<Vec<WatchInfo>, JobError> {
        let mut out = Vec::new();
        for rt in self.select_runtimes(workspace_dir)? {
            for row in rt.store.list_watches()? {
                out.push(watch_info(&row)?);
            }
        }
        Ok(out)
    }

    /// # Errors
    /// No such watch.
    pub fn delete_watch(self: &Arc<Self>, watch_id: &str) -> Result<(), JobError> {
        for rt in self.runtimes() {
            if rt.store.delete_watch(watch_id)? {
                return Ok(());
            }
        }
        Err(JobError::NotFound(format!("watch '{watch_id}'")))
    }

    pub(crate) fn backend_for(
        &self,
        rt: &WorkspaceRuntime,
        spec: &JobSpecWire,
    ) -> Result<Arc<dyn LlmBackend>, String> {
        self.factory.backend(rt, spec)
    }
}

pub(crate) fn watch_info(row: &WatchRow) -> Result<WatchInfo, JobError> {
    let spec: WatchSpecWire = serde_json::from_str(&row.spec_json)
        .map_err(|e| JobError::Store(format!("watch {} has an unreadable spec: {e}", row.id)))?;
    Ok(WatchInfo {
        id: row.id.clone(),
        spec,
        enabled: row.enabled,
        next_run_ms: row.next_run_ms,
        last_run_ms: row.last_run_ms,
        active_job_id: row.active_job_id.clone(),
    })
}

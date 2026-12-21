//! A coordinator that splits an engagement into tasks and hands each to a specialist.
//!
//! Every agent of the tree is one run of the autonomous loop, with its own conversation, tools,
//! playbooks, model and limits. They share the workspace store, the engagement and its effect
//! gate, the scope policy and one token and cost budget; they share no conversation. A
//! specialist starts from a task spec alone and ends with a report to its parent.
//!
//! Every agent writes its own call ledger and checkpoint, and the tree with each agent's task
//! and report is kept in the store, so [`SwarmRuntime::resume_root`] can continue a run after a
//! crash: finished agents are not run again, the rest continue from their saved conversation.

use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError, Weak};

use domain::blobs::BlobStore;
use domain::{AgentNodeRecord, EventBus, WorkspaceStore};
use plugins::{FilteredHost, ToolHost};
use policy::{
    EgressPacer, Engagement, NoiseProfile, ScopePolicy, frame_untrusted_output, generate_run_nonce,
};
use protect::AgentVaultBroker;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use thiserror::Error;
use tokio::sync::{Semaphore, watch};

use crate::autonomous::{
    AgentEventCallback, AgentLoopError, AgentMessage, AgentRunEvent, ApprovalRuleLookup,
    AutonomousConfig, AutonomousContext, AutonomousRunOptions, AutonomousRunSummary,
    ContextDocument, LlmBackend, RemoteMcpRegistry, RunMode, StopReason, TokenUsage, ToolApprover,
    ToolSchema, cancellation, run_autonomous_loop_with_options,
};
use crate::budget::{CallGate, Verdict};
use crate::inbox::ApprovalFeed;
use crate::knowledge::IntelClient;
use crate::ledger::{ResumeState, SpendReader, StoreLedger};
use crate::refute::RefuteOptions;
use crate::routing::ModelRole;
use crate::vault::CredentialVault;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Tools only a coordinator has.
pub const DELEGATE_TOOL: &str = "delegate";
pub const WAIT_AGENTS_TOOL: &str = "wait_agents";
pub const STEER_AGENT_TOOL: &str = "steer_agent";
pub const ABORT_AGENT_TOOL: &str = "abort_agent";
pub const COORDINATOR_TOOLS: [&str; 4] = [
    DELEGATE_TOOL,
    WAIT_AGENTS_TOOL,
    STEER_AGENT_TOOL,
    ABORT_AGENT_TOOL,
];

/// Agents one run may create in total.
pub const MAX_AGENTS: usize = 32;
/// Agents of a tree that work at the same time; the rest wait their turn.
pub const DEFAULT_MAX_CONCURRENT: usize = 4;
/// Playbooks matched to a specialist's task, besides its fixed ones.
const MATCHED_PLAYBOOKS: usize = 3;
/// Levels below the root a tree may reach.
pub const DEFAULT_MAX_DEPTH: usize = 2;
const MAX_STEER_BYTES: usize = 4_000;
const MAX_REPORT_BYTES: usize = 8_000;

/// Position of an agent in a run; the coordinator is [`AgentId::ROOT`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct AgentId(pub u32);

impl AgentId {
    pub const ROOT: Self = Self(0);
}

impl fmt::Display for AgentId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "a{}", self.0)
    }
}

impl FromStr for AgentId {
    type Err = SwarmError;

    fn from_str(s: &str) -> Result<Self, SwarmError> {
        s.trim()
            .strip_prefix('a')
            .and_then(|n| n.parse().ok())
            .map(Self)
            .ok_or_else(|| SwarmError::BadId(s.to_string()))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentStatus {
    Queued,
    Running,
    /// Blocked in `wait_agents`.
    Waiting,
    Done,
    Failed,
    Cancelled,
    BudgetStopped,
}

impl AgentStatus {
    /// The status a stored node row names.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        Some(match text {
            "queued" => Self::Queued,
            "running" => Self::Running,
            "waiting" => Self::Waiting,
            "done" => Self::Done,
            "failed" => Self::Failed,
            "cancelled" => Self::Cancelled,
            "budget_stopped" => Self::BudgetStopped,
            _ => return None,
        })
    }

    /// Whether a resumed run starts this agent again: it never ended, or it stopped only
    /// because the budget ran out.
    #[must_use]
    pub const fn resumes(self) -> bool {
        matches!(
            self,
            Self::Queued | Self::Running | Self::Waiting | Self::BudgetStopped
        )
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Running => "running",
            Self::Waiting => "waiting",
            Self::Done => "done",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
            Self::BudgetStopped => "budget_stopped",
        }
    }

    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Done | Self::Failed | Self::Cancelled | Self::BudgetStopped
        )
    }
}

/// What a specialist starts from: a compact task, not the coordinator's conversation.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskSpec {
    pub objective: String,
    #[serde(default)]
    pub scope_note: String,
    #[serde(default)]
    pub inputs: Value,
    #[serde(default)]
    pub expected_outputs: Vec<String>,
    /// Where in the workspace the specialist should look first, and what is already covered.
    #[serde(default)]
    pub workspace_refs: Vec<String>,
}

impl TaskSpec {
    /// The one user message of a specialist. The coordinator's free text and `inputs` may carry
    /// target data, so they are framed as untrusted.
    #[must_use]
    pub fn to_prompt(&self, delegated_by: AgentId) -> String {
        let nonce = generate_run_nonce();
        let mut out = format!(
            "Task from coordinator {delegated_by}.\nObjective: {}",
            self.objective.trim()
        );
        if !self.scope_note.trim().is_empty() {
            out.push_str(&format!(
                "\nScope note (data):\n{}",
                frame_untrusted_output(&nonce, "scope_note", self.scope_note.trim())
            ));
        }
        if !self.inputs.is_null() {
            out.push_str(&format!(
                "\nInputs (data):\n{}",
                frame_untrusted_output(&nonce, "inputs", &self.inputs.to_string())
            ));
        }
        if !self.expected_outputs.is_empty() {
            out.push_str("\nExpected outputs:");
            for item in &self.expected_outputs {
                out.push_str(&format!("\n- {item}"));
            }
        }
        if !self.workspace_refs.is_empty() {
            out.push_str("\nAlready in the workspace (look here first, do not repeat it):");
            for item in &self.workspace_refs {
                out.push_str(&format!("\n- {item}"));
            }
        }
        out.push_str(
            "\nWhen you are done, call `finish_goal` with a summary of what you confirmed and, in \
             `open_items`, what you could not confirm or rule out.",
        );
        out
    }
}

/// What a specialist returns to its parent.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentReport {
    pub summary: String,
    /// Ids of findings this agent verified and that stand.
    pub confirmed: Vec<String>,
    /// What it could not confirm or rule out, and findings a reviewer disputed.
    pub open_items: Vec<String>,
}

/// An agent of the tree, as the UI shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentNode {
    pub id: AgentId,
    pub parent: Option<AgentId>,
    pub specialist: String,
    pub task: TaskSpec,
    pub status: AgentStatus,
    pub model: String,
    pub tokens: u64,
    pub started_ms: i64,
}

/// Messages for a running agent, read before each of its model calls.
#[derive(Debug, Default)]
pub struct Inbox {
    messages: Mutex<VecDeque<String>>,
}

impl Inbox {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push(&self, message: impl Into<String>) {
        self.messages
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push_back(message.into());
    }

    /// Every waiting message, oldest first, as one text; `None` when there is none.
    pub fn drain(&self) -> Option<String> {
        let mut queue = self.messages.lock().unwrap_or_else(PoisonError::into_inner);
        if queue.is_empty() {
            return None;
        }
        let all: Vec<String> = queue.drain(..).collect();
        Some(all.join("\n\n"))
    }
}

/// Share of each limit the coordinator keeps for itself: the other agents stop at the rest, so
/// the coordinator can still read their reports and write its own.
pub const ROOT_RESERVE: f64 = 0.1;

/// One token and cost limit for every agent of a tree. Each agent adds what its replies cost;
/// the agents below the coordinator stop at the share of a limit the coordinator leaves them,
/// and the coordinator at the limit itself.
#[derive(Debug)]
pub struct SharedBudget {
    max_tokens: u64,
    max_usd: f64,
    input_usd_per_million: f64,
    output_usd_per_million: f64,
    reserve: f64,
    spent: Mutex<(u64, u64)>,
    /// Tokens an earlier life of this run spent, known only as a total.
    restored: Mutex<u64>,
}

impl SharedBudget {
    /// A budget of `max_tokens` (0 for no token limit).
    #[must_use]
    pub fn new(max_tokens: u64) -> Self {
        Self {
            max_tokens,
            max_usd: 0.0,
            input_usd_per_million: 0.0,
            output_usd_per_million: 0.0,
            reserve: ROOT_RESERVE,
            spent: Mutex::new((0, 0)),
            restored: Mutex::new(0),
        }
    }

    /// Also stop at `max_usd` (0 for no cost limit), counted at the given prices.
    #[must_use]
    pub fn with_prices(
        mut self,
        max_usd: f64,
        input_usd_per_million: f64,
        output_usd_per_million: f64,
    ) -> Self {
        self.max_usd = max_usd;
        self.input_usd_per_million = input_usd_per_million;
        self.output_usd_per_million = output_usd_per_million;
        self
    }

    /// Keep `reserve` (0 to 0.5) of each limit for the coordinator.
    #[must_use]
    pub fn with_reserve(mut self, reserve: f64) -> Self {
        self.reserve = reserve.clamp(0.0, 0.5);
        self
    }

    pub fn add(&self, usage: &TokenUsage) {
        let mut s = self.spent.lock().unwrap_or_else(PoisonError::into_inner);
        s.0 = s.0.saturating_add(usage.prompt_tokens);
        s.1 = s.1.saturating_add(usage.completion_tokens);
    }

    /// Count `tokens` an earlier life of the run spent. They count against the token limit
    /// only: how they split between prompt and reply, and so their price, is not known.
    pub fn restore_tokens(&self, tokens: u64) {
        let mut restored = self.restored.lock().unwrap_or_else(PoisonError::into_inner);
        *restored = restored.saturating_add(tokens);
    }

    #[must_use]
    pub fn spent_tokens(&self) -> u64 {
        let s = *self.spent.lock().unwrap_or_else(PoisonError::into_inner);
        let restored = *self.restored.lock().unwrap_or_else(PoisonError::into_inner);
        s.0.saturating_add(s.1).saturating_add(restored)
    }

    #[must_use]
    pub fn spent_usd(&self) -> f64 {
        let (prompt, completion) = *self.spent.lock().unwrap_or_else(PoisonError::into_inner);
        (prompt as f64 * self.input_usd_per_million
            + completion as f64 * self.output_usd_per_million)
            / 1_000_000.0
    }

    /// Whether a limit is used up.
    #[must_use]
    pub fn exhausted(&self) -> bool {
        self.exhausted_at(1.0)
    }

    /// Whether the coordinator (`root`) or any other agent has to stop: the others stop at the
    /// share of each limit the coordinator leaves them.
    #[must_use]
    pub fn exhausted_for(&self, root: bool) -> bool {
        self.exhausted_at(if root { 1.0 } else { 1.0 - self.reserve })
    }

    fn exhausted_at(&self, share: f64) -> bool {
        (self.max_tokens > 0 && self.spent_tokens() as f64 >= self.max_tokens as f64 * share)
            || (self.max_usd > 0.0 && self.spent_usd() >= self.max_usd * share)
    }

    /// The share of the tightest limit used, relative to the point where that agent stops;
    /// `None` when nothing is limited.
    #[must_use]
    pub fn fraction(&self, root: bool) -> Option<f64> {
        let share = if root { 1.0 } else { 1.0 - self.reserve };
        let tokens = (self.max_tokens > 0)
            .then(|| self.spent_tokens() as f64 / (self.max_tokens as f64 * share));
        let usd = (self.max_usd > 0.0).then(|| self.spent_usd() / (self.max_usd * share));
        [tokens, usd]
            .into_iter()
            .flatten()
            .filter(|f| f.is_finite())
            .reduce(f64::max)
    }
}

/// A kind of specialist: its prompt, tools, playbooks, model role and limits.
#[derive(Debug, Clone, Copy)]
pub struct SpecialistProfile {
    pub id: &'static str,
    /// Tool names. A trailing `*` matches a prefix, for remote MCP tools (`mcp__*`).
    pub tools: &'static [&'static str],
    /// Tags of the native engines and plugin actions the specialist may use. A tool is offered
    /// when one of its tags is listed here or its name is in `tools`; the coordinator has none.
    pub tool_tags: &'static [&'static str],
    /// Ids of the playbooks whose text the specialist follows.
    pub skill_ids: &'static [&'static str],
    pub model_role: ModelRole,
    pub max_turns: usize,
    pub max_total_tokens: u64,
    pub max_history_messages: usize,
    pub prompt: &'static str,
}

impl SpecialistProfile {
    /// Whether this specialist may delegate in turn.
    #[must_use]
    pub fn delegates(&self) -> bool {
        self.tools.contains(&DELEGATE_TOOL)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SwarmError {
    #[error("no specialist named '{0}'")]
    UnknownSpecialist(String),
    #[error("'{0}' is not an agent id (they look like a3)")]
    BadId(String),
    #[error("no agent {0} in this run")]
    UnknownAgent(AgentId),
    #[error("agent {0} is not yours")]
    NotYours(AgentId),
    #[error("agent {0} is no longer running")]
    NotRunning(AgentId),
    #[error("the tree may go {max} levels deep")]
    DepthExceeded { max: usize },
    #[error("a run may create at most {MAX_AGENTS} agents")]
    TooManyAgents,
    #[error("the shared budget is used up")]
    BudgetExhausted,
    #[error("no model is available for the {specialist} specialist: {reason}")]
    NoBackend { specialist: String, reason: String },
    #[error("the run is over")]
    Closed,
}

/// What a coordinator can do with the agents below it.
pub trait Delegator: Send + Sync {
    /// Start a specialist on `task` and return at once.
    fn delegate(
        &self,
        parent: AgentId,
        specialist: &str,
        task: TaskSpec,
    ) -> Result<AgentId, SwarmError>;

    /// Wait until each of `ids` (every direct child when empty) has reported.
    fn wait(&self, parent: AgentId, ids: &[AgentId]) -> BoxFuture<'_, Vec<(AgentId, AgentReport)>>;

    /// Give a running agent a message; it reads it before its next model call.
    fn steer(&self, id: AgentId, message: String) -> Result<(), SwarmError>;

    /// Stop an agent, and with `subtree` everything below it (those first).
    fn abort(&self, id: AgentId, subtree: bool);

    /// The specialists this delegator can start.
    fn specialists(&self) -> Vec<&'static str>;
}

/// Opens the model of a specialist.
pub type BackendFactory =
    Arc<dyn Fn(&SpecialistProfile) -> Result<Arc<dyn LlmBackend>, String> + Send + Sync>;

/// A [`BackendFactory`] that routes each profile's [`ModelRole`] to a model name with
/// `routing` and opens it with `open`. A model that cannot serve the role (no tool calling, a
/// window too small for the agent loop) is refused here, so the specialist fails to start.
pub fn route_backends<F>(routing: crate::routing::ModelRoleRouting, open: F) -> BackendFactory
where
    F: Fn(&str) -> Result<Arc<dyn LlmBackend>, String> + Send + Sync + 'static,
{
    Arc::new(move |profile| {
        let backend = open(routing.resolve(profile.model_role))?;
        backend.check_role(profile.model_role)?;
        Ok(backend)
    })
}

/// The approver of one agent, given its id and specialist.
pub type ApproverFactory = Arc<dyn Fn(AgentId, &str) -> ToolApprover + Send + Sync>;
/// The budget gate of one agent, given its id (a background job gives the coordinator the job's
/// budget and every other agent a share of it).
pub type GateFactory = Arc<dyn Fn(AgentId) -> Arc<dyn CallGate> + Send + Sync>;
/// Where one agent finds the approvals the operator settled for calls it parked.
pub type ApprovalFeedFactory = Arc<dyn Fn(AgentId) -> Arc<dyn ApprovalFeed> + Send + Sync>;
pub type NodeCallback = Arc<dyn Fn(&AgentNode) + Send + Sync>;
pub type NodeEventCallback = Arc<dyn Fn(AgentId, AgentRunEvent) + Send + Sync>;

/// What every agent of a tree works on.
#[derive(Debug)]
pub struct SwarmEnv {
    pub policy: Arc<ScopePolicy>,
    pub store: Arc<WorkspaceStore>,
    pub blobs: Option<Arc<BlobStore>>,
    pub bus: EventBus,
    pub vault: Arc<CredentialVault>,
    pub vault_broker: Option<Arc<AgentVaultBroker>>,
    pub proxy_url: Option<String>,
}

/// What the coordinator of a run carries over from the conversation it continues.
#[derive(Debug, Clone, Default)]
pub struct RootStart {
    pub history: Vec<AgentMessage>,
    pub context_documents: Vec<ContextDocument>,
    pub selected_skills: Vec<String>,
}

/// How a tree runs.
#[derive(Clone)]
pub struct SwarmConfig {
    /// Names the run; the agent `a3` records its turns under session `{root_id}/a3`.
    pub root_id: String,
    /// The authorization every agent works under.
    pub engagement: Arc<Engagement>,
    pub budget: Arc<SharedBudget>,
    pub backends: BackendFactory,
    pub approver: Option<ApproverFactory>,
    pub approval_rule: Option<ApprovalRuleLookup>,
    pub pacer: Option<Arc<EgressPacer>>,
    pub noise: NoiseProfile,
    pub repo_root: Option<PathBuf>,
    /// Files the repository tools are limited to (a change set under review).
    pub repo_scope: Option<Arc<std::collections::BTreeSet<String>>>,
    pub workspace_dir: Option<PathBuf>,
    pub remote_mcp: Option<Arc<RemoteMcpRegistry>>,
    pub intel: Option<Arc<IntelClient>>,
    /// The native engines and plugin actions. Each specialist is offered the ones that suit
    /// its profile, and every call goes through the engagement gate of its own run.
    pub tools: Option<Arc<dyn ToolHost>>,
    /// Routes a sandboxed plugin job through the running proxy with its own tag.
    pub job_egress: Option<Arc<dyn plugins::JobEgress>>,
    /// SPKI hash of the proxy's CA; a browser a tool starts trusts that CA alone.
    pub proxy_ca_spki: Option<String>,
    /// Gives each agent its budget gate; without it the agents are held to the shared budget.
    pub gates: Option<GateFactory>,
    /// Gives each agent the feed of approvals settled for it.
    pub approvals: Option<ApprovalFeedFactory>,
    /// What the job has spent; every agent's snapshot stores it on the job's row (`root_id`).
    pub spend: Option<SpendReader>,
    /// Logs and pins the network calls of a background job; every agent's calls run under it.
    pub egress: Option<policy::JobEgress>,
    /// Every finding a specialist verifies is reviewed before it is reported.
    pub refute: Option<Arc<RefuteOptions>>,
    pub max_concurrent: usize,
    pub max_depth: usize,
    /// Called on every status change.
    pub on_node: Option<NodeCallback>,
    /// Live events of every agent, for its transcript.
    pub on_event: Option<NodeEventCallback>,
}

impl SwarmConfig {
    #[must_use]
    pub fn new(
        root_id: impl Into<String>,
        engagement: Arc<Engagement>,
        budget: Arc<SharedBudget>,
        backends: BackendFactory,
    ) -> Self {
        Self {
            root_id: root_id.into(),
            engagement,
            budget,
            backends,
            approver: None,
            approval_rule: None,
            pacer: None,
            noise: NoiseProfile::default(),
            repo_root: None,
            repo_scope: None,
            workspace_dir: None,
            remote_mcp: None,
            intel: None,
            tools: None,
            job_egress: None,
            proxy_ca_spki: None,
            gates: None,
            approvals: None,
            spend: None,
            egress: None,
            refute: None,
            max_concurrent: DEFAULT_MAX_CONCURRENT,
            max_depth: DEFAULT_MAX_DEPTH,
            on_node: None,
            on_event: None,
        }
    }
}

impl fmt::Debug for SwarmConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SwarmConfig")
            .field("root_id", &self.root_id)
            .field("engagement", &self.engagement.id)
            .field("budget", &self.budget)
            .field("max_concurrent", &self.max_concurrent)
            .field("max_depth", &self.max_depth)
            .finish_non_exhaustive()
    }
}

struct Entry {
    node: AgentNode,
    depth: usize,
    cancel: Arc<AtomicBool>,
    inbox: Arc<Inbox>,
    report: watch::Sender<Option<AgentReport>>,
    ended_ms: Option<i64>,
    summary: String,
}

/// A stored agent that has to run again.
struct Revived {
    id: AgentId,
    parent: AgentId,
    profile: SpecialistProfile,
    task: TaskSpec,
    cancel: Arc<AtomicBool>,
    inbox: Arc<Inbox>,
}

struct State {
    next: u32,
    entries: BTreeMap<AgentId, Entry>,
}

/// The agents of one run and the means to start, steer and stop them.
pub struct SwarmRuntime {
    me: Weak<Self>,
    env: SwarmEnv,
    cfg: SwarmConfig,
    profiles: Vec<SpecialistProfile>,
    state: Mutex<State>,
    permits: Arc<Semaphore>,
    /// The run is being stopped to continue later: agents that end because of it keep the
    /// stored status they had, so a resume starts them again.
    suspended: AtomicBool,
}

impl fmt::Debug for SwarmRuntime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SwarmRuntime")
            .field("cfg", &self.cfg)
            .field("agents", &self.lock().entries.len())
            .finish_non_exhaustive()
    }
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}

impl SwarmRuntime {
    /// A runtime for one run with the given profiles (usually
    /// [`crate::specialists::builtin_profiles`]).
    #[must_use]
    pub fn new(env: SwarmEnv, cfg: SwarmConfig, profiles: Vec<SpecialistProfile>) -> Arc<Self> {
        let permits = Arc::new(Semaphore::new(cfg.max_concurrent.max(1)));
        Arc::new_cyclic(|me| Self {
            me: me.clone(),
            env,
            cfg,
            profiles,
            state: Mutex::new(State {
                next: 0,
                entries: BTreeMap::new(),
            }),
            permits,
            suspended: AtomicBool::new(false),
        })
    }

    /// Stop every agent so the run can be resumed later (the process is going down, or the job
    /// paused). Agents that end because of it are not recorded as ended.
    pub fn suspend(&self) {
        self.suspended.store(true, Ordering::Relaxed);
        let ids: Vec<AgentId> = self.lock().entries.keys().copied().collect();
        self.cancel_ids(&ids);
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn profile(&self, id: &str) -> Result<SpecialistProfile, SwarmError> {
        self.profiles
            .iter()
            .find(|p| p.id == id)
            .copied()
            .ok_or_else(|| SwarmError::UnknownSpecialist(id.to_string()))
    }

    /// The agents so far, in the order they were created.
    #[must_use]
    pub fn nodes(&self) -> Vec<AgentNode> {
        self.lock()
            .entries
            .values()
            .map(|e| e.node.clone())
            .collect()
    }

    /// One agent.
    #[must_use]
    pub fn node(&self, id: AgentId) -> Option<AgentNode> {
        self.lock().entries.get(&id).map(|e| e.node.clone())
    }

    /// The report of a finished agent.
    #[must_use]
    pub fn report(&self, id: AgentId) -> Option<AgentReport> {
        self.lock()
            .entries
            .get(&id)
            .and_then(|e| e.report.borrow().clone())
    }

    fn publish(
        &self,
        node: &AgentNode,
        ended_ms: Option<i64>,
        summary: &str,
        report: Option<&AgentReport>,
    ) {
        // An agent stopped to be resumed later stays what it was in the store.
        let interrupted = self.suspended.load(Ordering::Relaxed)
            && matches!(
                node.status,
                AgentStatus::Cancelled | AgentStatus::BudgetStopped
            );
        if !interrupted {
            let _ = self.env.store.upsert_agent_node(&AgentNodeRecord {
                root_id: self.cfg.root_id.clone(),
                agent_id: node.id.to_string(),
                parent_id: node.parent.map(|p| p.to_string()),
                specialist: node.specialist.clone(),
                objective: node.task.objective.clone(),
                status: node.status.as_str().to_string(),
                model: node.model.clone(),
                tokens: node.tokens,
                started_ms: node.started_ms,
                ended_ms,
                summary: summary.to_string(),
                task_json: serde_json::to_string(&node.task).unwrap_or_else(|_| "{}".into()),
                report_json: report.and_then(|r| serde_json::to_string(r).ok()),
            });
        }
        if let Some(cb) = &self.cfg.on_node {
            cb(node);
        }
    }

    /// Tell the node callback where an agent stands, without touching the store.
    fn notify(&self, id: AgentId) {
        let node = self.lock().entries.get(&id).map(|e| e.node.clone());
        if let (Some(cb), Some(node)) = (&self.cfg.on_node, node) {
            cb(&node);
        }
    }

    fn set_status(&self, id: AgentId, from: &[AgentStatus], to: AgentStatus) {
        let snapshot = {
            let mut state = self.lock();
            let Some(entry) = state.entries.get_mut(&id) else {
                return;
            };
            if !from.contains(&entry.node.status) {
                return;
            }
            entry.node.status = to;
            (entry.node.clone(), entry.ended_ms, entry.summary.clone())
        };
        self.publish(&snapshot.0, snapshot.1, &snapshot.2, None);
    }

    /// End an agent: record its status, hand its report to whoever waits, once.
    fn finish(
        &self,
        id: AgentId,
        status: AgentStatus,
        report: AgentReport,
        tokens: u64,
        model: Option<String>,
    ) {
        let snapshot = {
            let mut state = self.lock();
            let Some(entry) = state.entries.get_mut(&id) else {
                return;
            };
            if entry.node.status.is_terminal() {
                return;
            }
            entry.node.status = status;
            entry.node.tokens = tokens;
            if let Some(model) = model {
                entry.node.model = model;
            }
            entry.ended_ms = Some(now_ms());
            entry.summary.clone_from(&report.summary);
            entry.report.send_replace(Some(report.clone()));
            (
                entry.node.clone(),
                entry.ended_ms,
                entry.summary.clone(),
                report,
            )
        };
        self.publish(&snapshot.0, snapshot.1, &snapshot.2, Some(&snapshot.3));
    }

    fn register(
        &self,
        parent: Option<AgentId>,
        profile: &SpecialistProfile,
        task: TaskSpec,
        model: String,
    ) -> Result<(AgentId, Arc<AtomicBool>, Arc<Inbox>), SwarmError> {
        let (id, cancel, inbox, node) = {
            let mut state = self.lock();
            let depth = match parent {
                None => 0,
                Some(p) => {
                    let entry = state.entries.get(&p).ok_or(SwarmError::UnknownAgent(p))?;
                    if entry.node.status.is_terminal() {
                        return Err(SwarmError::NotRunning(p));
                    }
                    entry.depth + 1
                }
            };
            if depth > self.cfg.max_depth {
                return Err(SwarmError::DepthExceeded {
                    max: self.cfg.max_depth,
                });
            }
            if state.entries.len() >= MAX_AGENTS {
                return Err(SwarmError::TooManyAgents);
            }
            let id = AgentId(state.next);
            state.next += 1;
            let cancel = Arc::new(AtomicBool::new(false));
            let inbox = Arc::new(Inbox::new());
            let node = AgentNode {
                id,
                parent,
                specialist: profile.id.to_string(),
                task,
                status: if parent.is_none() {
                    AgentStatus::Running
                } else {
                    AgentStatus::Queued
                },
                model,
                tokens: 0,
                started_ms: now_ms(),
            };
            let (tx, _rx) = watch::channel(None);
            state.entries.insert(
                id,
                Entry {
                    node: node.clone(),
                    depth,
                    cancel: Arc::clone(&cancel),
                    inbox: Arc::clone(&inbox),
                    report: tx,
                    ended_ms: None,
                    summary: String::new(),
                },
            );
            (id, cancel, inbox, node)
        };
        self.publish(&node, None, "", None);
        Ok((id, cancel, inbox))
    }

    /// The playbooks a specialist follows: its fixed list, then up to
    /// [`MATCHED_PLAYBOOKS`] more whose description fits the task's objective. A delegating
    /// agent tests nothing itself and gets none.
    fn skills_for(&self, profile: &SpecialistProfile, objective: &str) -> Vec<String> {
        let mut ids: Vec<String> = profile.skill_ids.iter().map(|s| (*s).to_string()).collect();
        if profile.delegates() {
            return ids;
        }
        let all = crate::skills::list_playbook_skills(self.cfg.workspace_dir.as_deref());
        for skill in crate::skills::rank_playbooks(
            &all,
            objective,
            MATCHED_PLAYBOOKS,
            crate::skills::MIN_PLAYBOOK_MATCH,
        ) {
            if !ids.contains(&skill.id) {
                ids.push(skill.id.clone());
            }
        }
        ids
    }

    fn options_for(
        &self,
        id: AgentId,
        profile: &SpecialistProfile,
        cancel: Arc<AtomicBool>,
        inbox: Arc<Inbox>,
        task: &TaskSpec,
    ) -> Option<AutonomousRunOptions> {
        let me = self.me.upgrade()?;
        let cb = self.cfg.on_event.clone();
        let on_event: Option<AgentEventCallback> =
            cb.map(|cb| Arc::new(move |event| cb(id, event)) as AgentEventCallback);
        // The coordinator tests nothing itself, so it gets no registry tools.
        let tools = if profile.delegates() {
            None
        } else {
            self.cfg.tools.as_ref().map(|host| {
                Arc::new(FilteredHost::new(
                    Arc::clone(host),
                    profile.tool_tags.iter().map(|t| (*t).to_string()).collect(),
                    profile.tools.iter().map(|t| (*t).to_string()).collect(),
                )) as Arc<dyn ToolHost>
            })
        };
        Some(AutonomousRunOptions {
            workspace_dir: self.cfg.workspace_dir.clone(),
            repo_root: self.cfg.repo_root.clone(),
            repo_scope: self.cfg.repo_scope.clone(),
            pacer: self.cfg.pacer.clone(),
            remote_mcp: self.cfg.remote_mcp.clone(),
            approver: self.cfg.approver.as_ref().map(|f| f(id, profile.id)),
            cancel: Some(cancel),
            selected_skills: self.skills_for(profile, &task.objective),
            goal: Some(task.objective.clone()),
            on_event,
            mode: RunMode::Act,
            intel: self.cfg.intel.clone(),
            engagement: Some(Arc::clone(&self.cfg.engagement)),
            approval_rule: self.cfg.approval_rule.clone(),
            refute: self.cfg.refute.clone(),
            inbox: Some(inbox),
            budget: Some(Arc::clone(&self.cfg.budget)),
            delegator: profile.delegates().then_some(me as Arc<dyn Delegator>),
            agent_id: Some(id),
            tool_allowlist: Some(profile.tools.iter().map(|t| (*t).to_string()).collect()),
            specialist_prompt: Some(profile.prompt.to_string()),
            tools,
            job_egress: self.cfg.job_egress.clone(),
            proxy_ca_spki: self.cfg.proxy_ca_spki.clone(),
            gate: self.cfg.gates.as_ref().map(|gates| gates(id)),
            approvals: self.cfg.approvals.as_ref().map(|feeds| feeds(id)),
            egress: self.cfg.egress.clone(),
            ledger: Some(Arc::new({
                let ledger = StoreLedger::new((*self.env.store).clone(), self.session_id(id));
                match &self.cfg.spend {
                    Some(spend) => ledger.with_spend_for(&self.cfg.root_id, Arc::clone(spend)),
                    None => ledger,
                }
            })),
            inherited_taint: self.parent_taint(id),
            ..AutonomousRunOptions::default()
        })
    }

    /// The hits that tainted the agent that started `id`, as of its last saved call: injected
    /// text a coordinator read must not reach a specialist as a clean instruction.
    fn parent_taint(&self, id: AgentId) -> Vec<crate::taint::TaintHit> {
        let parent = self.lock().entries.get(&id).and_then(|e| e.node.parent);
        parent
            .and_then(|p| StoreLedger::saved_taint(&self.env.store, &self.session_id(p)).ok())
            .flatten()
            .unwrap_or_default()
    }

    /// Names an agent's turns, call ledger and checkpoint.
    fn session_id(&self, id: AgentId) -> String {
        format!("{}/{id}", self.cfg.root_id)
    }

    /// The saved conversation of `id`, when it got far enough to save one.
    fn saved_state(&self, id: AgentId) -> Result<Option<ResumeState>, AgentLoopError> {
        StoreLedger::resume_state(&self.env.store, &self.session_id(id))
    }

    async fn run_loop(
        &self,
        id: AgentId,
        profile: &SpecialistProfile,
        backend: &dyn LlmBackend,
        options: &AutonomousRunOptions,
        objective: &str,
    ) -> Result<AutonomousRunSummary, AgentLoopError> {
        let mut config = AutonomousConfig::new(self.session_id(id));
        config.max_turns = profile.max_turns;
        config.max_total_tokens = profile.max_total_tokens;
        config.max_history_messages = profile.max_history_messages;
        config.noise_profile = self.cfg.noise;
        config.inject_skills = false;
        config.workspace_dir.clone_from(&self.cfg.workspace_dir);
        let ctx = AutonomousContext {
            policy: &self.env.policy,
            store: &self.env.store,
            blobs: self.env.blobs.as_deref(),
            bus: &self.env.bus,
            vault: &self.env.vault,
            vault_broker: self.env.vault_broker.as_deref(),
            proxy_url: self.env.proxy_url.as_deref(),
        };
        run_autonomous_loop_with_options(backend, &config, objective, &ctx, options).await
    }

    /// The report of a finished run: findings it verified that still stand, and what stays open.
    fn report_of(&self, summary: &AutonomousRunSummary) -> AgentReport {
        let triage = self.env.store.list_finding_triages().unwrap_or_default();
        let mut confirmed = Vec::new();
        let mut open_items = summary.open_items.clone();
        for finding in &summary.verified_findings {
            let status = triage
                .iter()
                .find(|t| t.finding_id == finding.id)
                .map(|t| t.triage_status.as_str());
            match status {
                Some("disputed") => open_items.push(format!(
                    "{} was disputed by an independent reviewer",
                    finding.id
                )),
                Some("needs_review") => open_items.push(format!(
                    "{} could not be confirmed by an independent reviewer",
                    finding.id
                )),
                _ => confirmed.push(finding.id.clone()),
            }
        }
        let note = match summary.stop_reason {
            StopReason::GoalAchieved | StopReason::Answered => None,
            StopReason::GoalImpossible => Some("The agent reported the goal as impossible."),
            StopReason::TurnLimit => Some("The agent ran out of turns before it finished."),
            StopReason::BudgetStopped => Some("The shared budget ran out before it finished."),
            StopReason::BudgetPaused(_) | StopReason::BudgetExhausted(_) => {
                Some("The agent used its own budget before it finished.")
            }
            StopReason::Cancelled => Some("The agent was stopped before it finished."),
            StopReason::CutOff | StopReason::VerdictSubmitted => {
                Some("The agent's last reply was cut off.")
            }
        };
        if let Some(note) = note {
            open_items.push(note.to_string());
        }
        AgentReport {
            summary: summary.final_answer.clone(),
            confirmed,
            open_items,
        }
    }

    fn finish_from(
        &self,
        id: AgentId,
        outcome: Result<AutonomousRunSummary, AgentLoopError>,
        model: &str,
    ) {
        match outcome {
            Ok(summary) => {
                let status = match summary.stop_reason {
                    StopReason::Cancelled => AgentStatus::Cancelled,
                    StopReason::BudgetStopped
                    | StopReason::BudgetPaused(_)
                    | StopReason::BudgetExhausted(_) => AgentStatus::BudgetStopped,
                    StopReason::TurnLimit | StopReason::CutOff | StopReason::VerdictSubmitted => {
                        AgentStatus::Failed
                    }
                    StopReason::GoalAchieved
                    | StopReason::GoalImpossible
                    | StopReason::Answered => AgentStatus::Done,
                };
                let tokens = summary
                    .total_prompt_tokens
                    .saturating_add(summary.total_completion_tokens);
                let report = self.report_of(&summary);
                self.finish(id, status, report, tokens, Some(model.to_string()));
            }
            Err(e) => self.finish(
                id,
                AgentStatus::Failed,
                AgentReport {
                    summary: String::new(),
                    confirmed: Vec::new(),
                    open_items: vec![format!("The agent failed: {e}")],
                },
                0,
                Some(model.to_string()),
            ),
        }
    }

    /// Run the coordinator of this run to its end and return its summary. Agents it left
    /// running are stopped. The coordinator is agent `a0`.
    pub async fn run_root(
        self: &Arc<Self>,
        coordinator: &str,
        objective: &str,
    ) -> Result<AutonomousRunSummary, AgentLoopError> {
        self.run_root_from(coordinator, objective, RootStart::default())
            .await
    }

    /// [`run_root`](Self::run_root) for a coordinator that continues a conversation: it starts
    /// with `start`'s earlier messages, reference documents and chosen skills.
    pub async fn run_root_from(
        self: &Arc<Self>,
        coordinator: &str,
        objective: &str,
        start: RootStart,
    ) -> Result<AutonomousRunSummary, AgentLoopError> {
        let profile = self
            .profile(coordinator)
            .map_err(|e| AgentLoopError::Store(format!("cannot start the coordinator: {e}")))?;
        let backend = (self.cfg.backends)(&profile).map_err(|reason| {
            AgentLoopError::Store(format!("no model for the coordinator: {reason}"))
        })?;
        let task = TaskSpec {
            objective: objective.to_string(),
            ..TaskSpec::default()
        };
        let (id, cancel, inbox) = self
            .register(None, &profile, task.clone(), backend.model_label())
            .map_err(|e| AgentLoopError::Store(e.to_string()))?;
        self.drive_root(id, &profile, backend, (cancel, inbox), &task, (start, None))
            .await
    }

    /// Continue a run that stopped before it ended, from what the store kept of it. Agents that
    /// ended keep their reports and are not run again; agents that did not end (or stopped only
    /// because the budget ran out) continue from their saved conversation, or from their task
    /// when they never saved one, and a call that started before the stop and has no result is
    /// not run again unless it only reads. The coordinator continues the same way, so the
    /// conversation `start` carries is used only when it never saved one.
    ///
    /// # Errors
    /// The run has nothing stored, already ended, or a stored agent cannot be read or started.
    pub async fn resume_root(
        self: &Arc<Self>,
        coordinator: &str,
        start: RootStart,
    ) -> Result<AutonomousRunSummary, AgentLoopError> {
        let store_err = |what: &str, e: &dyn fmt::Display| {
            AgentLoopError::Store(format!("cannot resume the run: {what}: {e}"))
        };
        let nodes = self
            .env
            .store
            .list_agent_nodes(Some(&self.cfg.root_id))
            .map_err(|e| store_err("cannot read the agent tree", &e))?;
        let root = nodes
            .iter()
            .find(|n| n.agent_id == AgentId::ROOT.to_string())
            .ok_or_else(|| store_err("no coordinator", &"the run has no stored tree"))?;
        let root_status = AgentStatus::parse(&root.status).unwrap_or(AgentStatus::Failed);
        if !root_status.resumes() {
            return Err(store_err(
                "nothing to continue",
                &format!("the coordinator already ended ({})", root.status),
            ));
        }
        let profile = self
            .profile(coordinator)
            .map_err(|e| AgentLoopError::Store(format!("cannot start the coordinator: {e}")))?;
        let backend = (self.cfg.backends)(&profile).map_err(|reason| {
            AgentLoopError::Store(format!("no model for the coordinator: {reason}"))
        })?;
        let revived = self
            .restore(&nodes)
            .map_err(|e| store_err("bad tree", &e))?;
        self.cfg
            .budget
            .restore_tokens(nodes.iter().map(|n| n.tokens).sum());
        // The coordinator works again from here; watchers see every agent that will run.
        self.set_status(
            AgentId::ROOT,
            &[
                AgentStatus::Waiting,
                AgentStatus::Queued,
                AgentStatus::BudgetStopped,
            ],
            AgentStatus::Running,
        );
        self.notify(AgentId::ROOT);
        for child in &revived {
            self.notify(child.id);
        }
        let (task, cancel, inbox) = {
            let state = self.lock();
            let entry = state
                .entries
                .get(&AgentId::ROOT)
                .ok_or_else(|| store_err("no coordinator", &"missing after restore"))?;
            (
                entry.node.task.clone(),
                Arc::clone(&entry.cancel),
                Arc::clone(&entry.inbox),
            )
        };
        for child in revived {
            let model = self
                .lock()
                .entries
                .get(&child.id)
                .map(|e| e.node.model.clone())
                .unwrap_or_default();
            let Ok(backend) = (self.cfg.backends)(&child.profile) else {
                self.finish(
                    child.id,
                    AgentStatus::Failed,
                    AgentReport {
                        summary: String::new(),
                        confirmed: Vec::new(),
                        open_items: vec![format!(
                            "No model was available to continue this {} agent.",
                            child.profile.id
                        )],
                    },
                    0,
                    Some(model),
                );
                continue;
            };
            let resume = self.saved_state(child.id)?;
            self.spawn_child(
                (child.id, child.parent),
                child.profile,
                backend,
                child.task,
                (child.cancel, child.inbox),
                resume,
            );
        }
        let resume = self.saved_state(AgentId::ROOT)?;
        self.drive_root(
            AgentId::ROOT,
            &profile,
            backend,
            (cancel, inbox),
            &task,
            (start, resume),
        )
        .await
    }

    async fn drive_root(
        self: &Arc<Self>,
        id: AgentId,
        profile: &SpecialistProfile,
        backend: Arc<dyn LlmBackend>,
        (cancel, inbox): (Arc<AtomicBool>, Arc<Inbox>),
        task: &TaskSpec,
        (start, resume): (RootStart, Option<ResumeState>),
    ) -> Result<AutonomousRunSummary, AgentLoopError> {
        let model = backend.model_label();
        let Some(mut options) = self.options_for(id, profile, cancel, inbox, task) else {
            return Err(AgentLoopError::Store("the run is over".to_string()));
        };
        options.history = start.history;
        options.context_documents = start.context_documents;
        for skill in start.selected_skills {
            if !options.selected_skills.contains(&skill) {
                options.selected_skills.push(skill);
            }
        }
        options.resume = resume;
        let outcome = self
            .run_loop(id, profile, backend.as_ref(), &options, &task.objective)
            .await;
        // A coordinator that paused on its budget leaves the tree to be continued.
        if matches!(&outcome, Ok(s) if matches!(s.stop_reason, StopReason::BudgetPaused(_))) {
            self.suspended.store(true, Ordering::Relaxed);
        }
        self.abort_below(id);
        self.settle_below(id).await;
        let result = match &outcome {
            Ok(summary) => Ok(summary.clone()),
            Err(e) => Err(AgentLoopError::Store(e.to_string())),
        };
        self.finish_from(id, outcome, &model);
        result
    }

    /// Put the stored tree back into this runtime and return the agents that have to run again.
    fn restore(&self, nodes: &[AgentNodeRecord]) -> Result<Vec<Revived>, String> {
        let mut parsed: Vec<(AgentId, &AgentNodeRecord)> = nodes
            .iter()
            .map(|n| {
                n.agent_id
                    .parse()
                    .map(|id| (id, n))
                    .map_err(|e: SwarmError| e.to_string())
            })
            .collect::<Result<_, _>>()?;
        parsed.sort_by_key(|(id, _)| *id);
        let mut state = self.lock();
        let mut revived = Vec::new();
        let mut depths: BTreeMap<AgentId, usize> = BTreeMap::new();
        for (id, rec) in parsed {
            let parent = rec
                .parent_id
                .as_deref()
                .map(str::parse::<AgentId>)
                .transpose()
                .map_err(|e| e.to_string())?;
            let depth = parent.map_or(0, |p| depths.get(&p).map_or(0, |d| d + 1));
            depths.insert(id, depth);
            let task: TaskSpec =
                serde_json::from_str(&rec.task_json).unwrap_or_else(|_| TaskSpec {
                    objective: rec.objective.clone(),
                    ..TaskSpec::default()
                });
            let status = AgentStatus::parse(&rec.status).unwrap_or(AgentStatus::Failed);
            let again = status.resumes();
            let report = (!again).then(|| {
                rec.report_json
                    .as_deref()
                    .and_then(|j| serde_json::from_str::<AgentReport>(j).ok())
                    .unwrap_or_else(|| AgentReport {
                        summary: rec.summary.clone(),
                        ..AgentReport::default()
                    })
            });
            let cancel = Arc::new(AtomicBool::new(false));
            let inbox = Arc::new(Inbox::new());
            let node = AgentNode {
                id,
                parent,
                specialist: rec.specialist.clone(),
                task: task.clone(),
                status: match (again, parent) {
                    (false, _) => status,
                    (true, None) => AgentStatus::Running,
                    (true, Some(_)) => AgentStatus::Queued,
                },
                model: rec.model.clone(),
                tokens: rec.tokens,
                started_ms: rec.started_ms,
            };
            let (tx, _rx) = watch::channel(report);
            state.entries.insert(
                id,
                Entry {
                    node,
                    depth,
                    cancel: Arc::clone(&cancel),
                    inbox: Arc::clone(&inbox),
                    report: tx,
                    ended_ms: rec.ended_ms.filter(|_| !again),
                    summary: rec.summary.clone(),
                },
            );
            if again && let Some(parent) = parent {
                let profile = self
                    .profiles
                    .iter()
                    .find(|p| p.id == rec.specialist)
                    .copied()
                    .ok_or_else(|| format!("no specialist named '{}'", rec.specialist))?;
                revived.push(Revived {
                    id,
                    parent,
                    profile,
                    task,
                    cancel,
                    inbox,
                });
            }
            state.next = state.next.max(id.0 + 1);
        }
        Ok(revived)
    }

    /// Wait until every agent of the run has ended.
    pub async fn settle(&self) {
        let waiting: Vec<watch::Receiver<Option<AgentReport>>> = self
            .lock()
            .entries
            .values()
            .map(|e| e.report.subscribe())
            .collect();
        for mut rx in waiting {
            let _ = rx.wait_for(Option::is_some).await;
        }
    }

    async fn settle_below(&self, id: AgentId) {
        let waiting: Vec<watch::Receiver<Option<AgentReport>>> = {
            let state = self.lock();
            let mut ids = Vec::new();
            Self::descendants_post_order(&state, id, &mut ids);
            ids.iter()
                .filter_map(|i| state.entries.get(i).map(|e| e.report.subscribe()))
                .collect()
        };
        for mut rx in waiting {
            let _ = rx.wait_for(Option::is_some).await;
        }
    }

    async fn run_child(
        self: Arc<Self>,
        (id, parent): (AgentId, AgentId),
        profile: SpecialistProfile,
        backend: Arc<dyn LlmBackend>,
        task: TaskSpec,
        (cancel, inbox): (Arc<AtomicBool>, Arc<Inbox>),
        resume: Option<ResumeState>,
    ) {
        let model = backend.model_label();
        let permit = tokio::select! {
            permit = Arc::clone(&self.permits).acquire_owned() => permit.ok(),
            () = cancellation(Some(&cancel)) => None,
        };
        let Some(_permit) = permit else {
            self.finish(
                id,
                AgentStatus::Cancelled,
                AgentReport {
                    summary: String::new(),
                    confirmed: Vec::new(),
                    open_items: vec!["Stopped before it started.".to_string()],
                },
                0,
                Some(model),
            );
            return;
        };
        if cancel.load(Ordering::Relaxed) {
            self.finish(
                id,
                AgentStatus::Cancelled,
                AgentReport {
                    summary: String::new(),
                    confirmed: Vec::new(),
                    open_items: vec!["Stopped before it started.".to_string()],
                },
                0,
                Some(model),
            );
            return;
        }
        self.set_status(id, &[AgentStatus::Queued], AgentStatus::Running);
        let Some(mut options) = self.options_for(id, &profile, cancel, inbox, &task) else {
            return;
        };
        options.resume = resume;
        let objective = task.to_prompt(parent);
        let outcome = self
            .run_loop(id, &profile, backend.as_ref(), &options, &objective)
            .await;
        // A child that delegated leaves nothing running behind it.
        self.abort_below(id);
        self.finish_from(id, outcome, &model);
    }

    fn children_of(state: &State, id: AgentId) -> Vec<AgentId> {
        state
            .entries
            .values()
            .filter(|e| e.node.parent == Some(id))
            .map(|e| e.node.id)
            .collect()
    }

    /// `id`'s descendants, deepest first.
    fn descendants_post_order(state: &State, id: AgentId, out: &mut Vec<AgentId>) {
        for child in Self::children_of(state, id) {
            Self::descendants_post_order(state, child, out);
            out.push(child);
        }
    }

    fn abort_below(&self, id: AgentId) {
        let ids = {
            let state = self.lock();
            let mut ids = Vec::new();
            Self::descendants_post_order(&state, id, &mut ids);
            ids
        };
        self.cancel_ids(&ids);
    }

    fn cancel_ids(&self, ids: &[AgentId]) {
        for id in ids {
            let queued = {
                let state = self.lock();
                let Some(entry) = state.entries.get(id) else {
                    continue;
                };
                entry.cancel.store(true, Ordering::Relaxed);
                entry.node.status == AgentStatus::Queued
            };
            if queued {
                self.finish(
                    *id,
                    AgentStatus::Cancelled,
                    AgentReport {
                        summary: String::new(),
                        confirmed: Vec::new(),
                        open_items: vec!["Stopped before it started.".to_string()],
                    },
                    0,
                    None,
                );
            }
        }
    }
}

impl SwarmRuntime {
    /// Start `id` on its own task; `resume` carries what a stored run saved of it.
    fn spawn_child(
        self: &Arc<Self>,
        (id, parent): (AgentId, AgentId),
        profile: SpecialistProfile,
        backend: Arc<dyn LlmBackend>,
        task: TaskSpec,
        handles: (Arc<AtomicBool>, Arc<Inbox>),
        resume: Option<ResumeState>,
    ) {
        let rt = Arc::clone(self);
        let supervisor = Arc::clone(self);
        let handle = tokio::spawn(async move {
            rt.run_child((id, parent), profile, backend, task, handles, resume)
                .await;
        });
        tokio::spawn(async move {
            if handle.await.is_err() {
                supervisor.finish(
                    id,
                    AgentStatus::Failed,
                    AgentReport {
                        summary: String::new(),
                        confirmed: Vec::new(),
                        open_items: vec!["The agent stopped unexpectedly.".to_string()],
                    },
                    0,
                    None,
                );
            }
        });
    }

    /// A child of `parent` that already has this task: one that is still running or ended well.
    /// A delegate call that is repeated (the model asked twice, or a resumed coordinator
    /// replays its last reply) finds it instead of starting a second agent.
    fn existing_child(
        &self,
        parent: AgentId,
        specialist: &str,
        task: &TaskSpec,
    ) -> Option<AgentId> {
        self.lock()
            .entries
            .values()
            .find(|e| {
                e.node.parent == Some(parent)
                    && e.node.specialist == specialist
                    && e.node.task == *task
                    && !matches!(e.node.status, AgentStatus::Failed | AgentStatus::Cancelled)
            })
            .map(|e| e.node.id)
    }
}

impl Delegator for SwarmRuntime {
    fn delegate(
        &self,
        parent: AgentId,
        specialist: &str,
        task: TaskSpec,
    ) -> Result<AgentId, SwarmError> {
        let profile = self.profile(specialist)?;
        if let Some(existing) = self.existing_child(parent, specialist, &task) {
            return Ok(existing);
        }
        if self.cfg.budget.exhausted_for(false) {
            return Err(SwarmError::BudgetExhausted);
        }
        // A job's gate stops a worker at its share; nothing new starts past it.
        if let Some(gates) = &self.cfg.gates {
            let next = AgentId(self.lock().next);
            if gates(next).before_call(0) != Verdict::Go {
                return Err(SwarmError::BudgetExhausted);
            }
        }
        let backend = (self.cfg.backends)(&profile).map_err(|reason| SwarmError::NoBackend {
            specialist: specialist.to_string(),
            reason,
        })?;
        let rt = self.me.upgrade().ok_or(SwarmError::Closed)?;
        let (id, cancel, inbox) =
            self.register(Some(parent), &profile, task.clone(), backend.model_label())?;
        rt.spawn_child((id, parent), profile, backend, task, (cancel, inbox), None);
        Ok(id)
    }

    fn wait(&self, parent: AgentId, ids: &[AgentId]) -> BoxFuture<'_, Vec<(AgentId, AgentReport)>> {
        let targets: Vec<(AgentId, watch::Receiver<Option<AgentReport>>)> = {
            let state = self.lock();
            let wanted: Vec<AgentId> = if ids.is_empty() {
                Self::children_of(&state, parent)
            } else {
                ids.to_vec()
            };
            wanted
                .into_iter()
                .filter_map(|id| {
                    let entry = state.entries.get(&id)?;
                    (entry.node.parent == Some(parent)).then(|| (id, entry.report.subscribe()))
                })
                .collect()
        };
        if targets.iter().any(|(_, rx)| rx.borrow().is_none()) {
            self.set_status(parent, &[AgentStatus::Running], AgentStatus::Waiting);
        }
        Box::pin(async move {
            let mut out = Vec::with_capacity(targets.len());
            for (id, mut rx) in targets {
                let report = match rx.wait_for(Option::is_some).await {
                    Ok(r) => r.clone().unwrap_or_default(),
                    Err(_) => AgentReport::default(),
                };
                out.push((id, report));
            }
            // Agents stopped for a later resume report empty; the waiting call must stay open
            // so the resumed coordinator waits for their real reports.
            if self.suspended.load(Ordering::Relaxed) {
                std::future::pending::<()>().await;
            }
            self.set_status(parent, &[AgentStatus::Waiting], AgentStatus::Running);
            out
        })
    }

    fn steer(&self, id: AgentId, message: String) -> Result<(), SwarmError> {
        let state = self.lock();
        let entry = state.entries.get(&id).ok_or(SwarmError::UnknownAgent(id))?;
        if entry.node.status.is_terminal() {
            return Err(SwarmError::NotRunning(id));
        }
        let text = crate::autonomous::truncate_utf8_bytes(message.trim(), MAX_STEER_BYTES);
        entry.inbox.push(text);
        Ok(())
    }

    fn specialists(&self) -> Vec<&'static str> {
        crate::specialists::delegable(&self.profiles)
    }

    fn abort(&self, id: AgentId, subtree: bool) {
        let mut ids = Vec::new();
        if subtree {
            let state = self.lock();
            Self::descendants_post_order(&state, id, &mut ids);
        }
        ids.push(id);
        self.cancel_ids(&ids);
    }
}

fn agent_id_arg(args: &Value, key: &str) -> Result<AgentId, String> {
    args.get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("missing '{key}'"))?
        .parse()
        .map_err(|e: SwarmError| e.to_string())
}

fn string_list(args: &Value, key: &str) -> Vec<String> {
    args.get(key)
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

/// Run one of the coordinator tools and return the tool result text.
pub(crate) async fn coordinator_tool(
    name: &str,
    args: &Value,
    options: &AutonomousRunOptions,
    run_nonce: &str,
) -> String {
    let Some(delegator) = options.delegator.as_deref() else {
        return format!("{name} error: this agent has no specialists to manage.");
    };
    let me = options.agent_id.unwrap_or(AgentId::ROOT);
    match name {
        DELEGATE_TOOL => {
            let Some(specialist) = args.get("specialist").and_then(Value::as_str) else {
                return "delegate error: missing 'specialist'".to_string();
            };
            let Some(objective) = args
                .get("objective")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|o| !o.is_empty())
            else {
                return "delegate error: missing 'objective'".to_string();
            };
            let task = TaskSpec {
                objective: objective.to_string(),
                scope_note: args
                    .get("scope_note")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string(),
                inputs: args.get("inputs").cloned().unwrap_or(Value::Null),
                expected_outputs: string_list(args, "expected_outputs"),
                workspace_refs: string_list(args, "workspace_refs"),
            };
            match delegator.delegate(me, specialist, task) {
                Ok(id) => format!(
                    "Agent {id} works on this {specialist} task. It runs on its own; call `{WAIT_AGENTS_TOOL}` for its report."
                ),
                Err(e) => format!("delegate error: {e}"),
            }
        }
        WAIT_AGENTS_TOOL => {
            let ids: Result<Vec<AgentId>, String> = string_list(args, "agent_ids")
                .iter()
                .map(|s| s.parse().map_err(|e: SwarmError| e.to_string()))
                .collect();
            let ids = match ids {
                Ok(ids) => ids,
                Err(e) => return format!("wait_agents error: {e}"),
            };
            let reports = delegator.wait(me, &ids).await;
            if reports.is_empty() {
                return "No agents of yours to wait for.".to_string();
            }
            let mut out = String::new();
            for (id, report) in reports {
                let text = format!(
                    "agent {id}\nsummary: {}\nconfirmed findings: {}\nopen items: {}",
                    crate::autonomous::truncate_utf8_bytes(report.summary.trim(), MAX_REPORT_BYTES),
                    if report.confirmed.is_empty() {
                        "none".to_string()
                    } else {
                        report.confirmed.join(", ")
                    },
                    if report.open_items.is_empty() {
                        "none".to_string()
                    } else {
                        report.open_items.join("; ")
                    }
                );
                out.push_str(&frame_untrusted_output(run_nonce, "agent_report", &text));
                out.push('\n');
            }
            out
        }
        STEER_AGENT_TOOL => {
            let id = match agent_id_arg(args, "agent_id") {
                Ok(id) => id,
                Err(e) => return format!("steer_agent error: {e}"),
            };
            let message = args
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or_default();
            match delegator.steer(id, message.to_string()) {
                Ok(()) => format!("Sent to agent {id}; it reads it before its next step."),
                Err(e) => format!("steer_agent error: {e}"),
            }
        }
        ABORT_AGENT_TOOL => {
            let id = match agent_id_arg(args, "agent_id") {
                Ok(id) => id,
                Err(e) => return format!("abort_agent error: {e}"),
            };
            let subtree = args
                .get("subtree")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            delegator.abort(id, subtree);
            format!(
                "Stopping agent {id}{}.",
                if subtree {
                    " and everything below it"
                } else {
                    ""
                }
            )
        }
        other => format!("unknown tool '{other}'"),
    }
}

/// The coordinator tools, offered when a run has a delegator.
pub(crate) fn coordinator_tool_schemas(specialists: &[&str]) -> Vec<ToolSchema> {
    vec![
        ToolSchema {
            name: DELEGATE_TOOL.to_string(),
            description: format!(
                "Start a specialist on a focused task and return at once with its agent id. The specialist starts with a fresh context holding only this task; it shares the workspace (findings, coverage, hypotheses) with you. Specialists: {}.",
                specialists.join(", ")
            ),
            parameters: json!({
                "type": "object",
                "properties": {
                    "specialist": { "type": "string", "enum": specialists },
                    "objective": { "type": "string" },
                    "scope_note": { "type": "string" },
                    "inputs": { "type": "object", "description": "Data the specialist needs: URLs, ids, file paths." },
                    "expected_outputs": { "type": "array", "items": { "type": "string" } },
                    "workspace_refs": { "type": "array", "items": { "type": "string" }, "description": "What is already covered, so it is not repeated." }
                },
                "required": ["specialist", "objective"]
            }),
        },
        ToolSchema {
            name: WAIT_AGENTS_TOOL.to_string(),
            description: "Wait until the given agents (all of yours when none are named) have reported, and return their reports.".to_string(),
            parameters: json!({
                "type": "object",
                "properties": { "agent_ids": { "type": "array", "items": { "type": "string" } } }
            }),
        },
        ToolSchema {
            name: STEER_AGENT_TOOL.to_string(),
            description: "Send a running agent a message; it reads it before its next step.".to_string(),
            parameters: json!({
                "type": "object",
                "properties": { "agent_id": { "type": "string" }, "message": { "type": "string" } },
                "required": ["agent_id", "message"]
            }),
        },
        ToolSchema {
            name: ABORT_AGENT_TOOL.to_string(),
            description: "Stop an agent, and with subtree=true everything it started.".to_string(),
            parameters: json!({
                "type": "object",
                "properties": { "agent_id": { "type": "string" }, "subtree": { "type": "boolean" } },
                "required": ["agent_id"]
            }),
        },
    ]
}

//! Autonomous Agent mode: multi-task conversation manager backed by
//! `penta_agent::run_autonomous_loop_with_options`, `host.scope.lock().await.for_operator()`,
//! `host.pacer`, `host.llm_breakers`, playbook skill attachment, streaming tokens, and an
//! interactive Tool Approval Gate (`crate::backend::approval_gate::gate_tool_call` + `oneshot`).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};

use penta_agent::{
    AgentMessage, AgentRunEvent, AgentStreamChunk, AutonomousConfig, AutonomousContext,
    AutonomousRunOptions, LlmPool, LlmPoolEntry, LlmProviderKind, PlaybookSkill, StopReason,
    ToolApprover, ToolCall, ToolDecision, list_playbook_skills, run_autonomous_loop_with_options,
    tool_reaches_target,
};
use penta_policy::{NoiseProfile, PolicyDecision};
use serde_json::Value;
use std::rc::Rc;
use tokio::sync::oneshot;

use weft::kit::Tone;
use weft::{Align, Builtin, Cx, El, Proxy, col, wrap_row};

use super::{chat, settings};
use crate::App;
use crate::backend::approval_gate::gate_tool_call;
use crate::host::{Host, now_ms};
use crate::ui::{self, Kind, Size, Tokens, space, text};

const MAX_TASKS: usize = 50;
const MAX_TOOL_RESULT_DISPLAY: usize = 16 * 1024;
const MAX_STREAM_CHARS: usize = 64 * 1024;
const GOAL_MAX_TURNS: usize = 40;
const GOAL_MAX_TOKENS: u64 = 600_000;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ApprovalMode {
    /// Ask before tools that can send traffic to the target.
    #[default]
    AskTargets,
    AskAll,
    Auto,
}

impl ApprovalMode {
    pub const ALL: [ApprovalMode; 3] = [
        ApprovalMode::AskTargets,
        ApprovalMode::AskAll,
        ApprovalMode::Auto,
    ];

    pub const fn label(self) -> &'static str {
        match self {
            Self::AskTargets => "Ask targets",
            Self::AskAll => "Ask all",
            Self::Auto => "Auto",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgentTaskState {
    Idle,
    Running,
    WaitingApproval,
}

impl AgentTaskState {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Running => "running",
            Self::WaitingApproval => "needs approval",
        }
    }

    pub const fn tone(self) -> Tone {
        match self {
            Self::Idle => Tone::Neutral,
            Self::Running => Tone::Accent,
            Self::WaitingApproval => Tone::Warning,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToolStatus {
    PendingApproval,
    Running,
    Done,
    Rejected,
    Cancelled,
}

impl ToolStatus {
    pub const fn label(self) -> &'static str {
        match self {
            Self::PendingApproval => "waiting for approval",
            Self::Running => "running",
            Self::Done => "done",
            Self::Rejected => "rejected",
            Self::Cancelled => "cancelled",
        }
    }

    pub const fn tone(self) -> Tone {
        match self {
            Self::PendingApproval => Tone::Warning,
            Self::Running => Tone::Accent,
            Self::Done => Tone::Success,
            Self::Rejected => Tone::Danger,
            Self::Cancelled => Tone::Neutral,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FinishReason {
    Answered,
    GoalAchieved,
    GoalImpossible,
    TurnLimit,
    Cancelled,
    Error,
}

impl FinishReason {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Answered => "Answered",
            Self::GoalAchieved => "Goal achieved",
            Self::GoalImpossible => "Goal impossible",
            Self::TurnLimit => "Turn limit reached",
            Self::Cancelled => "Cancelled",
            Self::Error => "Error",
        }
    }

    pub const fn tone(self) -> Tone {
        match self {
            Self::Answered | Self::GoalAchieved => Tone::Success,
            Self::GoalImpossible | Self::TurnLimit | Self::Cancelled => Tone::Warning,
            Self::Error => Tone::Danger,
        }
    }
}

impl From<StopReason> for FinishReason {
    fn from(reason: StopReason) -> Self {
        match reason {
            StopReason::Answered => Self::Answered,
            StopReason::GoalAchieved => Self::GoalAchieved,
            StopReason::GoalImpossible => Self::GoalImpossible,
            StopReason::TurnLimit => Self::TurnLimit,
            StopReason::Cancelled => Self::Cancelled,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToolCallDecision {
    Approve,
    ApproveAlways,
    Reject,
}

/// Outcome of evaluating a tool call against saved approval rules and task approval mode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ToolGateOutcome {
    Allow,
    Ask,
    Deny(String),
}

/// Pure gate decision for an autonomous tool call.
///
/// Saved approval rules can only tighten: `Deny` rejects immediately and `RequireApproval`
/// always prompts. An `Allow` rule does not skip the task's approval mode because arguments are
/// generated by the model and may be steered by target responses.
pub fn evaluate_tool_gate(
    ruled: Option<PolicyDecision>,
    approval_mode: ApprovalMode,
    always_allowed: &BTreeSet<String>,
    tool_name: &str,
) -> ToolGateOutcome {
    match ruled {
        Some(PolicyDecision::Deny { reason }) => ToolGateOutcome::Deny(format!(
            "Blocked by the operator's approval rules: {reason}"
        )),
        Some(PolicyDecision::RequireApproval { .. }) => ToolGateOutcome::Ask,
        Some(PolicyDecision::Allow) | None => {
            let needs_prompt = match approval_mode {
                ApprovalMode::Auto => false,
                ApprovalMode::AskAll => true,
                ApprovalMode::AskTargets => tool_reaches_target(tool_name),
            };
            if needs_prompt && !always_allowed.contains(tool_name) {
                ToolGateOutcome::Ask
            } else {
                ToolGateOutcome::Allow
            }
        }
    }
}

#[derive(Debug, Clone)]
pub enum AgentEntry {
    User {
        at_ms: i64,
        text: String,
        skills: Vec<String>,
        goal: Option<String>,
    },
    Assistant {
        at_ms: i64,
        text: String,
    },
    Tool {
        at_ms: i64,
        call_id: String,
        name: String,
        arguments: Value,
        status: ToolStatus,
        result: Option<String>,
    },
    Finished {
        at_ms: i64,
        reason: FinishReason,
        detail: String,
    },
}

#[derive(Debug, Clone)]
pub struct TaskSnapshot {
    pub id: u64,
    pub title: String,
    pub state: AgentTaskState,
    pub approval_mode: ApprovalMode,
    pub entries: Vec<AgentEntry>,
    pub always_allowed: Vec<String>,
    pub stream_text: String,
}

struct TaskRecord {
    title: String,
    approval_mode: ApprovalMode,
    entries: Vec<AgentEntry>,
    always_allowed: BTreeSet<String>,
    history: Vec<AgentMessage>,
    pending: HashMap<String, oneshot::Sender<ToolDecision>>,
    cancel: Arc<AtomicBool>,
    running: bool,
    stream_text: String,
}

impl TaskRecord {
    fn state(&self) -> AgentTaskState {
        match (self.running, self.pending.is_empty()) {
            (false, _) => AgentTaskState::Idle,
            (true, true) => AgentTaskState::Running,
            (true, false) => AgentTaskState::WaitingApproval,
        }
    }

    fn snapshot(&self, id: u64) -> TaskSnapshot {
        TaskSnapshot {
            id,
            title: self.title.clone(),
            state: self.state(),
            approval_mode: self.approval_mode,
            entries: self.entries.clone(),
            always_allowed: self.always_allowed.iter().cloned().collect(),
            stream_text: self.stream_text.clone(),
        }
    }

    fn tool_entry_mut(&mut self, call_id: &str) -> Option<&mut AgentEntry> {
        self.entries
            .iter_mut()
            .rev()
            .find(|e| matches!(e, AgentEntry::Tool { call_id: id, .. } if id == call_id))
    }

    fn set_tool(&mut self, call_id: &str, new_status: ToolStatus, new_result: Option<String>) {
        if let Some(AgentEntry::Tool { status, result, .. }) = self.tool_entry_mut(call_id) {
            *status = new_status;
            if new_result.is_some() {
                *result = new_result;
            }
        }
    }

    fn release_pending(&mut self) {
        for (_, tx) in self.pending.drain() {
            let _ = tx.send(ToolDecision::Reject { message: None });
        }
    }
}

/// Thread-safe multi-task runtime registry shared between the UI thread and background agent runs.
pub struct TaskRegistry {
    tasks: StdMutex<BTreeMap<u64, TaskRecord>>,
    next_id: AtomicU64,
}

impl Default for TaskRegistry {
    fn default() -> Self {
        Self {
            tasks: StdMutex::new(BTreeMap::new()),
            next_id: AtomicU64::new(1),
        }
    }
}

impl TaskRegistry {
    fn lock(&self) -> std::sync::MutexGuard<'_, BTreeMap<u64, TaskRecord>> {
        self.tasks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(super) fn cancel_all(&self) {
        let mut guard = self.lock();
        for task in guard.values_mut() {
            task.cancel.store(true, Ordering::SeqCst);
            task.release_pending();
            task.running = false;
        }
    }

    pub fn snapshots(&self) -> Vec<TaskSnapshot> {
        self.lock()
            .iter()
            .rev()
            .map(|(id, t)| t.snapshot(*id))
            .collect()
    }

    pub fn create(&self, title: &str, approval_mode: ApprovalMode) -> Result<u64, String> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let clean = title.trim();
        let record = TaskRecord {
            title: if clean.is_empty() {
                format!("Task {id}")
            } else {
                clean.to_string()
            },
            approval_mode,
            entries: Vec::new(),
            always_allowed: BTreeSet::new(),
            history: Vec::new(),
            pending: HashMap::new(),
            cancel: Arc::new(AtomicBool::new(false)),
            running: false,
            stream_text: String::new(),
        };
        let mut guard = self.lock();
        if guard.len() >= MAX_TASKS {
            let Some(oldest) = guard.iter().find(|(_, t)| !t.running).map(|(k, _)| *k) else {
                return Err(format!(
                    "{MAX_TASKS} agent tasks are running; cancel one first."
                ));
            };
            guard.remove(&oldest);
        }
        guard.insert(id, record);
        Ok(id)
    }

    pub fn delete(&self, task_id: u64) {
        if let Some(mut task) = self.lock().remove(&task_id) {
            task.cancel.store(true, Ordering::Relaxed);
            task.release_pending();
        }
    }

    pub fn set_approval_mode(&self, task_id: u64, mode: ApprovalMode) {
        if let Some(task) = self.lock().get_mut(&task_id) {
            task.approval_mode = mode;
        }
    }

    pub fn cancel(&self, task_id: u64) {
        if let Some(task) = self.lock().get_mut(&task_id) {
            task.cancel.store(true, Ordering::Relaxed);
            task.release_pending();
        }
    }

    pub fn resolve_tool(
        &self,
        task_id: u64,
        call_id: &str,
        decision: ToolCallDecision,
        redirect: Option<String>,
    ) -> Result<(), String> {
        let mut guard = self.lock();
        let task = guard
            .get_mut(&task_id)
            .ok_or_else(|| "This agent task no longer exists.".to_string())?;
        let tx = task
            .pending
            .remove(call_id)
            .ok_or_else(|| "This tool call is no longer waiting for approval.".to_string())?;
        let resolved = match decision {
            ToolCallDecision::Approve => ToolDecision::Allow,
            ToolCallDecision::ApproveAlways => {
                if let Some(AgentEntry::Tool { name, .. }) = task.tool_entry_mut(call_id) {
                    let name = name.clone();
                    task.always_allowed.insert(name);
                }
                ToolDecision::Allow
            }
            ToolCallDecision::Reject => ToolDecision::Reject {
                message: redirect.filter(|m| !m.trim().is_empty()),
            },
        };
        let _ = tx.send(resolved);
        Ok(())
    }
}

pub struct AutonomousState {
    pub registry: Arc<TaskRegistry>,
    pub tasks: Vec<TaskSnapshot>,
    /// The open chat; `None` for a new chat, which the next message creates.
    pub selected_id: Option<u64>,
    /// The approval mode a new chat starts in.
    pub new_mode: ApprovalMode,
    pub task_mode_open: bool,
    /// The chat list is shown beside the conversation.
    pub chats_open: bool,
    /// The share of the pane the chat list takes, when it is beside the conversation.
    pub chats_split: ui::SplitState,
    /// The playbook skills are shown over the composer to pick from.
    pub skills_open: bool,
    pub prompt_text: String,
    pub skills: Vec<PlaybookSkill>,
    pub selected_skills: BTreeSet<String>,
    pub redirect_inputs: HashMap<String, String>,
    pub skills_loaded: bool,
    pub md: chat::MdCache,
}

impl Default for AutonomousState {
    fn default() -> Self {
        Self {
            registry: Arc::new(TaskRegistry::default()),
            tasks: Vec::new(),
            selected_id: None,
            new_mode: ApprovalMode::AskTargets,
            task_mode_open: false,
            chats_open: true,
            chats_split: ui::SplitState::new(0.24),
            skills_open: false,
            prompt_text: String::new(),
            skills: Vec::new(),
            selected_skills: BTreeSet::new(),
            redirect_inputs: HashMap::new(),
            skills_loaded: false,
            md: chat::MdCache::default(),
        }
    }
}

pub fn load_skills(app: &mut App) {
    let Some(host) = app.host.clone() else {
        return;
    };
    app.spawn(
        async move {
            let ws = host.workspace_dir.clone();
            tokio::task::spawn_blocking(move || list_playbook_skills(Some(&ws)))
                .await
                .unwrap_or_else(|_| list_playbook_skills(None))
        },
        |app, _, skills| {
            app.agent.autonomous.skills = skills;
            app.agent.autonomous.skills_loaded = true;
        },
    );
}

pub fn sync(app: &mut App) {
    let snapshots = app.agent.autonomous.registry.snapshots();
    app.agent.autonomous.tasks = snapshots;
    if let Some(sel) = app.agent.autonomous.selected_id
        && !app.agent.autonomous.tasks.iter().any(|t| t.id == sel)
    {
        app.agent.autonomous.selected_id = app.agent.autonomous.tasks.first().map(|t| t.id);
    }
}

fn notify_ui(ui: &Option<Proxy<App>>) {
    if let Some(proxy) = ui {
        proxy.send(|app: &mut App, _| sync(app));
    }
}

fn clip(text: &str, max: usize) -> String {
    if text.len() <= max {
        return text.to_string();
    }
    let mut end = max;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}\n[… {} more bytes]", &text[..end], text.len() - end)
}

fn client_proxy_addr(addr: SocketAddr) -> String {
    let ip = match addr.ip() {
        IpAddr::V4(ip) if ip.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(ip) if ip.is_unspecified() => IpAddr::V6(Ipv6Addr::LOCALHOST),
        ip => ip,
    };
    SocketAddr::new(ip, addr.port()).to_string()
}

/// Puts a chat with `entries` in the registry and opens it, as a run would have left it.
#[cfg(test)]
pub(super) fn seed_chat(
    app: &mut App,
    title: &str,
    entries: Vec<AgentEntry>,
    running: bool,
    stream_text: &str,
) -> u64 {
    let registry = Arc::clone(&app.agent.autonomous.registry);
    let id = registry
        .create(title, ApprovalMode::AskTargets)
        .unwrap_or_default();
    if let Some(task) = registry.lock().get_mut(&id) {
        task.entries = entries;
        task.running = running;
        task.stream_text = stream_text.to_string();
    }
    app.agent.autonomous.selected_id = Some(id);
    sync(app);
    id
}

pub fn delete_task(app: &mut App, task_id: u64) {
    app.agent.autonomous.registry.delete(task_id);
    sync(app);
}

pub fn cancel_task(app: &mut App, task_id: u64) {
    app.agent.autonomous.registry.cancel(task_id);
    sync(app);
}

pub fn set_task_mode(app: &mut App, task_id: u64, mode: ApprovalMode) {
    app.agent
        .autonomous
        .registry
        .set_approval_mode(task_id, mode);
    sync(app);
}

pub fn resolve_tool_call(app: &mut App, task_id: u64, call_id: String, decision: ToolCallDecision) {
    let redirect = if decision == ToolCallDecision::Reject {
        app.agent.autonomous.redirect_inputs.remove(&call_id)
    } else {
        app.agent.autonomous.redirect_inputs.remove(&call_id);
        None
    };
    if let Err(err) = app
        .agent
        .autonomous
        .registry
        .resolve_tool(task_id, &call_id, decision, redirect)
    {
        app.toast(Tone::Danger, err);
    }
    sync(app);
}

fn parse_prompt_and_goal(raw: &str) -> (String, Option<String>) {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix("/goal")
        && (rest.is_empty() || rest.starts_with(char::is_whitespace))
    {
        let goal = rest.trim();
        if !goal.is_empty() {
            return (goal.to_string(), Some(goal.to_string()));
        }
    }
    (trimmed.to_string(), None)
}

pub fn send_prompt(app: &mut App) {
    let raw = app.agent.autonomous.prompt_text.clone();
    let skills: Vec<String> = app
        .agent
        .autonomous
        .selected_skills
        .iter()
        .cloned()
        .collect();
    if send_turn(app, raw, skills) {
        app.agent.autonomous.prompt_text.clear();
        sync(app);
    }
}

/// Starts a turn of `raw` with the playbook `selected_skills` in the selected chat (a new
/// chat when none is), whatever the composer holds. False when nothing was sent.
fn send_turn(app: &mut App, raw: String, selected_skills: Vec<String>) -> bool {
    let (objective, goal) = parse_prompt_and_goal(&raw);
    if objective.is_empty() {
        return false;
    }
    let Some(host) = app.host.clone() else {
        app.toast(Tone::Danger, "Workspace is not open.");
        return false;
    };

    // Auto-create a task if none is selected yet.
    let task_id = match app.agent.autonomous.selected_id {
        Some(id) => id,
        None => {
            let fallback_title: String = objective.chars().take(48).collect();
            match app
                .agent
                .autonomous
                .registry
                .create(&fallback_title, app.agent.autonomous.new_mode)
            {
                Ok(id) => {
                    app.agent.autonomous.selected_id = Some(id);
                    id
                }
                Err(err) => {
                    app.toast(Tone::Danger, err);
                    return false;
                }
            }
        }
    };

    let registry = Arc::clone(&app.agent.autonomous.registry);
    let (history, cancel) = {
        let mut guard = registry.lock();
        let Some(task) = guard.get_mut(&task_id) else {
            app.toast(Tone::Danger, "Selected task no longer exists.");
            return false;
        };
        if task.running {
            app.toast(
                Tone::Warning,
                "Wait for the current turn to finish or cancel it first.",
            );
            return false;
        }
        task.running = true;
        task.stream_text.clear();
        task.cancel = Arc::new(AtomicBool::new(false));
        task.entries.push(AgentEntry::User {
            at_ms: now_ms(),
            text: raw.trim().to_string(),
            skills: selected_skills.clone(),
            goal: goal.clone(),
        });
        (task.history.clone(), Arc::clone(&task.cancel))
    };

    sync(app);

    let ui = app.ui.clone();
    host.runtime()
        .spawn(run_autonomous_task(AutonomousRunRequest {
            host: Arc::clone(&host),
            registry,
            ui,
            task_id,
            objective,
            goal,
            selected_skills,
            history,
            cancel,
        }));
    true
}

struct AutonomousRunRequest {
    host: Arc<Host>,
    registry: Arc<TaskRegistry>,
    ui: Option<Proxy<App>>,
    task_id: u64,
    objective: String,
    goal: Option<String>,
    selected_skills: Vec<String>,
    history: Vec<AgentMessage>,
    cancel: Arc<AtomicBool>,
}

fn build_approver(
    host: Arc<Host>,
    registry: Arc<TaskRegistry>,
    ui: Option<Proxy<App>>,
    task_id: u64,
) -> ToolApprover {
    Arc::new(move |call: ToolCall| {
        let host = Arc::clone(&host);
        let registry = Arc::clone(&registry);
        let ui = ui.clone();
        Box::pin(async move {
            let ruled = gate_tool_call(&host.store, &call.name, &call.arguments, "agent");
            let rx = {
                let mut guard = registry.lock();
                let Some(task) = guard.get_mut(&task_id) else {
                    return ToolDecision::Reject { message: None };
                };
                match evaluate_tool_gate(
                    ruled,
                    task.approval_mode,
                    &task.always_allowed,
                    &call.name,
                ) {
                    ToolGateOutcome::Allow => return ToolDecision::Allow,
                    ToolGateOutcome::Deny(msg) => {
                        return ToolDecision::Reject { message: Some(msg) };
                    }
                    ToolGateOutcome::Ask => {
                        let (tx, rx) = oneshot::channel();
                        task.pending.insert(call.id.clone(), tx);
                        task.set_tool(&call.id, ToolStatus::PendingApproval, None);
                        rx
                    }
                }
            };
            notify_ui(&ui);
            let decision = rx.await.unwrap_or(ToolDecision::Reject { message: None });
            if decision == ToolDecision::Allow {
                if let Some(task) = registry.lock().get_mut(&task_id) {
                    task.set_tool(&call.id, ToolStatus::Running, None);
                }
                notify_ui(&ui);
            }
            decision
        })
    })
}

async fn run_autonomous_task(req: AutonomousRunRequest) {
    let AutonomousRunRequest {
        host,
        registry,
        ui,
        task_id,
        objective,
        goal,
        selected_skills,
        history,
        cancel,
    } = req;
    let policy = host.scope.lock().await.for_operator();
    let vault = host.vault.lock().await.clone();
    let pacer = Arc::new(host.pacer.lock().await.clone());
    let proxy_url = host
        .proxy
        .lock()
        .await
        .as_ref()
        .map(|p| format!("http://{}", client_proxy_addr(p.addr)));

    let llm_cfg = match tokio::task::spawn_blocking({
        let host = Arc::clone(&host);
        move || settings::default_llm_config(&host)
    })
    .await
    .map_err(|e| e.to_string())
    .and_then(|res| res)
    {
        Ok(cfg) => cfg,
        Err(err) => {
            // Unreadable settings or secrets must stop the run, not quietly send it to a
            // keyless local model.
            if let Some(task) = registry.lock().get_mut(&task_id) {
                task.running = false;
                task.stream_text.clear();
                task.entries.push(AgentEntry::Finished {
                    at_ms: now_ms(),
                    reason: FinishReason::Error,
                    detail: format!("Agent settings could not be read: {err}"),
                });
            }
            notify_ui(&ui);
            return;
        }
    };

    let primary = match llm_cfg {
        Some(cfg) => LlmPoolEntry {
            id: "primary-desktop".to_string(),
            name: "Primary".to_string(),
            provider: cfg.provider.into(),
            base_url: cfg.base_url,
            model: cfg.model,
            api_key: (!cfg.api_key.trim().is_empty()).then_some(cfg.api_key),
            enabled: true,
            priority: 0,
        },
        None => LlmPoolEntry {
            id: "ollama-local".to_string(),
            name: "Ollama (local)".to_string(),
            provider: LlmProviderKind::Ollama,
            base_url: "http://127.0.0.1:11434/v1/chat/completions".to_string(),
            model: "llama3.1".to_string(),
            api_key: None,
            enabled: true,
            priority: 0,
        },
    };
    let entries = settings::llm_pool_entries(&host, primary);
    let pool = LlmPool::new(entries, host.llm_breakers.clone());

    let noise_raw = host
        .store
        .get_kv("noise_profile")
        .ok()
        .flatten()
        .unwrap_or_else(|| "balanced".to_string());
    let mut config = AutonomousConfig::new(format!("agent-task-{task_id}-{}", now_ms()))
        .with_workspace_dir(&host.workspace_dir);
    config.noise_profile = NoiseProfile::from_str_lossy(&noise_raw);
    config.max_history_messages = 80;
    if goal.is_some() {
        config.max_turns = GOAL_MAX_TURNS;
        config.max_total_tokens = GOAL_MAX_TOKENS;
    }

    let stream_reg = Arc::clone(&registry);
    let stream_ui = ui.clone();
    let event_reg = Arc::clone(&registry);
    let event_ui = ui.clone();

    let options = AutonomousRunOptions {
        history,
        workspace_dir: Some(host.workspace_dir.clone()),
        pacer: Some(pacer),
        selected_skills,
        goal,
        cancel: Some(cancel),
        approver: Some(build_approver(
            Arc::clone(&host),
            Arc::clone(&registry),
            ui.clone(),
            task_id,
        )),
        stream_callback: Some(Arc::new(move |chunk: AgentStreamChunk| {
            if chunk.delta_text.is_empty() {
                return;
            }
            if let Some(task) = stream_reg.lock().get_mut(&task_id) {
                task.stream_text.push_str(&chunk.delta_text);
                if task.stream_text.len() > MAX_STREAM_CHARS {
                    let drop_at = task.stream_text.len() - MAX_STREAM_CHARS;
                    let mut start = drop_at;
                    while !task.stream_text.is_char_boundary(start) {
                        start += 1;
                    }
                    task.stream_text.drain(..start);
                }
            }
            notify_ui(&stream_ui);
        })),
        on_event: Some(Arc::new(move |event| {
            if let Some(task) = event_reg.lock().get_mut(&task_id) {
                match event {
                    AgentRunEvent::Assistant { content } => {
                        task.stream_text.clear();
                        task.entries.push(AgentEntry::Assistant {
                            at_ms: now_ms(),
                            text: content,
                        });
                    }
                    AgentRunEvent::ToolCall { call } => {
                        task.stream_text.clear();
                        task.entries.push(AgentEntry::Tool {
                            at_ms: now_ms(),
                            call_id: call.id,
                            name: call.name,
                            arguments: call.arguments,
                            status: ToolStatus::Running,
                            result: None,
                        });
                    }
                    AgentRunEvent::ToolResult {
                        call_id,
                        result,
                        rejected,
                    } => {
                        let cancelled = task.cancel.load(Ordering::Relaxed);
                        let status = match (rejected, cancelled) {
                            (false, _) => ToolStatus::Done,
                            (true, true) => ToolStatus::Cancelled,
                            (true, false) => ToolStatus::Rejected,
                        };
                        if task.tool_entry_mut(&call_id).is_some() {
                            task.set_tool(
                                &call_id,
                                status,
                                Some(clip(&result, MAX_TOOL_RESULT_DISPLAY)),
                            );
                        }
                    }
                }
            }
            notify_ui(&event_ui);
        })),
        ..AutonomousRunOptions::default()
    };

    let ctx = AutonomousContext {
        policy: &policy,
        store: &host.store,
        blobs: Some(&host.blobs),
        bus: &host.bus,
        vault: &vault,
        vault_broker: None,
        proxy_url: proxy_url.as_deref(),
    };

    let outcome =
        run_autonomous_loop_with_options(&pool, &config, &objective, &ctx, &options).await;
    host.llm_breakers.save_to_store(&host.store);

    let finished = match &outcome {
        Ok(summary) => {
            let mut detail = format!(
                "{} turn(s), {} tool call(s), {} verified finding(s).",
                summary.turns_executed,
                summary.tool_calls_executed,
                summary.verified_findings.len()
            );
            if matches!(
                summary.stop_reason,
                StopReason::GoalAchieved | StopReason::GoalImpossible
            ) && !summary.final_answer.trim().is_empty()
            {
                detail = format!("{}\n\n{detail}", summary.final_answer);
            }
            AgentEntry::Finished {
                at_ms: now_ms(),
                reason: summary.stop_reason.into(),
                detail,
            }
        }
        Err(err) => AgentEntry::Finished {
            at_ms: now_ms(),
            reason: FinishReason::Error,
            detail: err.to_string(),
        },
    };

    if let Some(task) = registry.lock().get_mut(&task_id) {
        task.running = false;
        task.stream_text.clear();
        task.release_pending();
        if let Ok(summary) = outcome {
            task.history = summary.messages;
        }
        task.entries.push(finished);
    }
    notify_ui(&ui);
}

// ---- View ---------------------------------------------------------------------------------

/// Example prompts the empty chat offers; each uses tools the agent has.
const EXAMPLE_PROMPTS: [&str; 3] = [
    "List the in-scope hosts and the endpoints History has seen for each.",
    "Search History for requests that carry an object id and check them for IDOR between the two roles.",
    "/goal Verify the open findings with a proof-of-concept request each.",
];

fn fill_prompt(app: &mut App, words: String) {
    app.agent.autonomous.prompt_text = words;
}

/// Starts a new chat: the next message creates it.
fn new_chat(app: &mut App) {
    app.agent.autonomous.selected_id = None;
    app.agent.autonomous.prompt_text.clear();
}

/// Sends the last message of `task_id` again, after a turn that failed.
fn retry_last(app: &mut App, task_id: u64) {
    let last = app
        .agent
        .autonomous
        .tasks
        .iter()
        .find(|t| t.id == task_id)
        .and_then(|t| last_user_turn(&t.entries));
    if let Some((words, skills)) = last {
        app.agent.autonomous.selected_id = Some(task_id);
        send_turn(app, words, skills);
    }
}

/// The newest message the operator sent in `entries`, with the playbooks it went with: what
/// Retry sends again.
fn last_user_turn(entries: &[AgentEntry]) -> Option<(String, Vec<String>)> {
    entries.iter().rev().find_map(|e| match e {
        AgentEntry::User { text, skills, .. } => Some((text.clone(), skills.clone())),
        _ => None,
    })
}

/// The header actions: New chat, the chat list, and reloading the agent settings.
pub fn header_actions(app: &App, cx: &Cx) -> Vec<El<App>> {
    let a = &app.agent.autonomous;
    vec![
        ui::chrome_button("agent-auto-new-btn", "New chat", Builtin::SquarePen)
            .disabled(a.selected_id.is_none())
            .on_press(|app: &mut App, _| new_chat(app))
            .build(cx)
            .tooltip("New chat"),
        ui::chrome_button("agent-auto-chats", "Chats", Builtin::Sidebar)
            .disabled(a.tasks.is_empty())
            .on_press(|app: &mut App, _| {
                app.agent.autonomous.chats_open = !app.agent.autonomous.chats_open;
            })
            .build(cx)
            .tooltip(if a.chats_open {
                "Hide chats"
            } else {
                "Show chats"
            }),
        ui::chrome_button(
            "agent-reload-settings",
            "Reload agent settings",
            Builtin::Refresh,
        )
        .on_press(|app: &mut App, _| super::reload_all(app))
        .build(cx)
        .tooltip("Reload agent settings"),
    ]
}

/// A state in the words a chat list shows.
fn state_words(state: AgentTaskState) -> &'static str {
    match state {
        AgentTaskState::Idle => "Idle",
        AgentTaskState::Running => "Working",
        AgentTaskState::WaitingApproval => "Needs your approval",
    }
}

pub fn view(app: &App, cx: &Cx, width: f32) -> El<App> {
    let a = &app.agent.autonomous;
    let selected = a
        .selected_id
        .and_then(|id| a.tasks.iter().find(|t| t.id == id));
    let list_shown = a.chats_open && !a.tasks.is_empty();
    let size = Size::of(width);

    let out = if list_shown && size == Size::Compact {
        col()
            .key("agent-auto-root")
            .w_full()
            .grow(1.0)
            .h(0.0)
            .child(task_list(app, cx, true))
    } else if list_shown {
        let height = crate::shell::pane_body_size(app, cx, crate::panes::Pane::Agent)
            .map_or(0.0, |(_, h)| h);
        let split = ui::split(
            "agent-auto-split",
            "Resize chat list",
            &a.chats_split,
            (width, height),
        )
        .bounds(0.15, 0.5);
        let chat_w = split.layout().second.0;
        let split = split.build(
            cx,
            col()
                .key("agent-auto-sidebar")
                .fill(ui::color::well(cx.theme()))
                .child(task_list(app, cx, false)),
            conversation(app, cx, chat_w, selected),
            |s| &mut s.agent.autonomous.chats_split,
        );
        col()
            .key("agent-auto-root")
            .w_full()
            .grow(1.0)
            .h(0.0)
            .child(split)
    } else {
        col()
            .key("agent-auto-root")
            .w_full()
            .grow(1.0)
            .h(0.0)
            .child(conversation(app, cx, width, selected))
    };
    a.md.sweep();
    out
}

fn task_list(app: &App, cx: &Cx, compact: bool) -> El<App> {
    let a = &app.agent.autonomous;
    let rows = a
        .tasks
        .iter()
        .map(|task| {
            let task_id = task.id;
            chat::chat_row(
                cx,
                format!("agent-auto-task-row-{task_id}"),
                &task.title,
                state_words(task.state).to_string(),
                a.selected_id == Some(task_id),
                Rc::new(move |app: &mut App| {
                    app.agent.autonomous.selected_id = Some(task_id);
                    if compact {
                        app.agent.autonomous.chats_open = false;
                    }
                }),
                ui::icon_button(
                    cx,
                    &format!("agent-auto-del-{task_id}"),
                    "Delete chat",
                    Builtin::Trash,
                )
                .on_press(move |app: &mut App, _| delete_task(app, task_id))
                .build(cx)
                .tooltip("Delete chat"),
            )
        })
        .collect();
    chat::chat_list(cx, "agent-auto-tasks", rows)
}

/// The tool's target, for its folded row: the argument that names what it touches.
fn tool_target(arguments: &Value) -> String {
    const NAMED: [&str; 8] = [
        "url", "target", "host", "path", "query", "endpoint", "id", "name",
    ];
    if let Some(obj) = arguments.as_object() {
        for key in NAMED {
            if let Some(v) = obj.get(key) {
                return match v {
                    Value::String(s) => s.clone(),
                    other => other.to_string(),
                };
            }
        }
    }
    let flat = arguments.to_string();
    if flat == "{}" || flat == "null" {
        String::new()
    } else {
        flat.chars().take(120).collect()
    }
}

fn tool_status_words(status: ToolStatus) -> &'static str {
    match status {
        ToolStatus::PendingApproval => "Needs approval",
        ToolStatus::Running => "Running",
        ToolStatus::Done => "Done",
        ToolStatus::Rejected => "Denied",
        ToolStatus::Cancelled => "Cancelled",
    }
}

fn conversation(app: &App, cx: &Cx, width: f32, selected: Option<&TaskSnapshot>) -> El<App> {
    let a = &app.agent.autonomous;
    let running = selected.is_some_and(|task| task.state != AgentTaskState::Idle);

    let body = match selected {
        Some(task) if !task.entries.is_empty() || !task.stream_text.is_empty() => chat::transcript(
            cx,
            "agent-auto-transcript",
            width,
            turns(app, cx, width, task),
        ),
        _ => chat::empty_chat(
            cx,
            "agent-auto-empty",
            width,
            "What should the agent test?",
            &EXAMPLE_PROMPTS,
            fill_prompt,
        ),
    };

    let mode = selected.map_or(a.new_mode, |task| task.approval_mode);
    let mode_idx = ApprovalMode::ALL.iter().position(|&m| m == mode);
    let task_id = selected.map(|task| task.id);
    let mut controls = vec![
        ui::select("agent-auto-task-mode", "Approval mode")
            .options(ApprovalMode::ALL.map(ApprovalMode::label))
            .selected(mode_idx)
            .open(a.task_mode_open)
            .on_open(|app, open| app.agent.autonomous.task_mode_open = open)
            .on_choose(move |app, i| {
                if let Some(&mode) = ApprovalMode::ALL.get(i) {
                    match task_id {
                        Some(id) => set_task_mode(app, id, mode),
                        None => app.agent.autonomous.new_mode = mode,
                    }
                }
            })
            .build(cx),
    ];
    if !a.skills.is_empty() {
        let picked = a.selected_skills.len();
        let label = if picked == 0 {
            "Playbooks".to_string()
        } else {
            format!("Playbooks ({picked})")
        };
        controls.push(
            ui::button(cx, "agent-auto-skills-toggle", &label, Kind::Ghost)
                .icon(if a.skills_open {
                    Builtin::ChevronDown
                } else {
                    Builtin::ChevronRight
                })
                .on_press(|app: &mut App, _| {
                    app.agent.autonomous.skills_open = !app.agent.autonomous.skills_open;
                })
                .build(cx),
        );
    }
    let llm = app.agent.llm_label.clone().unwrap_or_else(|| {
        if app.agent.settings_loaded {
            "No model set in Settings".to_string()
        } else {
            "Loading model…".to_string()
        }
    });
    controls.push(
        text::caption(cx.theme(), llm.clone())
            .tooltip(llm)
            .min_w(0.0)
            .shrink(1.0),
    );
    if let Some(task) = selected
        && !task.always_allowed.is_empty()
    {
        let words = format!("Always allowed: {}", task.always_allowed.join(", "));
        controls.push(
            text::caption(cx.theme(), words.clone())
                .max_lines(1)
                .tooltip(words)
                .min_w(0.0)
                .shrink(1.0),
        );
    }

    let action = match selected.filter(|_| running) {
        Some(task) => {
            let id = task.id;
            chat::stop_button(cx, "agent-auto-composer-cancel", move |app| {
                cancel_task(app, id)
            })
        }
        None => chat::send_button(
            cx,
            "agent-auto-send",
            !a.prompt_text.trim().is_empty(),
            send_prompt,
        ),
    };

    let composer = chat::composer(
        cx,
        width,
        chat::Composer {
            key: "agent-auto-prompt",
            label: "Message the agent",
            value: a.prompt_text.clone(),
            placeholder: "Ask the agent to test something. Start with /goal to keep going until it is done.",
            on_change: |app, v| app.agent.autonomous.prompt_text = v,
            on_send: send_prompt,
            controls,
            action,
            chips: skill_chips(app, cx),
        },
    );

    col()
        .key("agent-auto-detail")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(body)
        .child(composer)
}

/// The playbook skills a message can carry, as chips over the composer.
fn skill_chips(app: &App, cx: &Cx) -> Option<El<App>> {
    let a = &app.agent.autonomous;
    if a.skills.is_empty() || !a.skills_open {
        return None;
    }
    let mut chips = wrap_row()
        .key("agent-auto-skills")
        .w_full()
        .gap(space::XS)
        .align(Align::Center);
    for skill in &a.skills {
        let on = a.selected_skills.contains(&skill.id);
        let id = skill.id.clone();
        chips = chips.child(
            ui::chip_toggle(
                cx,
                &format!("agent-auto-skill-{}", skill.id),
                &skill.name,
                on,
            )
            .on_change(move |app: &mut App, _, checked| {
                if checked {
                    app.agent.autonomous.selected_skills.insert(id.clone());
                } else {
                    app.agent.autonomous.selected_skills.remove(&id);
                }
            })
            .build(cx),
        );
    }
    Some(chips)
}

fn turns(app: &App, cx: &Cx, width: f32, task: &TaskSnapshot) -> Vec<El<App>> {
    let a = &app.agent.autonomous;
    let task_id = task.id;
    let idle = task.state == AgentTaskState::Idle;
    let last = task.entries.len().saturating_sub(1);
    let mut out = Vec::new();
    for (idx, entry) in task.entries.iter().enumerate() {
        match entry {
            AgentEntry::User {
                at_ms,
                text: words,
                skills,
                goal,
            } => {
                let mut meta: Vec<String> = Vec::new();
                if goal.is_some() {
                    meta.push("Goal".to_string());
                }
                meta.extend(skills.iter().map(|s| format!("/{s}")));
                out.push(chat::user_turn(
                    cx,
                    &format!("agent-auto-user-{idx}-{at_ms}"),
                    width,
                    words,
                    meta,
                ));
            }
            AgentEntry::Assistant { at_ms, text: words } => {
                let key = format!("agent-auto-assistant-{idx}-{at_ms}");
                out.push(chat::assistant_turn(cx, &a.md, &key, words));
                let reply_ends = !matches!(
                    task.entries.get(idx + 1),
                    Some(AgentEntry::Assistant { .. } | AgentEntry::Tool { .. })
                );
                if reply_ends && (idle || idx < last) {
                    out.push(chat::copy_reply(
                        cx,
                        &format!("agent-auto-copy-{idx}-{at_ms}"),
                        words,
                    ));
                }
            }
            AgentEntry::Tool {
                at_ms,
                call_id,
                name,
                arguments,
                status,
                result,
            } => {
                let key = format!("agent-auto-tool-{idx}-{at_ms}");
                let args = serde_json::to_string_pretty(arguments)
                    .unwrap_or_else(|_| arguments.to_string());
                let mut details = vec![("Input", args)];
                if let Some(res) = result {
                    details.push(("Output", res.clone()));
                }
                out.push(chat::tool_row(
                    app,
                    cx,
                    chat::ToolRow {
                        key,
                        name,
                        target: tool_target(arguments),
                        status: tool_status_words(*status),
                        tone: status.tone(),
                        details,
                    },
                ));
                if *status == ToolStatus::PendingApproval {
                    out.push(approval_row(app, cx, task_id, idx, call_id));
                }
            }
            AgentEntry::Finished {
                at_ms,
                reason,
                detail,
            } => {
                let key = format!("agent-auto-finished-{idx}-{at_ms}");
                let words = if detail.is_empty() {
                    reason.label().to_string()
                } else {
                    format!("{}: {detail}", reason.label())
                };
                match reason {
                    FinishReason::Error => {
                        let retry = (idle && idx == last).then(|| {
                            chat::retry_button(cx, "agent-auto-retry", move |app| {
                                retry_last(app, task_id)
                            })
                        });
                        out.push(chat::error_turn(cx, &key, &words, retry));
                    }
                    FinishReason::Answered => {}
                    _ => out.push(chat::notice(cx, &key, &words)),
                }
            }
        }
    }
    if !task.stream_text.is_empty() {
        out.push(chat::assistant_turn(
            cx,
            &a.md,
            &format!("agent-auto-stream-{task_id}"),
            &task.stream_text,
        ));
    } else if task.state == AgentTaskState::Running {
        out.push(chat::status_line(cx, "agent-auto-working", "Working…"));
    }
    out
}

/// Allow, Allow always or Deny for a tool call that waits, with a note for the agent when it
/// is denied.
fn approval_row(app: &App, cx: &Cx, task_id: u64, idx: usize, call_id: &str) -> El<App> {
    let tk = Tokens::of(cx.theme());
    let decide = |decision: ToolCallDecision| {
        let id = call_id.to_string();
        move |app: &mut App, _: &mut weft::Act| {
            resolve_tool_call(app, task_id, id.clone(), decision);
        }
    };
    let id_input = call_id.to_string();
    let redirect = app
        .agent
        .autonomous
        .redirect_inputs
        .get(call_id)
        .cloned()
        .unwrap_or_default();
    wrap_row()
        .key(format!("agent-auto-gate-{idx}"))
        .w_full()
        .gap(tk.gap)
        .align(Align::Center)
        .child(
            ui::button(
                cx,
                &format!("agent-auto-approve-{idx}"),
                "Allow",
                Kind::Primary,
            )
            .on_press(decide(ToolCallDecision::Approve))
            .build(cx),
        )
        .child(
            ui::button(
                cx,
                &format!("agent-auto-always-{idx}"),
                "Always allow",
                Kind::Quiet,
            )
            .on_press(decide(ToolCallDecision::ApproveAlways))
            .build(cx),
        )
        .child(
            ui::button(
                cx,
                &format!("agent-auto-reject-{idx}"),
                "Deny",
                Kind::Danger,
            )
            .on_press(decide(ToolCallDecision::Reject))
            .build(cx),
        )
        .child(
            ui::field(
                cx,
                &format!("agent-auto-redirect-{idx}"),
                "Note for the agent when denied",
                redirect,
            )
            .placeholder("Tell the agent what to do instead")
            .on_change(move |app: &mut App, _, v| {
                app.agent
                    .autonomous
                    .redirect_inputs
                    .insert(id_input.clone(), v);
            })
            .build(cx)
            .grow(1.0)
            .min_w(200.0),
        )
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use penta_core::{ApprovalRuleRecord, WorkspaceStore};
    use serde_json::json;

    use super::*;

    #[test]
    fn retry_resends_the_failed_turn_with_its_own_playbooks() {
        let entries = vec![
            AgentEntry::User {
                at_ms: 1,
                text: "old".into(),
                skills: vec!["a".into()],
                goal: None,
            },
            AgentEntry::User {
                at_ms: 2,
                text: "/goal check IDOR".into(),
                skills: vec!["owasp-api".into()],
                goal: Some("check IDOR".into()),
            },
            AgentEntry::Finished {
                at_ms: 3,
                reason: FinishReason::Error,
                detail: "refused".into(),
            },
        ];
        assert_eq!(
            last_user_turn(&entries),
            Some((
                "/goal check IDOR".to_string(),
                vec!["owasp-api".to_string()]
            ))
        );
        assert_eq!(last_user_turn(&entries[2..]), None);
    }

    #[test]
    fn approval_mode_and_saved_rules_gate_tool_calls() {
        let empty = BTreeSet::new();
        let allowed_set = BTreeSet::from(["http_request".to_string()]);

        // Auto allows target-reaching tools unless saved rule tightens.
        assert_eq!(
            evaluate_tool_gate(None, ApprovalMode::Auto, &empty, "http_request"),
            ToolGateOutcome::Allow
        );

        // AskTargets prompts for target-reaching tools, allows workspace-only tools.
        assert_eq!(
            evaluate_tool_gate(None, ApprovalMode::AskTargets, &empty, "http_request"),
            ToolGateOutcome::Ask
        );
        assert_eq!(
            evaluate_tool_gate(None, ApprovalMode::AskTargets, &empty, "search_traffic"),
            ToolGateOutcome::Allow
        );

        // ApproveAlways skips prompting for that tool when no rule tightens it.
        assert_eq!(
            evaluate_tool_gate(None, ApprovalMode::AskTargets, &allowed_set, "http_request"),
            ToolGateOutcome::Allow
        );

        // AskAll prompts even for workspace-only tools.
        assert_eq!(
            evaluate_tool_gate(None, ApprovalMode::AskAll, &empty, "search_traffic"),
            ToolGateOutcome::Ask
        );

        // Saved rules can only tighten: Deny always blocks, Ask always prompts (even in Auto
        // or always_allowed), and Allow never overrides AskTargets/AskAll.
        assert!(matches!(
            evaluate_tool_gate(
                Some(PolicyDecision::Deny {
                    reason: "no deletes".into()
                }),
                ApprovalMode::Auto,
                &allowed_set,
                "http_request",
            ),
            ToolGateOutcome::Deny(_)
        ));
        assert_eq!(
            evaluate_tool_gate(
                Some(PolicyDecision::RequireApproval {
                    reason: "confirm".into()
                }),
                ApprovalMode::Auto,
                &allowed_set,
                "http_request",
            ),
            ToolGateOutcome::Ask
        );
        assert_eq!(
            evaluate_tool_gate(
                Some(PolicyDecision::Allow),
                ApprovalMode::AskAll,
                &empty,
                "http_request",
            ),
            ToolGateOutcome::Ask
        );
    }

    #[test]
    fn gate_tool_call_integrates_with_workspace_approval_rules() {
        let store = WorkspaceStore::open_in_memory().expect("store");
        store
            .upsert_approval_rule(&ApprovalRuleRecord {
                id: "deny-delete".into(),
                name: "Block DELETE".into(),
                enabled: true,
                match_kind: "string".into(),
                pattern: "\"DELETE\"".into(),
                action: "deny".into(),
                created_at_ms: 1,
            })
            .expect("rule");

        let args = json!({ "method": "DELETE", "url": "http://127.0.0.1:3000/api/items/1" });
        let ruled = gate_tool_call(&store, "http_request", &args, "agent");
        assert!(matches!(
            evaluate_tool_gate(ruled, ApprovalMode::Auto, &BTreeSet::new(), "http_request"),
            ToolGateOutcome::Deny(_)
        ));
    }

    #[tokio::test]
    async fn task_registry_resolves_pending_tool_approval_and_records_always_allow() {
        let registry = TaskRegistry::default();
        let id = registry
            .create("Test IDOR", ApprovalMode::AskTargets)
            .expect("create");
        let (tx, rx) = oneshot::channel();
        {
            let mut guard = registry.lock();
            let task = guard.get_mut(&id).expect("task");
            task.running = true;
            task.entries.push(AgentEntry::Tool {
                at_ms: 1,
                call_id: "call-1".into(),
                name: "http_request".into(),
                arguments: json!({ "url": "http://127.0.0.1:3000" }),
                status: ToolStatus::PendingApproval,
                result: None,
            });
            task.pending.insert("call-1".into(), tx);
        }

        assert_eq!(
            registry.snapshots()[0].state,
            AgentTaskState::WaitingApproval
        );
        registry
            .resolve_tool(id, "call-1", ToolCallDecision::ApproveAlways, None)
            .expect("resolve");
        assert_eq!(rx.await.expect("decision"), ToolDecision::Allow);
        assert!(
            registry.snapshots()[0]
                .always_allowed
                .contains(&"http_request".to_string())
        );
    }
}

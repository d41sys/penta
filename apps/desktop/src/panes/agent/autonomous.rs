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
use tokio::sync::oneshot;
use weft::kit::{Banner, Textarea, Tone};
use weft::{Align, Builtin, Cx, El, Proxy, Role, col, el, row, wrap_row};

use super::settings;
use crate::App;
use crate::backend::approval_gate::gate_tool_call;
use crate::host::{Host, now_ms};
use crate::ui::{self, Kind, Size, Tokens, color, space, text};

const MAX_TASKS: usize = 50;
const MAX_TOOL_RESULT_DISPLAY: usize = 16 * 1024;
const MAX_STREAM_CHARS: usize = 64 * 1024;
const GOAL_MAX_TURNS: usize = 40;
const GOAL_MAX_TOKENS: u64 = 600_000;
const SIDEBAR_W: f32 = 240.0;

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
    pub selected_id: Option<u64>,
    pub new_title: String,
    pub new_mode: ApprovalMode,
    pub new_mode_open: bool,
    pub task_mode_open: bool,
    pub task_picker_open: bool,
    pub prompt_text: String,
    pub skills: Vec<PlaybookSkill>,
    pub selected_skills: BTreeSet<String>,
    pub redirect_inputs: HashMap<String, String>,
    pub skills_loaded: bool,
}

impl Default for AutonomousState {
    fn default() -> Self {
        Self {
            registry: Arc::new(TaskRegistry::default()),
            tasks: Vec::new(),
            selected_id: None,
            new_title: String::new(),
            new_mode: ApprovalMode::AskTargets,
            new_mode_open: false,
            task_mode_open: false,
            task_picker_open: false,
            prompt_text: String::new(),
            skills: Vec::new(),
            selected_skills: BTreeSet::new(),
            redirect_inputs: HashMap::new(),
            skills_loaded: false,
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

pub fn create_task(app: &mut App) {
    let title = app.agent.autonomous.new_title.clone();
    let mode = app.agent.autonomous.new_mode;
    match app.agent.autonomous.registry.create(&title, mode) {
        Ok(id) => {
            app.agent.autonomous.new_title.clear();
            app.agent.autonomous.selected_id = Some(id);
            sync(app);
        }
        Err(err) => app.toast(Tone::Danger, err),
    }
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
    let (objective, goal) = parse_prompt_and_goal(&raw);
    if objective.is_empty() {
        return;
    }
    let Some(host) = app.host.clone() else {
        app.toast(Tone::Danger, "Workspace is not open.");
        return;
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
                    return;
                }
            }
        }
    };

    let selected_skills: Vec<String> = app
        .agent
        .autonomous
        .selected_skills
        .iter()
        .cloned()
        .collect();
    let registry = Arc::clone(&app.agent.autonomous.registry);
    let (history, cancel) = {
        let mut guard = registry.lock();
        let Some(task) = guard.get_mut(&task_id) else {
            app.toast(Tone::Danger, "Selected task no longer exists.");
            return;
        };
        if task.running {
            app.toast(
                Tone::Warning,
                "Wait for the current turn to finish or cancel it first.",
            );
            return;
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

    app.agent.autonomous.prompt_text.clear();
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

pub fn view(app: &App, cx: &Cx, size: Size) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let a = &app.agent.autonomous;

    let mode_idx = ApprovalMode::ALL.iter().position(|&m| m == a.new_mode);
    // One row; only a compact pane puts the title on a line of its own.
    let title_field = ui::field(
        cx,
        "agent-auto-new-title",
        "New task title",
        a.new_title.clone(),
    )
    .placeholder("Task title (e.g. Check invoice access across roles)")
    .on_change(|app: &mut App, _, v| app.agent.autonomous.new_title = v)
    .on_submit(|app: &mut App, _| create_task(app))
    .build(cx)
    .grow(1.0)
    .min_w(0.0);
    let create_controls = row()
        .shrink(0.0)
        .gap(tk.gap)
        .align(Align::Center)
        .child(
            ui::select("agent-auto-new-mode", "Approval mode")
                .options(ApprovalMode::ALL.map(ApprovalMode::label))
                .selected(mode_idx)
                .open(a.new_mode_open)
                .on_open(|app, open| app.agent.autonomous.new_mode_open = open)
                .on_choose(|app, i| {
                    if let Some(&mode) = ApprovalMode::ALL.get(i) {
                        app.agent.autonomous.new_mode = mode;
                    }
                })
                .build(cx),
        )
        .child(
            ui::button(cx, "agent-auto-new-btn", "New task", Kind::Quiet)
                .icon(Builtin::Plus)
                .on_press(|app: &mut App, _| create_task(app))
                .build(cx),
        );
    let create_bar = if size == Size::Compact {
        col()
            .key("agent-auto-create-bar")
            .w_full()
            .shrink(0.0)
            .pad_xy(tk.inset, space::SM)
            .gap(tk.gap)
            .child(title_field.w_full())
            .child(create_controls)
    } else {
        row()
            .key("agent-auto-create-bar")
            .w_full()
            .shrink(0.0)
            .pad_xy(tk.inset, space::SM)
            .gap(tk.gap)
            .align(Align::Center)
            .child(title_field)
            .child(create_controls)
    };

    let selected = a
        .selected_id
        .and_then(|id| a.tasks.iter().find(|t| t.id == id));

    let body = if size == Size::Compact {
        compact_body(app, cx, selected)
    } else {
        row()
            .key("agent-auto-split")
            .w_full()
            .grow(1.0)
            .h(0.0)
            .child(task_sidebar(app, cx))
            .child(ui::vdivider(t))
            .child(task_detail(app, cx, selected))
    };

    col()
        .key("agent-auto-root")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(create_bar)
        .child(ui::divider(t))
        .child(body)
}

fn compact_body(app: &App, cx: &Cx, selected: Option<&TaskSnapshot>) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let a = &app.agent.autonomous;

    let mut content = col().key("agent-auto-compact").w_full().grow(1.0).h(0.0);
    if !a.tasks.is_empty() {
        let labels: Vec<String> = a
            .tasks
            .iter()
            .map(|task| format!("#{} {} ({})", task.id, task.title, task.state.label()))
            .collect();
        let ids: Vec<u64> = a.tasks.iter().map(|t| t.id).collect();
        let sel_idx = a
            .selected_id
            .and_then(|id| ids.iter().position(|&x| x == id));
        let sel_id = a.selected_id;
        content = content
            .child(
                row()
                    .key("agent-auto-compact-picker")
                    .w_full()
                    .shrink(0.0)
                    .pad_xy(tk.inset, space::SM)
                    .gap(tk.gap)
                    .align(Align::Center)
                    .child(
                        ui::select("agent-auto-task-select", "Select task")
                            .options(labels)
                            .selected(sel_idx)
                            .open(a.task_picker_open)
                            .on_open(|app, open| app.agent.autonomous.task_picker_open = open)
                            .on_choose(move |app, i| {
                                if let Some(&id) = ids.get(i) {
                                    app.agent.autonomous.selected_id = Some(id);
                                }
                            })
                            .build(cx),
                    )
                    .child(el().grow(1.0))
                    .children(sel_id.map(|id| {
                        ui::icon_button(
                            cx,
                            "agent-auto-compact-delete",
                            "Delete task",
                            Builtin::Trash,
                        )
                        .on_press(move |app: &mut App, _| delete_task(app, id))
                        .build(cx)
                    })),
            )
            .child(ui::divider(t));
    }
    content.child(task_detail(app, cx, selected))
}

fn task_sidebar(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let a = &app.agent.autonomous;

    let count = format!("{}", a.tasks.len());
    let header = ui::section_header(
        cx,
        "agent-auto-tasks-head",
        "Tasks",
        [text::caption(t, count.clone()).tooltip(count).min_w(0.0)],
    );

    let list_body = if a.tasks.is_empty() {
        ui::empty_state(
            cx,
            "agent-auto-tasks-empty",
            "No tasks yet",
            Some("Create a task above or send a prompt to start."),
            None,
        )
    } else {
        let mut rows = col()
            .key("agent-auto-tasks-list")
            .w_full()
            .pad_xy(space::SM, space::SM)
            .gap(space::XS);
        for task in &a.tasks {
            let active = a.selected_id == Some(task.id);
            let task_id = task.id;
            let mut item = row()
                .key(format!("agent-auto-task-row-{task_id}"))
                .role(Role::ListItem)
                .selected(active)
                .focusable()
                .focus_ring(t.colors.focus_ring)
                .w_full()
                .pad_xy(space::SM, space::SM)
                .gap(space::SM)
                .radius(tk.radius.control)
                .align(Align::Center)
                .hover_fill(color::hover(t))
                .on_press(move |app: &mut App| app.agent.autonomous.selected_id = Some(task_id))
                .child(
                    col()
                        .grow(1.0)
                        .min_w(0.0)
                        .gap(space::XXS)
                        .child(
                            text::body_strong(t, task.title.clone())
                                .tooltip(task.title.clone())
                                .min_w(0.0),
                        )
                        .child(
                            row()
                                .gap(space::XS)
                                .align(Align::Center)
                                .child(text::caption(t, format!("#{task_id}")))
                                .child(ui::tag(cx, task.state.label(), task.state.tone())),
                        ),
                )
                .child(
                    ui::icon_button(
                        cx,
                        &format!("agent-auto-del-{task_id}"),
                        "Delete task",
                        Builtin::Trash,
                    )
                    .on_press(move |app: &mut App, _| delete_task(app, task_id))
                    .build(cx),
                );
            if active {
                item = item.fill(color::selection(t));
            }
            rows = rows.child(item);
        }
        col()
            .key("agent-auto-tasks-scroll")
            .w_full()
            .grow(1.0)
            .h(0.0)
            .scroll_y()
            .child(rows)
    };

    col()
        .key("agent-auto-sidebar")
        .w(SIDEBAR_W)
        .shrink(0.0)
        .h_full()
        .child(header)
        .child(list_body)
}

fn task_detail(app: &App, cx: &Cx, selected: Option<&TaskSnapshot>) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let a = &app.agent.autonomous;

    let mut panel = col().key("agent-auto-detail").grow(1.0).min_w(0.0).h_full();

    if let Some(task) = selected {
        let task_id = task.id;
        let running = task.state != AgentTaskState::Idle;
        let mode_idx = ApprovalMode::ALL
            .iter()
            .position(|&m| m == task.approval_mode);
        let header = ui::section_header(
            cx,
            "agent-auto-task-head",
            &task.title,
            [
                ui::tag(cx, task.state.label(), task.state.tone()),
                ui::select("agent-auto-task-mode", "Task approval mode")
                    .options(ApprovalMode::ALL.map(ApprovalMode::label))
                    .selected(mode_idx)
                    .open(a.task_mode_open)
                    .on_open(|app, open| app.agent.autonomous.task_mode_open = open)
                    .on_choose(move |app, i| {
                        if let Some(&mode) = ApprovalMode::ALL.get(i) {
                            set_task_mode(app, task_id, mode);
                        }
                    })
                    .build(cx),
                ui::button(cx, "agent-auto-cancel", "Cancel", Kind::Danger)
                    .disabled(!running)
                    .on_press(move |app: &mut App, _| cancel_task(app, task_id))
                    .build(cx),
            ],
        );
        panel = panel.child(header);

        if !task.always_allowed.is_empty() {
            let mut bar = wrap_row()
                .w_full()
                .shrink(0.0)
                .pad_xy(tk.inset, space::XS)
                .gap(space::XS)
                .align(Align::Center)
                .child(text::caption(t, "Always allowed:"));
            for tool_name in &task.always_allowed {
                bar = bar.child(ui::tag(cx, tool_name.clone(), Tone::Neutral));
            }
            panel = panel.child(bar).child(ui::divider(t));
        }

        let transcript = if task.entries.is_empty() && task.stream_text.is_empty() {
            shrinkable(ui::empty_state(
                cx,
                "agent-auto-transcript-empty",
                "No messages yet",
                Some(
                    "Describe what to test below, attach playbook skills, or start with /goal to run until the objective is reached.",
                ),
                None,
            ))
        } else {
            let mut feed = col()
                .key("agent-auto-feed")
                .w_full()
                .pad_xy(tk.inset, tk.block)
                .gap(tk.block);

            for (idx, entry) in task.entries.iter().enumerate() {
                feed = feed.child(entry_view(app, cx, task_id, idx, entry));
            }

            if !task.stream_text.is_empty() {
                feed = feed.child(
                    col()
                        .key("agent-auto-stream")
                        .w_full()
                        .shrink(0.0)
                        .pad_xy(space::MD, space::SM)
                        .gap(space::XS)
                        .radius(tk.radius.control)
                        .fill(color::well(t))
                        .child(ui::tag(cx, "Streaming…", Tone::Accent))
                        .child(text::body(t, task.stream_text.clone())),
                );
            }

            col()
                .key("agent-auto-transcript-scroll")
                .w_full()
                .grow(1.0)
                .h(0.0)
                .scroll_y()
                .child(feed)
        };
        panel = panel.child(transcript);
    } else {
        panel = panel.child(shrinkable(ui::empty_state(
            cx,
            "agent-auto-no-selection",
            "Autonomous Agent",
            Some(
                "Create or select a task, attach OWASP/PTES playbook skills, and send an objective. Tool calls are checked against scope and approval rules.",
            ),
            None,
        )));
    }

    panel
        .child(ui::divider(t))
        .child(composer_view(app, cx, selected))
}

/// An empty state that gives up its height to the composer below it in a short window,
/// scrolling instead of pushing the composer out of the island.
fn shrinkable(empty: El<App>) -> El<App> {
    col().w_full().grow(1.0).h(0.0).scroll_y().child(empty)
}

fn entry_view(app: &App, cx: &Cx, task_id: u64, idx: usize, entry: &AgentEntry) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);

    match entry {
        AgentEntry::User {
            at_ms,
            text: body,
            skills,
            goal,
        } => {
            let mut meta = wrap_row()
                .w_full()
                .gap(space::XS)
                .align(Align::Center)
                .child(text::body_strong(t, "Operator"));
            if let Some(g) = goal {
                meta = meta.child(ui::tag(cx, format!("Goal: {g}"), Tone::Accent));
            }
            for skill in skills {
                meta = meta.child(ui::tag(cx, format!("/{skill}"), Tone::Neutral));
            }
            col()
                .key(format!("agent-auto-user-{idx}-{at_ms}"))
                .w_full()
                .shrink(0.0)
                .gap(space::XS)
                .child(meta)
                .child(text::body(t, body.clone()))
                .child(ui::divider(t))
        }
        AgentEntry::Assistant { at_ms, text: body } => col()
            .key(format!("agent-auto-assistant-{idx}-{at_ms}"))
            .w_full()
            .shrink(0.0)
            .pad_xy(space::MD, space::SM)
            .gap(space::XS)
            .radius(tk.radius.control)
            .fill(color::well(t))
            .child(text::body_strong(t, "Agent"))
            .child(text::body(t, body.clone())),
        AgentEntry::Tool {
            at_ms,
            call_id,
            name,
            arguments,
            status,
            result,
        } => {
            let args_pretty =
                serde_json::to_string_pretty(arguments).unwrap_or_else(|_| arguments.to_string());
            let mut card = col()
                .key(format!("agent-auto-tool-{idx}-{at_ms}"))
                .w_full()
                .shrink(0.0)
                .pad_xy(space::MD, space::SM)
                .gap(space::SM)
                .radius(tk.radius.control)
                .fill(color::well(t))
                .child(
                    row()
                        .w_full()
                        .gap(tk.gap)
                        .align(Align::Center)
                        .child(
                            text::data(t, name.clone())
                                .tooltip(name.clone())
                                .min_w(0.0)
                                .shrink(1.0),
                        )
                        .child(ui::tag(cx, status.label(), status.tone())),
                )
                .child(text::caption(t, "Arguments"))
                .child(text::body(t, args_pretty).family(weft::Family::Mono));

            if let Some(res) = result {
                card = card
                    .child(text::caption(t, "Result"))
                    .child(text::body(t, res.clone()).family(weft::Family::Mono));
            }

            if *status == ToolStatus::PendingApproval {
                let id_approve = call_id.clone();
                let id_always = call_id.clone();
                let id_reject = call_id.clone();
                let id_input = call_id.clone();
                let redirect_val = app
                    .agent
                    .autonomous
                    .redirect_inputs
                    .get(call_id)
                    .cloned()
                    .unwrap_or_default();

                card = card
                    .child(
                        Banner::new(
                            format!("agent-auto-gate-banner-{idx}"),
                            Tone::Warning,
                            format!("Approval required before running `{name}`."),
                        )
                        .build(cx),
                    )
                    .child(
                        wrap_row()
                            .w_full()
                            .gap(tk.gap)
                            .align(Align::Center)
                            .child(
                                ui::button(
                                    cx,
                                    &format!("agent-auto-approve-{idx}"),
                                    "Approve",
                                    Kind::Primary,
                                )
                                .on_press(move |app: &mut App, _| {
                                    resolve_tool_call(
                                        app,
                                        task_id,
                                        id_approve.clone(),
                                        ToolCallDecision::Approve,
                                    );
                                })
                                .build(cx),
                            )
                            .child(
                                ui::button(
                                    cx,
                                    &format!("agent-auto-always-{idx}"),
                                    "Approve Always",
                                    Kind::Quiet,
                                )
                                .on_press(move |app: &mut App, _| {
                                    resolve_tool_call(
                                        app,
                                        task_id,
                                        id_always.clone(),
                                        ToolCallDecision::ApproveAlways,
                                    );
                                })
                                .build(cx),
                            )
                            .child(
                                ui::field(
                                    cx,
                                    &format!("agent-auto-redirect-{idx}"),
                                    "Redirect message",
                                    redirect_val,
                                )
                                .placeholder("Optional guidance on reject…")
                                .on_change(move |app: &mut App, _, v| {
                                    app.agent
                                        .autonomous
                                        .redirect_inputs
                                        .insert(id_input.clone(), v);
                                })
                                .build(cx)
                                .grow(1.0)
                                .min_w(160.0),
                            )
                            .child(
                                ui::button(
                                    cx,
                                    &format!("agent-auto-reject-{idx}"),
                                    "Reject",
                                    Kind::Danger,
                                )
                                .on_press(move |app: &mut App, _| {
                                    resolve_tool_call(
                                        app,
                                        task_id,
                                        id_reject.clone(),
                                        ToolCallDecision::Reject,
                                    );
                                })
                                .build(cx),
                            ),
                    );
            }
            card
        }
        AgentEntry::Finished {
            at_ms,
            reason,
            detail,
        } => {
            let msg = if detail.is_empty() {
                reason.label().to_string()
            } else {
                format!("{}: {detail}", reason.label())
            };
            Banner::new(
                format!("agent-auto-finished-{idx}-{at_ms}"),
                reason.tone(),
                msg,
            )
            .build(cx)
        }
    }
}

fn composer_view(app: &App, cx: &Cx, selected: Option<&TaskSnapshot>) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let a = &app.agent.autonomous;
    let running = selected.is_some_and(|task| task.state != AgentTaskState::Idle);

    let mut skills_bar = wrap_row()
        .key("agent-auto-skills")
        .w_full()
        .shrink(0.0)
        .gap(space::XS)
        .align(Align::Center)
        .child(text::caption(t, "Playbook skills:"));
    for skill in &a.skills {
        let on = a.selected_skills.contains(&skill.id);
        let id = skill.id.clone();
        skills_bar = skills_bar.child(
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

    let llm_label = app
        .agent
        .llm_label
        .as_deref()
        .unwrap_or("ollama / llama3.1");

    let mut box_col = col()
        .key("agent-auto-composer")
        .w_full()
        .shrink(0.0)
        .pad_xy(tk.inset, tk.block)
        .gap(space::SM);
    if !a.skills.is_empty() {
        box_col = box_col.child(skills_bar);
    }

    box_col
        .child(
            Textarea::new(
                "agent-auto-prompt",
                "Autonomous agent prompt",
                a.prompt_text.clone(),
            )
            .placeholder("Describe what to test… Prefix with /goal to keep working until achieved.")
            .min_height(tk.control_h * 2.5)
            .on_change(|app: &mut App, _, v| app.agent.autonomous.prompt_text = v)
            .build(cx),
        )
        .child(
            row()
                .w_full()
                .gap(tk.gap)
                .align(Align::Center)
                .child(
                    text::data_muted(t, llm_label.to_string())
                        .tooltip(llm_label.to_string())
                        .min_w(0.0)
                        .shrink(1.0),
                )
                .child(el().grow(1.0))
                .children(selected.filter(|_| running).map(|task| {
                    let id = task.id;
                    ui::button(cx, "agent-auto-composer-cancel", "Cancel", Kind::Danger)
                        .on_press(move |app: &mut App, _| cancel_task(app, id))
                        .build(cx)
                }))
                .child(
                    ui::button(cx, "agent-auto-send", "Send", Kind::Primary)
                        .disabled(running || a.prompt_text.trim().is_empty())
                        .on_press(|app: &mut App, _| send_prompt(app))
                        .build(cx),
                ),
        )
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use penta_core::{ApprovalRuleRecord, WorkspaceStore};
    use serde_json::json;

    use super::*;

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

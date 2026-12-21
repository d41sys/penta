//! Running a chat on a model provider: the chat state the views read, sending a message
//! (`agent::run_autonomous_loop_with_options` through the failover pool), the tool
//! approval gate (`crate::backend::approval_gate::gate_tool_call` and a oneshot), streaming,
//! and saving the chat when a turn ends.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use agent::{
    AgentLoopError, AgentMessage, AgentRunEvent, AgentStreamChunk, AutonomousConfig,
    AutonomousContext, AutonomousRunOptions, ContextDocument, LlmPoolEntry, LlmProviderKind,
    ModelRole, PlaybookSkill, StopReason, ToolApproval, ToolApprover, ToolCall, ToolDecision,
    list_playbook_skills, run_autonomous_loop_with_options,
};
use agent::{ToolGateOutcome, decide_tool_call, evaluate_tool_gate};
use policy::{NoiseProfile, PolicyDecision};
use tokio::sync::oneshot;
use weft::Proxy;
use weft::kit::Tone;

use super::backend::provider_error_words;
use super::chats::{ChatRow, ChatView, TaskRegistry};
use super::limits::RunLimits;
use super::model::{AgentEntry, Backend, ChatId, FinishReason, Setup, ToolStatus, tool_target};
use super::settings::{self, LlmKind};
use super::{acp, chat, composer, list, mentor, meter, side};
use crate::App;
use crate::backend::approval_gate::gate_tool_call;
use crate::host::{Host, now_ms};

/// The model a send falls back to when no provider is linked: a local Ollama's.
pub(super) const FALLBACK_MODEL: &str = "llama3.1";
const MAX_TOOL_RESULT_DISPLAY: usize = 16 * 1024;
const MAX_STREAM_CHARS: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToolCallDecision {
    Approve,
    ApproveAlways,
    /// Allow the call and lift the taint the run is under.
    ApproveAndClearTaint,
    Reject,
}

/// What the chat views read: the chats as of the last [`sync`], and the composer's and the
/// list's own state.
pub struct AutonomousState {
    pub registry: Arc<TaskRegistry>,
    pub rows: Vec<ChatRow>,
    /// The open chat; `None` for a new chat, which the next message creates.
    pub selected_id: Option<ChatId>,
    pub open: Option<ChatView>,
    /// How a new chat starts, until the first message makes it a chat of its own.
    pub draft: Setup,
    /// The saved chats of the workspace were read.
    pub loaded: bool,
    pub loading: bool,
    /// The chat list is shown beside the conversation.
    pub chats_open: bool,
    /// The share of the pane the chat list takes, when it is beside the conversation.
    pub chats_split: ui::SplitState,
    pub prompt_text: String,
    pub skills: Vec<PlaybookSkill>,
    pub skills_loaded: bool,
    pub redirect_inputs: HashMap<String, String>,
    /// The note typed for an agent of a tree, by chat and agent.
    pub steer_inputs: HashMap<(ChatId, agent::AgentId), String>,
    pub md: chat::MdCache,
    pub composer: composer::ComposerState,
    pub list: list::ListState,
    pub meter: meter::Meter,
}

impl Default for AutonomousState {
    fn default() -> Self {
        Self {
            registry: Arc::new(TaskRegistry::default()),
            rows: Vec::new(),
            selected_id: None,
            open: None,
            draft: Setup::default(),
            loaded: false,
            loading: false,
            chats_open: true,
            chats_split: ui::SplitState::new(0.26),
            prompt_text: String::new(),
            skills: Vec::new(),
            skills_loaded: false,
            redirect_inputs: HashMap::new(),
            steer_inputs: HashMap::new(),
            md: chat::MdCache::default(),
            composer: composer::ComposerState::default(),
            list: list::ListState::default(),
            meter: meter::Meter::default(),
        }
    }
}

impl AutonomousState {
    /// The setup of the open chat, or the draft a new chat starts from.
    pub fn setup(&self) -> &Setup {
        self.open.as_ref().map_or(&self.draft, |c| &c.setup)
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

/// Reads the saved chats of the workspace once.
pub fn load_saved(app: &mut App) {
    let Some(host) = app.host.clone() else {
        return;
    };
    if app.agent.autonomous.loaded || app.agent.autonomous.loading {
        return;
    }
    app.agent.autonomous.loading = true;
    let registry = Arc::clone(&app.agent.autonomous.registry);
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || registry.load(&host.store))
                .await
                .map_err(|e| e.to_string())?
        },
        |app, _, result| {
            app.agent.autonomous.loading = false;
            app.agent.autonomous.loaded = true;
            if let Err(err) = result {
                app.toast(Tone::Danger, format!("Saved chats: {err}"));
            }
            sync(app);
        },
    );
}

/// Brings the views up to date with the registry.
pub fn sync(app: &mut App) {
    let a = &mut app.agent.autonomous;
    a.rows = a.registry.rows();
    if let Some(sel) = a.selected_id
        && !a.rows.iter().any(|r| r.meta.id == sel)
    {
        a.selected_id = None;
    }
    a.open = a.selected_id.and_then(|id| a.registry.view(id));
    // An ACP agent's pending permissions are held by the bridge, not by the chat.
    if let (Some(open), Some(id)) = (&mut a.open, app.agent.acp.chat_id)
        && open.meta.id == id
        && !app.agent.acp.permissions.is_empty()
    {
        open.state = super::model::AgentTaskState::WaitingApproval;
    }
    list::refresh_matches(app);
}

/// Streamed text changed in chat `id`: refreshes just that, not the whole chat.
fn sync_stream(app: &mut App, id: ChatId) {
    let text = app
        .agent
        .autonomous
        .registry
        .lock()
        .get(&id)
        .map(|t| t.stream_text.clone());
    if let (Some(open), Some(text)) = (&mut app.agent.autonomous.open, text)
        && open.meta.id == id
    {
        open.stream_text = text;
    }
}

enum Refresh {
    /// A chunk of streamed text.
    Stream,
    /// A message, a tool call or its result, or the end of the turn.
    Chat,
    /// The turn ended: the next request is counted again too.
    Done,
}

fn notify_ui(ui: &Option<Proxy<App>>, id: ChatId, what: Refresh) {
    if let Some(proxy) = ui {
        proxy.send(move |app: &mut App, act| match what {
            Refresh::Stream => sync_stream(app, id),
            Refresh::Chat => {
                sync(app);
                if app
                    .agent
                    .autonomous
                    .open
                    .as_ref()
                    .is_some_and(|o| o.state == super::model::AgentTaskState::WaitingApproval)
                {
                    app.notify_agent(
                        act,
                        "Agent needs approval",
                        "Review the pending tool call in Penta Agent.",
                        true,
                    );
                }
            }
            Refresh::Done => {
                sync(app);
                meter::refresh(app);
                app.notify_agent(
                    act,
                    "Agent turn finished",
                    "Penta Agent completed its turn.",
                    false,
                );
            }
        });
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

pub(super) fn client_proxy_addr(addr: SocketAddr) -> String {
    let ip = match addr.ip() {
        IpAddr::V4(ip) if ip.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(ip) if ip.is_unspecified() => IpAddr::V6(Ipv6Addr::LOCALHOST),
        ip => ip,
    };
    SocketAddr::new(ip, addr.port()).to_string()
}

// ---- Chats --------------------------------------------------------------------------------

/// Saves chat `id` with the workspace, off the UI thread.
pub fn persist(app: &mut App, id: ChatId) {
    let Some(host) = app.host.clone() else {
        return;
    };
    let registry = Arc::clone(&app.agent.autonomous.registry);
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || registry.save(&host.store, id))
                .await
                .map_err(|e| e.to_string())?
        },
        |app, _, result| {
            if let Err(err) = result {
                app.toast(Tone::Danger, format!("The chat was not saved: {err}"));
            }
        },
    );
}

/// Starts a new chat: the next message creates it, set up as the open one is.
pub fn new_chat(app: &mut App) {
    let a = &mut app.agent.autonomous;
    if let Some(open) = &a.open {
        a.draft = Setup {
            mode: open.setup.mode,
            backend: open.setup.backend.clone(),
            effort: open.setup.effort,
            approval: open.setup.approval,
            ..Setup::default()
        };
    }
    a.selected_id = None;
    a.prompt_text.clear();
    sync(app);
    meter::refresh(app);
}

pub fn select_chat(app: &mut App, id: ChatId) {
    app.agent.autonomous.selected_id = Some(id);
    app.agent.autonomous.composer.reset_panels();
    sync(app);
    meter::refresh(app);
}

pub fn delete_chat(app: &mut App, id: ChatId) {
    app.agent.autonomous.registry.delete(id);
    if app.agent.acp.chat_id == Some(id) {
        acp::stop_session(app);
    }
    sync(app);
    meter::refresh(app);
    let Some(host) = app.host.clone() else {
        return;
    };
    let registry = Arc::clone(&app.agent.autonomous.registry);
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || registry.forget(&host.store, id))
                .await
                .map_err(|e| e.to_string())?
        },
        |app, _, result| {
            if let Err(err) = result {
                app.toast(Tone::Danger, format!("The chat was not deleted: {err}"));
            }
        },
    );
}

pub fn rename_chat(app: &mut App, id: ChatId, title: &str) {
    app.agent.autonomous.registry.rename(id, title);
    sync(app);
    persist(app, id);
}

pub fn pin_chat(app: &mut App, id: ChatId, pinned: bool) {
    app.agent.autonomous.registry.set_pinned(id, pinned);
    sync(app);
    persist(app, id);
}

pub fn cancel_task(app: &mut App, id: ChatId) {
    app.agent.autonomous.registry.cancel(id);
    if app.agent.acp.chat_id == Some(id) {
        acp::cancel_turn(app);
    }
    sync(app);
}

/// Changes how the open chat (or the draft of a new one) is set up.
pub fn update_setup(app: &mut App, change: impl FnOnce(&mut Setup)) {
    let a = &mut app.agent.autonomous;
    match a.selected_id {
        Some(id) => {
            if let Some(task) = a.registry.lock().get_mut(&id) {
                change(&mut task.setup);
                task.setup.hold_acp_to_act();
            }
        }
        None => {
            change(&mut a.draft);
            a.draft.hold_acp_to_act();
        }
    }
    sync(app);
    meter::refresh(app);
    if let Some(id) = app.agent.autonomous.selected_id {
        persist(app, id);
    }
}

/// Picks the backend of the open chat. A chat that has begun with a provider does not turn into
/// an ACP chat (or back), since the two keep different threads: that opens a new chat instead.
pub fn set_backend(app: &mut App, backend: Backend) {
    let family_changes = app.agent.autonomous.open.as_ref().is_some_and(|c| {
        !c.entries.is_empty()
            && c.setup
                .backend
                .as_ref()
                .is_some_and(|b| b.is_acp() != backend.is_acp())
            || !c.entries.is_empty() && c.setup.backend.is_none() && backend.is_acp()
    });
    if family_changes {
        new_chat(app);
    }
    update_setup(app, |s| s.backend = Some(backend));
}

/// Send the note typed for agent `agent` of chat `id`.
pub fn steer_agent(app: &mut App, id: ChatId, agent: agent::AgentId) {
    let note = app
        .agent
        .autonomous
        .steer_inputs
        .get(&(id, agent))
        .cloned()
        .unwrap_or_default();
    match app.agent.autonomous.registry.steer_agent(id, agent, &note) {
        Ok(()) => {
            app.agent.autonomous.steer_inputs.remove(&(id, agent));
            app.toast(Tone::Success, format!("Note sent to {agent}."));
        }
        Err(err) => app.toast(Tone::Danger, err),
    }
}

/// Stop agent `agent` of chat `id` and the agents below it.
pub fn stop_agent(app: &mut App, id: ChatId, agent: agent::AgentId) {
    match app.agent.autonomous.registry.stop_agent(id, agent) {
        Ok(()) => app.toast(Tone::Success, format!("Stopping {agent}.")),
        Err(err) => app.toast(Tone::Danger, err),
    }
}

pub fn resolve_tool_call(app: &mut App, id: ChatId, call_id: String, decision: ToolCallDecision) {
    let redirect = app.agent.autonomous.redirect_inputs.remove(&call_id);
    let redirect = (decision == ToolCallDecision::Reject)
        .then_some(redirect)
        .flatten();
    if let Err(err) = app
        .agent
        .autonomous
        .registry
        .resolve_tool(id, &call_id, decision, redirect)
    {
        app.toast(Tone::Danger, err);
    }
    sync(app);
}

// ---- Sending ------------------------------------------------------------------------------

/// A `/goal` message in Act mode: the goal and the words the model gets.
fn parse_prompt_and_goal(raw: &str, acts: bool) -> (String, Option<String>) {
    let trimmed = raw.trim();
    if acts
        && let Some(rest) = trimmed.strip_prefix("/goal")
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
    if let Some(question) = side::question_of(&raw) {
        app.agent.autonomous.prompt_text.clear();
        side::open_and_ask(app, question);
        return;
    }
    if send_turn(app, raw, true) {
        app.agent.autonomous.prompt_text.clear();
        sync(app);
        meter::refresh(app);
    }
}

/// What a run is given from the UI: the message, how the chat is set up and what came before.
#[derive(Clone)]
pub struct RunPlan {
    pub objective: String,
    pub goal: Option<String>,
    pub setup: Setup,
    pub history: Vec<AgentMessage>,
    /// Reference material that does not come from the chat's attachments (Mentor's cards).
    pub extra_docs: Vec<ContextDocument>,
    /// The repository the code review pane has open: the source agents may read.
    pub repo_root: Option<PathBuf>,
}

impl RunPlan {
    /// The options this plan gives the loop, the same for a run and for counting its request.
    pub fn options(&self, host: &Host) -> AutonomousRunOptions {
        let mut docs: Vec<ContextDocument> = self
            .setup
            .docs
            .iter()
            .map(|d| ContextDocument {
                name: format!("{}: {}", d.kind.label(), d.label),
                text: d.text.clone(),
            })
            .collect();
        docs.extend(self.extra_docs.iter().cloned());
        let engagement = crate::host::workspace_engagement(&host.workspace_dir);
        let source_folder = engagement
            .as_deref()
            .filter(|e| e.source_repos().next().is_some())
            .map(|_| host.folder.clone())
            .filter(|folder| folder.is_dir());
        AutonomousRunOptions {
            history: self.history.clone(),
            workspace_dir: Some(host.workspace_dir.clone()),
            intel: settings::intel_client(host),
            selected_skills: self.setup.skills.iter().cloned().collect(),
            goal: self.goal.clone().filter(|_| self.setup.mode.acts()),
            context_documents: docs,
            mode: self.setup.mode.run_mode(),
            engagement,
            // `code_review` and `secret_scan` read the workspace folder when the engagement
            // covers a source repository (`repo:owner/name`).
            repo_root: self.repo_root.clone().or(source_folder),
            // Two plugin actions that end in one tool name leave the plugin tools out of the
            // run; the native engines stay.
            tools: Some(Arc::new(
                workflow::tools::workspace_tools(&host.workspace_dir)
                    .unwrap_or_else(|_| workflow::tools::native_tools()),
            )),
            ..AutonomousRunOptions::default()
        }
    }
}

/// Routes a plugin job an agent run starts through the running proxy, tagged with the job.
struct HostJobEgress(Arc<Host>);

impl plugins::JobEgress for HostJobEgress {
    fn route<'a>(
        &'a self,
        job_id: &'a str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Option<plugins::JobRoute>> + Send + 'a>>
    {
        Box::pin(async move {
            let egress = self.0.job_egress(job_id, &[]).await?;
            Some(plugins::JobRoute {
                proxy_url: egress.proxy_url,
                confinement: egress.confinement,
                guard: Box::new(egress.socket),
            })
        })
    }
}

/// The plan for a message of the open chat, as it would be sent now.
pub fn plan_for(app: &App, raw: &str) -> RunPlan {
    let a = &app.agent.autonomous;
    let setup = a.setup().clone();
    let (objective, goal) = parse_prompt_and_goal(raw, setup.mode.acts());
    let history = a
        .selected_id
        .and_then(|id| a.registry.lock().get(&id).map(|t| t.history.clone()))
        .unwrap_or_default();
    let extra_docs = if setup.mode == super::model::ChatMode::Mentor {
        mentor::context_documents(&app.agent.mentor.cards)
    } else {
        Vec::new()
    };
    RunPlan {
        objective,
        goal,
        setup,
        history,
        extra_docs,
        repo_root: crate::panes::code_review::repo_root(app),
    }
}

/// What a message went with, for the chips under it.
fn attached_labels(app: &App, setup: &Setup) -> Vec<String> {
    let skills = &app.agent.autonomous.skills;
    setup
        .skills
        .iter()
        .map(|id| {
            let name = skills
                .iter()
                .find(|s| &s.id == id)
                .map_or(id.as_str(), |s| s.name.as_str());
            format!("/{name}")
        })
        .chain(setup.docs.iter().map(|d| d.label.clone()))
        .collect()
}

/// Starts a turn of `raw` in the open chat (a new chat when none is open), whatever the
/// composer holds. `show` is false when the message is already in the transcript (Retry).
/// False when nothing was sent.
fn send_turn(app: &mut App, raw: String, show: bool) -> bool {
    let plan = plan_for(app, &raw);
    if plan.objective.is_empty() {
        return false;
    }
    if let Some(reason) = plan.setup.acp_mode_refusal() {
        app.toast(Tone::Danger, reason);
        return false;
    }
    let Some(host) = app.host.clone() else {
        app.toast(Tone::Danger, "Workspace is not open.");
        return false;
    };
    let chat_id = match app.agent.autonomous.selected_id {
        Some(id) => id,
        None => {
            let title: String = plan.objective.chars().take(48).collect();
            let draft = app.agent.autonomous.draft.clone();
            match app.agent.autonomous.registry.create(&title, draft) {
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
    let attached = attached_labels(app, &plan.setup);
    let registry = Arc::clone(&app.agent.autonomous.registry);
    let cancel = {
        let mut guard = registry.lock();
        let Some(task) = guard.get_mut(&chat_id) else {
            app.toast(Tone::Danger, "This chat no longer exists.");
            return false;
        };
        if task.running {
            app.toast(
                Tone::Warning,
                "Wait for the current turn to finish or stop it first.",
            );
            return false;
        }
        task.running = true;
        task.stream_text.clear();
        task.cancel = Arc::new(AtomicBool::new(false));
        if !show {
            // Retry: the error that ended the turn goes, the message stays.
            if matches!(
                task.entries.last(),
                Some(AgentEntry::Finished {
                    reason: FinishReason::Error,
                    ..
                }) | Some(AgentEntry::Notice { error: true, .. })
            ) {
                task.entries.pop();
            }
        } else {
            task.push(AgentEntry::User {
                at_ms: now_ms(),
                text: raw.trim().to_string(),
                attached,
                goal: plan.goal.clone(),
            });
        }
        Arc::clone(&task.cancel)
    };
    sync(app);
    persist(app, chat_id);

    if let Some(Backend::Acp(agent_id)) = plan.setup.backend.clone() {
        let words = if raw.trim().starts_with("/goal") {
            plan.objective.clone()
        } else {
            raw.trim().to_string()
        };
        acp::send_chat_message(app, chat_id, agent_id, words);
        return true;
    }

    let ui = app.ui.clone();
    host.runtime().spawn(run_autonomous_task(RunRequest {
        host: Arc::clone(&host),
        registry,
        ui,
        chat_id,
        plan,
        cancel,
    }));
    true
}

struct RunRequest {
    host: Arc<Host>,
    registry: Arc<TaskRegistry>,
    ui: Option<Proxy<App>>,
    chat_id: ChatId,
    plan: RunPlan,
    cancel: Arc<AtomicBool>,
}

fn build_approver(
    host: Arc<Host>,
    registry: Arc<TaskRegistry>,
    ui: Option<Proxy<App>>,
    chat_id: ChatId,
) -> ToolApprover {
    Arc::new(move |approval: ToolApproval| {
        let host = Arc::clone(&host);
        let registry = Arc::clone(&registry);
        let ui = ui.clone();
        Box::pin(async move {
            let ToolApproval { call, taint } = approval;
            let ruled = gate_tool_call(&host.store, &call.name, &call.arguments, "agent");
            let rx = {
                let mut guard = registry.lock();
                let Some(task) = guard.get_mut(&chat_id) else {
                    return ToolDecision::Reject { message: None };
                };
                match evaluate_tool_gate(
                    ruled,
                    task.setup.approval,
                    &task.always_allowed,
                    &call.name,
                    taint.is_some(),
                ) {
                    ToolGateOutcome::Allow => return ToolDecision::Allow,
                    ToolGateOutcome::Deny(msg) => {
                        return ToolDecision::Reject { message: Some(msg) };
                    }
                    ToolGateOutcome::Ask => {
                        let (tx, rx) = oneshot::channel();
                        task.pending.insert(call.id.clone(), tx);
                        if let Some(note) = task.taint.as_mut().filter(|_| taint.is_some()) {
                            note.held.insert(call.id.clone());
                        }
                        task.set_tool(&call.id, ToolStatus::PendingApproval, None);
                        rx
                    }
                }
            };
            notify_ui(&ui, chat_id, Refresh::Chat);
            let decision = rx.await.unwrap_or(ToolDecision::Reject { message: None });
            if matches!(
                decision,
                ToolDecision::Allow | ToolDecision::AllowAndClearTaint
            ) {
                if let Some(task) = registry.lock().get_mut(&chat_id) {
                    task.set_tool(&call.id, ToolStatus::Running, None);
                }
                notify_ui(&ui, chat_id, Refresh::Chat);
            }
            decision
        })
    })
}

/// Why an agent that acts on the target cannot start, in words that say where to fix it; `None`
/// when the workspace has an engagement in force.
pub(crate) fn engagement_refusal(host: &Host) -> Option<String> {
    const WHERE: &str = "Open Settings > Target > Engagement, name who authorized the testing and what it covers, and save.";
    match crate::host::workspace_engagement(&host.workspace_dir) {
        None => Some(format!(
            "The agent needs an engagement record before it can act on a target: who authorized the testing, what it covers, and until when. {WHERE}"
        )),
        Some(record) => record
            .check_active(now_ms())
            .err()
            .map(|e| format!("The engagement does not allow agent runs now ({e}). {WHERE}")),
    }
}

/// The config of a run: the noise profile, and Settings > Agents > Run limits (unreadable ones
/// run with the defaults). A request is counted with the same config it is sent with.
pub(super) fn run_config(host: &Host, name: String, goal_mode: bool) -> AutonomousConfig {
    let noise_raw = host
        .store
        .get_kv("noise_profile")
        .ok()
        .flatten()
        .unwrap_or_else(|| "balanced".to_string());
    let mut config = AutonomousConfig::new(name).with_workspace_dir(&host.workspace_dir);
    config.noise_profile = NoiseProfile::from_str_lossy(&noise_raw);
    RunLimits::load(&host.store)
        .unwrap_or_default()
        .apply(&mut config, goal_mode);
    config
}

/// A provider's pool entry and the words to use if it fails.
pub(super) struct Resolved {
    pub entry: LlmPoolEntry,
    pub name: String,
    pub kind: LlmKind,
}

pub(super) fn resolve_provider(host: &Host, backend: Option<&Backend>) -> Result<Resolved, String> {
    let id = match backend {
        Some(Backend::Provider(id)) => Some(id.as_str()),
        _ => None,
    };
    match settings::llm_config(host, id)? {
        Some(cfg) => Ok(Resolved {
            entry: cfg.pool_entry(),
            name: cfg.name,
            kind: cfg.provider,
        }),
        None if id.is_some() => Err(
            "This chat's provider is no longer linked. Pick another model, or link it again in Settings > Agents."
                .to_string(),
        ),
        None => Ok(Resolved {
            entry: LlmPoolEntry {
                id: "ollama-local".to_string(),
                name: "Ollama".to_string(),
                provider: LlmProviderKind::Ollama,
                base_url: "http://127.0.0.1:11434/v1/chat/completions".to_string(),
                model: FALLBACK_MODEL.to_string(),
                api_key: None,
                enabled: true,
                priority: 0,
                limits_override: None,
                capabilities: agent::ModelCapabilities::default(),
            },
            name: "Ollama".to_string(),
            kind: LlmKind::Ollama,
        }),
    }
}

fn finish_with_error(
    registry: &TaskRegistry,
    ui: &Option<Proxy<App>>,
    chat_id: ChatId,
    detail: String,
) {
    if let Some(task) = registry.lock().get_mut(&chat_id) {
        task.running = false;
        task.stream_text.clear();
        task.push(AgentEntry::Finished {
            at_ms: now_ms(),
            reason: FinishReason::Error,
            detail,
        });
    }
    notify_ui(ui, chat_id, Refresh::Done);
}

/// What a run with specialists needs beyond the chat itself.
struct SpecialistRun<'a> {
    host: &'a Arc<Host>,
    registry: &'a Arc<TaskRegistry>,
    ui: &'a Option<Proxy<App>>,
    chat_id: ChatId,
    objective: &'a str,
    config: &'a AutonomousConfig,
    options: &'a AutonomousRunOptions,
    policy: &'a policy::ScopePolicy,
    vault: &'a agent::CredentialVault,
    proxy_url: Option<&'a str>,
    finder: LlmPoolEntry,
    effort: Option<agent::ReasoningEffort>,
}

/// Run a coordinator that delegates to specialists, all in this chat: the agent tree is one
/// entry kept up to date, and every agent's tool calls are rows tagged with its id.
async fn run_specialists(
    run: SpecialistRun<'_>,
) -> Result<agent::AutonomousRunSummary, AgentLoopError> {
    let SpecialistRun {
        host,
        registry,
        ui,
        chat_id,
        objective,
        config,
        options,
        policy,
        vault,
        proxy_url,
        finder,
        effort,
    } = run;
    let engagement = options
        .engagement
        .clone()
        .ok_or_else(|| AgentLoopError::Store("agent runs need an engagement".to_string()))?;
    let backends = super::review::specialist_backends(Arc::clone(host), finder, effort)
        .map_err(AgentLoopError::Store)?;
    let nodes: Arc<std::sync::Mutex<Vec<agent::AgentNode>>> = Arc::default();
    let mut cfg = agent::SwarmConfig::new(
        config.session_id.clone(),
        engagement,
        Arc::new(agent::SharedBudget::new(config.max_total_tokens)),
        backends,
    );
    cfg.noise = config.noise_profile;
    cfg.workspace_dir = Some(host.workspace_dir.clone());
    cfg.pacer.clone_from(&options.pacer);
    cfg.repo_root.clone_from(&options.repo_root);
    cfg.remote_mcp.clone_from(&options.remote_mcp);
    cfg.intel.clone_from(&options.intel);
    cfg.tools.clone_from(&options.tools);
    cfg.job_egress.clone_from(&options.job_egress);
    cfg.proxy_ca_spki.clone_from(&options.proxy_ca_spki);
    cfg.approval_rule.clone_from(&options.approval_rule);
    cfg.refute.clone_from(&options.refute);
    cfg.approver = Some({
        let (host, registry, ui) = (Arc::clone(host), Arc::clone(registry), ui.clone());
        Arc::new(move |id: agent::AgentId, _specialist: &str| {
            let inner = build_approver(
                Arc::clone(&host),
                Arc::clone(&registry),
                ui.clone(),
                chat_id,
            );
            let prefix = format!("{id}:");
            Arc::new(move |mut approval: agent::ToolApproval| {
                approval.call.id = format!("{prefix}{}", approval.call.id);
                inner(approval)
            }) as ToolApprover
        })
    });
    cfg.on_node = Some({
        let (registry, ui, nodes) = (Arc::clone(registry), ui.clone(), Arc::clone(&nodes));
        Arc::new(move |node: &agent::AgentNode| {
            let snapshot = {
                let mut all = nodes
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                match all.iter_mut().find(|n| n.id == node.id) {
                    Some(slot) => *slot = node.clone(),
                    None => all.push(node.clone()),
                }
                all.clone()
            };
            if let Some(task) = registry.lock().get_mut(&chat_id) {
                task.set_agents(snapshot);
            }
            notify_ui(&ui, chat_id, Refresh::Chat);
        })
    });
    cfg.on_event = Some({
        let (registry, ui, nodes) = (Arc::clone(registry), ui.clone(), Arc::clone(&nodes));
        Arc::new(move |id: agent::AgentId, event: AgentRunEvent| {
            let specialist = nodes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .iter()
                .find(|n| n.id == id)
                .map(|n| n.specialist.clone())
                .unwrap_or_default();
            record_event(
                &registry,
                chat_id,
                Some((&id.to_string(), &specialist)),
                event,
            );
            notify_ui(&ui, chat_id, Refresh::Chat);
        })
    });
    let env = agent::SwarmEnv {
        policy: Arc::new(policy.clone()),
        store: Arc::new(host.store.clone()),
        blobs: Some(Arc::new(host.blobs.clone())),
        bus: host.bus.clone(),
        vault: Arc::new(vault.clone()),
        vault_broker: None,
        proxy_url: proxy_url.map(str::to_string),
    };
    let runtime = agent::SwarmRuntime::new(env, cfg, agent::builtin_profiles());
    if let Some(task) = registry.lock().get_mut(&chat_id) {
        task.swarm = Some(Arc::clone(&runtime));
    }
    // Stop is the chat's: it reaches every agent of the tree.
    let stop = options.cancel.clone();
    let watcher = {
        let runtime = Arc::clone(&runtime);
        tokio::spawn(async move {
            while !stop.as_ref().is_some_and(|f| f.load(Ordering::Relaxed)) {
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
            agent::Delegator::abort(runtime.as_ref(), agent::AgentId::ROOT, true);
        })
    };
    let outcome = runtime
        .run_root_from(
            agent::specialists::COORDINATOR,
            objective,
            agent::RootStart {
                history: options.history.clone(),
                context_documents: options.context_documents.clone(),
                selected_skills: options.selected_skills.clone(),
            },
        )
        .await;
    watcher.abort();
    if let Some(task) = registry.lock().get_mut(&chat_id) {
        task.swarm = None;
    }
    outcome
}

/// Put an event of a run in the chat. `from` is the agent and its specialist when the run is a
/// tree of agents: its call ids and its rows then say which agent they belong to.
fn record_event(
    registry: &TaskRegistry,
    chat_id: ChatId,
    from: Option<(&str, &str)>,
    event: AgentRunEvent,
) {
    let scoped =
        |id: &str| from.map_or_else(|| id.to_string(), |(agent, _)| format!("{agent}:{id}"));
    let mut guard = registry.lock();
    let Some(task) = guard.get_mut(&chat_id) else {
        return;
    };
    match event {
        AgentRunEvent::Assistant { content } => match from {
            None => {
                task.stream_text.clear();
                task.push(AgentEntry::Assistant {
                    at_ms: now_ms(),
                    text: content,
                });
            }
            Some((agent, specialist)) => task.push(AgentEntry::Notice {
                at_ms: now_ms(),
                text: format!("{agent} {specialist}: {content}"),
                error: false,
            }),
        },
        AgentRunEvent::ToolCall { call, .. } => {
            if from.is_none() {
                task.stream_text.clear();
            }
            let target = from.map_or_else(String::new, |(agent, specialist)| {
                format!(
                    "{agent} {specialist} · {}",
                    tool_target("", &call.arguments)
                )
            });
            task.push(AgentEntry::Tool {
                at_ms: now_ms(),
                call_id: scoped(&call.id),
                name: call.name,
                target,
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
            let call_id = scoped(&call_id);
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
        AgentRunEvent::Tainted {
            call_id,
            rule,
            excerpt,
        } => task.note_taint(&scoped(&call_id), rule.as_str(), &excerpt),
        // Parked calls exist only in jobs run by the daemon.
        AgentRunEvent::Compacted(_)
        | AgentRunEvent::ToolDeferred { .. }
        | AgentRunEvent::ApprovalResolved { .. }
        | AgentRunEvent::WaitingApproval { .. } => {}
        AgentRunEvent::Notice { message } => task.push(AgentEntry::Assistant {
            at_ms: now_ms(),
            text: message,
        }),
        AgentRunEvent::ModelRefused { model, next, .. } => task.push(AgentEntry::Assistant {
            at_ms: now_ms(),
            text: match next {
                Some(next) => format!("{model} declined this step; {next} took it over."),
                None => format!("{model} declined this step and no other model was left to try."),
            },
        }),
    }
}

async fn run_autonomous_task(req: RunRequest) {
    let RunRequest {
        host,
        registry,
        ui,
        chat_id,
        plan,
        cancel,
    } = req;
    if plan.setup.mode.acts()
        && let Some(why) = engagement_refusal(&host)
    {
        finish_with_error(&registry, &ui, chat_id, why);
        persist_now(&host, &registry, chat_id).await;
        return;
    }
    // The agent is held to the fail-closed policy: an empty allowlist reaches nothing, and what
    // a name resolves to is checked against private ranges and the engagement's forbidden list.
    let policy = host.scope.lock().await.clone();
    let vault = host.vault.lock().await.clone();
    let pacer = Arc::new(host.pacer.lock().await.clone());
    // The run's own port on the proxy: what the agent sends is logged with the run.
    let job = host
        .job_port(&format!("agent-{chat_id}-{}", now_ms()), &[])
        .await;
    let proxy_url = match &job {
        Some(job) => job.addr().map(|a| format!("http://{a}")),
        None => host
            .proxy
            .lock()
            .await
            .as_ref()
            .map(|p| format!("http://{}", client_proxy_addr(p.addr))),
    };

    let proxy_ca_spki = host
        .proxy
        .lock()
        .await
        .as_ref()
        .map(|p| p.ca_spki_sha256.clone());

    let resolved = tokio::task::spawn_blocking({
        let host = Arc::clone(&host);
        let backend = plan.setup.backend.clone();
        move || resolve_provider(&host, backend.as_ref())
    })
    .await
    .map_err(|e| e.to_string())
    .and_then(|res| res);
    // Unreadable settings or secrets must stop the run, not quietly send it to a keyless local
    // model.
    let resolved = match resolved {
        Ok(resolved) => resolved,
        Err(err) => {
            finish_with_error(
                &registry,
                &ui,
                chat_id,
                format!("Agent settings could not be read: {err}"),
            );
            persist_now(&host, &registry, chat_id).await;
            return;
        }
    };
    let Resolved { entry, name, kind } = resolved;
    let base_url = entry.base_url.clone();
    let finder_entry = entry.clone();
    let refute = if plan.setup.mode.acts() {
        match super::review::reviewer_options(&host, &finder_entry) {
            Ok(options) => options,
            Err(err) => {
                finish_with_error(
                    &registry,
                    &ui,
                    chat_id,
                    format!("The reviewer model could not be set up: {err}"),
                );
                persist_now(&host, &registry, chat_id).await;
                return;
            }
        }
    } else {
        None
    };
    let entries = settings::llm_pool_entries(&host, entry);
    let pool = settings::llm_pool(&host, entries, ModelRole::Default)
        .with_reasoning_effort(plan.setup.effort.reasoning());

    let config = run_config(
        &host,
        format!("agent-task-{chat_id}-{}", now_ms()),
        plan.goal.is_some() && plan.setup.mode.acts(),
    );

    let stream_reg = Arc::clone(&registry);
    let stream_ui = ui.clone();
    let event_reg = Arc::clone(&registry);
    let event_ui = ui.clone();

    let rules_store = host.store.clone();
    let options = AutonomousRunOptions {
        pacer: Some(pacer),
        cancel: Some(cancel),
        approver: Some(build_approver(
            Arc::clone(&host),
            Arc::clone(&registry),
            ui.clone(),
            chat_id,
        )),
        // The operator's saved approval rules: a Deny rule refuses a call outright. An Allow
        // rule does not skip the approval prompt; the approver above still asks.
        approval_rule: Some(Arc::new(move |call: &ToolCall| {
            match decide_tool_call(&rules_store, &call.name, &call.arguments.to_string()) {
                Some(PolicyDecision::Allow) => Some(policy::ApprovalRuleAction::Allow),
                Some(PolicyDecision::Deny { .. }) => Some(policy::ApprovalRuleAction::Deny),
                Some(PolicyDecision::RequireApproval { .. }) | None => None,
            }
        })),
        stream_callback: Some(Arc::new(move |chunk: AgentStreamChunk| {
            if chunk.delta_text.is_empty() {
                return;
            }
            if let Some(task) = stream_reg.lock().get_mut(&chat_id) {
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
            notify_ui(&stream_ui, chat_id, Refresh::Stream);
        })),
        on_event: Some(Arc::new(move |event| {
            record_event(&event_reg, chat_id, None, event);
            notify_ui(&event_ui, chat_id, Refresh::Chat);
        })),
        refute,
        job_egress: Some(Arc::new(HostJobEgress(Arc::clone(&host)))),
        proxy_ca_spki,
        ..plan.options(&host)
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

    let specialists =
        plan.setup.mode.acts() && settings::load_settings(&host).is_ok_and(|s| s.use_specialists);
    let outcome = if specialists {
        run_specialists(SpecialistRun {
            host: &host,
            registry: &registry,
            ui: &ui,
            chat_id,
            objective: &plan.objective,
            config: &config,
            options: &options,
            policy: &policy,
            vault: &vault,
            proxy_url: proxy_url.as_deref(),
            finder: finder_entry,
            effort: plan.setup.effort.reasoning(),
        })
        .await
    } else {
        run_autonomous_loop_with_options(&pool, &config, &plan.objective, &ctx, &options).await
    };
    host.llm_breakers.save_to_store(&host.store);

    let mut finished = match &outcome {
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
            if let StopReason::BudgetPaused(kind) | StopReason::BudgetExhausted(kind) =
                summary.stop_reason
            {
                detail = format!("{detail}\n\n{}", budget_words(kind));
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
            detail: error_words(&name, kind, &base_url, err),
        },
    };

    if pool.effort_was_dropped()
        && let AgentEntry::Finished { detail, .. } = &mut finished
    {
        detail.push_str("\n\nThis model does not take a reasoning effort, so the request was repeated without it.");
    }

    if let Some(task) = registry.lock().get_mut(&chat_id) {
        task.running = false;
        task.taint = None;
        task.stream_text.clear();
        task.release_pending();
        if let Ok(summary) = outcome {
            task.history = summary.messages;
        }
        task.push(finished);
    }
    persist_now(&host, &registry, chat_id).await;
    notify_ui(&ui, chat_id, Refresh::Done);
}

/// What a run that used up one of its limits says.
fn budget_words(kind: agent::BudgetKind) -> String {
    format!(
        "This run used up its {} limit. Raise the limit in Settings > Agents > Run limits, or start a new chat.",
        kind.as_str()
    )
}

/// What a failed run says: the provider's failure in words that say what to do, or the budget.
fn error_words(name: &str, kind: LlmKind, base_url: &str, err: &AgentLoopError) -> String {
    match err {
        AgentLoopError::Engagement(e) => format!(
            "The engagement does not allow this run ({e}). Open Settings > Target > Engagement to set it."
        ),
        other => provider_error_words(name, kind, base_url, &other.to_string()),
    }
}

async fn persist_now(host: &Arc<Host>, registry: &Arc<TaskRegistry>, id: ChatId) {
    let (host, registry) = (Arc::clone(host), Arc::clone(registry));
    let _ = tokio::task::spawn_blocking(move || registry.save(&host.store, id)).await;
}

// ---- Retry --------------------------------------------------------------------------------

/// The newest message the operator sent in `entries`: what Retry sends again.
pub fn last_user_text(entries: &[AgentEntry]) -> Option<String> {
    entries.iter().rev().find_map(|e| match e {
        AgentEntry::User { text, .. } => Some(text.clone()),
        _ => None,
    })
}

/// Sends the last message of chat `id` again, after a turn that failed; the composer is left as
/// it is.
pub fn retry_last(app: &mut App, id: ChatId) {
    let last = app
        .agent
        .autonomous
        .open
        .as_ref()
        .filter(|c| c.meta.id == id)
        .and_then(|c| last_user_text(&c.entries));
    if let Some(words) = last {
        app.agent.autonomous.selected_id = Some(id);
        send_turn(app, words, false);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::collections::BTreeSet;

    use agent::ApprovalMode;

    use domain::{ApprovalRuleRecord, WorkspaceStore};
    use serde_json::json;

    use super::*;

    #[test]
    fn retry_sends_the_newest_user_message_not_the_composer() {
        let user = |text: &str| AgentEntry::User {
            at_ms: 1,
            text: text.into(),
            attached: Vec::new(),
            goal: None,
        };
        let entries = vec![
            user("old"),
            user("/goal check IDOR"),
            AgentEntry::Finished {
                at_ms: 3,
                reason: FinishReason::Error,
                detail: "refused".into(),
            },
        ];
        assert_eq!(
            last_user_text(&entries).as_deref(),
            Some("/goal check IDOR")
        );
        assert_eq!(last_user_text(&entries[2..]), None);
    }

    #[test]
    fn a_goal_is_only_a_goal_in_act_mode() {
        assert_eq!(
            parse_prompt_and_goal("/goal verify", true),
            ("verify".to_string(), Some("verify".to_string()))
        );
        assert_eq!(
            parse_prompt_and_goal("/goal verify", false),
            ("/goal verify".to_string(), None)
        );
        assert_eq!(
            parse_prompt_and_goal("/goalpost", true),
            ("/goalpost".to_string(), None)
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
            evaluate_tool_gate(
                ruled,
                ApprovalMode::Auto,
                &BTreeSet::new(),
                "http_request",
                false
            ),
            ToolGateOutcome::Deny(_)
        ));
    }

    #[test]
    fn a_tainted_call_asks_in_every_mode_and_a_saved_deny_still_wins() {
        let always: BTreeSet<String> = ["http_request".to_string()].into();
        for mode in [
            ApprovalMode::Auto,
            ApprovalMode::AskTargets,
            ApprovalMode::AskAll,
        ] {
            assert_eq!(
                evaluate_tool_gate(None, mode, &always, "http_request", true),
                ToolGateOutcome::Ask,
                "{mode:?}"
            );
            assert_eq!(
                evaluate_tool_gate(
                    Some(PolicyDecision::Allow),
                    mode,
                    &always,
                    "http_request",
                    true
                ),
                ToolGateOutcome::Ask,
                "{mode:?}"
            );
        }
        assert!(matches!(
            evaluate_tool_gate(
                Some(PolicyDecision::Deny {
                    reason: "no".into()
                }),
                ApprovalMode::Auto,
                &always,
                "http_request",
                true,
            ),
            ToolGateOutcome::Deny(_)
        ));
    }

    #[test]
    fn a_spent_budget_says_how_to_raise_it() {
        let words = budget_words(agent::BudgetKind::Tokens);
        assert!(words.contains("tokens") && words.contains("Run limits"));
    }
}

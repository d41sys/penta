//! ACP Bridge mode: manages one live external ACP agent session (`omp`, Claude Code, Codex,
//! Copilot, Gemini, or custom adapters) over stdio JSON-RPC via `penta_agent::acp_client::AcpClient`,
//! with live transcript streaming and an interactive scope + approval-rule Permission Gate.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};

use penta_agent::acp_client::{
    AcpClient, AcpEvent, AcpLaunch, AcpModel, AcpPermissionOption, AcpPermissionRequest,
    AcpSessionInfo, evaluate_acp_tool_call, tool_call_command,
};
use penta_agent::redact_acp_payload;
use penta_core::WorkspaceStore;
use penta_policy::PolicyDecision;
use serde_json::Value;
use tokio::sync::{Mutex as AsyncMutex, mpsc};
use weft::kit::Tone;
use weft::{Align, Builtin, Cx, El, Justify, Proxy, col, el, row, wrap_row};

use super::chat;
use super::settings::{
    AcpAgentConfig, DetectedAgent, agent_env, load_settings, remember_agent_model,
    resolve_agent_command, save_settings,
};
use crate::App;
use crate::backend::approval_gate::{audit, gate_agent_command, gate_tool_call, tool_call_subject};
use crate::host::Host;
use crate::ui::{self, FadeScroll, Kind, Tokens, space, text};

const MAX_ACP_ITEMS: usize = 400;
const MAX_ACP_TEXT: usize = 64 * 1024;

type PendingPermissions = Arc<StdMutex<BTreeMap<String, AcpPermissionRequest>>>;

struct ActiveAgent {
    generation: u64,
    agent_id: String,
    client: Arc<AcpClient>,
    session: AcpSessionInfo,
    permissions: PendingPermissions,
}

#[derive(Default)]
pub struct AcpBridgeRuntime {
    active: AsyncMutex<Option<ActiveAgent>>,
    starting: StdMutex<BTreeMap<u64, Arc<AcpClient>>>,
    generation: AtomicU64,
}

impl AcpBridgeRuntime {
    fn lock_starting(&self) -> std::sync::MutexGuard<'_, BTreeMap<u64, Arc<AcpClient>>> {
        self.starting
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn is_current(&self, generation: u64) -> bool {
        self.generation.load(Ordering::SeqCst) == generation
    }

    pub(super) async fn retire_all(&self) -> u64 {
        let generation = self.generation.fetch_add(1, Ordering::SeqCst) + 1;
        let starting = std::mem::take(&mut *self.lock_starting());
        let active = self.active.lock().await.take();
        for client in starting.into_values() {
            client.shutdown().await;
        }
        if let Some(active) = active {
            active.client.shutdown().await;
        }
        generation
    }

    fn track_starting(&self, generation: u64, client: &Arc<AcpClient>) -> bool {
        let mut starting = self.lock_starting();
        if !self.is_current(generation) {
            return false;
        }
        starting.insert(generation, Arc::clone(client));
        true
    }

    fn untrack_starting(&self, generation: u64) {
        self.lock_starting().remove(&generation);
    }

    async fn install(&self, agent: ActiveAgent) -> bool {
        let mut active = self.active.lock().await;
        self.untrack_starting(agent.generation);
        if !self.is_current(agent.generation) {
            drop(active);
            agent.client.shutdown().await;
            return false;
        }
        let previous = active.replace(agent);
        drop(active);
        if let Some(previous) = previous {
            previous.client.shutdown().await;
        }
        true
    }

    async fn active_client(&self) -> Result<(Arc<AcpClient>, String, PendingPermissions), String> {
        self.active
            .lock()
            .await
            .as_ref()
            .map(|a| {
                (
                    Arc::clone(&a.client),
                    a.session.session_id.clone(),
                    Arc::clone(&a.permissions),
                )
            })
            .ok_or_else(|| "No ACP agent is running. Start a session first.".to_string())
    }
}

fn lock_permissions(
    permissions: &PendingPermissions,
) -> std::sync::MutexGuard<'_, BTreeMap<String, AcpPermissionRequest>> {
    permissions
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum BridgeStatus {
    #[default]
    Idle,
    Starting,
    Ready,
    Running,
}

impl BridgeStatus {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Idle => "Stopped",
            Self::Starting => "Starting…",
            Self::Ready => "Connected",
            Self::Running => "Working…",
        }
    }

    pub const fn tone(self) -> Tone {
        match self {
            Self::Idle => Tone::Neutral,
            Self::Starting | Self::Running => Tone::Accent,
            Self::Ready => Tone::Success,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcpSessionView {
    pub generation: u64,
    pub agent_id: String,
    pub agent_name: String,
    pub session_id: String,
    pub models: Vec<AcpModel>,
    pub current_model: Option<String>,
    pub proxy_url: Option<String>,
}

#[derive(Debug, Clone)]
pub struct PendingPermissionView {
    pub generation: u64,
    pub key: String,
    pub title: String,
    pub tool_kind: String,
    pub command: Option<String>,
    pub reason: String,
    pub options: Vec<AcpPermissionOption>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcpPlanEntry {
    pub content: String,
    pub status: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AcpItem {
    User {
        id: String,
        text: String,
    },
    Agent {
        id: String,
        text: String,
    },
    Thought {
        id: String,
        text: String,
    },
    Tool {
        id: String,
        title: String,
        tool_kind: String,
        status: String,
    },
    Plan {
        id: String,
        entries: Vec<AcpPlanEntry>,
    },
    Notice {
        id: String,
        text: String,
        is_error: bool,
    },
}

pub enum AcpUiEvent {
    Update {
        generation: u64,
        update: Value,
    },
    Permission(PendingPermissionView),
    AutoDecision {
        generation: u64,
        title: String,
        allowed: bool,
        reason: String,
    },
    Closed {
        generation: u64,
        reason: String,
    },
}

pub struct AcpState {
    pub runtime: Arc<AcpBridgeRuntime>,
    pub(crate) agents: Vec<AcpAgentConfig>,
    pub(crate) detected: Vec<DetectedAgent>,
    pub selected_agent_id: String,
    pub agent_select_open: bool,
    pub model_select_open: bool,
    pub session: Option<AcpSessionView>,
    pub status: BridgeStatus,
    pub items: Vec<AcpItem>,
    pub permissions: Vec<PendingPermissionView>,
    pub prompt_text: String,
    pub probing: bool,
    pub probe_result: Option<String>,
    pub generation: u64,
    pub next_item_id: u64,
    pub md: chat::MdCache,
    /// A message to send as soon as the session being started is ready (Retry with no session).
    pub queued: Option<String>,
}

impl Default for AcpState {
    fn default() -> Self {
        Self {
            runtime: Arc::new(AcpBridgeRuntime::default()),
            agents: Vec::new(),
            detected: Vec::new(),
            selected_agent_id: String::new(),
            agent_select_open: false,
            model_select_open: false,
            session: None,
            status: BridgeStatus::Idle,
            items: Vec::new(),
            permissions: Vec::new(),
            prompt_text: String::new(),
            probing: false,
            probe_result: None,
            generation: 0,
            next_item_id: 1,
            md: chat::MdCache::default(),
            queued: None,
        }
    }
}

impl AcpState {
    fn next_id(&mut self) -> String {
        let id = self.next_item_id;
        self.next_item_id += 1;
        format!("acp-{id}")
    }

    fn push_notice(&mut self, text: String, is_error: bool) {
        let id = self.next_id();
        self.items.push(AcpItem::Notice { id, text, is_error });
        trim_items(&mut self.items);
    }

    pub fn apply_event(&mut self, event: AcpUiEvent) {
        match event {
            AcpUiEvent::Update { generation, update } => {
                if generation < self.generation {
                    return;
                }
                let next_id = self.next_id();
                reduce_acp_update(&mut self.items, &update, next_id);
            }
            AcpUiEvent::Permission(perm) => {
                if perm.generation < self.generation {
                    return;
                }
                self.permissions.push(perm);
            }
            AcpUiEvent::AutoDecision {
                generation,
                title,
                allowed,
                reason,
            } => {
                if generation < self.generation {
                    return;
                }
                let verb = if allowed { "Allowed" } else { "Blocked" };
                self.push_notice(format!("{verb} {title}: {reason}"), !allowed);
            }
            AcpUiEvent::Closed { generation, reason } => {
                if generation < self.generation {
                    return;
                }
                self.session = None;
                self.status = BridgeStatus::Idle;
                self.permissions.clear();
                if !reason.trim().is_empty() {
                    self.push_notice(format!("Agent stopped: {reason}"), true);
                }
            }
        }
    }
}

// ---- Pure Permission Gate & Transcript Reducer --------------------------------------------

fn tool_title(tool_call: &Value) -> String {
    tool_call
        .get("title")
        .or_else(|| tool_call.get("kind"))
        .and_then(Value::as_str)
        .unwrap_or("tool call")
        .to_string()
}

/// Gate decision before the operator sees an ACP permission request.
#[derive(Debug, PartialEq, Eq)]
pub enum AcpGate {
    Allow(String),
    Reject(String),
    Ask(String),
}

/// Gate an ACP permission request through scope policy first, then saved approval rules.
pub fn gate_permission(
    store: &WorkspaceStore,
    scope_decision: PolicyDecision,
    request: &AcpPermissionRequest,
) -> AcpGate {
    let command = tool_call_command(&request.tool_call);
    let input = || {
        request
            .tool_call
            .get("rawInput")
            .cloned()
            .unwrap_or(Value::Null)
    };
    if let PolicyDecision::Deny { reason } = &scope_decision {
        let subject = command.clone().unwrap_or_else(|| {
            tool_call_subject(
                &tool_title(&request.tool_call),
                &redact_acp_payload(&input()).to_string(),
            )
        });
        audit(store, subject, Some(&scope_decision), "acp");
        return AcpGate::Reject(reason.clone());
    }
    let is_execute = request.tool_call.get("kind").and_then(Value::as_str) == Some("execute");
    let ruled = match &command {
        Some(command) => gate_agent_command(store, command, "acp"),
        None => gate_tool_call(store, &tool_title(&request.tool_call), &input(), "acp"),
    };
    match ruled {
        Some(PolicyDecision::Deny { reason }) => AcpGate::Reject(reason),
        Some(PolicyDecision::Allow) if is_execute && command.is_none() => AcpGate::Ask(
            "The agent wants to run a command it did not show; check it before allowing."
                .to_string(),
        ),
        Some(PolicyDecision::Allow) if scope_decision == PolicyDecision::Allow => {
            AcpGate::Allow("allowed by a saved approval rule".to_string())
        }
        Some(PolicyDecision::RequireApproval { reason }) => AcpGate::Ask(reason),
        _ => AcpGate::Ask(match scope_decision {
            PolicyDecision::RequireApproval { reason } => reason,
            _ => "The agent asks before running this tool.".to_string(),
        }),
    }
}

/// How the bridge answers a gated ACP permission request.
#[derive(Debug, PartialEq, Eq)]
pub enum AcpAnswer<'a> {
    Respond {
        option: Option<&'a str>,
        allowed: bool,
        reason: String,
    },
    Ask(String),
}

/// Turn a gate into an answer. Auto-allow ONLY ever picks `allow_once`; if only `allow_always`
/// is offered, the decision is left to the operator.
pub fn answer(gate: AcpGate, request: &AcpPermissionRequest) -> AcpAnswer<'_> {
    match gate {
        AcpGate::Allow(reason) | AcpGate::Reject(reason) if request.options.is_empty() => {
            AcpAnswer::Respond {
                option: None,
                allowed: false,
                reason: format!("{reason} (the agent offered no options)"),
            }
        }
        AcpGate::Allow(reason) => match request.option_of_kind("allow_once") {
            Some(option) => AcpAnswer::Respond {
                option: Some(option),
                allowed: true,
                reason,
            },
            None => AcpAnswer::Ask(format!(
                "{reason}, but the agent offers no one-time allow; only you can grant it for good."
            )),
        },
        AcpGate::Reject(reason) => AcpAnswer::Respond {
            option: request
                .option_of_kind("reject_once")
                .or_else(|| request.option_of_kind("reject_always")),
            allowed: false,
            reason,
        },
        AcpGate::Ask(reason) => AcpAnswer::Ask(reason),
    }
}

fn trim_items(items: &mut Vec<AcpItem>) {
    if items.len() > MAX_ACP_ITEMS {
        let excess = items.len() - MAX_ACP_ITEMS;
        items.drain(..excess);
    }
}

fn append_bounded_text(target: &mut String, delta: &str) {
    target.push_str(delta);
    if target.len() > MAX_ACP_TEXT {
        let mut start = target.len() - MAX_ACP_TEXT;
        while !target.is_char_boundary(start) {
            start += 1;
        }
        target.drain(..start);
    }
}

fn chunk_text(update: &Value) -> &str {
    let Some(content) = update.get("content") else {
        return "";
    };
    if content.get("type").and_then(Value::as_str) == Some("text") {
        content.get("text").and_then(Value::as_str).unwrap_or("")
    } else {
        ""
    }
}

/// Fold a redacted ACP `session/update` payload into the transcript item list.
pub fn reduce_acp_update(items: &mut Vec<AcpItem>, update: &Value, fallback_id: String) {
    let Some(kind) = update.get("sessionUpdate").and_then(Value::as_str) else {
        return;
    };
    match kind {
        "agent_message_chunk" => {
            let delta = chunk_text(update);
            if delta.is_empty() {
                return;
            }
            if let Some(AcpItem::Agent { text, .. }) = items.last_mut() {
                append_bounded_text(text, delta);
            } else {
                items.push(AcpItem::Agent {
                    id: fallback_id,
                    text: delta.to_string(),
                });
                trim_items(items);
            }
        }
        "agent_thought_chunk" => {
            let delta = chunk_text(update);
            if delta.is_empty() {
                return;
            }
            if let Some(AcpItem::Thought { text, .. }) = items.last_mut() {
                append_bounded_text(text, delta);
            } else {
                items.push(AcpItem::Thought {
                    id: fallback_id,
                    text: delta.to_string(),
                });
                trim_items(items);
            }
        }
        "tool_call" => {
            let id = update
                .get("toolCallId")
                .and_then(Value::as_str)
                .map(str::to_string)
                .unwrap_or(fallback_id);
            let title = update
                .get("title")
                .and_then(Value::as_str)
                .unwrap_or("Tool call")
                .to_string();
            let tool_kind = update
                .get("kind")
                .and_then(Value::as_str)
                .unwrap_or("other")
                .to_string();
            let status = update
                .get("status")
                .and_then(Value::as_str)
                .unwrap_or("pending")
                .to_string();
            let item = AcpItem::Tool {
                id: id.clone(),
                title,
                tool_kind,
                status,
            };
            if let Some(slot) = items
                .iter_mut()
                .find(|existing| matches!(existing, AcpItem::Tool { id: eid, .. } if eid == &id))
            {
                *slot = item;
            } else {
                items.push(item);
                trim_items(items);
            }
        }
        "tool_call_update" => {
            let Some(id) = update.get("toolCallId").and_then(Value::as_str) else {
                return;
            };
            if let Some(AcpItem::Tool { title, status, .. }) = items
                .iter_mut()
                .find(|existing| matches!(existing, AcpItem::Tool { id: eid, .. } if eid == id))
            {
                if let Some(next_title) = update.get("title").and_then(Value::as_str) {
                    *title = next_title.to_string();
                }
                if let Some(next_status) = update.get("status").and_then(Value::as_str) {
                    *status = next_status.to_string();
                }
            }
        }
        "plan" => {
            let entries: Vec<AcpPlanEntry> = update
                .get("entries")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .map(|e| AcpPlanEntry {
                            content: e
                                .get("content")
                                .and_then(Value::as_str)
                                .unwrap_or_default()
                                .to_string(),
                            status: e
                                .get("status")
                                .and_then(Value::as_str)
                                .unwrap_or("pending")
                                .to_string(),
                        })
                        .collect()
                })
                .unwrap_or_default();
            if let Some(AcpItem::Plan {
                entries: current, ..
            }) = items.last_mut()
            {
                *current = entries;
            } else {
                items.push(AcpItem::Plan {
                    id: fallback_id,
                    entries,
                });
                trim_items(items);
            }
        }
        _ => {}
    }
}

// ---- Host Actions -------------------------------------------------------------------------

fn client_proxy_addr(addr: SocketAddr) -> String {
    let ip = match addr.ip() {
        IpAddr::V4(ip) if ip.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(ip) if ip.is_unspecified() => IpAddr::V6(Ipv6Addr::LOCALHOST),
        ip => ip,
    };
    SocketAddr::new(ip, addr.port()).to_string()
}

fn proxy_ca_cert_path(workspace_dir: &Path) -> Option<PathBuf> {
    let home_ca = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .map(|h| {
            h.join(".penta")
                .join("proxy-ca")
                .join(penta_proxy::CA_CERT_FILE)
        });
    let ws_ca = workspace_dir
        .join("proxy-ca")
        .join(penta_proxy::CA_CERT_FILE);
    home_ca
        .filter(|p| p.is_file())
        .or_else(|| ws_ca.is_file().then_some(ws_ca))
}

async fn agent_launch(host: &Host, agent: &AcpAgentConfig) -> Result<AcpLaunch, String> {
    let proxy_url = host
        .proxy
        .lock()
        .await
        .as_ref()
        .map(|p| format!("http://{}", client_proxy_addr(p.addr)));
    let ca_cert_path = proxy_url
        .as_ref()
        .and_then(|_| proxy_ca_cert_path(&host.workspace_dir));
    Ok(AcpLaunch {
        command: resolve_agent_command(&agent.command)?,
        env: agent_env(host, agent)?,
        cwd: host.folder.clone(),
        search_path: penta_pty::login_path().map(std::ffi::OsStr::to_os_string),
        proxy_url,
        ca_cert_path,
    })
}

fn emit_acp(ui: &Option<Proxy<App>>, event: AcpUiEvent) {
    if let Some(proxy) = ui {
        proxy.send(move |app: &mut App, _| app.agent.acp.apply_event(event));
    }
}

async fn forward_events(
    host: Arc<Host>,
    runtime: Arc<AcpBridgeRuntime>,
    ui: Option<Proxy<App>>,
    mut events: mpsc::UnboundedReceiver<AcpEvent>,
    client: Arc<AcpClient>,
    permissions: PendingPermissions,
    generation: u64,
) {
    let mut next_key = 0_u64;
    while let Some(event) = events.recv().await {
        match event {
            AcpEvent::Update { update, .. } => emit_acp(
                &ui,
                AcpUiEvent::Update {
                    generation,
                    update: redact_acp_payload(&update),
                },
            ),
            AcpEvent::PermissionRequest(request) => {
                let scope = host.scope.lock().await.clone();
                let scope_decision = evaluate_acp_tool_call(&scope, &request.tool_call);
                let redacted = redact_acp_payload(&request.tool_call);
                let title = tool_title(&redacted);
                let gate = gate_permission(&host.store, scope_decision, &request);
                match answer(gate, &request) {
                    AcpAnswer::Respond {
                        option,
                        allowed,
                        reason,
                    } => {
                        let _ = client.respond_permission(&request.request_id, option).await;
                        emit_acp(
                            &ui,
                            AcpUiEvent::AutoDecision {
                                generation,
                                title,
                                allowed,
                                reason,
                            },
                        );
                    }
                    AcpAnswer::Ask(reason) => {
                        next_key += 1;
                        let key = format!("{generation}-{next_key}");
                        let tool_kind = redacted
                            .get("kind")
                            .and_then(Value::as_str)
                            .unwrap_or("other")
                            .to_string();
                        let command = tool_call_command(&redacted);
                        let options = request.options.clone();
                        lock_permissions(&permissions).insert(key.clone(), request);
                        emit_acp(
                            &ui,
                            AcpUiEvent::Permission(PendingPermissionView {
                                generation,
                                key,
                                title,
                                tool_kind,
                                command,
                                reason,
                                options,
                            }),
                        );
                    }
                }
            }
            AcpEvent::Closed { reason } => {
                lock_permissions(&permissions).clear();
                let mut active = runtime.active.lock().await;
                if active.as_ref().is_some_and(|a| a.generation == generation) {
                    *active = None;
                }
                drop(active);
                emit_acp(&ui, AcpUiEvent::Closed { generation, reason });
                break;
            }
        }
    }
}

pub fn add_detected_agent(app: &mut App, preset: &'static str) {
    let Some(host) = app.host.clone() else {
        return;
    };
    let Some(found) = app
        .agent
        .acp
        .detected
        .iter()
        .find(|d| d.preset == preset)
        .cloned()
    else {
        return;
    };
    let Some(command) = found.command.clone() else {
        app.toast(Tone::Warning, found.install_hint);
        return;
    };
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                let mut current = load_settings(&host)?;
                if !current.acp_agents.iter().any(|a| a.id == found.preset) {
                    current.acp_agents.push(AcpAgentConfig {
                        id: found.preset.to_string(),
                        name: found.name.to_string(),
                        command,
                        env_names: Vec::new(),
                        model: String::new(),
                    });
                }
                if current.default_acp_agent.is_empty() {
                    current.default_acp_agent = found.preset.to_string();
                }
                save_settings(&host, current, BTreeMap::new())
            })
            .await
            .map_err(|e| e.to_string())?
        },
        move |app, _, result| match result {
            Ok(view) => {
                app.agent.acp.agents = view.settings.acp_agents;
                app.agent.acp.detected = view.detected;
                app.agent.acp.selected_agent_id = preset.to_string();
                app.toast(Tone::Success, format!("Added ACP agent '{preset}'."));
            }
            Err(err) => app.toast(Tone::Danger, err),
        },
    );
}

pub fn start_session(app: &mut App) {
    let Some(host) = app.host.clone() else {
        app.toast(Tone::Danger, "Workspace is not open.");
        return;
    };
    let agent_id = app.agent.acp.selected_agent_id.clone();
    if agent_id.is_empty() {
        app.toast(Tone::Warning, "Select or add an ACP agent first.");
        return;
    }
    let runtime = Arc::clone(&app.agent.acp.runtime);
    let ui = app.ui.clone();
    app.agent.acp.status = BridgeStatus::Starting;
    app.agent.acp.permissions.clear();

    app.spawn(
        async move {
            let settings = tokio::task::spawn_blocking({
                let host = Arc::clone(&host);
                move || load_settings(&host)
            })
            .await
            .map_err(|e| e.to_string())??;
            let agent = settings
                .acp_agent(&agent_id)
                .cloned()
                .ok_or_else(|| format!("No ACP agent '{agent_id}' is configured."))?;
            let launch = agent_launch(&host, &agent).await?;
            let proxy_url = launch.proxy_url.clone();

            let generation = runtime.retire_all().await;
            let (tx, rx) = mpsc::unbounded_channel();
            let client = Arc::new(AcpClient::spawn(launch, tx).map_err(|e| e.to_string())?);
            let superseded = || format!("{}: stopped before it finished starting.", agent.name);
            if !runtime.track_starting(generation, &client) {
                client.shutdown().await;
                return Err(superseded());
            }

            let permissions: PendingPermissions = Arc::default();
            host.runtime().spawn(forward_events(
                Arc::clone(&host),
                Arc::clone(&runtime),
                ui,
                rx,
                Arc::clone(&client),
                Arc::clone(&permissions),
                generation,
            ));

            let opened = async {
                client.initialize().await?;
                let mut session = client.new_session(&host.folder).await?;
                let wanted = agent.model.trim();
                if !wanted.is_empty()
                    && session.current_model.as_deref() != Some(wanted)
                    && session.models.iter().any(|m| m.id == wanted)
                {
                    client.set_model(&session, wanted).await?;
                    session.current_model = Some(wanted.to_string());
                }
                Ok::<_, penta_agent::AcpError>(session)
            }
            .await;

            let session = match opened {
                Ok(session) => session,
                Err(err) => {
                    runtime.untrack_starting(generation);
                    client.shutdown().await;
                    return Err(if runtime.is_current(generation) {
                        format!("{}: {err}", agent.name)
                    } else {
                        superseded()
                    });
                }
            };

            let view = AcpSessionView {
                generation,
                agent_id: agent.id.clone(),
                agent_name: agent.name.clone(),
                session_id: session.session_id.clone(),
                models: session.models.clone(),
                current_model: session.current_model.clone(),
                proxy_url,
            };
            let installed = runtime
                .install(ActiveAgent {
                    generation,
                    agent_id: agent.id,
                    client,
                    session,
                    permissions,
                })
                .await;
            if !installed {
                return Err(superseded());
            }
            Ok(view)
        },
        |app, _, result| match result {
            Ok(view) => {
                app.agent.acp.generation = view.generation;
                if view.proxy_url.is_none() {
                    app.agent.acp.push_notice(
                        "Penta's proxy is off: this agent's web traffic will not be recorded. Start the proxy, then restart the session.".to_string(),
                        false,
                    );
                }
                let label = view.agent_name.clone();
                app.agent.acp.session = Some(view);
                app.agent.acp.status = BridgeStatus::Ready;
                app.toast(Tone::Success, format!("ACP session started ({label})."));
                if let Some(words) = app.agent.acp.queued.take() {
                    send_text(app, words);
                }
            }
            Err(err) => {
                app.agent.acp.status = BridgeStatus::Idle;
                app.agent.acp.queued = None;
                app.toast(Tone::Danger, err);
            }
        },
    );
}

pub fn stop_session(app: &mut App) {
    let runtime = Arc::clone(&app.agent.acp.runtime);
    app.agent.acp.session = None;
    app.agent.acp.status = BridgeStatus::Idle;
    app.agent.acp.permissions.clear();
    app.spawn(
        async move {
            runtime.retire_all().await;
        },
        |app, _, _| {
            app.toast(Tone::Neutral, "ACP session stopped.");
        },
    );
}

pub fn probe_agent(app: &mut App) {
    if app.agent.acp.probing {
        return;
    }
    let Some(host) = app.host.clone() else {
        app.toast(Tone::Danger, "Workspace is not open.");
        return;
    };
    let agent_id = app.agent.acp.selected_agent_id.clone();
    if agent_id.is_empty() {
        app.toast(Tone::Warning, "Select an ACP agent to probe.");
        return;
    }
    app.agent.acp.probing = true;
    app.agent.acp.probe_result = None;
    app.spawn(
        async move {
            let settings = tokio::task::spawn_blocking({
                let host = Arc::clone(&host);
                move || load_settings(&host)
            })
            .await
            .map_err(|e| e.to_string())??;
            let agent = settings
                .acp_agent(&agent_id)
                .cloned()
                .ok_or_else(|| format!("No ACP agent '{agent_id}' is configured."))?;
            let (tx, _rx) = mpsc::unbounded_channel();
            let launch = agent_launch(&host, &agent).await?;
            let client = AcpClient::spawn(launch, tx).map_err(|e| e.to_string())?;
            let probed = async {
                let info = client.initialize().await?;
                let session = client.new_session(&host.folder).await?;
                let name = info
                    .pointer("/agentInfo/title")
                    .or_else(|| info.pointer("/agentInfo/name"))
                    .and_then(Value::as_str)
                    .unwrap_or(&agent.name)
                    .to_string();
                let current = session
                    .current_model
                    .as_deref()
                    .unwrap_or("default")
                    .to_string();
                Ok::<_, penta_agent::AcpError>(format!(
                    "{name}: ready ({} model(s), active: {current})",
                    session.models.len()
                ))
            }
            .await;
            client.shutdown().await;
            probed.map_err(|e| format!("{}: {e}", agent.name))
        },
        |app, _, result| {
            app.agent.acp.probing = false;
            match result {
                Ok(msg) => {
                    app.agent.acp.probe_result = Some(msg.clone());
                    app.toast(Tone::Success, msg);
                }
                Err(err) => {
                    app.agent.acp.probe_result = Some(format!("Probe failed: {err}"));
                    app.toast(Tone::Danger, err);
                }
            }
        },
    );
}

pub fn send_prompt(app: &mut App) {
    let prompt = app.agent.acp.prompt_text.clone();
    if send_text(app, prompt) {
        app.agent.acp.prompt_text.clear();
    }
}

/// Sends `prompt` in the running session, whatever the composer holds. False when nothing
/// was sent.
fn send_text(app: &mut App, prompt: String) -> bool {
    let prompt = prompt.trim().to_string();
    if prompt.is_empty()
        || matches!(
            app.agent.acp.status,
            BridgeStatus::Starting | BridgeStatus::Running
        )
    {
        return false;
    }
    if app.agent.acp.session.is_none() {
        app.toast(
            Tone::Warning,
            "Start an ACP session before sending a prompt.",
        );
        return false;
    }
    let id = app.agent.acp.next_id();
    app.agent.acp.items.push(AcpItem::User {
        id,
        text: prompt.clone(),
    });
    trim_items(&mut app.agent.acp.items);
    app.agent.acp.status = BridgeStatus::Running;

    let runtime = Arc::clone(&app.agent.acp.runtime);
    app.spawn(
        async move {
            let (client, session_id, _) = runtime.active_client().await?;
            client
                .prompt(&session_id, &prompt)
                .await
                .map_err(|e| e.to_string())
        },
        |app, _, result| {
            if app.agent.acp.status == BridgeStatus::Running {
                app.agent.acp.status = if app.agent.acp.session.is_some() {
                    BridgeStatus::Ready
                } else {
                    BridgeStatus::Idle
                };
            }
            match result {
                Ok(stop_reason) if stop_reason != "end_turn" => {
                    let msg = if stop_reason == "cancelled" {
                        "Turn cancelled.".to_string()
                    } else {
                        format!("Turn ended: {stop_reason}.")
                    };
                    app.agent.acp.push_notice(msg, false);
                }
                Ok(_) => {}
                Err(err) => app.agent.acp.push_notice(err, true),
            }
        },
    );
    true
}

pub fn cancel_turn(app: &mut App) {
    let runtime = Arc::clone(&app.agent.acp.runtime);
    app.agent.acp.permissions.clear();
    app.spawn(
        async move {
            let (client, session_id, permissions) = runtime.active_client().await?;
            let waiting: Vec<_> = std::mem::take(&mut *lock_permissions(&permissions))
                .into_values()
                .collect();
            for req in waiting {
                let _ = client.respond_permission(&req.request_id, None).await;
            }
            client.cancel(&session_id).await.map_err(|e| e.to_string())
        },
        |app, _, result| {
            if let Err(err) = result {
                app.toast(Tone::Danger, err);
            }
        },
    );
}

pub fn set_model(app: &mut App, model: String) {
    let Some(host) = app.host.clone() else {
        return;
    };
    let runtime = Arc::clone(&app.agent.acp.runtime);
    let model_for_ui = model.clone();
    app.spawn(
        async move {
            let (generation, agent_id, client, session) = runtime
                .active
                .lock()
                .await
                .as_ref()
                .map(|a| {
                    (
                        a.generation,
                        a.agent_id.clone(),
                        Arc::clone(&a.client),
                        a.session.clone(),
                    )
                })
                .ok_or_else(|| "No ACP agent is running.".to_string())?;
            client
                .set_model(&session, &model)
                .await
                .map_err(|e| e.to_string())?;
            if let Some(active) = runtime.active.lock().await.as_mut()
                && active.generation == generation
            {
                active.session.current_model = Some(model.clone());
            }
            tokio::task::spawn_blocking(move || remember_agent_model(&host, &agent_id, &model))
                .await
                .map_err(|e| e.to_string())??;
            Ok::<_, String>(())
        },
        move |app, _, result| match result {
            Ok(()) => {
                if let Some(sess) = &mut app.agent.acp.session {
                    sess.current_model = Some(model_for_ui);
                }
            }
            Err(err) => app.toast(Tone::Danger, err),
        },
    );
}

pub fn respond_permission(app: &mut App, key: String, option_id: Option<String>) {
    app.agent.acp.permissions.retain(|p| p.key != key);
    let runtime = Arc::clone(&app.agent.acp.runtime);
    app.spawn(
        async move {
            let (client, _, permissions) = runtime.active_client().await?;
            let request = {
                let mut waiting = lock_permissions(&permissions);
                let req = waiting
                    .get(&key)
                    .ok_or_else(|| "That tool call is no longer waiting.".to_string())?;
                if let Some(id) = &option_id
                    && !req.options.iter().any(|o| &o.option_id == id)
                {
                    return Err(format!("The agent did not offer option '{id}'."));
                }
                waiting
                    .remove(&key)
                    .ok_or_else(|| "That tool call is no longer waiting.".to_string())?
            };
            client
                .respond_permission(&request.request_id, option_id.as_deref())
                .await
                .map_err(|e| e.to_string())
        },
        |app, _, result| {
            if let Err(err) = result {
                app.toast(Tone::Danger, err);
            }
        },
    );
}

// ---- View ---------------------------------------------------------------------------------

/// Example prompts the empty chat offers.
const EXAMPLE_PROMPTS: [&str; 3] = [
    "List the in-scope hosts and the endpoints History has seen for each.",
    "Search History for requests that carry an object id and check them for IDOR between the two roles.",
    "Review the open findings and propose a proof-of-concept request for each.",
];

fn fill_prompt(app: &mut App, words: String) {
    app.agent.acp.prompt_text = words;
}

/// After an error: send the last message again, starting the session first when it is gone
/// (the message goes once it is ready). The composer is left as it is.
fn retry(app: &mut App) {
    let Some(words) = last_user_text(&app.agent.acp.items) else {
        if app.agent.acp.session.is_none() {
            start_session(app);
        }
        return;
    };
    if app.agent.acp.session.is_none() {
        app.agent.acp.queued = Some(words);
        start_session(app);
    } else {
        send_text(app, words);
    }
}

/// The newest message the operator sent: what Retry sends again.
fn last_user_text(items: &[AcpItem]) -> Option<String> {
    items.iter().rev().find_map(|i| match i {
        AcpItem::User { text, .. } => Some(text.clone()),
        _ => None,
    })
}

/// A new conversation: the transcript is cleared and, when a session runs, it is replaced by
/// a fresh one (starting a session retires the old agent process), so nothing said before
/// is remembered.
fn new_chat(app: &mut App) {
    let acp = &mut app.agent.acp;
    acp.items.clear();
    acp.permissions.clear();
    acp.queued = None;
    if acp.session.is_none() {
        return;
    }
    if acp.selected_agent_id.is_empty() {
        stop_session(app);
    } else {
        acp.session = None;
        start_session(app);
    }
}

/// The header actions: start or stop the session, clear the transcript, probe the agent.
pub fn header_actions(app: &App, cx: &Cx) -> Vec<El<App>> {
    let acp = &app.agent.acp;
    let busy = matches!(acp.status, BridgeStatus::Starting | BridgeStatus::Running);
    let session = if acp.session.is_some() {
        ui::chrome_button("agent-acp-stop", "Stop session", Builtin::Stop)
            .on_press(|app: &mut App, _| stop_session(app))
            .build(cx)
            .tooltip("Stop session")
    } else {
        ui::chrome_button("agent-acp-start", "Start session", Builtin::Play)
            .disabled(acp.selected_agent_id.is_empty() || busy)
            .on_press(|app: &mut App, _| start_session(app))
            .build(cx)
            .tooltip("Start session")
    };
    vec![
        session,
        ui::chrome_button("agent-acp-clear", "New chat", Builtin::SquarePen)
            .disabled(acp.items.is_empty() || busy)
            .on_press(|app: &mut App, _| new_chat(app))
            .build(cx)
            .tooltip("New chat: a fresh session that remembers nothing from this one"),
        ui::chrome_button("agent-acp-probe", "Probe agent", Builtin::Zap)
            .disabled(acp.selected_agent_id.is_empty() || acp.probing || busy)
            .on_press(|app: &mut App, _| probe_agent(app))
            .build(cx)
            .tooltip("Check the agent starts and answers"),
    ]
}

fn tool_status(status: &str) -> (&'static str, Tone) {
    match status {
        "completed" => ("Done", Tone::Success),
        "failed" => ("Failed", Tone::Danger),
        "in_progress" => ("Running", Tone::Accent),
        _ => ("Pending", Tone::Neutral),
    }
}

pub fn view(app: &App, cx: &Cx, width: f32) -> El<App> {
    let acp = &app.agent.acp;
    let busy = matches!(acp.status, BridgeStatus::Starting | BridgeStatus::Running);
    let connected = acp.session.is_some();

    let body = if acp.agents.is_empty() {
        detected_agents(cx, width, acp)
    } else if acp.items.is_empty() && !busy && acp.permissions.is_empty() {
        chat::empty_chat(
            cx,
            "agent-acp-empty",
            width,
            if connected {
                "What should the agent look at?"
            } else {
                "Start a session, then ask the agent to test something."
            },
            &EXAMPLE_PROMPTS,
            fill_prompt,
        )
    } else {
        chat::transcript(cx, "agent-acp-transcript", width, turns(app, cx, width))
    };

    let agent_names: Vec<String> = acp.agents.iter().map(|a| a.name.clone()).collect();
    let agent_ids: Vec<String> = acp.agents.iter().map(|a| a.id.clone()).collect();
    let selected_idx = agent_ids.iter().position(|id| id == &acp.selected_agent_id);
    let mut controls = Vec::new();
    if !agent_names.is_empty() {
        controls.push(
            ui::select("agent-acp-agent-select", "Agent")
                .options(agent_names)
                .selected(selected_idx)
                .open(acp.agent_select_open)
                .on_open(|app, open| app.agent.acp.agent_select_open = open)
                .on_choose(move |app, i| {
                    if let Some(id) = agent_ids.get(i).cloned() {
                        app.agent.acp.selected_agent_id = id;
                        if app.agent.acp.session.is_some() {
                            stop_session(app);
                        }
                    }
                })
                .build(cx),
        );
    }
    if let Some(sess) = &acp.session
        && !sess.models.is_empty()
    {
        let model_labels: Vec<String> = sess.models.iter().map(|m| m.name.clone()).collect();
        let model_ids: Vec<String> = sess.models.iter().map(|m| m.id.clone()).collect();
        let model_idx = sess
            .current_model
            .as_deref()
            .and_then(|cur| model_ids.iter().position(|id| id == cur));
        controls.push(
            ui::select("agent-acp-model-select", "Model")
                .options(model_labels)
                .selected(model_idx)
                .open(acp.model_select_open)
                .on_open(|app, open| app.agent.acp.model_select_open = open)
                .on_choose(move |app, i| {
                    if let Some(model) = model_ids.get(i).cloned() {
                        set_model(app, model);
                    }
                })
                .build(cx),
        );
    }
    let state = match (&acp.probe_result, acp.status) {
        (Some(probe), BridgeStatus::Idle) => probe.clone(),
        _ => acp.status.label().to_string(),
    };
    controls.push(
        text::caption(cx.theme(), state.clone())
            .max_lines(1)
            .tooltip(state)
            .min_w(0.0)
            .shrink(1.0),
    );

    let action = if acp.status == BridgeStatus::Running {
        chat::stop_button(cx, "agent-acp-cancel", cancel_turn)
    } else if !connected && !acp.agents.is_empty() {
        ui::button(
            cx,
            "agent-acp-composer-start",
            "Start session",
            Kind::Primary,
        )
        .icon(Builtin::Play)
        .disabled(acp.selected_agent_id.is_empty() || busy)
        .on_press(|app: &mut App, _| start_session(app))
        .build(cx)
    } else {
        chat::send_button(
            cx,
            "agent-acp-send",
            connected && !busy && !acp.prompt_text.trim().is_empty(),
            send_prompt,
        )
    };

    let composer = chat::composer(
        cx,
        width,
        chat::Composer {
            key: "agent-acp-prompt",
            label: "Message the ACP agent",
            value: acp.prompt_text.clone(),
            placeholder: "Ask the agent to run scoped checks. Every tool call is gated by scope and approval rules.",
            on_change: |app, v| app.agent.acp.prompt_text = v,
            on_send: send_prompt,
            controls,
            action,
            chips: None,
        },
    );

    let out = col()
        .key("agent-acp-root")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(body)
        .child(composer);
    acp.md.sweep();
    out
}

/// No agent is set up: the agents found on this machine, each with Add.
fn detected_agents(cx: &Cx, width: f32, acp: &AcpState) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let mut rows = col().key("agent-acp-detected").w_full().gap(space::SM);
    for d in &acp.detected {
        let preset = d.preset;
        let status = match (&d.command, &d.path) {
            (Some(cmd), Some(path)) => format!("{cmd} ({path})"),
            (Some(cmd), None) => cmd.clone(),
            (None, _) => d.install_hint.to_string(),
        };
        rows = rows.child(
            row()
                .key(format!("agent-acp-detected-{preset}"))
                .w_full()
                .min_h(tk.row_h)
                .gap(tk.gap)
                .align(Align::Center)
                .child(
                    col()
                        .grow(1.0)
                        .min_w(0.0)
                        .gap(space::XXS)
                        .child(text::body_strong(t, d.name))
                        .child(
                            text::caption(t, status.clone())
                                .max_lines(1)
                                .tooltip(status)
                                .min_w(0.0),
                        ),
                )
                .child(
                    ui::button(
                        cx,
                        &format!("agent-acp-add-{preset}"),
                        if d.command.is_some() {
                            "Add"
                        } else {
                            "How to install"
                        },
                        Kind::Quiet,
                    )
                    .on_press(move |app: &mut App, _| add_detected_agent(app, preset))
                    .build(cx),
                ),
        );
    }
    col()
        .key("agent-acp-setup")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .fade_scroll_y(cx, "agent-acp-setup-scroll", ui::Surface::Island)
        .pad_xy(chat::side_pad(cx, width), tk.block)
        .justify(Justify::Center)
        .gap(tk.block)
        .child(text::title(t, "Add an ACP agent to talk to"))
        .child(
            text::body(
                t,
                "These agents were looked for on this machine. Add one here or in Settings.",
            )
            .color(t.colors.text_muted),
        )
        .child(rows)
}

fn turns(app: &App, cx: &Cx, width: f32) -> Vec<El<App>> {
    let acp = &app.agent.acp;
    let busy = matches!(acp.status, BridgeStatus::Starting | BridgeStatus::Running);
    let last = acp.items.len().saturating_sub(1);
    let mut out = Vec::new();
    for (idx, item) in acp.items.iter().enumerate() {
        match item {
            AcpItem::User { id, text: words } => out.push(chat::user_turn(
                cx,
                &format!("agent-acp-item-{id}"),
                width,
                words,
                Vec::new(),
            )),
            AcpItem::Agent { id, text: words } => {
                out.push(chat::assistant_turn(
                    cx,
                    &acp.md,
                    &format!("agent-acp-item-{id}"),
                    words,
                ));
                let reply_ends = !matches!(acp.items.get(idx + 1), Some(AcpItem::Agent { .. }));
                if reply_ends && (!busy || idx < last) {
                    out.push(chat::copy_reply(cx, &format!("agent-acp-copy-{id}"), words));
                }
            }
            AcpItem::Thought { id, text: words } => out.push(chat::tool_row(
                app,
                cx,
                chat::ToolRow {
                    key: format!("agent-acp-item-{id}"),
                    name: "Thinking",
                    target: words.lines().next().unwrap_or_default().to_string(),
                    status: "",
                    tone: Tone::Neutral,
                    details: vec![("Thought", words.clone())],
                },
            )),
            AcpItem::Tool {
                id,
                title,
                tool_kind,
                status,
            } => {
                let (words, tone) = tool_status(status);
                out.push(chat::tool_row(
                    app,
                    cx,
                    chat::ToolRow {
                        key: format!("agent-acp-item-{id}"),
                        name: tool_kind,
                        target: title.clone(),
                        status: words,
                        tone,
                        details: Vec::new(),
                    },
                ));
            }
            AcpItem::Plan { id, entries } => out.push(plan_view(cx, id, entries)),
            AcpItem::Notice {
                id,
                text: msg,
                is_error,
            } => {
                let key = format!("agent-acp-item-{id}");
                if *is_error {
                    let retry = (idx == last && !busy)
                        .then(|| chat::retry_button(cx, "agent-acp-retry", retry));
                    out.push(chat::error_turn(cx, &key, msg, retry));
                } else {
                    out.push(chat::notice(cx, &key, msg));
                }
            }
        }
    }
    for perm in &acp.permissions {
        out.push(permission_view(cx, perm));
    }
    if busy && acp.permissions.is_empty() {
        let words = if acp.status == BridgeStatus::Starting {
            "Starting the agent…"
        } else {
            "Working…"
        };
        out.push(chat::status_line(cx, "agent-acp-busy", words));
    }
    out
}

/// The agent's plan: each step, ticked when done.
fn plan_view(cx: &Cx, id: &str, entries: &[AcpPlanEntry]) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let mut list = col()
        .key(format!("agent-acp-item-{id}"))
        .w_full()
        .gap(space::XS)
        .child(text::caption(t, "Plan"));
    for entry in entries {
        let done = entry.status == "completed";
        list = list.child(
            row()
                .w_full()
                .gap(space::SM)
                .align(Align::Start)
                .child(
                    weft::icon(if done {
                        Builtin::CircleCheck
                    } else {
                        Builtin::Circle
                    })
                    .size(tk.icon)
                    .color(if done {
                        t.colors.success
                    } else {
                        t.colors.text_muted
                    })
                    .el()
                    .shrink(0.0),
                )
                .child(text::body(t, entry.content.clone()).grow(1.0).min_w(0.0)),
        );
    }
    list
}

/// A tool call the agent asks to run, inline in the transcript: what it is, why it was held,
/// and the agent's own options, with Deny.
fn permission_view(cx: &Cx, perm: &PendingPermissionView) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let mut actions = wrap_row().w_full().gap(tk.gap).align(Align::Center);
    for (idx, opt) in perm.options.iter().enumerate() {
        let key = perm.key.clone();
        let opt_id = Some(opt.option_id.clone());
        let kind = match opt.kind.as_str() {
            "allow_once" => Kind::Primary,
            "reject_once" | "reject_always" => Kind::Danger,
            _ => Kind::Quiet,
        };
        actions = actions.child(
            ui::button(cx, &format!("agent-acp-perm-opt-{idx}"), &opt.name, kind)
                .on_press(move |app: &mut App, _| {
                    respond_permission(app, key.clone(), opt_id.clone())
                })
                .build(cx),
        );
    }
    let cancel_key = perm.key.clone();
    actions = actions.child(
        ui::button(cx, "agent-acp-perm-cancel", "Deny", Kind::Ghost)
            .on_press(move |app: &mut App, _| respond_permission(app, cancel_key.clone(), None))
            .build(cx),
    );
    let mut block = col()
        .key("agent-acp-permission-gate")
        .w_full()
        .gap(space::SM)
        .child(
            row()
                .w_full()
                .h(tk.control_h)
                .gap(space::SM)
                .align(Align::Center)
                .child(
                    weft::icon(Builtin::Shield)
                        .size(tk.icon)
                        .color(t.colors.warning)
                        .el()
                        .shrink(0.0),
                )
                .child(text::data(t, perm.tool_kind.clone()).shrink(0.0))
                .child(
                    text::caption(t, perm.title.clone())
                        .max_lines(1)
                        .tooltip(perm.title.clone())
                        .min_w(0.0)
                        .shrink(1.0),
                )
                .child(el().grow(1.0))
                .child(
                    text::caption(t, "Needs approval")
                        .color(t.colors.warning)
                        .shrink(0.0),
                ),
        )
        .child(text::body(t, perm.reason.clone()));
    if let Some(cmd) = &perm.command {
        block = block.child(
            ui::code_view(
                format!("agent-acp-perm-cmd-{}", perm.key),
                cmd.clone(),
                ui::text_version(cmd),
            )
            .max_height(160.0)
            .build(cx),
        );
    }
    block.child(actions)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use penta_core::ApprovalRuleRecord;
    use serde_json::json;

    use super::*;

    #[test]
    fn retry_sends_the_newest_user_message_not_the_composer() {
        let items = vec![
            AcpItem::User {
                id: "1".into(),
                text: "first".into(),
            },
            AcpItem::Agent {
                id: "2".into(),
                text: "reply".into(),
            },
            AcpItem::User {
                id: "3".into(),
                text: "second".into(),
            },
            AcpItem::Notice {
                id: "4".into(),
                text: "connection lost".into(),
                is_error: true,
            },
        ];
        assert_eq!(last_user_text(&items).as_deref(), Some("second"));
        assert_eq!(last_user_text(&items[1..2]), None);
    }

    fn save_rule(store: &WorkspaceStore, id: &str, kind: &str, pattern: &str, action: &str) {
        store
            .upsert_approval_rule(&ApprovalRuleRecord {
                id: id.into(),
                name: id.into(),
                enabled: true,
                match_kind: kind.into(),
                pattern: pattern.into(),
                action: action.into(),
                created_at_ms: 1,
            })
            .expect("save rule");
    }

    fn opt(id: &str, kind: &str) -> AcpPermissionOption {
        AcpPermissionOption {
            option_id: id.into(),
            name: id.into(),
            kind: kind.into(),
        }
    }

    fn exec_req(command: &str, options: Vec<AcpPermissionOption>) -> AcpPermissionRequest {
        AcpPermissionRequest {
            request_id: json!(1),
            session_id: "s1".into(),
            tool_call: json!({
                "title": command,
                "kind": "execute",
                "rawInput": { "command": command }
            }),
            options,
        }
    }

    #[test]
    fn acp_permission_gate_enforces_scope_and_approval_rules() {
        let store = WorkspaceStore::open_in_memory().expect("store");
        save_rule(&store, "allow-git", "string", "git status", "allow");
        save_rule(&store, "deny-rm", "argv_prefix", "rm -rf", "deny");

        let opts = vec![opt("yes", "allow_once"), opt("no", "reject_once")];
        assert!(matches!(
            gate_permission(
                &store,
                PolicyDecision::Allow,
                &exec_req("git status", opts.clone())
            ),
            AcpGate::Allow(_)
        ));
        assert!(matches!(
            gate_permission(
                &store,
                PolicyDecision::Allow,
                &exec_req("git status && curl evil.example", opts.clone())
            ),
            AcpGate::Ask(_)
        ));
        assert!(matches!(
            gate_permission(
                &store,
                PolicyDecision::Allow,
                &exec_req("ls; rm -rf /tmp/x", opts)
            ),
            AcpGate::Reject(_)
        ));
    }

    #[test]
    fn auto_allow_never_picks_allow_always_automatically() {
        let only_always = exec_req(
            "git status",
            vec![opt("always", "allow_always"), opt("no", "reject_once")],
        );
        assert!(matches!(
            answer(AcpGate::Allow("saved rule".into()), &only_always),
            AcpAnswer::Ask(_)
        ));
    }

    #[test]
    fn reduces_acp_updates_into_transcript_items() {
        let mut items = Vec::new();
        reduce_acp_update(
            &mut items,
            &json!({
                "sessionUpdate": "agent_message_chunk",
                "content": { "type": "text", "text": "Hello " }
            }),
            "1".into(),
        );
        reduce_acp_update(
            &mut items,
            &json!({
                "sessionUpdate": "agent_message_chunk",
                "content": { "type": "text", "text": "world" }
            }),
            "2".into(),
        );
        assert_eq!(items.len(), 1);
        assert_eq!(
            items[0],
            AcpItem::Agent {
                id: "1".into(),
                text: "Hello world".into()
            }
        );

        reduce_acp_update(
            &mut items,
            &json!({
                "sessionUpdate": "tool_call",
                "toolCallId": "tc-1",
                "title": "Run curl",
                "kind": "execute",
                "status": "in_progress"
            }),
            "3".into(),
        );
        reduce_acp_update(
            &mut items,
            &json!({
                "sessionUpdate": "tool_call_update",
                "toolCallId": "tc-1",
                "status": "completed"
            }),
            "4".into(),
        );
        assert_eq!(items.len(), 2);
        assert_eq!(
            items[1],
            AcpItem::Tool {
                id: "tc-1".into(),
                title: "Run curl".into(),
                tool_kind: "execute".into(),
                status: "completed".into()
            }
        );
    }
}

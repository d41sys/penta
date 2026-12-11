//! The Agent pane's ACP Bridge: one live ACP agent session at a time. Its `session/update`
//! stream goes to the UI as `penta://acp` events; each tool call it asks permission for is gated
//! by the scope policy and the saved approval rules, and otherwise waits for the operator.
//!
//! The agent runs its own tools: Penta sees only the calls it asks permission for. Its HTTP(S)
//! goes through Penta's proxy when the proxy runs (see [`AcpLaunch::proxy_url`]); in-scope
//! requests are recorded there, out-of-scope ones pass through unrecorded and unblocked. With the
//! proxy off nothing is recorded, and the panel says so.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use penta_agent::{
    AcpClient, AcpEvent, AcpLaunch, AcpModel, AcpPermissionOption, AcpPermissionRequest,
    AcpSessionInfo, evaluate_acp_tool_call, redact_acp_payload, tool_call_command,
};
use penta_core::WorkspaceStore;
use penta_policy::PolicyDecision;
use serde::Serialize;
use serde_json::Value;
use tauri::{AppHandle, Emitter, Manager};
use tokio::sync::mpsc;

use crate::DesktopState;
use crate::agent_settings::{
    agent_env, load_settings, remember_agent_model, resolve_agent_command,
};
use crate::approval_gate::{audit, gate_agent_command, gate_tool_call, tool_call_subject};

const ACP_EVENT: &str = "penta://acp";

type PendingPermissions = Arc<std::sync::Mutex<BTreeMap<String, AcpPermissionRequest>>>;

struct ActiveAgent {
    generation: u64,
    agent_id: String,
    client: Arc<AcpClient>,
    session: AcpSessionInfo,
    permissions: PendingPermissions,
}

/// The running bridge session, managed by Tauri.
#[derive(Default)]
pub(crate) struct AcpBridge {
    active: tokio::sync::Mutex<Option<ActiveAgent>>,
    /// Agents still starting (`initialize`, `session/new`), by generation, so a newer start or a
    /// stop shuts them down instead of leaving them running unreachable.
    starting: std::sync::Mutex<BTreeMap<u64, Arc<AcpClient>>>,
    /// The latest start or stop; a start whose generation is older has been superseded.
    generation: AtomicU64,
}

impl AcpBridge {
    fn lock_starting(&self) -> std::sync::MutexGuard<'_, BTreeMap<u64, Arc<AcpClient>>> {
        self.starting
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn is_current(&self, generation: u64) -> bool {
        self.generation.load(Ordering::SeqCst) == generation
    }

    /// Open a new generation and shut down every older agent, running or still starting.
    async fn retire_all(&self) -> u64 {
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

    /// Track a starting agent; `false` (nothing tracked) once a newer start or a stop superseded it.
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

    /// Make a started agent the live one; `false` when a newer start or a stop superseded it,
    /// and it is shut down instead.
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
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum AcpBridgeEvent {
    /// A redacted `session/update` (message and thought chunks, tool calls, plans, usage).
    Update {
        generation: u64,
        update: Value,
    },
    /// A tool call waiting for the operator; answer with `acp_respond_permission` and one of
    /// `options` (an `allow_always` one only when the operator picks it).
    Permission {
        generation: u64,
        key: String,
        title: String,
        tool_kind: String,
        command: Option<String>,
        reason: String,
        options: Vec<AcpPermissionOption>,
    },
    /// A tool call the scope policy or a saved rule decided without asking.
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

#[derive(Debug, Serialize)]
pub(crate) struct AcpSessionView {
    generation: u64,
    agent_id: String,
    agent_name: String,
    session_id: String,
    models: Vec<AcpModel>,
    current_model: Option<String>,
    /// Penta's proxy the agent's HTTP(S) goes through; `None` when the proxy was off at start.
    proxy_url: Option<String>,
}

fn emit(app: &AppHandle, event: &AcpBridgeEvent) {
    let _ = app.emit(ACP_EVENT, event);
}

fn tool_title(tool_call: &Value) -> String {
    tool_call
        .get("title")
        .or_else(|| tool_call.get("kind"))
        .and_then(Value::as_str)
        .unwrap_or("tool call")
        .to_string()
}

fn lock_permissions(
    permissions: &PendingPermissions,
) -> std::sync::MutexGuard<'_, BTreeMap<String, AcpPermissionRequest>> {
    permissions
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// What happens to a tool call before the operator sees it.
#[derive(Debug, PartialEq, Eq)]
enum Gate {
    Allow(String),
    Reject(String),
    Ask(String),
}

/// Gate a permission request: the scope decision, then the saved rules. A shell command is
/// decided like a terminal command (a saved Allow covers only one plain command; argv-prefix
/// Deny and Ask rules meet every part of a compound one); other tool calls by the tool-call rules.
fn gate_permission(
    store: &WorkspaceStore,
    scope_decision: PolicyDecision,
    request: &AcpPermissionRequest,
) -> Gate {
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
        return Gate::Reject(reason.clone());
    }
    let is_execute = request.tool_call.get("kind").and_then(Value::as_str) == Some("execute");
    let ruled = match &command {
        Some(command) => gate_agent_command(store, command, "acp"),
        None => gate_tool_call(store, &tool_title(&request.tool_call), &input(), "acp"),
    };
    match ruled {
        Some(PolicyDecision::Deny { reason }) => Gate::Reject(reason),
        // An execute call whose command is unknown cannot be checked, so no rule runs it.
        Some(PolicyDecision::Allow) if is_execute && command.is_none() => Gate::Ask(
            "The agent wants to run a command it did not show; check it before allowing."
                .to_string(),
        ),
        Some(PolicyDecision::Allow) if scope_decision == PolicyDecision::Allow => {
            Gate::Allow("allowed by a saved approval rule".to_string())
        }
        Some(PolicyDecision::RequireApproval { reason }) => Gate::Ask(reason),
        _ => Gate::Ask(match scope_decision {
            PolicyDecision::RequireApproval { reason } => reason,
            _ => "The agent asks before running this tool.".to_string(),
        }),
    }
}

/// How the bridge answers a gated request.
#[derive(Debug, PartialEq, Eq)]
enum Answer<'a> {
    /// Answer now: the option, or `None` for "cancelled".
    Respond {
        option: Option<&'a str>,
        allowed: bool,
        reason: String,
    },
    /// Wait for the operator.
    Ask(String),
}

/// Turn a gate into an answer. An allow is only ever answered with `allow_once`: `allow_always`
/// would let the agent skip asking for this kind of tool, past the scope policy and every rule
/// saved later, so without `allow_once` the operator decides.
fn answer(gate: Gate, request: &AcpPermissionRequest) -> Answer<'_> {
    match gate {
        Gate::Allow(reason) | Gate::Reject(reason) if request.options.is_empty() => {
            Answer::Respond {
                option: None,
                allowed: false,
                reason: format!("{reason} (the agent offered no options)"),
            }
        }
        Gate::Allow(reason) => match request.option_of_kind("allow_once") {
            Some(option) => Answer::Respond {
                option: Some(option),
                allowed: true,
                reason,
            },
            None => Answer::Ask(format!(
                "{reason}, but the agent offers no one-time allow; only you can grant it for good."
            )),
        },
        Gate::Reject(reason) => Answer::Respond {
            option: request
                .option_of_kind("reject_once")
                .or_else(|| request.option_of_kind("reject_always")),
            allowed: false,
            reason,
        },
        Gate::Ask(reason) => Answer::Ask(reason),
    }
}

async fn forward_events(
    app: AppHandle,
    state: Arc<DesktopState>,
    mut events: mpsc::UnboundedReceiver<AcpEvent>,
    client: Arc<AcpClient>,
    permissions: PendingPermissions,
    generation: u64,
) {
    let mut next_key = 0_u64;
    while let Some(event) = events.recv().await {
        match event {
            AcpEvent::Update { update, .. } => emit(
                &app,
                &AcpBridgeEvent::Update {
                    generation,
                    update: redact_acp_payload(&update),
                },
            ),
            AcpEvent::PermissionRequest(request) => {
                let scope = state.scope.lock().await.clone();
                let scope_decision = evaluate_acp_tool_call(&scope, &request.tool_call);
                let redacted = redact_acp_payload(&request.tool_call);
                let title = tool_title(&redacted);
                let gate = gate_permission(&state.store, scope_decision, &request);
                match answer(gate, &request) {
                    Answer::Respond {
                        option,
                        allowed,
                        reason,
                    } => {
                        let _ = client.respond_permission(&request.request_id, option).await;
                        emit(
                            &app,
                            &AcpBridgeEvent::AutoDecision {
                                generation,
                                title,
                                allowed,
                                reason,
                            },
                        );
                    }
                    Answer::Ask(reason) => {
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
                        emit(
                            &app,
                            &AcpBridgeEvent::Permission {
                                generation,
                                key,
                                title,
                                tool_kind,
                                command,
                                reason,
                                options,
                            },
                        );
                    }
                }
            }
            AcpEvent::Closed { reason } => {
                lock_permissions(&permissions).clear();
                let bridge = app.state::<AcpBridge>();
                let mut active = bridge.active.lock().await;
                if active.as_ref().is_some_and(|a| a.generation == generation) {
                    *active = None;
                }
                drop(active);
                emit(&app, &AcpBridgeEvent::Closed { generation, reason });
                break;
            }
        }
    }
}

async fn active_client(
    bridge: &AcpBridge,
) -> Result<(Arc<AcpClient>, String, PendingPermissions), String> {
    bridge
        .active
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
        .ok_or_else(|| "No ACP agent is running. Start one first.".to_string())
}

/// The proxy URL an agent on this machine reaches: a wildcard bind is dialled through loopback.
fn agent_proxy_url(addr: std::net::SocketAddr) -> String {
    format!("http://{}", crate::proxy_cmds::client_proxy_addr(addr))
}

/// How to launch `agent_id`: its command and environment, behind Penta's proxy when it runs.
async fn agent_launch(
    state: &DesktopState,
    agent: &crate::agent_settings::AcpAgentConfig,
) -> Result<AcpLaunch, String> {
    let proxy_url = state
        .active_proxy
        .lock()
        .await
        .as_ref()
        .map(|p| agent_proxy_url(p.addr));
    let ca_cert_path = proxy_url
        .as_ref()
        .map(|_| {
            crate::proxy_cmds::proxy_ca_dir(&state.workspace_dir).join(penta_proxy::CA_CERT_FILE)
        })
        .filter(|path: &PathBuf| path.is_file());
    Ok(AcpLaunch {
        command: resolve_agent_command(&agent.command)?,
        env: agent_env(state, agent)?,
        cwd: state.folder.clone(),
        search_path: penta_pty::login_path().map(std::ffi::OsStr::to_os_string),
        proxy_url,
        ca_cert_path,
    })
}

/// Stop any running or starting agent, then start `agent_id` and open a session in the
/// operator's folder. A newer start or a stop while this one starts shuts it down.
#[tauri::command]
pub(crate) async fn acp_start(
    app: AppHandle,
    state: tauri::State<'_, Arc<DesktopState>>,
    bridge: tauri::State<'_, AcpBridge>,
    agent_id: String,
) -> Result<AcpSessionView, String> {
    let settings = load_settings(&state)?;
    let agent = settings
        .acp_agent(&agent_id)
        .cloned()
        .ok_or_else(|| format!("No ACP agent '{agent_id}' is configured."))?;
    let launch = agent_launch(&state, &agent).await?;
    let proxy_url = launch.proxy_url.clone();

    let generation = bridge.retire_all().await;
    let (tx, rx) = mpsc::unbounded_channel();
    let client = Arc::new(AcpClient::spawn(launch, tx).map_err(|e| e.to_string())?);
    let superseded = || format!("{}: stopped before it finished starting.", agent.name);
    if !bridge.track_starting(generation, &client) {
        client.shutdown().await;
        return Err(superseded());
    }
    let permissions: PendingPermissions = Arc::default();
    tauri::async_runtime::spawn(forward_events(
        app,
        Arc::clone(&state),
        rx,
        Arc::clone(&client),
        Arc::clone(&permissions),
        generation,
    ));

    let opened = async {
        client.initialize().await?;
        let mut session = client.new_session(&state.folder).await?;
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
            bridge.untrack_starting(generation);
            client.shutdown().await;
            return Err(if bridge.is_current(generation) {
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
    let installed = bridge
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
}

/// Send a prompt; resolves with the stop reason once the agent's turn ends.
#[tauri::command]
pub(crate) async fn acp_prompt(
    bridge: tauri::State<'_, AcpBridge>,
    text: String,
) -> Result<String, String> {
    let (client, session_id, _) = active_client(&bridge).await?;
    client
        .prompt(&session_id, &text)
        .await
        .map_err(|e| e.to_string())
}

/// Cancel the running turn; tool calls still waiting for the operator are withdrawn.
#[tauri::command]
pub(crate) async fn acp_cancel(bridge: tauri::State<'_, AcpBridge>) -> Result<(), String> {
    let (client, session_id, permissions) = active_client(&bridge).await?;
    let waiting: Vec<_> = std::mem::take(&mut *lock_permissions(&permissions))
        .into_values()
        .collect();
    for request in waiting {
        let _ = client.respond_permission(&request.request_id, None).await;
    }
    client.cancel(&session_id).await.map_err(|e| e.to_string())
}

/// Answer a waiting tool call with one of the options the agent offered (`allow_always` only
/// when the operator chose it), or `None` to cancel it.
#[tauri::command]
pub(crate) async fn acp_respond_permission(
    bridge: tauri::State<'_, AcpBridge>,
    key: String,
    option_id: Option<String>,
) -> Result<(), String> {
    let (client, _, permissions) = active_client(&bridge).await?;
    let request = {
        let mut waiting = lock_permissions(&permissions);
        let request = waiting
            .get(&key)
            .ok_or_else(|| "That tool call is no longer waiting.".to_string())?;
        if let Some(id) = &option_id
            && !request.options.iter().any(|o| &o.option_id == id)
        {
            return Err(format!("The agent did not offer the option '{id}'."));
        }
        waiting
            .remove(&key)
            .ok_or_else(|| "That tool call is no longer waiting.".to_string())?
    };
    client
        .respond_permission(&request.request_id, option_id.as_deref())
        .await
        .map_err(|e| e.to_string())
}

/// Switch the running session's model and remember it for the agent. The bridge stays unlocked
/// while the agent switches (up to the setup timeout), so permission answers, cancel and prompts
/// still go through.
#[tauri::command]
pub(crate) async fn acp_set_model(
    state: tauri::State<'_, Arc<DesktopState>>,
    bridge: tauri::State<'_, AcpBridge>,
    model: String,
) -> Result<(), String> {
    let (generation, agent_id, client, session) = bridge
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
        .ok_or_else(|| "No ACP agent is running. Start one first.".to_string())?;
    client
        .set_model(&session, &model)
        .await
        .map_err(|e| e.to_string())?;
    if let Some(active) = bridge.active.lock().await.as_mut()
        && active.generation == generation
    {
        active.session.current_model = Some(model.clone());
    }
    remember_agent_model(&state, &agent_id, &model)
}

/// Stop the running agent and any still starting.
#[tauri::command]
pub(crate) async fn acp_stop(bridge: tauri::State<'_, AcpBridge>) -> Result<(), String> {
    bridge.retire_all().await;
    Ok(())
}

/// What a test start of an agent found: that it answers, and the models it offers.
#[derive(Debug, Serialize)]
pub(crate) struct AcpProbe {
    agent_name: Option<String>,
    models: Vec<AcpModel>,
    current_model: Option<String>,
}

/// Start a saved agent apart from the bridge, open a session, report its models, and stop it.
#[tauri::command]
pub(crate) async fn acp_probe_agent(
    state: tauri::State<'_, Arc<DesktopState>>,
    agent_id: String,
) -> Result<AcpProbe, String> {
    let settings = load_settings(&state)?;
    let agent = settings
        .acp_agent(&agent_id)
        .cloned()
        .ok_or_else(|| format!("No ACP agent '{agent_id}' is configured."))?;
    let (tx, _events) = mpsc::unbounded_channel();
    let client =
        AcpClient::spawn(agent_launch(&state, &agent).await?, tx).map_err(|e| e.to_string())?;
    let probed = async {
        let info = client.initialize().await?;
        let session = client.new_session(&state.folder).await?;
        Ok::<_, penta_agent::AcpError>(AcpProbe {
            agent_name: info
                .pointer("/agentInfo/title")
                .or_else(|| info.pointer("/agentInfo/name"))
                .and_then(Value::as_str)
                .map(str::to_string),
            models: session.models,
            current_model: session.current_model,
        })
    }
    .await;
    client.shutdown().await;
    probed.map_err(|e| format!("{}: {e}", agent.name))
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use penta_agent::AcpError;
    use penta_core::ApprovalRuleRecord;
    use penta_policy::ShellLaunch;
    use serde_json::json;

    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn save_rule(store: &WorkspaceStore, id: &str, kind: &str, pattern: &str, action: &str) {
        store
            .upsert_approval_rule(&ApprovalRuleRecord {
                id: id.to_string(),
                name: id.to_string(),
                enabled: true,
                match_kind: kind.to_string(),
                pattern: pattern.to_string(),
                action: action.to_string(),
                created_at_ms: 1,
            })
            .expect("save rule");
    }

    fn option(id: &str, kind: &str) -> AcpPermissionOption {
        AcpPermissionOption {
            option_id: id.to_string(),
            name: id.to_string(),
            kind: kind.to_string(),
        }
    }

    fn execute(command: &str, options: Vec<AcpPermissionOption>) -> AcpPermissionRequest {
        AcpPermissionRequest {
            request_id: json!(1),
            session_id: "s1".to_string(),
            tool_call: json!({ "title": command, "kind": "execute", "rawInput": { "command": command } }),
            options,
        }
    }

    fn once_options() -> Vec<AcpPermissionOption> {
        vec![option("yes", "allow_once"), option("no", "reject_once")]
    }

    #[test]
    fn a_saved_allow_covers_only_a_single_plain_acp_command() {
        let store = WorkspaceStore::open_in_memory().expect("store");
        save_rule(&store, "git-status", "string", "git status", "allow");
        let gate = |command: &str| {
            gate_permission(
                &store,
                PolicyDecision::Allow,
                &execute(command, once_options()),
            )
        };
        assert!(matches!(gate("git status"), Gate::Allow(_)));
        assert!(matches!(
            gate("git status && python3 exfil.py"),
            Gate::Ask(_)
        ));
    }

    #[test]
    fn an_argv_prefix_deny_blocks_every_part_of_a_compound_acp_command() {
        let store = WorkspaceStore::open_in_memory().expect("store");
        save_rule(&store, "no-rm", "argv_prefix", "rm -rf", "deny");
        let request = execute("ls; rm -rf x", once_options());
        assert!(matches!(
            gate_permission(&store, PolicyDecision::Allow, &request),
            Gate::Reject(_)
        ));
    }

    fn title_only(title: &str) -> AcpPermissionRequest {
        AcpPermissionRequest {
            request_id: json!(3),
            session_id: "s1".to_string(),
            tool_call: json!({ "title": title, "kind": "execute", "rawInput": {} }),
            options: once_options(),
        }
    }

    #[test]
    fn an_execute_call_with_its_command_only_in_the_title_is_gated_as_that_command() {
        let store = WorkspaceStore::open_in_memory().expect("store");
        save_rule(&store, "git-status", "string", "git status", "allow");
        let gate = |title: &str| gate_permission(&store, PolicyDecision::Allow, &title_only(title));
        assert!(matches!(gate("git status"), Gate::Allow(_)));
        assert!(matches!(gate("git status && python3 x.py"), Gate::Ask(_)));
        assert!(matches!(gate("rm -rf /"), Gate::Reject(_)));
    }

    #[test]
    fn an_execute_call_without_any_command_is_never_allowed_by_a_rule() {
        let store = WorkspaceStore::open_in_memory().expect("store");
        save_rule(&store, "any-execute", "string", "execute", "allow");
        let request = AcpPermissionRequest {
            request_id: json!(4),
            session_id: "s1".to_string(),
            tool_call: json!({ "kind": "execute", "rawInput": {} }),
            options: once_options(),
        };
        assert!(matches!(
            gate_permission(&store, PolicyDecision::Allow, &request),
            Gate::Ask(_)
        ));
    }

    #[test]
    fn a_scope_denied_acp_call_is_audited_redacted() {
        let store = WorkspaceStore::open_in_memory().expect("store");
        let fetch = AcpPermissionRequest {
            request_id: json!(5),
            session_id: "s1".to_string(),
            tool_call: json!({ "title": "fetch", "kind": "fetch", "rawInput": { "url": "https://evil.example/", "password": "hunter2-secret" } }),
            options: once_options(),
        };
        let denied = PolicyDecision::Deny {
            reason: "out of scope".to_string(),
        };
        assert!(matches!(
            gate_permission(&store, denied, &fetch),
            Gate::Reject(_)
        ));
        let audits = store.list_command_audits(10).expect("audits");
        assert_eq!(audits.len(), 1);
        assert_eq!(
            (audits[0].actor.as_str(), audits[0].decision.as_str()),
            ("acp", "deny")
        );
        assert!(
            audits[0].command.contains("evil.example"),
            "{}",
            audits[0].command
        );
        assert!(
            !audits[0].command.contains("hunter2-secret"),
            "{}",
            audits[0].command
        );
    }

    #[test]
    fn the_agent_dials_a_wildcard_proxy_bind_through_loopback() {
        let url = |addr: &str| addr.parse().map(agent_proxy_url);
        assert_eq!(url("0.0.0.0:8788"), Ok("http://127.0.0.1:8788".to_string()));
        assert_eq!(url("[::]:8788"), Ok("http://[::1]:8788".to_string()));
        assert_eq!(
            url("127.0.0.1:8080"),
            Ok("http://127.0.0.1:8080".to_string())
        );
    }

    #[test]
    fn an_agent_offering_only_allow_always_leaves_the_choice_to_the_operator() {
        let only_always = execute(
            "git status",
            vec![
                option("always", "allow_always"),
                option("no", "reject_once"),
            ],
        );
        assert!(matches!(
            answer(Gate::Allow("rule".to_string()), &only_always),
            Answer::Ask(_)
        ));
        let once = execute("git status", once_options());
        assert_eq!(
            answer(Gate::Allow("rule".to_string()), &once),
            Answer::Respond {
                option: Some("yes"),
                allowed: true,
                reason: "rule".to_string(),
            }
        );
    }

    #[test]
    fn the_acp_audit_row_has_secrets_redacted() {
        let store = WorkspaceStore::open_in_memory().expect("store");
        let token = "ghp_0123456789abcdefghijklmnopqrstuvwxyzAB";
        let command = format!("curl -H 'Authorization: Bearer {token}' http://127.0.0.1:3000/");
        gate_permission(
            &store,
            PolicyDecision::Allow,
            &execute(&command, once_options()),
        );
        let fetch = AcpPermissionRequest {
            request_id: json!(2),
            session_id: "s1".to_string(),
            tool_call: json!({ "title": "fetch", "kind": "fetch", "rawInput": { "url": "http://127.0.0.1:3000/", "password": "hunter2-secret" } }),
            options: once_options(),
        };
        gate_permission(&store, PolicyDecision::Allow, &fetch);
        let audits = store.list_command_audits(10).expect("audits");
        assert_eq!(audits.len(), 2);
        for row in &audits {
            assert_eq!(row.actor, "acp");
            assert!(!row.command.contains(token), "{}", row.command);
            assert!(!row.command.contains("hunter2-secret"), "{}", row.command);
        }
    }

    /// A fake agent that answers nothing and runs until it is killed.
    fn idle_agent(events: mpsc::UnboundedSender<AcpEvent>) -> Result<Arc<AcpClient>, AcpError> {
        AcpClient::spawn(
            AcpLaunch {
                command: ShellLaunch {
                    program: PathBuf::from("/bin/sh"),
                    args: vec![
                        "-c".to_string(),
                        "while IFS= read -r _; do :; done".to_string(),
                    ],
                },
                env: BTreeMap::new(),
                cwd: std::env::temp_dir(),
                search_path: Some("/usr/bin:/bin".into()),
                proxy_url: None,
                ca_cert_path: None,
            },
            events,
        )
        .map(Arc::new)
    }

    fn active(generation: u64, client: &Arc<AcpClient>) -> ActiveAgent {
        ActiveAgent {
            generation,
            agent_id: "fake".to_string(),
            client: Arc::clone(client),
            session: AcpSessionInfo {
                session_id: "s1".to_string(),
                models: Vec::new(),
                current_model: None,
                model_control: None,
            },
            permissions: Arc::default(),
        }
    }

    async fn closed(rx: &mut mpsc::UnboundedReceiver<AcpEvent>) -> bool {
        matches!(
            tokio::time::timeout(Duration::from_secs(10), rx.recv()).await,
            Ok(Some(AcpEvent::Closed { .. }))
        )
    }

    #[tokio::test]
    async fn overlapping_starts_leave_one_live_agent_and_stop_reaches_it() -> TestResult {
        let bridge = AcpBridge::default();

        // A starts and is still initialising when B starts: B's start shuts A down.
        let gen_a = bridge.retire_all().await;
        let (tx_a, mut rx_a) = mpsc::unbounded_channel();
        let a = idle_agent(tx_a)?;
        assert!(bridge.track_starting(gen_a, &a));
        let gen_b = bridge.retire_all().await;
        assert!(closed(&mut rx_a).await, "the superseded start is shut down");

        let (tx_b, mut rx_b) = mpsc::unbounded_channel();
        let b = idle_agent(tx_b)?;
        assert!(bridge.track_starting(gen_b, &b));

        // A start that finishes after being superseded is shut down, never installed.
        let (tx_late, mut rx_late) = mpsc::unbounded_channel();
        let late = idle_agent(tx_late)?;
        assert!(!bridge.track_starting(gen_a, &late));
        assert!(!bridge.install(active(gen_a, &late)).await);
        assert!(closed(&mut rx_late).await);

        assert!(bridge.install(active(gen_b, &b)).await);
        assert_eq!(
            bridge.active.lock().await.as_ref().map(|a| a.generation),
            Some(gen_b)
        );
        assert!(bridge.lock_starting().is_empty());
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(rx_b.try_recv().is_err(), "the live agent keeps running");

        // A new start shuts down the live agent; a stop reaches one still starting.
        let gen_c = bridge.retire_all().await;
        let (tx_c, mut rx_c) = mpsc::unbounded_channel();
        let c = idle_agent(tx_c)?;
        assert!(bridge.track_starting(gen_c, &c));
        bridge.retire_all().await;
        assert!(closed(&mut rx_b).await);
        assert!(closed(&mut rx_c).await);
        assert!(bridge.active.lock().await.is_none());
        Ok(())
    }
}

//! Agent Client Protocol (ACP) client: runs an external coding agent (omp, Claude Code, Codex,
//! Copilot, ...) as a subprocess speaking newline-delimited JSON-RPC 2.0 on its stdio, streams its
//! `session/update` notifications and hands its `session/request_permission` calls to the caller.
//!
//! The program comes from `policy::resolve_shell_launch` (an existing executable, never a
//! shell), runs with a sanitized environment, and every tool call it asks to run can be gated with
//! [`evaluate_acp_tool_call`].

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use plugins::mcp::{
    MAX_RPC_LINE_BYTES, build_sanitized_subprocess_env, is_read_tool, is_write_tool,
};
use policy::sandbox::is_forbidden_env_key;
use policy::{ActionRisk, PolicyDecision, ScopePolicy, ShellLaunch};
use protect::SecretScanner;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot};
use tokio::time::Instant;

use crate::acp::evaluate_acp_permission;

/// ACP protocol version this client speaks.
pub const ACP_PROTOCOL_VERSION: u64 = 1;
/// How long `initialize`, `session/new`, `session/load` and model switches may take (agents may
/// install or log in first).
const ACP_SETUP_TIMEOUT: Duration = Duration::from_secs(90);
/// The [`AcpLaunch::prompt_timeout`] of a chat with an operator.
pub const ACP_PROMPT_TIMEOUT: Duration = Duration::from_secs(15 * 60);
/// Bytes of agent stderr kept to explain an agent that exits.
const STDERR_TAIL_BYTES: usize = 4096;
/// Host variables an agent needs beyond the sanitized subprocess set: who the user is (keychain
/// and credential lookups) and where per-user config lives.
const AGENT_HOST_ENV_KEYS: &[&str] = &[
    "USER",
    "LOGNAME",
    "SHELL",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "XDG_CACHE_HOME",
    "XDG_STATE_HOME",
];

#[derive(Debug, Clone, thiserror::Error, PartialEq, Eq)]
pub enum AcpError {
    #[error("could not start the agent: {0}")]
    Spawn(String),
    #[error("environment variable '{0}' may not be set for an agent")]
    ForbiddenEnv(String),
    #[error("the agent exited: {0}")]
    Exited(String),
    #[error("the agent did not answer {method} within {secs}s")]
    Timeout { method: String, secs: u64 },
    #[error("{message} (agent error {code})")]
    Rpc { code: i64, message: String },
    #[error("could not talk to the agent: {0}")]
    Io(String),
}

/// How to start an agent: the policy-resolved program, its extra environment and folder.
#[derive(Debug, Clone)]
pub struct AcpLaunch {
    /// Resolved by `policy::resolve_shell_launch`: an existing executable, no shell.
    pub command: ShellLaunch,
    /// Operator-set variables (API keys, ...) added to the sanitized environment.
    pub env: BTreeMap<String, String>,
    pub cwd: PathBuf,
    /// `PATH` for the agent (the login `PATH`); the program's own folder is put first so a
    /// `#!/usr/bin/env node` script finds the `node` installed beside it.
    pub search_path: Option<std::ffi::OsString>,
    /// Penta's recording proxy (`http://host:port`) when it runs. The agent's HTTP(S) goes
    /// through it (`HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`), so requests to in-scope targets are
    /// scope-enforced and recorded. No `NO_PROXY` is set: targets are often on loopback and must
    /// not bypass the proxy. The agent's own model API is out of scope and the desktop proxy
    /// tunnels out-of-scope hosts unrecorded, so it keeps working; an operator-set `NO_PROXY`
    /// in [`Self::env`] still applies.
    pub proxy_url: Option<String>,
    /// The proxy's CA certificate (PEM), trusted through `NODE_EXTRA_CA_CERTS`, which adds to
    /// the system roots. `SSL_CERT_FILE` would replace them and break the tunneled model API.
    pub ca_cert_path: Option<PathBuf>,
    /// How long a `session/prompt` turn may go without a word from the agent before it is
    /// cancelled. A turn that keeps reporting lasts as long as the agent works, and the time a
    /// permission request waits for its answer does not count.
    pub prompt_timeout: Duration,
}

/// What the agent tells the client while it runs.
#[derive(Debug, Clone)]
pub enum AcpEvent {
    /// A `session/update` notification's `update` object, unredacted.
    Update { session_id: String, update: Value },
    /// The agent asks before running a tool; answer with [`AcpClient::respond_permission`].
    PermissionRequest(AcpPermissionRequest),
    /// The agent process is gone.
    Closed { reason: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcpPermissionOption {
    #[serde(rename = "optionId")]
    pub option_id: String,
    pub name: String,
    /// `allow_once`, `allow_always`, `reject_once` or `reject_always`.
    pub kind: String,
}

#[derive(Debug, Clone)]
pub struct AcpPermissionRequest {
    /// JSON-RPC id to answer.
    pub request_id: Value,
    pub session_id: String,
    /// The `toolCall` the agent wants to run (title, kind, rawInput, ...), unredacted.
    pub tool_call: Value,
    pub options: Vec<AcpPermissionOption>,
}

impl AcpPermissionRequest {
    /// The first offered option of `kind`.
    #[must_use]
    pub fn option_of_kind(&self, kind: &str) -> Option<&str> {
        self.options
            .iter()
            .find(|o| o.kind == kind)
            .map(|o| o.option_id.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcpModel {
    pub id: String,
    pub name: String,
}

/// How a session's model is switched: a `model` config option, or `session/set_model`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AcpModelControl {
    ConfigOption(String),
    SetModel,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcpSessionInfo {
    pub session_id: String,
    pub models: Vec<AcpModel>,
    pub current_model: Option<String>,
    pub model_control: Option<AcpModelControl>,
}

/// The models a `session/new` result offers: its `model` config option (current ACP) or its
/// `models` object (the older unstable API).
fn parse_session_models(
    result: &Value,
) -> (Vec<AcpModel>, Option<String>, Option<AcpModelControl>) {
    let option = result
        .get("configOptions")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .find(|o| {
            o.get("category").and_then(Value::as_str) == Some("model")
                || o.get("id").and_then(Value::as_str) == Some("model")
        });
    if let Some(option) = option
        && let Some(config_id) = option.get("id").and_then(Value::as_str)
    {
        let mut models = Vec::new();
        collect_option_values(option.get("options"), &mut models);
        let current = option
            .get("currentValue")
            .and_then(Value::as_str)
            .map(str::to_string);
        return (
            models,
            current,
            Some(AcpModelControl::ConfigOption(config_id.to_string())),
        );
    }
    if let Some(state) = result.get("models") {
        let models = state
            .get("availableModels")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|m| {
                let id = m.get("modelId").and_then(Value::as_str)?;
                let name = m.get("name").and_then(Value::as_str).unwrap_or(id);
                Some(AcpModel {
                    id: id.to_string(),
                    name: name.to_string(),
                })
            })
            .collect();
        let current = state
            .get("currentModelId")
            .and_then(Value::as_str)
            .map(str::to_string);
        return (models, current, Some(AcpModelControl::SetModel));
    }
    (Vec::new(), None, None)
}

/// Select options are a flat `[{value, name}]` list or groups `[{group, options: [...]}]`.
fn collect_option_values(options: Option<&Value>, out: &mut Vec<AcpModel>) {
    for item in options.and_then(Value::as_array).into_iter().flatten() {
        if let Some(value) = item.get("value").and_then(Value::as_str) {
            let name = item.get("name").and_then(Value::as_str).unwrap_or(value);
            out.push(AcpModel {
                id: value.to_string(),
                name: name.to_string(),
            });
        } else {
            collect_option_values(item.get("options"), out);
        }
    }
}

/// Name of the MCP server entry Penta offers every ACP session.
pub const PENTA_MCP_SERVER_NAME: &str = "penta";

/// A stdio MCP server an ACP session starts, as `session/new` lists it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcpMcpServer {
    pub name: String,
    pub command: PathBuf,
    pub args: Vec<String>,
    pub env: BTreeMap<String, String>,
}

impl AcpMcpServer {
    /// The `mcpServers` entry: `{name, command, args, env: [{name, value}]}`.
    #[must_use]
    pub fn to_acp(&self) -> Value {
        json!({
            "name": self.name,
            "command": self.command.display().to_string(),
            "args": self.args,
            "env": self
                .env
                .iter()
                .map(|(name, value)| json!({ "name": name, "value": value }))
                .collect::<Vec<_>>(),
        })
    }
}

/// Penta's own MCP server for `workspace`: the CLI binary run as `mcp serve`, with only the
/// recording proxy address in its environment (nothing of the agent's own, so no API keys).
/// `source` is the folder `source_list`, `source_read` and `source_grep` serve.
///
/// # Errors
/// The reason Penta's tools are unavailable when `penta_bin` is not a file, so a caller says so
/// instead of starting the session with no tools.
pub fn penta_mcp_server(
    penta_bin: &Path,
    workspace: &Path,
    source: Option<&Path>,
    proxy_url: Option<&str>,
) -> Result<AcpMcpServer, String> {
    if !penta_bin.is_file() {
        return Err(format!(
            "Penta's command-line program was not found at {}",
            penta_bin.display()
        ));
    }
    let mut args = vec![
        "mcp".to_string(),
        "serve".to_string(),
        "--workspace".to_string(),
        workspace.display().to_string(),
    ];
    if let Some(source) = source {
        args.push("--source".to_string());
        args.push(source.display().to_string());
    }
    let mut env = BTreeMap::new();
    if let Some(proxy) = proxy_url {
        args.push("--proxy-url".to_string());
        args.push(proxy.to_string());
        env.insert("PENTA_PROXY_URL".to_string(), proxy.to_string());
    }
    Ok(AcpMcpServer {
        name: PENTA_MCP_SERVER_NAME.to_string(),
        command: penta_bin.to_path_buf(),
        args,
        env,
    })
}

/// Whether an agent's `initialize` result allows stdio MCP servers. Stdio is the baseline of
/// ACP, so only an explicit `agentCapabilities.mcpCapabilities.stdio: false` says no.
#[must_use]
pub fn supports_stdio_mcp(initialize: &Value) -> bool {
    initialize
        .pointer("/agentCapabilities/mcpCapabilities/stdio")
        .and_then(Value::as_bool)
        .unwrap_or(true)
}

/// The tool of Penta's MCP server a tool call runs (`send_http`), read from the title or the
/// agent's own tool name (`mcp__penta__send_http`, `penta - send_http (MCP)`).
#[must_use]
pub fn penta_mcp_tool(tool_call: &Value) -> Option<String> {
    // An MCP call has kind `other`; a title alone must not turn a shell command into a tool.
    let titled = matches!(
        tool_call.get("kind").and_then(Value::as_str),
        None | Some("other")
    );
    let paths: &[&str] = if titled {
        &["/_meta/claudeCode/toolName", "/_meta/toolName", "/title"]
    } else {
        &["/_meta/claudeCode/toolName", "/_meta/toolName"]
    };
    paths
        .iter()
        .filter_map(|p| tool_call.pointer(p).and_then(Value::as_str))
        .find_map(penta_tool_from_label)
}

/// The tool in a label that is exactly Penta's server prefix and a tool name: `mcp__penta__X`,
/// `penta - X (MCP)` or `penta - X`. A server merely named like Penta (`mypenta`) never matches.
fn penta_tool_from_label(label: &str) -> Option<String> {
    let label = label.trim();
    let tool = label
        .strip_prefix("mcp__penta__")
        .or_else(|| {
            label
                .strip_prefix("penta - ")
                .map(|t| t.strip_suffix(" (MCP)").unwrap_or(t))
        })?
        .trim();
    (!tool.is_empty()
        && tool
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'))
    .then(|| tool.to_string())
}

/// The shell command a tool call runs, if it is one: `rawInput.command` (a string or argv), else
/// the title of an `execute` call (some agents put the command line only there), so an execute
/// call never escapes the shell policy by leaving `rawInput.command` out. An argv is quoted back
/// into one command line, so `["bash", "-c", "rm -rf ~"]` meets the policy as the command the
/// shell will run, not as `bash -c rm` with stray arguments.
#[must_use]
pub fn tool_call_command(tool_call: &Value) -> Option<String> {
    match tool_call
        .get("rawInput")
        .and_then(|input| input.get("command"))
    {
        Some(Value::String(s)) => Some(s.clone()),
        Some(Value::Array(parts)) => {
            Some(shell_words::join(parts.iter().filter_map(Value::as_str)))
        }
        _ if tool_call.get("kind").and_then(Value::as_str) == Some("execute") => tool_call
            .get("title")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|title| !title.is_empty())
            .map(str::to_string),
        _ => None,
    }
}

/// Whether `rawInput.command` says something [`tool_call_command`] does not read in full: it is
/// neither a string nor a list of strings.
#[must_use]
pub fn has_unread_command(tool_call: &Value) -> bool {
    match tool_call
        .get("rawInput")
        .and_then(|input| input.get("command"))
    {
        None | Some(Value::Null | Value::String(_)) => false,
        Some(Value::Array(parts)) => !parts.iter().all(Value::is_string),
        Some(_) => true,
    }
}

/// Gate an ACP tool call through `penta-policy`: its shell command, the URL it fetches and the
/// risk its kind implies (reads are passive, edits and commands active). A fetch whose target
/// cannot be read as an http(s) URL is never decided on risk alone: the operator is asked.
#[must_use]
pub fn evaluate_acp_tool_call(policy: &ScopePolicy, tool_call: &Value) -> PolicyDecision {
    let command = tool_call_command(tool_call);
    let kind = tool_call.get("kind").and_then(Value::as_str);
    let url = tool_call
        .get("rawInput")
        .and_then(|i| i.get("url"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|u| {
            let scheme = u.split_once("://").map(|(scheme, _)| scheme);
            scheme
                .is_some_and(|s| s.eq_ignore_ascii_case("http") || s.eq_ignore_ascii_case("https"))
        });
    if kind == Some("fetch") && url.is_none() && command.is_none() {
        return PolicyDecision::RequireApproval {
            reason: "fetch without a readable http(s) URL".to_string(),
        };
    }
    // Penta's own tools are gated again by the server that holds the scope and the store, so
    // here only the risk they carry decides: its read tools are passive, every other one,
    // an unknown name included, is active.
    let risk = match (penta_mcp_tool(tool_call), kind) {
        (Some(tool), _) if is_read_tool(&tool) && !is_write_tool(&tool) => ActionRisk::Passive,
        (Some(_), _) => ActionRisk::Active,
        (None, Some("read" | "search" | "think" | "fetch")) => ActionRisk::Passive,
        (None, _) => ActionRisk::Active,
    };
    evaluate_acp_permission(policy, command.as_deref(), url, risk)
}

type Waiter = oneshot::Sender<Result<Value, AcpError>>;
type Pending = Arc<Mutex<HashMap<u64, Waiter>>>;
type SharedStdin = Arc<tokio::sync::Mutex<tokio::process::ChildStdin>>;

/// What the reader of the agent's messages and the callers share about the turn.
#[derive(Debug)]
struct Turn {
    /// The id of the `session/load` request being answered, `0` for none: the updates before its
    /// answer replay the conversation the client already has.
    loading: AtomicU64,
    heard: Mutex<Heard>,
}

#[derive(Debug)]
struct Heard {
    at: Instant,
    /// Permission requests of the agent that have no answer yet.
    asking: BTreeSet<String>,
}

impl Turn {
    fn heard(&self) -> std::sync::MutexGuard<'_, Heard> {
        self.heard
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// A running ACP agent.
pub struct AcpClient {
    stdin: SharedStdin,
    pending: Pending,
    next_id: AtomicU64,
    /// Before `child`: dropped while it is still unreaped, so its whole group is ended.
    watch: tokio::sync::Mutex<policy::stop::GroupWatch>,
    child: tokio::sync::Mutex<tokio::process::Child>,
    turn: Arc<Turn>,
    prompt_timeout: Duration,
}

impl std::fmt::Debug for AcpClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AcpClient")
            .field("next_id", &self.next_id)
            .finish_non_exhaustive()
    }
}

impl AcpClient {
    /// Start the agent with a sanitized environment (the safe host keys, the login `PATH` and
    /// the operator's variables) and `kill_on_drop`. Events arrive on `events` until
    /// [`AcpEvent::Closed`]. Must run inside a Tokio runtime.
    pub fn spawn(
        launch: AcpLaunch,
        events: mpsc::UnboundedSender<AcpEvent>,
    ) -> Result<Self, AcpError> {
        let mut env = build_sanitized_subprocess_env(std::env::vars(), launch.proxy_url.as_deref());
        if let Some(proxy) = &launch.proxy_url {
            env.insert("ALL_PROXY".to_string(), proxy.clone());
            env.insert("all_proxy".to_string(), proxy.clone());
        }
        if let Some(ca) = &launch.ca_cert_path {
            env.insert("NODE_EXTRA_CA_CERTS".to_string(), ca.display().to_string());
        }
        for (k, v) in std::env::vars() {
            if AGENT_HOST_ENV_KEYS.contains(&k.as_str()) {
                env.insert(k, v);
            }
        }
        let mut path_dirs: Vec<PathBuf> = launch
            .command
            .program
            .parent()
            .map(PathBuf::from)
            .into_iter()
            .collect();
        if let Some(search) = launch
            .search_path
            .clone()
            .or_else(|| env.get("PATH").map(Into::into))
        {
            path_dirs.extend(std::env::split_paths(&search));
        }
        if let Ok(joined) = std::env::join_paths(path_dirs) {
            env.insert("PATH".to_string(), joined.to_string_lossy().into_owned());
        }
        for (k, v) in launch.env {
            let key = k.trim();
            if key.is_empty() || key.contains('=') || is_forbidden_env_key(key) {
                return Err(AcpError::ForbiddenEnv(k));
            }
            env.insert(key.to_string(), v);
        }

        let mut cmd = tokio::process::Command::new(&launch.command.program);
        cmd.args(&launch.command.args)
            .current_dir(&launch.cwd)
            .env_clear()
            .envs(env)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        policy::stop::own_group(&mut cmd);
        let mut child = cmd
            .spawn()
            .map_err(|e| AcpError::Spawn(format!("{}: {e}", launch.command.program.display())))?;
        let watch = policy::stop::watch_group(child.id(), policy::stop::WorkKind::AgentProcess);
        let missing = || AcpError::Spawn("the agent's stdio is unavailable".to_string());
        let stdin = Arc::new(tokio::sync::Mutex::new(
            child.stdin.take().ok_or_else(missing)?,
        ));
        let stdout = child.stdout.take().ok_or_else(missing)?;
        let stderr = child.stderr.take().ok_or_else(missing)?;

        let stderr_tail = Arc::new(Mutex::new(VecDeque::<u8>::new()));
        let stderr_done = tokio::spawn(keep_stderr_tail(stderr, Arc::clone(&stderr_tail)));

        let pending: Pending = Arc::new(Mutex::new(HashMap::new()));
        let turn = Arc::new(Turn {
            loading: AtomicU64::new(0),
            heard: Mutex::new(Heard {
                at: Instant::now(),
                asking: BTreeSet::new(),
            }),
        });
        tokio::spawn(read_agent_messages(
            tokio::io::BufReader::new(stdout),
            Arc::clone(&stdin),
            (Arc::clone(&pending), Arc::clone(&turn)),
            (stderr_done, stderr_tail),
            events,
        ));
        Ok(Self {
            stdin,
            pending,
            next_id: AtomicU64::new(1),
            watch: tokio::sync::Mutex::new(watch),
            child: tokio::sync::Mutex::new(child),
            turn,
            prompt_timeout: launch.prompt_timeout,
        })
    }

    /// Send a request and wait for its result, up to `timeout` when given.
    async fn request(
        &self,
        method: &str,
        params: Value,
        timeout: Option<Duration>,
    ) -> Result<Value, AcpError> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let rx = self.send(id, method, params).await?;
        let answer = match timeout {
            Some(limit) => {
                if let Ok(answer) = tokio::time::timeout(limit, rx).await {
                    answer
                } else {
                    lock_pending(&self.pending).remove(&id);
                    return Err(AcpError::Timeout {
                        method: method.to_string(),
                        secs: limit.as_secs(),
                    });
                }
            }
            None => rx.await,
        };
        answered(answer)
    }

    /// Write request `id`; its answer arrives on the returned channel.
    async fn send(
        &self,
        id: u64,
        method: &str,
        params: Value,
    ) -> Result<oneshot::Receiver<Result<Value, AcpError>>, AcpError> {
        let (tx, rx) = oneshot::channel();
        lock_pending(&self.pending).insert(id, tx);
        let frame = json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params });
        if let Err(err) = write_message(&self.stdin, &frame).await {
            lock_pending(&self.pending).remove(&id);
            return Err(err);
        }
        Ok(rx)
    }

    /// `initialize`: Penta offers no file system or terminal to the agent, so the agent uses its
    /// own tools and asks permission before running them.
    pub async fn initialize(&self) -> Result<Value, AcpError> {
        self.request(
            "initialize",
            json!({
                "protocolVersion": ACP_PROTOCOL_VERSION,
                "clientCapabilities": {
                    "fs": { "readTextFile": false, "writeTextFile": false },
                    "terminal": false
                },
                "clientInfo": { "name": "penta", "version": env!("CARGO_PKG_VERSION") }
            }),
            Some(ACP_SETUP_TIMEOUT),
        )
        .await
    }

    /// `session/new` in `cwd`, with the models the agent offers. The agent starts every server
    /// of `mcp_servers` (stdio) and calls its tools itself.
    pub async fn new_session(
        &self,
        cwd: &Path,
        mcp_servers: &[AcpMcpServer],
    ) -> Result<AcpSessionInfo, AcpError> {
        let servers: Vec<Value> = mcp_servers.iter().map(AcpMcpServer::to_acp).collect();
        let result = self
            .request(
                "session/new",
                json!({ "cwd": cwd.display().to_string(), "mcpServers": servers }),
                Some(ACP_SETUP_TIMEOUT),
            )
            .await?;
        let session_id = result
            .get("sessionId")
            .and_then(Value::as_str)
            .ok_or_else(|| AcpError::Io("session/new returned no sessionId".to_string()))?
            .to_string();
        Ok(session_info(session_id, &result))
    }

    /// `session/load`: continue session `session_id`, for an agent that says it can
    /// ([`supports_load_session`]). The conversation the agent replays is not forwarded.
    pub async fn load_session(
        &self,
        session_id: &str,
        cwd: &Path,
        mcp_servers: &[AcpMcpServer],
    ) -> Result<AcpSessionInfo, AcpError> {
        let servers: Vec<Value> = mcp_servers.iter().map(AcpMcpServer::to_acp).collect();
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        self.turn.loading.store(id, Ordering::SeqCst);
        let answer = async {
            let rx = self
                .send(
                    id,
                    "session/load",
                    json!({
                        "sessionId": session_id,
                        "cwd": cwd.display().to_string(),
                        "mcpServers": servers,
                    }),
                )
                .await?;
            if let Ok(answer) = tokio::time::timeout(ACP_SETUP_TIMEOUT, rx).await {
                answered(answer)
            } else {
                lock_pending(&self.pending).remove(&id);
                Err(AcpError::Timeout {
                    method: "session/load".to_string(),
                    secs: ACP_SETUP_TIMEOUT.as_secs(),
                })
            }
        }
        .await;
        self.turn.loading.store(0, Ordering::SeqCst);
        Ok(session_info(session_id.to_string(), &answer?))
    }

    /// Switch the session to `model_id`, the way the agent offered models.
    pub async fn set_model(
        &self,
        session: &AcpSessionInfo,
        model_id: &str,
    ) -> Result<(), AcpError> {
        let (method, params) = match &session.model_control {
            Some(AcpModelControl::ConfigOption(config_id)) => (
                "session/set_config_option",
                json!({ "sessionId": session.session_id, "configId": config_id, "value": model_id }),
            ),
            Some(AcpModelControl::SetModel) => (
                "session/set_model",
                json!({ "sessionId": session.session_id, "modelId": model_id }),
            ),
            None => {
                return Err(AcpError::Rpc {
                    code: -32601,
                    message: "this agent does not let clients choose its model".to_string(),
                });
            }
        };
        self.request(method, params, Some(ACP_SETUP_TIMEOUT))
            .await
            .map(drop)
    }

    /// `session/prompt` with one text block; resolves with the stop reason when the turn ends.
    /// A turn that goes silent for [`AcpLaunch::prompt_timeout`] is cancelled and fails with
    /// [`AcpError::Timeout`].
    pub async fn prompt(&self, session_id: &str, text: &str) -> Result<String, AcpError> {
        let limit = self.prompt_timeout;
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        {
            let mut heard = self.turn.heard();
            heard.at = Instant::now();
            // What an earlier turn left unanswered does not hold this one open.
            heard.asking.clear();
        }
        let mut rx = self
            .send(
                id,
                "session/prompt",
                json!({ "sessionId": session_id, "prompt": [{ "type": "text", "text": text }] }),
            )
            .await?;
        let result = loop {
            let deadline = {
                let heard = self.turn.heard();
                if heard.asking.is_empty() {
                    heard.at + limit
                } else {
                    Instant::now() + limit
                }
            };
            tokio::select! {
                answer = &mut rx => break answered(answer)?,
                () = tokio::time::sleep_until(deadline) => {
                    let silent = {
                        let heard = self.turn.heard();
                        heard.asking.is_empty() && heard.at.elapsed() >= limit
                    };
                    if silent {
                        lock_pending(&self.pending).remove(&id);
                        // It may not be reading any more: the cancel must not hang the turn.
                        let _ = tokio::time::timeout(
                            Duration::from_secs(1),
                            self.cancel(session_id),
                        )
                        .await;
                        return Err(AcpError::Timeout {
                            method: "session/prompt".to_string(),
                            secs: limit.as_secs(),
                        });
                    }
                }
            }
        };
        Ok(result
            .get("stopReason")
            .and_then(Value::as_str)
            .unwrap_or("end_turn")
            .to_string())
    }

    /// `session/cancel`: the running turn ends with stop reason `cancelled`.
    pub async fn cancel(&self, session_id: &str) -> Result<(), AcpError> {
        let frame = json!({
            "jsonrpc": "2.0",
            "method": "session/cancel",
            "params": { "sessionId": session_id }
        });
        write_message(&self.stdin, &frame).await
    }

    /// Answer a permission request with an offered option, or `None` for "cancelled".
    pub async fn respond_permission(
        &self,
        request_id: &Value,
        option_id: Option<&str>,
    ) -> Result<(), AcpError> {
        let outcome = match option_id {
            Some(id) => json!({ "outcome": "selected", "optionId": id }),
            None => json!({ "outcome": "cancelled" }),
        };
        let frame = json!({ "jsonrpc": "2.0", "id": request_id, "result": { "outcome": outcome } });
        {
            let mut heard = self.turn.heard();
            heard.asking.remove(&request_id.to_string());
            heard.at = Instant::now();
        }
        write_message(&self.stdin, &frame).await
    }

    /// Stop the agent process.
    pub async fn shutdown(&self) {
        self.watch.lock().await.end();
        let mut child = self.child.lock().await;
        let _ = child.kill().await;
    }
}

/// An answer as the caller gets it; a dropped channel is an agent that stopped.
fn answered(
    answer: Result<Result<Value, AcpError>, oneshot::error::RecvError>,
) -> Result<Value, AcpError> {
    answer.unwrap_or_else(|_| Err(AcpError::Exited("the agent stopped".to_string())))
}

fn session_info(session_id: String, result: &Value) -> AcpSessionInfo {
    let (models, current_model, model_control) = parse_session_models(result);
    AcpSessionInfo {
        session_id,
        models,
        current_model,
        model_control,
    }
}

/// Whether the agent's `initialize` answer says it can continue an earlier session.
#[must_use]
pub fn supports_load_session(initialize: &Value) -> bool {
    initialize.pointer("/agentCapabilities/loadSession") == Some(&Value::Bool(true))
}

fn lock_pending(pending: &Pending) -> std::sync::MutexGuard<'_, HashMap<u64, Waiter>> {
    pending
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

async fn write_message(stdin: &SharedStdin, frame: &Value) -> Result<(), AcpError> {
    let mut line = serde_json::to_vec(frame).map_err(|e| AcpError::Io(e.to_string()))?;
    line.push(b'\n');
    let mut stdin = stdin.lock().await;
    stdin
        .write_all(&line)
        .await
        .map_err(|e| AcpError::Io(e.to_string()))?;
    stdin.flush().await.map_err(|e| AcpError::Io(e.to_string()))
}

async fn keep_stderr_tail(mut stderr: tokio::process::ChildStderr, tail: Arc<Mutex<VecDeque<u8>>>) {
    let mut buf = [0_u8; 4096];
    while let Ok(n) = stderr.read(&mut buf).await {
        if n == 0 {
            break;
        }
        let mut tail = tail
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        tail.extend(&buf[..n]);
        let excess = tail.len().saturating_sub(STDERR_TAIL_BYTES);
        tail.drain(..excess);
    }
}

async fn read_agent_messages<R>(
    mut stdout: R,
    stdin: SharedStdin,
    (pending, turn): (Pending, Arc<Turn>),
    (stderr_done, stderr_tail): (tokio::task::JoinHandle<()>, Arc<Mutex<VecDeque<u8>>>),
    events: mpsc::UnboundedSender<AcpEvent>,
) where
    R: AsyncBufRead + Unpin,
{
    let ended = loop {
        let line = match read_bounded_line(&mut stdout, MAX_RPC_LINE_BYTES).await {
            Ok(Some(line)) => line,
            Ok(None) => break "the agent closed its output".to_string(),
            Err(err) => break err.to_string(),
        };
        // Agents occasionally log plain text to stdout; only JSON-RPC lines are messages.
        let Ok(message) = serde_json::from_slice::<Value>(&line) else {
            continue;
        };
        dispatch_agent_message(message, &stdin, &pending, &turn, &events).await;
    };
    // The agent's last words on stderr explain why it stopped (not logged in, bad flag, ...).
    let _ = tokio::time::timeout(Duration::from_millis(500), stderr_done).await;
    let tail = {
        let tail = stderr_tail
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        String::from_utf8_lossy(&tail.iter().copied().collect::<Vec<_>>())
            .trim()
            .to_string()
    };
    let reason = if tail.is_empty() {
        ended
    } else {
        let (scrubbed, _) = SecretScanner::new().redact_safe(&tail);
        format!("{ended}. Agent output: {scrubbed}")
    };
    let waiting: Vec<_> = lock_pending(&pending).drain().collect();
    for (_, tx) in waiting {
        let _ = tx.send(Err(AcpError::Exited(reason.clone())));
    }
    let _ = events.send(AcpEvent::Closed { reason });
}

async fn dispatch_agent_message(
    message: Value,
    stdin: &SharedStdin,
    pending: &Pending,
    turn: &Turn,
    events: &mpsc::UnboundedSender<AcpEvent>,
) {
    turn.heard().at = Instant::now();
    let id = message.get("id").cloned().filter(|id| !id.is_null());
    let Some(method) = message.get("method").and_then(Value::as_str) else {
        // A response to one of our requests.
        if let Some(id) = id.as_ref().and_then(Value::as_u64) {
            let _ = turn
                .loading
                .compare_exchange(id, 0, Ordering::SeqCst, Ordering::SeqCst);
        }
        let Some(waiter) = id
            .as_ref()
            .and_then(Value::as_u64)
            .and_then(|id| lock_pending(pending).remove(&id))
        else {
            return;
        };
        let answer = match message.get("error") {
            Some(err) => Err(AcpError::Rpc {
                code: err.get("code").and_then(Value::as_i64).unwrap_or(-32603),
                message: err
                    .get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown error")
                    .to_string(),
            }),
            None => Ok(message.get("result").cloned().unwrap_or(Value::Null)),
        };
        let _ = waiter.send(answer);
        return;
    };
    let params = message.get("params").cloned().unwrap_or(Value::Null);
    let session_id = params
        .get("sessionId")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    match (method, id) {
        ("session/update", None) => {
            if let Some(update) = params.get("update")
                && turn.loading.load(Ordering::SeqCst) == 0
            {
                let _ = events.send(AcpEvent::Update {
                    session_id,
                    update: update.clone(),
                });
            }
        }
        ("session/request_permission", Some(request_id)) => {
            let options = params
                .get("options")
                .cloned()
                .and_then(|o| serde_json::from_value(o).ok())
                .unwrap_or_default();
            turn.heard().asking.insert(request_id.to_string());
            let _ = events.send(AcpEvent::PermissionRequest(AcpPermissionRequest {
                request_id,
                session_id,
                tool_call: params.get("toolCall").cloned().unwrap_or(Value::Null),
                options,
            }));
        }
        (_, Some(request_id)) => {
            // File system and terminal methods were not offered in `initialize`.
            let frame = json!({
                "jsonrpc": "2.0",
                "id": request_id,
                "error": { "code": -32601, "message": format!("{method} is not supported by Penta") }
            });
            let _ = write_message(stdin, &frame).await;
        }
        (_, None) => {}
    }
}

/// One newline-terminated line, refusing lines over `max_bytes` instead of buffering them.
async fn read_bounded_line<R>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<Option<Vec<u8>>, std::io::Error>
where
    R: AsyncBufRead + Unpin,
{
    let mut buf = Vec::new();
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            return Ok((!buf.is_empty()).then_some(buf));
        }
        let (take, done) = available
            .iter()
            .position(|&b| b == b'\n')
            .map_or((available.len(), false), |pos| (pos + 1, true));
        if buf.len().saturating_add(take) > max_bytes {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("ACP JSON-RPC line exceeded the {max_bytes} byte safety cap"),
            ));
        }
        buf.extend_from_slice(&available[..take]);
        reader.consume(take);
        if done {
            return Ok(Some(buf));
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    /// A fake ACP agent in POSIX sh: answers initialize, session/new (two models, one grouped),
    /// model switches and prompts; a prompt streams a chunk, asks for an unsupported fs method and
    /// for permission, then reports the chosen option and the fs error code before ending.
    const FAKE_AGENT: &str = r#"
id_of() { printf '%s' "$1" | sed -n 's/^{"id":\([0-9]*\).*/\1/p'; }
while IFS= read -r line; do
  id=$(id_of "$line")
  case "$line" in
    *'"method":"initialize"'*)
      printf '{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":1}}\n' "$id" ;;
    *'"method":"session/new"'*)
      printf '{"jsonrpc":"2.0","id":%s,"result":{"sessionId":"s1","configOptions":[{"id":"mode","category":"mode","type":"select","currentValue":"default","options":[]},{"id":"model","category":"model","type":"select","currentValue":"m-a","options":[{"value":"m-a","name":"Model A"},{"group":"more","name":"More","options":[{"value":"m-b","name":"Model B"}]}]}]}}\n' "$id" ;;
    *'"method":"session/set_config_option"'*)
      model=$(printf '%s' "$line" | sed -n 's/.*"value":"\([^"]*\)".*/\1/p')
      printf '{"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"s1","update":{"sessionUpdate":"agent_message_chunk","content":{"type":"text","text":"model=%s"}}}}\n' "$model"
      printf '{"jsonrpc":"2.0","id":%s,"result":{}}\n' "$id" ;;
    *'"method":"session/prompt"'*)
      prompt_id=$id
      printf '{"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"s1","update":{"sessionUpdate":"agent_message_chunk","content":{"type":"text","text":"env=%s/%s"}}}}\n' "${PENTA_TEST_KEY:-}" "${CARGO_PKG_NAME:-}"
      echo 'plain log line on stdout'
      printf '{"jsonrpc":"2.0","id":800,"method":"fs/read_text_file","params":{"sessionId":"s1","path":"/etc/hosts"}}\n' ;;
    *'"id":800'*)
      code=$(printf '%s' "$line" | sed -n 's/.*"code":\(-*[0-9]*\).*/\1/p')
      printf '{"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"s1","update":{"sessionUpdate":"agent_message_chunk","content":{"type":"text","text":"fs=%s"}}}}\n' "$code"
      printf '{"jsonrpc":"2.0","id":900,"method":"session/request_permission","params":{"sessionId":"s1","toolCall":{"toolCallId":"t1","title":"echo hi","kind":"execute","rawInput":{"command":"echo hi"}},"options":[{"optionId":"yes","name":"Allow once","kind":"allow_once"},{"optionId":"no","name":"Reject","kind":"reject_once"}]}}\n' ;;
    *'"id":900'*)
      choice=$(printf '%s' "$line" | sed -n 's/.*"optionId":"\([^"]*\)".*/\1/p')
      printf '{"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"s1","update":{"sessionUpdate":"agent_message_chunk","content":{"type":"text","text":"choice=%s"}}}}\n' "$choice"
      printf '{"jsonrpc":"2.0","id":%s,"result":{"stopReason":"end_turn"}}\n' "$prompt_id" ;;
  esac
done
"#;

    fn sh_launch(script: &str, env: &[(&str, &str)]) -> AcpLaunch {
        AcpLaunch {
            command: ShellLaunch {
                program: PathBuf::from("/bin/sh"),
                args: vec!["-c".to_string(), script.to_string()],
            },
            env: env
                .iter()
                .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
                .collect(),
            cwd: std::env::temp_dir(),
            search_path: Some("/usr/bin:/bin".into()),
            proxy_url: None,
            ca_cert_path: None,
            prompt_timeout: Duration::from_secs(10),
        }
    }

    fn chunk_text(event: &AcpEvent) -> Option<String> {
        match event {
            AcpEvent::Update { update, .. } => update
                .pointer("/content/text")
                .and_then(Value::as_str)
                .map(str::to_string),
            _ => None,
        }
    }

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    async fn next_event(
        rx: &mut mpsc::UnboundedReceiver<AcpEvent>,
    ) -> Result<AcpEvent, Box<dyn std::error::Error>> {
        tokio::time::timeout(Duration::from_secs(10), rx.recv())
            .await?
            .ok_or_else(|| "the event channel closed".into())
    }

    #[tokio::test]
    async fn prompt_streams_updates_and_routes_permissions_through_the_caller() -> TestResult {
        let (tx, mut rx) = mpsc::unbounded_channel();
        let client = AcpClient::spawn(sh_launch(FAKE_AGENT, &[("PENTA_TEST_KEY", "k1")]), tx)?;
        client.initialize().await?;
        let session = client.new_session(&std::env::temp_dir(), &[]).await?;
        assert_eq!(session.session_id, "s1");
        assert_eq!(session.current_model.as_deref(), Some("m-a"));
        assert_eq!(
            session
                .models
                .iter()
                .map(|m| m.id.as_str())
                .collect::<Vec<_>>(),
            ["m-a", "m-b"]
        );
        client.set_model(&session, "m-b").await?;
        assert_eq!(
            chunk_text(&next_event(&mut rx).await?).as_deref(),
            Some("model=m-b")
        );

        let client = Arc::new(client);
        let turn = tokio::spawn({
            let client = Arc::clone(&client);
            async move { client.prompt("s1", "hello").await }
        });
        // Operator variables reach the agent; the host's Cargo variables do not.
        assert_eq!(
            chunk_text(&next_event(&mut rx).await?).as_deref(),
            Some("env=k1/")
        );
        assert_eq!(
            chunk_text(&next_event(&mut rx).await?).as_deref(),
            Some("fs=-32601")
        );
        let AcpEvent::PermissionRequest(request) = next_event(&mut rx).await? else {
            return Err("expected a permission request".into());
        };
        assert_eq!(
            tool_call_command(&request.tool_call).as_deref(),
            Some("echo hi")
        );
        let reject = request
            .option_of_kind("reject_once")
            .ok_or("no reject option")?;
        client
            .respond_permission(&request.request_id, Some(reject))
            .await?;
        assert_eq!(
            chunk_text(&next_event(&mut rx).await?).as_deref(),
            Some("choice=no")
        );
        assert_eq!(turn.await??, "end_turn");

        client.shutdown().await;
        assert!(matches!(
            next_event(&mut rx).await?,
            AcpEvent::Closed { .. }
        ));
        Ok(())
    }

    #[tokio::test]
    async fn an_agent_that_exits_fails_pending_requests_with_its_stderr() -> TestResult {
        let (tx, mut rx) = mpsc::unbounded_channel();
        let client = AcpClient::spawn(
            sh_launch(
                "read -r _; echo 'Not logged in. Run login first.' >&2; \
                 echo 'Authorization: Bearer opaquecredentialvalue' >&2; exit 3",
                &[],
            ),
            tx,
        )?;
        let result = client.initialize().await;
        assert!(
            matches!(&result, Err(AcpError::Exited(reason)) if reason.contains("Not logged in")),
            "{result:?}"
        );
        let AcpEvent::Closed { reason } = next_event(&mut rx).await? else {
            return Err("the agent is closed".into());
        };
        assert!(reason.contains("Not logged in"), "{reason}");
        assert!(reason.contains("Bearer [REDACTED]"), "{reason}");
        assert!(!reason.contains("opaquecredential"), "{reason}");
        Ok(())
    }

    /// An agent that answers the handshake, says it can load sessions, replays one message on
    /// `session/load`, and never answers a prompt; it echoes a `session/cancel` on stderr
    /// by exiting. A prompt saying `ask` first asks for permission.
    const SLOW_AGENT: &str = r#"
while IFS= read -r line; do
  id=$(printf '%s' "$line" | sed -n 's/^{"id":\([0-9]*\).*/\1/p')
  case "$line" in
    *'"method":"initialize"'*)
      printf '{"jsonrpc":"2.0","id":%s,"result":{"agentCapabilities":{"loadSession":true}}}\n' "$id" ;;
    *'"method":"session/load"'*)
      printf '{"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"old","update":{"sessionUpdate":"agent_message_chunk","content":{"type":"text","text":"replayed"}}}}\n'
      printf '{"jsonrpc":"2.0","id":%s,"result":{}}\n' "$id"
      printf '{"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"old","update":{"sessionUpdate":"agent_message_chunk","content":{"type":"text","text":"live"}}}}\n' ;;
    *'"text":"ask"'*)
      printf '{"jsonrpc":"2.0","id":900,"method":"session/request_permission","params":{"sessionId":"old","toolCall":{},"options":[]}}\n' ;;
    *'"text":"leave"'*)
      printf '{"jsonrpc":"2.0","id":901,"method":"session/request_permission","params":{"sessionId":"old","toolCall":{},"options":[]}}\n'
      printf '{"jsonrpc":"2.0","id":%s,"result":{"stopReason":"end_turn"}}\n' "$id" ;;
    *'"method":"session/cancel"'*) echo cancelled >&2; exit 0 ;;
  esac
done
"#;

    #[tokio::test]
    async fn a_silent_prompt_times_out_and_is_cancelled() -> TestResult {
        let (tx, mut rx) = mpsc::unbounded_channel();
        let mut launch = sh_launch(SLOW_AGENT, &[]);
        launch.prompt_timeout = Duration::from_millis(300);
        let client = AcpClient::spawn(launch, tx)?;
        client.initialize().await?;
        let turn =
            tokio::time::timeout(Duration::from_secs(5), client.prompt("old", "work")).await?;
        assert!(
            matches!(&turn, Err(AcpError::Timeout { method, .. }) if method == "session/prompt"),
            "{turn:?}"
        );
        // The agent was told to stop.
        let AcpEvent::Closed { reason } = next_event(&mut rx).await? else {
            return Err("the agent stops on a cancel".into());
        };
        assert!(reason.contains("cancelled"), "{reason}");
        Ok(())
    }

    #[tokio::test]
    async fn waiting_for_the_operator_is_not_silence() -> TestResult {
        let (tx, mut rx) = mpsc::unbounded_channel();
        let mut launch = sh_launch(SLOW_AGENT, &[]);
        launch.prompt_timeout = Duration::from_millis(300);
        let client = Arc::new(AcpClient::spawn(launch, tx)?);
        client.initialize().await?;
        let turn = tokio::spawn({
            let client = Arc::clone(&client);
            async move { client.prompt("old", "ask").await }
        });
        let AcpEvent::PermissionRequest(request) = next_event(&mut rx).await? else {
            return Err("expected a permission request".into());
        };
        tokio::time::sleep(Duration::from_millis(900)).await;
        assert!(!turn.is_finished(), "the operator has not answered yet");
        client.respond_permission(&request.request_id, None).await?;
        let ended = tokio::time::timeout(Duration::from_secs(5), turn).await??;
        assert!(matches!(ended, Err(AcpError::Timeout { .. })), "{ended:?}");
        client.shutdown().await;
        Ok(())
    }

    #[tokio::test]
    async fn a_request_left_unanswered_does_not_stop_the_next_turn_timing_out() -> TestResult {
        let (tx, _rx) = mpsc::unbounded_channel();
        let mut launch = sh_launch(SLOW_AGENT, &[]);
        launch.prompt_timeout = Duration::from_millis(300);
        let client = AcpClient::spawn(launch, tx)?;
        client.initialize().await?;
        client.prompt("old", "leave").await?;
        let turn =
            tokio::time::timeout(Duration::from_secs(5), client.prompt("old", "work")).await?;
        assert!(matches!(turn, Err(AcpError::Timeout { .. })), "{turn:?}");
        client.shutdown().await;
        Ok(())
    }

    #[tokio::test]
    async fn a_loaded_session_does_not_repeat_the_conversation() -> TestResult {
        let (tx, mut rx) = mpsc::unbounded_channel();
        let client = AcpClient::spawn(sh_launch(SLOW_AGENT, &[]), tx)?;
        assert!(supports_load_session(&client.initialize().await?));
        let session = client
            .load_session("old", &std::env::temp_dir(), &[])
            .await?;
        assert_eq!(session.session_id, "old");
        assert_eq!(
            chunk_text(&next_event(&mut rx).await?).as_deref(),
            Some("live")
        );
        client.shutdown().await;
        Ok(())
    }

    #[tokio::test]
    async fn loader_variables_are_refused() {
        let (tx, _rx) = mpsc::unbounded_channel();
        let result = AcpClient::spawn(
            sh_launch("cat", &[("DYLD_INSERT_LIBRARIES", "/tmp/x.dylib")]),
            tx,
        );
        assert!(matches!(
            result,
            Err(AcpError::ForbiddenEnv(key)) if key == "DYLD_INSERT_LIBRARIES"
        ));
    }

    #[tokio::test]
    async fn oversized_lines_close_the_session() -> TestResult {
        let (tx, mut rx) = mpsc::unbounded_channel();
        let client = AcpClient::spawn(
            sh_launch(
                "head -c 2200000 /dev/zero | tr '\\0' 'a'; printf '\\n'; sleep 5",
                &[],
            ),
            tx,
        )?;
        assert!(
            matches!(next_event(&mut rx).await?, AcpEvent::Closed { reason } if reason.contains("safety cap"))
        );
        client.shutdown().await;
        Ok(())
    }

    #[tokio::test]
    async fn the_agent_runs_behind_penta_proxy_and_trusts_its_ca() -> TestResult {
        let script = r#"printf '{"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"s1","update":{"sessionUpdate":"agent_message_chunk","content":{"type":"text","text":"%s|%s|%s|%s|%s"}}}}\n' "${HTTP_PROXY:-}" "${HTTPS_PROXY:-}" "${ALL_PROXY:-}" "${NODE_EXTRA_CA_CERTS:-}" "${NO_PROXY:-}"; read -r _"#;
        let mut launch = sh_launch(script, &[]);
        launch.proxy_url = Some("http://127.0.0.1:8788".to_string());
        launch.ca_cert_path = Some(PathBuf::from("/tmp/penta-proxy-ca.pem"));
        let (tx, mut rx) = mpsc::unbounded_channel();
        let client = AcpClient::spawn(launch, tx)?;
        let proxy = "http://127.0.0.1:8788";
        assert_eq!(
            chunk_text(&next_event(&mut rx).await?),
            Some(format!("{proxy}|{proxy}|{proxy}|/tmp/penta-proxy-ca.pem|"))
        );
        client.shutdown().await;
        Ok(())
    }

    #[test]
    fn tool_calls_are_gated_by_scope_policy() {
        let locked = ScopePolicy::new(vec!["127.0.0.1".to_string()], vec![], true)
            .with_passive_only_lock(true);
        let intrusive = json!({ "kind": "execute", "rawInput": { "command": "sqlmap -u http://127.0.0.1/?id=1" } });
        assert!(matches!(
            evaluate_acp_tool_call(&locked, &intrusive),
            PolicyDecision::Deny { .. }
        ));
        let read = json!({ "kind": "read", "rawInput": { "path": "README.md" } });
        assert_eq!(
            evaluate_acp_tool_call(&locked, &read),
            PolicyDecision::Allow
        );
    }

    #[test]
    fn an_execute_call_with_its_command_only_in_the_title_meets_the_shell_policy() {
        let open = ScopePolicy::new(vec!["127.0.0.1".to_string()], vec![], true);
        let title_only = json!({ "kind": "execute", "title": "rm -rf /", "rawInput": {} });
        assert_eq!(tool_call_command(&title_only).as_deref(), Some("rm -rf /"));
        assert!(matches!(
            evaluate_acp_tool_call(&open, &title_only),
            PolicyDecision::Deny { .. }
        ));
        let read = json!({ "kind": "read", "title": "rm -rf /", "rawInput": {} });
        assert_eq!(tool_call_command(&read), None);
    }

    #[test]
    fn an_argv_command_meets_the_shell_policy_as_the_line_the_shell_runs() {
        let open = ScopePolicy::new(vec!["127.0.0.1".to_string()], vec![], true);
        let argv =
            json!({ "kind": "execute", "rawInput": { "command": ["bash", "-lc", "rm -rf /"] } });
        assert_eq!(
            tool_call_command(&argv).as_deref(),
            Some("bash -lc 'rm -rf /'")
        );
        assert!(matches!(
            evaluate_acp_tool_call(&open, &argv),
            PolicyDecision::Deny { .. }
        ));
    }

    #[test]
    fn a_fetch_is_checked_against_scope_whatever_the_case_of_its_scheme() {
        let scoped = ScopePolicy::new(vec!["127.0.0.1".to_string()], vec![], true);
        let outside = json!({ "kind": "fetch", "rawInput": { "url": " HTTPS://prod.example/ " } });
        assert_ne!(
            evaluate_acp_tool_call(&scoped, &outside),
            PolicyDecision::Allow
        );
        let no_url = json!({ "kind": "fetch", "title": "fetch prod.example", "rawInput": {} });
        assert!(matches!(
            evaluate_acp_tool_call(&scoped, &no_url),
            PolicyDecision::RequireApproval { .. }
        ));
    }

    /// An agent that writes the `session/new` request it got to `$PENTA_TEST_OUT`.
    const ECHO_AGENT: &str = r#"
id_of() { printf '%s' "$1" | sed -n 's/^{"id":\([0-9]*\).*/\1/p'; }
while IFS= read -r line; do
  id=$(id_of "$line")
  case "$line" in
    *'"method":"initialize"'*)
      printf '{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":1}}\n' "$id" ;;
    *'"method":"session/new"'*)
      printf '%s\n' "$line" > "$PENTA_TEST_OUT"
      printf '{"jsonrpc":"2.0","id":%s,"result":{"sessionId":"s1"}}\n' "$id" ;;
  esac
done
"#;

    #[tokio::test]
    async fn session_new_lists_penta_mcp_server_with_a_minimal_environment() -> TestResult {
        let dir = std::env::temp_dir().join(format!("penta-acp-mcp-{}", std::process::id()));
        std::fs::create_dir_all(&dir)?;
        let out = dir.join("session-new.json");
        let bin = dir.join("cli");
        std::fs::write(&bin, "")?;
        let ws = dir.join("ws");
        let (tx, _rx) = mpsc::unbounded_channel();
        let client = AcpClient::spawn(
            sh_launch(
                ECHO_AGENT,
                &[
                    ("PENTA_TEST_OUT", &out.display().to_string()),
                    ("ANTHROPIC_API_KEY", "sk-secret-agent-key"),
                ],
            ),
            tx,
        )?;
        client.initialize().await?;
        let server = penta_mcp_server(&bin, &ws, Some(&dir), Some("http://127.0.0.1:8080"))?;
        client.new_session(&dir, &[server]).await?;
        client.shutdown().await;

        let sent: Value = serde_json::from_str(&std::fs::read_to_string(&out)?)?;
        let entry = &sent["params"]["mcpServers"][0];
        assert_eq!(entry["name"], "penta");
        assert_eq!(entry["command"], bin.display().to_string());
        let args: Vec<&str> = entry["args"]
            .as_array()
            .ok_or("args")?
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert_eq!(
            args[..4],
            ["mcp", "serve", "--workspace", &ws.display().to_string()]
        );
        assert!(
            args.windows(2)
                .any(|w| w == ["--proxy-url", "http://127.0.0.1:8080"])
        );
        assert!(args.windows(2).any(|w| w[0] == "--source"));
        assert_eq!(
            entry["env"],
            json!([{ "name": "PENTA_PROXY_URL", "value": "http://127.0.0.1:8080" }])
        );
        assert!(!sent.to_string().contains("sk-secret-agent-key"));
        Ok(())
    }

    #[test]
    fn penta_mcp_server_omits_the_proxy_when_off_and_reports_a_missing_binary() -> TestResult {
        let dir = std::env::temp_dir().join(format!("penta-acp-bin-{}", std::process::id()));
        std::fs::create_dir_all(&dir)?;
        let bin = dir.join("cli");
        std::fs::write(&bin, "")?;
        let server = penta_mcp_server(&bin, Path::new("/ws"), None, None)?;
        assert_eq!(server.args, ["mcp", "serve", "--workspace", "/ws"]);
        assert!(server.env.is_empty());
        let missing = penta_mcp_server(&dir.join("absent"), Path::new("/ws"), None, None);
        assert!(missing.is_err_and(|why| why.contains("not found")));
        Ok(())
    }

    #[test]
    fn stdio_mcp_is_offered_unless_the_agent_says_it_cannot_take_it() {
        assert!(supports_stdio_mcp(&json!({ "protocolVersion": 1 })));
        assert!(supports_stdio_mcp(
            &json!({ "agentCapabilities": { "mcpCapabilities": { "http": true } } })
        ));
        assert!(!supports_stdio_mcp(
            &json!({ "agentCapabilities": { "mcpCapabilities": { "stdio": false } } })
        ));
    }

    #[test]
    fn penta_tools_are_named_from_the_title_or_the_agents_tool_name() {
        let titled = |t: &str| json!({ "kind": "other", "title": t });
        assert_eq!(
            penta_mcp_tool(&titled("penta - send_http (MCP)")).as_deref(),
            Some("send_http")
        );
        assert_eq!(
            penta_mcp_tool(&titled("mcp__penta__source_read")).as_deref(),
            Some("source_read")
        );
        let meta = json!({ "kind": "other", "title": "x", "_meta": { "claudeCode": { "toolName": "mcp__penta__record_finding" } } });
        assert_eq!(penta_mcp_tool(&meta).as_deref(), Some("record_finding"));
        assert_eq!(
            penta_mcp_tool(&titled("some_other_server - send_http")),
            None
        );
        // A shell command that mentions penta is not one of its tools.
        let shell = json!({ "kind": "execute", "title": "cat penta/list_findings", "rawInput": { "command": "cat penta/list_findings" } });
        assert_eq!(penta_mcp_tool(&shell), None);
    }

    #[test]
    fn penta_read_tools_are_passive_and_every_other_penta_tool_is_active() {
        let locked = ScopePolicy::new(vec!["127.0.0.1".to_string()], vec![], true)
            .with_passive_only_lock(true);
        let call = |t: &str| json!({ "kind": "other", "title": t, "rawInput": {} });
        for read in ["penta - source_read (MCP)", "penta - list_findings (MCP)"] {
            assert_eq!(
                evaluate_acp_tool_call(&locked, &call(read)),
                PolicyDecision::Allow,
                "{read}"
            );
        }
        for write in [
            "penta - send_http (MCP)",
            "penta - record_finding (MCP)",
            "penta - re_rename (MCP)",
        ] {
            assert!(
                matches!(
                    evaluate_acp_tool_call(&locked, &call(write)),
                    PolicyDecision::Deny { .. }
                ),
                "{write}"
            );
        }
    }

    #[test]
    fn legacy_models_object_is_understood() {
        let result = json!({ "sessionId": "s", "models": {
            "currentModelId": "x",
            "availableModels": [{ "modelId": "x", "name": "X" }, { "modelId": "y" }]
        }});
        let (models, current, control) = parse_session_models(&result);
        assert_eq!(current.as_deref(), Some("x"));
        assert_eq!(models[1].name, "y");
        assert_eq!(control, Some(AcpModelControl::SetModel));
    }
}

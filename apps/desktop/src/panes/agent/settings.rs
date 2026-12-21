//! Per-user Agent & AI settings shared between the Agent pane and Settings.
//!
//! Stores LLM providers (one default plus optional failover backups) and external ACP agents
//! (`omp`, Claude Code, Codex, Copilot, Gemini, or custom adapters) in `~/.penta/agent-settings.json`.
//! API keys and agent environment values are never written there: they live in an owner-only
//! (`0o600`) `.penta-vault-agent-secrets.json` beside it.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use agent::{LlmPool, LlmPoolEntry, LlmProviderKind, ModelCapabilities, ModelLimits, ModelRole};
use domain::WorkspaceStore;
use policy::{ShellLaunch, resolve_shell_launch};
use serde::{Deserialize, Serialize};

use crate::host::Host;

const SETTINGS_FILE: &str = "agent-settings.json";
/// The `.penta-vault` prefix keeps secrets out of workspace file listings and archives.
const SECRETS_FILE: &str = ".penta-vault-agent-secrets.json";
const LEGACY_POOL_KEY: &str = "llm_pool_profiles_json";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum LlmKind {
    Openai,
    Anthropic,
    Ollama,
}

impl LlmKind {
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::Openai => "openai",
            Self::Anthropic => "anthropic",
            Self::Ollama => "ollama",
        }
    }
}

impl From<LlmKind> for LlmProviderKind {
    fn from(kind: LlmKind) -> Self {
        match kind {
            LlmKind::Openai => Self::OpenAiCompatible,
            LlmKind::Anthropic => Self::Anthropic,
            LlmKind::Ollama => Self::Ollama,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct LlmProvider {
    pub id: String,
    pub name: String,
    pub kind: LlmKind,
    pub base_url: String,
    pub model: String,
    /// Tried, in list order, when the default provider fails (401/402/429/5xx).
    #[serde(default)]
    pub fallback: bool,
    /// What the model can do; blank fields follow a guess from the model name and URL.
    #[serde(default)]
    pub capabilities: ModelCapabilities,
    /// Context window and reply cap, when the built-in table has the wrong ones.
    #[serde(default)]
    pub limits: Option<ModelLimits>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct AcpAgentConfig {
    pub id: String,
    pub name: String,
    /// Command line split without a shell: `omp --mode acp`, `npx -y @agentclientprotocol/...`.
    pub command: String,
    /// Names of extra environment variables; values live in the owner-only secrets file.
    #[serde(default)]
    pub env_names: Vec<String>,
    /// Model to switch new sessions to; empty keeps the agent's own default.
    #[serde(default)]
    pub model: String,
    /// Run the agent in the OS sandbox with the proxy as its only way out. On unless the
    /// operator turns it off for an agent that cannot run there.
    #[serde(default = "sandbox_on")]
    pub sandbox: bool,
}

const fn sandbox_on() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub(crate) struct AgentSettings {
    pub providers: Vec<LlmProvider>,
    pub default_provider: String,
    pub acp_agents: Vec<AcpAgentConfig>,
    pub default_acp_agent: String,
    /// Agent runs make no CVE, KEV, EPSS or exploit-index lookups on the network when set; CVE ids
    /// and exploit searches are answered from the workspace's offline snapshot when it has one.
    /// Off by default.
    pub offline_intel: bool,
    /// The provider whose model reviews findings; empty uses the model that found them.
    pub reviewer_provider: String,
    /// The provider the coordinator and the code, binary and AI specialists use; empty uses
    /// the run's own model.
    pub reasoning_provider: String,
    /// The provider for quick, cheap work (the `/btw` explainer); empty uses the run's own
    /// model.
    pub smol_provider: String,
    /// A model that declines a step hands it, with the whole conversation, to the next provider.
    /// Off unless the operator turns it on.
    pub refusal_failover: bool,
    /// Autonomous runs start a coordinator that delegates to specialists. Off by default.
    pub use_specialists: bool,
}

impl AgentSettings {
    pub(crate) fn default_llm(&self) -> Option<&LlmProvider> {
        self.providers
            .iter()
            .find(|p| p.id == self.default_provider)
            .or_else(|| self.providers.first())
    }

    pub(crate) fn acp_agent(&self, id: &str) -> Option<&AcpAgentConfig> {
        self.acp_agents.iter().find(|a| a.id == id)
    }
}

/// A known ACP agent and how to start it on this machine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct DetectedAgent {
    pub preset: &'static str,
    pub name: &'static str,
    /// Command line to save: installed adapter first, else through `npx`.
    pub command: Option<String>,
    /// Resolved executable path when installed.
    pub path: Option<String>,
    /// What to install when nothing runnable was found.
    pub install_hint: &'static str,
}

/// Snapshot of settings together with which secret slots are populated and detected ACP agents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AgentSettingsView {
    pub settings: AgentSettings,
    pub secrets_set: Vec<String>,
    pub detected: Vec<DetectedAgent>,
}

/// The default LLM provider resolved with its API key for autonomous runs and `/btw`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LlmConfigPayload {
    pub id: String,
    pub name: String,
    pub provider: LlmKind,
    pub base_url: String,
    pub model: String,
    pub api_key: String,
    pub capabilities: ModelCapabilities,
    pub limits: Option<ModelLimits>,
}

impl LlmConfigPayload {
    /// The first entry of a failover pool for this provider.
    pub(crate) fn pool_entry(&self) -> LlmPoolEntry {
        LlmPoolEntry {
            id: self.id.clone(),
            name: self.name.clone(),
            provider: self.provider.into(),
            base_url: self.base_url.clone(),
            model: self.model.clone(),
            api_key: (!self.api_key.trim().is_empty()).then(|| self.api_key.clone()),
            enabled: true,
            priority: 0,
            limits_override: self.limits,
            capabilities: self.capabilities,
        }
    }
}

struct AgentPreset {
    preset: &'static str,
    name: &'static str,
    commands: &'static [&'static str],
    npx_package: Option<&'static str>,
    install_hint: &'static str,
}

const AGENT_PRESETS: &[AgentPreset] = &[
    AgentPreset {
        preset: "omp",
        name: "omp",
        commands: &["omp --mode acp"],
        npx_package: None,
        install_hint: "Install omp, then sign in once in a terminal.",
    },
    AgentPreset {
        preset: "claude_code",
        name: "Claude Code",
        commands: &["claude-agent-acp", "claude-code-acp"],
        npx_package: Some("@agentclientprotocol/claude-agent-acp"),
        install_hint: "npm i -g @agentclientprotocol/claude-agent-acp (uses your Claude Code login).",
    },
    AgentPreset {
        preset: "codex",
        name: "Codex",
        commands: &["codex-acp"],
        npx_package: Some("@agentclientprotocol/codex-acp"),
        install_hint: "npm i -g @agentclientprotocol/codex-acp (uses your Codex login).",
    },
    AgentPreset {
        preset: "copilot",
        name: "GitHub Copilot",
        commands: &["copilot --acp"],
        npx_package: None,
        install_hint: "npm i -g @github/copilot, then run copilot once to sign in.",
    },
    AgentPreset {
        preset: "gemini",
        name: "Gemini CLI",
        commands: &["gemini --experimental-acp"],
        npx_package: None,
        install_hint: "npm i -g @google/gemini-cli, then run gemini once to sign in.",
    },
];

/// The hosts an ACP agent's own model traffic goes to, and nothing else: a sandboxed session
/// reaches these on port 443 whatever the engagement scope says. A known agent gets its
/// vendor's hosts; any other (omp, a custom command) gets the HTTPS endpoints of the model
/// providers configured here.
pub(crate) fn provider_hosts(agent_id: &str, providers: &[LlmProvider]) -> Vec<String> {
    let known: &[&str] = match agent_id {
        "claude_code" => &[
            "api.anthropic.com",
            "statsig.anthropic.com",
            "console.anthropic.com",
            "claude.ai",
        ],
        "codex" => &["api.openai.com", "chatgpt.com", "auth.openai.com"],
        "gemini" => &[
            "generativelanguage.googleapis.com",
            "oauth2.googleapis.com",
            "cloudcode-pa.googleapis.com",
        ],
        "copilot" => &["api.githubcopilot.com", "api.github.com"],
        _ => &[],
    };
    if !known.is_empty() {
        return known.iter().map(|h| (*h).to_string()).collect();
    }
    let mut hosts: Vec<String> = providers
        .iter()
        .filter_map(|p| url::Url::parse(&p.base_url).ok())
        .filter(|u| u.scheme() == "https")
        .filter_map(|u| u.host_str().map(str::to_ascii_lowercase))
        .filter(|h| h != "localhost" && h.parse::<std::net::IpAddr>().is_err())
        .collect();
    hosts.sort();
    hosts.dedup();
    hosts
}

type Secrets = BTreeMap<String, String>;

fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
}

pub(crate) fn config_dir(host: &Host) -> PathBuf {
    if cfg!(test) {
        return host.workspace_dir.clone();
    }
    home_dir()
        .map(|h| h.join(".penta"))
        .unwrap_or_else(|| host.workspace_dir.clone())
}

/// Resolve an agent command line through `penta-policy`: split without a shell, executable on
/// login `PATH` (or absolute / `~/`).
pub(crate) fn resolve_agent_command(command: &str) -> Result<ShellLaunch, String> {
    resolve_with_path(command, pty::login_path())
}

fn resolve_with_path(command: &str, search_path: Option<&OsStr>) -> Result<ShellLaunch, String> {
    resolve_shell_launch(command, home_dir().as_deref(), search_path)
        .map_err(|e| e.to_string().replacen("Shell", "Agent command", 1))?
        .ok_or_else(|| "Agent command is empty.".to_string())
}

/// Detect known ACP agents installed on this machine using the login `PATH`.
pub(crate) fn detect_acp_agents() -> Vec<DetectedAgent> {
    detect_with_path(pty::login_path())
}

fn detect_with_path(search_path: Option<&OsStr>) -> Vec<DetectedAgent> {
    let npx = resolve_with_path("npx", search_path).ok();
    AGENT_PRESETS
        .iter()
        .map(|preset| {
            let direct = preset.commands.iter().find_map(|command| {
                resolve_with_path(command, search_path)
                    .ok()
                    .map(|launch| ((*command).to_string(), launch.program))
            });
            let found = direct.or_else(|| {
                let package = preset.npx_package?;
                npx.as_ref()
                    .map(|launch| (format!("npx -y {package}"), launch.program.clone()))
            });
            DetectedAgent {
                preset: preset.preset,
                name: preset.name,
                command: found.as_ref().map(|(command, _)| command.clone()),
                path: found.map(|(_, path)| path.display().to_string()),
                install_hint: preset.install_hint,
            }
        })
        .collect()
}

fn provider_key_slot(id: &str) -> String {
    format!("llm:{id}")
}

fn agent_env_slot(agent: &str, name: &str) -> String {
    format!("acp:{agent}:{name}")
}

/// Atomically write `bytes` to `path` with owner-only (`0o600`) permissions on Unix.
pub(crate) fn write_owner_only(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    }
    let mut tmp_name = path.file_name().unwrap_or_default().to_os_string();
    tmp_name.push(".tmp");
    let tmp = path.with_file_name(tmp_name);
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&tmp).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))
            .map_err(|e| e.to_string())?;
    }
    file.write_all(bytes).map_err(|e| e.to_string())?;
    file.sync_all().map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, path).map_err(|e| e.to_string())
}

fn read_json<T: serde::de::DeserializeOwned>(path: &Path) -> Result<Option<T>, String> {
    match std::fs::read(path) {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map(Some)
            .map_err(|e| format!("{} is unreadable: {e}", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

fn write_json<T: Serialize>(path: &Path, value: &T) -> Result<(), String> {
    let bytes = serde_json::to_vec_pretty(value).map_err(|e| e.to_string())?;
    write_owner_only(path, &bytes)
}

fn seeded_settings(store: &WorkspaceStore, detected: &[DetectedAgent]) -> AgentSettings {
    let mut providers = vec![LlmProvider {
        id: "ollama-local".to_string(),
        name: "Ollama (local)".to_string(),
        kind: LlmKind::Ollama,
        base_url: "http://127.0.0.1:11434/v1/chat/completions".to_string(),
        model: "llama3.1".to_string(),
        fallback: false,
        capabilities: ModelCapabilities::default(),
        limits: None,
    }];
    if let Ok(Some(raw)) = store.get_kv(LEGACY_POOL_KEY)
        && let Ok(legacy) = serde_json::from_str::<Vec<LlmPoolEntry>>(&raw)
    {
        providers.extend(legacy.into_iter().map(|entry| LlmProvider {
            kind: match entry.provider {
                LlmProviderKind::Anthropic => LlmKind::Anthropic,
                LlmProviderKind::Ollama => LlmKind::Ollama,
                LlmProviderKind::OpenAiCompatible => LlmKind::Openai,
            },
            id: entry.id,
            name: entry.name,
            base_url: entry.base_url,
            model: entry.model,
            fallback: entry.enabled,
            capabilities: entry.capabilities,
            limits: entry.limits_override,
        }));
    }
    let acp_agents: Vec<AcpAgentConfig> = detected
        .iter()
        .filter_map(|d| {
            Some(AcpAgentConfig {
                id: d.preset.to_string(),
                name: d.name.to_string(),
                command: d.command.clone()?,
                env_names: Vec::new(),
                model: String::new(),
                sandbox: true,
            })
        })
        .collect();
    AgentSettings {
        default_provider: "ollama-local".to_string(),
        default_acp_agent: acp_agents.first().map(|a| a.id.clone()).unwrap_or_default(),
        providers,
        acp_agents,
        offline_intel: false,
        reviewer_provider: String::new(),
        reasoning_provider: String::new(),
        smol_provider: String::new(),
        refusal_failover: false,
        use_specialists: false,
    }
}

static SETTINGS_FILES: Mutex<()> = Mutex::new(());

fn lock_settings_files() -> std::sync::MutexGuard<'static, ()> {
    SETTINGS_FILES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn load_settings_locked(dir: &Path, store: &WorkspaceStore) -> Result<AgentSettings, String> {
    let path = dir.join(SETTINGS_FILE);
    if let Some(saved) = read_json(&path)? {
        return Ok(saved);
    }
    let seeded = seeded_settings(store, &detect_acp_agents());
    write_json(&path, &seeded)?;
    Ok(seeded)
}

fn load_secrets_in(dir: &Path) -> Result<Secrets, String> {
    Ok(read_json(&dir.join(SECRETS_FILE))?.unwrap_or_default())
}

/// The client for public vulnerability feeds, or `None` when the user turned online intel off
/// or saved upstream routing is set. This host cannot apply that routing, and a direct dial
/// would go around it, so intel stays off just as sends do (`unapplied_routing`). Unreadable
/// settings also fail closed; the run itself reports unreadable settings.
pub(crate) fn intel_client(host: &Host) -> Option<std::sync::Arc<agent::IntelClient>> {
    if load_settings(host).ok()?.offline_intel {
        return None;
    }
    if !crate::host::unapplied_routing(&host.store).ok()?.is_empty() {
        return None;
    }
    let egress = policy::IntelEgress::new().ok()?;
    Some(std::sync::Arc::new(agent::IntelClient::new(egress)))
}

/// Load the per-user agent settings (seeding defaults on first launch).
pub(crate) fn load_settings(host: &Host) -> Result<AgentSettings, String> {
    let _files = lock_settings_files();
    load_settings_locked(&config_dir(host), &host.store)
}

/// Load settings together with populated secret slot names and detected local ACP agents.
pub(crate) fn get_settings_view(host: &Host) -> Result<AgentSettingsView, String> {
    let dir = config_dir(host);
    let _files = lock_settings_files();
    let settings = load_settings_locked(&dir, &host.store)?;
    let secrets_set = load_secrets_in(&dir)?.into_keys().collect();
    Ok(AgentSettingsView {
        settings,
        secrets_set,
        detected: detect_acp_agents(),
    })
}

/// Validate settings before persisting.
pub(crate) fn validate(settings: &AgentSettings) -> Result<(), String> {
    let mut ids = BTreeSet::new();
    for p in &settings.providers {
        if p.id.trim().is_empty() || !ids.insert(format!("p:{}", p.id)) {
            return Err(format!("Provider '{}' needs a unique id.", p.name));
        }
        if p.name.trim().is_empty() || p.model.trim().is_empty() {
            return Err("Every provider needs a name and a model.".to_string());
        }
        if !(p.base_url.starts_with("http://") || p.base_url.starts_with("https://")) {
            return Err(format!("{}: the endpoint must be an http(s) URL.", p.name));
        }
    }
    for a in &settings.acp_agents {
        if a.id.trim().is_empty() || !ids.insert(format!("a:{}", a.id)) {
            return Err(format!("Agent '{}' needs a unique id.", a.name));
        }
        if a.name.trim().is_empty() || a.command.trim().is_empty() {
            return Err("Every ACP agent needs a name and a command.".to_string());
        }
        for name in &a.env_names {
            if name.trim().is_empty()
                || name.contains('=')
                || policy::sandbox::is_forbidden_env_key(name)
            {
                return Err(format!(
                    "{}: environment variable '{name}' is not allowed.",
                    a.name
                ));
            }
        }
    }
    Ok(())
}

fn same_endpoint(a: &str, b: &str) -> bool {
    fn trim(url: &str) -> &str {
        url.trim().trim_end_matches('/')
    }
    trim(a).eq_ignore_ascii_case(trim(b))
}

/// Keep only secrets still referenced by `settings`, stripping secrets whose endpoint or agent
/// command moved, then apply `updates` (empty string deletes a slot).
fn merge_secrets(
    previous: &AgentSettings,
    settings: &AgentSettings,
    mut secrets: Secrets,
    updates: BTreeMap<String, String>,
) -> Secrets {
    for old in &previous.providers {
        let moved = settings
            .providers
            .iter()
            .any(|p| p.id == old.id && !same_endpoint(&p.base_url, &old.base_url));
        if moved {
            secrets.remove(&provider_key_slot(&old.id));
        }
    }
    for old in &previous.acp_agents {
        let moved = settings
            .acp_agents
            .iter()
            .any(|a| a.id == old.id && a.command != old.command);
        if moved {
            let prefix = agent_env_slot(&old.id, "");
            secrets.retain(|slot, _| !slot.starts_with(&prefix));
        }
    }
    for (slot, value) in updates {
        if value.is_empty() {
            secrets.remove(&slot);
        } else {
            secrets.insert(slot, value);
        }
    }
    let mut live: Vec<String> = settings
        .providers
        .iter()
        .map(|p| provider_key_slot(&p.id))
        .collect();
    for agent in &settings.acp_agents {
        live.extend(agent.env_names.iter().map(|n| agent_env_slot(&agent.id, n)));
    }
    secrets.retain(|slot, _| live.contains(slot));
    secrets
}

pub(super) fn save_settings_in(
    dir: &Path,
    store: &WorkspaceStore,
    settings: AgentSettings,
    secret_updates: BTreeMap<String, String>,
) -> Result<AgentSettingsView, String> {
    validate(&settings)?;
    let _files = lock_settings_files();
    let previous = load_settings_locked(dir, store)?;
    let stored = load_secrets_in(dir)?;
    let secrets = merge_secrets(&previous, &settings, stored.clone(), secret_updates);
    write_json(&dir.join(SECRETS_FILE), &secrets)?;
    if let Err(err) = write_json(&dir.join(SETTINGS_FILE), &settings) {
        let _ = write_json(&dir.join(SECRETS_FILE), &stored);
        return Err(err);
    }
    Ok(AgentSettingsView {
        settings,
        secrets_set: secrets.into_keys().collect(),
        detected: detect_acp_agents(),
    })
}

/// Validate and persist `settings` + `secret_updates` atomically.
pub(crate) fn save_settings(
    host: &Host,
    settings: AgentSettings,
    secret_updates: BTreeMap<String, String>,
) -> Result<AgentSettingsView, String> {
    save_settings_in(&config_dir(host), &host.store, settings, secret_updates)
}

/// Resolve the provider `id` (the default one for `None`) and its secret API key.
pub(crate) fn llm_config(
    host: &Host,
    id: Option<&str>,
) -> Result<Option<LlmConfigPayload>, String> {
    let dir = config_dir(host);
    let _files = lock_settings_files();
    let settings = load_settings_locked(&dir, &host.store)?;
    let provider = match id {
        Some(id) => settings.providers.iter().find(|p| p.id == id),
        None => settings.default_llm(),
    };
    let Some(provider) = provider else {
        return Ok(None);
    };
    let api_key = load_secrets_in(&dir)?
        .remove(&provider_key_slot(&provider.id))
        .unwrap_or_default();
    Ok(Some(LlmConfigPayload {
        id: provider.id.clone(),
        name: provider.name.clone(),
        provider: provider.kind,
        base_url: provider.base_url.clone(),
        model: provider.model.clone(),
        api_key,
        capabilities: provider.capabilities,
        limits: provider.limits,
    }))
}

/// Build the ordered LLM failover pool: `primary` (matched by endpoint+model to its saved id),
/// followed by all providers marked `fallback` with their stored API keys.
pub(crate) fn llm_pool_entries(host: &Host, mut primary: LlmPoolEntry) -> Vec<LlmPoolEntry> {
    let dir = config_dir(host);
    let _files = lock_settings_files();
    let (Ok(settings), Ok(secrets)) = (
        load_settings_locked(&dir, &host.store),
        load_secrets_in(&dir),
    ) else {
        return vec![primary];
    };
    let is_primary = |p: &LlmProvider| p.base_url == primary.base_url && p.model == primary.model;
    if let Some(saved) = settings.providers.iter().find(|p| is_primary(p)) {
        primary.id.clone_from(&saved.id);
        primary.name.clone_from(&saved.name);
        primary.capabilities = saved.capabilities;
        primary.limits_override = saved.limits;
    }
    let fallbacks: Vec<LlmPoolEntry> = settings
        .providers
        .iter()
        .filter(|p| p.fallback && !is_primary(p))
        .zip(1_u32..)
        .map(|(p, priority)| LlmPoolEntry {
            id: p.id.clone(),
            name: p.name.clone(),
            provider: p.kind.into(),
            base_url: p.base_url.clone(),
            model: p.model.clone(),
            api_key: secrets.get(&provider_key_slot(&p.id)).cloned(),
            enabled: true,
            priority,
            limits_override: p.limits,
            capabilities: p.capabilities,
        })
        .collect();
    std::iter::once(primary).chain(fallbacks).collect()
}

/// Refusal failover is on only when the settings were read and say so.
fn failover_from(loaded: Result<AgentSettings, String>) -> bool {
    loaded.is_ok_and(|s| s.refusal_failover)
}

/// The failover pool of `entries` for `role`: a model that cannot serve the role is skipped,
/// and a refusal moves on to the next one unless Settings turned that off.
pub(crate) fn llm_pool(host: &Host, entries: Vec<LlmPoolEntry>, role: ModelRole) -> LlmPool {
    let refusal_failover = failover_from(load_settings(host));
    LlmPool::new(entries, host.llm_breakers.clone())
        .with_role(role)
        .with_refusal_failover(refusal_failover)
}

/// Return the operator-configured environment variables for `agent` from the owner-only secrets file.
pub(crate) fn agent_env(
    host: &Host,
    agent: &AcpAgentConfig,
) -> Result<BTreeMap<String, String>, String> {
    let secrets = load_secrets_in(&config_dir(host))?;
    Ok(agent
        .env_names
        .iter()
        .filter_map(|name| {
            secrets
                .get(&agent_env_slot(&agent.id, name))
                .map(|v| (name.clone(), v.clone()))
        })
        .collect())
}

/// Remember the model the operator chose for `agent_id` in the ACP Bridge.
pub(crate) fn remember_agent_model(host: &Host, agent_id: &str, model: &str) -> Result<(), String> {
    let dir = config_dir(host);
    let _files = lock_settings_files();
    let mut settings = load_settings_locked(&dir, &host.store)?;
    if let Some(agent) = settings.acp_agents.iter_mut().find(|a| a.id == agent_id) {
        agent.model = model.to_string();
        write_json(&dir.join(SETTINGS_FILE), &settings)?;
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    #[test]
    fn an_agent_reaches_only_its_own_providers_hosts() {
        let provider = |url: &str| LlmProvider {
            id: "p".into(),
            name: "p".into(),
            kind: LlmKind::Openai,
            base_url: url.into(),
            model: "m".into(),
            fallback: false,
            capabilities: ModelCapabilities::default(),
            limits: None,
        };
        let configured = [
            provider("https://api.mistral.ai/v1/chat/completions"),
            provider("http://127.0.0.1:11434/v1"),
            provider("http://plain.example/v1"),
        ];
        let claude = provider_hosts("claude_code", &configured);
        assert!(claude.contains(&"api.anthropic.com".to_string()));
        assert!(
            !claude
                .iter()
                .any(|h| h.contains("openai") || h.contains("mistral"))
        );
        assert_eq!(provider_hosts("omp", &configured), ["api.mistral.ai"]);
        assert!(provider_hosts("custom", &[]).is_empty());
    }

    use super::*;

    fn sample_settings() -> AgentSettings {
        AgentSettings {
            providers: vec![LlmProvider {
                id: "p1".into(),
                name: "Main".into(),
                kind: LlmKind::Openai,
                base_url: "https://api.example/v1/chat/completions".into(),
                model: "gpt".into(),
                fallback: false,
                capabilities: ModelCapabilities::default(),
                limits: None,
            }],
            default_provider: "p1".into(),
            acp_agents: vec![AcpAgentConfig {
                id: "omp".into(),
                name: "omp".into(),
                command: "omp --mode acp".into(),
                env_names: vec!["OPENAI_API_KEY".into()],
                model: String::new(),
                sandbox: true,
            }],
            default_acp_agent: "omp".into(),
            offline_intel: false,
            reviewer_provider: String::new(),
            reasoning_provider: String::new(),
            smol_provider: String::new(),
            refusal_failover: false,
            use_specialists: false,
        }
    }

    #[test]
    fn model_capabilities_round_trip_and_older_files_keep_failover_off() {
        let old: AgentSettings = serde_json::from_str(
            r#"{"providers":[{"id":"p1","name":"Main","kind":"openai","base_url":"https://a.test/v1","model":"m"}],"default_provider":"p1"}"#,
        )
        .expect("a file from before capabilities");
        assert!(
            !old.refusal_failover,
            "refusal failover is off unless turned on"
        );
        assert!(
            !failover_from(Err("unreadable".into())),
            "a read error means off"
        );
        assert!(failover_from(Ok(AgentSettings {
            refusal_failover: true,
            ..AgentSettings::default()
        })));
        assert_eq!(old.providers[0].capabilities, ModelCapabilities::default());
        assert!(old.smol_provider.is_empty());

        let mut settings = sample_settings();
        settings.refusal_failover = true;
        settings.smol_provider = "p1".into();
        settings.providers[0].capabilities = ModelCapabilities {
            tool_calling: Some(false),
            offensive_suitable: true,
            ..ModelCapabilities::default()
        };
        settings.providers[0].limits = Some(ModelLimits {
            context_tokens: 64_000,
            max_output_tokens: 4096,
        });
        let back: AgentSettings =
            serde_json::from_str(&serde_json::to_string(&settings).expect("serialises"))
                .expect("reads back");
        assert_eq!(back, settings);
    }

    #[test]
    fn online_intel_is_on_unless_the_saved_file_says_otherwise() {
        let legacy: AgentSettings =
            serde_json::from_str(r#"{"default_provider":"p1"}"#).expect("legacy file");
        assert!(!legacy.offline_intel, "a file without the key stays online");
        let off: AgentSettings =
            serde_json::from_str(r#"{"offline_intel":true}"#).expect("saved file");
        assert!(off.offline_intel);
    }

    #[test]
    fn settings_load_save_and_secret_stripping() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = WorkspaceStore::open_in_memory().expect("store");
        let s = sample_settings();

        let updates = BTreeMap::from([
            ("llm:p1".to_string(), "sk-live-secret".to_string()),
            ("acp:omp:OPENAI_API_KEY".to_string(), "sk-agent".to_string()),
            ("llm:stale".to_string(), "dropped".to_string()),
        ]);
        let view = save_settings_in(dir.path(), &store, s.clone(), updates).expect("save");
        assert_eq!(view.secrets_set, vec!["acp:omp:OPENAI_API_KEY", "llm:p1"]);

        // Settings JSON must never contain secrets.
        let settings_raw =
            std::fs::read_to_string(dir.path().join(SETTINGS_FILE)).expect("read settings");
        assert!(!settings_raw.contains("sk-live-secret"));
        assert!(!settings_raw.contains("sk-agent"));

        // Secrets file is owner-only (0o600) on Unix.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let meta = std::fs::metadata(dir.path().join(SECRETS_FILE)).expect("secrets meta");
            assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        }

        // Changing endpoint or command strips the previously stored secret for that slot.
        let mut moved = s.clone();
        moved.providers[0].base_url = "https://other.example/v1".into();
        moved.acp_agents[0].command = "/usr/local/bin/other-agent".into();
        let moved_view =
            save_settings_in(dir.path(), &store, moved, BTreeMap::new()).expect("save moved");
        assert!(moved_view.secrets_set.is_empty());

        // Reloading returns persisted settings.
        let reloaded = load_settings_locked(dir.path(), &store).expect("reload");
        assert_eq!(reloaded.providers[0].base_url, "https://other.example/v1");
    }

    #[test]
    fn validation_rejects_forbidden_env_and_non_http_endpoints() {
        let mut s = sample_settings();
        assert_eq!(validate(&s), Ok(()));
        s.acp_agents[0]
            .env_names
            .push("DYLD_INSERT_LIBRARIES".into());
        assert!(validate(&s).is_err());

        let mut s2 = sample_settings();
        s2.providers[0].base_url = "file:///etc/passwd".into();
        assert!(validate(&s2).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn detect_prefers_direct_adapter_then_npx() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().expect("tempdir");
        for bin in ["omp", "npx"] {
            let path = dir.path().join(bin);
            std::fs::write(&path, "#!/bin/sh\n").expect("write");
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        }
        let detected = detect_with_path(Some(dir.path().as_os_str()));
        let by = |preset: &str| detected.iter().find(|d| d.preset == preset).cloned();
        assert_eq!(
            by("omp").and_then(|d| d.command).as_deref(),
            Some("omp --mode acp")
        );
        assert_eq!(
            by("claude_code").and_then(|d| d.command).as_deref(),
            Some("npx -y @agentclientprotocol/claude-agent-acp")
        );
        assert_eq!(by("copilot").and_then(|d| d.command), None);
    }
}

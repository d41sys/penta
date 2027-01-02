//! Per-user Agent & AI settings shared between the Agent pane and Settings.
//!
//! Stores LLM providers (one default plus optional failover backups) and external ACP agents
//! (`omp`, Claude Code, Codex, Copilot, Gemini, or custom adapters) in `~/.penta/agent-settings.json`.
//! API keys and agent environment values are never written there: they live in an owner-only
//! (`0o600`) `.penta-vault-agent-secrets.json` beside it.

use super::said::unfill;
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use agent::{LlmPoolEntry, LlmProviderKind, ModelRole, ModelRoleRouting};
use domain::WorkspaceStore;
use policy::{ShellLaunch, resolve_shell_launch};
use serde::{Deserialize, Serialize};

use crate::host::Host;

const SETTINGS_FILE: &str = "agent-settings.json";
/// The `.penta-vault` prefix keeps secrets out of workspace file listings and archives.
const SECRETS_FILE: &str = ".penta-vault-agent-secrets.json";
const LOCK_FILE: &str = "agent-settings.lock";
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
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub(crate) struct AgentSettings {
    pub providers: Vec<LlmProvider>,
    pub default_provider: String,
    pub acp_agents: Vec<AcpAgentConfig>,
    pub default_acp_agent: String,
    /// The providers, by id, that do small jobs and reasoning work in place of the chat's own.
    pub roles: ModelRoleRouting,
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

type Secrets = BTreeMap<String, String>;

fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
}

pub(crate) fn config_dir(host: &Host) -> Option<PathBuf> {
    if cfg!(test) {
        return Some(host.workspace_dir.clone());
    }
    os::penta_home()
}

const NO_HOME: &str = "There is no home folder, so Penta has nowhere to keep agent settings; set \
                       HOME or PENTA_HOME.";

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
            })
        })
        .collect();
    AgentSettings {
        default_provider: "ollama-local".to_string(),
        default_acp_agent: acp_agents.first().map(|a| a.id.clone()).unwrap_or_default(),
        providers,
        acp_agents,
        roles: ModelRoleRouting::default(),
    }
}

static SETTINGS_FILES: Mutex<()> = Mutex::new(());

fn lock_settings_files() -> std::sync::MutexGuard<'static, ()> {
    SETTINGS_FILES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Keeps another Penta from writing the files in `dir` between a read of them and a save.
fn lock_other_processes(dir: &Path) -> Result<policy::WorkspaceLock, String> {
    std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    policy::WorkspaceRoot::open(dir)
        .and_then(|root| root.lock_exclusive(LOCK_FILE, std::time::Duration::from_secs(10)))
        .map_err(|e| e.to_string())
}

/// The saved settings; without a folder of Penta's own, the ones a first launch starts with.
fn load_settings_locked(
    dir: Option<&Path>,
    store: &WorkspaceStore,
) -> Result<AgentSettings, String> {
    let path = dir.map(|dir| dir.join(SETTINGS_FILE));
    if let Some(path) = &path
        && let Some(saved) = read_json(path)?
    {
        return Ok(saved);
    }
    let seeded = seeded_settings(store, &detect_acp_agents());
    if let Some(path) = &path {
        write_json(path, &seeded)?;
    }
    Ok(seeded)
}

fn load_secrets_in(dir: Option<&Path>) -> Result<Secrets, String> {
    let saved = dir.map(|dir| read_json(&dir.join(SECRETS_FILE)));
    Ok(saved.transpose()?.flatten().unwrap_or_default())
}

/// Load the per-user agent settings (seeding defaults on first launch).
pub(crate) fn load_settings(host: &Host) -> Result<AgentSettings, String> {
    let _files = lock_settings_files();
    load_settings_locked(config_dir(host).as_deref(), &host.store)
}

/// Load settings together with populated secret slot names and detected local ACP agents.
pub(crate) fn get_settings_view(host: &Host) -> Result<AgentSettingsView, String> {
    let dir = config_dir(host);
    let _files = lock_settings_files();
    let settings = load_settings_locked(dir.as_deref(), &host.store)?;
    let secrets_set = load_secrets_in(dir.as_deref())?.into_keys().collect();
    Ok(AgentSettingsView {
        settings,
        secrets_set,
        detected: detect_acp_agents(),
    })
}

/// The window's words for what saving the settings refused. The save runs off the window's
/// thread, so it says it in English; the system's own words stay.
pub(crate) fn said_error(err: &str) -> String {
    const SHAPES: &[(&str, &str)] = &[
        (
            "Provider '{name}' needs a unique id.",
            "agent.settings.provider_id",
        ),
        (
            "Every provider needs a name and a model.",
            "agent.settings.provider_fields",
        ),
        (
            "{name}: the endpoint must be an http(s) URL.",
            "agent.settings.endpoint_url",
        ),
        (
            "Agent '{name}' needs a unique id.",
            "agent.settings.agent_id",
        ),
        (
            "Every ACP agent needs a name and a command.",
            "agent.settings.agent_fields",
        ),
        (
            "{agent}: environment variable '{name}' is not allowed.",
            "agent.settings.env_name",
        ),
        ("Agent command is empty.", "agent.settings.command_empty"),
        ("{path} is unreadable: {error}", "agent.settings.unreadable"),
    ];
    for (shape, key) in SHAPES {
        if let Some(found) = unfill(shape, err) {
            let args: Vec<(&str, &dyn std::fmt::Display)> = found
                .iter()
                .map(|(name, value)| (*name, value as &dyn std::fmt::Display))
                .collect();
            return crate::i18n::format(key, &args);
        }
    }
    err.to_string()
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

fn edit_settings_in(
    dir: &Path,
    store: &WorkspaceStore,
    edit: impl FnOnce(&mut AgentSettings) -> BTreeMap<String, String>,
) -> Result<AgentSettingsView, String> {
    let _files = lock_settings_files();
    let _others = lock_other_processes(dir)?;
    let previous = load_settings_locked(Some(dir), store)?;
    let mut settings = previous.clone();
    let secret_updates = edit(&mut settings);
    validate(&settings)?;
    let providers = &settings.providers;
    settings
        .roles
        .keep(|id| providers.iter().any(|p| p.id == id));
    let stored = load_secrets_in(Some(dir))?;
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

/// Changes the settings as they are saved now, so that what another window saved stays. `edit`
/// returns the secrets to keep; an empty one is deleted.
pub(crate) fn edit_settings(
    host: &Host,
    edit: impl FnOnce(&mut AgentSettings) -> BTreeMap<String, String>,
) -> Result<AgentSettingsView, String> {
    let dir = config_dir(host).ok_or(NO_HOME)?;
    edit_settings_in(&dir, &host.store, edit)
}

#[cfg(test)]
pub(super) fn save_settings_in(
    dir: &Path,
    store: &WorkspaceStore,
    settings: AgentSettings,
    secret_updates: BTreeMap<String, String>,
) -> Result<AgentSettingsView, String> {
    edit_settings_in(dir, store, |saved| {
        *saved = settings;
        secret_updates
    })
}

#[cfg(test)]
pub(crate) fn save_settings(
    host: &Host,
    settings: AgentSettings,
    secret_updates: BTreeMap<String, String>,
) -> Result<AgentSettingsView, String> {
    let dir = config_dir(host).ok_or(NO_HOME)?;
    save_settings_in(&dir, &host.store, settings, secret_updates)
}

/// Resolve the provider `id` (the default one for `None`) and its secret API key.
pub(crate) fn llm_config(
    host: &Host,
    id: Option<&str>,
) -> Result<Option<LlmConfigPayload>, String> {
    let dir = config_dir(host);
    let _files = lock_settings_files();
    let settings = load_settings_locked(dir.as_deref(), &host.store)?;
    let provider = match id {
        Some(id) => settings.providers.iter().find(|p| p.id == id),
        None => settings.default_llm(),
    };
    let Some(provider) = provider else {
        return Ok(None);
    };
    let api_key = load_secrets_in(dir.as_deref())?
        .remove(&provider_key_slot(&provider.id))
        .unwrap_or_default();
    Ok(Some(LlmConfigPayload {
        id: provider.id.clone(),
        name: provider.name.clone(),
        provider: provider.kind,
        base_url: provider.base_url.clone(),
        model: provider.model.clone(),
        api_key,
    }))
}

/// The provider that does the work of `role`, by id; `None` when the chat's own model does it.
pub(crate) fn role_provider(host: &Host, role: ModelRole) -> Result<Option<String>, String> {
    let settings = load_settings(host)?;
    let id = settings.roles.get(role).map(str::to_string);
    Ok(id.filter(|id| settings.providers.iter().any(|p| p.id == *id)))
}

/// Build the ordered LLM failover pool: `primary`, followed by all other providers marked
/// `fallback` with their stored API keys.
pub(crate) fn llm_pool_entries(host: &Host, primary: LlmPoolEntry) -> Vec<LlmPoolEntry> {
    let dir = config_dir(host);
    let _files = lock_settings_files();
    let (Ok(settings), Ok(secrets)) = (
        load_settings_locked(dir.as_deref(), &host.store),
        load_secrets_in(dir.as_deref()),
    ) else {
        return vec![primary];
    };
    let fallbacks: Vec<LlmPoolEntry> = settings
        .providers
        .iter()
        .filter(|p| p.fallback && p.id != primary.id)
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
            limits_override: None,
        })
        .collect();
    std::iter::once(primary).chain(fallbacks).collect()
}

/// Return the operator-configured environment variables for `agent` from the owner-only secrets file.
pub(crate) fn agent_env(
    host: &Host,
    agent: &AcpAgentConfig,
) -> Result<BTreeMap<String, String>, String> {
    let secrets = load_secrets_in(config_dir(host).as_deref())?;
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
    let dir = config_dir(host).ok_or(NO_HOME)?;
    let _files = lock_settings_files();
    let _others = lock_other_processes(&dir)?;
    let mut settings = load_settings_locked(Some(&dir), &host.store)?;
    if let Some(agent) = settings.acp_agents.iter_mut().find(|a| a.id == agent_id) {
        agent.model = model.to_string();
        write_json(&dir.join(SETTINGS_FILE), &settings)?;
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn without_a_folder_of_pentas_own_nothing_is_read_or_written() {
        let store = WorkspaceStore::open_in_memory().unwrap();
        let settings = load_settings_locked(None, &store).unwrap();
        assert!(!settings.providers.is_empty());
        assert!(load_secrets_in(None).unwrap().is_empty());
    }

    fn sample_settings() -> AgentSettings {
        AgentSettings {
            providers: vec![LlmProvider {
                id: "p1".into(),
                name: "Main".into(),
                kind: LlmKind::Openai,
                base_url: "https://api.example/v1/chat/completions".into(),
                model: "gpt".into(),
                fallback: false,
            }],
            default_provider: "p1".into(),
            acp_agents: vec![AcpAgentConfig {
                id: "omp".into(),
                name: "omp".into(),
                command: "omp --mode acp".into(),
                env_names: vec!["OPENAI_API_KEY".into()],
                model: String::new(),
            }],
            default_acp_agent: "omp".into(),
            roles: ModelRoleRouting::default(),
        }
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
        let reloaded = load_settings_locked(Some(dir.path()), &store).expect("reload");
        assert_eq!(reloaded.providers[0].base_url, "https://other.example/v1");
    }

    fn second_provider() -> LlmProvider {
        LlmProvider {
            id: "p2".into(),
            name: "Second".into(),
            fallback: true,
            ..sample_settings().providers.remove(0)
        }
    }

    #[test]
    fn a_change_keeps_what_another_window_saved_since() {
        let dir = tempfile::tempdir().unwrap();
        let store = WorkspaceStore::open_in_memory().unwrap();
        save_settings_in(dir.path(), &store, sample_settings(), BTreeMap::new()).unwrap();
        edit_settings_in(dir.path(), &store, |settings| {
            settings.providers.push(second_provider());
            BTreeMap::from([("llm:p2".to_string(), "sk-second".to_string())])
        })
        .unwrap();
        let view = edit_settings_in(dir.path(), &store, |settings| {
            settings.default_acp_agent.clear();
            BTreeMap::new()
        })
        .unwrap();
        assert_eq!(view.settings.providers.len(), 2);
        assert_eq!(view.secrets_set, ["llm:p2"]);
    }

    #[test]
    fn a_second_account_of_one_endpoint_is_a_backup() {
        let dir = tempfile::tempdir().unwrap();
        let host = Host::open(dir.path()).unwrap();
        let mut settings = sample_settings();
        settings.providers.push(second_provider());
        let keys = BTreeMap::from([("llm:p2".to_string(), "sk-second".to_string())]);
        save_settings(&host, settings, keys).unwrap();
        let first = sample_settings().providers.remove(0);
        let pool = llm_pool_entries(
            &host,
            LlmPoolEntry {
                id: first.id,
                name: first.name,
                provider: first.kind.into(),
                base_url: first.base_url,
                model: first.model,
                api_key: None,
                enabled: true,
                priority: 0,
                limits_override: None,
            },
        );
        let ids: Vec<&str> = pool.iter().map(|entry| entry.id.as_str()).collect();
        assert_eq!(ids, ["p1", "p2"]);
        assert_eq!(pool[1].api_key.as_deref(), Some("sk-second"));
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
}

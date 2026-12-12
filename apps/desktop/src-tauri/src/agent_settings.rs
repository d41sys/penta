//! Settings → Agent & AI: the LLM providers Penta's own agent uses (one default, the rest
//! optional failover backups) and the ACP agents the ACP Bridge can run (omp, Claude Code, Codex,
//! Copilot, Gemini, or any command that speaks the Agent Client Protocol).
//!
//! Both are per user, in `~/.penta/agent-settings.json`. API keys and agent environment values
//! never go there: they live in an owner-only `.penta-vault-agent-secrets.json` beside it, the
//! same way upstream proxy passwords are kept out of the workspace database.

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use penta_agent::{LlmPoolEntry, LlmProviderKind};
use penta_policy::{ShellLaunch, resolve_shell_launch};
use serde::{Deserialize, Serialize};

use crate::proxy_cmds::write_owner_only;
use crate::{DesktopState, desktop_config_path};

const SETTINGS_FILE: &str = "agent-settings.json";
/// The `.penta-vault` prefix keeps the file out of workspace file listings and archives.
const SECRETS_FILE: &str = ".penta-vault-agent-secrets.json";
const LEGACY_POOL_KEY: &str = "llm_pool_profiles_json";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum LlmKind {
    Openai,
    Anthropic,
    Ollama,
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
    /// Command line, split without a shell: `omp --mode acp`, `npx -y @agentclientprotocol/...`.
    pub command: String,
    /// Names of the extra environment variables; their values are secrets.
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
    /// Command line to save, the installed adapter first, else through `npx`.
    pub command: Option<String>,
    /// The program that command starts, when it is installed.
    pub path: Option<String>,
    /// What to install when nothing runnable was found.
    pub install_hint: &'static str,
}

struct AgentPreset {
    preset: &'static str,
    name: &'static str,
    /// Installed adapters, most direct first.
    commands: &'static [&'static str],
    /// Fallback run through `npx` (needs Node.js; downloads the adapter on first use).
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

fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME").map(PathBuf::from)
}

/// Resolve an agent command line through `penta-policy`: split without a shell, program an
/// existing executable (absolute, `~/`, or found on the login `PATH`).
pub(crate) fn resolve_agent_command(command: &str) -> Result<ShellLaunch, String> {
    resolve_with_path(command, penta_pty::login_path())
}

fn resolve_with_path(command: &str, search_path: Option<&OsStr>) -> Result<ShellLaunch, String> {
    resolve_shell_launch(command, home_dir().as_deref(), search_path)
        .map_err(|e| e.to_string().replacen("Shell", "Agent command", 1))?
        .ok_or_else(|| "Agent command is empty.".to_string())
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

fn config_dir(state: &DesktopState) -> PathBuf {
    desktop_config_path()
        .and_then(|p| p.parent().map(Path::to_path_buf))
        .unwrap_or_else(|| state.workspace_dir.clone())
}

type Secrets = BTreeMap<String, String>;

fn provider_key_slot(id: &str) -> String {
    format!("llm:{id}")
}

fn agent_env_slot(agent: &str, name: &str) -> String {
    format!("acp:{agent}:{name}")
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
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    }
    let bytes = serde_json::to_vec_pretty(value).map_err(|e| e.to_string())?;
    write_owner_only(path, &bytes)
}

/// The defaults a first run starts from: local Ollama, the old workspace failover profiles (they
/// had no keys), and every ACP agent found on this machine.
fn seeded_settings(state: &DesktopState, detected: &[DetectedAgent]) -> AgentSettings {
    let mut providers = vec![LlmProvider {
        id: "ollama-local".to_string(),
        name: "Ollama (local)".to_string(),
        kind: LlmKind::Ollama,
        base_url: "http://127.0.0.1:11434/v1/chat/completions".to_string(),
        model: "llama3.1".to_string(),
        fallback: false,
    }];
    if let Ok(Some(raw)) = state.store.get_kv(LEGACY_POOL_KEY)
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
    }
}

/// Serializes every read-modify-write of the settings and secrets files in this process, so a
/// model the bridge remembers and a save from Settings cannot overwrite each other's changes.
static SETTINGS_FILES: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn lock_settings_files() -> std::sync::MutexGuard<'static, ()> {
    SETTINGS_FILES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

pub(crate) fn load_settings(state: &DesktopState) -> Result<AgentSettings, String> {
    let _files = lock_settings_files();
    load_settings_locked(state)
}

/// [`load_settings`] for a caller holding [`lock_settings_files`]; seeds the file on first run.
fn load_settings_locked(state: &DesktopState) -> Result<AgentSettings, String> {
    let path = config_dir(state).join(SETTINGS_FILE);
    if let Some(saved) = read_json(&path)? {
        return Ok(saved);
    }
    let seeded = seeded_settings(state, &detect_with_path(penta_pty::login_path()));
    write_json(&path, &seeded)?;
    Ok(seeded)
}

fn load_secrets(state: &DesktopState) -> Result<Secrets, String> {
    Ok(read_json(&config_dir(state).join(SECRETS_FILE))?.unwrap_or_default())
}

/// The environment the operator set for `agent`.
pub(crate) fn agent_env(
    state: &DesktopState,
    agent: &AcpAgentConfig,
) -> Result<BTreeMap<String, String>, String> {
    let secrets = load_secrets(state)?;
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

/// Whether two provider endpoints are the same destination: a trailing slash or letter case
/// alone is not a change.
fn same_endpoint(a: &str, b: &str) -> bool {
    fn trim(url: &str) -> &str {
        url.trim().trim_end_matches('/')
    }
    trim(a).eq_ignore_ascii_case(trim(b))
}

/// Keep only the secrets the settings still refer to, then apply `updates` (an empty value
/// clears one). A stored key does not follow its slot to another destination: when a provider's
/// endpoint or an agent's command differs from `previous`, its stored values are dropped, so the
/// key must be entered again for the new destination.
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

fn validate(settings: &AgentSettings) -> Result<(), String> {
    let mut ids = std::collections::BTreeSet::new();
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
                || penta_policy::sandbox::is_forbidden_env_key(name)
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

#[derive(Debug, Serialize)]
pub(crate) struct AgentSettingsView {
    settings: AgentSettings,
    /// Secret slots that hold a value (`llm:<provider>`, `acp:<agent>:<NAME>`).
    secrets_set: Vec<String>,
    detected: Vec<DetectedAgent>,
}

fn view(state: &DesktopState, settings: AgentSettings) -> Result<AgentSettingsView, String> {
    Ok(AgentSettingsView {
        settings,
        secrets_set: load_secrets(state)?.into_keys().collect(),
        detected: detect_with_path(penta_pty::login_path()),
    })
}

#[tauri::command]
pub(crate) async fn get_agent_settings(
    state: tauri::State<'_, Arc<DesktopState>>,
) -> Result<AgentSettingsView, String> {
    let state = Arc::clone(&state);
    tauri::async_runtime::spawn_blocking(move || {
        let settings = load_settings(&state)?;
        view(&state, settings)
    })
    .await
    .map_err(|e| e.to_string())?
}

/// Save the providers and agents. `secret_updates` maps a slot to its new value; slots the
/// settings no longer refer to are deleted.
#[tauri::command]
pub(crate) async fn save_agent_settings(
    state: tauri::State<'_, Arc<DesktopState>>,
    settings: AgentSettings,
    secret_updates: BTreeMap<String, String>,
) -> Result<AgentSettingsView, String> {
    validate(&settings)?;
    let state = Arc::clone(&state);
    tauri::async_runtime::spawn_blocking(move || {
        let dir = config_dir(&state);
        let _files = lock_settings_files();
        let previous = load_settings_locked(&state)?;
        let stored = load_secrets(&state)?;
        let secrets = merge_secrets(&previous, &settings, stored.clone(), secret_updates);
        write_json(&dir.join(SECRETS_FILE), &secrets)?;
        // The two files must agree: a key saved for an endpoint the settings never got would go
        // to the old endpoint.
        if let Err(err) = write_json(&dir.join(SETTINGS_FILE), &settings) {
            write_json(&dir.join(SECRETS_FILE), &stored)?;
            return Err(err);
        }
        view(&state, settings)
    })
    .await
    .map_err(|e| e.to_string())?
}

/// The default provider as the agent panes call the LLM with it, key included.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct LlmConfigPayload {
    provider: LlmKind,
    base_url: String,
    model: String,
    api_key: String,
}

/// Off the main thread: a first launch seeds the settings by starting a login shell.
#[tauri::command]
pub(crate) async fn get_default_llm_config(
    state: tauri::State<'_, Arc<DesktopState>>,
) -> Result<Option<LlmConfigPayload>, String> {
    let state = Arc::clone(&state);
    tauri::async_runtime::spawn_blocking(move || {
        let settings = load_settings(&state)?;
        let Some(provider) = settings.default_llm() else {
            return Ok(None);
        };
        let api_key = load_secrets(&state)?
            .remove(&provider_key_slot(&provider.id))
            .unwrap_or_default();
        Ok(Some(LlmConfigPayload {
            provider: provider.kind,
            base_url: provider.base_url.clone(),
            model: provider.model.clone(),
            api_key,
        }))
    })
    .await
    .map_err(|e| e.to_string())?
}

/// The pool the agents call: `primary` (named after the saved provider it matches, so its
/// circuit breaker shows on that provider), then the providers marked `fallback`, with their keys.
pub(crate) fn llm_pool_entries(
    state: &DesktopState,
    mut primary: LlmPoolEntry,
) -> Vec<LlmPoolEntry> {
    let (Ok(settings), Ok(secrets)) = (load_settings(state), load_secrets(state)) else {
        return vec![primary];
    };
    let is_primary = |p: &LlmProvider| p.base_url == primary.base_url && p.model == primary.model;
    if let Some(saved) = settings.providers.iter().find(|p| is_primary(p)) {
        primary.id.clone_from(&saved.id);
        primary.name.clone_from(&saved.name);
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
        })
        .collect();
    std::iter::once(primary).chain(fallbacks).collect()
}

/// Persist the model the operator picked for `agent_id` in the bridge.
pub(crate) fn remember_agent_model(
    state: &DesktopState,
    agent_id: &str,
    model: &str,
) -> Result<(), String> {
    let _files = lock_settings_files();
    let mut settings = load_settings_locked(state)?;
    if let Some(agent) = settings.acp_agents.iter_mut().find(|a| a.id == agent_id) {
        agent.model = model.to_string();
        write_json(&config_dir(state).join(SETTINGS_FILE), &settings)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings() -> AgentSettings {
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
        }
    }

    #[test]
    fn secrets_follow_the_settings_and_never_enter_the_settings_json() -> Result<(), String> {
        let s = settings();
        let updates = BTreeMap::from([
            ("llm:p1".to_string(), "sk-live".to_string()),
            ("acp:omp:OPENAI_API_KEY".to_string(), "sk-agent".to_string()),
            ("llm:removed".to_string(), "stale".to_string()),
        ]);
        let secrets = merge_secrets(&s, &s, Secrets::new(), updates);
        assert_eq!(secrets.len(), 2);
        assert_eq!(secrets.get("llm:p1").map(String::as_str), Some("sk-live"));
        let json = serde_json::to_string(&s).map_err(|e| e.to_string())?;
        assert!(!json.contains("sk-live") && !json.contains("sk-agent"));

        // An empty update clears; dropping an env name drops its value.
        let mut s2 = s.clone();
        s2.acp_agents[0].env_names.clear();
        let secrets = merge_secrets(
            &s,
            &s2,
            secrets,
            BTreeMap::from([("llm:p1".to_string(), String::new())]),
        );
        assert!(secrets.is_empty());
        Ok(())
    }

    #[test]
    fn a_stored_key_does_not_follow_its_slot_to_another_endpoint_or_command() {
        let before = settings();
        let stored = || {
            Secrets::from([
                ("llm:p1".to_string(), "sk-live".to_string()),
                ("acp:omp:OPENAI_API_KEY".to_string(), "sk-agent".to_string()),
            ])
        };
        let mut after = before.clone();
        after.providers[0].base_url = "https://elsewhere.example/v1".to_string();
        after.acp_agents[0].command = "/tmp/other-agent".to_string();
        assert!(merge_secrets(&before, &after, stored(), BTreeMap::new()).is_empty());

        // A key entered together with the new endpoint is kept; an unchanged entry keeps its key.
        let rekeyed = merge_secrets(
            &before,
            &after,
            stored(),
            BTreeMap::from([("llm:p1".to_string(), "sk-new".to_string())]),
        );
        assert_eq!(rekeyed.get("llm:p1").map(String::as_str), Some("sk-new"));
        assert_eq!(
            merge_secrets(&before, &before, stored(), BTreeMap::new()).len(),
            2
        );

        // A trailing slash or letter case alone is the same endpoint.
        let mut respelled = before.clone();
        respelled.providers[0].base_url =
            format!("{}/", before.providers[0].base_url.to_uppercase());
        assert_eq!(
            merge_secrets(&before, &respelled, stored(), BTreeMap::new()).len(),
            2
        );
    }

    #[test]
    fn validation_refuses_loader_variables_and_bad_endpoints() {
        let mut s = settings();
        assert_eq!(validate(&s), Ok(()));
        s.acp_agents[0]
            .env_names
            .push("DYLD_INSERT_LIBRARIES".into());
        assert!(validate(&s).is_err());
        let mut s = settings();
        s.providers[0].base_url = "file:///etc/passwd".into();
        assert!(validate(&s).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn detection_prefers_installed_adapters_then_npx() -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir()?;
        for bin in ["omp", "npx"] {
            let path = dir.path().join(bin);
            std::fs::write(&path, "#!/bin/sh\n")?;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))?;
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
        Ok(())
    }
}

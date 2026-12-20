//! Comprehensive agent workbench settings: custom ACP/stdio adapters, MCP server registry,
//! chat presentation options, new-agent placement, and background notifications.

use domain::WorkspaceStore;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use url::Url;

/// Workspace KV key for persisted agent workbench settings.
pub const AGENT_WORKBENCH_SETTINGS_KV: &str = "agent_workbench_settings_v1";
pub const THOUGHT_LINES_RANGE: (u8, u8) = (1, 20);
pub const MAX_CUSTOM_AGENTS: usize = 32;
pub const MAX_MCP_SERVERS: usize = 64;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum AgentSettingsError {
    #[error("name cannot be empty")]
    BlankName,
    #[error("command `{0}` is invalid or contains forbidden shell characters")]
    InvalidCommand(String),
    #[error(
        "MCP endpoint URL `{0}` is invalid (must be https:// or loopback http:// without embedded credentials)"
    )]
    InvalidMcpUrl(String),
    #[error(
        "web search URL `{0}` is invalid (must be https:// or loopback http:// without embedded credentials)"
    )]
    InvalidSearchUrl(String),
    #[error("auth_env_var `{0}` must be an uppercase environment variable name, never a raw token")]
    InvalidAuthEnvVar(String),
    #[error("limit reached: {0}")]
    LimitReached(String),
    #[error("storage error: {0}")]
    Storage(String),
}

/// Where a newly spawned agent pane is placed in the desktop layout.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentPlacement {
    #[default]
    Split,
    NewTab,
    Replace,
}

impl AgentPlacement {
    pub const ALL: [AgentPlacement; 3] = [
        AgentPlacement::Split,
        AgentPlacement::NewTab,
        AgentPlacement::Replace,
    ];

    pub fn label(self) -> &'static str {
        match self {
            AgentPlacement::Split => "Split",
            AgentPlacement::NewTab => "New tab",
            AgentPlacement::Replace => "Replace",
        }
    }
}

/// Chat display and composer ergonomics for agent panes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ChatPresentationPrefs {
    pub fold_thinking: bool,
    pub fold_work: bool,
    pub thought_lines: u8,
    pub keep_composer_open: bool,
    pub show_context_line: bool,
    pub show_thinking_summary: bool,
    pub placement: AgentPlacement,
}

impl Default for ChatPresentationPrefs {
    fn default() -> ChatPresentationPrefs {
        ChatPresentationPrefs {
            fold_thinking: false,
            fold_work: false,
            thought_lines: 4,
            keep_composer_open: true,
            show_context_line: true,
            show_thinking_summary: true,
            placement: AgentPlacement::Split,
        }
    }
}

/// Notification triggers for background agent activity.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AgentNotificationPrefs {
    pub notify_turn_finished: bool,
    pub notify_needs_attention: bool,
    pub notify_in_background_only: bool,
}

impl Default for AgentNotificationPrefs {
    fn default() -> AgentNotificationPrefs {
        AgentNotificationPrefs {
            notify_turn_finished: true,
            notify_needs_attention: true,
            notify_in_background_only: true,
        }
    }
}

/// Transport configuration for a registered MCP server (never stores raw bearer secrets).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum McpTransport {
    Stdio {
        command: String,
        #[serde(default)]
        args: Vec<String>,
    },
    StreamableHttp {
        url: String,
        #[serde(default)]
        auth_env_var: Option<String>,
    },
}

/// One registered MCP tool server entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpServerSpec {
    pub id: String,
    pub name: String,
    pub transport: McpTransport,
    pub enabled: bool,
}

/// One user-configured custom ACP/stdio agent adapter.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomAgentSpec {
    pub id: String,
    pub name: String,
    pub command: String,
    #[serde(default)]
    pub args: Vec<String>,
    pub enabled: bool,
    pub open_as_acp_chat: bool,
    pub use_agent_own_tools: bool,
}

/// Complete agent workbench configuration stored under [`AGENT_WORKBENCH_SETTINGS_KV`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AgentWorkbenchSettings {
    pub chat: ChatPresentationPrefs,
    pub notifications: AgentNotificationPrefs,
    pub custom_agents: Vec<CustomAgentSpec>,
    pub mcp_servers: Vec<McpServerSpec>,
    /// The self-hosted search endpoint of the agent's `web_search` tool; `None` leaves the tool
    /// off.
    pub web_search_url: Option<String>,
}

fn validate_exec_command(raw: &str) -> Result<String, AgentSettingsError> {
    let cmd = raw.trim();
    if cmd.is_empty()
        || cmd.len() > 256
        || cmd.chars().any(|c| {
            c.is_control() || matches!(c, ';' | '|' | '&' | '`' | '$' | '>' | '<' | '\n' | '\r')
        })
    {
        return Err(AgentSettingsError::InvalidCommand(raw.to_string()));
    }
    Ok(cmd.to_string())
}

fn validate_env_var_name(raw: Option<&str>) -> Result<Option<String>, AgentSettingsError> {
    let Some(val) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let mut chars = val.chars();
    let first_ok = chars
        .next()
        .is_some_and(|c| c.is_ascii_uppercase() || c == '_');
    let rest_ok = chars.all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_');
    if !first_ok || !rest_ok || val.len() > 64 {
        return Err(AgentSettingsError::InvalidAuthEnvVar(val.to_string()));
    }
    Ok(Some(val.to_string()))
}

fn validate_mcp_http_url(raw: &str) -> Result<String, AgentSettingsError> {
    let parsed =
        Url::parse(raw.trim()).map_err(|_| AgentSettingsError::InvalidMcpUrl(raw.to_string()))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(AgentSettingsError::InvalidMcpUrl(raw.to_string()));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| AgentSettingsError::InvalidMcpUrl(raw.to_string()))?;
    let is_loopback = matches!(host, "localhost" | "127.0.0.1" | "[::1]" | "::1");
    match parsed.scheme() {
        "https" => Ok(parsed.to_string()),
        "http" if is_loopback => Ok(parsed.to_string()),
        _ => Err(AgentSettingsError::InvalidMcpUrl(raw.to_string())),
    }
}

impl AgentWorkbenchSettings {
    pub fn normalized(mut self) -> AgentWorkbenchSettings {
        self.chat.thought_lines = self
            .chat
            .thought_lines
            .clamp(THOUGHT_LINES_RANGE.0, THOUGHT_LINES_RANGE.1);
        self
    }

    pub fn load(store: &WorkspaceStore) -> Result<AgentWorkbenchSettings, AgentSettingsError> {
        match store
            .get_kv(AGENT_WORKBENCH_SETTINGS_KV)
            .map_err(|e| AgentSettingsError::Storage(e.to_string()))?
        {
            Some(raw) => serde_json::from_str::<AgentWorkbenchSettings>(&raw)
                .map(AgentWorkbenchSettings::normalized)
                .map_err(|e| AgentSettingsError::Storage(format!("corrupt agent settings: {e}"))),
            None => Ok(AgentWorkbenchSettings::default()),
        }
    }

    pub fn save(&self, store: &WorkspaceStore, now_ms: i64) -> Result<(), AgentSettingsError> {
        let norm = self.clone().normalized();
        let raw =
            serde_json::to_string(&norm).map_err(|e| AgentSettingsError::Storage(e.to_string()))?;
        store
            .set_kv(AGENT_WORKBENCH_SETTINGS_KV, &raw, now_ms)
            .map_err(|e| AgentSettingsError::Storage(e.to_string()))
    }

    /// Set (or, with a blank value, clear) the endpoint `web_search` queries.
    pub fn set_web_search_url(&mut self, raw: &str) -> Result<(), AgentSettingsError> {
        self.web_search_url = if raw.trim().is_empty() {
            None
        } else {
            Some(
                validate_mcp_http_url(raw)
                    .map_err(|_| AgentSettingsError::InvalidSearchUrl(raw.to_string()))?,
            )
        };
        Ok(())
    }

    pub fn add_custom_agent(
        &mut self,
        name: &str,
        command: &str,
        args: Vec<String>,
        open_as_acp_chat: bool,
        use_agent_own_tools: bool,
    ) -> Result<&CustomAgentSpec, AgentSettingsError> {
        let clean_name = name.trim();
        if clean_name.is_empty() {
            return Err(AgentSettingsError::BlankName);
        }
        if self.custom_agents.len() >= MAX_CUSTOM_AGENTS {
            return Err(AgentSettingsError::LimitReached(format!(
                "at most {MAX_CUSTOM_AGENTS} custom agents"
            )));
        }
        let clean_cmd = validate_exec_command(command)?;
        let id = format!("agent-{}", self.custom_agents.len().saturating_add(1));
        self.custom_agents.push(CustomAgentSpec {
            id,
            name: clean_name.to_string(),
            command: clean_cmd,
            args,
            enabled: true,
            open_as_acp_chat,
            use_agent_own_tools,
        });
        self.custom_agents
            .last()
            .ok_or_else(|| AgentSettingsError::Storage("failed to push custom agent".to_string()))
    }

    pub fn add_mcp_server(
        &mut self,
        name: &str,
        transport: McpTransport,
    ) -> Result<&McpServerSpec, AgentSettingsError> {
        let clean_name = name.trim();
        if clean_name.is_empty() {
            return Err(AgentSettingsError::BlankName);
        }
        if self.mcp_servers.len() >= MAX_MCP_SERVERS {
            return Err(AgentSettingsError::LimitReached(format!(
                "at most {MAX_MCP_SERVERS} MCP servers"
            )));
        }
        let clean_transport = match transport {
            McpTransport::Stdio { command, args } => McpTransport::Stdio {
                command: validate_exec_command(&command)?,
                args,
            },
            McpTransport::StreamableHttp { url, auth_env_var } => McpTransport::StreamableHttp {
                url: validate_mcp_http_url(&url)?,
                auth_env_var: validate_env_var_name(auth_env_var.as_deref())?,
            },
        };
        let id = format!("mcp-{}", self.mcp_servers.len().saturating_add(1));
        self.mcp_servers.push(McpServerSpec {
            id,
            name: clean_name.to_string(),
            transport: clean_transport,
            enabled: true,
        });
        self.mcp_servers
            .last()
            .ok_or_else(|| AgentSettingsError::Storage("failed to push MCP server".to_string()))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn validates_custom_agents_and_mcp_servers_without_raw_secrets() {
        let mut cfg = AgentWorkbenchSettings::default();
        assert!(
            cfg.add_custom_agent("Bad", "agent; rm -rf /", vec![], true, false)
                .is_err()
        );
        cfg.add_custom_agent(
            "Local ACP",
            "my-agent-cli",
            vec!["--acp".to_string()],
            true,
            false,
        )
        .unwrap();

        // Plain HTTP non-loopback and inline tokens must fail.
        assert!(
            cfg.add_mcp_server(
                "BadHttp",
                McpTransport::StreamableHttp {
                    url: "http://remote.example/mcp".to_string(),
                    auth_env_var: None,
                },
            )
            .is_err()
        );
        assert!(
            cfg.add_mcp_server(
                "BadSecret",
                McpTransport::StreamableHttp {
                    url: "https://mcp.example/sse".to_string(),
                    auth_env_var: Some("Bearer sk-secret".to_string()),
                },
            )
            .is_err()
        );
        assert!(
            cfg.add_mcp_server(
                "BadCredsUrl",
                McpTransport::StreamableHttp {
                    url: "https://user:pass@mcp.example/sse".to_string(),
                    auth_env_var: None,
                },
            )
            .is_err()
        );

        cfg.add_mcp_server(
            "Local Tools",
            McpTransport::StreamableHttp {
                url: "http://127.0.0.1:8791/mcp".to_string(),
                auth_env_var: Some("PENTA_MCP_TOKEN".to_string()),
            },
        )
        .unwrap();

        let store = WorkspaceStore::open_in_memory().unwrap();
        cfg.chat.thought_lines = 99;
        cfg.save(&store, 100).unwrap();
        let reloaded = AgentWorkbenchSettings::load(&store).unwrap();
        assert_eq!(reloaded.chat.thought_lines, THOUGHT_LINES_RANGE.1);
        assert_eq!(reloaded.custom_agents.len(), 1);
        assert_eq!(reloaded.mcp_servers.len(), 1);
    }
}

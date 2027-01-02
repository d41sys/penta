//! Agent settings of a workspace: when an agent's background work is told of.

use domain::WorkspaceStore;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Workspace KV key for persisted agent workbench settings.
pub const AGENT_WORKBENCH_SETTINGS_KV: &str = "agent_workbench_settings_v1";

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum AgentSettingsError {
    #[error("storage error: {0}")]
    Storage(String),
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

/// Complete agent workbench configuration stored under [`AGENT_WORKBENCH_SETTINGS_KV`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AgentWorkbenchSettings {
    pub notifications: AgentNotificationPrefs,
}

impl AgentWorkbenchSettings {
    pub fn load(store: &WorkspaceStore) -> Result<AgentWorkbenchSettings, AgentSettingsError> {
        match store
            .get_kv(AGENT_WORKBENCH_SETTINGS_KV)
            .map_err(|e| AgentSettingsError::Storage(e.to_string()))?
        {
            Some(raw) => serde_json::from_str::<AgentWorkbenchSettings>(&raw)
                .map_err(|e| AgentSettingsError::Storage(format!("corrupt agent settings: {e}"))),
            None => Ok(AgentWorkbenchSettings::default()),
        }
    }

    pub fn save(&self, store: &WorkspaceStore, now_ms: i64) -> Result<(), AgentSettingsError> {
        let raw =
            serde_json::to_string(self).map_err(|e| AgentSettingsError::Storage(e.to_string()))?;
        store
            .set_kv(AGENT_WORKBENCH_SETTINGS_KV, &raw, now_ms)
            .map_err(|e| AgentSettingsError::Storage(e.to_string()))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn settings_an_earlier_build_saved_still_load() {
        let store = WorkspaceStore::open_in_memory().unwrap();
        let saved = r#"{
            "chat": { "fold_thinking": true, "thought_lines": 9, "placement": "new_tab" },
            "notifications": { "notify_turn_finished": false },
            "custom_agents": [{ "id": "agent-1", "name": "A", "command": "a", "args": [],
                "enabled": true, "open_as_acp_chat": true, "use_agent_own_tools": false }],
            "mcp_servers": [{ "id": "mcp-1", "name": "M", "enabled": true,
                "transport": { "kind": "stdio", "command": "m", "args": [] } }]
        }"#;
        store.set_kv(AGENT_WORKBENCH_SETTINGS_KV, saved, 1).unwrap();
        let settings = AgentWorkbenchSettings::load(&store).unwrap();
        assert!(!settings.notifications.notify_turn_finished);
        assert!(settings.notifications.notify_needs_attention);
    }
}

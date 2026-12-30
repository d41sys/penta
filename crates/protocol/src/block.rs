//! Shared block/pane descriptors, terminal lens frames, request origin tags, and host control messages.

use serde::{Deserialize, Serialize};

use crate::ui::UiNode;

/// Top-level launcher category for built-in and plugin blocks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BlockCategory {
    Traffic,
    Testing,
    Review,
    Analysis,
    Workbench,
    Plugin,
}

/// Static or dynamically registered metadata describing a pane/block in the workbench.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockDescriptor {
    /// Stable identifier (e.g. `"history"`, `"repeater"`, or `"plugin.shodan.explorer"`).
    pub id: String,
    pub title: String,
    pub category: BlockCategory,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shortcut: Option<String>,
    /// Plugin ID that owns this block, or `None` for built-in Penta panes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_plugin: Option<String>,
    /// Whether multiple independent instances of this block may be open simultaneously.
    #[serde(default)]
    pub multi_instance: bool,
}

/// Structured native rendering frame emitted by a Terminal Command Lens.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct LensFrame {
    pub lens_id: String,
    pub block_id: u64,
    pub seq: u64,
    pub finished: bool,
    pub view: Option<UiNode>,
}

/// Authoritative Rust-side origin tag for every HTTP/WS request (prevents proxy hook recursion).
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", content = "id", rename_all = "snake_case")]
pub enum RequestOrigin {
    #[default]
    Operator,
    Browser,
    Repeater,
    Intruder,
    Scanner,
    Agent,
    Plugin(String),
}

impl RequestOrigin {
    /// Returns `true` if a plugin with `plugin_id` originated this request and must not re-enter its own hook.
    pub fn is_same_plugin(&self, plugin_id: &str) -> bool {
        matches!(self, RequestOrigin::Plugin(id) if id == plugin_id)
    }
}

/// Control-plane command sent by CLI (`penta-cli ctl`), Desktop UI, or plugins to `penta-host`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum HostCommand {
    Ping,
    ListBlocks,
    OpenBlock {
        block_id: String,
    },
    ReloadPlugins,
    SendToRepeater {
        exchange_id: String,
    },
    /// Stop everything every running Penta process of this user is doing.
    GlobalStop,
}

/// What one Penta process did at a Global Stop.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoppedProcess {
    /// What it is: `desktop`, or the command, such as `penta-cli proxy`.
    pub program: String,
    pub pid: u32,
    /// What it was doing that has ended, such as `1 Intruder attack`.
    pub stopped: Vec<String>,
    /// What had not ended when it answered.
    pub running: Vec<String>,
    /// What else it could not do.
    pub notes: Vec<String>,
    /// Whether it answered; when not, nothing is known of its work.
    pub answered: bool,
}

/// Event emitted from `penta-host` back to attached UI clients or CLI subscribers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum HostEvent {
    Pong {
        api_version: u32,
    },
    BlocksChanged {
        count: usize,
    },
    PluginsReloaded {
        loaded: usize,
        failed: usize,
    },
    Notice {
        message: String,
    },
    /// The answer to [`HostCommand::GlobalStop`].
    Stopped {
        processes: Vec<StoppedProcess>,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_origin_blocks_same_plugin_recursion() {
        let origin = RequestOrigin::Plugin("custom-signer".to_string());
        assert!(origin.is_same_plugin("custom-signer"));
        assert!(!origin.is_same_plugin("other-plugin"));
        assert!(!RequestOrigin::Repeater.is_same_plugin("custom-signer"));
    }
}

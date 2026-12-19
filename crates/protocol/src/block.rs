//! Shared block/pane descriptors, terminal lens frames, request origin tags, and host control messages.

use serde::{Deserialize, Serialize};

use crate::jobs::{
    ApprovalInfo, DecisionWire, JobInfo, JobSpecWire, LimitsWire, WatchInfo, WatchSpecWire,
};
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

/// Control-plane command sent by CLI (`penta ctl`), Desktop UI, or plugins to `penta-host`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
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
    /// Queue an agent job; it runs in the daemon with no client attached.
    SubmitJob {
        spec: Box<JobSpecWire>,
    },
    ListJobs {
        /// Only jobs of this workspace; every known workspace when absent.
        #[serde(default)]
        workspace_dir: Option<String>,
        /// Only jobs in these states (`queued`, `running`, ...); every state when empty.
        #[serde(default)]
        states: Vec<String>,
        #[serde(default)]
        limit: Option<usize>,
    },
    GetJob {
        job_id: String,
    },
    CancelJob {
        job_id: String,
    },
    /// Stop a running job at its next safe point and keep its checkpoint.
    PauseJob {
        job_id: String,
    },
    /// Queue a paused job again, optionally with more room.
    ResumeJob {
        job_id: String,
        #[serde(default)]
        raise: Option<LimitsWire>,
        #[serde(default)]
        accept_scope_change: bool,
    },
    /// Replay the job's logged events after `since_seq`, then stream new ones on this
    /// connection until `DetachJob`, a close, or the job ends. Detaching never stops the job.
    AttachJob {
        job_id: String,
        #[serde(default)]
        since_seq: Option<u64>,
    },
    DetachJob {
        job_id: String,
    },
    CreateWatch {
        id: Option<String>,
        spec: Box<WatchSpecWire>,
    },
    ListWatches {
        #[serde(default)]
        workspace_dir: Option<String>,
    },
    DeleteWatch {
        watch_id: String,
    },
    /// Receive `ApprovalRequested`, `ApprovalResolved` and `JobUpdated` pushes (frames with
    /// `id` 0) on this connection.
    SubscribeEvents,
    ListApprovals {
        #[serde(default)]
        workspace_dir: Option<String>,
        /// `pending`, `approved`, ...; every state when absent.
        #[serde(default)]
        state: Option<String>,
        #[serde(default)]
        job_id: Option<String>,
    },
    ResolveApproval {
        approval_id: String,
        decision: DecisionWire,
        /// Who answered (`desktop`, `cli`); recorded with the decision.
        #[serde(default)]
        by: Option<String>,
    },
    /// The operator was told about this request; do not tell them again after a reconnect.
    AckApprovalNotified {
        approval_id: String,
    },
}

/// Event emitted from `penta-host` back to attached UI clients or CLI subscribers.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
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
    Job {
        job: Box<JobInfo>,
    },
    Jobs {
        jobs: Vec<JobInfo>,
    },
    /// Pushed to subscribers whenever a job changes state or spends.
    JobUpdated {
        job: Box<JobInfo>,
    },
    /// One logged event of an attached job.
    JobEvent {
        job_id: String,
        seq: u64,
        ts_ms: i64,
        kind: String,
        payload: serde_json::Value,
    },
    /// Streamed text that is not logged; the full text arrives once as a `JobEvent`.
    JobTextDelta {
        job_id: String,
        text: String,
    },
    /// The attachment ended. `reason` is `finished`, `detached` or `lagged` (re-attach with the
    /// last `seq` seen).
    JobStreamEnded {
        job_id: String,
        reason: String,
    },
    Heartbeat,
    Watch {
        watch: Box<WatchInfo>,
    },
    Watches {
        watches: Vec<WatchInfo>,
    },
    Approvals {
        approvals: Vec<ApprovalInfo>,
    },
    ApprovalRequested {
        approval: Box<ApprovalInfo>,
    },
    ApprovalResolved {
        approval: Box<ApprovalInfo>,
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

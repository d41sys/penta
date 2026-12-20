//! The agent's tool registry: the native engines ([`NativeTools`]) and one tool per action of
//! every plugin installed in the workspace ([`PluginTools`]), served through the
//! [`plugins::ToolHost`] interface the built-in agent and `penta mcp serve` share. The `workflow`
//! crate adds the detection test and composes them all.

mod native;
mod plugin_exec;
mod plugin_tools;

pub use native::NativeTools;
pub(crate) use native::spill_oversized;
pub use plugin_exec::{IngestCounts, ingest_outputs};
pub use plugin_tools::{
    FINISHED_TTL, MAX_RUNNING_JOBS, PLUGIN_JOB_CANCEL_TOOL, PLUGIN_JOB_STATUS_TOOL, PluginTools,
};

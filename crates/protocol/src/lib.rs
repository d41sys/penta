//! Pure-data contracts shared across Penta's CLI, desktop UI, host/daemon, and plugin runtimes.
//!
//! This crate intentionally has **zero** I/O, async runtime, SQLite, HTTP, or GPU dependencies
//! so every workspace crate and future frontend can depend on it with negligible compile cost.

pub mod block;
pub mod capability;
pub mod ui;

pub use block::{
    BlockCategory, BlockDescriptor, HostCommand, HostEvent, LensFrame, RequestOrigin,
    StoppedProcess,
};
pub use capability::{PluginCapability, capability_diff};
pub use ui::{
    DEFAULT_FRAME_CREDITS, MAX_UI_DEPTH, MAX_UI_NODES, MAX_UI_STATE_BYTES, UiAction, UiKind,
    UiLimits, UiNode, UiSpan, UiTone, UiValidationError, cell_text,
};

/// Decoupled plugin & host wire-protocol version (independent of Penta's application release).
pub const PROTOCOL_API_VERSION: u32 = 1;

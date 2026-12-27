//! Single cross-platform OS boundary for Penta.
//!
//! Platform-specific paths, IPC endpoint naming (Unix sockets vs Windows Named Pipes),
//! file-manager conventions, and headless test mocks live here so domain crates and UI panes
//! stay free of `#[cfg(target_os = ...)]` branches.

pub mod ipc;
pub mod paths;
pub mod platform;

pub use ipc::{IpcEndpoint, MAX_UNIX_SUN_PATH_BYTES, daemon_endpoint, sanitize_pipe_segment};
pub use paths::{AppDirs, penta_home};
pub use platform::{HostOs, OsCapabilities, current_os, current_os_capabilities};

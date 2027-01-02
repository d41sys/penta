//! Shared Layer-3 workbench host controller, dynamic [`BlockRegistry`], and authenticated
//! daemon IPC protocol used across `apps/desktop`, `apps/cli`, and `apps/daemon`.

pub mod diag;
pub mod ipc;
pub mod registry;
mod signed_scope;
pub mod stop;

pub use ipc::{
    DaemonRequest, DaemonResponse, IpcError, MAX_IPC_FRAME_BYTES, decode_request, encode_response,
    verify_token,
};
pub use registry::{BlockInstance, BlockInstanceId, BlockRegistry, RegistryError};
pub use signed_scope::{
    DeniedBeside, denied_beside, drop_signed_scope, forget_deleted_workspace, take_signed_scope,
};

use std::path::PathBuf;

use protocol::{HostCommand, HostEvent, PROTOCOL_API_VERSION};

/// Shared workbench host controller coordinating registered blocks and commands across
/// desktop, CLI (`penta-cli ctl`), and persistent daemon processes.
#[derive(Debug)]
pub struct HostController {
    pub workspace_dir: PathBuf,
    pub blocks: BlockRegistry,
}

impl HostController {
    #[must_use]
    pub fn new(workspace_dir: PathBuf) -> Self {
        Self {
            workspace_dir,
            blocks: BlockRegistry::with_builtins(),
        }
    }

    /// Handle a single [`HostCommand`] and return a structured [`DaemonResponse`].
    pub fn handle_command(&mut self, id: u64, cmd: HostCommand) -> DaemonResponse {
        match cmd {
            // Waits for work to end, so whoever serves the connection answers it ([`stop`]).
            HostCommand::GlobalStop => DaemonResponse {
                api_version: PROTOCOL_API_VERSION,
                id,
                ok: false,
                event: None,
                error: Some("this host cannot stop work".to_string()),
            },
            HostCommand::Ping => DaemonResponse {
                api_version: PROTOCOL_API_VERSION,
                id,
                ok: true,
                event: Some(HostEvent::Pong {
                    api_version: PROTOCOL_API_VERSION,
                }),
                error: None,
            },
            HostCommand::ListBlocks => DaemonResponse {
                api_version: PROTOCOL_API_VERSION,
                id,
                ok: true,
                event: Some(HostEvent::BlocksChanged {
                    count: self.blocks.list().len(),
                }),
                error: None,
            },
            HostCommand::OpenBlock { block_id } => match self.blocks.open_instance(&block_id, None)
            {
                Ok(inst) => DaemonResponse {
                    api_version: PROTOCOL_API_VERSION,
                    id,
                    ok: true,
                    event: Some(HostEvent::Notice {
                        message: format!("opened {} (#{})", inst.block_id, inst.instance_id.0),
                    }),
                    error: None,
                },
                Err(err) => DaemonResponse {
                    api_version: PROTOCOL_API_VERSION,
                    id,
                    ok: false,
                    event: None,
                    error: Some(err.to_string()),
                },
            },
            HostCommand::ReloadPlugins => DaemonResponse {
                api_version: PROTOCOL_API_VERSION,
                id,
                ok: true,
                event: Some(HostEvent::PluginsReloaded {
                    loaded: 0,
                    failed: 0,
                }),
                error: None,
            },
            HostCommand::SendToRepeater { exchange_id } => DaemonResponse {
                api_version: PROTOCOL_API_VERSION,
                id,
                ok: true,
                event: Some(HostEvent::Notice {
                    message: format!("queued exchange {exchange_id} for Repeater"),
                }),
                error: None,
            },
        }
    }
}

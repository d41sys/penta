//! Shared Layer-3 workbench host controller, dynamic [`BlockRegistry`], and authenticated
//! daemon IPC protocol used across `apps/desktop`, `apps/cli`, and `apps/daemon`.

pub mod client;
pub mod ipc;
pub mod jobs;
pub mod registry;
pub mod runtime;

pub use ipc::{
    DaemonRequest, DaemonResponse, IpcError, MAX_IPC_FRAME_BYTES, decode_request, encode_response,
    encode_stream_frame, verify_token,
};
pub use registry::{BlockInstance, BlockInstanceId, BlockRegistry, RegistryError};

use std::path::PathBuf;

use protocol::{HostCommand, HostEvent, PROTOCOL_API_VERSION};

/// Shared workbench host controller coordinating registered blocks and commands across
/// desktop, CLI (`penta ctl`), and persistent daemon processes.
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
            HostCommand::Ping => DaemonResponse::ok(
                id,
                HostEvent::Pong {
                    api_version: PROTOCOL_API_VERSION,
                },
            ),
            HostCommand::ListBlocks => DaemonResponse::ok(
                id,
                HostEvent::BlocksChanged {
                    count: self.blocks.list().len(),
                },
            ),
            HostCommand::OpenBlock { block_id } => match self.blocks.open_instance(&block_id, None)
            {
                Ok(inst) => DaemonResponse::ok(
                    id,
                    HostEvent::Notice {
                        message: format!("opened {} (#{})", inst.block_id, inst.instance_id.0),
                    },
                ),
                Err(err) => DaemonResponse::err(id, err.to_string()),
            },
            HostCommand::ReloadPlugins => DaemonResponse::ok(
                id,
                HostEvent::PluginsReloaded {
                    loaded: 0,
                    failed: 0,
                },
            ),
            HostCommand::SendToRepeater { exchange_id } => DaemonResponse::ok(
                id,
                HostEvent::Notice {
                    message: format!("queued exchange {exchange_id} for Repeater"),
                },
            ),
            _ => DaemonResponse::err(id, "this command is served by the job manager"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_controller_handles_open_block_and_rejects_unknown() {
        let mut ctrl = HostController::new(PathBuf::from("/tmp/ws"));
        let ok = ctrl.handle_command(
            1,
            HostCommand::OpenBlock {
                block_id: "repeater".to_string(),
            },
        );
        assert!(ok.ok);
        let bad = ctrl.handle_command(
            2,
            HostCommand::OpenBlock {
                block_id: "nonexistent".to_string(),
            },
        );
        assert!(!bad.ok);
    }
}

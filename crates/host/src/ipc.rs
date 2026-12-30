//! Authenticated NDJSON wire protocol for `penta-daemon` and `penta-cli ctl`.

use std::fmt;

use protocol::{HostCommand, HostEvent, PROTOCOL_API_VERSION};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use thiserror::Error;

/// Maximum NDJSON frame size accepted over daemon IPC (2 MiB, including trailing `\n`).
pub const MAX_IPC_FRAME_BYTES: usize = 2 * 1024 * 1024;
/// Minimum required authentication token length in bytes.
pub const MIN_IPC_TOKEN_BYTES: usize = 16;

#[derive(Debug, Error)]
pub enum IpcError {
    #[error("IPC frame exceeds maximum size ({MAX_IPC_FRAME_BYTES} bytes)")]
    FrameTooLarge,
    #[error("IPC authentication failed")]
    Unauthorized,
    #[error("IPC protocol version mismatch: expected {expected}, got {got}")]
    VersionMismatch { expected: u32, got: u32 },
    #[error("IPC serialization error: {0}")]
    Serde(#[from] serde_json::Error),
    #[error("IPC I/O error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct DaemonRequest {
    pub api_version: u32,
    pub id: u64,
    pub token: String,
    pub command: HostCommand,
}

impl fmt::Debug for DaemonRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DaemonRequest")
            .field("api_version", &self.api_version)
            .field("id", &self.id)
            .field("token", &"<redacted>")
            .field("command", &self.command)
            .finish()
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DaemonResponse {
    pub api_version: u32,
    pub id: u64,
    pub ok: bool,
    pub event: Option<HostEvent>,
    pub error: Option<String>,
}

/// Constant-time authentication check for incoming daemon requests (requires `>= 16` bytes).
pub fn verify_token(expected: &str, provided: &str) -> Result<(), IpcError> {
    if expected.len() < MIN_IPC_TOKEN_BYTES || expected.len() != provided.len() {
        return Err(IpcError::Unauthorized);
    }
    if bool::from(expected.as_bytes().ct_eq(provided.as_bytes())) {
        Ok(())
    } else {
        Err(IpcError::Unauthorized)
    }
}

#[derive(Deserialize)]
struct AuthEnvelope {
    #[serde(default)]
    token: String,
}

/// Parse and authenticate a single NDJSON line from a client.
/// Authenticates `token` BEFORE validating `api_version` or deserializing `HostCommand`
/// so unauthenticated peers cannot probe protocol versions or trigger command parsing.
pub fn decode_request(line: &str, expected_token: &str) -> Result<DaemonRequest, IpcError> {
    if line.len() > MAX_IPC_FRAME_BYTES {
        return Err(IpcError::FrameTooLarge);
    }
    let env: AuthEnvelope = serde_json::from_str(line).map_err(|_| IpcError::Unauthorized)?;
    verify_token(expected_token, &env.token)?;

    let req: DaemonRequest = serde_json::from_str(line)?;
    if req.api_version != PROTOCOL_API_VERSION {
        return Err(IpcError::VersionMismatch {
            expected: PROTOCOL_API_VERSION,
            got: req.api_version,
        });
    }
    Ok(req)
}

/// Encode a daemon response as a single NDJSON line (terminated by `\n`).
pub fn encode_response(resp: &DaemonResponse) -> Result<String, IpcError> {
    let mut line = serde_json::to_string(resp)?;
    if line.len().saturating_add(1) > MAX_IPC_FRAME_BYTES {
        return Err(IpcError::FrameTooLarge);
    }
    line.push('\n');
    Ok(line)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn decode_request_enforces_token_before_version_and_redacts_debug() {
        let req = DaemonRequest {
            api_version: PROTOCOL_API_VERSION,
            id: 1,
            token: "secret-hex-token-0123".to_string(),
            command: HostCommand::OpenBlock {
                block_id: "terminal".to_string(),
            },
        };
        assert!(!format!("{req:?}").contains("secret-hex-token-0123"));
        let line = serde_json::to_string(&req).expect("json");
        assert!(decode_request(&line, "secret-hex-token-0123").is_ok());
        assert!(matches!(
            decode_request(&line, "wrong-token-value-1234"),
            Err(IpcError::Unauthorized)
        ));
        // Wrong version + wrong token must return Unauthorized, not VersionMismatch.
        let bad_ver = serde_json::json!({
            "api_version": 999,
            "id": 2,
            "token": "bad",
            "command": {"cmd": "ping"}
        })
        .to_string();
        assert!(matches!(
            decode_request(&bad_ver, "secret-hex-token-0123"),
            Err(IpcError::Unauthorized)
        ));
    }
}

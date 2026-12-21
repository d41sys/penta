//! Authenticated NDJSON wire protocol for `penta-daemon` and `penta ctl`.

use std::fmt;

use protocol::{HostCommand, HostEvent, PROTOCOL_API_VERSION, StreamMeta};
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
    /// Set on frames of an attached job's event stream; the frame's `id` is the id of the
    /// `attach_job` request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stream: Option<StreamMeta>,
}

impl DaemonResponse {
    #[must_use]
    pub fn ok(id: u64, event: HostEvent) -> Self {
        Self {
            api_version: PROTOCOL_API_VERSION,
            id,
            ok: true,
            event: Some(event),
            error: None,
            stream: None,
        }
    }

    #[must_use]
    pub fn err(id: u64, message: impl Into<String>) -> Self {
        Self {
            api_version: PROTOCOL_API_VERSION,
            id,
            ok: false,
            event: None,
            error: Some(message.into()),
            stream: None,
        }
    }

    /// A frame of a job's event stream.
    #[must_use]
    pub fn stream_frame(id: u64, event: HostEvent, job_id: String, seq: u64) -> Self {
        Self {
            stream: Some(StreamMeta { job_id, seq }),
            ..Self::ok(id, event)
        }
    }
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

/// Encode a frame of a job's event stream. A logged event whose payload does not fit in a frame
/// is sent with a preview in place of the payload (marked `truncated`); the full event stays
/// in the job's log.
pub fn encode_stream_frame(resp: &DaemonResponse) -> Result<String, IpcError> {
    match encode_response(resp) {
        Err(IpcError::FrameTooLarge) => {}
        other => return other,
    }
    let Some(HostEvent::JobEvent {
        job_id,
        seq,
        ts_ms,
        kind,
        payload,
    }) = &resp.event
    else {
        return Err(IpcError::FrameTooLarge);
    };
    let text = payload.to_string();
    let mut end = 16 * 1024;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    let clipped = HostEvent::JobEvent {
        job_id: job_id.clone(),
        seq: *seq,
        ts_ms: *ts_ms,
        kind: kind.clone(),
        payload: serde_json::json!({
            "truncated": true,
            "bytes": text.len(),
            "preview": &text[..end],
        }),
    };
    encode_response(&DaemonResponse {
        event: Some(clipped),
        ..resp.clone()
    })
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

    #[test]
    fn a_v1_client_is_refused_after_its_token_is_checked() {
        let line = serde_json::json!({
            "api_version": 1,
            "id": 3,
            "token": "secret-hex-token-0123",
            "command": {"cmd": "ping"}
        })
        .to_string();
        assert!(matches!(
            decode_request(&line, "secret-hex-token-0123"),
            Err(IpcError::VersionMismatch {
                expected: 2,
                got: 1
            })
        ));
    }

    #[test]
    fn an_oversized_event_frame_is_clipped_not_dropped() {
        let big = "x".repeat(MAX_IPC_FRAME_BYTES + 10);
        let resp = DaemonResponse::stream_frame(
            7,
            HostEvent::JobEvent {
                job_id: "job-1".into(),
                seq: 42,
                ts_ms: 1,
                kind: "tool_result".into(),
                payload: serde_json::json!({ "result": big }),
            },
            "job-1".into(),
            42,
        );
        assert!(matches!(
            encode_response(&resp),
            Err(IpcError::FrameTooLarge)
        ));
        let line = encode_stream_frame(&resp).unwrap();
        assert!(line.len() < MAX_IPC_FRAME_BYTES);
        let back: DaemonResponse = serde_json::from_str(line.trim()).unwrap();
        let Some(HostEvent::JobEvent { seq, payload, .. }) = back.event else {
            panic!("a job event");
        };
        assert_eq!(seq, 42);
        assert_eq!(payload["truncated"], true);
        assert_eq!(back.stream.map(|s| s.seq), Some(42));
    }
}

//! Pluggable NDJSON v2 disassembler worker protocol and supervisor client.
//!
//! Speaks newline-delimited JSON over an authenticated loopback TCP (or Unix domain) socket:
//! - Handshake line: `{"token": "<hex>"}`
//! - Request line:   `{"id": <u64>, "method": "<str>", "params": { ... }}`
//! - Interrupt line: `{"interrupt": <u64>}`
//! - Response line: `{"id": <u64>, "ok": true, "result": ..., "dirty": <bool>}`
//!   or `{"id": <u64>, "ok": false, "error": {"type": "...", "message": "..."}}`
//!
//! When no external backend is configured or reachable, callers seamlessly fall back
//! to Penta's built-in pure-Rust static engine (`DisasmBackendMode::StaticBuiltin`).

use std::io::{BufRead, BufReader, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

/// Default orphan timeout (seconds) after which a disconnected worker saves and exits.
pub const DEFAULT_ORPHAN_SECS: u64 = 600;
/// Maximum NDJSON response line accepted from a worker (8 MiB).
pub const MAX_WORKER_LINE_BYTES: usize = 8 * 1024 * 1024;
/// Canonical NDJSON v2 RPC methods supported by external disassembler workers.
pub const WORKER_METHODS_V2: &[&str] = &[
    "open",
    "status",
    "nav_band",
    "linear_metrics",
    "linear_slice",
    "linear_locate",
    "cfg",
    "call_graph",
    "decompile",
    "list_functions",
    "list_strings",
    "list_imports",
    "list_exports",
    "list_segments",
    "xrefs",
    "xref_tree",
    "read_bytes",
    "ea_info",
    "search",
    "eval_expr",
    "patched_bytes",
    "rename",
    "comment",
    "patch_bytes",
    "undo",
    "redo",
    "save",
    "close",
];

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum WorkerError {
    #[error("worker authentication token cannot be empty")]
    EmptyToken,
    #[error("worker transport must target loopback only")]
    NonLoopbackForbidden,
    #[error("worker IPC I/O error: {0}")]
    Io(String),
    #[error("worker returned oversized frame (> {MAX_WORKER_LINE_BYTES} bytes)")]
    OversizedFrame,
    #[error("worker returned malformed JSON: {0}")]
    Protocol(String),
    #[error("worker request failed ({err_type}): {message}")]
    Remote { err_type: String, message: String },
}

/// Active disassembler execution mode.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DisasmBackendMode {
    #[default]
    StaticBuiltin,
    ExternalWorker {
        label: String,
    },
}

impl DisasmBackendMode {
    pub fn badge_label(&self) -> &str {
        match self {
            DisasmBackendMode::StaticBuiltin => "Static",
            DisasmBackendMode::ExternalWorker { label } => label.as_str(),
        }
    }
}

/// First-line authentication handshake sent by the supervisor upon connecting.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkerAuthFrame {
    pub token: String,
}

/// NDJSON v2 request frame.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct WorkerRequest {
    pub id: u64,
    pub method: String,
    #[serde(default)]
    pub params: Value,
}

/// Out-of-band interrupt frame requesting cancellation of an in-flight RPC ID.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkerInterrupt {
    pub interrupt: u64,
}

/// Structured error payload returned by an external worker.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkerErrorPayload {
    #[serde(rename = "type")]
    pub err_type: String,
    pub message: String,
}

/// NDJSON v2 response frame.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct WorkerResponse {
    pub id: Option<u64>,
    pub ok: bool,
    #[serde(default)]
    pub result: Option<Value>,
    #[serde(default)]
    pub dirty: bool,
    #[serde(default)]
    pub error: Option<WorkerErrorPayload>,
}

/// Transport endpoint for a local external disassembler worker (loopback TCP only for portable safety).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WorkerTransport {
    LoopbackTcp { port: u16 },
}

/// Synchronous NDJSON v2 client connected to an authenticated local disassembler worker.
#[derive(Debug)]
pub struct WorkerClient {
    reader: BufReader<TcpStream>,
    writer: TcpStream,
    next_id: u64,
    pub dirty: bool,
}

impl WorkerClient {
    /// Connect to a loopback worker and perform the mandatory first-line token handshake.
    pub fn connect(
        transport: WorkerTransport,
        token: &str,
        timeout: Duration,
    ) -> Result<WorkerClient, WorkerError> {
        if token.trim().is_empty() {
            return Err(WorkerError::EmptyToken);
        }
        let addr = match transport {
            WorkerTransport::LoopbackTcp { port } => {
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)
            }
        };
        if !addr.ip().is_loopback() {
            return Err(WorkerError::NonLoopbackForbidden);
        }
        let stream = TcpStream::connect_timeout(&addr, timeout)
            .map_err(|e| WorkerError::Io(e.to_string()))?;
        stream
            .set_read_timeout(Some(timeout))
            .map_err(|e| WorkerError::Io(e.to_string()))?;
        stream
            .set_write_timeout(Some(timeout))
            .map_err(|e| WorkerError::Io(e.to_string()))?;
        let mut writer = stream
            .try_clone()
            .map_err(|e| WorkerError::Io(e.to_string()))?;
        let auth = WorkerAuthFrame {
            token: token.to_string(),
        };
        write_ndjson_line(&mut writer, &auth)?;
        Ok(WorkerClient {
            reader: BufReader::new(stream),
            writer,
            next_id: 1,
            dirty: false,
        })
    }

    /// Invoke one NDJSON v2 RPC method and return the decoded `result` payload.
    pub fn call(&mut self, method: &str, params: Value) -> Result<Value, WorkerError> {
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        let req = WorkerRequest {
            id,
            method: method.to_string(),
            params,
        };
        write_ndjson_line(&mut self.writer, &req)?;

        let mut buf = Vec::new();
        let mut limited = (&mut self.reader).take((MAX_WORKER_LINE_BYTES + 1) as u64);
        let read = limited
            .read_until(b'\n', &mut buf)
            .map_err(|e| WorkerError::Io(e.to_string()))?;
        if read == 0 {
            return Err(WorkerError::Io("worker closed IPC connection".to_string()));
        }
        if buf.len() > MAX_WORKER_LINE_BYTES {
            return Err(WorkerError::OversizedFrame);
        }
        let line =
            String::from_utf8(buf).map_err(|e| WorkerError::Protocol(format!("non-UTF8: {e}")))?;
        let resp: WorkerResponse =
            serde_json::from_str(line.trim()).map_err(|e| WorkerError::Protocol(e.to_string()))?;
        if resp.id != Some(id) {
            return Err(WorkerError::Protocol(format!(
                "mismatched response id: expected {id}, got {:?}",
                resp.id
            )));
        }
        self.dirty = resp.dirty;
        if resp.ok {
            Ok(resp.result.unwrap_or(Value::Null))
        } else {
            let err = resp.error.unwrap_or(WorkerErrorPayload {
                err_type: "WorkerError".to_string(),
                message: "worker request failed".to_string(),
            });
            Err(WorkerError::Remote {
                err_type: err.err_type,
                message: err.message,
            })
        }
    }

    /// Send an interrupt frame for an in-flight request ID.
    pub fn interrupt(&mut self, request_id: u64) -> Result<(), WorkerError> {
        write_ndjson_line(
            &mut self.writer,
            &WorkerInterrupt {
                interrupt: request_id,
            },
        )
    }
}

use std::io::Read;

fn write_ndjson_line<T: Serialize>(writer: &mut TcpStream, value: &T) -> Result<(), WorkerError> {
    let mut raw = serde_json::to_string(value).map_err(|e| WorkerError::Protocol(e.to_string()))?;
    raw.push('\n');
    writer
        .write_all(raw.as_bytes())
        .and_then(|()| writer.flush())
        .map_err(|e| WorkerError::Io(e.to_string()))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn authenticated_loopback_worker_round_trip_and_token_rejection() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let expected_token = "tok_test_secret_1234";

        let server = thread::spawn(move || {
            for _ in 0..2 {
                let (stream, _) = listener.accept().unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut writer = stream;
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap() == 0 {
                    continue;
                }
                let auth: Value = serde_json::from_str(line.trim()).unwrap_or(Value::Null);
                if auth.get("token").and_then(Value::as_str) != Some(expected_token) {
                    continue;
                }
                line.clear();
                if reader.read_line(&mut line).unwrap() > 0 {
                    let req: WorkerRequest = serde_json::from_str(line.trim()).unwrap();
                    let resp = WorkerResponse {
                        id: Some(req.id),
                        ok: true,
                        result: Some(serde_json::json!({ "method": req.method, "ready": true })),
                        dirty: true,
                        error: None,
                    };
                    let mut out = serde_json::to_string(&resp).unwrap();
                    out.push('\n');
                    writer.write_all(out.as_bytes()).unwrap();
                    writer.flush().unwrap();
                }
            }
        });

        // Wrong token: worker drops connection on first call.
        let mut bad = WorkerClient::connect(
            WorkerTransport::LoopbackTcp { port },
            "wrong_token",
            Duration::from_secs(2),
        )
        .unwrap();
        assert!(bad.call("status", serde_json::json!({})).is_err());

        // Valid token succeeds and tracks dirty flag.
        let mut good = WorkerClient::connect(
            WorkerTransport::LoopbackTcp { port },
            expected_token,
            Duration::from_secs(2),
        )
        .unwrap();
        let res = good.call("status", serde_json::json!({})).unwrap();
        assert_eq!(res["ready"], true);
        assert!(good.dirty);

        server.join().unwrap();
    }
}

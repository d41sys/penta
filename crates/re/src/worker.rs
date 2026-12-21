//! Spec 03 Section 2 (`worker.rs`): Pluggable NDJSON v2 Disassembler Worker Supervisor
//! for external Ghidra, IDA Pro, and Binary Ninja backends over authenticated local Unix
//! sockets or loopback TCP, with automatic pure-Rust `StaticEngineBackend` fallback.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use subtle::ConstantTimeEq;
use thiserror::Error;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

/// Default RPC timeout for a single external worker round-trip.
pub const DEFAULT_WORKER_RPC_TIMEOUT: Duration = Duration::from_secs(30);

/// Default idle orphan timeout for spawned external disassembler workers (seconds).
pub const DEFAULT_ORPHAN_TIMEOUT_SECS: u64 = 600;
/// Maximum NDJSON v2 frame size (4 MiB).
pub const MAX_WORKER_FRAME_BYTES: usize = 4 * 1024 * 1024;

/// Standard Spec 03 NDJSON v2 RPC method catalog (28 methods).
pub const WORKER_METHODS: &[&str] = &[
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

#[derive(Debug, Error)]
pub enum WorkerError {
    #[error("worker authentication failed")]
    Unauthorized,
    #[error("non-loopback worker address refused: {0}")]
    NonLoopbackRefused(String),
    #[error("worker frame exceeds limit ({MAX_WORKER_FRAME_BYTES} bytes)")]
    FrameTooLarge,
    #[error("worker protocol error: {0}")]
    Protocol(String),
    #[error("worker remote error ({kind}): {message}")]
    Remote { kind: String, message: String },
    #[error("worker I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("worker JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

/// Supported external disassembler engines.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExternalBackendKind {
    #[default]
    StaticRust,
    Ghidra,
    IdaPro,
    BinaryNinja,
}

impl ExternalBackendKind {
    pub const ALL: [ExternalBackendKind; 4] = [
        ExternalBackendKind::StaticRust,
        ExternalBackendKind::Ghidra,
        ExternalBackendKind::IdaPro,
        ExternalBackendKind::BinaryNinja,
    ];

    pub fn label(self) -> &'static str {
        match self {
            ExternalBackendKind::StaticRust => "Static (Rust)",
            ExternalBackendKind::Ghidra => "Ghidra",
            ExternalBackendKind::IdaPro => "IDA Pro",
            ExternalBackendKind::BinaryNinja => "Binary Ninja",
        }
    }
}

/// Authenticated local IPC transport for an external disassembler worker.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum WorkerTransport {
    UnixSocket { path: PathBuf },
    LoopbackTcp { port: u16 },
}

impl WorkerTransport {
    /// Validate that TCP transports target loopback (`127.0.0.1`) only.
    pub fn loopback_addr(&self) -> Result<Option<SocketAddr>, WorkerError> {
        match self {
            WorkerTransport::UnixSocket { .. } => Ok(None),
            WorkerTransport::LoopbackTcp { port } => {
                if *port == 0 {
                    return Err(WorkerError::Protocol("TCP port must be > 0".to_string()));
                }
                Ok(Some(SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::LOCALHOST),
                    *port,
                )))
            }
        }
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkerAuthFrame {
    pub token: String,
}

impl fmt::Debug for WorkerAuthFrame {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WorkerAuthFrame")
            .field("token", &"<redacted>")
            .finish()
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct WorkerRequest {
    pub id: u64,
    pub method: String,
    pub params: Value,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkerInterrupt {
    pub interrupt: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkerResponseError {
    #[serde(rename = "type")]
    pub kind: String,
    pub message: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct WorkerResponse {
    pub id: u64,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(default)]
    pub dirty: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<WorkerResponseError>,
}

/// Constant-time token verification for the NDJSON v2 worker auth handshake.
pub fn verify_worker_token(expected: &str, provided: &str) -> Result<(), WorkerError> {
    if expected.len() < 16 || expected.len() != provided.len() {
        return Err(WorkerError::Unauthorized);
    }
    if bool::from(expected.as_bytes().ct_eq(provided.as_bytes())) {
        Ok(())
    } else {
        Err(WorkerError::Unauthorized)
    }
}

/// Configuration for connecting to an external NDJSON v2 worker.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalWorkerConfig {
    pub kind: ExternalBackendKind,
    pub transport: WorkerTransport,
    pub orphan_timeout_secs: u64,
}

/// Unified disassembler backend interface implemented by both Penta's built-in pure-Rust
/// static engine and external NDJSON v2 worker processes.
pub trait DisasmBackend: Send + Sync {
    fn kind(&self) -> ExternalBackendKind;
    fn is_dirty(&self) -> bool;
}

/// Always-available pure-Rust disassembler backend (zero external dependencies).
#[derive(Debug, Default)]
pub struct StaticEngineBackend {
    pub dirty: bool,
}

impl DisasmBackend for StaticEngineBackend {
    fn kind(&self) -> ExternalBackendKind {
        ExternalBackendKind::StaticRust
    }

    fn is_dirty(&self) -> bool {
        self.dirty
    }
}

/// Client handle communicating with an external NDJSON v2 worker over loopback TCP or UDS.
pub struct ExternalWorkerBackend {
    pub config: ExternalWorkerConfig,
    token: String,
    next_id: u64,
    pub dirty: bool,
}

impl fmt::Debug for ExternalWorkerBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExternalWorkerBackend")
            .field("config", &self.config)
            .field("token", &"<redacted>")
            .field("next_id", &self.next_id)
            .field("dirty", &self.dirty)
            .finish()
    }
}

impl ExternalWorkerBackend {
    pub fn new(config: ExternalWorkerConfig, token: String) -> Result<Self, WorkerError> {
        if token.len() < 16 {
            return Err(WorkerError::Unauthorized);
        }
        Ok(Self {
            config,
            token,
            next_id: 0,
            dirty: false,
        })
    }

    /// Encode an interrupt frame (`{"interrupt": id}\n`).
    pub fn encode_interrupt(id: u64) -> Result<String, WorkerError> {
        let mut line = serde_json::to_string(&WorkerInterrupt { interrupt: id })?;
        line.push('\n');
        Ok(line)
    }

    /// Send one authenticated NDJSON v2 RPC request over loopback TCP and await its response.
    pub async fn call_loopback(
        &mut self,
        method: &str,
        params: Value,
    ) -> Result<WorkerResponse, WorkerError> {
        let Some(addr) = self.config.transport.loopback_addr()? else {
            return Err(WorkerError::Protocol(
                "call_loopback requires WorkerTransport::LoopbackTcp".to_string(),
            ));
        };
        if !addr.ip().is_loopback() {
            return Err(WorkerError::NonLoopbackRefused(addr.to_string()));
        }
        self.next_id = self.next_id.saturating_add(1);
        let req = WorkerRequest {
            id: self.next_id,
            method: method.to_string(),
            params,
        };
        let mut stream = tokio::time::timeout(DEFAULT_WORKER_RPC_TIMEOUT, TcpStream::connect(addr))
            .await
            .map_err(|_| WorkerError::Protocol("worker connect timed out".to_string()))??;
        let auth_line = format!(
            "{}\n",
            serde_json::to_string(&WorkerAuthFrame {
                token: self.token.clone(),
            })?
        );
        let req_line = format!("{}\n", serde_json::to_string(&req)?);
        if req_line.len() > MAX_WORKER_FRAME_BYTES {
            return Err(WorkerError::FrameTooLarge);
        }
        let map_handshake_io = |e: std::io::Error| match e.kind() {
            std::io::ErrorKind::BrokenPipe
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::UnexpectedEof => WorkerError::Unauthorized,
            _ => WorkerError::Io(e),
        };
        stream
            .write_all(auth_line.as_bytes())
            .await
            .map_err(map_handshake_io)?;
        stream
            .write_all(req_line.as_bytes())
            .await
            .map_err(map_handshake_io)?;
        stream.flush().await.map_err(map_handshake_io)?;

        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        let cap = (MAX_WORKER_FRAME_BYTES as u64).saturating_add(1);
        let n = tokio::time::timeout(
            DEFAULT_WORKER_RPC_TIMEOUT,
            (&mut reader).take(cap).read_line(&mut line),
        )
        .await
        .map_err(|_| WorkerError::Protocol("worker response timed out".to_string()))?
        .map_err(map_handshake_io)?;
        if n == 0 {
            return Err(WorkerError::Unauthorized);
        }
        if n > MAX_WORKER_FRAME_BYTES {
            return Err(WorkerError::FrameTooLarge);
        }
        let resp: WorkerResponse = serde_json::from_str(line.trim())?;
        if resp.id != req.id {
            return Err(WorkerError::Protocol(format!(
                "response id mismatch: expected {}, got {}",
                req.id, resp.id
            )));
        }
        self.dirty = resp.dirty;
        if !resp.ok {
            let err = resp.error.unwrap_or(WorkerResponseError {
                kind: "error".to_string(),
                message: "unknown worker error".to_string(),
            });
            return Err(WorkerError::Remote {
                kind: err.kind,
                message: err.message,
            });
        }
        Ok(resp)
    }

    /// Query worker status, falling back cleanly to a structured static status when unreachable.
    pub async fn status_or_static_fallback(&mut self) -> Value {
        match self.call_loopback("status", json!({})).await {
            Ok(resp) => resp.result.unwrap_or_else(|| json!({"mode": "external"})),
            Err(_) => json!({
                "mode": "static_fallback",
                "backend": ExternalBackendKind::StaticRust.label(),
            }),
        }
    }
}

impl DisasmBackend for ExternalWorkerBackend {
    fn kind(&self) -> ExternalBackendKind {
        self.config.kind
    }

    fn is_dirty(&self) -> bool {
        self.dirty
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn ndjson_v2_auth_handshake_round_trip_and_rejection() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let secret = "0123456789abcdef0123456789abcdef".to_string();
        let server_secret = secret.clone();

        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let (stream, _) = listener.accept().await.expect("accept");
                let (read_half, mut write_half) = stream.into_split();
                let mut reader = BufReader::new(read_half);
                let mut auth_line = String::new();
                let _ = reader.read_line(&mut auth_line).await;
                let auth: Result<WorkerAuthFrame, _> = serde_json::from_str(auth_line.trim());
                if auth
                    .ok()
                    .and_then(|a| verify_worker_token(&server_secret, &a.token).ok())
                    .is_none()
                {
                    // Close immediately on bad auth.
                    continue;
                }
                let mut req_line = String::new();
                let _ = reader.read_line(&mut req_line).await;
                let req: WorkerRequest = serde_json::from_str(req_line.trim()).expect("req");
                let resp = WorkerResponse {
                    id: req.id,
                    ok: true,
                    result: Some(json!({"method": req.method, "backend": "ghidra"})),
                    dirty: true,
                    error: None,
                };
                let mut out = serde_json::to_string(&resp).expect("resp");
                out.push('\n');
                let _ = write_half.write_all(out.as_bytes()).await;
            }
        });

        let cfg = ExternalWorkerConfig {
            kind: ExternalBackendKind::Ghidra,
            transport: WorkerTransport::LoopbackTcp { port },
            orphan_timeout_secs: DEFAULT_ORPHAN_TIMEOUT_SECS,
        };
        let mut bad =
            ExternalWorkerBackend::new(cfg.clone(), "ffffffffffffffffffffffffffffffff".into())
                .expect("bad client");
        assert!(matches!(
            bad.call_loopback("status", json!({})).await,
            Err(WorkerError::Unauthorized)
        ));

        let mut good = ExternalWorkerBackend::new(cfg, secret).expect("good client");
        let resp = good
            .call_loopback("status", json!({}))
            .await
            .expect("status ok");
        assert!(resp.ok);
        assert!(good.is_dirty());
        assert_eq!(
            ExternalWorkerBackend::encode_interrupt(7).expect("interrupt"),
            "{\"interrupt\":7}\n"
        );
        server.await.expect("server join");
    }
}

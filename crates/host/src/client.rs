//! A client of `penta-daemon`: the CLI and the desktop use it to submit jobs, follow them and
//! answer approvals.

use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use protocol::{HostCommand, PROTOCOL_API_VERSION};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::net::tcp::OwnedWriteHalf;
use tokio::sync::{mpsc, oneshot};

use crate::{DaemonRequest, DaemonResponse, MAX_IPC_FRAME_BYTES};

/// Environment variable naming the daemon's `host:port`.
pub const ADDR_ENV: &str = "PENTA_DAEMON_ADDR";
/// Environment variable holding the daemon's token.
pub const TOKEN_ENV: &str = "PENTA_DAEMON_TOKEN";
/// File in the runtime directory where the daemon writes its address.
pub const ADDR_FILE: &str = "daemon.addr";

#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    #[error("cannot reach the daemon: {0}")]
    Connect(String),
    #[error("the daemon closed the connection")]
    Closed,
    #[error("{0}")]
    Refused(String),
    #[error("IPC error: {0}")]
    Io(#[from] std::io::Error),
    #[error("IPC error: {0}")]
    Serde(#[from] serde_json::Error),
}

type Pending = Arc<Mutex<HashMap<u64, oneshot::Sender<DaemonResponse>>>>;

pub struct DaemonClient {
    writer: tokio::sync::Mutex<OwnedWriteHalf>,
    token: String,
    next_id: AtomicU64,
    pending: Pending,
    frames: Mutex<Option<mpsc::UnboundedReceiver<DaemonResponse>>>,
}

impl std::fmt::Debug for DaemonClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DaemonClient")
            .field("token", &"<redacted>")
            .finish_non_exhaustive()
    }
}

/// The daemon's address and token from the environment, falling back to the address file the
/// daemon writes in `runtime_dir`.
///
/// # Errors
/// Either is missing.
pub fn endpoint_from_env(runtime_dir: Option<&Path>) -> Result<(String, String), ClientError> {
    let token = std::env::var(TOKEN_ENV).map_err(|_| {
        ClientError::Connect(format!("{TOKEN_ENV} is not set (the daemon's token)"))
    })?;
    let addr = match std::env::var(ADDR_ENV) {
        Ok(addr) if !addr.trim().is_empty() => addr.trim().to_string(),
        _ => runtime_dir
            .and_then(|dir| std::fs::read_to_string(dir.join(ADDR_FILE)).ok())
            .map(|raw| raw.trim().to_string())
            .filter(|raw| !raw.is_empty())
            .ok_or_else(|| {
                ClientError::Connect(format!(
                    "{ADDR_ENV} is not set and no running daemon left an address file"
                ))
            })?,
    };
    Ok((addr, token))
}

impl DaemonClient {
    /// # Errors
    /// The daemon is not listening at `addr`.
    pub async fn connect(addr: &str, token: &str) -> Result<Self, ClientError> {
        let stream = TcpStream::connect(addr)
            .await
            .map_err(|e| ClientError::Connect(format!("{addr}: {e}")))?;
        let (read, write) = stream.into_split();
        let pending: Pending = Arc::default();
        let (tx, rx) = mpsc::unbounded_channel();
        let waiting = Arc::clone(&pending);
        tokio::spawn(async move {
            let mut lines = BufReader::new(read).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                if line.len() > MAX_IPC_FRAME_BYTES {
                    break;
                }
                let Ok(resp) = serde_json::from_str::<DaemonResponse>(&line) else {
                    continue;
                };
                let waiter = if resp.stream.is_none() && resp.id != 0 {
                    waiting
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .remove(&resp.id)
                } else {
                    None
                };
                match waiter {
                    Some(waiter) => {
                        let _ = waiter.send(resp);
                    }
                    None => {
                        let _ = tx.send(resp);
                    }
                }
            }
            // Dropping the senders wakes every waiter with `Closed`.
            waiting
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clear();
        });
        Ok(Self {
            writer: tokio::sync::Mutex::new(write),
            token: token.to_string(),
            next_id: AtomicU64::new(1),
            pending,
            frames: Mutex::new(Some(rx)),
        })
    }

    /// Send `command` and wait for its answer. An answer that says `ok: false` is an error.
    ///
    /// # Errors
    /// The connection failed or the daemon refused the command.
    pub async fn request(&self, command: HostCommand) -> Result<DaemonResponse, ClientError> {
        let id = self.next_id.fetch_add(1, Ordering::SeqCst);
        let (tx, rx) = oneshot::channel();
        self.pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(id, tx);
        let mut line = serde_json::to_string(&DaemonRequest {
            api_version: PROTOCOL_API_VERSION,
            id,
            token: self.token.clone(),
            command,
        })?;
        line.push('\n');
        self.writer.lock().await.write_all(line.as_bytes()).await?;
        let resp = rx.await.map_err(|_| ClientError::Closed)?;
        if resp.ok {
            Ok(resp)
        } else {
            Err(ClientError::Refused(
                resp.error
                    .unwrap_or_else(|| "the daemon refused the command".into()),
            ))
        }
    }

    /// Frames that answer no request: a job's event stream and the pushes of a subscription.
    /// Can be taken once.
    #[must_use]
    pub fn take_frames(&self) -> Option<mpsc::UnboundedReceiver<DaemonResponse>> {
        self.frames
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
    }
}

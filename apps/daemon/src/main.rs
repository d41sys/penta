//! Persistent session daemon (`penta-daemon`) serving `penta-host` over `penta-os` IPC.
//!
//! Keeps workspace sessions, registered blocks, and control-plane endpoints alive across
//! desktop window restarts. It only reads the workspace, so it takes no writer lock. A Global
//! Stop sent to it is passed on to every Penta process; what each then saves is that process's
//! write. Binds strictly to loopback with constant-time token auth,
//! bounded connection concurrency, read timeouts, and capped NDJSON frame reads.

use std::io::Write as _;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use host::{HostController, IpcError, MAX_IPC_FRAME_BYTES, decode_request, encode_response};
use protocol::{HostCommand, HostEvent};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::{Mutex, Semaphore};

const MAX_CONCURRENT_CLIENTS: usize = 64;
const CLIENT_READ_TIMEOUT: Duration = Duration::from_secs(60);

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    host::diag::init("daemon");
    let workspace = std::env::args()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
    let token = std::env::var("PENTA_DAEMON_TOKEN")
        .map_err(|_| "PENTA_DAEMON_TOKEN must be set (>= 16 chars) before starting penta-daemon")?;
    if token.len() < 16 {
        return Err("PENTA_DAEMON_TOKEN must be at least 16 characters".into());
    }

    let dirs = os::AppDirs::from_env().unwrap_or_else(|| os::AppDirs::from_root(&workspace));
    let user = std::env::var("USER")
        .or_else(|_| std::env::var("USERNAME"))
        .unwrap_or_else(|_| "user".to_string());
    let endpoint = os::daemon_endpoint(&dirs.runtime_dir, &user, &workspace.to_string_lossy())
        .map_err(|e| e.to_string())?;
    let controller = Arc::new(Mutex::new(HostController::new(workspace)));

    let port: u16 = std::env::var("PENTA_DAEMON_PORT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let listener = TcpListener::bind(("127.0.0.1", port)).await?;
    let local_addr = listener.local_addr()?;
    // Not `println!`, which panics if whoever started the daemon stopped reading.
    let _ = writeln!(
        std::io::stdout(),
        "{}",
        serde_json::json!({
            "event": "daemon_ready",
            "api_version": protocol::PROTOCOL_API_VERSION,
            "addr": local_addr.to_string(),
            "endpoint": format!("{endpoint:?}"),
        })
    );

    let expected = Arc::new(token);
    let permits = Arc::new(Semaphore::new(MAX_CONCURRENT_CLIENTS));
    loop {
        let (stream, _) = match listener.accept().await {
            Ok(conn) => conn,
            Err(err) => {
                let _ = writeln!(
                    std::io::stderr(),
                    "penta-daemon transient accept error: {err}"
                );
                host::diag::log(
                    host::diag::AppLogLevel::Warn,
                    "daemon",
                    &format!("accept failed: {err}"),
                );
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
            drop(stream);
            continue;
        };
        let ctrl = Arc::clone(&controller);
        let runtime_dir = dirs.runtime_dir.clone();
        let expected_token = Arc::clone(&expected);
        tokio::spawn(async move {
            let _permit = permit;
            let (read_half, mut write_half) = stream.into_split();
            let mut reader = BufReader::new(read_half);
            let mut line = String::new();
            loop {
                line.clear();
                let cap = (MAX_IPC_FRAME_BYTES as u64).saturating_add(1);
                let read_res = tokio::time::timeout(
                    CLIENT_READ_TIMEOUT,
                    (&mut reader).take(cap).read_line(&mut line),
                )
                .await;
                let Ok(Ok(n)) = read_res else {
                    break;
                };
                if n == 0 {
                    break;
                }
                if n > MAX_IPC_FRAME_BYTES {
                    let resp = host::DaemonResponse {
                        api_version: protocol::PROTOCOL_API_VERSION,
                        id: 0,
                        ok: false,
                        event: None,
                        error: Some(IpcError::FrameTooLarge.to_string()),
                    };
                    if let Ok(encoded) = encode_response(&resp) {
                        let _ = write_half.write_all(encoded.as_bytes()).await;
                    }
                    break;
                }
                let trimmed = line.trim();
                let (resp, fatal) = match decode_request(trimmed, &expected_token) {
                    Ok(req) if req.command == HostCommand::GlobalStop => {
                        // Not under the controller's lock: it waits for work to end.
                        let processes = host::stop::stop_processes(&runtime_dir).await;
                        let resp = host::DaemonResponse {
                            api_version: protocol::PROTOCOL_API_VERSION,
                            id: req.id,
                            ok: true,
                            event: Some(HostEvent::Stopped { processes }),
                            error: None,
                        };
                        (resp, false)
                    }
                    Ok(req) => (ctrl.lock().await.handle_command(req.id, req.command), false),
                    Err(err) => {
                        let fatal = matches!(err, IpcError::Unauthorized | IpcError::FrameTooLarge);
                        (
                            host::DaemonResponse {
                                api_version: protocol::PROTOCOL_API_VERSION,
                                id: 0,
                                ok: false,
                                event: None,
                                error: Some(err.to_string()),
                            },
                            fatal,
                        )
                    }
                };
                if let Ok(encoded) = encode_response(&resp)
                    && write_half.write_all(encoded.as_bytes()).await.is_err()
                {
                    break;
                }
                if fatal {
                    break;
                }
            }
        });
    }
}

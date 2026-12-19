//! Persistent session daemon (`penta-daemon`) serving `penta-host` over `penta-os` IPC.
//!
//! Keeps workspace sessions, registered blocks, agent jobs and control-plane endpoints alive
//! across desktop window restarts. Binds strictly to loopback with constant-time token auth,
//! bounded connection concurrency, read timeouts, and capped NDJSON frame reads.
//!
//! A job started here keeps running with no client connected: the daemon owns its queue, its
//! schedules and its approval inbox. A connection that attaches to a job sees its events and is
//! free to leave; leaving never stops the job.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use host::jobs::service::{Routed, route, stream_item_frame};
use host::jobs::{JobManager, ManagerConfig, SettingsBackends};
use host::{
    DaemonResponse, HostController, IpcError, MAX_IPC_FRAME_BYTES, decode_request, encode_response,
    encode_stream_frame,
};
use protocol::HostEvent;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, Semaphore, mpsc, watch};
use tokio::task::JoinHandle;

const MAX_CONCURRENT_CLIENTS: usize = 64;
const CLIENT_READ_TIMEOUT: Duration = Duration::from_secs(60);
/// Frames queued for one connection; a client that lets this fill up is disconnected and
/// re-attaches from the last sequence number it saw.
const OUTBOUND_QUEUE: usize = 256;
const HEARTBEAT_EVERY: Duration = Duration::from_secs(20);
/// How long a stopping daemon waits for running jobs to write their checkpoints.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(15);

/// What one connection shares between its tasks.
struct Conn {
    out: mpsc::Sender<String>,
    close: watch::Sender<bool>,
    /// Attached jobs of this connection.
    attached: AtomicUsize,
    subscribed: AtomicBool,
}

impl Conn {
    /// Queue a line; a connection whose queue is full is closed.
    fn push(&self, line: String) -> bool {
        match self.out.try_send(line) {
            Ok(()) => true,
            Err(_) => {
                let _ = self.close.send(true);
                false
            }
        }
    }
}

impl Conn {
    /// Queue a line of an attached job's stream, waiting for room: a replay of a long job is
    /// bigger than the queue and a reader that keeps up must get all of it. A reader that stops
    /// reading holds only this task, which ends with the connection.
    async fn push_wait(&self, line: String) -> bool {
        self.out.send(line).await.is_ok()
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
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

    let manager = JobManager::new(
        ManagerConfig::new(dirs.runtime_dir.join("jobs-index.json")),
        Arc::new(SettingsBackends {
            config_dir: dirs.config_dir.clone(),
        }),
    );
    for skipped in manager.restore_workspaces() {
        eprintln!("penta-daemon: workspace not restored: {skipped}");
    }
    let (stop_tx, stop_rx) = watch::channel(false);
    let dispatcher = tokio::spawn(Arc::clone(&manager).run_dispatcher(stop_rx));

    let port: u16 = std::env::var("PENTA_DAEMON_PORT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let listener = TcpListener::bind(("127.0.0.1", port)).await?;
    let local_addr = listener.local_addr()?;
    // Clients find the daemon here when they are not told its address.
    std::fs::create_dir_all(&dirs.runtime_dir)?;
    std::fs::write(
        dirs.runtime_dir.join(host::client::ADDR_FILE),
        local_addr.to_string(),
    )?;
    println!(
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
    let shutdown = shutdown_signal();
    tokio::pin!(shutdown);
    loop {
        let accepted = tokio::select! {
            accepted = listener.accept() => accepted,
            () = &mut shutdown => break,
        };
        let (stream, _) = match accepted {
            Ok(conn) => conn,
            Err(err) => {
                eprintln!("penta-daemon transient accept error: {err}");
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
            drop(stream);
            continue;
        };
        let ctrl = Arc::clone(&controller);
        let expected_token = Arc::clone(&expected);
        let manager = Arc::clone(&manager);
        tokio::spawn(async move {
            let _permit = permit;
            serve(stream, expected_token, ctrl, manager).await;
        });
    }

    // Running jobs stop at a safe point and are queued again for the next daemon.
    let _ = stop_tx.send(true);
    manager.shutdown(SHUTDOWN_GRACE).await;
    let _ = dispatcher.await;
    let _ = std::fs::remove_file(dirs.runtime_dir.join(host::client::ADDR_FILE));
    Ok(())
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        match signal(SignalKind::terminate()) {
            Ok(mut term) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = term.recv() => {}
                }
            }
            Err(_) => {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

async fn serve(
    stream: TcpStream,
    expected_token: Arc<String>,
    ctrl: Arc<Mutex<HostController>>,
    manager: Arc<JobManager>,
) {
    let (read_half, mut write_half) = stream.into_split();
    let (out_tx, mut out_rx) = mpsc::channel::<String>(OUTBOUND_QUEUE);
    let (close_tx, mut close_rx) = watch::channel(false);
    let conn = Arc::new(Conn {
        out: out_tx,
        close: close_tx,
        attached: AtomicUsize::new(0),
        subscribed: AtomicBool::new(false),
    });

    let writer_close = conn.close.clone();
    let writer = tokio::spawn(async move {
        while let Some(line) = out_rx.recv().await {
            if write_half.write_all(line.as_bytes()).await.is_err() {
                break;
            }
        }
        let _ = writer_close.send(true);
    });
    let heartbeat = {
        let conn = Arc::clone(&conn);
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(HEARTBEAT_EVERY);
            tick.tick().await;
            loop {
                tick.tick().await;
                if conn.attached.load(Ordering::SeqCst) > 0
                    || conn.subscribed.load(Ordering::SeqCst)
                {
                    let frame = DaemonResponse::ok(0, HostEvent::Heartbeat);
                    if let Ok(line) = encode_response(&frame) {
                        conn.push(line);
                    }
                }
            }
        })
    };

    let mut reader = BufReader::new(read_half);
    let mut line = String::new();
    let mut attachments: std::collections::HashMap<String, JoinHandle<()>> =
        std::collections::HashMap::new();
    let mut subscription: Option<JoinHandle<()>> = None;
    'conn: loop {
        line.clear();
        attachments.retain(|_, task| !task.is_finished());
        conn.attached.store(attachments.len(), Ordering::SeqCst);
        let cap = (MAX_IPC_FRAME_BYTES as u64).saturating_add(1);
        let idle =
            conn.attached.load(Ordering::SeqCst) == 0 && !conn.subscribed.load(Ordering::SeqCst);
        let read = async {
            if idle {
                tokio::time::timeout(
                    CLIENT_READ_TIMEOUT,
                    (&mut reader).take(cap).read_line(&mut line),
                )
                .await
            } else {
                Ok((&mut reader).take(cap).read_line(&mut line).await)
            }
        };
        let read_res = tokio::select! {
            res = read => res,
            _ = close_rx.changed() => break 'conn,
        };
        let Ok(Ok(n)) = read_res else {
            break;
        };
        if n == 0 {
            break;
        }
        if n > MAX_IPC_FRAME_BYTES {
            let resp = DaemonResponse::err(0, IpcError::FrameTooLarge.to_string());
            if let Ok(encoded) = encode_response(&resp) {
                conn.push(encoded);
            }
            break;
        }
        let trimmed = line.trim();
        let (resp, fatal, after) = match decode_request(trimmed, &expected_token) {
            Ok(req) => {
                let id = req.id;
                match route(&manager, id, req.command) {
                    Routed::Reply(resp) => (resp, false, None),
                    Routed::Other(command) => {
                        (ctrl.lock().await.handle_command(id, command), false, None)
                    }
                    Routed::Attach { job_id, since_seq } => {
                        let resp = match manager.get_job(&job_id) {
                            Ok(job) => {
                                DaemonResponse::ok(id, HostEvent::Job { job: Box::new(job) })
                            }
                            Err(e) => DaemonResponse::err(id, e.to_string()),
                        };
                        let stream = resp.ok.then(|| manager.attach(&job_id, since_seq));
                        (resp, false, stream.map(|s| (id, job_id, s)))
                    }
                    Routed::Detach { job_id } => {
                        if let Some(task) = attachments.remove(&job_id) {
                            task.abort();
                        }
                        (
                            DaemonResponse::ok(
                                id,
                                HostEvent::JobStreamEnded {
                                    job_id,
                                    reason: "detached".into(),
                                },
                            ),
                            false,
                            None,
                        )
                    }
                    Routed::Subscribe => {
                        if subscription.is_none() {
                            conn.subscribed.store(true, Ordering::SeqCst);
                            let mut rx = manager.subscribe();
                            let conn = Arc::clone(&conn);
                            subscription = Some(tokio::spawn(async move {
                                loop {
                                    match rx.recv().await {
                                        Ok(event) => {
                                            let frame = DaemonResponse::ok(0, event);
                                            if let Ok(line) = encode_response(&frame)
                                                && !conn.push(line)
                                            {
                                                return;
                                            }
                                        }
                                        Err(tokio::sync::broadcast::error::RecvError::Lagged(
                                            _,
                                        )) => {}
                                        Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                                            return;
                                        }
                                    }
                                }
                            }));
                        }
                        (
                            DaemonResponse::ok(
                                id,
                                HostEvent::Notice {
                                    message: "subscribed".into(),
                                },
                            ),
                            false,
                            None,
                        )
                    }
                }
            }
            Err(err) => {
                let fatal = matches!(err, IpcError::Unauthorized | IpcError::FrameTooLarge);
                (DaemonResponse::err(0, err.to_string()), fatal, None)
            }
        };
        if let Ok(encoded) = encode_response(&resp)
            && !conn.push(encoded)
        {
            break;
        }
        if let Some((id, job_id, stream)) = after {
            match stream {
                Ok(mut stream) => {
                    // A second attach of the same job replaces the first.
                    if let Some(old) = attachments.remove(&job_id) {
                        old.abort();
                    }
                    let forward = Arc::clone(&conn);
                    let key = job_id.clone();
                    conn.attached.fetch_add(1, Ordering::SeqCst);
                    attachments.insert(
                        key,
                        tokio::spawn(async move {
                            loop {
                                let item = stream.next().await;
                                let ended = matches!(item, host::jobs::StreamItem::Ended(_));
                                let frame = stream_item_frame(id, &job_id, item);
                                let Ok(line) = encode_stream_frame(&frame) else {
                                    break;
                                };
                                if !forward.push_wait(line).await || ended {
                                    break;
                                }
                            }
                        }),
                    );
                }
                Err(e) => {
                    let resp = DaemonResponse::err(id, e.to_string());
                    if let Ok(encoded) = encode_response(&resp) {
                        conn.push(encoded);
                    }
                }
            }
        }
        if fatal {
            break;
        }
    }
    heartbeat.abort();
    for (_, task) in attachments {
        task.abort();
    }
    if let Some(task) = subscription {
        task.abort();
    }
    // Let what is queued go out, then close.
    drop(conn);
    let _ = tokio::time::timeout(Duration::from_secs(2), writer).await;
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_replay_longer_than_the_queue_reaches_a_reader_that_keeps_up() {
        let (out, mut rx) = mpsc::channel(256);
        let (close, closed) = watch::channel(false);
        let conn = Arc::new(Conn {
            out,
            close,
            attached: AtomicUsize::new(0),
            subscribed: AtomicBool::new(false),
        });
        let sender = Arc::clone(&conn);
        let task = tokio::spawn(async move {
            for n in 0..2_500 {
                assert!(sender.push_wait(format!("line {n}")).await);
            }
        });
        let mut got = 0;
        while got < 2_500 {
            tokio::time::sleep(Duration::from_micros(50)).await;
            rx.recv().await.unwrap();
            got += 1;
        }
        task.await.unwrap();
        assert!(!*closed.borrow(), "the connection stayed open");
    }

    #[test]
    fn a_full_queue_closes_a_connection_that_is_only_pushed_to() {
        let (out, _rx) = mpsc::channel(2);
        let (close, closed) = watch::channel(false);
        let conn = Conn {
            out,
            close,
            attached: AtomicUsize::new(0),
            subscribed: AtomicBool::new(false),
        };
        assert!(conn.push("a".into()) && conn.push("b".into()));
        assert!(!conn.push("c".into()));
        assert!(*closed.borrow());
    }
}

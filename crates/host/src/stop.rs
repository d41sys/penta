//! Global Stop across processes.
//!
//! Every Penta process that can be doing something serves a stop endpoint on a loopback port
//! and registers it in `<runtime dir>/stop/`, in a file only its user can read, with a token
//! made for that process alone. [`stop_processes`] asks each of them. A connection without the
//! token is closed with nothing said, so another user or a web page can neither stop a process
//! nor learn that the port is Penta's.

use std::collections::VecDeque;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use policy::stop::{STOP_WAIT, StopReport, stop_all, stop_sending};
use protocol::{HostCommand, HostEvent, PROTOCOL_API_VERSION, StoppedProcess};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, oneshot};
use tokio::task::JoinSet;

use crate::ipc::{DaemonRequest, DaemonResponse, decode_request, encode_response};

/// Most bytes of a request or of an answer.
const MAX_FRAME: u64 = 64 * 1024;
/// Most stops being answered at once; every one of them has the token.
const MAX_CLIENTS: u32 = 8;
/// Most connections whose request is still awaited. Another one closes the oldest, so whoever
/// says nothing cannot keep a caller with the token out.
const MAX_WAITING: usize = 64;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
/// How long past the other process's own wait its answer is waited for.
const ANSWER_GRACE: Duration = Duration::from_secs(3);

#[derive(Serialize, Deserialize)]
struct Registration {
    pid: u32,
    program: String,
    addr: SocketAddr,
    token: String,
}

/// Where this user's Penta processes register: under `PENTA_HOME`, else `~/.penta`. `None`
/// when there is no home folder.
#[must_use]
pub fn runtime_dir() -> Option<PathBuf> {
    os::AppDirs::from_env().map(|dirs| dirs.runtime_dir)
}

fn registrations(runtime_dir: &Path) -> PathBuf {
    runtime_dir.join("stop")
}

/// Stop everything this process is doing and say what happened.
pub async fn stop_here(program: &str) -> StoppedProcess {
    said(program, stop_all(STOP_WAIT).await)
}

/// [`stop_here`] for the work that can reach a target only.
pub async fn stop_sending_here(program: &str) -> StoppedProcess {
    said(program, stop_sending(STOP_WAIT).await)
}

fn said(program: &str, report: StopReport) -> StoppedProcess {
    StoppedProcess {
        program: program.to_string(),
        pid: std::process::id(),
        stopped: StopReport::words(&report.stopped),
        running: StopReport::words(&report.running),
        notes: report.notes,
        answered: true,
    }
}

/// This process's stop endpoint. Dropping it takes the process off the list.
#[derive(Debug)]
pub struct StopEndpoint {
    file: PathBuf,
    accept: tokio::task::AbortHandle,
    clients: Arc<Semaphore>,
}

impl StopEndpoint {
    /// The registration. A process that exits without dropping this removes it itself.
    #[must_use]
    pub fn file(&self) -> &Path {
        &self.file
    }

    /// Stop taking requests once those being answered have their answer.
    pub async fn finish(self) {
        let all = self.clients.acquire_many(MAX_CLIENTS);
        let _ = tokio::time::timeout(STOP_WAIT + ANSWER_GRACE, all).await;
    }
}

impl Drop for StopEndpoint {
    fn drop(&mut self) {
        self.accept.abort();
        let _ = std::fs::remove_file(&self.file);
    }
}

/// Let other Penta processes stop this one. `stopped` hears what each such stop did.
///
/// # Errors
/// When the port cannot be opened or the registration cannot be written.
pub async fn serve(
    runtime_dir: &Path,
    program: &str,
    stopped: impl Fn(&StoppedProcess) + Send + Sync + 'static,
) -> io::Result<StopEndpoint> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let registration = Registration {
        pid: std::process::id(),
        program: program.to_string(),
        addr: listener.local_addr()?,
        token: rand::random::<[u8; 32]>()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect(),
    };
    let file = register(&registrations(runtime_dir), &registration)?;
    let clients = Arc::new(Semaphore::new(MAX_CLIENTS as usize));
    let permits = Arc::clone(&clients);
    let token: Arc<str> = registration.token.into();
    let program: Arc<str> = registration.program.into();
    let stopped = Arc::new(stopped);
    let accept = tokio::spawn(async move {
        let mut waiting = VecDeque::<oneshot::Sender<()>>::new();
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            };
            // A request that has arrived is no longer waited for.
            waiting.retain(|close| !close.is_closed());
            if waiting.len() >= MAX_WAITING {
                waiting.pop_front();
            }
            let (close, closed) = oneshot::channel();
            waiting.push_back(close);
            let (token, program) = (Arc::clone(&token), Arc::clone(&program));
            let (permits, stopped) = (Arc::clone(&permits), Arc::clone(&stopped));
            tokio::spawn(async move {
                if let Some(did) = answer(stream, closed, &permits, &token, &program).await {
                    stopped(&did);
                }
            });
        }
    })
    .abort_handle();
    Ok(StopEndpoint {
        file,
        accept,
        clients,
    })
}

fn register(dir: &Path, registration: &Registration) -> io::Result<PathBuf> {
    let mut dirs = std::fs::DirBuilder::new();
    dirs.recursive(true);
    let mut files = std::fs::OpenOptions::new();
    files.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
        dirs.mode(0o700);
        files.mode(0o600);
        dirs.create(dir)?;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    #[cfg(not(unix))]
    dirs.create(dir)?;
    let name = format!("{}-{}", registration.pid, registration.addr.port());
    // Written whole before it has the name a stop reads.
    let partial = dir.join(format!("{name}.part"));
    let file = dir.join(format!("{name}.json"));
    let _ = std::fs::remove_file(&partial);
    serde_json::to_writer(files.open(&partial)?, registration)?;
    std::fs::rename(&partial, &file)?;
    Ok(file)
}

async fn read_frame(stream: &mut TcpStream) -> io::Result<String> {
    let mut line = String::new();
    BufReader::new(stream)
        .take(MAX_FRAME)
        .read_line(&mut line)
        .await?;
    Ok(line)
}

/// Answer one request; what was stopped, when it asked for a stop.
async fn answer(
    mut stream: TcpStream,
    closed: oneshot::Receiver<()>,
    clients: &Semaphore,
    token: &str,
    program: &str,
) -> Option<StoppedProcess> {
    let line = tokio::select! {
        line = tokio::time::timeout(REQUEST_TIMEOUT, read_frame(&mut stream)) => line.ok()?.ok()?,
        _ = closed => return None,
    };
    // Silence for whoever does not have the token.
    let request = decode_request(line.trim(), token).ok()?;
    // Held until the answer is written, for `StopEndpoint::finish`.
    let _answering = clients.acquire().await.ok()?;
    let (event, did) = match request.command {
        HostCommand::GlobalStop => {
            let did = stop_here(program).await;
            let processes = vec![did.clone()];
            (HostEvent::Stopped { processes }, Some(did))
        }
        HostCommand::Ping => (
            HostEvent::Pong {
                api_version: PROTOCOL_API_VERSION,
            },
            None,
        ),
        _ => return None,
    };
    let response = DaemonResponse {
        api_version: PROTOCOL_API_VERSION,
        id: request.id,
        ok: true,
        event: Some(event),
        error: None,
    };
    if let Ok(encoded) = encode_response(&response) {
        // The stop was made whether or not the caller still listens.
        let _ = stream.write_all(encoded.as_bytes()).await;
    }
    did
}

/// Ask every other registered Penta process to stop, and say what each did. One that does not
/// answer in time is listed as not answered; one that is gone is taken off the list.
pub async fn stop_processes(runtime_dir: &Path) -> Vec<StoppedProcess> {
    let mut asked = JoinSet::new();
    let entries = std::fs::read_dir(registrations(runtime_dir))
        .into_iter()
        .flatten()
        .flatten();
    for entry in entries {
        let file = entry.path();
        if file.extension().is_none_or(|ext| ext != "json") {
            continue;
        }
        let Some(registration) = std::fs::read(&file)
            .ok()
            .and_then(|raw| serde_json::from_slice::<Registration>(&raw).ok())
        else {
            continue;
        };
        if registration.pid == std::process::id() {
            continue;
        }
        asked.spawn(ask(file, registration));
    }
    let mut answers: Vec<StoppedProcess> = asked.join_all().await.into_iter().flatten().collect();
    answers.sort_by_key(|process| process.pid);
    answers
}

async fn ask(file: PathBuf, to: Registration) -> Option<StoppedProcess> {
    let unanswered = |why: String| {
        Some(StoppedProcess {
            program: to.program.clone(),
            pid: to.pid,
            stopped: Vec::new(),
            running: Vec::new(),
            notes: vec![why],
            answered: false,
        })
    };
    let connect = TcpStream::connect(to.addr);
    let mut stream = match tokio::time::timeout(CONNECT_TIMEOUT, connect).await {
        Ok(Ok(stream)) => stream,
        Ok(Err(err)) if err.kind() == io::ErrorKind::ConnectionRefused => {
            // Nothing listens: the process ended without taking itself off the list.
            let _ = std::fs::remove_file(file);
            return None;
        }
        Ok(Err(err)) => return unanswered(format!("could not be reached: {err}")),
        Err(_) => return unanswered("could not be reached in time".to_string()),
    };
    let request = DaemonRequest {
        api_version: PROTOCOL_API_VERSION,
        id: 1,
        token: to.token.clone(),
        command: HostCommand::GlobalStop,
    };
    let exchange = async {
        let mut line = serde_json::to_string(&request)?;
        line.push('\n');
        stream.write_all(line.as_bytes()).await?;
        let answer = read_frame(&mut stream).await?;
        Ok::<_, io::Error>(serde_json::from_str::<DaemonResponse>(answer.trim())?)
    };
    match tokio::time::timeout(STOP_WAIT + ANSWER_GRACE, exchange).await {
        Ok(Ok(DaemonResponse {
            event: Some(HostEvent::Stopped { mut processes }),
            ok: true,
            ..
        })) => processes.pop(),
        Ok(_) => unanswered("did not answer the stop".to_string()),
        Err(_) => unanswered("did not answer in time".to_string()),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    use super::*;

    type Outcome = Result<(), Box<dyn std::error::Error>>;

    #[tokio::test]
    async fn silent_connections_do_not_keep_a_caller_with_the_token_out() -> Outcome {
        let dir = std::env::temp_dir().join(format!("penta-stop-idle-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let endpoint = serve(&dir, "test", |_| {}).await?;
        let registration: Registration = serde_json::from_slice(&std::fs::read(&endpoint.file)?)?;
        let mut idle = Vec::new();
        for _ in 0..MAX_WAITING + 8 {
            idle.push(TcpStream::connect(registration.addr).await?);
        }

        let said = ask(endpoint.file.clone(), registration).await;

        assert!(said.is_some_and(|said| said.answered));
        endpoint.finish().await;
        std::fs::remove_dir_all(dir)?;
        Ok(())
    }

    /// Another user, or a web page: no token, or a wrong one.
    #[tokio::test]
    async fn a_caller_without_the_token_is_told_nothing_and_stops_nothing() -> Outcome {
        let dir = std::env::temp_dir().join(format!("penta-stop-auth-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let asked = Arc::new(AtomicBool::new(false));
        let seen = Arc::clone(&asked);
        let endpoint = serve(&dir, "test", move |_| seen.store(true, Ordering::SeqCst)).await?;
        let registration: Registration = serde_json::from_slice(&std::fs::read(&endpoint.file)?)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode =
                |path: &Path| std::fs::metadata(path).map(|m| m.permissions().mode() & 0o777);
            assert_eq!(mode(&endpoint.file)?, 0o600);
            assert_eq!(mode(&registrations(&dir))?, 0o700);
        }
        let wrong = DaemonRequest {
            api_version: PROTOCOL_API_VERSION,
            id: 1,
            token: "0".repeat(64),
            command: HostCommand::GlobalStop,
        };
        for line in [
            format!("{}\n", serde_json::to_string(&wrong)?),
            "POST / HTTP/1.1\r\n".to_string(),
        ] {
            let mut stream = TcpStream::connect(registration.addr).await?;
            stream.write_all(line.as_bytes()).await?;
            let mut said = Vec::new();
            // A close that resets the connection says nothing either.
            let _ = stream.read_to_end(&mut said).await;
            assert_eq!(said, Vec::<u8>::new(), "{line}");
        }
        assert!(!asked.load(Ordering::SeqCst));
        let file = endpoint.file.clone();
        drop(endpoint);
        assert!(
            !file.exists(),
            "a process that ends takes itself off the list"
        );
        std::fs::remove_dir_all(dir)?;
        Ok(())
    }
}

//! Per-job egress: a Unix socket for each tool job, so every connection a sandboxed tool makes
//! is tagged with its job and tool call, pinned in DNS for the life of the job, and logged
//! with the proxy's decision.

use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use bytes::Bytes;
use domain::{Actor, EgressLogRow, EventBus, EventKind, WorkspaceStore};
use http_body_util::Full;
use hyper::Response;
use policy::{
    EgressConfinement, EgressDecision, EgressRecord, EgressSink, EgressTag, JobPins, ScopePolicy,
};
use serde_json::json;
use tokio::net::{TcpListener, UnixListener};
use tokio::sync::oneshot;

use crate::{ProxyState, RunningProxy, now_ms, serve_listener_connection};

/// What the proxy knows about the job a connection belongs to.
#[derive(Debug)]
pub(crate) struct JobConn {
    pub tag: EgressTag,
    /// The hosts this job may reach whatever the engagement scope says (its model API), on
    /// port 443 only; `None` when it has none.
    pub system_allow: Option<ScopePolicy>,
    pub pins: JobPins,
}

fn system_policy(hosts: &[String]) -> Option<ScopePolicy> {
    (!hosts.is_empty()).then(|| ScopePolicy::new(hosts.to_vec(), Vec::new(), false))
}

/// `None` for a connection that did not come through a job socket.
pub(crate) type Conn = Option<Arc<JobConn>>;

/// Set on a response the proxy made itself, so the egress log can say what happened. A response
/// without it came from upstream: the request was allowed.
#[derive(Debug, Clone)]
pub(crate) enum Outcome {
    Denied(EgressDecision, String),
    /// The connection or request to upstream failed.
    Failed(String),
    /// No connection was made and none was refused (a malformed request, a busy host).
    NoConnection,
}

pub(crate) fn mark(mut resp: Response<Full<Bytes>>, outcome: Outcome) -> Response<Full<Bytes>> {
    resp.extensions_mut().insert(outcome);
    resp
}

/// What one decision is about, for [`ProxyState::record_egress`].
pub(crate) struct Seen<'a> {
    pub method: Option<&'a str>,
    pub host: &'a str,
    pub port: u16,
    pub path: Option<&'a str>,
    pub decision: EgressDecision,
    pub reason: Option<String>,
    pub addrs: Vec<IpAddr>,
    pub system: bool,
    pub traffic_id: Option<i64>,
}

impl ProxyState {
    pub(crate) fn record_egress(&self, conn: &Conn, seen: Seen<'_>) {
        let record = EgressRecord {
            at_ms: now_ms(),
            tag: conn.as_ref().map(|c| c.tag.clone()),
            method: seen.method.map(str::to_string),
            host: seen.host.to_string(),
            port: seen.port,
            path: seen.path.map(str::to_string),
            decision: seen.decision,
            reason: seen.reason,
            addrs: seen.addrs,
            system: seen.system,
            traffic_id: seen.traffic_id,
        };
        if let Some(extra) = &self.egress_extra {
            extra.record(record.clone());
        }
        self.egress_store.record(record);
    }
}

/// Persists every decision to the workspace store and announces the blocked ones.
#[derive(Debug)]
pub(crate) struct StoreSink {
    pub store: WorkspaceStore,
    pub bus: EventBus,
}

impl EgressSink for StoreSink {
    fn record(&self, r: EgressRecord) {
        let row = EgressLogRow {
            id: 0,
            at_ms: r.at_ms,
            job_id: r.tag.as_ref().map(|t| t.job_id.clone()),
            tool_call_id: r.tag.as_ref().and_then(|t| t.tool_call_id.clone()),
            method: r.method.clone(),
            host: r.host.clone(),
            port: r.port,
            path: r.path.clone(),
            decision: r.decision.as_str().to_string(),
            reason: r.reason.clone(),
            addrs: r.addrs.iter().map(ToString::to_string).collect(),
            system: r.system,
            traffic_id: r.traffic_id,
        };
        if let Err(err) = self.store.record_egress(&row) {
            self.bus.publish(
                Actor::System,
                EventKind::AssetUpdated,
                format!("The egress log could not be written: {err}"),
            );
        }
        if r.decision != EgressDecision::Allowed {
            self.bus.publish_with_payload(
                Actor::System,
                EventKind::AssetUpdated,
                format!(
                    "Egress {} to {}:{}: {}",
                    r.decision.as_str(),
                    r.host,
                    r.port,
                    r.reason.as_deref().unwrap_or("")
                ),
                json!({ "egress": r }),
            );
        }
    }
}

/// A job's socket. The tool's sandbox gets this file bound in; dropping the handle stops
/// accepting and removes the file.
#[derive(Debug)]
pub struct JobSocket {
    path: Option<PathBuf>,
    addr: Option<SocketAddr>,
    stop: Option<oneshot::Sender<()>>,
}

impl JobSocket {
    /// The socket file, for a Unix socket binding.
    #[must_use]
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// The loopback address, for a TCP binding.
    #[must_use]
    pub fn addr(&self) -> Option<SocketAddr> {
        self.addr
    }
}

impl Drop for JobSocket {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            // The accept loop may already be gone; nothing to stop then.
            stop.send(()).ok();
        }
        // The job no longer has the file bound in; a leftover file is only clutter.
        if let Some(path) = &self.path {
            std::fs::remove_file(path).ok();
        }
    }
}

impl RunningProxy {
    /// Listen on a new Unix socket in `dir` (created owner-only) for the job `tag`. Every
    /// connection on it is served like one on the proxy port, but is logged with the job and
    /// tool call, and its DNS answers are pinned for the life of the job. `system_hosts` are the
    /// hosts the job may reach on port 443 whatever the engagement scope says (its model API):
    /// a blind TLS tunnel, DNS-pinned against private addresses, logged as `system`.
    pub fn bind_job_socket(
        &self,
        tag: EgressTag,
        system_hosts: &[String],
        dir: &Path,
    ) -> std::io::Result<JobSocket> {
        std::fs::create_dir_all(dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
        }
        // Short and unique: unix socket paths are limited to about 100 bytes.
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let path = dir.join(format!("j{}-{n}.sock", std::process::id()));
        if path.exists() {
            std::fs::remove_file(&path)?;
        }
        let listener = UnixListener::bind(&path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
        }
        let conn = Arc::new(JobConn {
            tag,
            system_allow: system_policy(system_hosts),
            pins: JobPins::default(),
        });
        let state = Arc::clone(&self.state);
        let (stop, mut stopped) = oneshot::channel();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut stopped => break,
                    accepted = listener.accept() => {
                        let Ok((stream, _)) = accepted else { continue };
                        tokio::spawn(serve_listener_connection(
                            stream,
                            "job socket".to_string(),
                            Arc::clone(&state),
                            Some(Arc::clone(&conn)),
                        ));
                    }
                }
            }
        });
        Ok(JobSocket {
            path: Some(path),
            addr: None,
            stop: Some(stop),
        })
    }

    /// Like [`Self::bind_job_socket`] on an ephemeral loopback TCP port, for sandboxes that
    /// can reach one loopback port but not a Unix socket (macOS). The port belongs to this job.
    pub async fn bind_job_port(
        &self,
        tag: EgressTag,
        system_hosts: &[String],
    ) -> std::io::Result<JobSocket> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let conn = Arc::new(JobConn {
            tag,
            system_allow: system_policy(system_hosts),
            pins: JobPins::default(),
        });
        let state = Arc::clone(&self.state);
        let (stop, mut stopped) = oneshot::channel();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut stopped => break,
                    accepted = listener.accept() => {
                        let Ok((stream, peer)) = accepted else { continue };
                        tokio::spawn(serve_listener_connection(
                            stream,
                            peer.to_string(),
                            Arc::clone(&state),
                            Some(Arc::clone(&conn)),
                        ));
                    }
                }
            }
        });
        Ok(JobSocket {
            path: None,
            addr: Some(addr),
            stop: Some(stop),
        })
    }
}

/// A job's route to the proxy, as the sandbox needs it.
#[derive(Debug)]
pub struct JobEgress {
    /// Keep alive for the life of the job; dropping it closes the job's way out.
    pub socket: JobSocket,
    /// Set on Linux: the socket and relay helper the sandbox binds in.
    pub confinement: Option<EgressConfinement>,
    /// The proxy URL for the job's profile: its own loopback port where the sandbox allows
    /// one port (macOS), the proxy's address elsewhere (Linux replaces it with the relay's).
    pub proxy_url: String,
}

impl RunningProxy {
    /// Bind the route one tool job takes to the proxy: a Unix socket plus the relay helper
    /// (`relay_helper` is a binary that runs [`policy::egress_relay::run_helper_if_invoked`])
    /// on Linux, a loopback port of its own on macOS.
    pub async fn confine_job(
        &self,
        tag: EgressTag,
        system_hosts: &[String],
        socket_dir: &Path,
        relay_helper: &Path,
    ) -> std::io::Result<JobEgress> {
        if cfg!(target_os = "linux") {
            let socket = self.bind_job_socket(tag.clone(), system_hosts, socket_dir)?;
            let confinement = EgressConfinement {
                tag,
                host_socket: socket.path().map(Path::to_path_buf),
                relay_helper: Some(relay_helper.to_path_buf()),
            };
            Ok(JobEgress {
                socket,
                confinement: Some(confinement),
                proxy_url: format!("http://{}", self.addr),
            })
        } else {
            let socket = self.bind_job_port(tag, system_hosts).await?;
            let proxy_url = socket
                .addr()
                .map_or_else(String::new, |addr| format!("http://{addr}"));
            Ok(JobEgress {
                socket,
                confinement: None,
                proxy_url,
            })
        }
    }
}

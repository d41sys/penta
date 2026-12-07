//! Local Loopback OAST / Callback Catcher strictly bound to `127.0.0.1` for authorized
//! local lab blind-callback verification and live Honeytoken canary detection.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http_body_util::Full;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use penta_core::{Actor, EventBus, EventKind, OastCallbackRecord, WorkspaceStore};
use penta_protect::{HoneytokenRegistry, ProtectionAuditLog};
use serde_json::json;
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, oneshot};

/// Maximum OAST callback request body size buffered in memory (64 KiB).
pub const MAX_OAST_CALLBACK_BODY_BYTES: usize = 64 * 1024;
/// Maximum number of concurrent accepted OAST callback connections.
pub const MAX_CONCURRENT_OAST_CONNECTIONS: usize = 64;
const OAST_CONNECTION_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug)]
pub struct RunningOastCatcher {
    pub listen_addr: SocketAddr,
    pub hits_total: Arc<AtomicU64>,
    shutdown_tx: Option<oneshot::Sender<()>>,
}

impl RunningOastCatcher {
    pub fn shutdown(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }

    #[must_use]
    pub fn callback_url(&self, token: &str) -> String {
        format!("http://{}/cb/{token}", self.listen_addr)
    }
}

impl Drop for RunningOastCatcher {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Start a loopback-only HTTP callback catcher on `127.0.0.1:<port>` (pass `127.0.0.1:0` for ephemeral).
pub async fn start_loopback_oast_catcher(
    bind_addr: &str,
    store: WorkspaceStore,
    bus: EventBus,
) -> Result<RunningOastCatcher, String> {
    start_loopback_oast_catcher_with_honeytokens(bind_addr, store, bus, None, None).await
}

/// Start a loopback-only HTTP callback catcher wired to an optional [`HoneytokenRegistry`] and
/// [`ProtectionAuditLog`].
///
/// Any incoming callback matching a registered canary token (raw URL, `canary-<suffix>` path
/// component, URL-encoded, or Base64-encoded form in path, headers, or body) increments the
/// canary's `trigger_count`, tags the persisted `OastCallbackRecord.label`, emits
/// `EventKind::HoneytokenTriggered` onto `bus`, and appends a hash-chained audit entry.
pub async fn start_loopback_oast_catcher_with_honeytokens(
    bind_addr: &str,
    store: WorkspaceStore,
    bus: EventBus,
    honeytokens: Option<Arc<HoneytokenRegistry>>,
    audit: Option<Arc<ProtectionAuditLog>>,
) -> Result<RunningOastCatcher, String> {
    let parsed: SocketAddr = bind_addr
        .parse()
        .map_err(|e| format!("Invalid OAST bind address '{bind_addr}': {e}"))?;
    if !parsed.ip().is_loopback() {
        return Err("Loopback OAST catcher refuses non-loopback bind addresses".to_string());
    }
    let listener = TcpListener::bind(parsed)
        .await
        .map_err(|e| format!("Failed to bind OAST listener: {e}"))?;
    let actual_addr = listener
        .local_addr()
        .map_err(|e| format!("Failed to read OAST local addr: {e}"))?;
    let hits_total = Arc::new(AtomicU64::new(0));
    let hits_clone = Arc::clone(&hits_total);
    let conn_semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_OAST_CONNECTIONS));
    let (tx, mut rx) = oneshot::channel::<()>();

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut rx => break,
                accepted = listener.accept() => {
                    let Ok((stream, remote)) = accepted else { break };
                    let Ok(permit) = Arc::clone(&conn_semaphore).try_acquire_owned() else {
                        drop(stream);
                        continue;
                    };
                    let st = store.clone();
                    let ev_bus = bus.clone();
                    let hits = Arc::clone(&hits_clone);
                    let ht_reg = honeytokens.clone();
                    let audit_log = audit.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        let io = TokioIo::new(stream);
                        let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                            let st = st.clone();
                            let ev_bus = ev_bus.clone();
                            let hits = Arc::clone(&hits);
                            let ht_reg = ht_reg.clone();
                            let audit_log = audit_log.clone();
                            async move {
                                let method = req.method().to_string();
                                let path = req
                                    .uri()
                                    .path_and_query()
                                    .map_or_else(|| "/".to_string(), ToString::to_string);
                                let token = path
                                    .strip_prefix("/cb/")
                                    .and_then(|rest| rest.split(['/', '?']).next())
                                    .unwrap_or("root")
                                    .to_string();
                                let mut hdrs = serde_json::Map::new();
                                for (k, v) in req.headers() {
                                    if let Ok(vs) = v.to_str() {
                                        hdrs.insert(k.to_string(), json!(vs));
                                    }
                                }
                                let headers_json = serde_json::Value::Object(hdrs).to_string();
                                let (parts, body) = req.into_parts();
                                let body_bytes = match crate::read_incoming_body_bounded(
                                    &parts.headers,
                                    body,
                                    MAX_OAST_CALLBACK_BODY_BYTES,
                                )
                                .await
                                {
                                    Ok(bytes) => bytes,
                                    Err(crate::BoundedBodyError::TooLarge { limit }) => {
                                        return Ok::<_, hyper::Error>(
                                            Response::builder()
                                                .status(StatusCode::PAYLOAD_TOO_LARGE)
                                                .body(Full::new(Bytes::from(format!(
                                                    "OAST callback body exceeded maximum allowed size of {limit} bytes"
                                                ))))
                                                .unwrap_or_else(|_| {
                                                    Response::new(Full::new(Bytes::new()))
                                                }),
                                        );
                                    }
                                    Err(crate::BoundedBodyError::ReadFailed(_)) => {
                                        return Ok::<_, hyper::Error>(
                                            Response::builder()
                                                .status(StatusCode::BAD_REQUEST)
                                                .body(Full::new(Bytes::from_static(
                                                    b"failed to read OAST callback body",
                                                )))
                                                .unwrap_or_else(|_| {
                                                    Response::new(Full::new(Bytes::new()))
                                                }),
                                        );
                                    }
                                };
                                let body_text = String::from_utf8_lossy(&body_bytes);
                                let preview: String = body_text.chars().take(240).collect();

                                let callback_label = if let Some(ref reg) = ht_reg {
                                    let inspect_surface =
                                        format!("{path}\n{headers_json}\n{body_text}");
                                    let triggers = reg.inspect_text(
                                        &inspect_surface,
                                        "oast_callback",
                                        Some(&ev_bus),
                                        audit_log.as_deref(),
                                    );
                                    triggers
                                        .first()
                                        .map(|t| t.label.clone())
                                        .unwrap_or_default()
                                } else {
                                    String::new()
                                };

                                let ts = SystemTime::now()
                                    .duration_since(UNIX_EPOCH)
                                    .map(|d| i64::try_from(d.as_millis()).unwrap_or(0))
                                    .unwrap_or(0);
                                let _ = st.record_oast_callback(&OastCallbackRecord {
                                    id: 0,
                                    token: token.clone(),
                                    label: callback_label,
                                    method: method.clone(),
                                    path: path.clone(),
                                    headers_json,
                                    body_preview: preview,
                                    remote_addr: remote.to_string(),
                                    timestamp_ms: ts,
                                });
                                hits.fetch_add(1, Ordering::Relaxed);
                                ev_bus.publish(
                                    Actor::System,
                                    EventKind::TrafficExchangeCaptured,
                                    format!("Loopback OAST hit: {method} {path} (token={token})"),
                                );
                                Ok::<_, hyper::Error>(
                                    Response::builder()
                                        .status(StatusCode::OK)
                                        .body(Full::new(Bytes::from_static(b"ok")))
                                        .unwrap_or_else(|_| Response::new(Full::new(Bytes::new()))),
                                )
                            }
                        });
                        let _ = tokio::time::timeout(
                            OAST_CONNECTION_TIMEOUT,
                            http1::Builder::new().serve_connection(io, svc),
                        )
                        .await;
                    });
                }
            }
        }
    });

    Ok(RunningOastCatcher {
        listen_addr: actual_addr,
        hits_total,
        shutdown_tx: Some(tx),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use penta_protect::HoneytokenKind;

    #[tokio::test]
    async fn loopback_oast_records_callback_and_refuses_non_loopback()
    -> Result<(), Box<dyn std::error::Error>> {
        let store = WorkspaceStore::open_in_memory()?;
        let bus = EventBus::new();
        assert!(
            start_loopback_oast_catcher("0.0.0.0:9999", store.clone(), bus.clone())
                .await
                .is_err()
        );

        let mut catcher = start_loopback_oast_catcher("127.0.0.1:0", store.clone(), bus).await?;
        let url = catcher.callback_url("ssrf-check-7");
        let resp = reqwest::get(&url).await?;
        assert_eq!(resp.status().as_u16(), 200);

        let hits = store.list_oast_callbacks(10)?;
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].token, "ssrf-check-7");
        catcher.shutdown();
        Ok(())
    }

    #[tokio::test]
    async fn loopback_oast_triggers_honeytoken_event_and_audit_entry()
    -> Result<(), Box<dyn std::error::Error>> {
        let store = WorkspaceStore::open_in_memory()?;
        let bus = EventBus::new();
        let registry = Arc::new(HoneytokenRegistry::new());
        let audit = Arc::new(ProtectionAuditLog::new());

        let mut catcher = start_loopback_oast_catcher_with_honeytokens(
            "127.0.0.1:0",
            store.clone(),
            bus.clone(),
            Some(Arc::clone(&registry)),
            Some(Arc::clone(&audit)),
        )
        .await?;

        let base_url = format!("http://{}", catcher.listen_addr);
        let canary = registry.mint_shared(
            "staging-env-oast-canary",
            HoneytokenKind::OastCallbackUrl,
            ".env.staging",
            Some(&base_url),
        );

        let resp = reqwest::get(&canary.decoy_value).await?;
        assert_eq!(resp.status().as_u16(), 200);

        let listed = registry.list();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].trigger_count, 1);

        let callbacks = store.list_oast_callbacks(10)?;
        assert_eq!(callbacks.len(), 1);
        assert_eq!(callbacks[0].label, "staging-env-oast-canary");

        let events = bus.snapshot();
        assert!(
            events
                .iter()
                .any(|e| e.kind == EventKind::HoneytokenTriggered)
        );
        assert_eq!(audit.snapshot().len(), 1);
        assert!(audit.verify_chain());

        catcher.shutdown();
        Ok(())
    }
}

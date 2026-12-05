//! Local Loopback OAST / Callback Catcher strictly bound to `127.0.0.1` for authorized
//! local lab blind-callback verification.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use penta_core::{Actor, EventBus, EventKind, OastCallbackRecord, WorkspaceStore};
use serde_json::json;
use tokio::net::TcpListener;
use tokio::sync::oneshot;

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
    let (tx, mut rx) = oneshot::channel::<()>();

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut rx => break,
                accepted = listener.accept() => {
                    let Ok((stream, remote)) = accepted else { break };
                    let st = store.clone();
                    let ev_bus = bus.clone();
                    let hits = Arc::clone(&hits_clone);
                    tokio::spawn(async move {
                        let io = TokioIo::new(stream);
                        let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                            let st = st.clone();
                            let ev_bus = ev_bus.clone();
                            let hits = Arc::clone(&hits);
                            async move {
                                let method = req.method().to_string();
                                let path = req.uri().path_and_query().map_or_else(|| "/".to_string(), ToString::to_string);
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
                                let body_bytes = req
                                    .into_body()
                                    .collect()
                                    .await
                                    .map(|c| c.to_bytes())
                                    .unwrap_or_default();
                                let preview: String = String::from_utf8_lossy(&body_bytes)
                                    .chars()
                                    .take(240)
                                    .collect();
                                let ts = SystemTime::now()
                                    .duration_since(UNIX_EPOCH)
                                    .map(|d| i64::try_from(d.as_millis()).unwrap_or(0))
                                    .unwrap_or(0);
                                let _ = st.record_oast_callback(&OastCallbackRecord {
                                    id: 0,
                                    token: token.clone(),
                                    label: String::new(),
                                    method: method.clone(),
                                    path: path.clone(),
                                    headers_json: serde_json::Value::Object(hdrs).to_string(),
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
                        let _ = http1::Builder::new().serve_connection(io, svc).await;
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
}

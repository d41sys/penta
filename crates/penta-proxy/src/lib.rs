//! Built-in local MITM HTTP/HTTPS recording proxy enforcing `penta-policy` and storing
//! evidence receipts into `penta-core` SQLite + BLAKE3 blobs.

pub mod ca;

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode, Uri};
use hyper_util::rt::TokioIo;
use penta_core::{Actor, BlobStore, EventBus, EventKind, TrafficRecord, WorkspaceStore};
use penta_policy::{ActionRisk, PinnedResolver, PolicyDecision, ScopePolicy};
use serde_json::json;
use thiserror::Error;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio_rustls::TlsAcceptor;

pub use ca::{CaError, WorkspaceCa};

#[derive(Debug, Error)]
pub enum ProxyError {
    #[error("proxy I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("CA error: {0}")]
    Ca(#[from] CaError),
    #[error("DNS/policy error: {0}")]
    Policy(String),
}

/// Configuration for the per-workspace local MITM recording proxy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyConfig {
    pub listen_addr: String,
    pub record_bodies: bool,
    pub max_body_bytes: usize,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            listen_addr: "127.0.0.1:8788".to_string(),
            record_bodies: true,
            max_body_bytes: 8 * 1024 * 1024,
        }
    }
}

/// Enforce workspace scope before forwarding an outbound proxied request.
#[must_use]
pub fn check_proxy_target(policy: &ScopePolicy, host: &str, method: &str) -> PolicyDecision {
    let risk = match method.to_ascii_uppercase().as_str() {
        "GET" | "HEAD" | "OPTIONS" => ActionRisk::Passive,
        _ => ActionRisk::Active,
    };
    policy.evaluate_host(host, risk)
}

#[derive(Debug)]
struct ProxyState {
    config: ProxyConfig,
    policy: ScopePolicy,
    resolver: PinnedResolver,
    store: WorkspaceStore,
    blobs: BlobStore,
    bus: EventBus,
    ca: WorkspaceCa,
}

/// Running local proxy server handle with graceful shutdown.
#[derive(Debug)]
pub struct RunningProxy {
    pub addr: SocketAddr,
    pub ca_pem: String,
    shutdown_tx: Option<oneshot::Sender<()>>,
}

impl RunningProxy {
    pub fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

/// Start the local scoped MITM recording proxy on `config.listen_addr`.
pub async fn start_proxy(
    config: ProxyConfig,
    policy: ScopePolicy,
    store: WorkspaceStore,
    blobs: BlobStore,
    bus: EventBus,
    workspace_name: &str,
) -> Result<RunningProxy, ProxyError> {
    let listener = TcpListener::bind(&config.listen_addr).await?;
    let addr = listener.local_addr()?;
    let ca = WorkspaceCa::generate(workspace_name)?;
    let ca_pem = ca.ca_cert_pem().to_string();
    let resolver = PinnedResolver::from_system().map_err(|e| ProxyError::Policy(e.to_string()))?;

    let state = Arc::new(ProxyState {
        config,
        policy,
        resolver,
        store,
        blobs,
        bus,
        ca,
    });

    let (shutdown_tx, mut shutdown_rx) = oneshot::channel();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut shutdown_rx => break,
                accepted = listener.accept() => {
                    let Ok((stream, _peer)) = accepted else { continue; };
                    let state = Arc::clone(&state);
                    tokio::spawn(async move {
                        let io = TokioIo::new(stream);
                        let svc = service_fn(move |req| {
                            let state = Arc::clone(&state);
                            async move { handle_proxy_request(req, state, None).await }
                        });
                        let _ = http1::Builder::new()
                            .preserve_header_case(true)
                            .serve_connection(io, svc)
                            .with_upgrades()
                            .await;
                    });
                }
            }
        }
    });

    Ok(RunningProxy {
        addr,
        ca_pem,
        shutdown_tx: Some(shutdown_tx),
    })
}

async fn handle_proxy_request(
    req: Request<Incoming>,
    state: Arc<ProxyState>,
    mitm_host: Option<(String, u16)>,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    if req.method() == Method::CONNECT {
        return Ok(handle_connect(req, state).await);
    }
    Ok(forward_http_request(req, state, mitm_host).await)
}

async fn forward_http_request(
    req: Request<Incoming>,
    state: Arc<ProxyState>,
    mitm_host: Option<(String, u16)>,
) -> Response<Full<Bytes>> {
    let method_str = req.method().as_str().to_string();
    let (host, port, path_and_query) =
        match extract_target(req.uri(), req.headers(), mitm_host.as_ref()) {
            Ok(target) => target,
            Err(msg) => {
                return error_response(StatusCode::BAD_REQUEST, &msg);
            }
        };

    let host_port = format!("{host}:{port}");
    let decision = check_proxy_target(&state.policy, &host_port, &method_str);
    if let PolicyDecision::Deny { reason } = decision {
        return denied_response(&reason);
    }

    let risk = match method_str.as_str() {
        "GET" | "HEAD" | "OPTIONS" => ActionRisk::Passive,
        _ => ActionRisk::Active,
    };
    let pinned_addrs = match state
        .resolver
        .resolve_and_pin(&state.policy, &host, port, risk)
        .await
    {
        Ok(addrs) => addrs,
        Err(err) => return denied_response(&err.to_string()),
    };

    let req_headers_map = headers_to_map(req.headers());
    let (parts, body) = req.into_parts();
    let req_bytes = match body.collect().await {
        Ok(collected) => collected.to_bytes(),
        Err(_) => Bytes::new(),
    };

    let Some(&target_addr) = pinned_addrs.first() else {
        return error_response(StatusCode::BAD_GATEWAY, "no pinned target address");
    };

    let stream = match TcpStream::connect(target_addr).await {
        Ok(s) => s,
        Err(err) => {
            return error_response(
                StatusCode::BAD_GATEWAY,
                &format!("upstream connect failed: {err}"),
            );
        }
    };

    let io = TokioIo::new(stream);
    let (mut sender, conn) = match hyper::client::conn::http1::handshake(io).await {
        Ok(pair) => pair,
        Err(err) => {
            return error_response(
                StatusCode::BAD_GATEWAY,
                &format!("upstream HTTP handshake failed: {err}"),
            );
        }
    };
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let mut upstream_builder = Request::builder().method(parts.method).uri(&path_and_query);
    for (name, value) in &parts.headers {
        if !name.as_str().eq_ignore_ascii_case("proxy-connection") {
            upstream_builder = upstream_builder.header(name, value);
        }
    }
    if !parts.headers.contains_key(hyper::header::HOST) {
        upstream_builder = upstream_builder.header(hyper::header::HOST, &host_port);
    }

    let Ok(upstream_req) = upstream_builder.body(Full::new(req_bytes.clone())) else {
        return error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "failed to build upstream request",
        );
    };

    let upstream_resp = match sender.send_request(upstream_req).await {
        Ok(resp) => resp,
        Err(err) => {
            return error_response(
                StatusCode::BAD_GATEWAY,
                &format!("upstream request failed: {err}"),
            );
        }
    };

    let status = upstream_resp.status();
    let resp_headers_map = headers_to_map(upstream_resp.headers());
    let (resp_parts, resp_body) = upstream_resp.into_parts();
    let resp_bytes = match resp_body.collect().await {
        Ok(collected) => collected.to_bytes(),
        Err(_) => Bytes::new(),
    };

    // Persist evidence receipt (metadata -> SQLite, raw bodies -> BLAKE3 blobs)
    let req_hash = maybe_store_blob(&state, &req_bytes);
    let resp_hash = maybe_store_blob(&state, &resp_bytes);
    let ts_ms = now_ms();
    let record = TrafficRecord {
        id: 0,
        timestamp_ms: ts_ms,
        method: method_str.clone(),
        host: host_port.clone(),
        path: path_and_query.clone(),
        status_code: status.as_u16(),
        request_blob_hash: req_hash,
        response_blob_hash: resp_hash,
        request_headers_json: serde_json::to_string(&req_headers_map)
            .unwrap_or_else(|_| "{}".to_string()),
        response_headers_json: serde_json::to_string(&resp_headers_map)
            .unwrap_or_else(|_| "{}".to_string()),
    };
    if let Ok(traffic_id) = state.store.record_traffic(&record) {
        state.bus.publish_with_payload(
            Actor::System,
            EventKind::TrafficExchangeCaptured,
            format!(
                "{} {}{} -> {}",
                method_str,
                host_port,
                path_and_query,
                status.as_u16()
            ),
            json!({
                "traffic_id": traffic_id,
                "method": method_str,
                "host": host_port,
                "path": path_and_query,
                "status": status.as_u16(),
            }),
        );
    }

    let mut client_resp = Response::builder().status(status);
    for (name, value) in &resp_parts.headers {
        if !name.as_str().eq_ignore_ascii_case("transfer-encoding") {
            client_resp = client_resp.header(name, value);
        }
    }
    client_resp.body(Full::new(resp_bytes)).unwrap_or_else(|_| {
        error_response(StatusCode::INTERNAL_SERVER_ERROR, "response build failed")
    })
}

async fn handle_connect(req: Request<Incoming>, state: Arc<ProxyState>) -> Response<Full<Bytes>> {
    let Some(authority) = req.uri().authority() else {
        return error_response(StatusCode::BAD_REQUEST, "CONNECT missing authority");
    };
    let host = authority.host().to_string();
    let port = authority.port_u16().unwrap_or(443);
    let host_port = format!("{host}:{port}");

    if let PolicyDecision::Deny { reason } =
        state.policy.evaluate_host(&host_port, ActionRisk::Active)
    {
        return denied_response(&reason);
    }

    let server_cfg = match state.ca.server_config_for_host(&host) {
        Ok(cfg) => cfg,
        Err(err) => {
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("MITM cert error: {err}"),
            );
        }
    };

    tokio::spawn(async move {
        if let Ok(upgraded) = hyper::upgrade::on(req).await {
            let acceptor = TlsAcceptor::from(server_cfg);
            if let Ok(tls_stream) = acceptor.accept(TokioIo::new(upgraded)).await {
                let io = TokioIo::new(tls_stream);
                let target_hint = Some((host, port));
                let svc = service_fn(move |inner_req| {
                    let state = Arc::clone(&state);
                    let hint = target_hint.clone();
                    async move {
                        Ok::<_, hyper::Error>(forward_http_request(inner_req, state, hint).await)
                    }
                });
                let _ = http1::Builder::new().serve_connection(io, svc).await;
            }
        }
    });

    Response::builder()
        .status(StatusCode::OK)
        .body(Full::new(Bytes::new()))
        .unwrap_or_else(|_| {
            error_response(StatusCode::INTERNAL_SERVER_ERROR, "connect response failed")
        })
}

fn extract_target(
    uri: &Uri,
    headers: &hyper::HeaderMap,
    mitm_host: Option<&(String, u16)>,
) -> Result<(String, u16, String), String> {
    if let Some((host, port)) = mitm_host {
        let pq = uri
            .path_and_query()
            .map_or_else(|| "/".to_string(), |p| p.as_str().to_string());
        return Ok((host.clone(), *port, pq));
    }

    if let Some(auth) = uri.authority() {
        let host = auth.host().to_string();
        let default_port = if uri.scheme_str() == Some("https") {
            443
        } else {
            80
        };
        let port = auth.port_u16().unwrap_or(default_port);
        let pq = uri
            .path_and_query()
            .map_or_else(|| "/".to_string(), |p| p.as_str().to_string());
        return Ok((host, port, pq));
    }

    if let Some(host_hdr) = headers
        .get(hyper::header::HOST)
        .and_then(|v| v.to_str().ok())
    {
        let (host, port) = if let Some((h, p)) = host_hdr.rsplit_once(':') {
            (h.to_string(), p.parse::<u16>().unwrap_or(80))
        } else {
            (host_hdr.to_string(), 80)
        };
        let pq = uri
            .path_and_query()
            .map_or_else(|| "/".to_string(), |p| p.as_str().to_string());
        return Ok((host, port, pq));
    }

    Err("proxy request missing target host".to_string())
}

fn maybe_store_blob(state: &ProxyState, data: &Bytes) -> Option<String> {
    if !state.config.record_bodies || data.is_empty() || data.len() > state.config.max_body_bytes {
        return None;
    }
    state.blobs.put(data).ok()
}

fn headers_to_map(headers: &hyper::HeaderMap) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for (k, v) in headers {
        if let Ok(val) = v.to_str() {
            map.insert(k.as_str().to_string(), val.to_string());
        }
    }
    map
}

fn denied_response(reason: &str) -> Response<Full<Bytes>> {
    Response::builder()
        .status(StatusCode::FORBIDDEN)
        .header("X-Penta-Policy", "denied")
        .body(Full::new(Bytes::from(format!(
            "Penta Policy Denied: {reason}"
        ))))
        .unwrap_or_else(|_| Response::new(Full::new(Bytes::from_static(b"Forbidden"))))
}

fn error_response(status: StatusCode, msg: &str) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .body(Full::new(Bytes::from(msg.to_string())))
        .unwrap_or_else(|_| Response::new(Full::new(Bytes::from_static(b"Error"))))
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(0))
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn proxy_blocks_out_of_scope_hosts() {
        let policy = ScopePolicy::new(vec!["127.0.0.1".to_string()], vec![], true);
        assert_eq!(
            check_proxy_target(&policy, "127.0.0.1", "GET"),
            PolicyDecision::Allow
        );
        assert!(matches!(
            check_proxy_target(&policy, "evil.example.com", "GET"),
            PolicyDecision::Deny { .. }
        ));
    }

    #[test]
    fn workspace_ca_mints_host_leaf_cert() -> Result<(), Box<dyn std::error::Error>> {
        let ca = WorkspaceCa::generate("lab-test")?;
        assert!(ca.ca_cert_pem().contains("BEGIN CERTIFICATE"));
        let cfg1 = ca.server_config_for_host("api.lab.local")?;
        let cfg2 = ca.server_config_for_host("api.lab.local")?;
        assert!(Arc::ptr_eq(&cfg1, &cfg2));
        Ok(())
    }

    #[tokio::test]
    async fn proxy_records_in_scope_http_and_blocks_out_of_scope()
    -> Result<(), Box<dyn std::error::Error>> {
        // Start tiny loopback upstream HTTP server
        let upstream = TcpListener::bind("127.0.0.1:0").await?;
        let upstream_addr = upstream.local_addr()?;
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = upstream.accept().await {
                let mut buf = [0_u8; 1024];
                let _ = sock.read(&mut buf).await;
                let _ = sock
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\npenta-ok!")
                    .await;
            }
        });

        let dir = std::env::temp_dir().join(format!("penta-proxy-test-{}", now_ms()));
        let blobs = BlobStore::open(dir.join("blobs"))?;
        let store = WorkspaceStore::open_in_memory()?;
        let bus = EventBus::new();
        let policy = ScopePolicy::new(vec![upstream_addr.to_string()], vec![], true);

        let running = start_proxy(
            ProxyConfig {
                listen_addr: "127.0.0.1:0".to_string(),
                record_bodies: true,
                max_body_bytes: 1024 * 1024,
            },
            policy,
            store.clone(),
            blobs.clone(),
            bus.clone(),
            "proxy-test",
        )
        .await?;

        // 1. In-scope proxied HTTP request succeeds and records receipt
        let mut client = TcpStream::connect(running.addr).await?;
        let raw_req = format!(
            "GET http://{}/hello HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
            upstream_addr, upstream_addr
        );
        client.write_all(raw_req.as_bytes()).await?;
        let mut resp_buf = Vec::new();
        client.read_to_end(&mut resp_buf).await?;
        let resp_text = String::from_utf8_lossy(&resp_buf);
        assert!(resp_text.contains("200 OK"));
        assert!(resp_text.contains("penta-ok!"));

        let recorded = store.list_traffic(10)?;
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].path, "/hello");
        assert_eq!(recorded[0].status_code, 200);
        if let Some(hash) = &recorded[0].response_blob_hash {
            assert_eq!(blobs.get(hash)?, b"penta-ok!");
        }

        // 2. Out-of-scope request is rejected with 403
        let mut blocked_client = TcpStream::connect(running.addr).await?;
        blocked_client
            .write_all(b"GET http://evil.example.com/ HTTP/1.1\r\nHost: evil.example.com\r\nConnection: close\r\n\r\n")
            .await?;
        let mut blocked_buf = Vec::new();
        blocked_client.read_to_end(&mut blocked_buf).await?;
        let blocked_text = String::from_utf8_lossy(&blocked_buf);
        assert!(blocked_text.contains("403 Forbidden"));

        running.shutdown();
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}

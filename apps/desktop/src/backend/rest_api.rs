//! Opt-in loopback REST API for scripts and CI jobs: history, scope, scans, and issues as JSON.
//!
//! Off by default. It listens on loopback only (`127.0.0.1`, ports `1024..=65535`), and every
//! request must carry the workspace API key in the `X-Penta-Api-Key` header. Only a SHA-256
//! digest of the key is stored in the `"rest_api_config"` KV entry; the plaintext key is returned
//! once when generated or rotated.

use std::future::Future;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, LazyLock, Mutex, RwLock};
use std::time::Duration;

use domain::store::{TrafficPage, TrafficQueryFilter, TrafficSort};
use domain::{FindingRecord, WorkspaceStore};
use policy::generate_run_nonce;
use proxy::payloads::{PayloadHash, hash_hex};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;

use crate::host::{Host, now_ms};

/// Request header that carries the API key.
pub const API_KEY_HEADER: &str = "X-Penta-Api-Key";
const CONFIG_KV: &str = "rest_api_config";
const DEFAULT_PORT: u16 = 8790;
const MIN_PORT: u16 = 1024;
const MAX_HEAD_BYTES: usize = 16 * 1024;
const MAX_BODY_BYTES: usize = 1024 * 1024;
const MAX_PAGE: usize = 500;
const DEFAULT_PAGE: usize = 50;
const MAX_CONNECTIONS: usize = 16;
const READ_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredConfig {
    enabled: bool,
    #[serde(default = "default_port")]
    port: u16,
    #[serde(default)]
    key_sha256: Option<String>,
}

const fn default_port() -> u16 {
    DEFAULT_PORT
}

impl Default for StoredConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            port: DEFAULT_PORT,
            key_sha256: None,
        }
    }
}

fn load_config(store: &WorkspaceStore) -> StoredConfig {
    store
        .get_kv(CONFIG_KV)
        .ok()
        .flatten()
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default()
}

fn save_config(store: &WorkspaceStore, config: &StoredConfig) -> Result<(), String> {
    let raw = serde_json::to_string(config).map_err(|e| e.to_string())?;
    store
        .set_kv(CONFIG_KV, &raw, now_ms())
        .map_err(|e| e.to_string())
}

fn key_digest(key: &str) -> String {
    hash_hex(PayloadHash::Sha256, key.as_bytes())
}

fn new_api_key() -> String {
    format!("penta_{}{}", generate_run_nonce(), generate_run_nonce())
}

/// Compare two digests in constant time (no early return on first mismatching byte).
fn digests_match(a: &str, b: &str) -> bool {
    a.len() == b.len()
        && a.bytes()
            .zip(b.bytes())
            .fold(0_u8, |acc, (x, y)| acc | (x ^ y))
            == 0
}

/// Scope as the REST API reads and writes it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ScopeDoc {
    pub allow: Vec<String>,
    pub deny: Vec<String>,
    #[serde(default)]
    pub allow_loopback_lab: bool,
}

/// Body of `PUT /v1/scope`: omitted fields keep their current values.
#[derive(Debug, Deserialize)]
struct ScopeUpdate {
    allow: Option<Vec<String>>,
    deny: Option<Vec<String>>,
    allow_loopback_lab: Option<bool>,
}

/// Workspace backend surface consumed by the HTTP router.
pub(crate) trait RestBackend: Send + Sync + 'static {
    fn store(&self) -> &WorkspaceStore;
    fn scope(&self) -> impl Future<Output = ScopeDoc> + Send;
    fn set_scope(&self, scope: ScopeDoc) -> impl Future<Output = Result<(), String>> + Send;
    fn start_scan(&self, spec: Value) -> Result<u64, String>;
    fn scans(&self) -> Value;
    fn scan(&self, id: u64) -> Option<Value>;
}

struct HostBackend {
    host: Arc<Host>,
}

impl RestBackend for HostBackend {
    fn store(&self) -> &WorkspaceStore {
        &self.host.store
    }

    async fn scope(&self) -> ScopeDoc {
        let scope = self.host.scope.lock().await;
        ScopeDoc {
            allow: scope.allow_hosts().to_vec(),
            deny: scope.deny_hosts().to_vec(),
            allow_loopback_lab: scope.allow_loopback_lab(),
        }
    }

    async fn set_scope(&self, scope: ScopeDoc) -> Result<(), String> {
        self.host
            .update_scope(scope.allow, scope.deny, scope.allow_loopback_lab)
            .await
    }

    fn start_scan(&self, spec: Value) -> Result<u64, String> {
        let spec = serde_json::from_value(spec).map_err(|e| format!("Invalid scan spec: {e}"))?;
        self.host.start_scan_task(spec, None)
    }

    fn scans(&self) -> Value {
        serde_json::to_value(self.host.list_scan_tasks()).unwrap_or(Value::Null)
    }

    fn scan(&self, id: u64) -> Option<Value> {
        self.host
            .get_scan_task(id)
            .and_then(|detail| serde_json::to_value(detail).ok())
    }
}

/// Bind the API listener, refusing any address that is not loopback.
pub(crate) async fn bind_loopback(addr: SocketAddr) -> Result<TcpListener, String> {
    if !addr.ip().is_loopback() {
        return Err(format!(
            "The REST API only listens on loopback; {} is not a loopback address.",
            addr.ip()
        ));
    }
    TcpListener::bind(addr)
        .await
        .map_err(|e| format!("Could not listen on {addr}: {e}"))
}

/// Accept loopback connections until aborted. `key_digest` is checked per request so a rotated
/// API key takes effect immediately without restarting the listener.
pub(crate) async fn serve<B: RestBackend>(
    listener: TcpListener,
    backend: Arc<B>,
    key_digest: Arc<RwLock<String>>,
) {
    let permits = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(_) => {
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        if !peer.ip().is_loopback() {
            continue;
        }
        let Ok(permit) = Arc::clone(&permits).acquire_owned().await else {
            return;
        };
        let backend = Arc::clone(&backend);
        let key_digest = Arc::clone(&key_digest);
        tokio::spawn(async move {
            handle_connection(stream, backend.as_ref(), &key_digest).await;
            drop(permit);
        });
    }
}

struct Request {
    method: String,
    path: String,
    query: Vec<(String, String)>,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Request {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    fn query(&self, name: &str) -> Option<&str> {
        self.query
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }
}

struct Response {
    status: u16,
    body: Value,
}

impl Response {
    fn ok(body: Value) -> Self {
        Self { status: 200, body }
    }

    fn error(status: u16, message: impl Into<String>) -> Self {
        Self {
            status,
            body: json!({ "error": message.into() }),
        }
    }
}

async fn handle_connection<B: RestBackend>(
    mut stream: TcpStream,
    backend: &B,
    key_digest: &RwLock<String>,
) {
    let response = match tokio::time::timeout(READ_TIMEOUT, read_request(&mut stream)).await {
        Ok(Ok(request)) => route(&request, backend, key_digest).await,
        Ok(Err(response)) => response,
        Err(_) => Response::error(408, "Request timed out."),
    };
    let body = response.body.to_string();
    let head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        response.status,
        reason(response.status),
        body.len()
    );
    let _ = stream.write_all(head.as_bytes()).await;
    let _ = stream.write_all(body.as_bytes()).await;
    let _ = stream.shutdown().await;
}

const fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        413 => "Payload Too Large",
        _ => "Internal Server Error",
    }
}

async fn read_request(stream: &mut TcpStream) -> Result<Request, Response> {
    let mut buf = Vec::with_capacity(1024);
    let head_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if buf.len() > MAX_HEAD_BYTES {
            return Err(Response::error(413, "Request headers are too large."));
        }
        let mut chunk = [0_u8; 4096];
        let n = stream
            .read(&mut chunk)
            .await
            .map_err(|e| Response::error(400, e.to_string()))?;
        if n == 0 {
            return Err(Response::error(400, "Incomplete request."));
        }
        buf.extend_from_slice(&chunk[..n]);
    };
    let head = std::str::from_utf8(&buf[..head_end])
        .map_err(|_| Response::error(400, "Request headers are not UTF-8."))?;
    let mut lines = head.split("\r\n");
    let mut request_line = lines.next().unwrap_or_default().split(' ');
    let method = request_line.next().unwrap_or_default().to_ascii_uppercase();
    let target = request_line.next().unwrap_or_default();
    if method.is_empty() || !target.starts_with('/') {
        return Err(Response::error(400, "Malformed request line."));
    }
    let headers: Vec<(String, String)> = lines
        .filter_map(|line| line.split_once(':'))
        .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        .collect();
    let length = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        .map(|(_, v)| v.parse::<usize>())
        .transpose()
        .map_err(|_| Response::error(400, "Invalid Content-Length."))?
        .unwrap_or(0);
    if length > MAX_BODY_BYTES {
        return Err(Response::error(413, "Request body is too large."));
    }
    let mut body = buf[head_end + 4..].to_vec();
    while body.len() < length {
        let mut chunk = vec![0_u8; (length - body.len()).min(64 * 1024)];
        let n = stream
            .read(&mut chunk)
            .await
            .map_err(|e| Response::error(400, e.to_string()))?;
        if n == 0 {
            return Err(Response::error(400, "Incomplete request body."));
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(length);
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    Ok(Request {
        method,
        path: path.trim_end_matches('/').to_string(),
        query: parse_query(query),
        headers,
        body,
    })
}

fn parse_query(query: &str) -> Vec<(String, String)> {
    query
        .split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            (percent_decode(k), percent_decode(v))
        })
        .collect()
}

fn percent_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => out.push(b' '),
            b'%' => {
                let hex = text
                    .get(i + 1..i + 3)
                    .and_then(|h| u8::from_str_radix(h, 16).ok());
                if let Some(byte) = hex {
                    out.push(byte);
                    i += 3;
                    continue;
                }
                out.push(b'%');
            }
            b => out.push(b),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn authorized(request: &Request, expected_digest: &RwLock<String>) -> bool {
    let expected = expected_digest
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    !expected.is_empty()
        && request
            .header(API_KEY_HEADER)
            .is_some_and(|key| digests_match(&key_digest(key), &expected))
}

async fn route<B: RestBackend>(
    request: &Request,
    backend: &B,
    key_digest: &RwLock<String>,
) -> Response {
    if !authorized(request, key_digest) {
        return Response::error(401, format!("Missing or wrong {API_KEY_HEADER} header."));
    }
    let method = request.method.as_str();
    let segments: Vec<&str> = request.path.split('/').filter(|s| !s.is_empty()).collect();
    match (method, segments.as_slice()) {
        ("GET", ["v1", "history"]) => history(request, backend.store()).await,
        ("GET", ["v1", "issues"]) => issues(backend.store()).await,
        ("GET", ["v1", "scope"]) => Response::ok(json!(backend.scope().await)),
        ("PUT", ["v1", "scope"]) => match serde_json::from_slice::<ScopeUpdate>(&request.body) {
            Ok(update) => {
                let current = backend.scope().await;
                let scope = ScopeDoc {
                    allow: update.allow.unwrap_or(current.allow),
                    deny: update.deny.unwrap_or(current.deny),
                    allow_loopback_lab: update
                        .allow_loopback_lab
                        .unwrap_or(current.allow_loopback_lab),
                };
                match backend.set_scope(scope).await {
                    Ok(()) => Response::ok(json!(backend.scope().await)),
                    Err(err) => Response::error(400, err),
                }
            }
            Err(err) => Response::error(400, format!("Invalid scope document: {err}")),
        },
        ("GET", ["v1", "scans"]) => Response::ok(backend.scans()),
        ("POST", ["v1", "scans"]) => match serde_json::from_slice::<Value>(&request.body) {
            Ok(spec) => match backend.start_scan(spec) {
                Ok(id) => Response {
                    status: 201,
                    body: json!({ "id": id }),
                },
                Err(err) => Response::error(400, err),
            },
            Err(err) => Response::error(400, format!("Invalid JSON: {err}")),
        },
        ("GET", ["v1", "scans", id]) => {
            match id.parse::<u64>().ok().and_then(|id| backend.scan(id)) {
                Some(detail) => Response::ok(detail),
                None => Response::error(404, format!("No scan with id {id}.")),
            }
        }
        (_, ["v1", "history" | "issues" | "scope" | "scans"] | ["v1", "scans", _]) => {
            Response::error(
                405,
                format!("{method} is not supported on {}.", request.path),
            )
        }
        _ => Response::error(404, format!("No endpoint at {}.", request.path)),
    }
}

async fn history(request: &Request, store: &WorkspaceStore) -> Response {
    let offset = request
        .query("offset")
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0);
    let limit = request
        .query("limit")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(DEFAULT_PAGE)
        .clamp(1, MAX_PAGE);
    let filter = TrafficQueryFilter {
        hosts: request
            .query("host")
            .filter(|h| !h.is_empty())
            .map(|h| vec![h.to_string()]),
        ..TrafficQueryFilter::default()
    };
    let store = store.clone();
    let result = tokio::task::spawn_blocking(move || {
        store.query_traffic(
            &filter,
            TrafficSort::default(),
            TrafficPage { offset, limit },
        )
    })
    .await;
    match result {
        Ok(Ok(page)) => Response::ok(json!({
            "total": page.total,
            "offset": offset,
            "limit": limit,
            "items": page.rows.iter().map(|row| json!({
                "id": row.record.id,
                "timestamp_ms": row.record.timestamp_ms,
                "method": row.record.method,
                "scheme": row.record.scheme,
                "host": row.record.host,
                "path": row.record.path,
                "status_code": row.record.status_code,
                "tool": row.record.tool,
                "response_length": row.response_length,
                "mime_type": row.mime_type,
                "duration_ms": row.duration_ms,
            })).collect::<Vec<_>>(),
        })),
        Ok(Err(err)) => Response::error(400, err.to_string()),
        Err(err) => Response::error(500, err.to_string()),
    }
}

async fn issues(store: &WorkspaceStore) -> Response {
    let store = store.clone();
    match tokio::task::spawn_blocking(move || store.list_findings()).await {
        Ok(Ok(findings)) => Response::ok(json!(
            findings
                .into_iter()
                .map(|f: FindingRecord| json!({
                    "id": f.id,
                    "title": f.title,
                    "severity": f.severity,
                    "vuln_class": f.vuln_class,
                    "status": f.status,
                    "traffic_id": f.traffic_id,
                    "summary": f.summary,
                    "created_at_ms": f.created_at_ms,
                }))
                .collect::<Vec<_>>()
        )),
        Ok(Err(err)) => Response::error(500, err.to_string()),
        Err(err) => Response::error(500, err.to_string()),
    }
}

struct RunningApi {
    addr: SocketAddr,
    task: tokio::task::JoinHandle<()>,
    key_digest: Arc<RwLock<String>>,
}

static RUNNING: LazyLock<Mutex<Option<RunningApi>>> = LazyLock::new(|| Mutex::new(None));

fn running() -> std::sync::MutexGuard<'static, Option<RunningApi>> {
    RUNNING
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Live status of the loopback REST API server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RestApiStatus {
    pub enabled: bool,
    pub running: bool,
    pub port: u16,
    pub address: Option<String>,
    pub has_key: bool,
    pub header: &'static str,
}

/// Result of enabling/reconfiguring the REST API or rotating its key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RestApiUpdate {
    pub status: RestApiStatus,
    /// Returned once when a key is newly generated or rotated; never stored in plaintext.
    pub api_key: Option<String>,
}

fn status_of(config: &StoredConfig) -> RestApiStatus {
    let addr = running().as_ref().map(|r| r.addr);
    RestApiStatus {
        enabled: config.enabled,
        running: addr.is_some(),
        port: config.port,
        address: addr.map(|a| format!("http://{a}")),
        has_key: config.key_sha256.is_some(),
        header: API_KEY_HEADER,
    }
}

fn stop_server() {
    if let Some(api) = running().take() {
        api.task.abort();
    }
}

async fn start_server(host: &Arc<Host>, config: &StoredConfig) -> Result<(), String> {
    stop_server();
    let digest = config
        .key_sha256
        .clone()
        .ok_or("Generate an API key before starting the REST API.")?;
    let listener = bind_loopback(SocketAddr::from((Ipv4Addr::LOCALHOST, config.port))).await?;
    let addr = listener.local_addr().map_err(|e| e.to_string())?;
    let key_digest = Arc::new(RwLock::new(digest));
    let backend = Arc::new(HostBackend {
        host: Arc::clone(host),
    });
    let task = host
        .runtime()
        .spawn(serve(listener, backend, Arc::clone(&key_digest)));
    *running() = Some(RunningApi {
        addr,
        task,
        key_digest,
    });
    Ok(())
}

impl Host {
    /// Read the workspace's REST API configuration and whether the listener is currently active.
    pub fn get_rest_api_status(&self) -> RestApiStatus {
        status_of(&load_config(&self.store))
    }

    /// Turn the REST API on or off; changing the port restarts it. Enabling without an existing
    /// key generates one and returns it once in [`RestApiUpdate::api_key`].
    pub fn set_rest_api_enabled(
        self: &Arc<Self>,
        enabled: bool,
        port: Option<u16>,
    ) -> impl Future<Output = Result<RestApiUpdate, String>> + Send + 'static {
        let host = Arc::clone(self);
        async move {
            let mut config = load_config(&host.store);
            if let Some(port) = port {
                if port < MIN_PORT {
                    return Err("Choose a port between 1024 and 65535.".to_string());
                }
                config.port = port;
            }
            let mut api_key = None;
            if enabled && config.key_sha256.is_none() {
                let key = new_api_key();
                config.key_sha256 = Some(key_digest(&key));
                api_key = Some(key);
            }
            if enabled {
                start_server(&host, &config).await?;
            } else {
                stop_server();
            }
            config.enabled = enabled;
            save_config(&host.store, &config)?;
            Ok(RestApiUpdate {
                status: status_of(&config),
                api_key,
            })
        }
    }

    /// Replace the workspace API key. The previous key stops authenticating immediately.
    pub fn regenerate_rest_api_key(&self) -> Result<RestApiUpdate, String> {
        let mut config = load_config(&self.store);
        let key = new_api_key();
        let digest = key_digest(&key);
        config.key_sha256 = Some(digest.clone());
        save_config(&self.store, &config)?;
        if let Some(api) = running().as_ref() {
            *api.key_digest
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = digest;
        }
        Ok(RestApiUpdate {
            status: status_of(&config),
            api_key: Some(key),
        })
    }

    /// Start the REST API at workspace launch if it was left enabled.
    pub fn resume_rest_api(
        self: &Arc<Self>,
    ) -> impl Future<Output = Result<RestApiStatus, String>> + Send + 'static {
        let host = Arc::clone(self);
        async move {
            let config = load_config(&host.store);
            if config.enabled && running().is_none() {
                start_server(&host, &config).await?;
            }
            Ok(status_of(&config))
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use domain::TrafficRecord;
    use tokio::sync::Mutex as AsyncMutex;

    struct TestBackend {
        store: WorkspaceStore,
        scope: AsyncMutex<ScopeDoc>,
    }

    impl RestBackend for TestBackend {
        fn store(&self) -> &WorkspaceStore {
            &self.store
        }

        async fn scope(&self) -> ScopeDoc {
            self.scope.lock().await.clone()
        }

        async fn set_scope(&self, scope: ScopeDoc) -> Result<(), String> {
            *self.scope.lock().await = scope;
            Ok(())
        }

        fn start_scan(&self, _spec: Value) -> Result<u64, String> {
            Ok(7)
        }

        fn scans(&self) -> Value {
            json!([{ "id": 7, "state": "finished" }])
        }

        fn scan(&self, id: u64) -> Option<Value> {
            (id == 7).then(|| json!({ "id": 7 }))
        }
    }

    const KEY: &str = "penta_test_key";

    async fn start() -> (SocketAddr, Arc<RwLock<String>>) {
        let store = WorkspaceStore::open_in_memory().expect("store");
        for (id, host) in [(1, "app.test"), (2, "other.test"), (3, "app.test")] {
            store
                .record_traffic(&TrafficRecord {
                    id,
                    timestamp_ms: id,
                    method: "GET".into(),
                    host: host.into(),
                    path: format!("/p{id}"),
                    status_code: 200,
                    request_headers_json: "{}".into(),
                    response_headers_json: "{}".into(),
                    ..TrafficRecord::default()
                })
                .expect("record traffic");
        }
        store
            .upsert_finding(
                &FindingRecord {
                    id: "F-1".into(),
                    title: "Reflected input".into(),
                    severity: "medium".into(),
                    vuln_class: "xss-reflected".into(),
                    status: "candidate".into(),
                    asset_id: None,
                    traffic_id: Some(1),
                    summary: "Evidence: q".into(),
                    poc_script: None,
                    created_at_ms: 1,
                },
                domain::VerdictSource::Scan,
            )
            .expect("finding");
        let backend = Arc::new(TestBackend {
            store,
            scope: AsyncMutex::new(ScopeDoc {
                allow: vec!["app.test".into()],
                deny: vec![],
                allow_loopback_lab: false,
            }),
        });
        let listener = bind_loopback(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let digest = Arc::new(RwLock::new(key_digest(KEY)));
        tokio::spawn(serve(listener, backend, Arc::clone(&digest)));
        (addr, digest)
    }

    async fn call(
        addr: SocketAddr,
        method: &str,
        path: &str,
        key: Option<&str>,
        body: &str,
    ) -> (u16, Value) {
        let mut stream = TcpStream::connect(addr).await.expect("connect");
        let key_line = key.map_or_else(String::new, |k| format!("{API_KEY_HEADER}: {k}\r\n"));
        let request = format!(
            "{method} {path} HTTP/1.1\r\nHost: localhost\r\n{key_line}Content-Length: {}\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(request.as_bytes()).await.expect("write");
        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).await.expect("read");
        let text = String::from_utf8(raw).expect("utf8");
        let status = text[9..12].parse().expect("status");
        let body = text.split_once("\r\n\r\n").expect("body").1;
        (status, serde_json::from_str(body).expect("json"))
    }

    #[tokio::test]
    async fn rejects_requests_without_the_right_key() {
        let (addr, _) = start().await;
        for key in [None, Some("wrong"), Some("")] {
            let (status, body) = call(addr, "GET", "/v1/history", key, "").await;
            assert_eq!(status, 401, "key {key:?}");
            assert!(body["error"].is_string());
            assert!(body.get("items").is_none());
        }
        assert_eq!(
            call(addr, "GET", "/v1/issues", Some("wrong"), "").await.0,
            401
        );
        assert_eq!(call(addr, "GET", "/v1/history", Some(KEY), "").await.0, 200);
    }

    #[tokio::test]
    async fn serves_history_and_issues_with_the_key() {
        let (addr, _) = start().await;
        let (status, body) = call(addr, "GET", "/v1/history?limit=2", Some(KEY), "").await;
        assert_eq!(status, 200);
        assert_eq!(body["total"], 3);
        let ids: Vec<i64> = body["items"]
            .as_array()
            .expect("items")
            .iter()
            .map(|i| i["id"].as_i64().expect("id"))
            .collect();
        assert_eq!(ids, [3, 2]);

        let (_, page2) = call(addr, "GET", "/v1/history?limit=2&offset=2", Some(KEY), "").await;
        assert_eq!(page2["items"][0]["id"], 1);

        let (_, filtered) = call(addr, "GET", "/v1/history?host=app.test", Some(KEY), "").await;
        assert_eq!(filtered["total"], 2);
        assert!(
            filtered["items"]
                .as_array()
                .expect("items")
                .iter()
                .all(|i| i["host"] == "app.test")
        );

        let (status, issues) = call(addr, "GET", "/v1/issues", Some(KEY), "").await;
        assert_eq!(status, 200);
        assert_eq!(issues[0]["id"], "F-1");
        assert_eq!(issues[0]["traffic_id"], 1);
    }

    #[tokio::test]
    async fn scope_and_scan_endpoints_round_trip() {
        let (addr, _) = start().await;
        let doc = r#"{"allow":["new.test"],"deny":["x.test"],"allow_loopback_lab":true}"#;
        let (status, scope) = call(addr, "PUT", "/v1/scope", Some(KEY), doc).await;
        assert_eq!(status, 200);
        assert_eq!(scope["allow"], json!(["new.test"]));
        assert_eq!(call(addr, "GET", "/v1/scope", Some(KEY), "").await.1, scope);

        let (_, partial) = call(
            addr,
            "PUT",
            "/v1/scope",
            Some(KEY),
            r#"{"allow":["b.test"]}"#,
        )
        .await;
        assert_eq!(partial["allow"], json!(["b.test"]));
        assert_eq!(partial["deny"], json!(["x.test"]));
        assert_eq!(partial["allow_loopback_lab"], json!(true));
        assert_eq!(call(addr, "PUT", "/v1/scope", Some(KEY), "{").await.0, 400);

        let (status, scans) = call(addr, "GET", "/v1/scans", Some(KEY), "").await;
        assert_eq!(status, 200);
        assert_eq!(scans[0]["id"], 7);
        let (status, created) = call(addr, "POST", "/v1/scans", Some(KEY), "{}").await;
        assert_eq!(status, 201);
        assert_eq!(created["id"], 7);
        assert_eq!(call(addr, "GET", "/v1/scans/7", Some(KEY), "").await.0, 200);
        assert_eq!(call(addr, "GET", "/v1/scans/8", Some(KEY), "").await.0, 404);
        assert_eq!(
            call(addr, "DELETE", "/v1/issues", Some(KEY), "").await.0,
            405
        );
    }

    #[tokio::test]
    async fn instant_key_rotation_invalidates_old_key_immediately() {
        let (addr, digest) = start().await;
        assert_eq!(call(addr, "GET", "/v1/scope", Some(KEY), "").await.0, 200);

        let new_key = "penta_rotated_secret_key";
        *digest.write().expect("write digest") = key_digest(new_key);

        assert_eq!(call(addr, "GET", "/v1/scope", Some(KEY), "").await.0, 401);
        assert_eq!(
            call(addr, "GET", "/v1/scope", Some(new_key), "").await.0,
            200
        );
    }

    #[tokio::test]
    async fn host_rest_api_lifecycle_and_key_rotation() {
        let temp = tempfile::tempdir().expect("tempdir");
        let dir = temp.path().to_path_buf();
        let host = Arc::new(
            tokio::task::spawn_blocking(move || Host::open(&dir))
                .await
                .expect("join")
                .expect("open host"),
        );

        let initial = host.get_rest_api_status();
        assert!(!initial.enabled);
        assert!(!initial.running);
        assert_eq!(initial.port, DEFAULT_PORT);
        assert_eq!(initial.header, API_KEY_HEADER);

        // Privileged ports must be refused.
        let err = host
            .set_rest_api_enabled(true, Some(80))
            .await
            .expect_err("port < 1024 refused");
        assert!(err.contains("1024"));

        // Pick an ephemeral free port in 1024..=65535.
        let probe = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("probe bind");
        let free_port = probe.local_addr().expect("probe addr").port();
        drop(probe);

        let enabled = host
            .set_rest_api_enabled(true, Some(free_port))
            .await
            .expect("enable rest api");
        assert!(enabled.status.enabled);
        assert!(enabled.status.running);
        assert!(enabled.status.has_key);
        let key1 = enabled.api_key.expect("generated key once");
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, free_port));

        // Authorized request works; wrong key gets 401.
        assert_eq!(call(addr, "GET", "/v1/scope", None, "").await.0, 401);
        assert_eq!(call(addr, "GET", "/v1/scope", Some(&key1), "").await.0, 200);

        // Key rotation takes effect immediately without restarting.
        let rotated = host.regenerate_rest_api_key().expect("rotate key");
        let key2 = rotated.api_key.expect("rotated key");
        assert_ne!(key1, key2);
        assert_eq!(call(addr, "GET", "/v1/scope", Some(&key1), "").await.0, 401);
        assert_eq!(call(addr, "GET", "/v1/scope", Some(&key2), "").await.0, 200);

        // Disable stops the listener cleanly.
        let disabled = host
            .set_rest_api_enabled(false, None)
            .await
            .expect("disable rest api");
        assert!(!disabled.status.enabled);
        assert!(!disabled.status.running);

        tokio::task::spawn_blocking(move || drop(host))
            .await
            .expect("drop host");
    }

    #[tokio::test]
    async fn refuses_to_bind_a_non_loopback_address() {
        let err = bind_loopback(SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)))
            .await
            .expect_err("0.0.0.0 must be refused");
        assert!(err.contains("loopback"));
        assert!(
            bind_loopback(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
                .await
                .is_ok()
        );
    }

    #[test]
    fn decodes_query_strings() {
        assert_eq!(
            parse_query("host=a.test%3A8443&x=1+2&bad=%zz"),
            [
                ("host".to_string(), "a.test:8443".to_string()),
                ("x".to_string(), "1 2".to_string()),
                ("bad".to_string(), "%zz".to_string()),
            ]
        );
    }
}

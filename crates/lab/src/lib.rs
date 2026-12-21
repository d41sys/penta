//! Bundled 1-click legal practice labs locked strictly to `127.0.0.1` loopback (zero Docker required).
//!
//! Ships 6 deliberately vulnerable local HTTP targets for beginners to practice legally:
//! 1. `lab-01-idor`         — `/api/invoices/{id}` missing object ownership checks
//! 2. `lab-02-sqli`         — `/api/products/search?q=` injectable in-memory SQLite query
//! 3. `lab-03-jwt`          — `/api/admin/flag` accepting forged `alg: "none"` JWTs
//! 4. `lab-04-xss`          — `/search?q=` unescaped HTML reflection
//! 5. `lab-05-privacy-dsar` — `/dsar/erase/{subject}` leaves residual PII in `/dsar/cache/{subject}` unless purged
//! 6. `lab-06-websockets`   — `/ws-lab`: a live order ticker and a chat echo over WebSocket, no `Origin` check and a chat that trusts the client's `user_id`

mod target;
mod ws;

pub use target::{
    EnvFingerprint, HttpReady, ImageFingerprint, LAB_SECRET_PLACEHOLDER, PublishedPort, Readiness,
    RunningTarget, TargetError, TargetOptions, TargetSpec, ValidatedCompose, build_image,
    docker_available, reset, stand_up, tear_down, validate_compose,
};

use std::collections::HashMap;
use std::ffi::c_int;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path, Query, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rusqlite::Connection;
use rusqlite::limits::Limit;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use thiserror::Error;
use tokio::net::TcpListener;
use tokio::sync::oneshot;

/// Loopback bind address enforced for all local practice labs.
pub const LOOPBACK_HOST: &str = "127.0.0.1";
const MAX_REQUEST_BODY_BYTES: usize = 64 * 1024;
const MAX_SQLI_QUERY_LEN: usize = 2_048;
const MAX_SQLI_ROWS: usize = 100;
const SQLITE_PROGRESS_INTERVAL: c_int = 1_000;
const SQLITE_PROGRESS_STEP: usize = 1_000;
const SQLITE_MAX_VM_OPS: usize = 50_000;
/// Maximum number of synthetic DSAR subjects held in `lab-05-privacy-dsar`.
pub const MAX_DSAR_SUBJECTS: usize = 128;
const MAX_DSAR_SUBJECT_ID_LEN: usize = 128;
const MAX_DSAR_FIELD_LEN: usize = 256;

#[derive(Debug, Error)]
pub enum LabError {
    #[error("practice lab must bind strictly to loopback 127.0.0.1")]
    NonLoopbackForbidden,
    #[error("lab server I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("lab sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
}

/// Built-in beginner practice scenario shipped inside Penta.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LabScenario {
    pub id: &'static str,
    pub title: &'static str,
    pub vuln_class: &'static str,
    pub difficulty: &'static str,
    pub goal: &'static str,
    pub starter_endpoint: &'static str,
}

/// Curated starter practice labs.
pub const STARTER_LABS: &[LabScenario] = &[
    LabScenario {
        id: "lab-01-idor",
        title: "Lab 1: Broken Object Level Authorization (IDOR)",
        vuln_class: "CWE-639 / OWASP API1",
        difficulty: "Beginner",
        goal: "Log in as alice, inspect /api/invoices/101, then replay against /api/invoices/102 to read bob's invoice.",
        starter_endpoint: "/api/invoices/101",
    },
    LabScenario {
        id: "lab-02-sqli",
        title: "Lab 2: Search Parameter SQL Injection",
        vuln_class: "CWE-89",
        difficulty: "Beginner",
        goal: "Probe /api/products/search?q=apple for SQL errors and extract rows from the hidden secrets table.",
        starter_endpoint: "/api/products/search?q=apple",
    },
    LabScenario {
        id: "lab-03-jwt",
        title: "Lab 3: Weak JWT Verification (alg=none)",
        vuln_class: "CWE-347",
        difficulty: "Beginner",
        goal: "Fetch a user token from /api/auth/token, forge an alg=none admin token, and access /api/admin/flag.",
        starter_endpoint: "/api/auth/token",
    },
    LabScenario {
        id: "lab-04-xss",
        title: "Lab 4: Reflected XSS in Search Preview",
        vuln_class: "CWE-79",
        difficulty: "Beginner",
        goal: "Inspect unescaped query reflection on /search?q=test and verify a safe proof-of-concept.",
        starter_endpoint: "/search?q=test",
    },
    LabScenario {
        id: "lab-05-privacy-dsar",
        title: "Lab 5: Right-to-Erasure (DSAR) Residual Cache Leak",
        vuln_class: "CWE-359 / GDPR Art. 17",
        difficulty: "Beginner",
        goal: "Inspect /dsar/profile/alice-dsar and /dsar/cache/alice-dsar, send DELETE /dsar/erase/alice-dsar to catch retained PII in cache, then purge cache.",
        starter_endpoint: "/dsar/profile/alice-dsar",
    },
    LabScenario {
        id: "lab-06-websockets",
        title: "Lab 6: WebSockets (order ticker and chat)",
        vuln_class: "CWE-1385 / CWE-639",
        difficulty: "Beginner",
        goal: "1. Start the proxy and open /ws-lab in a browser that uses it. 2. In WebSockets, pick the connection to /ws/orders: the server pushes an order every second. Pick /ws/chat: send a message on the page and watch the frame go out and the echo come back; Send bytes shows a binary frame. 3. Hold the chat frame in Intercept, change \"text\" and forward it: the echo shows your edit. 4. Weakness one: the handshake accepts any Origin, so a page on another site can open these sockets. 5. Weakness two: the chat believes the user_id in your message. Hold a frame, set user_id to 1 and text to /flag, then forward it to read the flag.",
        starter_endpoint: "/ws-lab",
    },
];

#[must_use]
pub fn find_lab(id: &str) -> Option<&'static LabScenario> {
    STARTER_LABS.iter().find(|lab| lab.id == id)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct DsarSubjectRecord {
    subject: String,
    email: String,
    phone: String,
    display_name: String,
}

#[derive(Debug)]
struct DsarStore {
    primary: HashMap<String, DsarSubjectRecord>,
    cache: HashMap<String, DsarSubjectRecord>,
}

impl DsarStore {
    fn new_seeded() -> Self {
        let mut primary = HashMap::new();
        let mut cache = HashMap::new();
        let demo = DsarSubjectRecord {
            subject: "alice-dsar".to_string(),
            email: "dsar-canary-alice@example.test".to_string(),
            phone: "+1-555-0199".to_string(),
            display_name: "Alice DSAR Demo".to_string(),
        };
        primary.insert(demo.subject.clone(), demo.clone());
        cache.insert(demo.subject.clone(), demo);
        Self { primary, cache }
    }

    fn distinct_subject_count(&self) -> usize {
        let cache_only = self
            .cache
            .keys()
            .filter(|k| !self.primary.contains_key(*k))
            .count();
        self.primary.len() + cache_only
    }
}

#[derive(Debug)]
struct LabState {
    sqli_db: Mutex<Connection>,
    sqli_vm_ops: Arc<AtomicUsize>,
    dsar: Mutex<DsarStore>,
}

fn is_valid_port(port: &str) -> bool {
    !port.is_empty()
        && port.bytes().all(|b| b.is_ascii_digit())
        && matches!(port.parse::<u16>(), Ok(1..=u16::MAX))
}

/// Returns `true` iff `host` is a strict loopback HTTP `Host` header value:
/// `127.0.0.1`, `localhost` (case-insensitive), or `[::1]`, with an optional valid numeric port.
#[must_use]
pub fn is_loopback_host(host: &str) -> bool {
    if let Some(rest) = host.strip_prefix("[::1]") {
        return rest.is_empty() || rest.strip_prefix(':').is_some_and(is_valid_port);
    }
    let (hostname, port) = match host.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (host, None),
    };
    let host_ok = hostname == "127.0.0.1" || hostname.eq_ignore_ascii_case("localhost");
    host_ok && port.is_none_or(is_valid_port)
}

/// Returns `true` iff `origin` is a strict loopback HTTP `Origin` header value:
/// `http://127.0.0.1`, `http://localhost`, or `http://[::1]`, with an optional valid numeric port.
#[must_use]
pub fn is_loopback_origin(origin: &str) -> bool {
    let Some((scheme, rest)) = origin.split_once("://") else {
        return false;
    };
    scheme.eq_ignore_ascii_case("http") && is_loopback_host(rest)
}

fn apply_security_headers(headers: &mut HeaderMap) {
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
}

fn forbidden_response(message: &str) -> Response {
    let mut resp = (StatusCode::FORBIDDEN, Json(json!({ "error": message }))).into_response();
    apply_security_headers(resp.headers_mut());
    resp
}

async fn loopback_host_origin_guard(req: Request, next: Next) -> Response {
    let mut hosts = req.headers().get_all(header::HOST).iter();
    let host_ok = match (hosts.next(), hosts.next()) {
        (Some(host), None) => host.to_str().ok().is_some_and(is_loopback_host),
        _ => false,
    };
    if !host_ok {
        return forbidden_response("missing or non-loopback Host header rejected");
    }

    // Deliberately vulnerable (Lab 6): the WebSocket handshake never checks `Origin`.
    let check_origin = !req.uri().path().starts_with("/ws/");
    let mut origins = req.headers().get_all(header::ORIGIN).iter();
    if let Some(origin) = origins.next().filter(|_| check_origin) {
        let origin_ok =
            origins.next().is_none() && origin.to_str().ok().is_some_and(is_loopback_origin);
        if !origin_ok {
            return forbidden_response("non-loopback Origin header rejected");
        }
    }

    let mut resp = next.run(req).await;
    apply_security_headers(resp.headers_mut());
    resp
}

fn open_sqli_db() -> Result<(Connection, Arc<AtomicUsize>), LabError> {
    let db = Connection::open_in_memory()?;
    db.execute_batch(
        "CREATE TABLE products (id INTEGER PRIMARY KEY, name TEXT, description TEXT);
         INSERT INTO products (id, name, description) VALUES
            (1, 'apple', 'Crisp orchard apple'),
            (2, 'orange', 'Fresh naval orange');
         CREATE TABLE secrets (id INTEGER PRIMARY KEY, key_name TEXT, value TEXT);
         INSERT INTO secrets (id, key_name, value) VALUES
            (1, 'lab_flag', 'PENTA{sqli_verified_db}');",
    )?;

    db.set_limit(Limit::SQLITE_LIMIT_LENGTH, 65_536)?;
    db.set_limit(Limit::SQLITE_LIMIT_SQL_LENGTH, 4_096)?;
    db.set_limit(Limit::SQLITE_LIMIT_EXPR_DEPTH, 64)?;
    db.set_limit(Limit::SQLITE_LIMIT_COMPOUND_SELECT, 8)?;
    db.set_limit(Limit::SQLITE_LIMIT_ATTACHED, 0)?;

    let vm_ops = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&vm_ops);
    db.progress_handler(
        SQLITE_PROGRESS_INTERVAL,
        Some(move || {
            let ops = counter
                .fetch_add(SQLITE_PROGRESS_STEP, Ordering::Relaxed)
                .saturating_add(SQLITE_PROGRESS_STEP);
            ops > SQLITE_MAX_VM_OPS
        }),
    );

    Ok((db, vm_ops))
}

/// Running loopback practice lab server handle.
/// Automatically shuts down and aborts the background server task on `Drop`.
#[derive(Debug)]
pub struct RunningLab {
    pub addr: SocketAddr,
    shutdown_tx: Option<oneshot::Sender<()>>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl RunningLab {
    #[must_use]
    pub fn base_url(&self) -> String {
        format!("http://{}", self.addr)
    }

    /// This lab as a reproduction target: one loopback port, no container.
    #[must_use]
    pub fn as_target(&self) -> RunningTarget {
        RunningTarget {
            project: "practice-lab".to_string(),
            compose_path: std::path::PathBuf::new(),
            ports: vec![PublishedPort {
                service: "lab".to_string(),
                container_port: self.addr.port(),
                host_port: self.addr.port(),
            }],
            urls: vec![self.base_url()],
            fingerprint: EnvFingerprint {
                compose_sha256: "practice-lab".to_string(),
                images: Vec::new(),
                observed_version: None,
            },
            readiness: Readiness::default(),
        }
    }

    pub fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

impl Drop for RunningLab {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

/// Start the bundled practice lab server strictly on `127.0.0.1:<port>` (pass `0` for ephemeral port).
pub async fn start_practice_lab(port: u16) -> Result<RunningLab, LabError> {
    let (db, sqli_vm_ops) = open_sqli_db()?;

    let state = Arc::new(LabState {
        sqli_db: Mutex::new(db),
        sqli_vm_ops,
        dsar: Mutex::new(DsarStore::new_seeded()),
    });

    let app = Router::new()
        .route("/", get(index))
        .route("/api/login", post(lab_login))
        .route("/api/invoices/{id}", get(lab_invoice))
        .route("/api/products/search", get(lab_sqli_search))
        .route("/api/auth/token", get(lab_issue_jwt))
        .route("/api/admin/flag", get(lab_admin_flag))
        .route("/search", get(lab_xss_search))
        .route("/dsar/seed/{subject}", post(lab_dsar_seed))
        .route("/dsar/profile/{subject}", get(lab_dsar_profile))
        .route("/dsar/cache/{subject}", get(lab_dsar_cache))
        .route("/dsar/erase/{subject}", delete(lab_dsar_erase))
        .route("/dsar/cache/purge/{subject}", post(lab_dsar_cache_purge))
        .route("/ws-lab", get(ws::page))
        .route(
            "/ws/orders",
            get(|req: Request| ws::upgrade(ws::Feature::Orders, req)),
        )
        .route(
            "/ws/chat",
            get(|req: Request| ws::upgrade(ws::Feature::Chat, req)),
        )
        .with_state(state)
        .layer(DefaultBodyLimit::max(MAX_REQUEST_BODY_BYTES))
        .layer(middleware::from_fn(loopback_host_origin_guard));

    let bind_addr = format!("{LOOPBACK_HOST}:{port}");
    let listener = TcpListener::bind(&bind_addr).await?;
    let addr = listener.local_addr()?;
    if !addr.ip().is_loopback() {
        return Err(LabError::NonLoopbackForbidden);
    }

    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let task = tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async {
                let _ = shutdown_rx.await;
            })
            .await;
    });

    Ok(RunningLab {
        addr,
        shutdown_tx: Some(shutdown_tx),
        task: Some(task),
    })
}

async fn index() -> Json<Value> {
    Json(json!({
        "app": "Penta Local Practice Lab",
        "scope": "127.0.0.1 loopback only",
        "labs": STARTER_LABS,
    }))
}

#[derive(Deserialize)]
struct LoginReq {
    username: String,
}

async fn lab_login(Json(req): Json<LoginReq>) -> Json<Value> {
    let token = match req.username.as_str() {
        "alice" => "demo-token-alice",
        "bob" => "demo-token-bob",
        _ => "demo-token-guest",
    };
    Json(json!({ "user": req.username, "token": token }))
}

async fn lab_invoice(Path(id): Path<u32>, headers: HeaderMap) -> impl IntoResponse {
    let auth = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if !auth.starts_with("Bearer demo-token-") {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "missing Bearer demo-token-<user>" })),
        );
    }
    // Deliberately vulnerable (Lab 1 IDOR): checks authentication, NOT invoice ownership.
    match id {
        101 => (
            StatusCode::OK,
            Json(
                json!({ "id": 101, "owner": "alice", "amount": 42, "note": "Alice starter invoice" }),
            ),
        ),
        102 => (
            StatusCode::OK,
            Json(
                json!({ "id": 102, "owner": "bob", "amount": 9900, "flag": "PENTA{idor_verified_102}" }),
            ),
        ),
        _ => (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "invoice not found" })),
        ),
    }
}

async fn lab_sqli_search(
    State(state): State<Arc<LabState>>,
    Query(params): Query<HashMap<String, String>>,
) -> impl IntoResponse {
    let q = params.get("q").map_or("", String::as_str);
    if q.len() > MAX_SQLI_QUERY_LEN {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "query parameter q exceeds maximum length" })),
        );
    }
    // Deliberately vulnerable (Lab 2 SQLi) against isolated in-memory SQLite DB.
    let sql = format!("SELECT name, description FROM products WHERE name LIKE '%{q}%'");
    let conn = state
        .sqli_db
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    state.sqli_vm_ops.store(0, Ordering::Relaxed);
    let mut stmt = match conn.prepare(&sql) {
        Ok(s) => s,
        Err(err) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": format!("SQL syntax error: {err}") })),
            );
        }
    };
    let rows = match stmt.query_map([], |row| {
        Ok(json!({
            "name": row.get::<_, String>(0).unwrap_or_default(),
            "description": row.get::<_, String>(1).unwrap_or_default(),
        }))
    }) {
        Ok(r) => r,
        Err(err) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": err.to_string() })),
            );
        }
    };
    let mut items = Vec::new();
    for row_res in rows {
        match row_res {
            Ok(item) => {
                items.push(item);
                if items.len() >= MAX_SQLI_ROWS {
                    break;
                }
            }
            Err(err) => {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({ "error": err.to_string() })),
                );
            }
        }
    }
    (
        StatusCode::OK,
        Json(json!({ "query": q, "results": items })),
    )
}

async fn lab_issue_jwt() -> Json<Value> {
    let header = URL_SAFE_NO_PAD.encode(r#"{"alg":"HS256","typ":"JWT"}"#);
    let payload = URL_SAFE_NO_PAD.encode(r#"{"sub":"alice","role":"user"}"#);
    let token = format!("{header}.{payload}.demo-signature");
    Json(json!({ "token": token }))
}

async fn lab_admin_flag(headers: HeaderMap) -> impl IntoResponse {
    let raw = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or("");
    let parts: Vec<&str> = raw.split('.').collect();
    if parts.len() < 2 {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "invalid JWT" })),
        );
    }
    let Ok(hdr_bytes) = URL_SAFE_NO_PAD.decode(parts[0]) else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "bad JWT header" })),
        );
    };
    let Ok(pay_bytes) = URL_SAFE_NO_PAD.decode(parts[1]) else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "bad JWT payload" })),
        );
    };
    let hdr: Value = serde_json::from_slice(&hdr_bytes).unwrap_or(Value::Null);
    let pay: Value = serde_json::from_slice(&pay_bytes).unwrap_or(Value::Null);

    // Deliberately vulnerable (Lab 3 JWT): accepts alg="none" without signature check!
    let alg = hdr.get("alg").and_then(Value::as_str).unwrap_or("");
    let role = pay.get("role").and_then(Value::as_str).unwrap_or("");
    if alg.eq_ignore_ascii_case("none") && role == "admin" {
        return (
            StatusCode::OK,
            Json(json!({ "role": "admin", "flag": "PENTA{jwt_alg_none_verified}" })),
        );
    }
    (
        StatusCode::FORBIDDEN,
        Json(json!({ "error": "admin role required" })),
    )
}

async fn lab_xss_search(Query(params): Query<HashMap<String, String>>) -> Html<String> {
    let q = params.get("q").map_or("", String::as_str);
    // Deliberately vulnerable (Lab 4 Reflected XSS): unescaped query reflection.
    Html(format!(
        "<!doctype html><html><body><h1>Lab Search</h1><p>Results for: {q}</p></body></html>"
    ))
}

fn is_valid_dsar_subject(subject: &str) -> bool {
    !subject.is_empty()
        && subject.len() <= MAX_DSAR_SUBJECT_ID_LEN
        && subject
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

#[derive(Debug, Default, Deserialize)]
struct SeedDsarReq {
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    phone: Option<String>,
    #[serde(default)]
    display_name: Option<String>,
}

async fn lab_dsar_seed(
    State(state): State<Arc<LabState>>,
    Path(subject): Path<String>,
    body: Bytes,
) -> impl IntoResponse {
    if !is_valid_dsar_subject(&subject) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "invalid dsar subject identifier" })),
        );
    }

    let req: SeedDsarReq = if body.is_empty() {
        SeedDsarReq::default()
    } else {
        match serde_json::from_slice(&body) {
            Ok(parsed) => parsed,
            Err(err) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "error": format!("invalid seed JSON body: {err}") })),
                );
            }
        }
    };

    let email = req
        .email
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("dsar-canary-{subject}@example.test"));
    let phone = req
        .phone
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "+1-555-0100".to_string());
    let display_name = req
        .display_name
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("Synthetic Subject {subject}"));

    if email.len() > MAX_DSAR_FIELD_LEN
        || phone.len() > MAX_DSAR_FIELD_LEN
        || display_name.len() > MAX_DSAR_FIELD_LEN
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "dsar seed field exceeds maximum length" })),
        );
    }

    let mut store = state
        .dsar
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let already_present =
        store.primary.contains_key(&subject) || store.cache.contains_key(&subject);
    if !already_present && store.distinct_subject_count() >= MAX_DSAR_SUBJECTS {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Json(json!({ "error": "dsar subject store capacity reached (max 128)" })),
        );
    }

    let record = DsarSubjectRecord {
        subject: subject.clone(),
        email: email.clone(),
        phone: phone.clone(),
        display_name: display_name.clone(),
    };
    store.primary.insert(subject.clone(), record.clone());
    store.cache.insert(subject.clone(), record);

    (
        StatusCode::OK,
        Json(json!({
            "seeded": true,
            "subject": subject,
            "email": email,
            "phone": phone,
            "display_name": display_name,
        })),
    )
}

async fn lab_dsar_profile(
    State(state): State<Arc<LabState>>,
    Path(subject): Path<String>,
) -> impl IntoResponse {
    if !is_valid_dsar_subject(&subject) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "invalid dsar subject identifier" })),
        );
    }
    let store = state
        .dsar
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    match store.primary.get(&subject) {
        Some(rec) => (
            StatusCode::OK,
            Json(json!({
                "source": "primary_profile",
                "subject": rec.subject,
                "email": rec.email,
                "phone": rec.phone,
                "display_name": rec.display_name,
            })),
        ),
        None => (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "subject not found in primary profile" })),
        ),
    }
}

async fn lab_dsar_cache(
    State(state): State<Arc<LabState>>,
    Path(subject): Path<String>,
) -> impl IntoResponse {
    if !is_valid_dsar_subject(&subject) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "invalid dsar subject identifier" })),
        );
    }
    let store = state
        .dsar
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    // Deliberately vulnerable (Lab 5 DSAR): secondary analytics cache keeps PII unless explicitly purged.
    match store.cache.get(&subject) {
        Some(rec) => (
            StatusCode::OK,
            Json(json!({
                "source": "analytics_cache",
                "cached": true,
                "subject": rec.subject,
                "email": rec.email,
                "phone": rec.phone,
                "display_name": rec.display_name,
            })),
        ),
        None => (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "subject not found in analytics cache" })),
        ),
    }
}

async fn lab_dsar_erase(
    State(state): State<Arc<LabState>>,
    Path(subject): Path<String>,
    Query(params): Query<HashMap<String, String>>,
) -> impl IntoResponse {
    if !is_valid_dsar_subject(&subject) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "invalid dsar subject identifier" })),
        );
    }
    let purge_cache = params
        .get("purge_cache")
        .is_some_and(|v| v.eq_ignore_ascii_case("true") || v == "1");
    let mut store = state
        .dsar
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let primary_removed = store.primary.remove(&subject).is_some();
    let cache_purged = if purge_cache {
        store.cache.remove(&subject).is_some()
    } else {
        false
    };
    (
        StatusCode::OK,
        Json(json!({
            "erased": true,
            "subject": subject,
            "primary_removed": primary_removed,
            "cache_purged": cache_purged,
        })),
    )
}

async fn lab_dsar_cache_purge(
    State(state): State<Arc<LabState>>,
    Path(subject): Path<String>,
) -> impl IntoResponse {
    if !is_valid_dsar_subject(&subject) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "invalid dsar subject identifier" })),
        );
    }
    let mut store = state
        .dsar
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let cache_removed = store.cache.remove(&subject).is_some();
    (
        StatusCode::OK,
        Json(json!({
            "purged": true,
            "subject": subject,
            "cache_removed": cache_removed,
        })),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    async fn raw_request(addr: SocketAddr, request: &str) -> std::io::Result<String> {
        let mut s = TcpStream::connect(addr).await?;
        s.write_all(request.as_bytes()).await?;
        let mut buf = Vec::new();
        s.read_to_end(&mut buf).await?;
        Ok(String::from_utf8_lossy(&buf).to_string())
    }

    async fn raw_get(addr: SocketAddr, path: &str, auth: Option<&str>) -> std::io::Result<String> {
        let auth_hdr = auth.map_or_else(String::new, |a| format!("Authorization: {a}\r\n"));
        let req =
            format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\n{auth_hdr}Connection: close\r\n\r\n");
        raw_request(addr, &req).await
    }

    fn has_header_case_insensitive(response: &str, name: &str, value: &str) -> bool {
        let head = response.split("\r\n\r\n").next().unwrap_or("");
        let expected_name = name.to_ascii_lowercase();
        let expected_value = value.to_ascii_lowercase();
        head.lines().skip(1).any(|line| {
            line.split_once(':').is_some_and(|(k, v)| {
                k.trim().to_ascii_lowercase() == expected_name
                    && v.trim().to_ascii_lowercase() == expected_value
            })
        })
    }

    #[test]
    fn loopback_host_and_origin_validators_enforce_strict_allowlist() {
        for valid_host in [
            "127.0.0.1",
            "127.0.0.1:8080",
            "localhost",
            "LOCALHOST",
            "LocalHost:3000",
            "[::1]",
            "[::1]:8080",
        ] {
            assert!(
                is_loopback_host(valid_host),
                "expected valid loopback host: {valid_host}"
            );
        }

        for invalid_host in [
            "",
            "evil.example",
            "127.0.0.1.evil.example",
            "localhost.evil.example",
            "127.0.0.2",
            "0.0.0.0",
            "::1",
            "[::1]:",
            "[::1]:0",
            "[::1]:abc",
            "[::1]extra",
            "127.0.0.1:",
            "127.0.0.1:0",
            "127.0.0.1:+80",
            "127.0.0.1:99999",
            "localhost:80/path",
            "127.0.0.1@evil.example",
            " 127.0.0.1",
        ] {
            assert!(
                !is_loopback_host(invalid_host),
                "expected invalid host to be rejected: {invalid_host}"
            );
        }

        for valid_origin in [
            "http://127.0.0.1",
            "http://127.0.0.1:8080",
            "http://localhost",
            "http://LOCALHOST:3000",
            "http://[::1]",
            "http://[::1]:8080",
        ] {
            assert!(
                is_loopback_origin(valid_origin),
                "expected valid loopback origin: {valid_origin}"
            );
        }

        for invalid_origin in [
            "",
            "null",
            "https://127.0.0.1",
            "https://localhost:3000",
            "http://evil.example",
            "http://localhost.evil.example",
            "http://127.0.0.1:8080/path",
            "http://localhost/",
            "http://localhost:0",
            "file://localhost",
        ] {
            assert!(
                !is_loopback_origin(invalid_origin),
                "expected invalid origin to be rejected: {invalid_origin}"
            );
        }
    }

    #[tokio::test]
    async fn host_and_origin_guard_enforces_loopback_and_security_headers()
    -> Result<(), Box<dyn std::error::Error>> {
        let lab = start_practice_lab(0).await?;
        let addr = lab.addr;
        let port = addr.port();

        // Missing Host header (HTTP/1.0 bypasses hyper's HTTP/1.1 Host check and hits middleware)
        let missing_host = raw_request(addr, "GET / HTTP/1.0\r\nConnection: close\r\n\r\n").await?;
        assert!(missing_host.starts_with("HTTP/1.0 403"));
        assert!(has_header_case_insensitive(
            &missing_host,
            "cache-control",
            "no-store"
        ));
        assert!(has_header_case_insensitive(
            &missing_host,
            "x-content-type-options",
            "nosniff"
        ));

        // Non-loopback Host header (DNS rebinding attempt)
        let bad_host = raw_request(
            addr,
            "GET / HTTP/1.1\r\nHost: rebind.attacker.example\r\nConnection: close\r\n\r\n",
        )
        .await?;
        assert!(bad_host.starts_with("HTTP/1.1 403"));

        // Non-loopback Origin header
        let bad_origin = raw_request(
            addr,
            &format!(
                "GET / HTTP/1.1\r\nHost: {addr}\r\nOrigin: https://evil.example\r\nConnection: close\r\n\r\n"
            ),
        )
        .await?;
        assert!(bad_origin.starts_with("HTTP/1.1 403"));

        // Null Origin header
        let null_origin = raw_request(
            addr,
            &format!("GET / HTTP/1.1\r\nHost: {addr}\r\nOrigin: null\r\nConnection: close\r\n\r\n"),
        )
        .await?;
        assert!(null_origin.starts_with("HTTP/1.1 403"));

        // Valid loopback Host + valid loopback Origin succeed with security headers
        let valid_resp = raw_request(
            addr,
            &format!(
                "GET / HTTP/1.1\r\nHost: LOCALHOST:{port}\r\nOrigin: http://127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
            ),
        )
        .await?;
        assert!(valid_resp.starts_with("HTTP/1.1 200"));
        assert!(valid_resp.contains("Penta Local Practice Lab"));
        assert!(has_header_case_insensitive(
            &valid_resp,
            "cache-control",
            "no-store"
        ));
        assert!(has_header_case_insensitive(
            &valid_resp,
            "x-content-type-options",
            "nosniff"
        ));

        // Valid IPv6 loopback Host header succeeds
        let ipv6_resp = raw_request(
            addr,
            &format!("GET / HTTP/1.1\r\nHost: [::1]:{port}\r\nConnection: close\r\n\r\n"),
        )
        .await?;
        assert!(ipv6_resp.starts_with("HTTP/1.1 200"));

        lab.shutdown();
        Ok(())
    }

    #[tokio::test]
    async fn request_body_over_64kib_returns_413_payload_too_large()
    -> Result<(), Box<dyn std::error::Error>> {
        let lab = start_practice_lab(0).await?;
        let addr = lab.addr;

        // Small body succeeds
        let small_body = r#"{"username":"alice"}"#;
        let ok_req = format!(
            "POST /api/login HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{small_body}",
            small_body.len()
        );
        let ok_resp = raw_request(addr, &ok_req).await?;
        assert!(ok_resp.starts_with("HTTP/1.1 200"));
        assert!(ok_resp.contains("demo-token-alice"));

        // Body over 64 KiB is rejected with 413 Payload Too Large
        let pad = "a".repeat(MAX_REQUEST_BODY_BYTES + 128);
        let huge_body = format!(r#"{{"username":"{pad}"}}"#);
        let huge_req = format!(
            "POST /api/login HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{huge_body}",
            huge_body.len()
        );
        let huge_resp = raw_request(addr, &huge_req).await?;
        assert!(
            huge_resp.starts_with("HTTP/1.1 413"),
            "expected 413 Payload Too Large, got: {}",
            huge_resp.lines().next().unwrap_or("")
        );
        assert!(has_header_case_insensitive(
            &huge_resp,
            "cache-control",
            "no-store"
        ));
        assert!(has_header_case_insensitive(
            &huge_resp,
            "x-content-type-options",
            "nosniff"
        ));

        lab.shutdown();
        Ok(())
    }

    #[tokio::test]
    async fn sqli_search_enforces_query_length_and_row_cap()
    -> Result<(), Box<dyn std::error::Error>> {
        let lab = start_practice_lab(0).await?;
        let addr = lab.addr;

        // q > 2048 bytes returns 400 Bad Request
        let oversized_q = "a".repeat(MAX_SQLI_QUERY_LEN + 1);
        let resp_400 =
            raw_get(addr, &format!("/api/products/search?q={oversized_q}"), None).await?;
        assert!(resp_400.starts_with("HTTP/1.1 400"));

        // q == 2048 bytes is accepted
        let boundary_q = "a".repeat(MAX_SQLI_QUERY_LEN);
        let resp_ok = raw_get(addr, &format!("/api/products/search?q={boundary_q}"), None).await?;
        assert!(resp_ok.starts_with("HTTP/1.1 200"));

        // Returned rows are capped at MAX_SQLI_ROWS (100)
        let encoded_many = "nope%27%20UNION%20ALL%20SELECT%20CAST(n%20AS%20TEXT),%27r%27%20FROM%20(WITH%20RECURSIVE%20cnt(n)%20AS%20(SELECT%201%20UNION%20ALL%20SELECT%20n%2B1%20FROM%20cnt%20WHERE%20n%3C250)%20SELECT%20n%20FROM%20cnt)--";
        let resp_capped = raw_get(
            addr,
            &format!("/api/products/search?q={encoded_many}"),
            None,
        )
        .await?;
        assert!(resp_capped.starts_with("HTTP/1.1 200"));
        let body = resp_capped.split_once("\r\n\r\n").map_or("", |(_, b)| b);
        let parsed: Value = serde_json::from_str(body)?;
        let count = parsed
            .get("results")
            .and_then(Value::as_array)
            .map_or(0, Vec::len);
        assert_eq!(count, MAX_SQLI_ROWS);

        lab.shutdown();
        Ok(())
    }

    #[test]
    fn sqlite_limits_and_progress_handler_interrupt_abusive_queries()
    -> Result<(), Box<dyn std::error::Error>> {
        let (conn, vm_ops) = open_sqli_db()?;

        // SQLITE_LIMIT_LENGTH (65_536) blocks 1 MB zeroblob allocation
        vm_ops.store(0, Ordering::Relaxed);
        let blob_res: rusqlite::Result<i64> =
            conn.query_row("SELECT length(zeroblob(1000000))", [], |r| r.get(0));
        assert!(
            matches!(
                blob_res,
                Err(rusqlite::Error::SqliteFailure(e, _)) if e.code == rusqlite::ErrorCode::TooBig
            ),
            "expected SQLITE_TOOBIG for 1MB zeroblob, got: {blob_res:?}"
        );

        // progress_handler interrupts runaway recursive CTE once > 50_000 VM ops are reached
        vm_ops.store(0, Ordering::Relaxed);
        let cte_res: rusqlite::Result<i64> = conn.query_row(
            "WITH RECURSIVE cnt(x) AS (VALUES(1) UNION ALL SELECT x + 1 FROM cnt WHERE x < 10000000) SELECT count(*) FROM cnt",
            [],
            |r| r.get(0),
        );
        assert!(
            matches!(
                cte_res,
                Err(rusqlite::Error::SqliteFailure(e, _))
                    if e.code == rusqlite::ErrorCode::OperationInterrupted
            ),
            "expected OperationInterrupted from progress_handler, got: {cte_res:?}"
        );

        // SQLITE_LIMIT_ATTACHED (0) blocks ATTACH DATABASE
        vm_ops.store(0, Ordering::Relaxed);
        let attach_res = conn.execute("ATTACH DATABASE ':memory:' AS extra", []);
        assert!(attach_res.is_err());

        // Resetting vm_ops restores normal query execution
        vm_ops.store(0, Ordering::Relaxed);
        let product_count: i64 =
            conn.query_row("SELECT count(*) FROM products", [], |r| r.get(0))?;
        assert_eq!(product_count, 2);

        Ok(())
    }

    #[test]
    fn starter_labs_are_discoverable_by_id() {
        assert_eq!(STARTER_LABS.len(), 6);
        assert!(find_lab("lab-06-websockets").is_some());
        assert!(find_lab("lab-01-idor").is_some());
        assert!(find_lab("lab-05-privacy-dsar").is_some());
        assert!(find_lab("nonexistent").is_none());
    }

    #[tokio::test]
    async fn all_four_starter_labs_are_deterministically_exploitable()
    -> Result<(), Box<dyn std::error::Error>> {
        let lab = start_practice_lab(0).await?;
        assert!(lab.addr.ip().is_loopback());

        // Lab 1: IDOR (Alice reads Bob's invoice #102)
        let r1 = raw_get(
            lab.addr,
            "/api/invoices/102",
            Some("Bearer demo-token-alice"),
        )
        .await?;
        assert!(r1.contains("PENTA{idor_verified_102}"));

        // Lab 2: SQLi (UNION SELECT from secrets table)
        let r2 = raw_get(
            lab.addr,
            "/api/products/search?q=x%27%20UNION%20SELECT%20key_name,value%20FROM%20secrets--",
            None,
        )
        .await?;
        assert!(r2.contains("PENTA{sqli_verified_db}"));

        // Lab 3: JWT alg=none forgery
        let forged_hdr = URL_SAFE_NO_PAD.encode(r#"{"alg":"none","typ":"JWT"}"#);
        let forged_pay = URL_SAFE_NO_PAD.encode(r#"{"sub":"alice","role":"admin"}"#);
        let forged = format!("Bearer {forged_hdr}.{forged_pay}.");
        let r3 = raw_get(lab.addr, "/api/admin/flag", Some(&forged)).await?;
        assert!(r3.contains("PENTA{jwt_alg_none_verified}"));

        // Lab 4: Reflected XSS
        let r4 = raw_get(lab.addr, "/search?q=%3Csvg/onload=alert(1)%3E", None).await?;
        assert!(r4.contains("<svg/onload=alert(1)>"));

        lab.shutdown();
        Ok(())
    }

    #[tokio::test]
    async fn dropping_running_lab_aborts_background_server_task()
    -> Result<(), Box<dyn std::error::Error>> {
        let lab = start_practice_lab(0).await?;
        let addr = lab.addr;
        let resp = raw_get(addr, "/", None).await?;
        assert!(resp.contains("Penta Local Practice Lab"));

        // Drop without calling .shutdown() -> Drop must abort the server and close the listener
        drop(lab);
        let mut closed = false;
        for _ in 0..20 {
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
            if TcpStream::connect(addr).await.is_err() {
                closed = true;
                break;
            }
        }
        assert!(
            closed,
            "practice lab listener should stop accepting connections after Drop"
        );
        Ok(())
    }

    #[tokio::test]
    async fn lab_05_dsar_retains_cache_until_purged_and_enforces_subject_cap()
    -> Result<(), Box<dyn std::error::Error>> {
        let lab = start_practice_lab(0).await?;
        let addr = lab.addr;

        // Seed synthetic subject
        let seed_body = r#"{"email":"dsar-canary-42@example.test","phone":"+1-555-0142"}"#;
        let seed_req = format!(
            "POST /dsar/seed/subj-42 HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{seed_body}",
            seed_body.len()
        );
        let seed_resp = raw_request(addr, &seed_req).await?;
        assert!(seed_resp.starts_with("HTTP/1.1 200"));
        assert!(seed_resp.contains("dsar-canary-42@example.test"));

        // Both primary profile and cache contain canary
        let prof_before = raw_get(addr, "/dsar/profile/subj-42", None).await?;
        assert!(prof_before.starts_with("HTTP/1.1 200"));
        assert!(prof_before.contains("dsar-canary-42@example.test"));

        let cache_before = raw_get(addr, "/dsar/cache/subj-42", None).await?;
        assert!(cache_before.starts_with("HTTP/1.1 200"));
        assert!(cache_before.contains("dsar-canary-42@example.test"));

        // Erase without purge_cache removes primary profile, leaves cache retaining PII
        let erase_req = format!(
            "DELETE /dsar/erase/subj-42 HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"
        );
        let erase_resp = raw_request(addr, &erase_req).await?;
        assert!(erase_resp.starts_with("HTTP/1.1 200"));

        let prof_after = raw_get(addr, "/dsar/profile/subj-42", None).await?;
        assert!(prof_after.starts_with("HTTP/1.1 404"));

        let cache_after = raw_get(addr, "/dsar/cache/subj-42", None).await?;
        assert!(cache_after.starts_with("HTTP/1.1 200"));
        assert!(cache_after.contains("dsar-canary-42@example.test"));

        // Explicit cache purge removes residual PII
        let purge_req = format!(
            "POST /dsar/cache/purge/subj-42 HTTP/1.1\r\nHost: {addr}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        );
        let purge_resp = raw_request(addr, &purge_req).await?;
        assert!(purge_resp.starts_with("HTTP/1.1 200"));

        let cache_purged = raw_get(addr, "/dsar/cache/subj-42", None).await?;
        assert!(cache_purged.starts_with("HTTP/1.1 404"));

        // Erase with ?purge_cache=true purges both primary and cache at once
        let erase_all_req = format!(
            "DELETE /dsar/erase/alice-dsar?purge_cache=true HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"
        );
        let erase_all_resp = raw_request(addr, &erase_all_req).await?;
        assert!(erase_all_resp.starts_with("HTTP/1.1 200"));
        let alice_prof = raw_get(addr, "/dsar/profile/alice-dsar", None).await?;
        let alice_cache = raw_get(addr, "/dsar/cache/alice-dsar", None).await?;
        assert!(alice_prof.starts_with("HTTP/1.1 404"));
        assert!(alice_cache.starts_with("HTTP/1.1 404"));

        // Enforce bounded capacity of MAX_DSAR_SUBJECTS (128)
        for idx in 0..MAX_DSAR_SUBJECTS {
            let req = format!(
                "POST /dsar/seed/cap-{idx} HTTP/1.1\r\nHost: {addr}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            let resp = raw_request(addr, &req).await?;
            assert!(
                resp.starts_with("HTTP/1.1 200"),
                "expected subject {idx} seed to succeed"
            );
        }
        let overflow_req = format!(
            "POST /dsar/seed/cap-overflow HTTP/1.1\r\nHost: {addr}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        );
        let overflow_resp = raw_request(addr, &overflow_req).await?;
        assert!(overflow_resp.starts_with("HTTP/1.1 429"));

        lab.shutdown();
        Ok(())
    }

    #[tokio::test]
    async fn websocket_handshake_accepts_any_origin_while_http_still_checks_it()
    -> Result<(), Box<dyn std::error::Error>> {
        let lab = start_practice_lab(0).await?;
        let handshake = |path: &str| {
            format!(
                "GET {path} HTTP/1.1\r\nHost: {}\r\nOrigin: https://evil.example\r\n\
                 Upgrade: websocket\r\nConnection: Upgrade\r\n\
                 Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
                lab.addr
            )
        };
        let mut s = TcpStream::connect(lab.addr).await?;
        s.write_all(handshake("/ws/chat").as_bytes()).await?;
        let mut head = Vec::new();
        let mut byte = [0_u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            s.read_exact(&mut byte).await?;
            head.push(byte[0]);
        }
        let head = String::from_utf8_lossy(&head);
        assert!(head.starts_with("HTTP/1.1 101"), "{head}");
        assert!(head.contains("s3pPLMBiTxaQ9kYGzzhZRbK+xOo="));

        // The same foreign Origin is still refused everywhere else.
        let other = raw_request(
            lab.addr,
            &handshake("/api/auth/token").replace("Upgrade: websocket", "Connection: close"),
        )
        .await?;
        assert!(other.starts_with("HTTP/1.1 403"), "{other}");

        // A plain GET to a socket route is not a handshake.
        let plain = raw_get(lab.addr, "/ws/orders", None).await?;
        assert!(plain.starts_with("HTTP/1.1 400"), "{plain}");
        lab.shutdown();
        Ok(())
    }
}

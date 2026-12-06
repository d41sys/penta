//! Bundled 1-click legal practice labs locked strictly to `127.0.0.1` loopback (zero Docker required).
//!
//! Ships 4 deliberately vulnerable local HTTP targets for beginners to practice legally:
//! 1. `lab-01-idor`  — `/api/invoices/{id}` missing object ownership checks
//! 2. `lab-02-sqli`  — `/api/products/search?q=` injectable in-memory SQLite query
//! 3. `lab-03-jwt`   — `/api/admin/flag` accepting forged `alg: "none"` JWTs
//! 4. `lab-04-xss`   — `/search?q=` unescaped HTML reflection

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use thiserror::Error;
use tokio::net::TcpListener;
use tokio::sync::oneshot;

/// Loopback bind address enforced for all local practice labs.
pub const LOOPBACK_HOST: &str = "127.0.0.1";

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

/// Curated starter labs matching `docs/MVP.md`.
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
];

#[must_use]
pub fn find_lab(id: &str) -> Option<&'static LabScenario> {
    STARTER_LABS.iter().find(|lab| lab.id == id)
}

#[derive(Debug)]
struct LabState {
    sqli_db: Mutex<Connection>,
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

    let state = Arc::new(LabState {
        sqli_db: Mutex::new(db),
    });

    let app = Router::new()
        .route("/", get(index))
        .route("/api/login", post(lab_login))
        .route("/api/invoices/{id}", get(lab_invoice))
        .route("/api/products/search", get(lab_sqli_search))
        .route("/api/auth/token", get(lab_issue_jwt))
        .route("/api/admin/flag", get(lab_admin_flag))
        .route("/search", get(lab_xss_search))
        .with_state(state);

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
    // Deliberately vulnerable (Lab 2 SQLi) against isolated in-memory SQLite DB.
    let sql = format!("SELECT name, description FROM products WHERE name LIKE '%{q}%'");
    let conn = state
        .sqli_db
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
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
    let items: Vec<Value> = rows.filter_map(Result::ok).collect();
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

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    async fn raw_get(addr: SocketAddr, path: &str, auth: Option<&str>) -> std::io::Result<String> {
        let mut s = TcpStream::connect(addr).await?;
        let auth_hdr = auth.map_or_else(String::new, |a| format!("Authorization: {a}\r\n"));
        let req =
            format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\n{auth_hdr}Connection: close\r\n\r\n");
        s.write_all(req.as_bytes()).await?;
        let mut buf = Vec::new();
        s.read_to_end(&mut buf).await?;
        Ok(String::from_utf8_lossy(&buf).to_string())
    }

    #[test]
    fn starter_labs_are_discoverable_by_id() {
        assert_eq!(STARTER_LABS.len(), 4);
        assert!(find_lab("lab-01-idor").is_some());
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
}

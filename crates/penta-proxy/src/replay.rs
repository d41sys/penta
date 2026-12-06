//! HTTP Request Repeater & Multi-Role Auth Differential Replay Engine.
//!
//! Enforces `ScopePolicy` + `PinnedResolver` dial-time DNS pinning on every replay and persists
//! replayed exchanges directly into SQLite + BLAKE3 blobs + FTS5.

use std::collections::BTreeMap;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::Request;
use hyper_util::rt::TokioIo;
use penta_core::{Actor, BlobStore, EventBus, EventKind, TrafficRecord, WorkspaceStore};
use penta_policy::{ActionRisk, PinnedResolver, PolicyDecision, ScopePolicy};
use penta_protect::AgentVaultBroker;
use serde::{Deserialize, Serialize};
use serde_json::json;
use thiserror::Error;
use tokio::net::TcpStream;
use url::Url;

use crate::connect_upstream_tls;

#[derive(Debug, Error)]
pub enum ReplayError {
    #[error("invalid replay URL '{0}': {1}")]
    InvalidUrl(String, String),
    #[error("policy denied replay: {0}")]
    PolicyDenied(String),
    #[error("DNS pinning error: {0}")]
    Dns(String),
    #[error("network/HTTP error: {0}")]
    Transport(String),
    #[error("workspace store error: {0}")]
    Store(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplayRequest {
    pub method: String,
    pub url: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub body: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplayResponse {
    pub traffic_id: i64,
    pub status_code: u16,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
    pub body_utf8: String,
    pub duration_ms: u64,
}

/// Differential comparison result when replaying the same endpoint under two roles (e.g., UserA vs UserB).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RoleDiffResult {
    pub baseline_role: String,
    pub test_role: String,
    pub baseline_status: u16,
    pub test_status: u16,
    pub status_match: bool,
    pub baseline_len: usize,
    pub test_len: usize,
    pub similarity_ratio: f64,
    pub potential_auth_bypass: bool,
    pub baseline_traffic_id: i64,
    pub test_traffic_id: i64,
}

/// Execute an editable HTTP/HTTPS request strictly gated by `ScopePolicy` + dial-time `PinnedResolver`,
/// persisting the exchange into `store`, `blobs`, FTS5, and `EventBus`.
pub async fn replay_request(
    req: &ReplayRequest,
    policy: &ScopePolicy,
    store: &WorkspaceStore,
    blobs: Option<&BlobStore>,
    bus: Option<&EventBus>,
) -> Result<ReplayResponse, ReplayError> {
    replay_request_with_vault(req, policy, store, blobs, bus, None, "operator").await
}

/// Execute an HTTP/HTTPS replay with optional Zero-Leak `AgentVaultBroker` boundary credential
/// injection and automatic response/ledger redaction.
///
/// Any `{{vault:<key>}}` handles in headers, URL, or body are validated against `ScopePolicy`
/// AND the secret's `AccessBundle` strictly at the network boundary. Raw injected credentials
/// are NEVER persisted into SQLite FTS5, BLAKE3 blobs, or returned in `ReplayResponse`.
#[allow(clippy::too_many_arguments)]
pub async fn replay_request_with_vault(
    req: &ReplayRequest,
    policy: &ScopePolicy,
    store: &WorkspaceStore,
    blobs: Option<&BlobStore>,
    bus: Option<&EventBus>,
    vault_broker: Option<&AgentVaultBroker>,
    actor_label: &str,
) -> Result<ReplayResponse, ReplayError> {
    let injected = match vault_broker {
        Some(broker) => Some(
            broker
                .inject_http_request(
                    actor_label,
                    &req.method,
                    &req.url,
                    &req.headers,
                    &req.body,
                    policy,
                    bus,
                )
                .map_err(|e| ReplayError::PolicyDenied(e.to_string()))?,
        ),
        None => None,
    };

    let wire_url = injected
        .as_ref()
        .map_or(req.url.as_str(), |i| i.url.as_str());
    let wire_headers = injected.as_ref().map_or(&req.headers, |i| &i.headers);
    let wire_body = injected
        .as_ref()
        .map_or(req.body.as_slice(), |i| i.body.as_slice());

    let parsed = Url::parse(wire_url)
        .map_err(|e| ReplayError::InvalidUrl(req.url.clone(), e.to_string()))?;
    let scheme = parsed.scheme();
    if scheme != "http" && scheme != "https" {
        return Err(ReplayError::InvalidUrl(
            req.url.clone(),
            format!("unsupported scheme '{scheme}'"),
        ));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| ReplayError::InvalidUrl(req.url.clone(), "missing host".to_string()))?
        .to_string();
    let port = parsed
        .port_or_known_default()
        .ok_or_else(|| ReplayError::InvalidUrl(req.url.clone(), "missing port".to_string()))?;
    let host_port = format!("{host}:{port}");
    let path_and_query = match parsed.query() {
        Some(q) => format!("{}?{q}", parsed.path()),
        None => parsed.path().to_string(),
    };
    let stored_path_and_query = Url::parse(&req.url).ok().map_or_else(
        || path_and_query.clone(),
        |u| match u.query() {
            Some(q) => format!("{}?{q}", u.path()),
            None => u.path().to_string(),
        },
    );

    let risk = match req.method.to_ascii_uppercase().as_str() {
        "GET" | "HEAD" | "OPTIONS" => ActionRisk::Passive,
        _ => ActionRisk::Active,
    };
    match policy.evaluate_host(&host_port, risk) {
        PolicyDecision::Allow => {}
        PolicyDecision::Deny { reason } | PolicyDecision::RequireApproval { reason } => {
            return Err(ReplayError::PolicyDenied(reason));
        }
    }

    let resolver = PinnedResolver::from_system().map_err(|e| ReplayError::Dns(e.to_string()))?;
    let pinned = resolver
        .resolve_and_pin(policy, &host, port, risk)
        .await
        .map_err(|e| ReplayError::Dns(e.to_string()))?;
    let target_addr = *pinned
        .first()
        .ok_or_else(|| ReplayError::Dns("no pinned IP address".to_string()))?;

    let started = Instant::now();
    let tcp = TcpStream::connect(target_addr)
        .await
        .map_err(|e| ReplayError::Transport(format!("connect failed: {e}")))?;

    let mut builder = Request::builder()
        .method(req.method.as_str())
        .uri(&path_and_query);
    let mut has_host = false;
    for (k, v) in wire_headers {
        if k.eq_ignore_ascii_case("host") {
            has_host = true;
        }
        builder = builder.header(k.as_str(), v.as_str());
    }
    if !has_host {
        builder = builder.header(hyper::header::HOST, &host_port);
    }
    let hyper_req = builder
        .body(Full::new(Bytes::from(wire_body.to_vec())))
        .map_err(|e| ReplayError::Transport(e.to_string()))?;

    let upstream_resp = if scheme == "https" {
        let tls = connect_upstream_tls(tcp, &host)
            .await
            .map_err(|e| ReplayError::Transport(format!("TLS handshake failed: {e}")))?;
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
            .await
            .map_err(|e| ReplayError::Transport(e.to_string()))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        sender
            .send_request(hyper_req)
            .await
            .map_err(|e| ReplayError::Transport(e.to_string()))?
    } else {
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
            .await
            .map_err(|e| ReplayError::Transport(e.to_string()))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        sender
            .send_request(hyper_req)
            .await
            .map_err(|e| ReplayError::Transport(e.to_string()))?
    };

    let status_code = upstream_resp.status().as_u16();
    let mut resp_headers: BTreeMap<String, String> = BTreeMap::new();
    for (k, v) in upstream_resp.headers() {
        if let Ok(val) = v.to_str() {
            let key = k.as_str().to_string();
            if key.eq_ignore_ascii_case("set-cookie")
                && let Some(existing) = resp_headers.get_mut(&key)
            {
                existing.push('\n');
                existing.push_str(val);
            } else {
                resp_headers.insert(key, val.to_string());
            }
        }
    }
    let mut resp_bytes = upstream_resp
        .into_body()
        .collect()
        .await
        .map_err(|e| ReplayError::Transport(e.to_string()))?
        .to_bytes()
        .to_vec();
    let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(0);
    // Zero-Leak boundary redaction: scrub echoed injected secrets from headers (names + values),
    // compressed/decompressed payloads, binary-prefixed raw bytes, and UTF-8 body before storage/return.
    if let Some(ref inj) = injected
        && !inj.injected_handles.is_empty()
    {
        crate::redact_response_with_vault(&inj.redactor, &mut resp_headers, &mut resp_bytes);
    }
    let resp_enc = resp_headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-encoding"))
        .map(|(_, v)| v.as_str());
    let mut body_utf8 = crate::encoding::decode_body_for_text(resp_enc, &resp_bytes);
    if let Some(ref inj) = injected
        && !inj.injected_handles.is_empty()
    {
        body_utf8 = inj.redactor.redact_text(&body_utf8);
    }

    // Store ONLY the un-injected (placeholder-preserving) request headers & body in blobs/SQLite
    let req_hash = if req.body.is_empty() {
        None
    } else {
        blobs.and_then(|b| b.put(&req.body).ok())
    };
    let resp_hash = if resp_bytes.is_empty() {
        None
    } else {
        blobs.and_then(|b| b.put(&resp_bytes).ok())
    };

    let ts_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(0))
        .unwrap_or(0);
    let record = TrafficRecord {
        id: 0,
        timestamp_ms: ts_ms,
        method: req.method.to_ascii_uppercase(),
        host: host_port.clone(),
        path: stored_path_and_query.clone(),
        status_code,
        request_blob_hash: req_hash,
        response_blob_hash: resp_hash,
        request_headers_json: serde_json::to_string(&req.headers)
            .unwrap_or_else(|_| "{}".to_string()),
        response_headers_json: serde_json::to_string(&resp_headers)
            .unwrap_or_else(|_| "{}".to_string()),
    };
    let traffic_id = store
        .record_traffic_with_fts(&record, &String::from_utf8_lossy(&req.body), &body_utf8)
        .map_err(|e| ReplayError::Store(e.to_string()))?;

    let req_origin = req
        .headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("origin"))
        .map(|(_, v)| v.as_str());
    let passive_ctx = crate::passive::PassiveScanContext {
        status_code: Some(status_code),
        request_origin: req_origin,
        is_https: scheme == "https",
        set_cookie_headers: &[],
        timestamp_ms: ts_ms,
    };
    let _ = crate::passive::scan_and_persist_passive_alerts_with_context(
        store,
        traffic_id,
        &host_port,
        &stored_path_and_query,
        &resp_headers,
        &body_utf8,
        &passive_ctx,
    );
    let _ = crate::passive::extract_and_persist_sse_events(
        store,
        traffic_id,
        &resp_headers,
        &body_utf8,
        ts_ms,
    );

    if let Some(bus) = bus {
        bus.publish_with_payload(
            Actor::Operator,
            EventKind::TrafficExchangeCaptured,
            format!(
                "Replayed {} {}{} -> {} ({duration_ms}ms)",
                req.method, host_port, stored_path_and_query, status_code
            ),
            json!({
                "traffic_id": traffic_id,
                "replay": true,
                "method": req.method,
                "host": host_port,
                "path": stored_path_and_query,
                "status": status_code,
                "duration_ms": duration_ms,
                "vault_handles_injected": injected.as_ref().map_or(0, |i| i.injected_handles.len()),
            }),
        );
    }

    Ok(ReplayResponse {
        traffic_id,
        status_code,
        headers: resp_headers,
        body: resp_bytes,
        body_utf8,
        duration_ms,
    })
}

/// Replay a previously captured exchange from `WorkspaceStore` with optional header overrides.
pub async fn replay_traffic_by_id(
    traffic_id: i64,
    override_headers: &BTreeMap<String, String>,
    policy: &ScopePolicy,
    store: &WorkspaceStore,
    blobs: Option<&BlobStore>,
    bus: Option<&EventBus>,
) -> Result<ReplayResponse, ReplayError> {
    let rec = store
        .get_traffic_by_id(traffic_id)
        .map_err(|e| ReplayError::Store(e.to_string()))?
        .ok_or_else(|| ReplayError::Store(format!("traffic_id {traffic_id} not found")))?;

    let scheme = if rec.host.ends_with(":443") {
        "https"
    } else {
        "http"
    };
    let mut headers: BTreeMap<String, String> =
        serde_json::from_str(&rec.request_headers_json).unwrap_or_default();
    for (k, v) in override_headers {
        let dup_keys: Vec<String> = headers
            .keys()
            .filter(|existing| existing.eq_ignore_ascii_case(k))
            .cloned()
            .collect();
        for dk in dup_keys {
            headers.remove(&dk);
        }
        headers.insert(k.clone(), v.clone());
    }
    let body = rec
        .request_blob_hash
        .as_deref()
        .and_then(|h| blobs.and_then(|b| b.get(h).ok()))
        .unwrap_or_default();

    let req = ReplayRequest {
        method: rec.method,
        url: format!("{scheme}://{}{}", rec.host, rec.path),
        headers,
        body,
    };
    replay_request(&req, policy, store, blobs, bus).await
}

/// Replay a request under two authorization contexts and compute an IDOR/auth-bypass differential.
#[allow(clippy::too_many_arguments)]
pub async fn diff_role_replay(
    base_req: &ReplayRequest,
    baseline_role: &str,
    baseline_header: Option<(&str, &str)>,
    test_role: &str,
    test_header: Option<(&str, &str)>,
    policy: &ScopePolicy,
    store: &WorkspaceStore,
    blobs: Option<&BlobStore>,
    bus: Option<&EventBus>,
) -> Result<RoleDiffResult, ReplayError> {
    let mut req_a = base_req.clone();
    strip_auth_headers(&mut req_a.headers);
    if let Some((k, v)) = baseline_header {
        req_a.headers.insert(k.to_string(), v.to_string());
    }
    let mut req_b = base_req.clone();
    strip_auth_headers(&mut req_b.headers);
    if let Some((k, v)) = test_header {
        req_b.headers.insert(k.to_string(), v.to_string());
    }

    let resp_a = replay_request(&req_a, policy, store, blobs, bus).await?;
    let resp_b = replay_request(&req_b, policy, store, blobs, bus).await?;

    let similarity = token_jaccard_similarity(&resp_a.body_utf8, &resp_b.body_utf8);
    let status_match = resp_a.status_code == resp_b.status_code;
    // Flag potential IDOR/auth bypass when the lower-privileged / alternate role also gets HTTP 2xx
    // and receives a substantively similar payload.
    let potential_auth_bypass =
        (200..300).contains(&resp_a.status_code) && status_match && similarity >= 0.70;

    Ok(RoleDiffResult {
        baseline_role: baseline_role.to_string(),
        test_role: test_role.to_string(),
        baseline_status: resp_a.status_code,
        test_status: resp_b.status_code,
        status_match,
        baseline_len: resp_a.body.len(),
        test_len: resp_b.body.len(),
        similarity_ratio: similarity,
        potential_auth_bypass,
        baseline_traffic_id: resp_a.traffic_id,
        test_traffic_id: resp_b.traffic_id,
    })
}

fn strip_auth_headers(headers: &mut BTreeMap<String, String>) {
    let keys: Vec<String> = headers
        .keys()
        .filter(|k| k.eq_ignore_ascii_case("authorization") || k.eq_ignore_ascii_case("cookie"))
        .cloned()
        .collect();
    for k in keys {
        headers.remove(&k);
    }
}

fn token_jaccard_similarity(a: &str, b: &str) -> f64 {
    if a == b {
        return 1.0;
    }
    let set_a: std::collections::BTreeSet<&str> = a
        .split(|c: char| !c.is_alphanumeric())
        .filter(|t| !t.is_empty())
        .collect();
    let set_b: std::collections::BTreeSet<&str> = b
        .split(|c: char| !c.is_alphanumeric())
        .filter(|t| !t.is_empty())
        .collect();
    if set_a.is_empty() && set_b.is_empty() {
        return 1.0;
    }
    let inter = set_a.intersection(&set_b).count();
    let union = set_a.union(&set_b).count();
    if union == 0 {
        0.0
    } else {
        (inter as f64) / (union as f64)
    }
}

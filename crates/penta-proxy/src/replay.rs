//! HTTP Request Repeater & Multi-Role Auth Differential Replay Engine.
//!
//! Enforces `ScopePolicy` + `PinnedResolver` dial-time DNS pinning on every replay and persists
//! replayed exchanges directly into SQLite + BLAKE3 blobs + FTS5.

use std::collections::BTreeMap;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http_body_util::Full;
use hyper::Request;
use hyper_util::rt::{TokioExecutor, TokioIo};
use penta_core::{
    Actor, BlobStore, EventBus, EventKind, TrafficRecord, TrafficScheme, WorkspaceStore,
};
use penta_policy::{ActionRisk, PinnedResolver, PolicyDecision, ScopePolicy};
use penta_protect::AgentVaultBroker;
use serde::{Deserialize, Serialize};
use serde_json::json;
use thiserror::Error;
use tokio::net::TcpStream;
use url::Url;

use crate::connect_upstream_tls_alpn;
use crate::egress::{
    self, HookHttpRequest, HookHttpResponse, MAX_SSE_CAPTURE_BYTES, MAX_SSE_CAPTURE_DURATION,
    ProxyPipelineControls,
};
use crate::suite::{HttpExchange, ToolSource};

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
    #[serde(default)]
    pub http_version: HttpVersion,
}

/// Protocol a response came back over.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum HttpVersion {
    #[default]
    #[serde(rename = "HTTP/1.1")]
    Http11,
    #[serde(rename = "HTTP/2")]
    Http2,
}

/// Headers HTTP/2 forbids (RFC 9113 §8.2.2); `Host` travels as `:authority`.
const H2_FORBIDDEN_HEADERS: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-connection",
    "transfer-encoding",
    "upgrade",
    "host",
];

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

/// Optional execution context for [`replay_with_options`].
#[derive(Debug, Clone)]
pub struct ReplayOptions<'a> {
    pub blobs: Option<&'a BlobStore>,
    pub bus: Option<&'a EventBus>,
    pub vault_broker: Option<&'a AgentVaultBroker>,
    pub actor_label: &'a str,
    pub pipeline: Option<&'a ProxyPipelineControls>,
    pub tool_source: ToolSource,
    /// Offer HTTP/2 (ALPN `h2` over TLS, prior knowledge over cleartext); HTTPS servers
    /// without HTTP/2 are answered over HTTP/1.1. Ignored through an upstream proxy.
    pub http2: bool,
}

impl Default for ReplayOptions<'_> {
    fn default() -> Self {
        Self {
            blobs: None,
            bus: None,
            vault_broker: None,
            actor_label: "operator",
            pipeline: None,
            tool_source: ToolSource::Repeater,
            http2: false,
        }
    }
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

/// Execute an HTTP/HTTPS replay with live [`ProxyPipelineControls`] (Asset Intercept, Egress Pacer,
/// Leases, Identity UA, Session Jar, Hooks, bounded SSE streaming, SuiteLogger, and SiteMapTree).
pub async fn replay_with_pipeline(
    req: &ReplayRequest,
    policy: &ScopePolicy,
    store: &WorkspaceStore,
    blobs: Option<&BlobStore>,
    bus: Option<&EventBus>,
    pipeline: &ProxyPipelineControls,
) -> Result<ReplayResponse, ReplayError> {
    replay_with_options(
        req,
        policy,
        store,
        ReplayOptions {
            blobs,
            bus,
            vault_broker: None,
            actor_label: "operator",
            pipeline: Some(pipeline),
            tool_source: ToolSource::Repeater,
            http2: false,
        },
    )
    .await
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
    replay_with_options(
        req,
        policy,
        store,
        ReplayOptions {
            blobs,
            bus,
            vault_broker,
            actor_label,
            pipeline: None,
            tool_source: ToolSource::Repeater,
            http2: false,
        },
    )
    .await
}

/// Execute an HTTP/HTTPS replay with combined vault broker and [`ProxyPipelineControls`] options.
/// The workspace's session handling rules for `options.tool_source` apply to the send.
pub async fn replay_with_options(
    req: &ReplayRequest,
    policy: &ScopePolicy,
    store: &WorkspaceStore,
    options: ReplayOptions<'_>,
) -> Result<ReplayResponse, ReplayError> {
    let rules = crate::session_rules::rules_for(store, &options.tool_source, &req.url)?;
    if rules.is_empty() {
        return replay_once(req, policy, store, options).await;
    }
    crate::session_rules::replay_with_session_rules(req, policy, store, options, &rules).await
}

/// One send, without session handling rules.
pub(crate) async fn replay_once(
    req: &ReplayRequest,
    policy: &ScopePolicy,
    store: &WorkspaceStore,
    options: ReplayOptions<'_>,
) -> Result<ReplayResponse, ReplayError> {
    let orig_parsed = Url::parse(&req.url)
        .map_err(|e| ReplayError::InvalidUrl(req.url.clone(), e.to_string()))?;
    let orig_scheme = orig_parsed.scheme().to_string();
    if orig_scheme != "http" && orig_scheme != "https" {
        return Err(ReplayError::InvalidUrl(
            req.url.clone(),
            format!("unsupported scheme '{orig_scheme}'"),
        ));
    }
    let orig_host = orig_parsed
        .host_str()
        .ok_or_else(|| ReplayError::InvalidUrl(req.url.clone(), "missing host".to_string()))?
        .to_string();
    let orig_port = orig_parsed
        .port_or_known_default()
        .ok_or_else(|| ReplayError::InvalidUrl(req.url.clone(), "missing port".to_string()))?;
    let orig_host_port = format!("{orig_host}:{orig_port}");
    let orig_path_and_query = match orig_parsed.query() {
        Some(q) => format!("{}?{q}", orig_parsed.path()),
        None => orig_parsed.path().to_string(),
    };

    if options.vault_broker.is_none() {
        let initial_risk = match req.method.to_ascii_uppercase().as_str() {
            "GET" | "HEAD" | "OPTIONS" => ActionRisk::Passive,
            _ => ActionRisk::Active,
        };
        match policy.evaluate_host(&orig_host_port, initial_risk) {
            PolicyDecision::Allow => {}
            PolicyDecision::Deny { reason } | PolicyDecision::RequireApproval { reason } => {
                return Err(ReplayError::PolicyDenied(reason));
            }
        }
    }

    if let Some(pipeline) = options.pipeline {
        pipeline
            .check_asset_intercept(&orig_host_port, None)
            .map_err(ReplayError::PolicyDenied)?;
    }

    let mut working_method = req.method.clone();
    let mut working_path_and_query = orig_path_and_query.clone();
    let mut working_headers = req.headers.clone();
    let mut working_body = req.body.clone();
    let mut working_url = req.url.clone();

    if let Some(pipeline) = options.pipeline {
        let mut hook_req = HookHttpRequest {
            method: working_method,
            host: orig_host_port.clone(),
            path: working_path_and_query,
            headers: working_headers,
            body: working_body,
        };
        pipeline
            .prepare_outgoing_request(&working_url, &mut hook_req)
            .map_err(|e| ReplayError::Transport(format!("request hook error: {e}")))?;
        working_method = hook_req.method;
        working_path_and_query = hook_req.path;
        working_headers = hook_req.headers;
        working_body = hook_req.body;
        if working_path_and_query != orig_path_and_query {
            working_url = format!("{orig_scheme}://{orig_host_port}{working_path_and_query}");
        }
    }

    let injected = match options.vault_broker {
        Some(broker) => Some(
            broker
                .inject_http_request(
                    options.actor_label,
                    &working_method,
                    &working_url,
                    &working_headers,
                    &working_body,
                    policy,
                    options.bus,
                )
                .map_err(|e| ReplayError::PolicyDenied(e.to_string()))?,
        ),
        None => None,
    };

    let wire_url = injected
        .as_ref()
        .map_or(working_url.as_str(), |i| i.url.as_str());
    let wire_headers = injected.as_ref().map_or(&working_headers, |i| &i.headers);
    let wire_body = injected
        .as_ref()
        .map_or(working_body.as_slice(), |i| i.body.as_slice());

    let parsed = Url::parse(wire_url)
        .map_err(|e| ReplayError::InvalidUrl(working_url.clone(), e.to_string()))?;
    let scheme = parsed.scheme().to_string();
    if scheme != "http" && scheme != "https" {
        return Err(ReplayError::InvalidUrl(
            working_url.clone(),
            format!("unsupported scheme '{scheme}'"),
        ));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| ReplayError::InvalidUrl(working_url.clone(), "missing host".to_string()))?
        .to_string();
    let port = parsed
        .port_or_known_default()
        .ok_or_else(|| ReplayError::InvalidUrl(working_url.clone(), "missing port".to_string()))?;
    let host_port = format!("{host}:{port}");
    let path_and_query = match parsed.query() {
        Some(q) => format!("{}?{q}", parsed.path()),
        None => parsed.path().to_string(),
    };
    let stored_path_and_query = Url::parse(&working_url).ok().map_or_else(
        || path_and_query.clone(),
        |u| match u.query() {
            Some(q) => format!("{}?{q}", u.path()),
            None => u.path().to_string(),
        },
    );

    let risk = match working_method.to_ascii_uppercase().as_str() {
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

    if let Some(pipeline) = options.pipeline {
        pipeline
            .check_asset_intercept(&host_port, Some(target_addr.ip()))
            .map_err(ReplayError::PolicyDenied)?;
    }

    let _lease_guard = if let Some(pipeline) = options.pipeline {
        pipeline
            .acquire_lease(&host_port, options.actor_label)
            .map_err(ReplayError::PolicyDenied)?
    } else {
        None
    };

    if let Some(pipeline) = options.pipeline {
        pipeline.pace_egress(&host_port).await;
    }

    let upstream_proxy = if let Some(pipeline) = options.pipeline {
        pipeline
            .select_upstream_proxy()
            .map_err(ReplayError::Transport)?
    } else {
        None
    };

    egress::validate_request_target_path(&path_and_query)
        .map_err(|e| ReplayError::InvalidUrl(working_url.clone(), e))?;

    const REPLAY_CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

    let started = Instant::now();
    let (tcp, wire_uri, proxy_auth_hdr) = if let Some(ref proxy_entry) = upstream_proxy {
        if proxy_entry.scheme() != "http" || scheme == "https" {
            return Err(ReplayError::Transport(format!(
                "upstream proxy '{}' scheme '{}' is unsupported for this HTTP/1 flow",
                proxy_entry.masked_display(),
                proxy_entry.scheme()
            )));
        }
        let Some(pipeline) = options.pipeline else {
            return Err(ReplayError::Transport(
                "missing pipeline controls for upstream proxy pinning".to_string(),
            ));
        };
        let pinned_proxy_addr = pipeline
            .resolve_and_pin_upstream_proxy(&resolver, policy, proxy_entry)
            .await
            .map_err(ReplayError::PolicyDenied)?;
        let tcp = match tokio::time::timeout(
            REPLAY_CONNECT_TIMEOUT,
            TcpStream::connect(pinned_proxy_addr),
        )
        .await
        {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => {
                if let Some(pipeline) = options.pipeline
                    && let Some(ref sel) = pipeline.upstream_proxies
                {
                    sel.mark_healthy(proxy_entry.id(), false);
                }
                return Err(ReplayError::Transport(format!(
                    "upstream proxy connect failed: {e}"
                )));
            }
            Err(_) => {
                if let Some(pipeline) = options.pipeline
                    && let Some(ref sel) = pipeline.upstream_proxies
                {
                    sel.mark_healthy(proxy_entry.id(), false);
                }
                return Err(ReplayError::Transport(
                    "upstream proxy connect timed out".to_string(),
                ));
            }
        };
        (
            tcp,
            format!("http://{host_port}{path_and_query}"),
            proxy_entry.proxy_authorization_header(),
        )
    } else {
        let tcp = tokio::time::timeout(REPLAY_CONNECT_TIMEOUT, TcpStream::connect(target_addr))
            .await
            .map_err(|_| ReplayError::Transport("connect timed out".to_string()))?
            .map_err(|e| ReplayError::Transport(format!("connect failed: {e}")))?;
        (tcp, path_and_query.clone(), None)
    };

    let build_request = |h2: bool| {
        let host_header = wire_headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("host"))
            .map(|(_, v)| v.clone());
        let uri = if h2 {
            let authority = host_header.as_deref().unwrap_or(&host_port);
            format!("{scheme}://{authority}{path_and_query}")
        } else {
            wire_uri.clone()
        };
        let mut builder = Request::builder().method(working_method.as_str()).uri(&uri);
        for (k, v) in wire_headers {
            let forbidden = h2
                && (H2_FORBIDDEN_HEADERS
                    .iter()
                    .any(|h| k.eq_ignore_ascii_case(h))
                    || (k.eq_ignore_ascii_case("te") && !v.eq_ignore_ascii_case("trailers")));
            if !forbidden {
                builder = builder.header(k.as_str(), v.as_str());
            }
        }
        if !h2 && host_header.is_none() {
            builder = builder.header(hyper::header::HOST, &host_port);
        }
        if let Some(auth_val) = &proxy_auth_hdr {
            builder = builder.header("Proxy-Authorization", auth_val.as_str());
        }
        builder
            .body(Full::new(Bytes::from(wire_body.to_vec())))
            .map_err(|e| ReplayError::Transport(e.to_string()))
    };
    let offer_h2 = options.http2 && upstream_proxy.is_none();

    let (upstream_resp, http_version) = if scheme == "https" {
        let alpn: &[&[u8]] = if offer_h2 { &[b"h2", b"http/1.1"] } else { &[] };
        let tls = connect_upstream_tls_alpn(tcp, &host, alpn)
            .await
            .map_err(|e| ReplayError::Transport(format!("TLS handshake failed: {e}")))?;
        if tls.get_ref().1.alpn_protocol() == Some(b"h2") {
            (
                send_h2(tls, build_request(true)?).await?,
                HttpVersion::Http2,
            )
        } else {
            (
                send_h1(tls, build_request(false)?).await?,
                HttpVersion::Http11,
            )
        }
    } else if offer_h2 {
        (
            send_h2(tcp, build_request(true)?).await?,
            HttpVersion::Http2,
        )
    } else {
        (
            send_h1(tcp, build_request(false)?).await?,
            HttpVersion::Http11,
        )
    };

    let mut status_code = upstream_resp.status().as_u16();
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
    let (sse_max_bytes, sse_duration) = options
        .pipeline
        .map_or((MAX_SSE_CAPTURE_BYTES, MAX_SSE_CAPTURE_DURATION), |p| {
            (p.sse_capture_max_bytes, p.sse_capture_duration)
        });
    let mut resp_bytes = if egress::is_sse_response(&resp_headers) {
        egress::read_sse_body_bounded(upstream_resp.into_body(), sse_max_bytes, sse_duration)
            .await
            .map_err(ReplayError::Transport)?
            .bytes
    } else {
        let (resp_parts, resp_body) = upstream_resp.into_parts();
        match tokio::time::timeout(
            REPLAY_REQUEST_TIMEOUT,
            crate::read_incoming_body_bounded(
                &resp_parts.headers,
                resp_body,
                crate::MAX_PROXY_BODY_BYTES,
            ),
        )
        .await
        {
            Ok(Ok(bytes)) => bytes,
            Ok(Err(crate::BoundedBodyError::TooLarge { limit })) => {
                return Err(ReplayError::Transport(format!(
                    "upstream response body exceeded maximum allowed size of {limit} bytes"
                )));
            }
            Ok(Err(crate::BoundedBodyError::ReadFailed(err))) => {
                return Err(ReplayError::Transport(err));
            }
            Err(_) => {
                return Err(ReplayError::Transport(
                    "upstream response body read timed out".to_string(),
                ));
            }
        }
    };
    let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(0);
    if let Some(pipeline) = options.pipeline {
        pipeline.record_egress_status(&host_port, status_code);
    }

    // Zero-Leak boundary redaction: scrub echoed injected secrets from headers (names + values),
    // compressed/decompressed payloads, binary-prefixed raw bytes, and UTF-8 body before hooks/storage/return.
    if let Some(ref inj) = injected
        && !inj.injected_handles.is_empty()
    {
        crate::redact_response_with_vault(&inj.redactor, &mut resp_headers, &mut resp_bytes);
    }

    let ts_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(0))
        .unwrap_or(0);

    if let Some(pipeline) = options.pipeline {
        let mut hook_resp = HookHttpResponse {
            method: working_method.clone(),
            host: host_port.clone(),
            path: stored_path_and_query.clone(),
            status_code,
            headers: resp_headers,
            body: resp_bytes,
        };
        pipeline
            .process_incoming_response(&host, &mut hook_resp, ts_ms)
            .map_err(|e| ReplayError::Transport(format!("response hook error: {e}")))?;
        status_code = hook_resp.status_code;
        resp_headers = hook_resp.headers;
        resp_bytes = hook_resp.body;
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
    let req_hash = if working_body.is_empty() {
        None
    } else {
        options.blobs.and_then(|b| b.put(&working_body).ok())
    };
    let resp_hash = if resp_bytes.is_empty() {
        None
    } else {
        options.blobs.and_then(|b| b.put(&resp_bytes).ok())
    };

    let record = TrafficRecord {
        id: 0,
        timestamp_ms: ts_ms,
        method: working_method.to_ascii_uppercase(),
        host: host_port.clone(),
        path: stored_path_and_query.clone(),
        status_code,
        request_blob_hash: req_hash,
        response_blob_hash: resp_hash,
        request_headers_json: serde_json::to_string(&working_headers)
            .unwrap_or_else(|_| "{}".to_string()),
        response_headers_json: serde_json::to_string(&resp_headers)
            .unwrap_or_else(|_| "{}".to_string()),
        scheme: TrafficScheme::from_scheme(&scheme),
        tool: options.tool_source.traffic_tool(),
    };
    let traffic_id = store
        .record_traffic_timed(
            &record,
            &String::from_utf8_lossy(&working_body),
            &body_utf8,
            Some(duration_ms),
        )
        .map_err(|e| ReplayError::Store(e.to_string()))?;

    let req_origin = working_headers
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

    if let Some(pipeline) = options.pipeline
        && (pipeline.suite_logger.is_some() || pipeline.site_map.is_some())
    {
        let exchange = HttpExchange {
            id: Some(traffic_id.to_string()),
            timestamp_ms: ts_ms,
            scheme: scheme.clone(),
            host: host.clone(),
            port,
            method: working_method.to_ascii_uppercase(),
            path: stored_path_and_query.clone(),
            request_headers: working_headers,
            request_body: working_body,
            status_code: Some(status_code),
            response_headers: resp_headers.clone(),
            response_body: resp_bytes.clone(),
            duration_ms,
        };
        pipeline.record_suite_exchange(options.tool_source, &exchange, policy, None);
    }

    if let Some(bus) = options.bus {
        bus.publish_with_payload(
            Actor::Operator,
            EventKind::TrafficExchangeCaptured,
            format!(
                "Replayed {} {}{} -> {} ({duration_ms}ms)",
                working_method, host_port, stored_path_and_query, status_code
            ),
            json!({
                "traffic_id": traffic_id,
                "replay": true,
                "method": working_method,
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
        http_version,
    })
}

const REPLAY_REQUEST_TIMEOUT: Duration = Duration::from_secs(60);

async fn send_h1<S>(
    io: S,
    req: Request<Full<Bytes>>,
) -> Result<hyper::Response<hyper::body::Incoming>, ReplayError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(io))
        .await
        .map_err(|e| ReplayError::Transport(e.to_string()))?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    tokio::time::timeout(REPLAY_REQUEST_TIMEOUT, sender.send_request(req))
        .await
        .map_err(|_| ReplayError::Transport("upstream request timed out".to_string()))?
        .map_err(|e| ReplayError::Transport(e.to_string()))
}

async fn send_h2<S>(
    io: S,
    req: Request<Full<Bytes>>,
) -> Result<hyper::Response<hyper::body::Incoming>, ReplayError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (mut sender, conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(io))
            .await
            .map_err(|e| ReplayError::Transport(format!("HTTP/2 handshake failed: {e}")))?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    tokio::time::timeout(REPLAY_REQUEST_TIMEOUT, sender.send_request(req))
        .await
        .map_err(|_| ReplayError::Transport("upstream request timed out".to_string()))?
        .map_err(|e| ReplayError::Transport(format!("HTTP/2 request failed: {e}")))
}

/// How [`replay_following_redirects`] treats a 3xx response that carries a `Location` header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RedirectMode {
    /// Return the redirect response as-is.
    #[default]
    Never,
    /// Follow only while the next URL keeps the same hostname.
    SameHost,
    /// Follow every redirect, up to the hop limit.
    Always,
}

/// Upper bound on redirects followed for one send, whatever the caller asks for.
pub const MAX_REDIRECT_HOPS: usize = 20;

/// Why a redirect chain ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RedirectStop {
    /// The last response is not a redirect.
    Final,
    /// The last response is a redirect, and the mode is [`RedirectMode::Never`].
    NotFollowed,
    /// The next hop changes hostname under [`RedirectMode::SameHost`].
    CrossHost,
    /// Following the next redirect would exceed the hop limit.
    HopLimit,
    /// The `Location` header is not a usable HTTP or HTTPS URL.
    InvalidLocation,
    /// A later hop failed; see [`RedirectChain::error`].
    Failed,
}

/// One request/response pair of a redirect chain. Every hop is recorded as its own traffic row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedirectHop {
    pub method: String,
    pub url: String,
    pub response: ReplayResponse,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedirectChain {
    /// Hops in send order; never empty.
    pub hops: Vec<RedirectHop>,
    pub stop: RedirectStop,
    /// Error of the hop that failed when `stop` is [`RedirectStop::Failed`].
    pub error: Option<String>,
}

/// Replay `req`, then follow redirects according to `mode`, following at most `max_hops`
/// redirects (clamped to [`MAX_REDIRECT_HOPS`]). Each hop goes through [`replay_with_options`],
/// so scope policy, DNS pinning and traffic recording apply to every hop.
///
/// A failure on the first request is returned as an error; a failure on a later hop ends the
/// chain with [`RedirectStop::Failed`] so the hops already sent stay visible.
pub async fn replay_following_redirects(
    req: &ReplayRequest,
    policy: &ScopePolicy,
    store: &WorkspaceStore,
    options: ReplayOptions<'_>,
    mode: RedirectMode,
    max_hops: usize,
) -> Result<RedirectChain, ReplayError> {
    let max_hops = max_hops.min(MAX_REDIRECT_HOPS);
    let mut current = req.clone();
    let mut hops: Vec<RedirectHop> = Vec::new();
    loop {
        let response = match replay_with_options(&current, policy, store, options.clone()).await {
            Ok(response) => response,
            Err(err) if hops.is_empty() => return Err(err),
            Err(err) => {
                return Ok(RedirectChain {
                    hops,
                    stop: RedirectStop::Failed,
                    error: Some(err.to_string()),
                });
            }
        };
        let location = redirect_location(&response).map(str::to_string);
        let status = response.status_code;
        hops.push(RedirectHop {
            method: current.method.clone(),
            url: current.url.clone(),
            response,
        });
        let stop = match location {
            None => RedirectStop::Final,
            Some(_) if mode == RedirectMode::Never => RedirectStop::NotFollowed,
            Some(location) => match next_redirect_request(&current, status, &location) {
                None => RedirectStop::InvalidLocation,
                Some((_, same_host)) if mode == RedirectMode::SameHost && !same_host => {
                    RedirectStop::CrossHost
                }
                Some(_) if hops.len() > max_hops => RedirectStop::HopLimit,
                Some((next, _)) => {
                    current = next;
                    continue;
                }
            },
        };
        return Ok(RedirectChain {
            hops,
            stop,
            error: None,
        });
    }
}

fn redirect_location(response: &ReplayResponse) -> Option<&str> {
    if !matches!(response.status_code, 301 | 302 | 303 | 307 | 308) {
        return None;
    }
    response
        .headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("location"))
        .map(|(_, v)| v.trim())
        .filter(|v| !v.is_empty())
}

/// Build the request for the next hop and report whether it keeps the hostname.
/// 303, and 301/302 after POST, become a bodiless GET (HEAD stays HEAD); 307/308 resend as-is.
/// `Host` is dropped so it follows the new URL; credentials are dropped when the host changes.
fn next_redirect_request(
    current: &ReplayRequest,
    status: u16,
    location: &str,
) -> Option<(ReplayRequest, bool)> {
    let base = Url::parse(&current.url).ok()?;
    let next = base.join(location).ok()?;
    if !matches!(next.scheme(), "http" | "https") || next.host_str().is_none() {
        return None;
    }
    let same_host = next
        .host_str()
        .zip(base.host_str())
        .is_some_and(|(a, b)| a.eq_ignore_ascii_case(b));
    let method = current.method.to_ascii_uppercase();
    let to_get =
        status == 303 && method != "HEAD" || matches!(status, 301 | 302) && method == "POST";
    let mut headers = current.headers.clone();
    headers.retain(|name, _| {
        let name = name.to_ascii_lowercase();
        let framing = matches!(
            name.as_str(),
            "content-length" | "content-type" | "transfer-encoding"
        );
        let credential = matches!(
            name.as_str(),
            "authorization" | "cookie" | "proxy-authorization"
        );
        name != "host" && !(to_get && framing) && !(credential && !same_host)
    });
    let mut next_url = next;
    next_url.set_fragment(None);
    Some((
        ReplayRequest {
            method: if to_get {
                "GET".to_string()
            } else {
                current.method.clone()
            },
            url: next_url.to_string(),
            headers,
            body: if to_get {
                Vec::new()
            } else {
                current.body.clone()
            },
        },
        same_host,
    ))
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
    options: ReplayOptions<'_>,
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

    let resp_a = replay_with_options(&req_a, policy, store, options.clone()).await?;
    let resp_b = replay_with_options(&req_b, policy, store, options).await?;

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

pub(crate) fn token_jaccard_similarity(a: &str, b: &str) -> f64 {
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

#[cfg(test)]
mod redirect_tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    /// Local server: `/same` → `/middle` → `http://127.0.0.1:<port>/final`; `/cross` →
    /// `http://localhost:<port>/final`; `/loop/<n>` → `/loop/<n+1>` forever; `/final` → 200.
    async fn start_redirect_server() -> std::io::Result<std::net::SocketAddr> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let port = addr.port();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0_u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]).to_string();
                    let path = req.split_whitespace().nth(1).unwrap_or("/").to_string();
                    let location = match path.as_str() {
                        "/same" => Some("/middle".to_string()),
                        "/middle" => Some(format!("http://127.0.0.1:{port}/final")),
                        "/cross" => Some(format!("http://localhost:{port}/final")),
                        p if p.starts_with("/loop/") => {
                            let n: u32 = p["/loop/".len()..].parse().unwrap_or(0);
                            Some(format!("/loop/{}", n + 1))
                        }
                        _ => None,
                    };
                    let resp = match location {
                        Some(loc) => format!(
                            "HTTP/1.1 302 Found\r\nLocation: {loc}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        ),
                        None => {
                            "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\ndone"
                                .to_string()
                        }
                    };
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });
        Ok(addr)
    }

    async fn send(
        addr: std::net::SocketAddr,
        path: &str,
        mode: RedirectMode,
        max_hops: usize,
    ) -> Result<(RedirectChain, WorkspaceStore), Box<dyn std::error::Error>> {
        let store = WorkspaceStore::open_in_memory()?;
        let policy = ScopePolicy::new(
            vec![addr.to_string(), format!("localhost:{}", addr.port())],
            vec![],
            true,
        );
        let req = ReplayRequest {
            method: "GET".to_string(),
            url: format!("http://{addr}{path}"),
            headers: BTreeMap::new(),
            body: Vec::new(),
        };
        let chain = replay_following_redirects(
            &req,
            &policy,
            &store,
            ReplayOptions::default(),
            mode,
            max_hops,
        )
        .await?;
        Ok((chain, store))
    }

    fn statuses(chain: &RedirectChain) -> Vec<u16> {
        chain.hops.iter().map(|h| h.response.status_code).collect()
    }

    #[tokio::test]
    async fn never_returns_the_redirect() -> Result<(), Box<dyn std::error::Error>> {
        let addr = start_redirect_server().await?;
        let (chain, _) = send(addr, "/same", RedirectMode::Never, 10).await?;
        assert_eq!(statuses(&chain), vec![302]);
        assert_eq!(chain.stop, RedirectStop::NotFollowed);
        Ok(())
    }

    #[tokio::test]
    async fn same_host_follows_on_host_and_stops_cross_host()
    -> Result<(), Box<dyn std::error::Error>> {
        let addr = start_redirect_server().await?;
        let (chain, store) = send(addr, "/same", RedirectMode::SameHost, 10).await?;
        assert_eq!(statuses(&chain), vec![302, 302, 200]);
        assert_eq!(chain.stop, RedirectStop::Final);
        assert_eq!(chain.hops[2].url, format!("http://{addr}/final"));
        assert_eq!(chain.hops[2].response.body_utf8, "done");
        for id in chain.hops.iter().map(|h| h.response.traffic_id) {
            assert!(store.get_traffic_by_id(id)?.is_some(), "hop {id} recorded");
        }

        let (chain, _) = send(addr, "/cross", RedirectMode::SameHost, 10).await?;
        assert_eq!(statuses(&chain), vec![302]);
        assert_eq!(chain.stop, RedirectStop::CrossHost);
        Ok(())
    }

    #[tokio::test]
    async fn always_follows_cross_host_and_enforces_hop_limit()
    -> Result<(), Box<dyn std::error::Error>> {
        let addr = start_redirect_server().await?;
        let (chain, _) = send(addr, "/cross", RedirectMode::Always, 10).await?;
        assert_eq!(statuses(&chain), vec![302, 200]);
        assert_eq!(chain.stop, RedirectStop::Final);
        assert_eq!(
            chain.hops[1].url,
            format!("http://localhost:{}/final", addr.port())
        );

        let (chain, _) = send(addr, "/loop/0", RedirectMode::Always, 3).await?;
        assert_eq!(
            chain.hops.len(),
            4,
            "first request plus three followed redirects"
        );
        assert_eq!(chain.stop, RedirectStop::HopLimit);
        assert!(chain.hops[3].url.ends_with("/loop/3"));
        Ok(())
    }

    #[test]
    fn post_redirect_becomes_bodiless_get_and_drops_cross_host_credentials()
    -> Result<(), Box<dyn std::error::Error>> {
        let req = ReplayRequest {
            method: "POST".to_string(),
            url: "http://a.test/login".to_string(),
            headers: BTreeMap::from([
                ("Host".to_string(), "a.test".to_string()),
                ("Content-Type".to_string(), "text/plain".to_string()),
                ("Cookie".to_string(), "s=1".to_string()),
            ]),
            body: b"x=1".to_vec(),
        };
        let (next, same_host) = next_redirect_request(&req, 302, "http://b.test/home#top")
            .ok_or("expected a next request")?;
        assert!(!same_host);
        assert_eq!(next.method, "GET");
        assert_eq!(next.url, "http://b.test/home");
        assert!(next.body.is_empty());
        assert!(next.headers.is_empty());

        let (next, same_host) =
            next_redirect_request(&req, 307, "/again").ok_or("expected a next request")?;
        assert!(same_host);
        assert_eq!(next.method, "POST");
        assert_eq!(next.body, b"x=1");
        assert_eq!(
            next.headers.len(),
            2,
            "keeps Content-Type and Cookie, drops Host"
        );
        assert!(next_redirect_request(&req, 302, "ftp://a.test/x").is_none());
        Ok(())
    }
}

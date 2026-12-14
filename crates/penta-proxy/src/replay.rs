//! HTTP Request Repeater & Multi-Role Auth Differential Replay Engine.
//!
//! Enforces `ScopePolicy` + `PinnedResolver` dial-time DNS pinning on every replay and persists
//! replayed exchanges directly into SQLite + BLAKE3 blobs + FTS5.

use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http_body_util::Full;
use hyper::Request;
use hyper_util::rt::{TokioExecutor, TokioIo};
use penta_core::{
    Actor, BlobStore, EventBus, EventKind, HeaderList, TrafficRecord, TrafficScheme, WorkspaceStore,
};
use penta_policy::{ActionRisk, PinnedResolver, PolicyDecision, ScopePolicy};
use penta_protect::AgentVaultBroker;
use serde::{Deserialize, Serialize};
use serde_json::json;
use thiserror::Error;
use tokio::net::TcpStream;
use url::Url;

use crate::ca::UpstreamTlsConfig;
use crate::egress::{
    self, HookHttpRequest, HookHttpResponse, MAX_SSE_CAPTURE_BYTES, MAX_SSE_CAPTURE_DURATION,
    ProxyPipelineControls,
};
use crate::routing::{ListenerRouting, UpstreamProxy};
use crate::suite::{HttpExchange, ToolSource};
use crate::{connect_upstream_tls_alpn, connect_upstream_tls_with_config_alpn};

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
    pub headers: HeaderList,
    #[serde(default)]
    pub body: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplayResponse {
    pub traffic_id: i64,
    pub status_code: u16,
    pub headers: HeaderList,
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
    /// without HTTP/2 are answered over HTTP/1.1. Not offered when plain HTTP is forwarded in
    /// absolute form through an HTTP upstream proxy.
    pub http2: bool,
    /// The listener's upstream proxy rules; a matching destination is dialed through its proxy
    /// (HTTP CONNECT or SOCKS5) instead of directly.
    pub routing: Option<&'a ListenerRouting>,
    /// Optional upstream TLS client certificate (mTLS) and extra trusted root CAs.
    pub upstream_tls: Option<&'a UpstreamTlsConfig>,
    /// While following redirects, send the cookies a response sets on to the next hop on the
    /// same host ([`replay_following_redirects`]).
    pub redirect_cookies: bool,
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
            routing: None,
            upstream_tls: None,
            redirect_cookies: true,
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
            routing: None,
            upstream_tls: None,
            redirect_cookies: true,
        },
    )
    .await
}

/// Execute an HTTP/HTTPS replay using a custom [`UpstreamTlsConfig`] (e.g., mTLS client
/// certificate and/or private trusted root CA).
pub async fn replay_with_tls(
    req: &ReplayRequest,
    policy: &ScopePolicy,
    store: &WorkspaceStore,
    blobs: Option<&BlobStore>,
    bus: Option<&EventBus>,
    upstream_tls: &UpstreamTlsConfig,
) -> Result<ReplayResponse, ReplayError> {
    replay_with_options(
        req,
        policy,
        store,
        ReplayOptions {
            blobs,
            bus,
            upstream_tls: Some(upstream_tls),
            ..ReplayOptions::default()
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
            routing: None,
            upstream_tls: None,
            redirect_cookies: true,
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
        match policy.evaluate_url(&req.url, initial_risk) {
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
    match policy.evaluate_url(wire_url, risk) {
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

    // The listener's rules come first, as in the proxy; the legacy pool applies otherwise.
    let routed = options
        .routing
        .and_then(|routing| routing.upstream_for(&host, port))
        .cloned();
    let pooled = match options.pipeline {
        Some(pipeline) if routed.is_none() => pipeline
            .select_upstream_proxy()
            .map_err(ReplayError::Transport)?
            .map(|entry| (pipeline, entry)),
        _ => None,
    };

    egress::validate_request_target_path(&path_and_query)
        .map_err(|e| ReplayError::InvalidUrl(working_url.clone(), e))?;

    const REPLAY_CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

    let https = scheme == "https";
    let started = Instant::now();
    let (tcp, via) = if let Some(proxy) = routed {
        let tcp = proxy
            .dial(&host, port, https)
            .await
            .map_err(|e| ReplayError::Transport(format!("upstream proxy {proxy} failed: {e}")))?;
        (tcp, Some(proxy))
    } else if let Some((pipeline, entry)) = &pooled {
        let proxy = UpstreamProxy::from_url(entry.url()).map_err(|e| {
            ReplayError::Transport(format!("upstream proxy '{}': {e}", entry.masked_display()))
        })?;
        let pinned_proxy_addr = pipeline
            .resolve_and_pin_upstream_proxy(&resolver, policy, entry)
            .await
            .map_err(ReplayError::PolicyDenied)?;
        let connected = match tokio::time::timeout(
            REPLAY_CONNECT_TIMEOUT,
            TcpStream::connect(pinned_proxy_addr),
        )
        .await
        {
            Ok(Ok(tcp)) => proxy.dial_on(tcp, &host, port, https).await,
            Ok(Err(e)) => Err(e),
            Err(_) => Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "connect timed out",
            )),
        };
        let tcp = connected.map_err(|e| {
            if let Some(sel) = &pipeline.upstream_proxies {
                sel.mark_healthy(entry.id(), false);
            }
            ReplayError::Transport(format!(
                "upstream proxy '{}' failed: {e}",
                entry.masked_display()
            ))
        })?;
        (tcp, Some(proxy))
    } else {
        let tcp = tokio::time::timeout(REPLAY_CONNECT_TIMEOUT, TcpStream::connect(target_addr))
            .await
            .map_err(|_| ReplayError::Transport("connect timed out".to_string()))?
            .map_err(|e| ReplayError::Transport(format!("connect failed: {e}")))?;
        (tcp, None)
    };
    // Plain HTTP through an HTTP proxy is an absolute-form request on the proxy connection;
    // everything else runs over a tunnel to the destination.
    let absolute_form = via
        .as_ref()
        .is_some_and(|proxy| proxy.forwards_absolute_form(https));
    let (wire_uri, proxy_auth_hdr) = match &via {
        Some(proxy) if absolute_form => (
            format!("http://{host_port}{path_and_query}"),
            proxy.proxy_authorization(),
        ),
        _ => (path_and_query.clone(), None),
    };

    let build_request = |h2: bool| {
        let host_header = wire_headers.get("host");
        let uri = if h2 {
            let authority = host_header.unwrap_or(&host_port);
            format!("{scheme}://{authority}{path_and_query}")
        } else {
            wire_uri.clone()
        };
        let mut builder = Request::builder().method(working_method.as_str()).uri(&uri);
        for (k, v) in wire_headers.iter() {
            let forbidden = h2
                && (H2_FORBIDDEN_HEADERS
                    .iter()
                    .any(|h| k.eq_ignore_ascii_case(h))
                    || (k.eq_ignore_ascii_case("te") && !v.eq_ignore_ascii_case("trailers")));
            if !forbidden {
                builder = builder.header(k, v);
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
    let offer_h2 = options.http2 && !absolute_form;

    let mut upstream_cert_error = None;
    let (upstream_resp, http_version) = if scheme == "https" {
        let alpn: &[&[u8]] = if offer_h2 { &[b"h2", b"http/1.1"] } else { &[] };
        let connected = match options.upstream_tls {
            Some(tls_cfg) if !tls_cfg.is_empty() => {
                connect_upstream_tls_with_config_alpn(tcp, &host, alpn, tls_cfg).await
            }
            _ => connect_upstream_tls_alpn(tcp, &host, alpn).await,
        }
        .map_err(|e| ReplayError::Transport(format!("TLS handshake failed: {e}")))?;
        upstream_cert_error = connected.cert_error;
        crate::upstream_tls::guard_secrets_on_unverified_tls(
            upstream_cert_error.as_deref(),
            injected
                .as_ref()
                .map_or(&[][..], |inj| inj.injected_handles.as_slice()),
            &host_port,
            options.bus,
        )
        .map_err(ReplayError::PolicyDenied)?;
        let tls = connected.stream;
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
    let mut resp_headers = crate::capture_headers(upstream_resp.headers());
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

    let mut body_utf8 = crate::encoding::decode_body_for_text(
        resp_headers.get_joined("content-encoding").as_deref(),
        &resp_bytes,
    );
    if let Some(ref inj) = injected
        && !inj.injected_handles.is_empty()
    {
        body_utf8 = inj.redactor.redact_text(&body_utf8);
    }

    // Store ONLY the un-injected (placeholder-preserving) request headers & body in blobs/SQLite
    // Pinned from writing the bodies until the row names them (see `penta_core::blobs::pin`).
    let blob_pin = penta_core::blobs::pin();
    let req_hash = if working_body.is_empty() {
        None
    } else {
        options
            .blobs
            .and_then(|b| b.put(&working_body, &blob_pin).ok())
    };
    let resp_hash = if resp_bytes.is_empty() {
        None
    } else {
        options
            .blobs
            .and_then(|b| b.put(&resp_bytes, &blob_pin).ok())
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
        request_headers_json: working_headers.to_json(),
        response_headers_json: resp_headers.to_json(),
        scheme: TrafficScheme::from_scheme(&scheme),
        tool: options.tool_source.traffic_tool(),
        http_version: match http_version {
            HttpVersion::Http11 => "HTTP/1.1",
            HttpVersion::Http2 => "HTTP/2",
        }
        .to_string(),
        state: penta_core::TrafficState::Complete,
        state_reason: String::new(),
    };
    let recorded = store.record_traffic_timed(
        &record,
        &String::from_utf8_lossy(&working_body),
        &body_utf8,
        Some(duration_ms),
    );
    drop(blob_pin);
    let traffic_id = recorded.map_err(|e| ReplayError::Store(e.to_string()))?;
    if let Some(err) = upstream_cert_error.as_deref() {
        crate::note_unverified_tls(store, traffic_id, err);
    }

    let req_origin = working_headers.get("origin");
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
    /// Follow only while the next URL keeps the same origin: scheme, host and port.
    SameHost,
    /// Follow only while the next URL is in the workspace scope.
    InScope,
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
    /// The next hop changes origin (scheme, host or port) under [`RedirectMode::SameHost`].
    CrossHost,
    /// The next hop is out of the workspace scope under [`RedirectMode::InScope`].
    OutOfScope,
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

/// What the first request of [`replay_following_redirects`] puts on the wire.
#[derive(Debug, Clone, Copy)]
pub enum ReplayInput<'a> {
    /// Sent through [`replay_with_options`]: framing headers are computed from the body, and
    /// session rules and pipeline hooks apply.
    Framed(&'a ReplayRequest),
    /// `raw` is written unchanged to the origin of `url` over HTTP/1.x: request line (version
    /// included), header lines as typed (names, case, order, repeats, `Content-Length` and
    /// `Transfer-Encoding`) and body. Scope and DNS pinning still apply; session rules and
    /// pipeline hooks do not.
    Verbatim { url: &'a str, raw: &'a [u8] },
}

/// Send `input`, then follow redirects according to `mode`, following at most `max_hops`
/// redirects (clamped to [`MAX_REDIRECT_HOPS`]). Each redirect goes through
/// [`replay_with_options`], so scope policy, DNS pinning and traffic recording apply to every
/// hop. Cookies a response sets are sent on to the next hop when it stays on the same host,
/// unless `options.redirect_cookies` is off.
///
/// A failure on the first request is returned as an error; a failure on a later hop ends the
/// chain with [`RedirectStop::Failed`] so the hops already sent stay visible.
pub async fn replay_following_redirects(
    input: ReplayInput<'_>,
    policy: &ScopePolicy,
    store: &WorkspaceStore,
    options: ReplayOptions<'_>,
    mode: RedirectMode,
    max_hops: usize,
) -> Result<RedirectChain, ReplayError> {
    let max_hops = max_hops.min(MAX_REDIRECT_HOPS);
    let (mut current, mut response) = match input {
        ReplayInput::Framed(req) => (
            req.clone(),
            replay_with_options(req, policy, store, options.clone()).await?,
        ),
        ReplayInput::Verbatim { url, raw } => {
            crate::raw_http::send_verbatim(url, raw, policy, store, &options).await?
        }
    };
    let mut hops: Vec<RedirectHop> = Vec::new();
    loop {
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
                Some((_, same_origin)) if mode == RedirectMode::SameHost && !same_origin => {
                    RedirectStop::CrossHost
                }
                Some((next, _))
                    if mode == RedirectMode::InScope
                        && !matches!(
                            policy.evaluate_url(&next.url, ActionRisk::Passive),
                            PolicyDecision::Allow
                        ) =>
                {
                    RedirectStop::OutOfScope
                }
                Some(_) if hops.len() > max_hops => RedirectStop::HopLimit,
                Some((mut next, same_origin)) => {
                    if same_origin
                        && options.redirect_cookies
                        && let Some(last) = hops.last()
                    {
                        let secure_ok = next.url.starts_with("https:");
                        carry_set_cookies(&mut next.headers, &last.response.headers, secure_ok);
                    }
                    current = next;
                    match replay_with_options(&current, policy, store, options.clone()).await {
                        Ok(next_response) => {
                            response = next_response;
                            continue;
                        }
                        Err(err) => {
                            return Ok(RedirectChain {
                                hops,
                                stop: RedirectStop::Failed,
                                error: Some(err.to_string()),
                            });
                        }
                    }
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

/// Merge the `name=value` of every `Set-Cookie` in `response` into one `Cookie` header of
/// `headers`; a cookie set again replaces the earlier value, new names are appended. A
/// `Secure` cookie is carried only when `secure_ok` (the next hop is https).
fn carry_set_cookies(headers: &mut HeaderList, response: &HeaderList, secure_ok: bool) {
    let set: Vec<(&str, &str)> = response
        .get_all("set-cookie")
        .filter(|line| {
            secure_ok
                || !line
                    .split(';')
                    .skip(1)
                    .any(|attr| attr.trim().eq_ignore_ascii_case("secure"))
        })
        .filter_map(|line| line.split(';').next()?.split_once('='))
        .map(|(name, value)| (name.trim(), value.trim()))
        .filter(|(name, _)| !name.is_empty())
        .collect();
    if set.is_empty() {
        return;
    }
    let mut jar: Vec<(String, String)> = headers
        .get_all("cookie")
        .flat_map(|line| line.split(';'))
        .filter_map(|pair| pair.split_once('='))
        .map(|(name, value)| (name.trim().to_string(), value.trim().to_string()))
        .collect();
    for (name, value) in set {
        match jar.iter_mut().find(|(known, _)| known == name) {
            Some(slot) => value.clone_into(&mut slot.1),
            None => jar.push((name.to_string(), value.to_string())),
        }
    }
    let cookie = jar
        .iter()
        .map(|(name, value)| format!("{name}={value}"))
        .collect::<Vec<_>>()
        .join("; ");
    headers.set("Cookie", cookie);
}

fn redirect_location(response: &ReplayResponse) -> Option<&str> {
    if !matches!(response.status_code, 301 | 302 | 303 | 307 | 308) {
        return None;
    }
    response
        .headers
        .get("location")
        .map(str::trim)
        .filter(|v| !v.is_empty())
}

/// Build the request for the next hop and report whether it keeps the origin (scheme, host
/// and port all the same).
/// 303, and 301/302 after POST, become a bodiless GET (HEAD stays HEAD); 307/308 resend as-is.
/// `Host` is dropped so it follows the new URL; on a hop to another origin (a scheme downgrade
/// or a port change too) only [`is_portable_header`]'s headers go along, so credentials of any
/// name stay with their origin;
/// `Content-Length` and `Transfer-Encoding` are recomputed (a verbatim first send may carry
/// them as typed).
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
    // `Url` lowercases hosts and fills in default ports, so equal origins compare equal.
    let same_origin = next.scheme() == base.scheme()
        && next.host_str() == base.host_str()
        && next.port_or_known_default() == base.port_or_known_default();
    let method = current.method.to_ascii_uppercase();
    let to_get =
        status == 303 && method != "HEAD" || matches!(status, 301 | 302) && method == "POST";
    let mut headers = current.headers.clone();
    headers.retain(|name, _| {
        let name = name.to_ascii_lowercase();
        let framing = matches!(name.as_str(), "content-length" | "transfer-encoding");
        name != "host"
            && !framing
            && !(to_get && name == "content-type")
            && (same_origin || is_portable_header(&name))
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
        same_origin,
    ))
}

/// The headers a hop to another origin keeps: what a browser sends again there, plus what
/// keeps it the same request (its body's type, encoding and language). Every other header,
/// a custom one too, may hold a credential and stays with its origin.
fn is_portable_header(lower: &str) -> bool {
    matches!(
        lower,
        "accept"
            | "accept-encoding"
            | "accept-language"
            | "cache-control"
            | "content-encoding"
            | "content-language"
            | "content-type"
            | "dnt"
            | "pragma"
            | "upgrade-insecure-requests"
            | "user-agent"
    )
}

/// Replay a previously captured exchange from `WorkspaceStore` with optional header overrides.
pub async fn replay_traffic_by_id(
    traffic_id: i64,
    override_headers: &HeaderList,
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
    let mut headers = HeaderList::from_json(&rec.request_headers_json).unwrap_or_default();
    for (k, v) in override_headers.iter() {
        headers.set(k, v);
    }
    // A recorded body that cannot be read fails the replay: sending it empty would be
    // another request than the one recorded.
    let body = match rec.request_blob_hash.as_deref() {
        None => Vec::new(),
        Some(hash) => blobs
            .ok_or_else(|| {
                ReplayError::Store(format!(
                    "traffic_id {traffic_id} has a request body, but no blob store was given to read it"
                ))
            })?
            .get(hash)
            .map_err(|e| {
                ReplayError::Store(format!(
                    "the request body of traffic_id {traffic_id} could not be read: {e}"
                ))
            })?,
    };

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
        req_a.headers.push(k, v);
    }
    let mut req_b = base_req.clone();
    strip_auth_headers(&mut req_b.headers);
    if let Some((k, v)) = test_header {
        req_b.headers.push(k, v);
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

fn strip_auth_headers(headers: &mut HeaderList) {
    headers.remove("authorization");
    headers.remove("cookie");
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
                    if path == "/echo" {
                        let cookie = req
                            .lines()
                            .find_map(|l| {
                                l.split_once(':')
                                    .filter(|(k, _)| k.eq_ignore_ascii_case("cookie"))
                                    .map(|(_, v)| v.trim())
                            })
                            .unwrap_or("")
                            .to_string();
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{cookie}",
                            cookie.len()
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                        return;
                    }
                    if path == "/echo-auth" {
                        let header = |name: &str| {
                            req.lines()
                                .find_map(|l| {
                                    l.split_once(':')
                                        .filter(|(k, _)| k.eq_ignore_ascii_case(name))
                                        .map(|(_, v)| v.trim())
                                })
                                .unwrap_or("")
                                .to_string()
                        };
                        let body = format!("{}|{}", header("cookie"), header("authorization"));
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                        return;
                    }
                    if path == "/login" {
                        let _ = sock
                            .write_all(
                                b"HTTP/1.1 302 Found\r\nLocation: /echo\r\nSet-Cookie: sid=abc; Path=/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            )
                            .await;
                        return;
                    }
                    let location = match path.as_str() {
                        "/same" => Some("/middle".to_string()),
                        "/middle" => Some(format!("http://127.0.0.1:{port}/final")),
                        "/cross" => Some(format!("http://localhost:{port}/final")),
                        p if p.starts_with("/hop/") => Some(p["/hop/".len()..].to_string()),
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
            headers: HeaderList::new(),
            body: Vec::new(),
        };
        let chain = replay_following_redirects(
            ReplayInput::Framed(&req),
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

    #[tokio::test]
    async fn in_scope_follows_inside_the_scope_and_stops_at_its_edge()
    -> Result<(), Box<dyn std::error::Error>> {
        let addr = start_redirect_server().await?;
        let store = WorkspaceStore::open_in_memory()?;
        // Only 127.0.0.1 is in scope: `/cross` sends the next hop to `localhost`.
        let policy = ScopePolicy::new(vec![addr.to_string()], vec![], true);
        let follow = |path: &str| ReplayRequest {
            method: "GET".to_string(),
            url: format!("http://{addr}{path}"),
            headers: HeaderList::new(),
            body: Vec::new(),
        };
        for (path, want, stop) in [
            ("/same", vec![302, 302, 200], RedirectStop::Final),
            ("/cross", vec![302], RedirectStop::OutOfScope),
        ] {
            let req = follow(path);
            let chain = replay_following_redirects(
                ReplayInput::Framed(&req),
                &policy,
                &store,
                ReplayOptions::default(),
                RedirectMode::InScope,
                10,
            )
            .await?;
            assert_eq!(statuses(&chain), want, "{path}");
            assert_eq!(chain.stop, stop, "{path}");
        }
        Ok(())
    }

    #[tokio::test]
    async fn redirect_cookies_are_carried_only_when_asked() -> Result<(), Box<dyn std::error::Error>>
    {
        let addr = start_redirect_server().await?;
        let store = WorkspaceStore::open_in_memory()?;
        let policy = ScopePolicy::new(vec![addr.to_string()], vec![], true);
        let req = ReplayRequest {
            method: "GET".to_string(),
            url: format!("http://{addr}/login"),
            headers: HeaderList::new(),
            body: Vec::new(),
        };
        for (carry, want) in [(true, "sid=abc"), (false, "")] {
            let chain = replay_following_redirects(
                ReplayInput::Framed(&req),
                &policy,
                &store,
                ReplayOptions {
                    redirect_cookies: carry,
                    ..ReplayOptions::default()
                },
                RedirectMode::SameHost,
                10,
            )
            .await?;
            assert_eq!(statuses(&chain), vec![302, 200]);
            assert_eq!(chain.hops[1].response.body_utf8, want, "carry {carry}");
        }
        Ok(())
    }

    #[tokio::test]
    async fn credentials_cross_only_to_the_same_origin_in_every_mode()
    -> Result<(), Box<dyn std::error::Error>> {
        let a = start_redirect_server().await?;
        let b = start_redirect_server().await?;
        let store = WorkspaceStore::open_in_memory()?;
        let policy = ScopePolicy::new(
            vec![
                a.to_string(),
                b.to_string(),
                format!("localhost:{}", a.port()),
            ],
            vec![],
            true,
        );
        let same = format!("http://{a}/echo-auth");
        let port = format!("http://{b}/echo-auth");
        let host = format!("http://localhost:{}/echo-auth", a.port());
        for mode in [
            RedirectMode::SameHost,
            RedirectMode::InScope,
            RedirectMode::Always,
        ] {
            for (target, kept) in [(&same, true), (&port, false), (&host, false)] {
                let req = ReplayRequest {
                    method: "GET".to_string(),
                    url: format!("http://{a}/hop/{target}"),
                    headers: [("Cookie", "s=1"), ("Authorization", "Bearer t")]
                        .into_iter()
                        .collect(),
                    body: Vec::new(),
                };
                let chain = replay_following_redirects(
                    ReplayInput::Framed(&req),
                    &policy,
                    &store,
                    ReplayOptions::default(),
                    mode,
                    10,
                )
                .await?;
                if !kept && mode == RedirectMode::SameHost {
                    assert_eq!(chain.stop, RedirectStop::CrossHost, "{mode:?} {target}");
                    continue;
                }
                assert_eq!(statuses(&chain), vec![302, 200], "{mode:?} {target}");
                let want = if kept { "s=1|Bearer t" } else { "|" };
                assert_eq!(chain.hops[1].response.body_utf8, want, "{mode:?} {target}");
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn replaying_a_row_whose_body_cannot_be_read_fails_and_sends_nothing()
    -> Result<(), Box<dyn std::error::Error>> {
        let addr = start_redirect_server().await?;
        let store = WorkspaceStore::open_in_memory()?;
        let policy = ScopePolicy::new(vec![addr.to_string()], vec![], true);
        let id = store.record_traffic(&penta_core::TrafficRecord {
            id: 0,
            timestamp_ms: 0,
            method: "POST".into(),
            host: addr.to_string(),
            path: "/echo".into(),
            status_code: 200,
            request_blob_hash: Some("0".repeat(64)),
            response_blob_hash: None,
            request_headers_json: "[]".into(),
            response_headers_json: "[]".into(),
            scheme: Default::default(),
            tool: Default::default(),
            http_version: String::new(),
            state: Default::default(),
            state_reason: String::new(),
        })?;
        let dir = std::env::temp_dir().join(format!("penta-replay-blob-{}", std::process::id()));
        let blobs = BlobStore::open(&dir)?;
        for given in [None, Some(&blobs)] {
            let err = replay_traffic_by_id(id, &HeaderList::new(), &policy, &store, given, None)
                .await
                .err()
                .ok_or("the replay must fail")?;
            assert!(matches!(err, ReplayError::Store(_)), "{err}");
        }
        assert!(
            store.get_traffic_by_id(id + 1)?.is_none(),
            "nothing was sent or recorded"
        );
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn a_downgrade_or_port_change_is_another_origin() -> Result<(), Box<dyn std::error::Error>> {
        let req = ReplayRequest {
            method: "GET".to_string(),
            url: "https://a.test/start".to_string(),
            headers: [
                ("Authorization", "Bearer t"),
                ("X-Api-Key", "k"),
                ("Cookie2", "c"),
                ("Private-Token", "p"),
                ("X-Amz-Security-Token", "a"),
                ("X-Vault-Token", "v"),
                ("X-Anything-Custom", "secret"),
                ("Accept", "*/*"),
            ]
            .into_iter()
            .collect(),
            body: Vec::new(),
        };
        for location in [
            "http://a.test/x",
            "https://a.test:8443/x",
            "https://b.test/x",
        ] {
            let (next, same) =
                next_redirect_request(&req, 302, location).ok_or("expected a next request")?;
            assert!(!same, "{location}");
            assert_eq!(next.headers.len(), 1, "{location}: only Accept is left");
        }
        let (next, same) = next_redirect_request(&req, 302, "https://A.test:443/y")
            .ok_or("expected a next request")?;
        assert!(same);
        assert_eq!(next.headers.len(), 8, "the same origin keeps every header");
        Ok(())
    }

    #[test]
    fn secure_cookies_are_carried_only_to_https() {
        let response: HeaderList = [
            ("Set-Cookie", "sid=1; Path=/; Secure; HttpOnly"),
            ("Set-Cookie", "theme=dark"),
        ]
        .into_iter()
        .collect();
        let mut plain = HeaderList::new();
        carry_set_cookies(&mut plain, &response, false);
        assert_eq!(plain.get("cookie"), Some("theme=dark"));
        let mut tls = HeaderList::new();
        carry_set_cookies(&mut tls, &response, true);
        assert_eq!(tls.get("cookie"), Some("sid=1; theme=dark"));
    }

    #[test]
    fn post_redirect_becomes_bodiless_get_and_drops_cross_host_credentials()
    -> Result<(), Box<dyn std::error::Error>> {
        let req = ReplayRequest {
            method: "POST".to_string(),
            url: "http://a.test/login".to_string(),
            headers: [
                ("Host", "a.test"),
                ("Content-Type", "text/plain"),
                ("Cookie", "s=1"),
            ]
            .into_iter()
            .collect(),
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

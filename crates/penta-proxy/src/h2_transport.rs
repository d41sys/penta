//! Outbound HTTP/2 MITM multiplexing transport with ALPN negotiation, HTTP/1.1 fallback,
//! RFC 9113 header/pseudo-header hygiene, and strict DoS bounds.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::{Bytes, BytesMut};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::header::{HeaderName, HeaderValue};
use hyper::{Method, Request, Response, StatusCode, Uri, Version};
use hyper_util::rt::{TokioExecutor, TokioIo};
use penta_core::{Actor, BlobStore, EventBus, EventKind, TrafficRecord, WorkspaceStore};
use penta_policy::{PolicyDecision, ScopePolicy};
use rustls::RootCertStore;
use rustls::pki_types::ServerName;
use serde::{Deserialize, Serialize};
use serde_json::json;
use thiserror::Error;
use tokio::net::TcpStream;
use tokio::sync::{Mutex, Semaphore};
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

use crate::intercept::{InterceptController, InterceptPhase, InterceptResolution};
use crate::rewrite::{RewriteEngine, RewriteTraceEntry};
use crate::{check_proxy_target, egress, encoding};

/// ALPN wire identifier for HTTP/2 over TLS (RFC 9113 §3.3).
pub const ALPN_H2: &[u8] = b"h2";
/// ALPN wire identifier for HTTP/1.1 over TLS.
pub const ALPN_HTTP11: &[u8] = b"http/1.1";
/// Stored metadata header key written into persisted `TrafficRecord` JSON (never sent on the wire).
pub const PROTOCOL_METADATA_HEADER: &str = "x-penta-protocol";

/// Default RFC 9113 maximum HTTP/2 frame payload size (16 KiB).
pub const DEFAULT_H2_MAX_FRAME_SIZE: u32 = 16_384;
/// RFC 9113 §4.2 minimum allowed `SETTINGS_MAX_FRAME_SIZE` (16 KiB).
pub const MIN_H2_MAX_FRAME_SIZE: u32 = 16_384;
/// Hard upper cap for `SETTINGS_MAX_FRAME_SIZE` (64 KiB) to prevent frame-memory DoS.
pub const MAX_H2_MAX_FRAME_SIZE_CAP: u32 = 65_536;

/// Default maximum HTTP/2 header list size (64 KiB, RFC 9113 §6.5.2 accounting).
pub const DEFAULT_H2_MAX_HEADER_LIST_SIZE: u32 = 64 * 1024;
/// Minimum valid header list size cap (1 KiB).
pub const MIN_H2_MAX_HEADER_LIST_SIZE: u32 = 1024;
/// Hard upper cap on HTTP/2 header list size (256 KiB).
pub const MAX_H2_MAX_HEADER_LIST_SIZE_CAP: u32 = 256 * 1024;

/// Default maximum concurrent multiplexed streams per outbound HTTP/2 connection.
pub const DEFAULT_H2_MAX_CONCURRENT_STREAMS: usize = 64;
/// Hard upper cap on concurrent multiplexed streams per outbound HTTP/2 connection.
pub const MAX_H2_MAX_CONCURRENT_STREAMS_CAP: usize = 256;

/// Default HTTP/2 per-stream flow-control window (256 KiB).
pub const DEFAULT_H2_INITIAL_STREAM_WINDOW_SIZE: u32 = 256 * 1024;
/// Minimum HTTP/2 flow-control window (RFC 9113 default 65,535 bytes).
pub const MIN_H2_WINDOW_SIZE: u32 = 65_535;
/// Hard upper cap for HTTP/2 per-stream window (1 MiB).
pub const MAX_H2_STREAM_WINDOW_SIZE_CAP: u32 = 1024 * 1024;
/// Default HTTP/2 connection-level flow-control window (1 MiB).
pub const DEFAULT_H2_INITIAL_CONNECTION_WINDOW_SIZE: u32 = 1024 * 1024;
/// Hard upper cap for HTTP/2 connection-level window (4 MiB).
pub const MAX_H2_CONNECTION_WINDOW_SIZE_CAP: u32 = 4 * 1024 * 1024;

/// Default maximum buffered response body size (8 MiB).
pub const DEFAULT_H2_MAX_RESPONSE_BODY_BYTES: usize = 8 * 1024 * 1024;
/// Hard upper cap on buffered response body size (32 MiB).
pub const MAX_H2_RESPONSE_BODY_BYTES_CAP: usize = 32 * 1024 * 1024;

/// Default TCP + TLS connect timeout.
pub const DEFAULT_H2_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Default end-to-end request/response stream timeout.
pub const DEFAULT_H2_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
/// Default cap on pooled outbound HTTP/2 origins.
pub const DEFAULT_H2_MAX_POOLED_ORIGINS: usize = 64;
/// Hard cap on header field count per HTTP/2 message.
pub const MAX_H2_HEADERS_COUNT: usize = 256;

/// Errors returned by outbound HTTP/2 transport validation, negotiation, or forwarding.
#[derive(Debug, Error)]
pub enum H2TransportError {
    #[error("invalid HTTP/2 transport config: {0}")]
    InvalidConfig(String),
    #[error("forbidden HTTP/2 pseudo-header in regular header map: '{0}'")]
    ForbiddenPseudoHeader(String),
    #[error("invalid HTTP/2 header '{name}': {reason}")]
    InvalidHeader { name: String, reason: String },
    #[error("invalid HTTP/2 :authority value: {0}")]
    InvalidAuthority(String),
    #[error("invalid HTTP/2 :path value: {0}")]
    InvalidPath(String),
    #[error("invalid HTTP/2 :method value: {0}")]
    InvalidMethod(String),
    #[error("invalid HTTP/2 :status code: {0}")]
    InvalidStatus(u16),
    #[error("HTTP/2 header list size {size_bytes} exceeds limit {limit_bytes}")]
    HeaderListTooLarge {
        size_bytes: usize,
        limit_bytes: usize,
    },
    #[error("HTTP/2 header count {count} exceeds limit {limit}")]
    TooManyHeaders { count: usize, limit: usize },
    #[error("response body exceeded cap of {limit_bytes} bytes")]
    ResponseBodyTooLarge { limit_bytes: usize },
    #[error("timeout during {0}")]
    Timeout(&'static str),
    #[error("scope policy denied request: {0}")]
    PolicyDenied(String),
    #[error("request dropped by intercept ({status_code}): {reason}")]
    InterceptDropped { status_code: u16, reason: String },
    #[error("upstream TCP connect error: {0}")]
    Connect(String),
    #[error("upstream TLS error: {0}")]
    Tls(String),
    #[error("upstream HTTP transport error: {0}")]
    Http(String),
}

/// Negotiated outbound HTTP protocol on a TLS connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum NegotiatedProtocol {
    Http11,
    Http2,
}

impl NegotiatedProtocol {
    /// Human- and storage-facing protocol string (`"HTTP/2"` or `"HTTP/1.1"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Http11 => "HTTP/1.1",
            Self::Http2 => "HTTP/2",
        }
    }

    /// ALPN wire protocol bytes (`b"h2"` or `b"http/1.1"`).
    #[must_use]
    pub const fn alpn_wire(self) -> &'static [u8] {
        match self {
            Self::Http11 => ALPN_HTTP11,
            Self::Http2 => ALPN_H2,
        }
    }

    /// Returns `true` when HTTP/2 was negotiated.
    #[must_use]
    pub const fn is_h2(self) -> bool {
        matches!(self, Self::Http2)
    }
}

/// Outbound ALPN selection policy for a given request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AlpnPolicy {
    /// Advertise `["h2", "http/1.1"]` and fall back to HTTP/1.1 when server does not pick `h2`.
    #[default]
    PreferH2WithH1Fallback,
    /// Advertise `["http/1.1"]` only (mandatory for WebSocket `Upgrade: websocket` requests).
    ForceHttp11,
}

/// Bounded security and DoS limits for outbound HTTP/2 transport.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct H2TransportConfig {
    pub enable_h2: bool,
    pub max_frame_size: u32,
    pub max_header_list_size: u32,
    pub max_concurrent_streams: usize,
    pub initial_stream_window_size: u32,
    pub initial_connection_window_size: u32,
    pub max_response_body_bytes: usize,
    pub connect_timeout: Duration,
    pub request_timeout: Duration,
    pub max_pooled_origins: usize,
}

impl Default for H2TransportConfig {
    fn default() -> Self {
        Self {
            enable_h2: true,
            max_frame_size: DEFAULT_H2_MAX_FRAME_SIZE,
            max_header_list_size: DEFAULT_H2_MAX_HEADER_LIST_SIZE,
            max_concurrent_streams: DEFAULT_H2_MAX_CONCURRENT_STREAMS,
            initial_stream_window_size: DEFAULT_H2_INITIAL_STREAM_WINDOW_SIZE,
            initial_connection_window_size: DEFAULT_H2_INITIAL_CONNECTION_WINDOW_SIZE,
            max_response_body_bytes: DEFAULT_H2_MAX_RESPONSE_BODY_BYTES,
            connect_timeout: DEFAULT_H2_CONNECT_TIMEOUT,
            request_timeout: DEFAULT_H2_REQUEST_TIMEOUT,
            max_pooled_origins: DEFAULT_H2_MAX_POOLED_ORIGINS,
        }
    }
}

impl H2TransportConfig {
    /// Validate that every DoS/RFC 9113 bound is strictly within safe limits.
    pub fn validate(&self) -> Result<(), H2TransportError> {
        if !(MIN_H2_MAX_FRAME_SIZE..=MAX_H2_MAX_FRAME_SIZE_CAP).contains(&self.max_frame_size) {
            return Err(H2TransportError::InvalidConfig(format!(
                "max_frame_size {} must be in {MIN_H2_MAX_FRAME_SIZE}..={MAX_H2_MAX_FRAME_SIZE_CAP}",
                self.max_frame_size
            )));
        }
        if !(MIN_H2_MAX_HEADER_LIST_SIZE..=MAX_H2_MAX_HEADER_LIST_SIZE_CAP)
            .contains(&self.max_header_list_size)
        {
            return Err(H2TransportError::InvalidConfig(format!(
                "max_header_list_size {} must be in {MIN_H2_MAX_HEADER_LIST_SIZE}..={MAX_H2_MAX_HEADER_LIST_SIZE_CAP}",
                self.max_header_list_size
            )));
        }
        if !(1..=MAX_H2_MAX_CONCURRENT_STREAMS_CAP).contains(&self.max_concurrent_streams) {
            return Err(H2TransportError::InvalidConfig(format!(
                "max_concurrent_streams {} must be in 1..={MAX_H2_MAX_CONCURRENT_STREAMS_CAP}",
                self.max_concurrent_streams
            )));
        }
        if !(MIN_H2_WINDOW_SIZE..=MAX_H2_STREAM_WINDOW_SIZE_CAP)
            .contains(&self.initial_stream_window_size)
        {
            return Err(H2TransportError::InvalidConfig(format!(
                "initial_stream_window_size {} must be in {MIN_H2_WINDOW_SIZE}..={MAX_H2_STREAM_WINDOW_SIZE_CAP}",
                self.initial_stream_window_size
            )));
        }
        if !(MIN_H2_WINDOW_SIZE..=MAX_H2_CONNECTION_WINDOW_SIZE_CAP)
            .contains(&self.initial_connection_window_size)
        {
            return Err(H2TransportError::InvalidConfig(format!(
                "initial_connection_window_size {} must be in {MIN_H2_WINDOW_SIZE}..={MAX_H2_CONNECTION_WINDOW_SIZE_CAP}",
                self.initial_connection_window_size
            )));
        }
        if !(1..=MAX_H2_RESPONSE_BODY_BYTES_CAP).contains(&self.max_response_body_bytes) {
            return Err(H2TransportError::InvalidConfig(format!(
                "max_response_body_bytes {} must be in 1..={MAX_H2_RESPONSE_BODY_BYTES_CAP}",
                self.max_response_body_bytes
            )));
        }
        if self.connect_timeout.is_zero() {
            return Err(H2TransportError::InvalidConfig(
                "connect_timeout must be non-zero".to_string(),
            ));
        }
        if self.request_timeout.is_zero() {
            return Err(H2TransportError::InvalidConfig(
                "request_timeout must be non-zero".to_string(),
            ));
        }
        if self.max_pooled_origins == 0 {
            return Err(H2TransportError::InvalidConfig(
                "max_pooled_origins must be at least 1".to_string(),
            ));
        }
        Ok(())
    }

    /// Return a copy with all numeric bounds clamped into safe limits.
    #[must_use]
    pub fn clamped(mut self) -> Self {
        self.max_frame_size = self
            .max_frame_size
            .clamp(MIN_H2_MAX_FRAME_SIZE, MAX_H2_MAX_FRAME_SIZE_CAP);
        self.max_header_list_size = self
            .max_header_list_size
            .clamp(MIN_H2_MAX_HEADER_LIST_SIZE, MAX_H2_MAX_HEADER_LIST_SIZE_CAP);
        self.max_concurrent_streams = self
            .max_concurrent_streams
            .clamp(1, MAX_H2_MAX_CONCURRENT_STREAMS_CAP);
        self.initial_stream_window_size = self
            .initial_stream_window_size
            .clamp(MIN_H2_WINDOW_SIZE, MAX_H2_STREAM_WINDOW_SIZE_CAP);
        self.initial_connection_window_size = self
            .initial_connection_window_size
            .clamp(MIN_H2_WINDOW_SIZE, MAX_H2_CONNECTION_WINDOW_SIZE_CAP);
        self.max_response_body_bytes = self
            .max_response_body_bytes
            .clamp(1, MAX_H2_RESPONSE_BODY_BYTES_CAP);
        if self.connect_timeout.is_zero() {
            self.connect_timeout = DEFAULT_H2_CONNECT_TIMEOUT;
        }
        if self.request_timeout.is_zero() {
            self.request_timeout = DEFAULT_H2_REQUEST_TIMEOUT;
        }
        self.max_pooled_origins = self.max_pooled_origins.max(1);
        self
    }
}

/// Outbound HTTPS request to be dispatched via `H2Transport`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct H2OutboundRequest {
    pub method: String,
    /// SNI hostname or IP address without port.
    pub host: String,
    pub port: u16,
    pub path_and_query: String,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
    /// Pre-pinned socket address (from `PinnedResolver`) preventing DNS rebinding.
    pub target_addr: SocketAddr,
}

impl H2OutboundRequest {
    /// Canonical `host:port` authority string (brackets IPv6 literals).
    #[must_use]
    pub fn host_port(&self) -> String {
        format_authority(&self.host, self.port)
    }
}

/// RFC 9113-sanitized HTTP/2 request ready for wire framing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SanitizedH2Request {
    pub method: String,
    pub scheme: String,
    pub authority: String,
    pub path: String,
    pub headers: BTreeMap<String, String>,
    pub body: Bytes,
    pub header_list_bytes: usize,
}

/// Outbound response returned by `H2Transport::send`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct H2OutboundResponse {
    pub protocol: NegotiatedProtocol,
    pub status_code: u16,
    pub headers: BTreeMap<String, String>,
    pub body: Bytes,
    pub duration_ms: u64,
    pub reused_connection: bool,
}

/// Result of a full MITM forward + rewrite + intercept + SQLite/FTS5 recording pass.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct H2MitmExchangeResult {
    pub response: H2OutboundResponse,
    pub traffic_id: Option<i64>,
    pub request_rewrite_trace: Vec<RewriteTraceEntry>,
    pub response_rewrite_trace: Vec<RewriteTraceEntry>,
}

/// Returns `true` when headers request an HTTP/1.1 WebSocket protocol upgrade.
#[must_use]
pub fn is_websocket_upgrade_headers(headers: &BTreeMap<String, String>) -> bool {
    headers.iter().any(|(name, value)| {
        name.eq_ignore_ascii_case("upgrade")
            && value
                .split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("websocket"))
    })
}

/// Select the outbound ALPN policy for a request.
///
/// WebSocket upgrades ALWAYS force HTTP/1.1 so `h2` is never negotiated for WS tunnels.
#[must_use]
pub fn select_alpn_policy(headers: &BTreeMap<String, String>, enable_h2: bool) -> AlpnPolicy {
    if !enable_h2 || is_websocket_upgrade_headers(headers) {
        AlpnPolicy::ForceHttp11
    } else {
        AlpnPolicy::PreferH2WithH1Fallback
    }
}

/// Return the ordered ALPN protocol list offered in the TLS ClientHello.
#[must_use]
pub fn alpn_protocols_for_policy(policy: AlpnPolicy) -> Vec<Vec<u8>> {
    match policy {
        AlpnPolicy::PreferH2WithH1Fallback => vec![ALPN_H2.to_vec(), ALPN_HTTP11.to_vec()],
        AlpnPolicy::ForceHttp11 => vec![ALPN_HTTP11.to_vec()],
    }
}

/// Resolve the negotiated application protocol from the server's ALPN selection and policy.
#[must_use]
pub fn resolve_negotiated_protocol(
    alpn_selected: Option<&[u8]>,
    policy: AlpnPolicy,
) -> NegotiatedProtocol {
    match (policy, alpn_selected) {
        (AlpnPolicy::PreferH2WithH1Fallback, Some(proto)) if proto == ALPN_H2 => {
            NegotiatedProtocol::Http2
        }
        _ => NegotiatedProtocol::Http11,
    }
}

/// Returns `true` if `lower_name` is an HTTP/1.1 connection-specific header forbidden by RFC 9113 §8.2.2.
#[must_use]
pub fn is_h2_hop_by_hop_header(lower_name: &str) -> bool {
    matches!(
        lower_name,
        "connection" | "keep-alive" | "proxy-connection" | "transfer-encoding" | "upgrade"
    )
}

/// Establish a rustls TLS client stream advertising the ALPN protocols for `policy`
/// using Mozilla root CAs (`webpki-roots`).
pub async fn connect_upstream_tls_with_alpn(
    tcp: TcpStream,
    host: &str,
    policy: AlpnPolicy,
) -> Result<TlsStream<TcpStream>, String> {
    let mut root_store = RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    connect_upstream_tls_with_alpn_and_roots(tcp, host, policy, root_store).await
}

/// Establish a rustls TLS client stream advertising the ALPN protocols for `policy`
/// with an explicit `rustls::RootCertStore` (e.g. custom/lab CA).
pub async fn connect_upstream_tls_with_alpn_and_roots(
    tcp: TcpStream,
    host: &str,
    policy: AlpnPolicy,
    root_store: RootCertStore,
) -> Result<TlsStream<TcpStream>, String> {
    let config = build_tls_client_config(root_store, alpn_protocols_for_policy(policy))
        .map_err(|e| e.to_string())?;
    let clean_host = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    let server_name = ServerName::try_from(clean_host.to_string())
        .map_err(|e| format!("invalid SNI '{host}': {e}"))?;
    let connector = TlsConnector::from(config);
    connector
        .connect(server_name, tcp)
        .await
        .map_err(|e| e.to_string())
}

/// Validate and sanitize an outbound request for RFC 9113 HTTP/2 compliance.
///
/// Enforces:
/// - No pseudo-header (`:...`) smuggling in regular headers
/// - No CR/LF/NUL/control-byte header injection
/// - Strips HTTP/1.1 hop-by-hop headers (`Connection`, `Keep-Alive`, `Proxy-Connection`,
///   `Transfer-Encoding`, `Upgrade`, headers nominated by `Connection`, and `TE` except `trailers`)
/// - Maps `Host` -> `:authority` (falling back to `default_host_port`) and rejects conflicting duplicates
/// - Lowercases all surviving regular header names
/// - Enforces header count and RFC 9113 §6.5.2 header-list byte caps
pub fn sanitize_h2_request(
    method: &str,
    default_host_port: &str,
    path: &str,
    headers: &BTreeMap<String, String>,
    body: Bytes,
    max_header_list_size: usize,
) -> Result<SanitizedH2Request, H2TransportError> {
    let entries: Vec<(&str, &str)> = headers
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    sanitize_h2_request_entries(
        method,
        default_host_port,
        path,
        &entries,
        body,
        max_header_list_size,
    )
}

/// Validate and sanitize an outbound request directly from a `hyper::HeaderMap` for RFC 9113
/// HTTP/2 compliance without losing duplicate header entries.
pub fn sanitize_h2_request_from_header_map(
    method: &str,
    default_host_port: &str,
    path: &str,
    headers: &hyper::HeaderMap,
    body: Bytes,
    max_header_list_size: usize,
) -> Result<SanitizedH2Request, H2TransportError> {
    let mut entries: Vec<(&str, &str)> = Vec::with_capacity(headers.len());
    for (name, value) in headers {
        let raw_name = name.as_str();
        let raw_value = value
            .to_str()
            .map_err(|_| H2TransportError::InvalidHeader {
                name: raw_name.to_string(),
                reason: "header value is not valid visible ASCII".to_string(),
            })?;
        entries.push((raw_name, raw_value));
    }
    sanitize_h2_request_entries(
        method,
        default_host_port,
        path,
        &entries,
        body,
        max_header_list_size,
    )
}

fn sanitize_h2_request_entries(
    method: &str,
    default_host_port: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Bytes,
    max_header_list_size: usize,
) -> Result<SanitizedH2Request, H2TransportError> {
    if !is_valid_http_token(method) {
        return Err(H2TransportError::InvalidMethod(method.to_string()));
    }
    validate_h2_path(method, path)?;
    validate_h2_authority(default_host_port)?;

    // First pass: validate every raw header for smuggling/CRLF and collect Connection-nominated tokens.
    let mut connection_nominated: BTreeSet<String> = BTreeSet::new();
    let mut host_from_header: Option<String> = None;

    for &(raw_name, raw_value) in headers {
        if raw_name.starts_with(':') {
            return Err(H2TransportError::ForbiddenPseudoHeader(
                raw_name.to_string(),
            ));
        }
        if !is_valid_http_token(raw_name) {
            return Err(H2TransportError::InvalidHeader {
                name: raw_name.to_string(),
                reason: "header name contains forbidden characters".to_string(),
            });
        }
        if !is_valid_h2_header_value(raw_value) {
            return Err(H2TransportError::InvalidHeader {
                name: raw_name.to_string(),
                reason: "header value contains forbidden CR/LF/NUL/control bytes".to_string(),
            });
        }
        let lower = raw_name.to_ascii_lowercase();
        if lower == "connection" {
            for token in raw_value.split(',') {
                let trimmed = token.trim().to_ascii_lowercase();
                if !trimmed.is_empty() {
                    connection_nominated.insert(trimmed);
                }
            }
        } else if lower == "host" {
            let trimmed_host = raw_value.trim();
            validate_h2_authority(trimmed_host)?;
            if let Some(ref existing) = host_from_header
                && !existing.eq_ignore_ascii_case(trimmed_host)
            {
                return Err(H2TransportError::InvalidAuthority(
                    "conflicting duplicate Host headers".to_string(),
                ));
            }
            host_from_header = Some(trimmed_host.to_string());
        }
    }

    let authority = host_from_header.unwrap_or_else(|| default_host_port.to_string());
    let mut clean_headers: BTreeMap<String, String> = BTreeMap::new();
    let mut surviving_count: usize = 0;

    for &(raw_name, raw_value) in headers {
        let lower = raw_name.to_ascii_lowercase();
        if lower == "host"
            || lower == PROTOCOL_METADATA_HEADER
            || is_h2_hop_by_hop_header(&lower)
            || connection_nominated.contains(&lower)
        {
            continue;
        }
        if lower == "te" {
            if raw_value.trim().eq_ignore_ascii_case("trailers") {
                if !clean_headers.contains_key("te") {
                    surviving_count = surviving_count.saturating_add(1);
                }
                clean_headers.insert("te".to_string(), "trailers".to_string());
            }
            continue;
        }

        surviving_count = surviving_count.saturating_add(1);
        if surviving_count > MAX_H2_HEADERS_COUNT {
            return Err(H2TransportError::TooManyHeaders {
                count: surviving_count,
                limit: MAX_H2_HEADERS_COUNT,
            });
        }

        if let Some(existing) = clean_headers.get(&lower) {
            if lower == "content-length" {
                if existing.trim() != raw_value.trim() {
                    return Err(H2TransportError::InvalidHeader {
                        name: lower,
                        reason: "conflicting duplicate content-length headers".to_string(),
                    });
                }
                continue;
            }
            if lower == "cookie" {
                let merged = format!("{existing}; {raw_value}");
                clean_headers.insert(lower, merged);
                continue;
            }
            let merged = format!("{existing}, {raw_value}");
            clean_headers.insert(lower, merged);
            continue;
        }
        clean_headers.insert(lower, raw_value.to_string());
    }

    let scheme = "https".to_string();
    let header_list_bytes =
        compute_h2_request_header_list_size(method, &scheme, &authority, path, &clean_headers);
    if header_list_bytes > max_header_list_size {
        return Err(H2TransportError::HeaderListTooLarge {
            size_bytes: header_list_bytes,
            limit_bytes: max_header_list_size,
        });
    }

    Ok(SanitizedH2Request {
        method: method.to_string(),
        scheme,
        authority,
        path: path.to_string(),
        headers: clean_headers,
        body,
        header_list_bytes,
    })
}

/// Validate and sanitize an upstream HTTP/2 response's status and headers per RFC 9113.
pub fn sanitize_h2_response_headers(
    status_code: u16,
    headers: &hyper::HeaderMap,
    max_header_list_size: usize,
) -> Result<BTreeMap<String, String>, H2TransportError> {
    if status_code == 101 || !(100..=599).contains(&status_code) {
        return Err(H2TransportError::InvalidStatus(status_code));
    }

    let mut connection_nominated: BTreeSet<String> = BTreeSet::new();
    for val in headers.get_all(hyper::header::CONNECTION) {
        if let Ok(s) = val.to_str() {
            for token in s.split(',') {
                let trimmed = token.trim().to_ascii_lowercase();
                if !trimmed.is_empty() {
                    connection_nominated.insert(trimmed);
                }
            }
        }
    }

    let mut clean: BTreeMap<String, String> = BTreeMap::new();
    let mut header_count: usize = 0;
    // Account for `:status` pseudo-header (7 + 3 + 32 = 42 bytes).
    let mut header_list_bytes: usize = ":status".len() + 3 + 32;

    for (name, value) in headers {
        header_count = header_count.saturating_add(1);
        if header_count > MAX_H2_HEADERS_COUNT {
            return Err(H2TransportError::TooManyHeaders {
                count: header_count,
                limit: MAX_H2_HEADERS_COUNT,
            });
        }
        let raw_name = name.as_str();
        if raw_name.starts_with(':') {
            return Err(H2TransportError::ForbiddenPseudoHeader(
                raw_name.to_string(),
            ));
        }
        let Ok(raw_value) = value.to_str() else {
            return Err(H2TransportError::InvalidHeader {
                name: raw_name.to_string(),
                reason: "header value is not valid visible ASCII".to_string(),
            });
        };
        if !is_valid_h2_header_value(raw_value) {
            return Err(H2TransportError::InvalidHeader {
                name: raw_name.to_string(),
                reason: "header value contains forbidden CR/LF/NUL/control bytes".to_string(),
            });
        }

        let lower = raw_name.to_ascii_lowercase();
        if is_h2_hop_by_hop_header(&lower)
            || lower == PROTOCOL_METADATA_HEADER
            || connection_nominated.contains(&lower)
        {
            continue;
        }
        if lower == "te" && !raw_value.trim().eq_ignore_ascii_case("trailers") {
            continue;
        }

        header_list_bytes = header_list_bytes
            .saturating_add(lower.len())
            .saturating_add(raw_value.len())
            .saturating_add(32);
        if header_list_bytes > max_header_list_size {
            return Err(H2TransportError::HeaderListTooLarge {
                size_bytes: header_list_bytes,
                limit_bytes: max_header_list_size,
            });
        }

        if lower == "set-cookie"
            && let Some(existing) = clean.get_mut(&lower)
        {
            existing.push('\n');
            existing.push_str(raw_value);
        } else {
            clean.insert(lower, raw_value.to_string());
        }
    }

    Ok(clean)
}

/// Read an incoming HTTP body frame-by-frame with strict byte and timeout bounds.
pub async fn read_body_bounded(
    mut body: Incoming,
    max_bytes: usize,
    timeout: Duration,
) -> Result<Bytes, H2TransportError> {
    let read_fut = async {
        let mut out = BytesMut::new();
        while let Some(frame_res) = body.frame().await {
            let frame = frame_res.map_err(|e| H2TransportError::Http(e.to_string()))?;
            if let Some(data) = frame.data_ref() {
                if out.len().saturating_add(data.len()) > max_bytes {
                    return Err(H2TransportError::ResponseBodyTooLarge {
                        limit_bytes: max_bytes,
                    });
                }
                out.extend_from_slice(data);
            }
        }
        Ok(out.freeze())
    };
    tokio::time::timeout(timeout, read_fut)
        .await
        .map_err(|_| H2TransportError::Timeout("response body read"))?
}

/// Dispatch an HTTP request over an already-connected TLS stream using the negotiated ALPN protocol.
///
/// Speaks HTTP/2 when the server negotiated ALPN `h2` and falls back to HTTP/1.1 otherwise.
pub async fn send_over_negotiated_tls(
    tls: TlsStream<TcpStream>,
    host_port: &str,
    req: Request<Full<Bytes>>,
    config: &H2TransportConfig,
) -> Result<(Response<Incoming>, NegotiatedProtocol), H2TransportError> {
    let safe_cfg = config.clone().clamped();
    let negotiated = resolve_negotiated_protocol(
        tls.get_ref().1.alpn_protocol(),
        if safe_cfg.enable_h2 {
            AlpnPolicy::PreferH2WithH1Fallback
        } else {
            AlpnPolicy::ForceHttp11
        },
    );

    if negotiated.is_h2() {
        let (parts, body) = req.into_parts();
        let body_bytes = body
            .collect()
            .await
            .map_err(|e| H2TransportError::Http(e.to_string()))?
            .to_bytes();
        let path = parts
            .uri
            .path_and_query()
            .map_or_else(|| "/".to_string(), |pq| pq.as_str().to_string());
        let sanitized = sanitize_h2_request_from_header_map(
            parts.method.as_str(),
            host_port,
            &path,
            &parts.headers,
            body_bytes,
            safe_cfg.max_header_list_size as usize,
        )?;
        let h2_req = build_hyper_h2_request(&sanitized)?;
        let mut builder = hyper::client::conn::http2::Builder::new(TokioExecutor::new());
        builder
            .max_frame_size(Some(safe_cfg.max_frame_size))
            .max_header_list_size(safe_cfg.max_header_list_size)
            .initial_stream_window_size(safe_cfg.initial_stream_window_size)
            .initial_connection_window_size(safe_cfg.initial_connection_window_size)
            .adaptive_window(false);
        let (mut sender, conn) = tokio::time::timeout(
            safe_cfg.connect_timeout,
            builder.handshake(TokioIo::new(tls)),
        )
        .await
        .map_err(|_| H2TransportError::Timeout("HTTP/2 handshake"))?
        .map_err(|e| H2TransportError::Http(e.to_string()))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let resp = tokio::time::timeout(safe_cfg.request_timeout, sender.send_request(h2_req))
            .await
            .map_err(|_| H2TransportError::Timeout("HTTP/2 request"))?
            .map_err(|e| H2TransportError::Http(e.to_string()))?;
        let status_code = resp.status().as_u16();
        if !is_valid_h2_status(status_code) {
            return Err(H2TransportError::InvalidStatus(status_code));
        }
        Ok((resp, NegotiatedProtocol::Http2))
    } else {
        let (mut sender, conn) = tokio::time::timeout(
            safe_cfg.connect_timeout,
            hyper::client::conn::http1::handshake(TokioIo::new(tls)),
        )
        .await
        .map_err(|_| H2TransportError::Timeout("HTTP/1.1 handshake"))?
        .map_err(|e| H2TransportError::Http(e.to_string()))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let resp = tokio::time::timeout(safe_cfg.request_timeout, sender.send_request(req))
            .await
            .map_err(|_| H2TransportError::Timeout("HTTP/1.1 request"))?
            .map_err(|e| H2TransportError::Http(e.to_string()))?;
        Ok((resp, NegotiatedProtocol::Http11))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct PoolKey {
    host: String,
    port: u16,
    target_addr: SocketAddr,
}

struct PooledH2Connection {
    sender: hyper::client::conn::http2::SendRequest<Full<Bytes>>,
    stream_slots: Arc<Semaphore>,
}

/// Pooled, multiplexed outbound HTTP/2 client transport with automatic HTTP/1.1 ALPN fallback.
#[derive(Clone)]
pub struct H2Transport {
    config: H2TransportConfig,
    tls_h2: Arc<rustls::ClientConfig>,
    tls_h1: Arc<rustls::ClientConfig>,
    pool: Arc<Mutex<HashMap<PoolKey, PooledH2Connection>>>,
    connect_locks: Arc<Mutex<HashMap<PoolKey, Arc<Mutex<()>>>>>,
}

impl std::fmt::Debug for H2Transport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("H2Transport")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl H2Transport {
    /// Construct an `H2Transport` trusting Mozilla root certificates (`webpki-roots`).
    pub fn new(config: H2TransportConfig) -> Result<Self, H2TransportError> {
        let mut root_store = RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        Self::with_root_store(config, root_store)
    }

    /// Construct an `H2Transport` with default DoS/RFC 9113 bounds and Mozilla roots.
    pub fn default_tls() -> Result<Self, H2TransportError> {
        Self::new(H2TransportConfig::default())
    }

    /// Construct an `H2Transport` with an explicit `rustls::RootCertStore` (e.g. custom/lab CA).
    pub fn with_root_store(
        config: H2TransportConfig,
        root_store: RootCertStore,
    ) -> Result<Self, H2TransportError> {
        config.validate()?;
        let tls_h2 = build_tls_client_config(
            root_store.clone(),
            alpn_protocols_for_policy(AlpnPolicy::PreferH2WithH1Fallback),
        )?;
        let tls_h1 = build_tls_client_config(
            root_store,
            alpn_protocols_for_policy(AlpnPolicy::ForceHttp11),
        )?;
        Ok(Self {
            config,
            tls_h2,
            tls_h1,
            pool: Arc::new(Mutex::new(HashMap::new())),
            connect_locks: Arc::new(Mutex::new(HashMap::new())),
        })
    }

    /// Access the validated transport bounds.
    #[must_use]
    pub const fn config(&self) -> &H2TransportConfig {
        &self.config
    }

    /// Number of currently pooled live HTTP/2 origin connections.
    pub async fn pooled_h2_connections(&self) -> usize {
        let mut pool = self.pool.lock().await;
        pool.retain(|_, conn| !conn.sender.is_closed());
        pool.len()
    }

    /// Send an outbound HTTPS request using ALPN `["h2", "http/1.1"]` with HTTP/1.1 fallback.
    ///
    /// Multiplexes concurrent streams onto a single pooled HTTP/2 connection per origin when the
    /// upstream server negotiates `h2`, falls back cleanly to HTTP/1.1 otherwise, and strictly
    /// forces HTTP/1.1 for WebSocket `Upgrade: websocket` requests.
    pub async fn send(
        &self,
        req: H2OutboundRequest,
    ) -> Result<H2OutboundResponse, H2TransportError> {
        let started = Instant::now();
        let policy = select_alpn_policy(&req.headers, self.config.enable_h2);

        if policy == AlpnPolicy::ForceHttp11 {
            return self.send_forced_http11(req, started).await;
        }

        let default_host_port = req.host_port();
        let sanitized = sanitize_h2_request(
            &req.method,
            &default_host_port,
            &req.path_and_query,
            &req.headers,
            Bytes::from(req.body.clone()),
            self.config.max_header_list_size as usize,
        )?;

        let key = PoolKey {
            host: req.host.to_ascii_lowercase(),
            port: req.port,
            target_addr: req.target_addr,
        };

        // Fast path: reuse an already-established multiplexed HTTP/2 connection.
        if let Some((sender, slots)) = self.try_get_pooled_h2(&key).await {
            let was_closed = sender.is_closed();
            match self
                .execute_h2_stream(sender.clone(), slots, &sanitized, started, true)
                .await
            {
                Ok(resp) => return Ok(resp),
                Err(err) => {
                    if matches!(err, H2TransportError::Http(_))
                        && (was_closed || sender.is_closed())
                    {
                        self.evict_pooled_h2(&key).await;
                    } else {
                        return Err(err);
                    }
                }
            }
        }

        // Slow path: serialize only the initial TCP+TLS+ALPN handshake per origin so concurrent
        // cold-start requests coalesce onto one multiplexed HTTP/2 connection.
        let origin_lock = self.origin_connect_lock(&key).await;
        let connect_guard = origin_lock.lock().await;

        if let Some((sender, slots)) = self.try_get_pooled_h2(&key).await {
            drop(connect_guard);
            return self
                .execute_h2_stream(sender, slots, &sanitized, started, true)
                .await;
        }

        let tls_stream = self
            .connect_tls(req.target_addr, &req.host, &self.tls_h2)
            .await?;
        let negotiated =
            resolve_negotiated_protocol(tls_stream.get_ref().1.alpn_protocol(), policy);

        if negotiated.is_h2() {
            let mut builder = hyper::client::conn::http2::Builder::new(TokioExecutor::new());
            builder
                .max_frame_size(Some(self.config.max_frame_size))
                .max_header_list_size(self.config.max_header_list_size)
                .initial_stream_window_size(self.config.initial_stream_window_size)
                .initial_connection_window_size(self.config.initial_connection_window_size)
                .adaptive_window(false);

            let (sender, conn) = tokio::time::timeout(
                self.config.connect_timeout,
                builder.handshake(TokioIo::new(tls_stream)),
            )
            .await
            .map_err(|_| H2TransportError::Timeout("HTTP/2 handshake"))?
            .map_err(|e| H2TransportError::Http(e.to_string()))?;

            tokio::spawn(async move {
                let _ = conn.await;
            });

            let slots = Arc::new(Semaphore::new(self.config.max_concurrent_streams));
            let pooled_sender = sender.clone();
            let pooled_slots = Arc::clone(&slots);
            self.insert_pooled_h2(
                key,
                PooledH2Connection {
                    sender: pooled_sender,
                    stream_slots: pooled_slots,
                },
            )
            .await;
            drop(connect_guard);

            self.execute_h2_stream(sender, slots, &sanitized, started, false)
                .await
        } else {
            // Clean HTTP/1.1 fallback on the already-established TLS stream.
            drop(connect_guard);
            self.execute_http11_over_tls(tls_stream, &req, started)
                .await
        }
    }

    /// Execute a full MITM proxy exchange: scope check -> request rewrite/intercept -> outbound
    /// multiplexed HTTP/2 (or HTTP/1.1 fallback) -> response rewrite/intercept -> SQLite + FTS5
    /// + BLAKE3 blob recording with `"HTTP/2"` / `"HTTP/1.1"` protocol metadata.
    #[allow(clippy::too_many_arguments)]
    pub async fn forward_mitm_exchange(
        &self,
        mut req: H2OutboundRequest,
        policy: &ScopePolicy,
        rewrite: &RewriteEngine,
        intercept: &InterceptController,
        store: &WorkspaceStore,
        blobs: &BlobStore,
        bus: &EventBus,
    ) -> Result<H2MitmExchangeResult, H2TransportError> {
        let host_port = req.host_port();
        match check_proxy_target(policy, &host_port, &req.method) {
            PolicyDecision::Allow => {}
            PolicyDecision::Deny { reason } | PolicyDecision::RequireApproval { reason } => {
                return Err(H2TransportError::PolicyDenied(reason));
            }
        }

        let alpn_policy = select_alpn_policy(&req.headers, self.config.enable_h2);
        let req_proto_hint = if alpn_policy == AlpnPolicy::PreferH2WithH1Fallback {
            "HTTP/2"
        } else {
            "HTTP/1.1"
        };

        // 1. Request-phase rewrite rules (safe on missing Host and H2 pseudo-headers)
        let request_rewrite_trace = if alpn_policy == AlpnPolicy::PreferH2WithH1Fallback {
            rewrite.apply_h2_request(
                &req.method,
                &host_port,
                &mut req.path_and_query,
                &mut req.headers,
                &mut req.body,
            )
        } else {
            rewrite.apply_request(
                &req.method,
                &host_port,
                &mut req.path_and_query,
                &mut req.headers,
                &mut req.body,
            )
        };

        // 2. Request-phase interactive intercept breakpoint
        match intercept
            .maybe_pause_with_protocol(
                InterceptPhase::Request,
                &req.method,
                &host_port,
                &req.path_and_query,
                None,
                &req.headers,
                &req.body,
                Some(req_proto_hint),
            )
            .await
        {
            InterceptResolution::Forward => {}
            InterceptResolution::Modify {
                path,
                headers,
                body_utf8,
                ..
            } => {
                if let Some(p) = path
                    && !p.is_empty()
                {
                    req.path_and_query = p;
                }
                let new_body = body_utf8.into_bytes();
                let body_changed = new_body != req.body;
                req.headers = headers;
                req.body = new_body;
                if body_changed {
                    sync_content_length_header(&mut req.headers, req.body.len());
                }
            }
            InterceptResolution::Drop {
                status_code,
                reason,
            } => {
                return Err(H2TransportError::InterceptDropped {
                    status_code,
                    reason,
                });
            }
        }

        // Re-validate path & scope after rewrite/intercept mutations
        if let Err(err) = egress::validate_request_target_path(&req.path_and_query) {
            return Err(H2TransportError::InvalidPath(err));
        }
        match check_proxy_target(policy, &host_port, &req.method) {
            PolicyDecision::Allow => {}
            PolicyDecision::Deny { reason } | PolicyDecision::RequireApproval { reason } => {
                return Err(H2TransportError::PolicyDenied(reason));
            }
        }

        let req_method_recorded = req.method.clone();
        let req_path_recorded = req.path_and_query.clone();
        let req_headers_recorded = req.headers.clone();
        let req_body_recorded = Bytes::from(req.body.clone());

        // 3. Dispatch over outbound ALPN h2 / http/1.1 transport
        let mut resp = self.send(req).await?;

        // 4. Response-phase rewrite rules
        let mut resp_body_vec = resp.body.to_vec();
        let response_rewrite_trace = if resp.protocol.is_h2() {
            rewrite.apply_h2_response(
                &req_method_recorded,
                &host_port,
                &req_path_recorded,
                &mut resp.status_code,
                &mut resp.headers,
                &mut resp_body_vec,
            )
        } else {
            rewrite.apply_response(
                &req_method_recorded,
                &host_port,
                &req_path_recorded,
                &mut resp.status_code,
                &mut resp.headers,
                &mut resp_body_vec,
            )
        };

        // 5. Response-phase interactive intercept breakpoint
        match intercept
            .maybe_pause_with_protocol(
                InterceptPhase::Response,
                &req_method_recorded,
                &host_port,
                &req_path_recorded,
                Some(resp.status_code),
                &resp.headers,
                &resp_body_vec,
                Some(resp.protocol.as_str()),
            )
            .await
        {
            InterceptResolution::Forward => {}
            InterceptResolution::Modify {
                status_code,
                headers,
                body_utf8,
                ..
            } => {
                if let Some(st) = status_code {
                    resp.status_code = st;
                }
                let new_body = body_utf8.into_bytes();
                let body_changed = new_body != resp_body_vec;
                resp.headers = headers;
                resp_body_vec = new_body;
                if body_changed {
                    sync_content_length_header(&mut resp.headers, resp_body_vec.len());
                }
            }
            InterceptResolution::Drop {
                status_code,
                reason,
            } => {
                return Err(H2TransportError::InterceptDropped {
                    status_code,
                    reason,
                });
            }
        }

        resp.body = Bytes::from(resp_body_vec);

        // 6. Persist evidence into WorkspaceStore (SQLite + FTS5) + BLAKE3 BlobStore + EventBus
        let ts_ms = now_ms();
        let req_hash = if !req_body_recorded.is_empty()
            && req_body_recorded.len() <= self.config.max_response_body_bytes
        {
            blobs.put(&req_body_recorded).ok()
        } else {
            None
        };
        let resp_hash =
            if !resp.body.is_empty() && resp.body.len() <= self.config.max_response_body_bytes {
                blobs.put(&resp.body).ok()
            } else {
                None
            };

        let mut stored_resp_headers = resp.headers.clone();
        stored_resp_headers.insert(
            PROTOCOL_METADATA_HEADER.to_string(),
            resp.protocol.as_str().to_string(),
        );

        let record = TrafficRecord {
            id: 0,
            timestamp_ms: ts_ms,
            method: req_method_recorded.clone(),
            host: host_port.clone(),
            path: req_path_recorded.clone(),
            status_code: resp.status_code,
            request_blob_hash: req_hash,
            response_blob_hash: resp_hash,
            request_headers_json: serde_json::to_string(&req_headers_recorded)
                .unwrap_or_else(|_| "{}".to_string()),
            response_headers_json: serde_json::to_string(&stored_resp_headers)
                .unwrap_or_else(|_| "{}".to_string()),
        };

        let req_enc = req_headers_recorded
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("content-encoding"))
            .map(|(_, v)| v.as_str());
        let resp_enc = resp
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("content-encoding"))
            .map(|(_, v)| v.as_str());
        let req_text = encoding::decode_body_for_text(req_enc, &req_body_recorded);
        let resp_text = encoding::decode_body_for_text(resp_enc, &resp.body);

        let traffic_id = store
            .record_traffic_with_fts(&record, &req_text, &resp_text)
            .ok();

        if let Some(tid) = traffic_id {
            bus.publish_with_payload(
                Actor::System,
                EventKind::TrafficExchangeCaptured,
                format!(
                    "[{}] {req_method_recorded} {host_port}{req_path_recorded} -> {}",
                    resp.protocol.as_str(),
                    resp.status_code
                ),
                json!({
                    "traffic_id": tid,
                    "protocol": resp.protocol.as_str(),
                    "method": req_method_recorded,
                    "host": host_port,
                    "path": req_path_recorded,
                    "status": resp.status_code,
                }),
            );
        }

        Ok(H2MitmExchangeResult {
            response: resp,
            traffic_id,
            request_rewrite_trace,
            response_rewrite_trace,
        })
    }

    async fn send_forced_http11(
        &self,
        req: H2OutboundRequest,
        started: Instant,
    ) -> Result<H2OutboundResponse, H2TransportError> {
        let tls_stream = self
            .connect_tls(req.target_addr, &req.host, &self.tls_h1)
            .await?;
        self.execute_http11_over_tls(tls_stream, &req, started)
            .await
    }

    async fn connect_tls(
        &self,
        target_addr: SocketAddr,
        host: &str,
        tls_cfg: &Arc<rustls::ClientConfig>,
    ) -> Result<TlsStream<TcpStream>, H2TransportError> {
        let tcp =
            tokio::time::timeout(self.config.connect_timeout, TcpStream::connect(target_addr))
                .await
                .map_err(|_| H2TransportError::Timeout("TCP connect"))?
                .map_err(|e| H2TransportError::Connect(e.to_string()))?;

        let clean_host = host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(host);
        let server_name = ServerName::try_from(clean_host.to_string())
            .map_err(|e| H2TransportError::Tls(format!("invalid SNI '{host}': {e}")))?;

        let connector = TlsConnector::from(Arc::clone(tls_cfg));
        tokio::time::timeout(
            self.config.connect_timeout,
            connector.connect(server_name, tcp),
        )
        .await
        .map_err(|_| H2TransportError::Timeout("TLS handshake"))?
        .map_err(|e| H2TransportError::Tls(e.to_string()))
    }

    async fn execute_h2_stream(
        &self,
        mut sender: hyper::client::conn::http2::SendRequest<Full<Bytes>>,
        stream_slots: Arc<Semaphore>,
        sanitized: &SanitizedH2Request,
        started: Instant,
        reused_connection: bool,
    ) -> Result<H2OutboundResponse, H2TransportError> {
        let _permit =
            tokio::time::timeout(self.config.request_timeout, stream_slots.acquire_owned())
                .await
                .map_err(|_| H2TransportError::Timeout("HTTP/2 stream slot acquisition"))?
                .map_err(|_| {
                    H2TransportError::Http("HTTP/2 stream semaphore closed".to_string())
                })?;

        tokio::time::timeout(self.config.request_timeout, sender.ready())
            .await
            .map_err(|_| H2TransportError::Timeout("HTTP/2 sender readiness"))?
            .map_err(|e| H2TransportError::Http(e.to_string()))?;

        let hyper_req = build_hyper_h2_request(sanitized)?;
        let resp =
            tokio::time::timeout(self.config.request_timeout, sender.send_request(hyper_req))
                .await
                .map_err(|_| H2TransportError::Timeout("HTTP/2 response headers"))?
                .map_err(|e| H2TransportError::Http(e.to_string()))?;

        let status_code = resp.status().as_u16();
        let headers = sanitize_h2_response_headers(
            status_code,
            resp.headers(),
            self.config.max_header_list_size as usize,
        )?;
        let (_, incoming_body) = resp.into_parts();
        let body = read_body_bounded(
            incoming_body,
            self.config.max_response_body_bytes,
            self.config.request_timeout,
        )
        .await?;
        let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(0);

        Ok(H2OutboundResponse {
            protocol: NegotiatedProtocol::Http2,
            status_code,
            headers,
            body,
            duration_ms,
            reused_connection,
        })
    }

    async fn execute_http11_over_tls(
        &self,
        tls_stream: TlsStream<TcpStream>,
        req: &H2OutboundRequest,
        started: Instant,
    ) -> Result<H2OutboundResponse, H2TransportError> {
        let hyper_req = build_hyper_http11_request(req)?;
        let (mut sender, conn) = tokio::time::timeout(
            self.config.connect_timeout,
            hyper::client::conn::http1::handshake(TokioIo::new(tls_stream)),
        )
        .await
        .map_err(|_| H2TransportError::Timeout("HTTP/1.1 handshake"))?
        .map_err(|e| H2TransportError::Http(e.to_string()))?;

        tokio::spawn(async move {
            let _ = conn.await;
        });

        let resp =
            tokio::time::timeout(self.config.request_timeout, sender.send_request(hyper_req))
                .await
                .map_err(|_| H2TransportError::Timeout("HTTP/1.1 response headers"))?
                .map_err(|e| H2TransportError::Http(e.to_string()))?;

        let status_code = resp.status().as_u16();
        let headers = header_map_to_btreemap(resp.headers());
        let (_, incoming_body) = resp.into_parts();
        let body = read_body_bounded(
            incoming_body,
            self.config.max_response_body_bytes,
            self.config.request_timeout,
        )
        .await?;
        let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(0);

        Ok(H2OutboundResponse {
            protocol: NegotiatedProtocol::Http11,
            status_code,
            headers,
            body,
            duration_ms,
            reused_connection: false,
        })
    }

    async fn try_get_pooled_h2(
        &self,
        key: &PoolKey,
    ) -> Option<(
        hyper::client::conn::http2::SendRequest<Full<Bytes>>,
        Arc<Semaphore>,
    )> {
        let mut pool = self.pool.lock().await;
        if let Some(entry) = pool.get(key) {
            if !entry.sender.is_closed() {
                return Some((entry.sender.clone(), Arc::clone(&entry.stream_slots)));
            }
            pool.remove(key);
        }
        None
    }

    async fn insert_pooled_h2(&self, key: PoolKey, conn: PooledH2Connection) {
        let mut pool = self.pool.lock().await;
        pool.retain(|_, c| !c.sender.is_closed());
        if pool.len() >= self.config.max_pooled_origins
            && !pool.contains_key(&key)
            && let Some(evict_key) = pool.keys().next().cloned()
        {
            pool.remove(&evict_key);
        }
        pool.insert(key, conn);
    }

    async fn evict_pooled_h2(&self, key: &PoolKey) {
        let mut pool = self.pool.lock().await;
        if pool.get(key).is_some_and(|c| c.sender.is_closed()) {
            pool.remove(key);
        }
    }

    async fn origin_connect_lock(&self, key: &PoolKey) -> Arc<Mutex<()>> {
        let mut locks = self.connect_locks.lock().await;
        if locks.len() > self.config.max_pooled_origins.saturating_mul(2) {
            locks.retain(|_, lock| Arc::strong_count(lock) > 1);
        }
        Arc::clone(
            locks
                .entry(key.clone())
                .or_insert_with(|| Arc::new(Mutex::new(()))),
        )
    }
}

fn build_tls_client_config(
    root_store: RootCertStore,
    alpn_protocols: Vec<Vec<u8>>,
) -> Result<Arc<rustls::ClientConfig>, H2TransportError> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| H2TransportError::Tls(e.to_string()))?
        .with_root_certificates(root_store)
        .with_no_client_auth();
    cfg.alpn_protocols = alpn_protocols;
    Ok(Arc::new(cfg))
}

fn build_hyper_h2_request(
    sanitized: &SanitizedH2Request,
) -> Result<Request<Full<Bytes>>, H2TransportError> {
    let method = Method::from_bytes(sanitized.method.as_bytes())
        .map_err(|e| H2TransportError::InvalidMethod(e.to_string()))?;
    let uri_str = if sanitized.path == "*" {
        format!("{}://{}", sanitized.scheme, sanitized.authority)
    } else {
        format!(
            "{}://{}{}",
            sanitized.scheme, sanitized.authority, sanitized.path
        )
    };
    let uri: Uri = uri_str
        .parse()
        .map_err(|e: hyper::http::uri::InvalidUri| H2TransportError::InvalidPath(e.to_string()))?;

    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .version(Version::HTTP_2);

    for (name, value) in &sanitized.headers {
        let hdr_name = HeaderName::from_bytes(name.as_bytes()).map_err(|e| {
            H2TransportError::InvalidHeader {
                name: name.clone(),
                reason: e.to_string(),
            }
        })?;
        let hdr_value =
            HeaderValue::from_str(value).map_err(|e| H2TransportError::InvalidHeader {
                name: name.clone(),
                reason: e.to_string(),
            })?;
        builder = builder.header(hdr_name, hdr_value);
    }

    builder
        .body(Full::new(sanitized.body.clone()))
        .map_err(|e| H2TransportError::Http(e.to_string()))
}

fn build_hyper_http11_request(
    req: &H2OutboundRequest,
) -> Result<Request<Full<Bytes>>, H2TransportError> {
    if !is_valid_http_token(&req.method) {
        return Err(H2TransportError::InvalidMethod(req.method.clone()));
    }
    validate_h2_path(&req.method, &req.path_and_query)?;

    let method = Method::from_bytes(req.method.as_bytes())
        .map_err(|e| H2TransportError::InvalidMethod(e.to_string()))?;
    let uri: Uri = req
        .path_and_query
        .parse()
        .map_err(|e: hyper::http::uri::InvalidUri| H2TransportError::InvalidPath(e.to_string()))?;

    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .version(Version::HTTP_11);
    let mut has_host = false;
    for (name, value) in &req.headers {
        if name.starts_with(':') {
            return Err(H2TransportError::ForbiddenPseudoHeader(name.clone()));
        }
        if !is_valid_http_token(name) {
            return Err(H2TransportError::InvalidHeader {
                name: name.clone(),
                reason: "header name contains forbidden characters".to_string(),
            });
        }
        if !is_valid_h2_header_value(value) {
            return Err(H2TransportError::InvalidHeader {
                name: name.clone(),
                reason: "header value contains forbidden CR/LF/NUL/control bytes".to_string(),
            });
        }
        if name.eq_ignore_ascii_case("proxy-connection")
            || name.eq_ignore_ascii_case(PROTOCOL_METADATA_HEADER)
        {
            continue;
        }
        if name.eq_ignore_ascii_case("host") {
            has_host = true;
        }
        builder = builder.header(name.as_str(), value.as_str());
    }
    if !has_host {
        builder = builder.header(hyper::header::HOST, req.host_port());
    }
    if !req.body.is_empty()
        && !req
            .headers
            .keys()
            .any(|k| k.eq_ignore_ascii_case("content-length"))
    {
        builder = builder.header(hyper::header::CONTENT_LENGTH, req.body.len().to_string());
    }
    builder
        .body(Full::new(Bytes::from(req.body.clone())))
        .map_err(|e| H2TransportError::Http(e.to_string()))
}

fn compute_h2_request_header_list_size(
    method: &str,
    scheme: &str,
    authority: &str,
    path: &str,
    headers: &BTreeMap<String, String>,
) -> usize {
    let mut total = (":method".len() + method.len() + 32)
        .saturating_add(":scheme".len() + scheme.len() + 32)
        .saturating_add(":authority".len() + authority.len() + 32)
        .saturating_add(":path".len() + path.len() + 32);
    for (name, value) in headers {
        total = total
            .saturating_add(name.len())
            .saturating_add(value.len())
            .saturating_add(32);
    }
    total
}

fn is_valid_http_token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

fn is_valid_h2_header_value(value: &str) -> bool {
    !value
        .bytes()
        .any(|b| b == b'\r' || b == b'\n' || b == 0 || (b < 0x20 && b != b'\t') || b == 0x7f)
}

fn validate_h2_path(method: &str, path: &str) -> Result<(), H2TransportError> {
    if path.is_empty() {
        return Err(H2TransportError::InvalidPath(
            "path must not be empty".to_string(),
        ));
    }
    if path
        .bytes()
        .any(|b| b <= 0x20 || b == 0x7f || b == b'\r' || b == b'\n')
    {
        return Err(H2TransportError::InvalidPath(
            "path contains whitespace or control bytes".to_string(),
        ));
    }
    if path == "*" && method.eq_ignore_ascii_case("OPTIONS") {
        return Ok(());
    }
    if !path.starts_with('/') {
        return Err(H2TransportError::InvalidPath(
            "HTTP/2 :path must start with '/'".to_string(),
        ));
    }
    Ok(())
}

fn validate_h2_authority(authority: &str) -> Result<(), H2TransportError> {
    if authority.is_empty() {
        return Err(H2TransportError::InvalidAuthority(
            "authority must not be empty".to_string(),
        ));
    }
    if authority.bytes().any(|b| {
        b <= 0x20 || b == 0x7f || b == b'@' || b == b'/' || b == b'?' || b == b'#' || b == b'\\'
    }) {
        return Err(H2TransportError::InvalidAuthority(format!(
            "authority '{authority}' contains forbidden characters"
        )));
    }
    Ok(())
}

fn format_authority(host: &str, port: u16) -> String {
    let trimmed = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    if trimmed.parse::<IpAddr>().is_ok_and(|ip| ip.is_ipv6()) {
        format!("[{trimmed}]:{port}")
    } else {
        format!("{trimmed}:{port}")
    }
}

fn sync_content_length_header(headers: &mut BTreeMap<String, String>, new_len: usize) {
    headers.retain(|k, _| {
        !k.eq_ignore_ascii_case("transfer-encoding") && !k.eq_ignore_ascii_case("content-length")
    });
    headers.insert("content-length".to_string(), new_len.to_string());
}

fn header_map_to_btreemap(headers: &hyper::HeaderMap) -> BTreeMap<String, String> {
    let mut map: BTreeMap<String, String> = BTreeMap::new();
    for (name, value) in headers {
        if let Ok(val) = value.to_str() {
            let key = name.as_str().to_string();
            if key.eq_ignore_ascii_case("set-cookie")
                && let Some(existing) = map.get_mut(&key)
            {
                existing.push('\n');
                existing.push_str(val);
            } else {
                map.insert(key, val.to_string());
            }
        }
    }
    map
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(0))
        .unwrap_or(0)
}

/// Helper to validate that a raw HTTP/2 response status code is valid for forwarding.
#[must_use]
pub fn is_valid_h2_status(code: u16) -> bool {
    code != 101 && StatusCode::from_u16(code).is_ok()
}

/// Normalize an HTTP/2 header map for rewrite and intercept passes:
/// strips pseudo-headers, invalid names/values, standard hop-by-hop headers, and headers
/// nominated by any `Connection` header; preserves valid `\n`-delimited multi-`Set-Cookie` lines.
pub(crate) fn sanitize_h2_header_map(
    headers: &BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    let mut connection_nominated: BTreeSet<String> = BTreeSet::new();
    for (name, value) in headers {
        if name.eq_ignore_ascii_case("connection") {
            for token in value.split(',') {
                let trimmed = token.trim().to_ascii_lowercase();
                if !trimmed.is_empty() {
                    connection_nominated.insert(trimmed);
                }
            }
        }
    }

    let mut clean: BTreeMap<String, String> = BTreeMap::new();
    for (name, value) in headers {
        if name.is_empty() || name.starts_with(':') || !is_valid_http_token(name) {
            continue;
        }
        let lower = name.to_ascii_lowercase();
        if is_h2_hop_by_hop_header(&lower) || connection_nominated.contains(&lower) {
            continue;
        }
        if lower == "set-cookie" {
            if let Some(valid_cookies) = sanitize_h2_set_cookie_value(value) {
                if let Some(existing) = clean.get_mut(&lower) {
                    existing.push('\n');
                    existing.push_str(&valid_cookies);
                } else {
                    clean.insert(lower, valid_cookies);
                }
            }
            continue;
        }
        if !is_valid_h2_header_value(value) {
            continue;
        }
        if lower == "te" && !value.trim().eq_ignore_ascii_case("trailers") {
            continue;
        }
        clean.insert(lower, value.clone());
    }
    clean
}

fn sanitize_h2_set_cookie_value(value: &str) -> Option<String> {
    if value.bytes().any(|b| b == b'\r' || b == 0) {
        return None;
    }
    let lines: Vec<&str> = value
        .split('\n')
        .filter(|line| !line.is_empty() && is_valid_h2_header_value(line))
        .collect();
    if lines.is_empty() {
        None
    } else {
        Some(lines.join("\n"))
    }
}

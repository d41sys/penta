//! WebSocket Workbench: Bounded Bidirectional Frame Log, Passive CSWSH & WebSocket
//! Security Auditor, and Scope-Gated SSRF-Pinned RFC 6455 Live Repeater (`#159`).
//!
//! # Security & Resource Invariants
//! - Frame log storage is bounded to `1..=MAX_WS_LOG_FRAMES` (`4_096`) via O(1) `VecDeque`
//!   eviction, and individual frame payloads are capped at [`MAX_WS_FRAME_PAYLOAD_BYTES`]
//!   (`256 KiB`) with explicit truncation tracking (`CWE-400`).
//! - Sensitive authentication/cookie headers and query-string credentials are masked in
//!   [`fmt::Debug`] and NEVER emitted in security finding `evidence` strings.
//! - Passive JSON inspection uses bounded iterative traversal (`depth <= 16`, `nodes <= 4_096`)
//!   with zero recursion.
//! - Live RFC 6455 replay enforces fail-closed [`ScopePolicy::evaluate_url`] with
//!   [`ActionRisk::Active`] BEFORE any DNS lookup or TCP dial (so `passive_only_lock == true`
//!   aborts with zero dials), pins dial targets via [`PinnedResolver::resolve_and_pin`],
//!   caps handshake reads at [`MAX_WS_HANDSHAKE_BYTES`] (`16 KiB`), validates exact RFC 6455
//!   §4.2.2 `Sec-WebSocket-Accept` SHA-1 digests, sends masked client frames, and enforces
//!   one shared wall-clock deadline across resolution, connect, TLS, handshake, send, and read.

use crate::credential_names::{is_credential_name, is_secret_in_url};
use std::borrow::Cow;
use std::collections::{BTreeSet, VecDeque};
use std::fmt;
use std::net::IpAddr;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use domain::{
    Actor, BlobStore, EventBus, EventKind, HeaderList, NewWsConnection, TrafficTool, WorkspaceStore,
};
use hyper::header::{HeaderName, HeaderValue};
use policy::{ActionRisk, DnsPinError, PinnedResolver, PolicyDecision, ScopePolicy};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot};
use url::Url;

use crate::audit_config::validate_custom_header_name;
use crate::dial::{self, RouteError};
use crate::egress::validate_request_target_path;
use crate::group_send::{NO_VAULT, holds_handle};
use crate::reach::{TimedStream, WaitedTooLong};
use crate::upstream::Upstream;
use crate::websocket::{
    ParsedWsFrame, WsCompressedSize, WsDecodeError, WsFrameDecoder, WsFrameOwner, closed_by_limit,
    record_ws_frame, record_ws_notice,
};
use crate::ws_deflate::MessageInflater;

/// Hard upper bound on frames retained in a [`WsWorkbenchLog`] ring buffer (`4_096`).
pub const MAX_WS_LOG_FRAMES: usize = 4_096;

/// Hard upper bound on a single WebSocket frame payload in bytes (`256 KiB`).
pub const MAX_WS_FRAME_PAYLOAD_BYTES: usize = 256 * 1024;

/// Hard upper bound on HTTP/1.1 WebSocket upgrade handshake response headers (`16 KiB`).
pub const MAX_WS_HANDSHAKE_BYTES: usize = 16 * 1024;

/// Hard upper bound on server response frames collected per live replay (`16`).
pub const MAX_WS_REPLAY_RESPONSE_FRAMES: usize = 16;

/// Default wall-clock timeout in milliseconds for live WebSocket replay (`5 seconds`).
pub const DEFAULT_WS_TIMEOUT_MS: u64 = 5_000;

/// Minimum clamped wall-clock timeout in milliseconds for live WebSocket replay (`100 ms`).
pub const MIN_WS_TIMEOUT_MS: u64 = 100;

/// Maximum clamped wall-clock timeout in milliseconds for live WebSocket replay (`30 seconds`).
pub const MAX_WS_TIMEOUT_MS: u64 = 30_000;

/// Maximum JSON nesting depth traversed when scanning server WebSocket frames.
pub const MAX_WS_JSON_DEPTH: usize = 16;

/// Maximum JSON nodes visited per server WebSocket frame during passive auditing.
pub const MAX_WS_JSON_NODES: usize = 4_096;

/// Uncompressed-to-compressed byte expansion ratio threshold flagging `permessage-deflate`
/// compression bomb risk (`CWE-409`).
pub const WS_COMPRESSION_BOMB_RATIO: usize = 20;

/// Smallest unpacked message the ratio applies to: a repeated heartbeat shrinks to a few bytes
/// and costs its reader nothing.
const WS_COMPRESSION_BOMB_MIN_BYTES: usize = 64 * 1024;

const WS_RFC6455_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

const FORBIDDEN_WS_CUSTOM_HEADERS: &[&str] = &[
    "host",
    "upgrade",
    "connection",
    "sec-websocket-key",
    "sec-websocket-version",
    "sec-websocket-accept",
    "content-length",
    "transfer-encoding",
    "keep-alive",
    "proxy-connection",
    "te",
    "trailer",
];

/// Query parameters that are a finding whatever their value.
const SENSITIVE_WS_QUERY_PARAMS: &[&str] = &[
    "token",
    "jwt",
    "api_key",
    "apikey",
    "access_token",
    "secret",
    "session",
    "session_id",
    "auth",
    "password",
];

const ANTI_CSRF_HEADERS: &[&str] = &[
    "x-csrf-token",
    "x-xsrf-token",
    "csrf-token",
    "x-csrftoken",
    "x-anti-csrf",
];

const ANTI_CSRF_QUERY_PARAMS: &[&str] = &["csrf", "_csrf", "csrf_token", "xsrf_token"];

const SERVER_DEBUG_MARKERS: &[(&str, &str)] = &[
    ("traceback", "traceback"),
    ("at java.", "at java."),
    ("goroutine ", "goroutine "),
    ("sqlstate[", "SQLSTATE["),
];

const SENSITIVE_SERVER_JSON_KEYS: &[&str] = &[
    "passwordhash",
    "apisecret",
    "privatekey",
    "secretkey",
    "totpsecret",
    "resettoken",
];

// ============================================================================
// 1. Error & Core Types
// ============================================================================

/// Typed errors returned by WebSocket replay validation, scope/SSRF gating, and RFC 6455 I/O.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum WsWorkbenchError {
    #[error("invalid WebSocket URL '{url}': {reason}")]
    InvalidUrl { url: String, reason: String },
    #[error("invalid RFC 9110 header name '{0}'")]
    InvalidHeaderName(String),
    #[error("invalid HTTP header value for '{name}': {reason}")]
    InvalidHeaderValue { name: String, reason: String },
    #[error("forbidden or WebSocket-managed header '{0}'")]
    ForbiddenHeader(String),
    #[error("header or URL contains forbidden control characters (CR/LF/NUL)")]
    ForbiddenControlChars,
    #[error("WebSocket payload size {size} exceeds limit {max} bytes")]
    PayloadTooLarge { size: usize, max: usize },
    #[error("scope policy denied '{url}': {reason}")]
    ScopeDenied { url: String, reason: String },
    #[error("DNS resolver initialization failed: {0}")]
    ResolverInit(String),
    #[error("DNS pinning blocked '{host}': {reason}")]
    DnsPinFailed { host: String, reason: String },
    #[error("WebSocket transport error for '{url}': {reason}")]
    Transport { url: String, reason: String },
    #[error("WebSocket operation timed out for '{url}'")]
    Timeout { url: String },
    #[error("WebSocket upgrade response headers exceeded {limit} byte limit")]
    HandshakeTooLarge { limit: usize },
    #[error("WebSocket handshake failed with HTTP {status}: {reason}")]
    HandshakeFailed { status: u16, reason: String },
    #[error("Sec-WebSocket-Accept mismatch: expected '{expected}', got '{actual}'")]
    InvalidAcceptKey { expected: String, actual: String },
    #[error("WebSocket protocol error: {0}")]
    ProtocolError(String),
    #[error("{0}; nothing was sent")]
    VaultHandle(&'static str),
}

/// Direction of a captured or replayed WebSocket frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WsDirection {
    ClientToServer,
    ServerToClient,
}

impl WsDirection {
    /// Stored and displayed label (`client_to_server` / `server_to_client`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ClientToServer => "client_to_server",
            Self::ServerToClient => "server_to_client",
        }
    }
}

/// RFC 6455 WebSocket frame opcode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WsOpcode {
    Continuation,
    Text,
    Binary,
    Close,
    Ping,
    Pong,
}

impl WsOpcode {
    /// Convert a raw 4-bit RFC 6455 opcode byte into [`WsOpcode`].
    #[must_use]
    pub const fn from_raw(raw: u8) -> Option<Self> {
        match raw {
            0x0 => Some(Self::Continuation),
            0x1 => Some(Self::Text),
            0x2 => Some(Self::Binary),
            0x8 => Some(Self::Close),
            0x9 => Some(Self::Ping),
            0xA => Some(Self::Pong),
            _ => None,
        }
    }

    /// Return the wire 4-bit RFC 6455 opcode value.
    #[must_use]
    pub const fn as_raw(self) -> u8 {
        match self {
            Self::Continuation => 0x0,
            Self::Text => 0x1,
            Self::Binary => 0x2,
            Self::Close => 0x8,
            Self::Ping => 0x9,
            Self::Pong => 0xA,
        }
    }

    /// Return a lowercase display label for the opcode.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Continuation => "continuation",
            Self::Text => "text",
            Self::Binary => "binary",
            Self::Close => "close",
            Self::Ping => "ping",
            Self::Pong => "pong",
        }
    }
}

/// Lossless decoded preview representation for a WebSocket frame payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum WsPayloadView {
    Text(String),
    Json(Value),
    BinaryHex(String),
}

// ============================================================================
// 2. Bounded Bidirectional Frame Log
// ============================================================================

/// Single bidirectional WebSocket frame stored in [`WsWorkbenchLog`] or returned by replay.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WsLoggedFrame {
    pub seq: u64,
    pub connection_id: String,
    pub timestamp_ms: i64,
    pub direction: WsDirection,
    pub opcode: WsOpcode,
    pub fin: bool,
    pub masked: bool,
    pub payload_bytes: Vec<u8>,
    pub original_len: usize,
    pub truncated: bool,
    pub payload_view: WsPayloadView,
    /// Wire compressed payload size in bytes when `permessage-deflate` was active (`0` if none).
    #[serde(default)]
    pub compressed_bytes: usize,
    /// Uncompressed payload size in bytes (defaults to `original_len`).
    #[serde(default)]
    pub uncompressed_bytes: usize,
}

impl WsLoggedFrame {
    /// Construct a bounded [`WsLoggedFrame`] from raw payload bytes, enforcing
    /// [`MAX_WS_FRAME_PAYLOAD_BYTES`] truncation and building a lossless [`WsPayloadView`].
    #[must_use]
    pub fn from_raw(
        seq: u64,
        connection_id: impl Into<String>,
        timestamp_ms: i64,
        direction: WsDirection,
        opcode: WsOpcode,
        payload: &[u8],
    ) -> Self {
        let original_len = payload.len();
        let truncated = original_len > MAX_WS_FRAME_PAYLOAD_BYTES;
        let cap = original_len.min(MAX_WS_FRAME_PAYLOAD_BYTES);
        let payload_bytes = payload[..cap].to_vec();
        let payload_view = build_payload_view(opcode, &payload_bytes, truncated);
        Self {
            seq,
            connection_id: connection_id.into(),
            timestamp_ms,
            direction,
            opcode,
            fin: true,
            masked: matches!(direction, WsDirection::ClientToServer),
            payload_bytes,
            original_len,
            truncated,
            payload_view,
            compressed_bytes: 0,
            uncompressed_bytes: original_len,
        }
    }

    /// Set explicit RFC 6455 `FIN` and `MASK` frame header flags.
    #[must_use]
    pub const fn with_flags(mut self, fin: bool, masked: bool) -> Self {
        self.fin = fin;
        self.masked = masked;
        self
    }

    /// Attach the sizes of a message that crossed the wire as `permessage-deflate`, for
    /// compression-bomb ratio auditing (`CWE-409`). The payload is the inflated one.
    #[must_use]
    pub fn with_compression(mut self, compressed_bytes: usize, uncompressed_bytes: usize) -> Self {
        self.compressed_bytes = compressed_bytes;
        self.uncompressed_bytes = uncompressed_bytes;
        if uncompressed_bytes > self.payload_bytes.len() {
            self.original_len = uncompressed_bytes;
            self.truncated = true;
            self.payload_view = build_payload_view(self.opcode, &self.payload_bytes, true);
        }
        self
    }

    fn enforce_payload_cap(mut self) -> Self {
        if self.payload_bytes.len() > MAX_WS_FRAME_PAYLOAD_BYTES {
            self.original_len = self.original_len.max(self.payload_bytes.len());
            self.payload_bytes.truncate(MAX_WS_FRAME_PAYLOAD_BYTES);
            self.truncated = true;
            self.payload_view = build_payload_view(self.opcode, &self.payload_bytes, true);
        }
        self
    }

    fn matches_query(&self, needle_lower: &str) -> bool {
        if self
            .connection_id
            .to_ascii_lowercase()
            .contains(needle_lower)
            || self.opcode.as_str().contains(needle_lower)
        {
            return true;
        }
        match &self.payload_view {
            WsPayloadView::Text(text) => text.to_ascii_lowercase().contains(needle_lower),
            WsPayloadView::Json(val) => val.to_string().to_ascii_lowercase().contains(needle_lower),
            WsPayloadView::BinaryHex(hex_str) => {
                hex_str.to_ascii_lowercase().contains(needle_lower)
            }
        }
    }
}

fn build_payload_view(opcode: WsOpcode, payload: &[u8], truncated: bool) -> WsPayloadView {
    if opcode == WsOpcode::Binary {
        return WsPayloadView::BinaryHex(hex::encode(payload));
    }
    match std::str::from_utf8(payload) {
        Ok(text) => {
            if opcode == WsOpcode::Text
                && !truncated
                && let Ok(val) = serde_json::from_str::<Value>(text)
                && (val.is_object() || val.is_array())
            {
                return WsPayloadView::Json(val);
            }
            WsPayloadView::Text(text.to_string())
        }
        Err(err) if truncated && err.error_len().is_none() => {
            // Only the trailing bytes were cut across a multi-byte UTF-8 boundary.
            let valid_prefix = &payload[..err.valid_up_to()];
            match std::str::from_utf8(valid_prefix) {
                Ok(text) => WsPayloadView::Text(text.to_string()),
                Err(_) => WsPayloadView::BinaryHex(hex::encode(payload)),
            }
        }
        Err(_) => WsPayloadView::BinaryHex(hex::encode(payload)),
    }
}

/// Bounded O(1)-evicting bidirectional WebSocket frame ring buffer.
#[derive(Debug, Clone)]
pub struct WsWorkbenchLog {
    capacity: usize,
    frames: VecDeque<WsLoggedFrame>,
    next_seq: u64,
    evicted_count: u64,
}

impl Default for WsWorkbenchLog {
    fn default() -> Self {
        Self::new(MAX_WS_LOG_FRAMES)
    }
}

impl WsWorkbenchLog {
    /// Create a bounded frame log with capacity clamped to `1..=MAX_WS_LOG_FRAMES`.
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        let clamped = capacity.clamp(1, MAX_WS_LOG_FRAMES);
        Self {
            capacity: clamped,
            frames: VecDeque::with_capacity(clamped.min(256)),
            next_seq: 1,
            evicted_count: 0,
        }
    }

    /// Configured maximum number of frames retained (always in `1..=MAX_WS_LOG_FRAMES`).
    #[must_use]
    pub const fn capacity(&self) -> usize {
        self.capacity
    }

    /// Current number of frames in the log.
    #[must_use]
    pub fn len(&self) -> usize {
        self.frames.len()
    }

    /// Return `true` if no frames are stored.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.frames.is_empty()
    }

    /// Cumulative number of oldest frames evicted to maintain the capacity bound.
    #[must_use]
    pub const fn evicted_count(&self) -> u64 {
        self.evicted_count
    }

    /// Record a raw WebSocket frame with automatic sequence numbering, payload truncation, and
    /// O(1) ring-buffer eviction.
    pub fn record_frame(
        &mut self,
        connection_id: impl Into<String>,
        timestamp_ms: i64,
        direction: WsDirection,
        opcode: WsOpcode,
        payload: &[u8],
    ) -> &WsLoggedFrame {
        let seq = self.allocate_seq();
        let frame =
            WsLoggedFrame::from_raw(seq, connection_id, timestamp_ms, direction, opcode, payload);
        self.push_internal(frame)
    }

    /// Push a pre-constructed [`WsLoggedFrame`], enforcing payload size limits and O(1) eviction.
    pub fn push_frame(&mut self, mut frame: WsLoggedFrame) -> &WsLoggedFrame {
        if frame.seq == 0 {
            frame.seq = self.allocate_seq();
        } else {
            self.next_seq = self.next_seq.max(frame.seq.saturating_add(1));
        }
        let bounded = frame.enforce_payload_cap();
        self.push_internal(bounded)
    }

    /// Borrow all currently retained frames in FIFO order.
    #[must_use]
    pub const fn frames(&self) -> &VecDeque<WsLoggedFrame> {
        &self.frames
    }

    /// Return a cloned `Vec` snapshot of retained frames.
    #[must_use]
    pub fn snapshot(&self) -> Vec<WsLoggedFrame> {
        self.frames.iter().cloned().collect()
    }

    /// Clear all stored frames.
    pub fn clear(&mut self) {
        self.frames.clear();
    }

    /// Filter frames by optional `connection_id`, `direction`, and case-insensitive `query`
    /// substring against payload preview, connection ID, or opcode.
    #[must_use]
    pub fn filter_frames(
        &self,
        connection_id: Option<&str>,
        direction: Option<WsDirection>,
        query: Option<&str>,
    ) -> Vec<&WsLoggedFrame> {
        let needle_lower = query
            .map(str::trim)
            .filter(|q| !q.is_empty())
            .map(str::to_ascii_lowercase);

        self.frames
            .iter()
            .filter(|frame| {
                if let Some(cid) = connection_id
                    && frame.connection_id != cid
                {
                    return false;
                }
                if let Some(dir) = direction
                    && frame.direction != dir
                {
                    return false;
                }
                if let Some(ref needle) = needle_lower
                    && !frame.matches_query(needle)
                {
                    return false;
                }
                true
            })
            .collect()
    }

    fn allocate_seq(&mut self) -> u64 {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        seq
    }

    fn push_internal(&mut self, frame: WsLoggedFrame) -> &WsLoggedFrame {
        while self.frames.len() >= self.capacity {
            if self.frames.pop_front().is_some() {
                self.evicted_count = self.evicted_count.saturating_add(1);
            }
        }
        self.frames.push_back(frame);
        // `push_back` just inserted an element, so `back()` is guaranteed `Some`.
        // Avoid `.unwrap()`/`.expect()` per workspace lints by indexing the last valid slot.
        let last_idx = self.frames.len().saturating_sub(1);
        &self.frames[last_idx]
    }
}

// ============================================================================
// 3. Passive WebSocket Security Auditor
// ============================================================================

/// Severity assigned to a [`WsSecurityFinding`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WsSecuritySeverity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

/// High-level vulnerability category for passive WebSocket security auditing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WsSecurityCategory {
    CrossSiteWebSocketHijacking,
    TokenInQueryString,
    CleartextTransport,
    CompressionBombRisk,
    SensitiveDataExposure,
}

/// Structured security finding produced by [`analyze_ws_security`].
///
/// `evidence` strictly redacts sensitive authentication tokens, cookies, and JSON secret values.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WsSecurityFinding {
    pub rule_id: String,
    pub category: WsSecurityCategory,
    pub cwe: String,
    pub severity: WsSecuritySeverity,
    pub title: String,
    pub evidence: String,
    pub remediation: String,
}

/// Recorded WebSocket HTTP upgrade handshake inspected by [`analyze_ws_security`].
///
/// Custom [`fmt::Debug`] redacts sensitive header values (`Authorization`, `Cookie`, `Set-Cookie`,
/// `X-API-Key`, etc.) and masks query-string credentials in `url`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WsHandshakeAudit {
    pub url: String,
    #[serde(default)]
    pub request_headers: HeaderList,
    pub response_status: u16,
    #[serde(default)]
    pub response_headers: HeaderList,
}

impl fmt::Debug for WsHandshakeAudit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let req_headers = redact_headers_for_debug(&self.request_headers);
        let resp_headers = redact_headers_for_debug(&self.response_headers);
        f.debug_struct("WsHandshakeAudit")
            .field("url", &sanitize_url_for_display(&self.url))
            .field("request_headers", &req_headers)
            .field("response_status", &self.response_status)
            .field("response_headers", &resp_headers)
            .finish()
    }
}

/// Passively audit a WebSocket upgrade handshake and captured frames for CSWSH (`CWE-1385`),
/// query-string token leakage (`CWE-598`), cleartext `ws://` transport (`CWE-319`),
/// `permessage-deflate` compression bomb risk (`CWE-409`), and server-frame debug/secret
/// disclosure (`CWE-200` / `CWE-209`).
#[must_use]
pub fn analyze_ws_security(
    handshake: &WsHandshakeAudit,
    frames: &[WsLoggedFrame],
) -> Vec<WsSecurityFinding> {
    let mut findings = Vec::new();
    let parsed_url = Url::parse(&handshake.url).ok();
    let bounded_frames = &frames[..frames.len().min(MAX_WS_LOG_FRAMES)];

    check_cswsh(handshake, parsed_url.as_ref(), &mut findings);
    check_query_tokens(parsed_url.as_ref(), &mut findings);
    check_cleartext_transport(handshake, parsed_url.as_ref(), &mut findings);
    check_compression_bomb(handshake, bounded_frames, &mut findings);
    check_server_frame_leakage(bounded_frames, &mut findings);

    findings
}

fn check_cswsh(
    handshake: &WsHandshakeAudit,
    parsed_url: Option<&Url>,
    findings: &mut Vec<WsSecurityFinding>,
) {
    if handshake.response_status != 101 {
        return;
    }
    let has_cookie =
        get_header_ci(&handshake.request_headers, "cookie").is_some_and(|v| !v.trim().is_empty());
    if !has_cookie {
        return;
    }

    let wildcard_acao = get_header_ci(&handshake.response_headers, "access-control-allow-origin")
        .is_some_and(|v| v.trim() == "*");

    let has_anti_csrf_header = ANTI_CSRF_HEADERS.iter().any(|name| {
        get_header_ci(&handshake.request_headers, name).is_some_and(|v| !v.trim().is_empty())
    });
    let has_anti_csrf_query = parsed_url.is_some_and(|u| {
        u.query_pairs().any(|(k, v)| {
            !v.trim().is_empty()
                && ANTI_CSRF_QUERY_PARAMS.contains(&k.trim().to_ascii_lowercase().as_str())
        })
    });
    let has_anti_csrf = has_anti_csrf_header || has_anti_csrf_query;

    let origin_header = get_header_ci(&handshake.request_headers, "origin")
        .map(str::trim)
        .filter(|v| !v.is_empty());

    let mut reasons: Vec<String> = Vec::new();
    if wildcard_acao {
        reasons.push("response returned Access-Control-Allow-Origin: *".to_string());
    }
    if !has_anti_csrf {
        match origin_header {
            None => {
                reasons.push(
                    "missing Origin header without explicit anti-CSRF header/token".to_string(),
                );
            }
            Some(origin) if !is_same_ws_origin(origin, parsed_url) => {
                reasons.push(format!(
                    "cross-origin Origin '{}' accepted without explicit anti-CSRF header/token",
                    sanitize_origin_for_evidence(origin)
                ));
            }
            Some(_) => {}
        }
    }

    if !reasons.is_empty() {
        findings.push(WsSecurityFinding {
            rule_id: "WS-CSWSH-ORIGIN-BYPASS".to_string(),
            category: WsSecurityCategory::CrossSiteWebSocketHijacking,
            cwe: "CWE-1385".to_string(),
            severity: WsSecuritySeverity::High,
            title: "Potential Cross-Site WebSocket Hijacking (CSWSH) on cookie-authenticated upgrade"
                .to_string(),
            evidence: format!(
                "HTTP 101 Switching Protocols accepted Cookie-authenticated upgrade: {}",
                reasons.join("; ")
            ),
            remediation: "Strictly validate the Origin header against an exact server-side allowlist on WebSocket handshakes, reject missing/mismatched origins, avoid wildcard Access-Control-Allow-Origin, and require an unpredictable per-session anti-CSRF token or short-lived ticket for cookie-authenticated upgrades.".to_string(),
        });
    }
}

fn check_query_tokens(parsed_url: Option<&Url>, findings: &mut Vec<WsSecurityFinding>) {
    let Some(url) = parsed_url else {
        return;
    };
    let mut matched_keys = BTreeSet::new();
    for (k, v) in url.query_pairs() {
        if v.trim().is_empty() {
            continue;
        }
        if SENSITIVE_WS_QUERY_PARAMS.contains(&k.trim().to_ascii_lowercase().as_str())
            || is_secret_in_url(&k, &v)
        {
            matched_keys.insert(k.into_owned());
        }
    }
    if !matched_keys.is_empty() {
        let keys: Vec<String> = matched_keys.into_iter().collect();
        findings.push(WsSecurityFinding {
            rule_id: "WS-TOKEN-IN-QUERY".to_string(),
            category: WsSecurityCategory::TokenInQueryString,
            cwe: "CWE-598".to_string(),
            severity: WsSecuritySeverity::High,
            title: "Authentication token or secret transmitted in WebSocket URL query string"
                .to_string(),
            evidence: format!(
                "sensitive WebSocket query parameter(s): {} (values redacted)",
                keys.join(", ")
            ),
            remediation: "Avoid passing credentials or session tokens in WebSocket URLs (which leak into proxy logs, server access logs, and browser history). Authenticate via short-lived single-use upgrade tickets, secure HttpOnly cookies with strict Origin checks, or an initial authenticated WebSocket handshake message over wss://.".to_string(),
        });
    }
}

fn check_cleartext_transport(
    handshake: &WsHandshakeAudit,
    parsed_url: Option<&Url>,
    findings: &mut Vec<WsSecurityFinding>,
) {
    let Some(url) = parsed_url else {
        return;
    };
    if !url.scheme().eq_ignore_ascii_case("ws") {
        return;
    }
    let Some(host) = url.host_str() else {
        return;
    };
    if is_loopback_host(host) {
        return;
    }

    let carries_auth = get_header_ci(&handshake.request_headers, "cookie")
        .is_some_and(|v| !v.trim().is_empty())
        || get_header_ci(&handshake.request_headers, "authorization")
            .is_some_and(|v| !v.trim().is_empty());

    findings.push(WsSecurityFinding {
        rule_id: "WS-CLEARTEXT-TRANSPORT".to_string(),
        category: WsSecurityCategory::CleartextTransport,
        cwe: "CWE-319".to_string(),
        severity: if carries_auth {
            WsSecuritySeverity::High
        } else {
            WsSecuritySeverity::Medium
        },
        title: "Cleartext ws:// WebSocket transport used for non-loopback host".to_string(),
        evidence: format!(
            "unencrypted ws:// scheme targeting non-loopback host '{host}' (authenticated_headers={carries_auth})"
        ),
        remediation: "Migrate the endpoint to TLS-encrypted wss:// and enforce HSTS so upgrade headers, cookies, and bidirectional frame payloads cannot be intercepted or tampered with in transit.".to_string(),
    });
}

fn check_compression_bomb(
    handshake: &WsHandshakeAudit,
    frames: &[WsLoggedFrame],
    findings: &mut Vec<WsSecurityFinding>,
) {
    let ext_value =
        get_header_ci(&handshake.response_headers, "sec-websocket-extensions").or_else(|| {
            if handshake.response_headers.is_empty() {
                get_header_ci(&handshake.request_headers, "sec-websocket-extensions")
            } else {
                None
            }
        });

    if let Some(ext) = ext_value {
        let lower = ext.to_ascii_lowercase();
        if lower.contains("permessage-deflate")
            && !lower.contains("client_max_window_bits")
            && !lower.contains("server_max_window_bits")
        {
            findings.push(WsSecurityFinding {
                rule_id: "WS-DEFLATE-UNBOUNDED-WINDOW".to_string(),
                category: WsSecurityCategory::CompressionBombRisk,
                cwe: "CWE-409".to_string(),
                severity: WsSecuritySeverity::Medium,
                title: "permessage-deflate negotiated without max_window_bits memory bounds"
                    .to_string(),
                evidence: "Sec-WebSocket-Extensions enables permessage-deflate without client_max_window_bits or server_max_window_bits".to_string(),
                remediation: "Configure explicit client_max_window_bits and server_max_window_bits (plus strict decompressed message size limits) or disable permessage-deflate on untrusted endpoints.".to_string(),
            });
        }
    }

    let mut anomalous_count = 0usize;
    let mut max_ratio = 0usize;
    for frame in frames {
        if let Some(ratio) = frame.uncompressed_bytes.checked_div(frame.compressed_bytes)
            && ratio >= WS_COMPRESSION_BOMB_RATIO
            && frame.uncompressed_bytes >= WS_COMPRESSION_BOMB_MIN_BYTES
        {
            anomalous_count = anomalous_count.saturating_add(1);
            max_ratio = max_ratio.max(ratio);
        }
    }

    if anomalous_count > 0 {
        findings.push(WsSecurityFinding {
            rule_id: "WS-DEFLATE-EXPANSION-RATIO".to_string(),
            category: WsSecurityCategory::CompressionBombRisk,
            cwe: "CWE-409".to_string(),
            severity: WsSecuritySeverity::High,
            title: "Suspicious WebSocket permessage-deflate compression expansion ratio detected"
                .to_string(),
            evidence: format!(
                "{anomalous_count} frame(s) exhibited expansion ratio >= {WS_COMPRESSION_BOMB_RATIO}x (peak observed ratio: {max_ratio}x)"
            ),
            remediation: "Enforce hard streaming decompression byte caps before inflating WebSocket frames and reject frames exceeding safe expansion ratios.".to_string(),
        });
    }
}

fn check_server_frame_leakage(frames: &[WsLoggedFrame], findings: &mut Vec<WsSecurityFinding>) {
    let mut matched_debug_markers: BTreeSet<&'static str> = BTreeSet::new();
    let mut matched_json_keys: BTreeSet<String> = BTreeSet::new();

    for frame in frames {
        if frame.direction != WsDirection::ServerToClient {
            continue;
        }
        let bounded_bytes =
            &frame.payload_bytes[..frame.payload_bytes.len().min(MAX_WS_FRAME_PAYLOAD_BYTES)];

        // 1. Check verbose debug/stack-trace markers on text/JSON payloads.
        let text_owned: Option<String> = match &frame.payload_view {
            WsPayloadView::Text(t) => Some(t.to_ascii_lowercase()),
            WsPayloadView::Json(v) => Some(v.to_string().to_ascii_lowercase()),
            WsPayloadView::BinaryHex(_) => std::str::from_utf8(bounded_bytes)
                .ok()
                .map(str::to_ascii_lowercase),
        };
        if let Some(ref lower_text) = text_owned {
            for (needle, label) in SERVER_DEBUG_MARKERS {
                if lower_text.contains(needle) {
                    matched_debug_markers.insert(*label);
                }
            }
        }

        // 2. Bounded iterative JSON traversal for sensitive key names.
        match &frame.payload_view {
            WsPayloadView::Json(val) => {
                collect_matching_json_keys_bounded(
                    val,
                    SENSITIVE_SERVER_JSON_KEYS,
                    MAX_WS_JSON_DEPTH,
                    MAX_WS_JSON_NODES,
                    &mut matched_json_keys,
                );
            }
            WsPayloadView::Text(text) => {
                let trimmed = text.trim();
                if (trimmed.starts_with('{') || trimmed.starts_with('['))
                    && let Ok(val) = serde_json::from_str::<Value>(trimmed)
                {
                    collect_matching_json_keys_bounded(
                        &val,
                        SENSITIVE_SERVER_JSON_KEYS,
                        MAX_WS_JSON_DEPTH,
                        MAX_WS_JSON_NODES,
                        &mut matched_json_keys,
                    );
                }
            }
            WsPayloadView::BinaryHex(_) => {}
        }
    }

    if !matched_debug_markers.is_empty() {
        let markers: Vec<&str> = matched_debug_markers.into_iter().collect();
        findings.push(WsSecurityFinding {
            rule_id: "WS-SERVER-DEBUG-LEAKAGE".to_string(),
            category: WsSecurityCategory::SensitiveDataExposure,
            cwe: "CWE-209".to_string(),
            severity: WsSecuritySeverity::Medium,
            title: "Server WebSocket frames expose internal stack traces or database errors"
                .to_string(),
            evidence: format!(
                "server-to-client frame(s) matched static debug marker(s): {}",
                markers.join(", ")
            ),
            remediation: "Return opaque error codes over WebSocket error frames and write stack traces or SQL diagnostics strictly to server-side logs.".to_string(),
        });
    }

    if !matched_json_keys.is_empty() {
        let keys: Vec<String> = matched_json_keys.into_iter().collect();
        findings.push(WsSecurityFinding {
            rule_id: "WS-SERVER-SENSITIVE-JSON-KEYS".to_string(),
            category: WsSecurityCategory::SensitiveDataExposure,
            cwe: "CWE-200".to_string(),
            severity: WsSecuritySeverity::High,
            title: "Server WebSocket JSON frames expose sensitive credential or secret fields"
                .to_string(),
            evidence: format!(
                "server-to-client JSON frame(s) exposed sensitive key(s): {} (values redacted)",
                keys.join(", ")
            ),
            remediation: "Filter WebSocket outbound serializers through explicit allowlisted DTOs so password hashes, private keys, TOTP secrets, and reset tokens are never broadcast to clients.".to_string(),
        });
    }
}

// ============================================================================
// 4. Scope-Gated, SSRF-Pinned Live RFC 6455 WebSocket Repeater
// ============================================================================

const fn default_ws_timeout_ms() -> u64 {
    DEFAULT_WS_TIMEOUT_MS
}

const fn default_ws_max_response_frames() -> usize {
    MAX_WS_REPLAY_RESPONSE_FRAMES
}

/// Live RFC 6455 WebSocket replay request.
///
/// Custom [`fmt::Debug`] redacts sensitive headers, masks query-string tokens in `url`,
/// and omits raw frame payload contents.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WsReplayRequest {
    pub url: String,
    #[serde(default)]
    pub headers: HeaderList,
    #[serde(default)]
    pub origin: Option<String>,
    #[serde(default)]
    pub payload_text: Option<String>,
    #[serde(default)]
    pub payload_bytes: Option<Vec<u8>>,
    #[serde(default)]
    pub is_binary: bool,
    #[serde(default = "default_ws_timeout_ms")]
    pub timeout_ms: u64,
    #[serde(default = "default_ws_max_response_frames")]
    pub max_response_frames: usize,
}

impl WsReplayRequest {
    /// Build a text-frame WebSocket replay request with safe bounded defaults.
    #[must_use]
    pub fn text(url: impl Into<String>, payload: impl Into<String>) -> Self {
        Self {
            url: url.into(),
            headers: HeaderList::new(),
            origin: None,
            payload_text: Some(payload.into()),
            payload_bytes: None,
            is_binary: false,
            timeout_ms: DEFAULT_WS_TIMEOUT_MS,
            max_response_frames: MAX_WS_REPLAY_RESPONSE_FRAMES,
        }
    }

    /// Build a binary-frame WebSocket replay request with safe bounded defaults.
    #[must_use]
    pub fn binary(url: impl Into<String>, payload: Vec<u8>) -> Self {
        Self {
            url: url.into(),
            headers: HeaderList::new(),
            origin: None,
            payload_text: None,
            payload_bytes: Some(payload),
            is_binary: true,
            timeout_ms: DEFAULT_WS_TIMEOUT_MS,
            max_response_frames: MAX_WS_REPLAY_RESPONSE_FRAMES,
        }
    }

    fn resolved_payload_and_opcode(&self) -> (&[u8], WsOpcode) {
        if self.is_binary {
            let bytes = self
                .payload_bytes
                .as_deref()
                .or_else(|| self.payload_text.as_deref().map(str::as_bytes))
                .unwrap_or(&[]);
            (bytes, WsOpcode::Binary)
        } else {
            let bytes = self
                .payload_text
                .as_deref()
                .map(str::as_bytes)
                .or(self.payload_bytes.as_deref())
                .unwrap_or(&[]);
            (bytes, WsOpcode::Text)
        }
    }
}

impl fmt::Debug for WsReplayRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let masked_headers = redact_headers_for_debug(&self.headers);
        let (payload, opcode) = self.resolved_payload_and_opcode();
        f.debug_struct("WsReplayRequest")
            .field("url", &sanitize_url_for_display(&self.url))
            .field("headers", &masked_headers)
            .field("origin", &self.origin)
            .field("opcode", &opcode)
            .field("payload_len", &payload.len())
            .field("timeout_ms", &self.timeout_ms)
            .field("max_response_frames", &self.max_response_frames)
            .finish()
    }
}

/// Live RFC 6455 WebSocket replay outcome, captured response frames, and passive audit findings.
///
/// Custom [`fmt::Debug`] redacts sensitive handshake response headers (such as `Set-Cookie`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WsReplayResponse {
    pub url: String,
    pub handshake_status: u16,
    pub handshake_headers: HeaderList,
    pub sent_frame: WsLoggedFrame,
    pub received_frames: Vec<WsLoggedFrame>,
    pub security_findings: Vec<WsSecurityFinding>,
    pub elapsed_ms: u64,
}

impl fmt::Debug for WsReplayResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let masked_headers = redact_headers_for_debug(&self.handshake_headers);
        f.debug_struct("WsReplayResponse")
            .field("url", &sanitize_url_for_display(&self.url))
            .field("handshake_status", &self.handshake_status)
            .field("handshake_headers", &masked_headers)
            .field("sent_frame", &self.sent_frame)
            .field("received_frames_len", &self.received_frames.len())
            .field("security_findings", &self.security_findings)
            .field("elapsed_ms", &self.elapsed_ms)
            .finish()
    }
}

/// Execute a scope-gated, SSRF-pinned RFC 6455 WebSocket replay, going the way `upstream` says,
/// using the system [`PinnedResolver`].
pub async fn execute_ws_replay(
    request: &WsReplayRequest,
    scope: &ScopePolicy,
    upstream: &Upstream,
) -> Result<WsReplayResponse, WsWorkbenchError> {
    let resolver = PinnedResolver::from_system()
        .map_err(|err| WsWorkbenchError::ResolverInit(err.to_string()))?;
    execute_ws_replay_with_resolver(request, scope, upstream, &resolver).await
}

/// Variant of [`execute_ws_replay`] accepting an explicit [`PinnedResolver`].
pub async fn execute_ws_replay_with_resolver(
    request: &WsReplayRequest,
    scope: &ScopePolicy,
    upstream: &Upstream,
    resolver: &PinnedResolver,
) -> Result<WsReplayResponse, WsWorkbenchError> {
    let (payload, opcode) = request.resolved_payload_and_opcode();
    if payload.len() > MAX_WS_FRAME_PAYLOAD_BYTES {
        return Err(WsWorkbenchError::PayloadTooLarge {
            size: payload.len(),
            max: MAX_WS_FRAME_PAYLOAD_BYTES,
        });
    }
    let timeout = Duration::from_millis(
        request
            .timeout_ms
            .clamp(MIN_WS_TIMEOUT_MS, MAX_WS_TIMEOUT_MS),
    );
    let max_response_frames = request
        .max_response_frames
        .clamp(1, MAX_WS_REPLAY_RESPONSE_FRAMES);
    let started = Instant::now();
    let deadline = tokio::time::Instant::now() + timeout;
    let upgraded = dial_ws_upgrade(
        &WsDialTarget {
            raw_url: &request.url,
            origin: request.origin.as_deref(),
            headers: &request.headers,
        },
        scope,
        upstream,
        resolver,
        deadline,
    )
    .await?;
    run_ws_exchange(
        upgraded,
        &WsExchange {
            raw_url: &request.url,
            payload,
            opcode,
            max_response_frames,
            started,
            deadline,
        },
    )
    .await
}

/// Byte stream of an upgraded WebSocket connection (plain TCP or TLS).
trait WsIo: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> WsIo for T {}

struct WsDialTarget<'a> {
    raw_url: &'a str,
    origin: Option<&'a str>,
    headers: &'a HeaderList,
}

struct WsUpgraded {
    stream: Box<dyn WsIo>,
    sanitized_url: String,
    /// The URL as the scope judged it, without credentials.
    judged_url: String,
    opened: dial::OpenTo,
    sent_headers: HeaderList,
    handshake_status: u16,
    handshake_headers: HeaderList,
    /// Server bytes that arrived together with the 101 response.
    leftover: Vec<u8>,
    /// Why the upstream certificate was not trusted, for `wss` targets accepted anyway.
    cert_error: Option<String>,
}

/// Scope-check, pin, dial and upgrade `target`, all before `deadline`.
async fn dial_ws_upgrade(
    target: &WsDialTarget<'_>,
    scope: &ScopePolicy,
    upstream: &Upstream,
    resolver: &PinnedResolver,
    deadline: tokio::time::Instant,
) -> Result<WsUpgraded, WsWorkbenchError> {
    // A marker stands for a session and is never sent.
    let raw_url = &*if crate::login::wire::text_has_marker(target.raw_url) {
        Cow::Owned(crate::login::wire::without_markers(target.raw_url))
    } else {
        Cow::Borrowed(target.raw_url)
    };
    let sanitized_url = sanitize_url_for_display(raw_url);
    if contains_crlf_or_nul(target.raw_url) {
        return Err(WsWorkbenchError::ForbiddenControlChars);
    }
    let origin = target.origin.unwrap_or_default().as_bytes();
    if holds_handle(target.raw_url, target.headers, origin) {
        return Err(WsWorkbenchError::VaultHandle(NO_VAULT));
    }

    let parsed = Url::parse(raw_url).map_err(|e| WsWorkbenchError::InvalidUrl {
        url: sanitized_url.clone(),
        reason: e.to_string(),
    })?;
    let use_tls = match parsed.scheme() {
        "ws" => false,
        "wss" => true,
        other => {
            return Err(WsWorkbenchError::InvalidUrl {
                url: sanitized_url,
                reason: format!("unsupported WebSocket URL scheme '{other}' (expected ws or wss)"),
            });
        }
    };

    let raw_host = parsed
        .host_str()
        .filter(|h| !h.is_empty())
        .ok_or_else(|| WsWorkbenchError::InvalidUrl {
            url: sanitized_url.clone(),
            reason: "URL missing host".to_string(),
        })?
        .to_string();
    let port = parsed
        .port_or_known_default()
        .ok_or_else(|| WsWorkbenchError::InvalidUrl {
            url: sanitized_url.clone(),
            reason: "URL missing port".to_string(),
        })?;

    // Map ws/wss -> http/https for fail-closed ScopePolicy evaluation BEFORE any DNS or TCP dial.
    let http_equiv_url = map_ws_url_to_http(&parsed, use_tls)?;
    match scope.evaluate_url(&http_equiv_url, ActionRisk::Active) {
        PolicyDecision::Allow => {}
        PolicyDecision::Deny { reason } | PolicyDecision::RequireApproval { reason } => {
            return Err(WsWorkbenchError::ScopeDenied {
                url: sanitized_url,
                reason,
            });
        }
    }

    // Validate the origin-form request target path, Origin, and all custom headers strictly
    // BEFORE any DNS lookup or network dial.
    let path_and_query = build_origin_form_path(&parsed);
    validate_request_target_path(&path_and_query).map_err(|reason| {
        WsWorkbenchError::InvalidUrl {
            url: sanitized_url.clone(),
            reason,
        }
    })?;

    if let Some(orig) = target.origin {
        validate_header_value("Origin", orig)?;
    }
    // A marker stands for a session and is never sent.
    let mut unmarked = target.headers.clone();
    crate::login::wire::strip_markers(&mut String::new(), &mut unmarked, &mut Vec::new());
    let validated_headers = validate_ws_custom_headers(&unmarked)?;

    let route = tokio::time::timeout_at(
        deadline,
        dial::route(
            scope,
            resolver,
            None,
            upstream,
            &raw_host,
            port,
            ActionRisk::Active,
        ),
    )
    .await
    .map_err(|_| WsWorkbenchError::Timeout {
        url: sanitized_url.clone(),
    })?
    .map_err(|err| match err {
        RouteError::Target(err) => map_dns_pin_error(&sanitized_url, &raw_host, err),
        RouteError::Refused(reason) | RouteError::Own(reason) => WsWorkbenchError::ScopeDenied {
            url: sanitized_url.clone(),
            reason,
        },
    })?;

    let tcp = tokio::time::timeout_at(deadline, route.connect(true))
        .await
        .map_err(|_| WsWorkbenchError::Timeout {
            url: sanitized_url.clone(),
        })?
        .map_err(|err| WsWorkbenchError::Transport {
            url: sanitized_url.clone(),
            reason: err.to_string(),
        })?;

    let default_port = if use_tls { 443 } else { 80 };
    let host_header = if port == default_port {
        raw_host
    } else {
        format!("{raw_host}:{port}")
    };

    let (mut stream, cert_error): (Box<dyn WsIo>, _) = if use_tls {
        let tls = tokio::time::timeout_at(deadline, route.tls(tcp, &[], None))
            .await
            .map_err(|_| WsWorkbenchError::Timeout {
                url: sanitized_url.clone(),
            })?
            .map_err(|err| WsWorkbenchError::Transport {
                url: sanitized_url.clone(),
                reason: format!("TLS handshake failed: {err}"),
            })?;
        (Box::new(tls.stream), tls.cert_error)
    } else {
        (Box::new(tcp), None)
    };

    let mut nonce_bytes = [0_u8; 16];
    fill_secure_random(&mut nonce_bytes)?;
    let ws_key = base64::engine::general_purpose::STANDARD.encode(nonce_bytes);
    let expected_accept = compute_ws_accept_key(&ws_key);

    let mut sent_headers: HeaderList = [
        ("Host", host_header.as_str()),
        ("Upgrade", "websocket"),
        ("Connection", "Upgrade"),
        ("Sec-WebSocket-Key", ws_key.as_str()),
        ("Sec-WebSocket-Version", "13"),
    ]
    .into_iter()
    .collect();

    let mut raw_handshake = format!(
        "GET {path_and_query} HTTP/1.1\r\n\
         Host: {host_header}\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Key: {ws_key}\r\n\
         Sec-WebSocket-Version: 13\r\n"
    );
    if let Some(orig) = target.origin {
        raw_handshake.push_str(&format!("Origin: {orig}\r\n"));
        sent_headers.push("Origin", orig);
    }
    for (name, value) in &validated_headers {
        if target.origin.is_some() && name.eq_ignore_ascii_case("origin") {
            continue;
        }
        raw_handshake.push_str(&format!("{name}: {value}\r\n"));
        sent_headers.push(name.as_str(), value.as_str());
    }
    raw_handshake.push_str("\r\n");

    write_all_with_deadline(
        &mut stream,
        raw_handshake.as_bytes(),
        deadline,
        &sanitized_url,
    )
    .await?;

    let timeouts = route.timeouts();
    let answer_by = timeouts.first_byte().map_or(deadline, |limit| {
        deadline.min(tokio::time::Instant::now() + limit)
    });
    let (handshake_status, handshake_headers, leftover) =
        read_and_verify_handshake(&mut stream, &expected_accept, answer_by, &sanitized_url).await?;

    Ok(WsUpgraded {
        stream: Box::new(TimedStream::new(stream, timeouts)),
        sanitized_url,
        judged_url: sanitize_url_for_display(&http_equiv_url),
        opened: route.opened(),
        sent_headers,
        handshake_status,
        handshake_headers,
        leftover,
        cert_error,
    })
}

struct WsExchange<'a> {
    raw_url: &'a str,
    payload: &'a [u8],
    opcode: WsOpcode,
    max_response_frames: usize,
    started: Instant,
    deadline: tokio::time::Instant,
}

async fn run_ws_exchange(
    upgraded: WsUpgraded,
    ctx: &WsExchange<'_>,
) -> Result<WsReplayResponse, WsWorkbenchError> {
    let WsUpgraded {
        mut stream,
        sanitized_url,
        judged_url: _,
        opened: _,
        sent_headers,
        handshake_status,
        handshake_headers,
        leftover,
        // One-shot replays are not recorded, so there is no history item to flag.
        cert_error: _,
    } = upgraded;

    let mut mask_key = [0_u8; 4];
    fill_secure_random(&mut mask_key)?;
    let wire_frame = encode_ws_client_frame(true, ctx.opcode, mask_key, ctx.payload)?;
    write_all_with_deadline(&mut stream, &wire_frame, ctx.deadline, &sanitized_url).await?;

    let connection_id = format!("ws-replay-{}", now_epoch_ms());
    let sent_ts = now_epoch_ms();
    let sent_frame = WsLoggedFrame::from_raw(
        1,
        connection_id.clone(),
        sent_ts,
        WsDirection::ClientToServer,
        ctx.opcode,
        ctx.payload,
    )
    .with_flags(true, true);

    let mut decoder =
        WsFrameDecoder::with_limits(MAX_WS_FRAME_PAYLOAD_BYTES, MAX_WS_FRAME_PAYLOAD_BYTES);
    let mut inflater = MessageInflater::negotiated(&handshake_headers);
    let mut received_frames: Vec<WsLoggedFrame> = Vec::new();
    let mut saw_close = false;

    if !leftover.is_empty() {
        let initial_frames = decoder
            .push_and_drain(&leftover)
            .map_err(map_decode_error)?;
        for mut frame in initial_frames {
            let compressed = inflate_frame(inflater.as_mut(), &mut frame);
            if handle_server_frame(
                &mut stream,
                frame,
                compressed,
                &connection_id,
                &mut received_frames,
                ctx.deadline,
            )
            .await?
            {
                saw_close = true;
                break;
            }
            if received_frames.len() >= ctx.max_response_frames {
                break;
            }
        }
    }

    let mut read_buf = [0_u8; 4_096];
    while !saw_close && received_frames.len() < ctx.max_response_frames {
        match tokio::time::timeout_at(ctx.deadline, stream.read(&mut read_buf)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => {
                let decoded = decoder
                    .push_and_drain(&read_buf[..n])
                    .map_err(map_decode_error)?;
                for mut frame in decoded {
                    let compressed = inflate_frame(inflater.as_mut(), &mut frame);
                    if handle_server_frame(
                        &mut stream,
                        frame,
                        compressed,
                        &connection_id,
                        &mut received_frames,
                        ctx.deadline,
                    )
                    .await?
                    {
                        saw_close = true;
                        break;
                    }
                    if received_frames.len() >= ctx.max_response_frames {
                        break;
                    }
                }
            }
            Ok(Err(err)) => {
                if !received_frames.is_empty()
                    && matches!(
                        err.kind(),
                        std::io::ErrorKind::TimedOut
                            | std::io::ErrorKind::UnexpectedEof
                            | std::io::ErrorKind::ConnectionReset
                            | std::io::ErrorKind::BrokenPipe
                    )
                {
                    break;
                }
                return Err(WsWorkbenchError::Transport {
                    url: sanitized_url,
                    reason: err.to_string(),
                });
            }
            Err(_) => {
                if received_frames.is_empty() {
                    return Err(WsWorkbenchError::Timeout { url: sanitized_url });
                }
                break;
            }
        }
    }

    if !saw_close {
        let _ = send_clean_close(&mut stream, ctx.deadline).await;
    }

    let audit = WsHandshakeAudit {
        url: ctx.raw_url.to_string(),
        request_headers: sent_headers,
        response_status: handshake_status,
        response_headers: handshake_headers.clone(),
    };
    let security_findings = analyze_ws_security(&audit, &received_frames);
    let elapsed_ms = u64::try_from(ctx.started.elapsed().as_millis()).unwrap_or(u64::MAX);

    Ok(WsReplayResponse {
        url: sanitized_url,
        handshake_status,
        handshake_headers,
        sent_frame,
        received_frames,
        security_findings,
        elapsed_ms,
    })
}

// ============================================================================
// Interactive WebSocket Repeater sessions
// ============================================================================

/// Where to open a Repeater connection.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WsRepeaterTarget {
    pub url: String,
    /// Extra handshake headers; see [`repeater_headers_from_handshake`].
    #[serde(default)]
    pub headers: HeaderList,
    #[serde(default = "default_ws_timeout_ms")]
    pub connect_timeout_ms: u64,
}

impl fmt::Debug for WsRepeaterTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WsRepeaterTarget")
            .field("url", &sanitize_url_for_display(&self.url))
            .field("headers", &redact_headers_for_debug(&self.headers))
            .field("connect_timeout_ms", &self.connect_timeout_ms)
            .finish()
    }
}

/// Workspace the Repeater records its connection and frames into.
#[derive(Debug, Clone)]
pub struct WsRepeaterRecorder {
    pub store: WorkspaceStore,
    pub blobs: BlobStore,
    pub bus: EventBus,
    /// Connection whose handshake the session reuses.
    pub source_connection_id: Option<i64>,
}

/// Headers from a recorded upgrade request that a new handshake can reuse: cookies,
/// authorization, origin, subprotocols and custom headers. Hop-by-hop, per-handshake and
/// extension (compression) headers are left out because the Repeater negotiates its own.
#[must_use]
pub fn repeater_headers_from_handshake(recorded: &HeaderList) -> HeaderList {
    recorded
        .iter()
        .filter(|(name, _)| {
            let lower = name.trim().to_ascii_lowercase();
            !FORBIDDEN_WS_CUSTOM_HEADERS.contains(&lower.as_str())
                && lower != "sec-websocket-extensions"
                && !lower.starts_with("proxy-")
        })
        .collect()
}

enum RepeaterCommand {
    Send {
        opcode: WsOpcode,
        payload: Vec<u8>,
        reply: oneshot::Sender<Result<i64, WsWorkbenchError>>,
    },
    /// With why, when it was not the person who closed it.
    Close(Option<String>),
}

/// A live Repeater connection. Frames in both directions are recorded under
/// [`Self::connection_id`] with the Repeater as their tool.
#[derive(Debug)]
pub struct WsRepeaterSession {
    connection_id: i64,
    judged_url: String,
    opened: dial::OpenTo,
    handshake_status: u16,
    handshake_headers: HeaderList,
    commands: mpsc::Sender<RepeaterCommand>,
}

impl fmt::Debug for RepeaterCommand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Send {
                opcode, payload, ..
            } => write!(f, "Send({opcode:?}, {} bytes)", payload.len()),
            Self::Close(why) => f.debug_tuple("Close").field(why).finish(),
        }
    }
}

const REPEATER_WRITE_TIMEOUT: Duration = Duration::from_secs(10);

impl WsRepeaterSession {
    #[must_use]
    pub const fn connection_id(&self) -> i64 {
        self.connection_id
    }

    #[must_use]
    pub const fn handshake_status(&self) -> u16 {
        self.handshake_status
    }

    #[must_use]
    pub const fn handshake_headers(&self) -> &HeaderList {
        &self.handshake_headers
    }

    /// Why `scope` no longer lets this connection send. It was judged when it was opened; the
    /// scope may have changed since, or the dates of a signed one may be over.
    #[must_use]
    pub fn refusal(&self, scope: &ScopePolicy) -> Option<String> {
        match scope.evaluate_url(&self.judged_url, ActionRisk::Active) {
            PolicyDecision::Allow => self.opened.address_refusal(scope),
            PolicyDecision::Deny { reason } | PolicyDecision::RequireApproval { reason } => {
                Some(reason)
            }
        }
    }

    #[must_use]
    pub fn is_open(&self) -> bool {
        !self.commands.is_closed()
    }

    /// Send one text or binary message; returns the recorded frame ID.
    pub async fn send(&self, opcode: WsOpcode, payload: Vec<u8>) -> Result<i64, WsWorkbenchError> {
        if !matches!(opcode, WsOpcode::Text | WsOpcode::Binary) {
            return Err(WsWorkbenchError::ProtocolError(
                "the Repeater sends text or binary messages only".to_string(),
            ));
        }
        if payload.len() > MAX_WS_FRAME_PAYLOAD_BYTES {
            return Err(WsWorkbenchError::PayloadTooLarge {
                size: payload.len(),
                max: MAX_WS_FRAME_PAYLOAD_BYTES,
            });
        }
        let closed = || WsWorkbenchError::ProtocolError("the connection is closed".to_string());
        let (reply, rx) = oneshot::channel();
        self.commands
            .send(RepeaterCommand::Send {
                opcode,
                payload,
                reply,
            })
            .await
            .map_err(|_| closed())?;
        rx.await.map_err(|_| closed())?
    }

    /// Send a normal close frame and end the session.
    pub async fn close(&self) {
        let _ = self.commands.send(RepeaterCommand::Close(None)).await;
    }

    /// [`Self::close`] for the `reason` [`Self::refusal`] gave; the message list and the log
    /// say it.
    pub async fn close_refused(&self, reason: String) {
        let close = RepeaterCommand::Close(Some(reason));
        let _ = self.commands.send(close).await;
    }
}

/// Open a scope-checked Repeater connection to `target.url` and keep it running in the
/// background, recording every frame through `recorder`.
pub async fn open_ws_repeater(
    target: &WsRepeaterTarget,
    scope: &ScopePolicy,
    resolver: &PinnedResolver,
    recorder: WsRepeaterRecorder,
) -> Result<WsRepeaterSession, WsWorkbenchError> {
    policy::stop::run(
        policy::stop::WorkKind::Request,
        open_ws_repeater_now(target, scope, resolver, recorder),
    )
    .await
    .unwrap_or_else(|stopped| {
        Err(WsWorkbenchError::Transport {
            url: target.url.clone(),
            reason: stopped.to_string(),
        })
    })
}

async fn open_ws_repeater_now(
    target: &WsRepeaterTarget,
    scope: &ScopePolicy,
    resolver: &PinnedResolver,
    recorder: WsRepeaterRecorder,
) -> Result<WsRepeaterSession, WsWorkbenchError> {
    let timeout = Duration::from_millis(
        target
            .connect_timeout_ms
            .clamp(MIN_WS_TIMEOUT_MS, MAX_WS_TIMEOUT_MS),
    );
    let upstream =
        Upstream::load(&recorder.store).map_err(|reason| WsWorkbenchError::Transport {
            url: target.url.clone(),
            reason: format!("cannot apply the saved upstream settings: {reason}"),
        })?;
    let deadline = tokio::time::Instant::now() + upstream.timeouts().opening(timeout);
    let upgraded = dial_ws_upgrade(
        &WsDialTarget {
            raw_url: &target.url,
            origin: None,
            headers: &target.headers,
        },
        scope,
        &upstream,
        resolver,
        deadline,
    )
    .await?;

    let connection_id = recorder
        .store
        .open_ws_connection(&NewWsConnection {
            traffic_id: None,
            url: target.url.clone(),
            tool: TrafficTool::Repeater,
            source_connection_id: recorder.source_connection_id,
            opened_ms: now_epoch_ms(),
            request_headers_json: upgraded.sent_headers.to_json(),
        })
        .map_err(|err| WsWorkbenchError::ProtocolError(format!("could not record: {err}")))?;
    if let Some(err) = &upgraded.cert_error {
        record_ws_notice(
            &recorder.store,
            &recorder.blobs,
            &recorder.bus,
            WsFrameOwner {
                connection_id: Some(connection_id),
                traffic_id: None,
            },
            WsDirection::ServerToClient.as_str(),
            &format!("Upstream TLS certificate not verified: {err}"),
        );
    }

    let (commands, rx) = mpsc::channel(32);
    let session = WsRepeaterSession {
        connection_id,
        judged_url: upgraded.judged_url.clone(),
        opened: upgraded.opened.clone(),
        handshake_status: upgraded.handshake_status,
        handshake_headers: upgraded.handshake_headers.clone(),
        commands,
    };
    tokio::spawn(run_repeater(upgraded, rx, recorder, connection_id));
    Ok(session)
}

async fn run_repeater(
    upgraded: WsUpgraded,
    mut commands: mpsc::Receiver<RepeaterCommand>,
    recorder: WsRepeaterRecorder,
    connection_id: i64,
) {
    let owner = WsFrameOwner {
        connection_id: Some(connection_id),
        traffic_id: None,
    };
    let record = |direction, opcode: u8, payload: &[u8], compressed| {
        record_ws_frame(
            &recorder.store,
            &recorder.blobs,
            &recorder.bus,
            owner,
            direction,
            opcode,
            payload,
            compressed,
            false,
        )
    };
    // Listed before it is told, so that who reads the list on the event finds it.
    let notice = |direction: WsDirection, text: &str| {
        record_ws_notice(
            &recorder.store,
            &recorder.blobs,
            &recorder.bus,
            owner,
            direction.as_str(),
            text,
        );
        recorder
            .bus
            .publish(Actor::System, EventKind::WebSocketFrameCaptured, text);
    };
    let mut inflater = MessageInflater::negotiated(&upgraded.handshake_headers);
    let (mut reader, mut writer) = tokio::io::split(upgraded.stream);
    let mut decoder =
        WsFrameDecoder::with_limits(MAX_WS_FRAME_PAYLOAD_BYTES, MAX_WS_FRAME_PAYLOAD_BYTES);
    let mut pending = upgraded.leftover;
    let mut read_buf = vec![0_u8; 16 * 1024];
    'session: loop {
        if !pending.is_empty() {
            let mut frames = Vec::new();
            let decoded = decoder.drain_into(&pending, &mut frames);
            pending.clear();
            for mut frame in frames {
                let compressed = inflate_frame(inflater.as_mut(), &mut frame);
                record(
                    WsDirection::ServerToClient,
                    frame.opcode,
                    &frame.payload,
                    compressed,
                );
                let reply = match WsOpcode::from_raw(frame.opcode) {
                    Some(WsOpcode::Ping) => Some(WsOpcode::Pong),
                    Some(WsOpcode::Close) => Some(WsOpcode::Close),
                    _ => None,
                };
                if let Some(reply) = reply {
                    let body = if reply == WsOpcode::Close {
                        &frame.payload[..frame.payload.len().min(2)]
                    } else {
                        frame.payload.as_slice()
                    };
                    let _ = write_client_frame(&mut writer, reply, body).await;
                    if reply == WsOpcode::Close {
                        record(WsDirection::ClientToServer, reply.as_raw(), body, None);
                        break 'session;
                    }
                }
            }
            if let Err(err) = decoded {
                notice(
                    WsDirection::ServerToClient,
                    &format!("Penta closed this connection: {err}"),
                );
                break;
            }
        }
        tokio::select! {
            cmd = commands.recv() => match cmd {
                Some(RepeaterCommand::Send { opcode, payload, reply }) => {
                    let sent = write_client_frame(&mut writer, opcode, &payload).await;
                    let result = sent.and_then(|()| {
                        record(WsDirection::ClientToServer, opcode.as_raw(), &payload, None)
                            .ok_or_else(|| {
                                WsWorkbenchError::ProtocolError("could not record the frame".into())
                            })
                    });
                    let failed = result.is_err();
                    let _ = reply.send(result);
                    if failed {
                        break;
                    }
                }
                closing @ (Some(RepeaterCommand::Close(_)) | None) => {
                    if let Some(RepeaterCommand::Close(Some(reason))) = closing {
                        notice(
                            WsDirection::ClientToServer,
                            &format!("Penta closed this connection: {reason}"),
                        );
                    }
                    let normal = 1000_u16.to_be_bytes();
                    if write_client_frame(&mut writer, WsOpcode::Close, &normal).await.is_ok() {
                        record(
                            WsDirection::ClientToServer,
                            WsOpcode::Close.as_raw(),
                            &normal,
                            None,
                        );
                    }
                    break;
                }
            },
            read = reader.read(&mut read_buf) => match read {
                Ok(0) => break,
                // Many servers close without ending TLS first.
                Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => break,
                Err(err) => {
                    let why = WaitedTooLong::behind(&err).map_or_else(
                        || format!("The connection was lost: {err}"),
                        closed_by_limit,
                    );
                    notice(WsDirection::ServerToClient, &why);
                    break;
                }
                Ok(n) => pending.extend_from_slice(&read_buf[..n]),
            },
        }
    }
    drop(commands);
    let _ = recorder
        .store
        .close_ws_connection(connection_id, now_epoch_ms());
}

async fn write_client_frame<W>(
    writer: &mut W,
    opcode: WsOpcode,
    payload: &[u8],
) -> Result<(), WsWorkbenchError>
where
    W: AsyncWrite + Unpin,
{
    let mut mask = [0_u8; 4];
    fill_secure_random(&mut mask)?;
    let wire = encode_ws_client_frame(true, opcode, mask, payload)?;
    let io_error = |reason: String| WsWorkbenchError::Transport {
        url: String::new(),
        reason,
    };
    tokio::time::timeout(REPEATER_WRITE_TIMEOUT, async {
        writer.write_all(&wire).await?;
        writer.flush().await
    })
    .await
    .map_err(|_| io_error("write timed out".to_string()))?
    .map_err(|err| io_error(err.to_string()))
}

/// Replace the payload of a compressed message with its inflated bytes and return its sizes.
/// A message that cannot be inflated keeps its wire bytes.
fn inflate_frame(
    inflater: Option<&mut MessageInflater>,
    frame: &mut ParsedWsFrame,
) -> Option<WsCompressedSize> {
    if !frame.compressed {
        return None;
    }
    let mut inflated = inflater?.read(&frame.payload, MAX_WS_FRAME_PAYLOAD_BYTES)?;
    // Text cut inside a character would read as binary, which is saved without redaction.
    if inflated.total > inflated.payload.len()
        && let Err(e) = std::str::from_utf8(&inflated.payload)
        && e.error_len().is_none()
    {
        inflated.payload.truncate(e.valid_up_to());
    }
    let wire = std::mem::replace(&mut frame.payload, inflated.payload).len();
    Some(WsCompressedSize {
        wire,
        inflated: inflated.total,
    })
}

/// Log one server frame and answer it; true when it closed the connection.
async fn handle_server_frame<S>(
    stream: &mut S,
    frame: ParsedWsFrame,
    compressed: Option<WsCompressedSize>,
    connection_id: &str,
    received_frames: &mut Vec<WsLoggedFrame>,
    deadline: tokio::time::Instant,
) -> Result<bool, WsWorkbenchError>
where
    S: AsyncWrite + Unpin,
{
    if frame.masked {
        return Err(WsWorkbenchError::ProtocolError(
            "server sent masked WebSocket frame (RFC 6455 §5.1 violation)".to_string(),
        ));
    }
    let opcode = WsOpcode::from_raw(frame.opcode).ok_or_else(|| {
        WsWorkbenchError::ProtocolError(format!(
            "unsupported WebSocket frame opcode 0x{:x}",
            frame.opcode
        ))
    })?;

    let mut logged = WsLoggedFrame::from_raw(
        // The sent frame is 1.
        received_frames.len() as u64 + 2,
        connection_id.to_string(),
        now_epoch_ms(),
        WsDirection::ServerToClient,
        opcode,
        &frame.payload,
    )
    .with_flags(frame.fin, frame.masked);
    if let Some(size) = compressed {
        logged = logged.with_compression(size.wire, size.inflated);
    }
    received_frames.push(logged);

    match opcode {
        WsOpcode::Close => {
            let _ = send_clean_close(stream, deadline).await;
            Ok(true)
        }
        WsOpcode::Ping => {
            if frame.payload.len() <= 125 {
                let mut pong_mask = [0_u8; 4];
                if fill_secure_random(&mut pong_mask).is_ok()
                    && let Ok(pong_wire) =
                        encode_ws_client_frame(true, WsOpcode::Pong, pong_mask, &frame.payload)
                {
                    let _ = write_all_with_deadline(stream, &pong_wire, deadline, "").await;
                }
            }
            Ok(false)
        }
        _ => Ok(false),
    }
}

async fn send_clean_close<S>(stream: &mut S, deadline: tokio::time::Instant) -> Result<(), ()>
where
    S: AsyncWrite + Unpin,
{
    let mut mask = [0_u8; 4];
    fill_secure_random(&mut mask).map_err(|_| ())?;
    let close_payload = 1000_u16.to_be_bytes();
    let frame =
        encode_ws_client_frame(true, WsOpcode::Close, mask, &close_payload).map_err(|_| ())?;
    let now = tokio::time::Instant::now();
    if now >= deadline {
        return Ok(());
    }
    let close_deadline = deadline.min(now + Duration::from_millis(100));
    let _ = tokio::time::timeout_at(close_deadline, stream.write_all(&frame)).await;
    let _ = tokio::time::timeout_at(close_deadline, stream.flush()).await;
    Ok(())
}

async fn write_all_with_deadline<S>(
    stream: &mut S,
    bytes: &[u8],
    deadline: tokio::time::Instant,
    sanitized_url: &str,
) -> Result<(), WsWorkbenchError>
where
    S: AsyncWrite + Unpin,
{
    tokio::time::timeout_at(deadline, stream.write_all(bytes))
        .await
        .map_err(|_| WsWorkbenchError::Timeout {
            url: sanitized_url.to_string(),
        })?
        .map_err(|err| WsWorkbenchError::Transport {
            url: sanitized_url.to_string(),
            reason: err.to_string(),
        })?;
    tokio::time::timeout_at(deadline, stream.flush())
        .await
        .map_err(|_| WsWorkbenchError::Timeout {
            url: sanitized_url.to_string(),
        })?
        .map_err(|err| WsWorkbenchError::Transport {
            url: sanitized_url.to_string(),
            reason: err.to_string(),
        })
}

async fn read_and_verify_handshake<S>(
    stream: &mut S,
    expected_accept: &str,
    deadline: tokio::time::Instant,
    sanitized_url: &str,
) -> Result<(u16, HeaderList, Vec<u8>), WsWorkbenchError>
where
    S: AsyncRead + Unpin,
{
    let mut buf = Vec::new();
    let mut chunk = [0_u8; 1_024];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let end = pos + 4;
            if end > MAX_WS_HANDSHAKE_BYTES {
                return Err(WsWorkbenchError::HandshakeTooLarge {
                    limit: MAX_WS_HANDSHAKE_BYTES,
                });
            }
            break end;
        }
        if buf.len() >= MAX_WS_HANDSHAKE_BYTES {
            return Err(WsWorkbenchError::HandshakeTooLarge {
                limit: MAX_WS_HANDSHAKE_BYTES,
            });
        }
        let max_read = (MAX_WS_HANDSHAKE_BYTES - buf.len() + 4).min(chunk.len());
        let n = tokio::time::timeout_at(deadline, stream.read(&mut chunk[..max_read]))
            .await
            .map_err(|_| WsWorkbenchError::Timeout {
                url: sanitized_url.to_string(),
            })?
            .map_err(|err| WsWorkbenchError::Transport {
                url: sanitized_url.to_string(),
                reason: err.to_string(),
            })?;
        if n == 0 {
            return Err(WsWorkbenchError::HandshakeFailed {
                status: 0,
                reason: "unexpected EOF before WebSocket upgrade headers completed".to_string(),
            });
        }
        buf.extend_from_slice(&chunk[..n]);
    };

    let head_str =
        std::str::from_utf8(&buf[..header_end]).map_err(|_| WsWorkbenchError::HandshakeFailed {
            status: 0,
            reason: "WebSocket upgrade response headers are not valid UTF-8".to_string(),
        })?;
    let mut lines = head_str.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let mut status_parts = status_line.split_whitespace();
    let http_version = status_parts.next().unwrap_or("");
    if !http_version.eq_ignore_ascii_case("HTTP/1.1") {
        return Err(WsWorkbenchError::HandshakeFailed {
            status: 0,
            reason: format!("expected HTTP/1.1 status line, got '{status_line}'"),
        });
    }
    let status: u16 = status_parts
        .next()
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| WsWorkbenchError::HandshakeFailed {
            status: 0,
            reason: format!("malformed HTTP status line '{status_line}'"),
        })?;

    let mut headers = HeaderList::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let Some((k, v)) = line.split_once(':') else {
            return Err(WsWorkbenchError::HandshakeFailed {
                status,
                reason: "malformed header line in WebSocket upgrade response".to_string(),
            });
        };
        headers.push(k.trim(), v.trim());
    }

    if status != 101 {
        return Err(WsWorkbenchError::HandshakeFailed {
            status,
            reason: format!("expected HTTP 101 Switching Protocols, received HTTP {status}"),
        });
    }

    let has_token = |name: &str, token: &str| {
        headers
            .get_all(name)
            .flat_map(|v| v.split(','))
            .any(|tok| tok.trim().eq_ignore_ascii_case(token))
    };
    let upgrade_ok = has_token("upgrade", "websocket");
    if !upgrade_ok {
        return Err(WsWorkbenchError::HandshakeFailed {
            status,
            reason: "missing or invalid 'Upgrade: websocket' response header".to_string(),
        });
    }

    let connection_ok = has_token("connection", "upgrade");
    if !connection_ok {
        return Err(WsWorkbenchError::HandshakeFailed {
            status,
            reason: "missing or invalid 'Connection: Upgrade' response header".to_string(),
        });
    }

    let actual_accept = get_header_ci(&headers, "sec-websocket-accept")
        .map(str::trim)
        .unwrap_or("");
    if actual_accept != expected_accept {
        return Err(WsWorkbenchError::InvalidAcceptKey {
            expected: expected_accept.to_string(),
            actual: actual_accept.to_string(),
        });
    }

    let leftover = buf[header_end..].to_vec();
    Ok((status, headers, leftover))
}

// ============================================================================
// 5. RFC 6455 Frame Encoding & FIPS 180-4 SHA-1 Accept Digest
// ============================================================================

/// Encode an RFC 6455 §5.1 masked client-to-server WebSocket frame.
///
/// Enforces [`MAX_WS_FRAME_PAYLOAD_BYTES`] (and the 125-byte control-frame limit) before
/// allocation.
pub fn encode_ws_client_frame(
    fin: bool,
    opcode: WsOpcode,
    mask_key: [u8; 4],
    payload: &[u8],
) -> Result<Vec<u8>, WsWorkbenchError> {
    if payload.len() > MAX_WS_FRAME_PAYLOAD_BYTES {
        return Err(WsWorkbenchError::PayloadTooLarge {
            size: payload.len(),
            max: MAX_WS_FRAME_PAYLOAD_BYTES,
        });
    }
    let raw_opcode = opcode.as_raw();
    if raw_opcode >= 0x8 {
        if !fin {
            return Err(WsWorkbenchError::ProtocolError(
                "RFC 6455 forbids fragmented control frames".to_string(),
            ));
        }
        if payload.len() > 125 {
            return Err(WsWorkbenchError::PayloadTooLarge {
                size: payload.len(),
                max: 125,
            });
        }
    }

    let mut out = Vec::with_capacity(payload.len().saturating_add(14));
    out.push((if fin { 0x80 } else { 0 }) | (raw_opcode & 0x0F));

    let len = payload.len();
    if len <= 125 {
        out.push(0x80 | (len as u8));
    } else if let Ok(len16) = u16::try_from(len) {
        out.push(0x80 | 126);
        out.extend_from_slice(&len16.to_be_bytes());
    } else {
        let len64 = u64::try_from(len).map_err(|_| WsWorkbenchError::PayloadTooLarge {
            size: len,
            max: MAX_WS_FRAME_PAYLOAD_BYTES,
        })?;
        out.push(0x80 | 127);
        out.extend_from_slice(&len64.to_be_bytes());
    }

    out.extend_from_slice(&mask_key);
    for (idx, byte) in payload.iter().enumerate() {
        out.push(byte ^ mask_key[idx % 4]);
    }
    Ok(out)
}

/// Compute the RFC 6455 §4.2.2 `Sec-WebSocket-Accept` value for `client_key` using
/// `Base64(SHA-1(client_key || "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))`.
#[must_use]
pub fn compute_ws_accept_key(client_key: &str) -> String {
    let mut combined = String::with_capacity(client_key.len() + WS_RFC6455_GUID.len());
    combined.push_str(client_key.trim());
    combined.push_str(WS_RFC6455_GUID);
    let digest = sha1_digest(combined.as_bytes());
    base64::engine::general_purpose::STANDARD.encode(digest)
}

/// Pure-Rust, zero-unsafe FIPS 180-4 SHA-1 digest used exclusively for RFC 6455 §4.2.2
/// `Sec-WebSocket-Accept` handshake verification (not used for password or general hashing).
fn sha1_digest(input: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [
        0x6745_2301,
        0xEFCD_AB89,
        0x98BA_DCFE,
        0x1032_5476,
        0xC3D2_E1F0,
    ];

    let bit_len = (input.len() as u64).wrapping_mul(8);
    let mut msg = Vec::with_capacity(input.len() + 72);
    msg.extend_from_slice(input);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for block in msg.as_chunks::<64>().0 {
        let mut w = [0_u32; 80];
        for (i, &chunk) in block.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(chunk);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }

        let (mut a, mut b, mut c, mut d, mut e) = (h[0], h[1], h[2], h[3], h[4]);
        for (i, &word) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999_u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1_u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC_u32),
                _ => (b ^ c ^ d, 0xCA62_C1D6_u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(word);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }

    let mut out = [0_u8; 20];
    for (idx, word) in h.iter().enumerate() {
        let start = idx * 4;
        out[start..start + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

// ============================================================================
// Internal Validation, Redaction & Utility Helpers
// ============================================================================

fn fill_secure_random(dest: &mut [u8]) -> Result<(), WsWorkbenchError> {
    rustls::crypto::aws_lc_rs::default_provider()
        .secure_random
        .fill(dest)
        .map_err(|_| {
            WsWorkbenchError::ProtocolError("CSPRNG failed to generate WebSocket entropy".into())
        })
}

fn map_ws_url_to_http(parsed: &Url, use_tls: bool) -> Result<String, WsWorkbenchError> {
    let mut cloned = parsed.clone();
    let target_scheme = if use_tls { "https" } else { "http" };
    cloned
        .set_scheme(target_scheme)
        .map_err(|()| WsWorkbenchError::InvalidUrl {
            url: sanitize_url_for_display(parsed.as_str()),
            reason: format!("failed to map scheme to '{target_scheme}'"),
        })?;
    Ok(cloned.into())
}

fn build_origin_form_path(parsed: &Url) -> String {
    let path = if parsed.path().is_empty() {
        "/"
    } else {
        parsed.path()
    };
    match parsed.query() {
        Some(q) => format!("{path}?{q}"),
        None => path.to_string(),
    }
}

fn validate_ws_custom_headers(
    headers: &HeaderList,
) -> Result<Vec<(String, String)>, WsWorkbenchError> {
    let mut out = Vec::with_capacity(headers.len());
    for (name, value) in headers {
        if contains_crlf_or_nul(name) || contains_crlf_or_nul(value) {
            return Err(WsWorkbenchError::ForbiddenControlChars);
        }
        let lower = name.trim().to_ascii_lowercase();
        if FORBIDDEN_WS_CUSTOM_HEADERS.contains(&lower.as_str()) {
            return Err(WsWorkbenchError::ForbiddenHeader(name.to_string()));
        }
        if validate_custom_header_name(name).is_err()
            || HeaderName::from_bytes(name.as_bytes()).is_err()
        {
            return Err(WsWorkbenchError::InvalidHeaderName(name.to_string()));
        }
        validate_header_value(name, value)?;
        out.push((name.to_string(), value.to_string()));
    }
    Ok(out)
}

fn validate_header_value(name: &str, value: &str) -> Result<(), WsWorkbenchError> {
    if contains_crlf_or_nul(value) {
        return Err(WsWorkbenchError::ForbiddenControlChars);
    }
    if value.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f)
        || HeaderValue::from_bytes(value.as_bytes()).is_err()
    {
        return Err(WsWorkbenchError::InvalidHeaderValue {
            name: name.to_string(),
            reason: "contains forbidden HTTP header value characters".to_string(),
        });
    }
    Ok(())
}

fn contains_crlf_or_nul(s: &str) -> bool {
    s.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0)
}

fn map_dns_pin_error(sanitized_url: &str, host: &str, err: DnsPinError) -> WsWorkbenchError {
    match err {
        DnsPinError::ScopeDenied { reason, .. } => WsWorkbenchError::ScopeDenied {
            url: sanitized_url.to_string(),
            reason,
        },
        DnsPinError::ForbiddenIp { host, ip } => WsWorkbenchError::DnsPinFailed {
            host,
            reason: format!("resolved IP {ip} is forbidden by SSRF/egress policy"),
        },
        other => WsWorkbenchError::DnsPinFailed {
            host: host.to_string(),
            reason: other.to_string(),
        },
    }
}

fn map_decode_error(err: WsDecodeError) -> WsWorkbenchError {
    match err {
        WsDecodeError::FrameTooLarge { len, limit } => WsWorkbenchError::PayloadTooLarge {
            size: usize::try_from(len).unwrap_or(usize::MAX),
            max: limit,
        },
        WsDecodeError::MessageTooLarge { len, limit } => WsWorkbenchError::PayloadTooLarge {
            size: len,
            max: limit,
        },
        other => WsWorkbenchError::ProtocolError(other.to_string()),
    }
}

fn is_same_ws_origin(origin_header: &str, ws_url: Option<&Url>) -> bool {
    let Some(target) = ws_url else {
        return false;
    };
    let Ok(origin_url) = Url::parse(origin_header) else {
        return false;
    };
    let scheme_matches = matches!(
        (origin_url.scheme(), target.scheme()),
        ("http" | "ws", "ws" | "http") | ("https" | "wss", "wss" | "https")
    );
    let host_matches = origin_url
        .host_str()
        .zip(target.host_str())
        .is_some_and(|(a, b)| a.eq_ignore_ascii_case(b));
    let port_matches = origin_url.port_or_known_default() == target.port_or_known_default();
    scheme_matches && host_matches && port_matches
}

fn is_loopback_host(raw_host: &str) -> bool {
    let norm = raw_host
        .trim()
        .trim_matches(['[', ']'])
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if norm == "localhost" {
        return true;
    }
    norm.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

fn normalize_json_key(key: &str) -> String {
    key.bytes()
        .filter(|b| *b != b'_' && *b != b'-')
        .map(|b| b.to_ascii_lowercase() as char)
        .collect()
}

fn collect_matching_json_keys_bounded(
    root: &Value,
    target_normalized_keys: &[&str],
    max_depth: usize,
    max_nodes: usize,
    matched: &mut BTreeSet<String>,
) {
    let mut visited = 0usize;
    let mut stack: Vec<(&Value, usize)> = vec![(root, 0)];

    while let Some((node, depth)) = stack.pop() {
        if visited >= max_nodes {
            break;
        }
        visited += 1;

        match node {
            Value::Object(map) => {
                for (k, v) in map {
                    let norm = normalize_json_key(k);
                    if target_normalized_keys.contains(&norm.as_str()) {
                        matched.insert(k.clone());
                    }
                    if depth < max_depth && visited.saturating_add(stack.len()) < max_nodes {
                        stack.push((v, depth + 1));
                    }
                }
            }
            Value::Array(items) if depth < max_depth => {
                for item in items {
                    if visited.saturating_add(stack.len()) >= max_nodes {
                        break;
                    }
                    stack.push((item, depth + 1));
                }
            }
            _ => {}
        }
    }
}

fn get_header_ci<'a>(headers: &'a HeaderList, name: &str) -> Option<&'a str> {
    headers.get(name)
}

fn is_sensitive_header_name(name: &str) -> bool {
    // Debug output hides any `…key…` too: hiding more than a credential costs nothing here.
    let lower = name.to_ascii_lowercase();
    !matches!(lower.as_str(), "sec-websocket-key" | "sec-websocket-accept")
        && (crate::traffic_schema::is_sensitive_header_name(name) || lower.contains("key"))
}

fn redact_headers_for_debug(headers: &HeaderList) -> Vec<(&str, &str)> {
    headers
        .iter()
        .map(|(k, v)| {
            if is_sensitive_header_name(k) {
                (k, "[REDACTED]")
            } else {
                (k, v)
            }
        })
        .collect()
}

fn sanitize_url_for_display(raw_url: &str) -> String {
    let Ok(mut parsed) = Url::parse(raw_url) else {
        return "<invalid-url>".to_string();
    };
    if !parsed.username().is_empty() || parsed.password().is_some() {
        let _ = parsed.set_username("");
        let _ = parsed.set_password(None);
    }
    if parsed.query().is_some() {
        let redacted_pairs: Vec<(String, String)> = parsed
            .query_pairs()
            .map(|(k, v)| {
                // Hiding more than a credential costs nothing here.
                if SENSITIVE_WS_QUERY_PARAMS.contains(&k.to_ascii_lowercase().as_str())
                    || is_credential_name(&k)
                {
                    (k.into_owned(), "[REDACTED]".to_string())
                } else {
                    (k.into_owned(), v.into_owned())
                }
            })
            .collect();
        let mut ser = parsed.query_pairs_mut();
        ser.clear();
        for (k, v) in redacted_pairs {
            ser.append_pair(&k, &v);
        }
    }
    parsed.to_string()
}

fn sanitize_origin_for_evidence(origin: &str) -> String {
    match Url::parse(origin) {
        Ok(u) => {
            let host = u.host_str().unwrap_or("<unknown>");
            match u.port() {
                Some(p) => format!("{}://{host}:{p}", u.scheme()),
                None => format!("{}://{host}", u.scheme()),
            }
        }
        Err(_) => "<unparseable-origin>".to_string(),
    }
}

fn now_epoch_ms() -> i64 {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    i64::try_from(millis).unwrap_or(i64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_long_compressed_text_is_cut_between_characters() -> Result<(), Box<dyn std::error::Error>>
    {
        let text = format!("x{}", "é".repeat(200_000));
        let mut wire = Vec::with_capacity(text.len());
        flate2::Compress::new(flate2::Compression::default(), false).compress_vec(
            text.as_bytes(),
            &mut wire,
            flate2::FlushCompress::Sync,
        )?;
        let answer = [(
            "Sec-WebSocket-Extensions".to_string(),
            "permessage-deflate".to_string(),
        )]
        .into_iter()
        .collect();
        let mut inflater = MessageInflater::negotiated(&answer);
        let mut frame = ParsedWsFrame {
            fin: true,
            opcode: 0x1,
            masked: false,
            compressed: true,
            payload: wire[..wire.len() - 4].to_vec(),
        };
        let size = inflate_frame(inflater.as_mut(), &mut frame).ok_or("not inflated")?;
        assert_eq!(size.inflated, text.len());
        assert_eq!(frame.payload.len(), MAX_WS_FRAME_PAYLOAD_BYTES - 1);
        assert!(text.starts_with(std::str::from_utf8(&frame.payload)?));
        Ok(())
    }

    #[tokio::test]
    async fn handshake_accepts_upgrade_tokens_on_any_header_line() -> Result<(), WsWorkbenchError> {
        let mut raw: &[u8] = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: h2c\r\nUpgrade: websocket\r\nConnection: keep-alive\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: acc\r\n\r\n";
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        let (status, headers, _) =
            read_and_verify_handshake(&mut raw, "acc", deadline, "ws://h/").await?;
        assert_eq!(status, 101);
        assert_eq!(headers.get_all("upgrade").count(), 2);
        Ok(())
    }

    /// As over TLS, where what is written may stay behind until it is flushed.
    #[tokio::test(start_paused = true)]
    async fn a_ping_is_answered_at_once() -> Result<(), Box<dyn std::error::Error>> {
        let (near, mut far) = tokio::io::duplex(64);
        let mut stream = tokio::io::BufWriter::new(near);
        let ping = ParsedWsFrame {
            fin: true,
            opcode: 0x9,
            masked: false,
            compressed: false,
            payload: b"hi".to_vec(),
        };
        let long = Duration::from_secs(5);
        let deadline = tokio::time::Instant::now() + long;
        let mut log = Vec::new();
        assert!(!handle_server_frame(&mut stream, ping, None, "c", &mut log, deadline).await?);
        // Two bytes of header, four of mask, two of payload.
        let mut pong = [0_u8; 8];
        tokio::time::timeout(long, far.read_exact(&mut pong)).await??;
        assert_eq!(pong[0], 0x8a);
        Ok(())
    }

    #[test]
    fn sha1_matches_fips_180_4_and_rfc6455_vectors() {
        assert_eq!(
            hex::encode(sha1_digest(b"")),
            "da39a3ee5e6b4b0d3255bfef95601890afd80709"
        );
        assert_eq!(
            hex::encode(sha1_digest(b"abc")),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        assert_eq!(
            hex::encode(sha1_digest(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "84983e441c3bd26ebaae4aa1f95129e5e54670f1"
        );
        assert_eq!(
            compute_ws_accept_key("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }
}

#[cfg(test)]
mod query_credential_tests {
    use super::*;

    fn raises(pair: &str) -> bool {
        let url = Url::parse(&format!("https://app.test/x?{pair}")).ok();
        let mut findings: Vec<WsSecurityFinding> = Vec::new();
        check_query_tokens(url.as_ref(), &mut findings);
        !findings.is_empty()
    }

    #[test]
    fn only_a_credential_in_the_url_is_a_finding() {
        // Every name found before, whatever its value.
        for name in [
            "token",
            "jwt",
            "api_key",
            "apikey",
            "access_token",
            "secret",
            "session",
            "session_id",
            "auth",
            "password",
        ] {
            assert!(raises(&format!("{name}=abc")), "{name}");
        }
        // Other spellings of a credential, around a value that could be one.
        for name in [
            "sessionToken",
            "authToken",
            "api-token",
            "refresh_token",
            "sid",
            "jsessionid",
            "client_secret",
            "X-Amz-Signature",
        ] {
            assert!(raises(&format!("{name}=Qm2Lx7aaTk4bN8vR")), "{name}");
            for ordinary in ["17", "true", "false", "none"] {
                assert!(!raises(&format!("{name}={ordinary}")), "{name}={ordinary}");
            }
        }
        for pair in [
            "token_count=1234567890",
            "session_type=Qm2Lx7aaTk4bN8vR",
            "tokens=Qm2Lx7aaTk4bN8vR",
            "tokenizer=Qm2Lx7aaTk4bN8vR",
            "signature_required=Qm2Lx7aaTk4bN8vR",
            "has_password=true",
            "password_reset=Qm2Lx7aaTk4bN8vR",
            "authMethod=Qm2Lx7aaTk4bN8vR",
            "cookie_banner=Qm2Lx7aaTk4bN8vR",
            "secretary_id=Qm2Lx7aaTk4bN8vR",
            "session=morning-slot",
        ] {
            // `session` is a name the WebSocket check has always found.
            if pair.starts_with("session=") && raises("session=abc") {
                continue;
            }
            assert!(!raises(pair), "{pair}");
        }
    }
}

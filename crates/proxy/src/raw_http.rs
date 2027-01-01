//! Byte-level HTTP/1.1 client for attacks the regular replay engine cannot express: last-byte
//! synchronised races and request-smuggling probes. Every target is scope-checked and DNS-pinned
//! like a replay, and exchanges are recorded in history.

use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use domain::{
    Actor, BlobStore, EventBus, EventKind, HeaderList, TrafficRecord, TrafficScheme, WorkspaceStore,
};
use policy::{ActionRisk, PinnedResolver, PolicyDecision, ScopePolicy};
use serde_json::json;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use url::Url;

use crate::dial::{self, Route};
use crate::egress::{
    ProxyPipelineControls, evaluate_typed_url, typed_request_target, validate_header_list,
    validate_request_target_path,
};
use crate::group_send::{NO_VAULT, holds_handle};
use crate::replay::{
    Attempt, HttpVersion, ReplayError, ReplayOptions, ReplayRequest, ReplayResponse,
};
use crate::suite::ToolSource;
use crate::upstream::Upstream;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
/// Responses larger than this are cut off (the rest is not needed to judge a probe).
pub(crate) const MAX_RAW_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
/// Longest chunk-size line (extensions included) or trailer section a raw read accepts.
const MAX_CHUNK_META_BYTES: usize = 64 * 1024;

pub(crate) trait RawIo: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> RawIo for T {}

/// A scope-approved origin and the pinned way to it.
#[derive(Debug, Clone)]
pub(crate) struct RawTarget {
    pub https: bool,
    pub host: String,
    pub host_port: String,
    route: Route,
}

impl RawTarget {
    pub(crate) async fn resolve(
        url: &str,
        policy: &ScopePolicy,
        upstream: &Upstream,
        pipeline: Option<&ProxyPipelineControls>,
        risk: ActionRisk,
        unresolved: impl FnOnce(&ReplayError),
    ) -> Result<Self, ReplayError> {
        let parsed =
            Url::parse(url).map_err(|e| ReplayError::InvalidUrl(url.into(), e.to_string()))?;
        let https = match parsed.scheme() {
            "https" => true,
            "http" => false,
            other => {
                return Err(ReplayError::InvalidUrl(
                    url.into(),
                    format!("unsupported scheme '{other}'"),
                ));
            }
        };
        let host = parsed
            .host_str()
            .ok_or_else(|| ReplayError::InvalidUrl(url.into(), "missing host".into()))?
            .to_string();
        let port = parsed
            .port_or_known_default()
            .ok_or_else(|| ReplayError::InvalidUrl(url.into(), "missing port".into()))?;
        let host_port = format!("{host}:{port}");
        match evaluate_typed_url(policy, url, risk) {
            PolicyDecision::Allow => {}
            PolicyDecision::Deny { reason } | PolicyDecision::RequireApproval { reason } => {
                return Err(ReplayError::PolicyDenied(reason));
            }
        }
        let resolver =
            PinnedResolver::from_system().map_err(|e| ReplayError::Dns(e.to_string()))?;
        let route =
            match dial::route(policy, &resolver, pipeline, upstream, &host, port, risk).await {
                Ok(route) => route,
                Err(err) => {
                    let no_address = err.is_unresolved();
                    let err = ReplayError::from(err);
                    if no_address {
                        unresolved(&err);
                    }
                    return Err(err);
                }
            };
        Ok(Self {
            https,
            host,
            host_port,
            route,
        })
    }

    /// Whether an upstream proxy carries the connection.
    pub(crate) fn proxied(&self) -> bool {
        self.route.proxy().is_some()
    }

    /// Whether `other` is reached the same way, so that one connection carries both.
    pub(crate) fn same_way(&self, other: &Self) -> bool {
        self.https == other.https && self.route.reuse_key() == other.route.reuse_key()
    }

    pub(crate) async fn connect(&self) -> Result<RawConn, ReplayError> {
        let (io, cert_error, _) = self.open(&[b"http/1.1"]).await?;
        Ok(RawConn::new(io, cert_error))
    }

    /// A connection that agreed on HTTP/2 by ALPN, with why its certificate was not trusted;
    /// `None` when the server does not speak it.
    pub(crate) async fn connect_h2(
        &self,
    ) -> Result<Option<(Box<dyn RawIo>, Option<String>)>, ReplayError> {
        if !self.https {
            return Ok(None);
        }
        let (io, cert_error, h2) = self.open(&[b"h2", b"http/1.1"]).await?;
        Ok(h2.then_some((io, cert_error)))
    }

    /// The stream to the target, TLS done, and whether `h2` was agreed on.
    async fn open(
        &self,
        alpn: &[&[u8]],
    ) -> Result<(Box<dyn RawIo>, Option<String>, bool), ReplayError> {
        let tcp = tokio::time::timeout(CONNECT_TIMEOUT, self.route.connect(true))
            .await
            .map_err(|_| ReplayError::Transport("connect timed out".into()))?
            .map_err(|e| ReplayError::Transport(format!("connect failed: {e}")))?;
        tcp.tcp()
            .set_nodelay(true)
            .map_err(|e| ReplayError::Transport(e.to_string()))?;
        if !self.https {
            return Ok((Box::new(tcp), None, false));
        }
        let tls = tokio::time::timeout(CONNECT_TIMEOUT, self.route.tls(tcp, alpn))
            .await
            .map_err(|_| ReplayError::Transport("TLS handshake timed out".into()))?
            .map_err(|e| ReplayError::Transport(format!("TLS handshake failed: {e}")))?;
        let h2 = tls.stream.get_ref().1.alpn_protocol() == Some(b"h2");
        Ok((Box::new(tls.stream), tls.cert_error, h2))
    }
}

/// The request as HTTP/1.1 bytes: the URL's request-target as written, `Host` and
/// `Content-Length` added when missing.
pub(crate) fn serialize_request(
    req: &ReplayRequest,
    target: &RawTarget,
) -> Result<Vec<u8>, ReplayError> {
    target.route.check_asked_host(&req.headers)?;
    let path = typed_request_target(&req.url);
    // `req` holds any secret the vault filled in, so no error here repeats what it says.
    validate_request_target_path(&path)
        .map_err(|e| ReplayError::InvalidUrl("(not shown)".to_string(), e))?;
    if hyper::Method::from_bytes(req.method.as_bytes()).is_err() {
        return Err(ReplayError::Transport("invalid HTTP method".to_string()));
    }
    validate_header_list(&req.headers).map_err(ReplayError::Transport)?;
    Ok(request_bytes(
        &req.method,
        &path,
        &host_header(target),
        &req.headers,
        &req.body,
    ))
}

/// HTTP/1.1 bytes of a request: `uri` on the request line, `host` as its `Host` when the
/// headers have none, and a `Content-Length` when nothing frames a non-empty body. The
/// caller has checked that `method`, `uri` and the headers cannot break out of their lines.
pub(crate) fn request_bytes(
    method: &str,
    uri: &str,
    host: &str,
    headers: &HeaderList,
    body: &[u8],
) -> Vec<u8> {
    let has = |name: &str| headers.contains(name);
    let mut out = format!("{method} {uri} HTTP/1.1\r\n").into_bytes();
    if !has("host") {
        out.extend_from_slice(format!("Host: {host}\r\n").as_bytes());
    }
    for (k, v) in headers {
        out.extend_from_slice(format!("{k}: {v}\r\n").as_bytes());
    }
    if !has("content-length") && !has("transfer-encoding") && !body.is_empty() {
        out.extend_from_slice(format!("Content-Length: {}\r\n", body.len()).as_bytes());
    }
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(body);
    out
}

/// `Host` value: the port is left out when it is the scheme default.
pub(crate) fn host_header(target: &RawTarget) -> String {
    let default = if target.https { ":443" } else { ":80" };
    target
        .host_port
        .strip_suffix(default)
        .unwrap_or(&target.host_port)
        .to_string()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RawResponse {
    pub status: u16,
    pub headers: HeaderList,
    pub body: Vec<u8>,
    /// Why the upstream certificate was not trusted, when the connection was TLS.
    pub cert_error: Option<String>,
    /// The connection sits at the start of the next response. False when the body was cut
    /// at [`MAX_RAW_RESPONSE_BYTES`] (the rest is still unread), ran to the close, or the
    /// response switched protocols: nothing more may be read from it as HTTP/1.1.
    pub reusable: bool,
    /// The protocol it came over.
    pub version: HttpVersion,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RawReadError {
    /// Nothing complete arrived before the deadline.
    Timeout,
    /// The server closed the connection before a complete response.
    Closed,
    Invalid(String),
}

impl std::fmt::Display for RawReadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Timeout => f.write_str("upstream response timed out"),
            Self::Closed => {
                f.write_str("the server closed the connection before a complete response")
            }
            Self::Invalid(why) => write!(f, "invalid response: {why}"),
        }
    }
}

pub(crate) struct RawConn {
    io: Box<dyn RawIo>,
    /// Bytes read past the end of the previous response.
    buf: Vec<u8>,
    cert_error: Option<String>,
    /// The longest `buf` has been, so a test can bound what a response makes it hold.
    #[cfg(test)]
    peak_buf: usize,
}

impl RawConn {
    pub(crate) fn new(io: Box<dyn RawIo>, cert_error: Option<String>) -> Self {
        Self {
            io,
            buf: Vec::new(),
            cert_error,
            #[cfg(test)]
            peak_buf: 0,
        }
    }

    pub(crate) async fn write(&mut self, bytes: &[u8]) -> Result<(), ReplayError> {
        self.io
            .write_all(bytes)
            .await
            .map_err(|e| ReplayError::Transport(format!("write failed: {e}")))?;
        self.io
            .flush()
            .await
            .map_err(|e| ReplayError::Transport(format!("write failed: {e}")))
    }

    /// Read more bytes into the buffer; `Ok(false)` on end of stream.
    async fn fill(&mut self, deadline: Instant) -> Result<bool, RawReadError> {
        let left = deadline.saturating_duration_since(Instant::now());
        let mut chunk = [0_u8; 16 * 1024];
        match tokio::time::timeout(left, self.io.read(&mut chunk)).await {
            Err(_) => Err(RawReadError::Timeout),
            Ok(Err(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof => Ok(false),
            Ok(Err(e)) => Err(RawReadError::Invalid(e.to_string())),
            Ok(Ok(0)) => Ok(false),
            Ok(Ok(n)) => {
                self.buf.extend_from_slice(&chunk[..n]);
                #[cfg(test)]
                {
                    self.peak_buf = self.peak_buf.max(self.buf.len());
                }
                Ok(true)
            }
        }
    }

    /// Read responses until a final one: `1xx` interim responses (`100 Continue`, `103 Early
    /// Hints`) are skipped, so the response read is the one that answers the request. `101`
    /// is final.
    pub(crate) async fn read_final_response(
        &mut self,
        timeout: Duration,
        head_only: bool,
    ) -> Result<RawResponse, RawReadError> {
        let deadline = Instant::now() + timeout;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let resp = self.read_response(left, head_only).await?;
            if !(100..200).contains(&resp.status) || resp.status == 101 {
                return Ok(resp);
            }
        }
    }

    /// Read one response. `head_only` is for responses to `HEAD`.
    pub(crate) async fn read_response(
        &mut self,
        timeout: Duration,
        head_only: bool,
    ) -> Result<RawResponse, RawReadError> {
        let deadline = Instant::now() + timeout;
        let head_end = loop {
            if let Some(i) = find(&self.buf, b"\r\n\r\n") {
                break i + 4;
            }
            if self.buf.len() > 64 * 1024 {
                return Err(RawReadError::Invalid("response head too large".into()));
            }
            if !self.fill(deadline).await? {
                return Err(RawReadError::Closed);
            }
        };
        let head = String::from_utf8_lossy(&self.buf[..head_end]).to_string();
        let mut lines = head.split("\r\n");
        let status = lines
            .next()
            .and_then(|l| l.split(' ').nth(1))
            .and_then(|s| s.parse::<u16>().ok())
            .ok_or_else(|| RawReadError::Invalid("bad status line".into()))?;
        let headers: HeaderList = lines
            .filter_map(|line| line.split_once(':'))
            .map(|(k, v)| (k.trim(), v.trim()))
            .collect();
        self.buf.drain(..head_end);
        let header = |name: &str| headers.get(name);
        let mut reusable = status != 101;
        let body = if head_only || status < 200 || status == 204 || status == 304 {
            Vec::new()
        } else if headers
            .get_all("transfer-encoding")
            .any(|v| v.to_ascii_lowercase().contains("chunked"))
        {
            let (body, cut) = self.read_chunked(deadline).await?;
            reusable &= !cut;
            body
        } else if let Some(len) =
            header("content-length").and_then(|v| v.trim().parse::<usize>().ok())
        {
            reusable &= len <= MAX_RAW_RESPONSE_BYTES;
            let len = len.min(MAX_RAW_RESPONSE_BYTES);
            while self.buf.len() < len {
                if !self.fill(deadline).await? {
                    return Err(RawReadError::Closed);
                }
            }
            self.buf.drain(..len).collect()
        } else {
            // Delimited by close.
            reusable = false;
            loop {
                if self.buf.len() >= MAX_RAW_RESPONSE_BYTES {
                    break;
                }
                match self.fill(deadline).await {
                    Ok(true) => {}
                    Ok(false) | Err(RawReadError::Timeout) => break,
                    Err(e) => return Err(e),
                }
            }
            std::mem::take(&mut self.buf)
        };
        Ok(RawResponse {
            status,
            headers,
            body,
            cert_error: self.cert_error.clone(),
            reusable,
            version: HttpVersion::Http11,
        })
    }

    /// Read a chunked body, keeping at most [`MAX_RAW_RESPONSE_BYTES`] of it; `true` when it
    /// was cut there.
    ///
    /// The declared sizes are not trusted: chunk data is copied into the body as it arrives
    /// and reading stops once the cap is full while more is declared, so the reader never
    /// holds more than the cap plus one read, however large a chunk claims to be. The rest
    /// stays unread, so a cut response leaves the connection unusable for another response.
    /// A size line (with its extensions) and the trailer section are each bounded by
    /// [`MAX_CHUNK_META_BYTES`]; a size that does not fit, or is too long to frame, is an
    /// error.
    async fn read_chunked(&mut self, deadline: Instant) -> Result<(Vec<u8>, bool), RawReadError> {
        let mut body = Vec::new();
        loop {
            let Some(line_end) = self.line_end(deadline).await? else {
                return Err(RawReadError::Closed);
            };
            let size_text = String::from_utf8_lossy(&self.buf[..line_end]).to_string();
            let size = usize::from_str_radix(size_text.split(';').next().unwrap_or("").trim(), 16)
                .ok()
                .filter(|size| size.checked_add(2).is_some())
                .ok_or_else(|| {
                    RawReadError::Invalid(format!(
                        "bad chunk size '{}'",
                        size_text.chars().take(32).collect::<String>()
                    ))
                })?;
            self.buf.drain(..line_end + 2);
            if size == 0 {
                // Trailers end with an empty line.
                let mut trailers = 0_usize;
                loop {
                    let Some(i) = self.line_end(deadline).await? else {
                        return Ok((body, false));
                    };
                    self.buf.drain(..i + 2);
                    if i == 0 {
                        return Ok((body, false));
                    }
                    trailers += i + 2;
                    if trailers > MAX_CHUNK_META_BYTES {
                        return Err(RawReadError::Invalid("trailers too large".into()));
                    }
                }
            }
            let mut left = size;
            while left > 0 {
                if body.len() == MAX_RAW_RESPONSE_BYTES {
                    return Ok((body, true));
                }
                if self.buf.is_empty() && !self.fill(deadline).await? {
                    return Err(RawReadError::Closed);
                }
                let take = left
                    .min(self.buf.len())
                    .min(MAX_RAW_RESPONSE_BYTES - body.len());
                body.extend_from_slice(&self.buf[..take]);
                self.buf.drain(..take);
                left -= take;
            }
            while self.buf.len() < 2 {
                if !self.fill(deadline).await? {
                    return Err(RawReadError::Closed);
                }
            }
            if !self.buf.starts_with(b"\r\n") {
                return Err(RawReadError::Invalid(
                    "chunk data longer than its size".into(),
                ));
            }
            self.buf.drain(..2);
        }
    }

    /// Where the next CRLF starts in the buffer, reading more as needed; `None` on end of
    /// stream. A line longer than [`MAX_CHUNK_META_BYTES`] is an error.
    async fn line_end(&mut self, deadline: Instant) -> Result<Option<usize>, RawReadError> {
        loop {
            if let Some(i) = find(&self.buf, b"\r\n") {
                return Ok(Some(i));
            }
            if self.buf.len() > MAX_CHUNK_META_BYTES {
                return Err(RawReadError::Invalid("chunk line too long".into()));
            }
            if !self.fill(deadline).await? {
                return Ok(None);
            }
        }
    }
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Record one exchange in history and announce it; returns the traffic id.
#[allow(clippy::too_many_arguments)]
pub(crate) fn record_exchange(
    store: &WorkspaceStore,
    blobs: Option<&BlobStore>,
    bus: Option<&EventBus>,
    tool: ToolSource,
    target: &RawTarget,
    req: &ReplayRequest,
    resp: &RawResponse,
    duration_ms: u64,
    state_reason: String,
) -> Result<i64, ReplayError> {
    // What [`serialize_request`] put on the request line, placeholders in place of secrets.
    let path = typed_request_target(&req.url);
    let ts_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(0));
    let encoding = resp.headers.get_joined("content-encoding");
    let body_text = crate::encoding::decode_body_for_text(encoding.as_deref(), &resp.body);
    let record = TrafficRecord {
        request_body_missing: false,
        id: 0,
        timestamp_ms: ts_ms,
        method: req.method.to_ascii_uppercase(),
        host: target.host_port.clone(),
        path: path.clone(),
        status_code: resp.status,
        request_blob_hash: None,
        response_blob_hash: None,
        request_headers_json: req.headers.to_json(),
        response_headers_json: resp.headers.to_json(),
        scheme: TrafficScheme::from_scheme(if target.https { "https" } else { "http" }),
        tool: tool.traffic_tool(),
        http_version: resp.version.name().to_string(),
        state: domain::TrafficState::Complete,
        state_reason,
    };
    let (id, unstored) = crate::replay::record_sent(
        store,
        blobs,
        record,
        &req.body,
        &resp.body,
        &body_text,
        duration_ms,
    )?;
    if let Some(err) = &resp.cert_error {
        crate::note_unverified_tls(store, id, err);
    }
    if let Some(bus) = bus {
        bus.publish_with_payload(
            Actor::Operator,
            EventKind::TrafficExchangeCaptured,
            format!(
                "Sent {} {}{} -> {}",
                req.method, target.host_port, path, resp.status
            ),
            json!({
                "traffic_id": id,
                "replay": true,
                "method": req.method,
                "host": target.host_port,
                "path": path,
                "status": resp.status,
                "duration_ms": duration_ms,
            }),
        );
    }
    match unstored {
        None => Ok(id),
        Some(reason) => Err(ReplayError::Unrecorded {
            status_code: resp.status,
            traffic_id: Some(id),
            reason,
        }),
    }
}

/// How long a verbatim send waits for the complete response.
const VERBATIM_RESPONSE_TIMEOUT: Duration = Duration::from_secs(60);

/// The request `raw` describes, for scope, history and redirects: method and target from the
/// request line, header lines as typed, the bytes after the first blank line as the body. An
/// origin-form target is resolved against `url`'s origin.
pub(crate) fn parse_verbatim(url: &str, raw: &[u8]) -> Result<ReplayRequest, ReplayError> {
    let invalid = |why: String| ReplayError::InvalidUrl(url.to_string(), why);
    let base = Url::parse(url).map_err(|e| invalid(e.to_string()))?;
    let (head, body) = match find(raw, b"\r\n\r\n") {
        Some(i) => (&raw[..i], &raw[i + 4..]),
        None => (raw, &[][..]),
    };
    let head = String::from_utf8_lossy(head);
    let mut lines = head.split("\r\n");
    let mut request_line = lines
        .next()
        .unwrap_or_default()
        .split(' ')
        .filter(|part| !part.is_empty());
    let method = request_line
        .next()
        .ok_or_else(|| invalid("the request line has no method".to_string()))?
        .to_string();
    let target = request_line.next().unwrap_or("/");
    let url = if target.starts_with('/') {
        format!("{}{target}", base.origin().ascii_serialization())
    } else {
        Url::parse(target)
            .ok()
            .filter(|u| matches!(u.scheme(), "http" | "https"))
            .unwrap_or(base)
            .to_string()
    };
    let headers: HeaderList = lines
        .filter_map(|line| line.split_once(':'))
        .map(|(name, value)| (name, value.trim()))
        .collect();
    Ok(ReplayRequest {
        method,
        url,
        headers,
        body: body.to_vec(),
    })
}

/// Every `Host` value in the head of `raw`, for a server that ends lines at a bare LF too.
/// Blank lines before the request line are skipped, as servers may.
fn typed_hosts(raw: &[u8]) -> Vec<String> {
    let raw = raw.trim_ascii_start();
    let end = find(raw, b"\r\n\r\n").or_else(|| find(raw, b"\n\n"));
    raw[..end.unwrap_or(raw.len())]
        .split(|&b| b == b'\n')
        .filter_map(|line| {
            let line = String::from_utf8_lossy(line);
            let (name, value) = line.split_once(':')?;
            name.trim()
                .eq_ignore_ascii_case("host")
                .then(|| value.trim().to_string())
        })
        .collect()
}

/// Extract the exact raw request-target token from a verbatim HTTP request line without fallback.
fn extract_verbatim_request_target(raw: &[u8]) -> Option<String> {
    let head = match find(raw, b"\r\n\r\n") {
        Some(i) => &raw[..i],
        None => raw,
    };
    let first_line = head.split(|&b| b == b'\n').next().unwrap_or_default();
    let first_line = first_line.strip_suffix(b"\r").unwrap_or(first_line);
    let first_line = String::from_utf8_lossy(first_line);
    let mut parts = first_line.split(' ').filter(|part| !part.is_empty());
    let _method = parts.next()?;
    parts.next().map(str::to_string)
}

/// Write `raw` unchanged to `url`'s origin (through the upstream proxy `options.routing`
/// picks) and read one response. Scope, DNS pinning, host rules, pacing and leases apply, and
/// nothing that would change the bytes: no hook and no Assessment User-Agent. The
/// exchange is recorded as `options.tool_source`. Returns the request as parsed from `raw`.
pub(crate) async fn send_verbatim(
    url: &str,
    raw: &[u8],
    policy: &ScopePolicy,
    store: &WorkspaceStore,
    options: &ReplayOptions<'_>,
) -> Result<(ReplayRequest, ReplayResponse), ReplayError> {
    // Verbatim bytes are never rewritten, so a handle in them would be sent as text.
    if holds_handle(url, &HeaderList::new(), raw) {
        return Err(ReplayError::Vault(NO_VAULT.to_string()));
    }
    // A marker stands for a session and is never sent.
    let raw = &*crate::login::wire::strip_raw(raw);
    let req = parse_verbatim(url, raw)?;
    let risk = match req.method.to_ascii_uppercase().as_str() {
        "GET" | "HEAD" | "OPTIONS" => ActionRisk::Passive,
        _ => ActionRisk::Active,
    };
    // Enforce scope on both the parsed verbatim request URL and the raw wire request-target
    // PRE-DNS so raw request lines (e.g. `GET /admin` or `GET \admin`) cannot bypass path scope.
    match policy.evaluate_url(&req.url, risk) {
        PolicyDecision::Allow => {}
        PolicyDecision::Deny { reason } | PolicyDecision::RequireApproval { reason } => {
            return Err(ReplayError::PolicyDenied(reason));
        }
    }
    if policy.has_path_rules() {
        let raw_target = extract_verbatim_request_target(raw).ok_or_else(|| {
            ReplayError::PolicyDenied("verbatim request line is missing request-target".to_string())
        })?;
        if raw_target.starts_with('/') {
            match policy.evaluate_path(&raw_target) {
                PolicyDecision::Allow => {}
                PolicyDecision::Deny { reason } | PolicyDecision::RequireApproval { reason } => {
                    return Err(ReplayError::PolicyDenied(reason));
                }
            }
        } else if let Ok(parsed_target) = Url::parse(&raw_target)
            && matches!(parsed_target.scheme(), "http" | "https")
        {
            match policy.evaluate_url(&raw_target, risk) {
                PolicyDecision::Allow => {}
                PolicyDecision::Deny { reason } | PolicyDecision::RequireApproval { reason } => {
                    return Err(ReplayError::PolicyDenied(reason));
                }
            }
        } else {
            return Err(ReplayError::PolicyDenied(format!(
                "verbatim request-target '{raw_target}' is not permitted when path scope rules are active"
            )));
        }
    }
    let upstream =
        Upstream::given_or_saved(options.upstream, store).map_err(ReplayError::Upstream)?;
    let path = typed_request_target(&req.url);
    let origin = Url::parse(url).map_err(|e| ReplayError::InvalidUrl(url.into(), e.to_string()))?;
    let host_port = format!(
        "{}:{}",
        origin.host_str().unwrap_or_default(),
        origin.port_or_known_default().unwrap_or_default()
    );
    let attempt = || Attempt {
        store,
        blobs: options.blobs,
        bus: options.bus,
        tool: options.tool_source.traffic_tool(),
        scheme: origin.scheme(),
        host_port: &host_port,
        method: &req.method,
        path: &path,
        headers: &req.headers,
        body: &req.body,
        redactor: None,
        started: Instant::now(),
        armed: false,
        row: None,
    };
    let target = RawTarget::resolve(url, policy, &upstream, options.pipeline, risk, |err| {
        attempt().failed(err);
    })
    .await?;
    if let Some(host) = Url::parse(&req.url).ok().as_ref().and_then(Url::host_str) {
        target.route.check_named(host)?;
    }
    for host in typed_hosts(raw) {
        target.route.check_named(&host)?;
    }
    let _held = crate::replay::hold(
        options.pipeline,
        &target.host_port,
        options.actor_label,
        &req.method,
    )
    .await?;
    let mut attempt = attempt();
    attempt.armed = true;
    let head_only = req.method.eq_ignore_ascii_case("HEAD");
    let answer = async {
        let mut conn = target.connect().await?;
        conn.write(raw).await?;
        conn.read_response(VERBATIM_RESPONSE_TIMEOUT, head_only)
            .await
            .map_err(|e| ReplayError::Transport(e.to_string()))
    };
    let resp = match answer.await {
        Ok(resp) => resp,
        Err(err) => {
            attempt.failed(&err);
            return Err(err);
        }
    };
    let started = attempt.started;
    attempt.dismiss();
    if let Some(pipeline) = options.pipeline {
        pipeline.record_egress_status(
            &target.host_port,
            resp.status,
            resp.headers.get("retry-after"),
        );
    }
    let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    let traffic_id = record_exchange(
        store,
        options.blobs,
        options.bus,
        options.tool_source.clone(),
        &target,
        &req,
        &resp,
        duration_ms,
        String::new(),
    )?;
    let body_utf8 = crate::encoding::decode_body_for_text(
        resp.headers.get_joined("content-encoding").as_deref(),
        &resp.body,
    );
    Ok((
        req,
        ReplayResponse {
            traffic_id,
            status_code: resp.status,
            headers: resp.headers,
            body: resp.body,
            body_utf8,
            duration_ms,
            http_version: HttpVersion::Http11,
            connection_reused: false,
            withheld: None,
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpStream;

    fn conn(bytes: &[u8]) -> RawConn {
        let (client, mut server) = tokio::io::duplex(1 << 16);
        let bytes = bytes.to_vec();
        tokio::spawn(async move {
            let _ = server.write_all(&bytes).await;
        });
        RawConn {
            io: Box::new(client),
            buf: Vec::new(),
            cert_error: None,
            peak_buf: 0,
        }
    }

    #[tokio::test]
    async fn reads_length_chunked_and_pipelined_responses() {
        let mut c = conn(
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhelloHTTP/1.1 404 Not Found\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2;x=y\r\nde\r\n0\r\n\r\n",
        );
        let first = c.read_response(Duration::from_secs(2), false).await;
        assert_eq!(
            first.as_ref().map(|r| (r.status, r.body.clone())),
            Ok((200, b"hello".to_vec()))
        );
        let second = c.read_response(Duration::from_secs(2), false).await;
        assert_eq!(
            second.map(|r| (r.status, r.body)),
            Ok((404, b"abcde".to_vec()))
        );
    }

    #[tokio::test]
    async fn interim_responses_are_skipped_up_to_the_final_one() {
        let mut c = conn(
            b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\nLink: </a.css>\r\n\r\nHTTP/1.1 201 Created\r\nContent-Length: 2\r\n\r\nokHTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n",
        );
        let resp = c
            .read_final_response(Duration::from_secs(2), false)
            .await
            .map(|r| (r.status, r.body, r.reusable));
        assert_eq!(resp, Ok((201, b"ok".to_vec(), true)));
        let upgrade = c.read_final_response(Duration::from_secs(2), false).await;
        assert_eq!(
            upgrade.map(|r| (r.status, r.reusable)),
            Ok((101, false)),
            "101 is final, and nothing after it is HTTP/1.1"
        );
    }

    #[tokio::test]
    async fn a_body_cut_at_the_cap_or_ended_by_close_is_not_reusable() {
        let mut huge = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
            MAX_RAW_RESPONSE_BYTES + 1
        )
        .into_bytes();
        huge.resize(huge.len() + MAX_RAW_RESPONSE_BYTES + 1, b'a');
        let cut = conn(&huge)
            .read_response(Duration::from_secs(5), false)
            .await
            .map(|r| (r.body.len(), r.reusable));
        assert_eq!(cut, Ok((MAX_RAW_RESPONSE_BYTES, false)));
        let to_close = conn(b"HTTP/1.1 200 OK\r\n\r\nall of it")
            .read_response(Duration::from_secs(2), false)
            .await
            .map(|r| (r.body, r.reusable));
        assert_eq!(to_close, Ok((b"all of it".to_vec(), false)));
    }

    /// A [`RawConn`] to a local server that writes `pieces` with `gap` between them, then
    /// holds the connection open for 10 s.
    async fn served(
        pieces: Vec<Vec<u8>>,
        gap: Duration,
    ) -> Result<RawConn, Box<dyn std::error::Error>> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        tokio::spawn(async move {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            for piece in pieces {
                if sock.write_all(&piece).await.is_err() {
                    return;
                }
                tokio::time::sleep(gap).await;
            }
            tokio::time::sleep(Duration::from_secs(10)).await;
        });
        Ok(RawConn {
            io: Box::new(TcpStream::connect(addr).await?),
            buf: Vec::new(),
            cert_error: None,
            peak_buf: 0,
        })
    }

    #[tokio::test]
    async fn a_chunk_size_that_overflows_is_an_error_not_a_panic()
    -> Result<(), Box<dyn std::error::Error>> {
        let head = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
        for size in [&b"ffffffffffffffff"[..], b"1ffffffffffffffff", b"zz"] {
            let mut c = served(
                vec![head.clone(), [size, b"\r\nabc\r\n0\r\n\r\n"].concat()],
                Duration::ZERO,
            )
            .await?;
            let read =
                tokio::spawn(async move { c.read_response(Duration::from_secs(2), false).await })
                    .await?;
            assert!(
                matches!(read, Err(RawReadError::Invalid(_))),
                "{}: {read:?}",
                String::from_utf8_lossy(size)
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_huge_declared_chunk_is_never_buffered_past_the_cap()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut pieces =
            vec![b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n40000000\r\n".to_vec()];
        // A trickle that runs past the cap, then nothing more of the declared 1 GiB.
        pieces.extend(std::iter::repeat_n(
            vec![b'a'; 64 * 1024],
            MAX_RAW_RESPONSE_BYTES / (64 * 1024) + 4,
        ));
        let mut c = served(pieces, Duration::from_millis(1)).await?;
        let resp = c.read_response(Duration::from_secs(10), false).await;
        assert_eq!(
            resp.as_ref().map(|r| (r.body.len(), r.reusable)),
            Ok((MAX_RAW_RESPONSE_BYTES, false)),
            "cut at the cap without waiting for the rest"
        );
        assert!(c.peak_buf <= 2 * 16 * 1024, "buffered {}", c.peak_buf);
        Ok(())
    }

    #[tokio::test]
    async fn chunk_lines_and_trailers_are_bounded() {
        let long_extension = [
            &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3;x="[..],
            &vec![b'x'; MAX_CHUNK_META_BYTES + 1],
        ]
        .concat();
        let mut trailers = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n".to_vec();
        for _ in 0..(MAX_CHUNK_META_BYTES / 1024 + 1) {
            trailers.extend_from_slice(&[vec![b'x'; 1022], b"\r\n".to_vec()].concat());
        }
        trailers.extend_from_slice(b"\r\n");
        for bytes in [long_extension, trailers] {
            let read = conn(&bytes)
                .read_response(Duration::from_secs(2), false)
                .await;
            assert!(matches!(read, Err(RawReadError::Invalid(_))), "{read:?}");
        }
        let ok = conn(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3;a=b\r\nabc\r\n0\r\nX-T: 1\r\n\r\n")
            .read_response(Duration::from_secs(2), false)
            .await
            .map(|r| (r.body, r.reusable));
        assert_eq!(ok, Ok((b"abc".to_vec(), true)));
    }

    #[tokio::test]
    async fn a_silent_server_times_out() {
        let (client, _server) = tokio::io::duplex(64);
        let mut c = RawConn {
            io: Box::new(client),
            buf: Vec::new(),
            cert_error: None,
            peak_buf: 0,
        };
        assert_eq!(
            c.read_response(Duration::from_millis(50), false).await,
            Err(RawReadError::Timeout)
        );
    }

    #[tokio::test]
    async fn send_verbatim_blocks_raw_request_target_path_scope_bypass_pre_dns()
    -> Result<(), Box<dyn std::error::Error>> {
        let store = WorkspaceStore::open_in_memory()?;
        let policy = ScopePolicy::new(vec!["app.test".to_string()], vec![], false)
            .with_allow_paths(vec!["/api".to_string()])
            .with_deny_paths(vec!["/admin".to_string()]);
        let opts = ReplayOptions::default();

        // Raw request targets /admin while outer URL is /api -> must be PolicyDenied pre-DNS.
        let res = send_verbatim(
            "https://app.test/api",
            b"GET /admin HTTP/1.1\r\nHost: app.test\r\n\r\n",
            &policy,
            &store,
            &opts,
        )
        .await;
        assert!(
            matches!(res, Err(ReplayError::PolicyDenied(_))),
            "expected PolicyDenied for /admin, got {res:?}"
        );

        // Non-origin-form backslash target must also fail closed when path rules are active.
        let res_bs = send_verbatim(
            "https://app.test/api",
            b"GET \\admin HTTP/1.1\r\nHost: app.test\r\n\r\n",
            &policy,
            &store,
            &opts,
        )
        .await;
        assert!(
            matches!(res_bs, Err(ReplayError::PolicyDenied(_))),
            "expected PolicyDenied for backslash target, got {res_bs:?}"
        );
        Ok(())
    }
}

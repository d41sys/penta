//! Byte-level HTTP/1.1 client for attacks the regular replay engine cannot express: last-byte
//! synchronised races and request-smuggling probes. Every target is scope-checked and DNS-pinned
//! like a replay, and exchanges are recorded in history.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use penta_core::{
    Actor, BlobStore, EventBus, EventKind, TrafficRecord, TrafficScheme, WorkspaceStore,
};
use penta_policy::{ActionRisk, PinnedResolver, PolicyDecision, ScopePolicy};
use serde_json::json;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use url::Url;

use crate::replay::{ReplayError, ReplayRequest};
use crate::suite::ToolSource;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
/// Responses larger than this are cut off (the rest is not needed to judge a probe).
pub(crate) const MAX_RAW_RESPONSE_BYTES: usize = 2 * 1024 * 1024;

pub(crate) trait RawIo: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> RawIo for T {}

/// A scope-approved, DNS-pinned origin.
#[derive(Debug, Clone)]
pub(crate) struct RawTarget {
    pub https: bool,
    pub host: String,
    pub host_port: String,
    pub addr: SocketAddr,
}

impl RawTarget {
    pub(crate) async fn resolve(
        url: &str,
        policy: &ScopePolicy,
        risk: ActionRisk,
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
        match policy.evaluate_host(&host_port, risk) {
            PolicyDecision::Allow => {}
            PolicyDecision::Deny { reason } | PolicyDecision::RequireApproval { reason } => {
                return Err(ReplayError::PolicyDenied(reason));
            }
        }
        let resolver =
            PinnedResolver::from_system().map_err(|e| ReplayError::Dns(e.to_string()))?;
        let addr = *resolver
            .resolve_and_pin(policy, &host, port, risk)
            .await
            .map_err(|e| ReplayError::Dns(e.to_string()))?
            .first()
            .ok_or_else(|| ReplayError::Dns("no pinned IP address".into()))?;
        Ok(Self {
            https,
            host,
            host_port,
            addr,
        })
    }

    pub(crate) async fn connect(&self) -> Result<RawConn, ReplayError> {
        let tcp = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(self.addr))
            .await
            .map_err(|_| ReplayError::Transport("connect timed out".into()))?
            .map_err(|e| ReplayError::Transport(format!("connect failed: {e}")))?;
        tcp.set_nodelay(true)
            .map_err(|e| ReplayError::Transport(e.to_string()))?;
        let io: Box<dyn RawIo> = if self.https {
            Box::new(
                crate::connect_upstream_tls_alpn(tcp, &self.host, &[b"http/1.1"])
                    .await
                    .map_err(|e| ReplayError::Transport(format!("TLS handshake failed: {e}")))?,
            )
        } else {
            Box::new(tcp)
        };
        Ok(RawConn {
            io,
            buf: Vec::new(),
        })
    }
}

/// The request as HTTP/1.1 bytes: origin-form target, `Host` and `Content-Length` added when
/// missing (unless the headers already frame the body with `Transfer-Encoding`).
pub(crate) fn serialize_request(
    req: &ReplayRequest,
    target: &RawTarget,
) -> Result<Vec<u8>, ReplayError> {
    let parsed = Url::parse(&req.url)
        .map_err(|e| ReplayError::InvalidUrl(req.url.clone(), e.to_string()))?;
    let path = match parsed.query() {
        Some(q) => format!("{}?{q}", parsed.path()),
        None => parsed.path().to_string(),
    };
    let has = |name: &str| req.headers.keys().any(|k| k.eq_ignore_ascii_case(name));
    let mut out = format!("{} {path} HTTP/1.1\r\n", req.method).into_bytes();
    if !has("host") {
        out.extend_from_slice(format!("Host: {}\r\n", host_header(target)).as_bytes());
    }
    for (k, v) in &req.headers {
        out.extend_from_slice(format!("{k}: {v}\r\n").as_bytes());
    }
    if !has("content-length") && !has("transfer-encoding") && !req.body.is_empty() {
        out.extend_from_slice(format!("Content-Length: {}\r\n", req.body.len()).as_bytes());
    }
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(&req.body);
    Ok(out)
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
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RawReadError {
    /// Nothing complete arrived before the deadline.
    Timeout,
    /// The server closed the connection before a complete response.
    Closed,
    Invalid(String),
}

pub(crate) struct RawConn {
    io: Box<dyn RawIo>,
    /// Bytes read past the end of the previous response.
    buf: Vec<u8>,
}

impl RawConn {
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
                Ok(true)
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
        let mut headers = BTreeMap::new();
        for line in lines.filter(|l| !l.is_empty()) {
            if let Some((k, v)) = line.split_once(':') {
                headers
                    .entry(k.trim().to_ascii_lowercase())
                    .and_modify(|e: &mut String| {
                        e.push_str(", ");
                        e.push_str(v.trim());
                    })
                    .or_insert_with(|| v.trim().to_string());
            }
        }
        self.buf.drain(..head_end);
        let header = |name: &str| headers.get(name).map(String::as_str);
        let body = if head_only || status < 200 || status == 204 || status == 304 {
            Vec::new()
        } else if header("transfer-encoding")
            .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
        {
            self.read_chunked(deadline).await?
        } else if let Some(len) =
            header("content-length").and_then(|v| v.trim().parse::<usize>().ok())
        {
            let len = len.min(MAX_RAW_RESPONSE_BYTES);
            while self.buf.len() < len {
                if !self.fill(deadline).await? {
                    return Err(RawReadError::Closed);
                }
            }
            self.buf.drain(..len).collect()
        } else {
            // Delimited by close.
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
        })
    }

    async fn read_chunked(&mut self, deadline: Instant) -> Result<Vec<u8>, RawReadError> {
        let mut body = Vec::new();
        loop {
            let line_end = loop {
                if let Some(i) = find(&self.buf, b"\r\n") {
                    break i;
                }
                if !self.fill(deadline).await? {
                    return Err(RawReadError::Closed);
                }
            };
            let size_text = String::from_utf8_lossy(&self.buf[..line_end]).to_string();
            let size = usize::from_str_radix(size_text.split(';').next().unwrap_or("").trim(), 16)
                .map_err(|_| RawReadError::Invalid(format!("bad chunk size '{size_text}'")))?;
            self.buf.drain(..line_end + 2);
            if size == 0 {
                // Trailers end with an empty line.
                loop {
                    if let Some(i) = find(&self.buf, b"\r\n") {
                        let empty = i == 0;
                        self.buf.drain(..i + 2);
                        if empty {
                            return Ok(body);
                        }
                    } else if !self.fill(deadline).await? {
                        return Ok(body);
                    }
                }
            }
            while self.buf.len() < size + 2 {
                if !self.fill(deadline).await? {
                    return Err(RawReadError::Closed);
                }
            }
            if body.len() < MAX_RAW_RESPONSE_BYTES {
                body.extend_from_slice(&self.buf[..size]);
            }
            self.buf.drain(..size + 2);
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
) -> Result<i64, ReplayError> {
    let path = Url::parse(&req.url).map_or_else(
        |_| "/".to_string(),
        |u| match u.query() {
            Some(q) => format!("{}?{q}", u.path()),
            None => u.path().to_string(),
        },
    );
    let ts_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(0));
    let encoding = resp.headers.get("content-encoding").map(String::as_str);
    let body_text = crate::encoding::decode_body_for_text(encoding, &resp.body);
    let put = |bytes: &[u8]| {
        (!bytes.is_empty())
            .then(|| blobs.and_then(|b| b.put(bytes).ok()))
            .flatten()
    };
    let record = TrafficRecord {
        id: 0,
        timestamp_ms: ts_ms,
        method: req.method.to_ascii_uppercase(),
        host: target.host_port.clone(),
        path: path.clone(),
        status_code: resp.status,
        request_blob_hash: put(&req.body),
        response_blob_hash: put(&resp.body),
        request_headers_json: serde_json::to_string(&req.headers).unwrap_or_else(|_| "{}".into()),
        response_headers_json: serde_json::to_string(&resp.headers).unwrap_or_else(|_| "{}".into()),
        scheme: TrafficScheme::from_scheme(if target.https { "https" } else { "http" }),
        tool: tool.traffic_tool(),
    };
    let id = store
        .record_traffic_timed(
            &record,
            &String::from_utf8_lossy(&req.body),
            &body_text,
            Some(duration_ms),
        )
        .map_err(|e| ReplayError::Store(e.to_string()))?;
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
    Ok(id)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn conn(bytes: &[u8]) -> RawConn {
        let (client, mut server) = tokio::io::duplex(1 << 16);
        let bytes = bytes.to_vec();
        tokio::spawn(async move {
            let _ = server.write_all(&bytes).await;
        });
        RawConn {
            io: Box::new(client),
            buf: Vec::new(),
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
    async fn a_silent_server_times_out() {
        let (client, _server) = tokio::io::duplex(64);
        let mut c = RawConn {
            io: Box::new(client),
            buf: Vec::new(),
        };
        assert_eq!(
            c.read_response(Duration::from_millis(50), false).await,
            Err(RawReadError::Timeout)
        );
    }
}

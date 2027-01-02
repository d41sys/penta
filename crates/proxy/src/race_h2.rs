//! HTTP/2 synchronisation for [`crate::race`]: every request on one connection, each sent
//! but for its final DATA frame, then those frames written at once, so that they leave in one
//! TCP segment and network jitter cannot pull the requests apart.
//!
//! `h2` does HPACK, the peer's SETTINGS, flow control, `RST_STREAM` and `GOAWAY`. It does not
//! say when it writes, so a [`Gate`] sits between it and TLS: it counts the frames that pass
//! and, for the release, keeps what `h2` writes until the last final frame is in, then hands
//! all of it to TLS in one write (the socket has `TCP_NODELAY`).

use std::collections::{BTreeSet, HashMap};
use std::future::poll_fn;
use std::io;
use std::pin::{Pin, pin};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker, ready};
use std::time::{Duration, Instant};

use bytes::Bytes;
use domain::CUT_BODY_REASON;
use futures_util::FutureExt as _;
use h2::client::{ResponseFuture, SendRequest};
use h2::{Ping, PingPong, SendStream};
use hyper::header::{HeaderName, HeaderValue};
use hyper::{Request, Version};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::Notify;
use tokio::task::JoinSet;

use crate::egress::{typed_request_target, uri_carries};
use crate::raw_http::{
    MAX_RAW_RESPONSE_BYTES, RawIo, RawLink, RawResponse, RawTarget, host_header,
};
use crate::reach::AnswerBy;
use crate::replay::{HttpVersion, ReplayError, ReplayRequest, bare_authority};

/// Time the server's application gets with everything but the final frames.
const SETTLE: Duration = Duration::from_millis(100);
/// How long the release waits for `h2` to queue the last final frame before it writes what
/// it has: a stream reset at that moment never gets one.
const RELEASE_WAIT: Duration = Duration::from_secs(1);
/// What a response's header list may come to.
const MAX_HEADER_LIST: u32 = 64 * 1024;
/// The smallest TCP payload a path is sure to carry whole, and the most TLS adds to a record.
const MIN_SEGMENT: usize = 536;
const TLS_OVERHEAD: usize = 29;

/// One request as HTTP/2 will carry it.
pub(crate) struct Planned {
    head: Request<()>,
    body: Bytes,
    head_only: bool,
}

/// `requests` as HTTP/2 requests, and the names of typed headers HTTP/2 does not carry.
/// `None` when one of them needs HTTP/1.1: cleartext, another origin, `CONNECT`, a target a
/// URI cannot hold, two `Host` lines or one that is not a bare `host[:port]`, or framing typed
/// by hand.
pub(crate) fn plan(
    requests: &[ReplayRequest],
    targets: &[&RawTarget],
) -> Option<(Vec<Planned>, Vec<String>)> {
    let first = *targets.first()?;
    if !first.https || targets.iter().any(|t| !t.same_way(first)) {
        return None;
    }
    let mut dropped = BTreeSet::new();
    let planned = requests
        .iter()
        .zip(targets)
        .map(|(req, target)| planned(req, target, &mut dropped))
        .collect::<Option<Vec<_>>>()?;
    Some((planned, dropped.into_iter().collect()))
}

fn planned(
    req: &ReplayRequest,
    target: &RawTarget,
    dropped: &mut BTreeSet<String>,
) -> Option<Planned> {
    if req.method.eq_ignore_ascii_case("CONNECT")
        || req.headers.contains("transfer-encoding")
        || req.headers.get_all("host").nth(1).is_some()
        || req
            .headers
            .get_all("content-length")
            .any(|v| v.trim().parse() != Ok(req.body.len()))
    {
        return None;
    }
    let path = typed_request_target(&req.url);
    let host = req
        .headers
        .get("host")
        .map_or_else(|| host_header(target), str::to_string);
    if !uri_carries(&path) || bare_authority(&host).is_none() {
        return None;
    }
    let mut head = Request::builder()
        .method(req.method.as_str())
        .uri(format!("https://{host}{path}"))
        .version(Version::HTTP_2)
        .body(())
        .ok()?;
    for (name, value) in &req.headers {
        let lower = name.to_ascii_lowercase();
        // `te` may only be `trailers`, in exactly those bytes.
        let trailers = lower == "te" && value.trim().eq_ignore_ascii_case("trailers");
        let value = if trailers { "trailers" } else { value };
        let forbidden = matches!(
            lower.as_str(),
            "connection" | "keep-alive" | "proxy-connection" | "upgrade"
        ) || (lower == "te" && !trailers);
        if forbidden {
            dropped.insert(lower);
        } else if lower != "host" {
            head.headers_mut().append(
                HeaderName::from_bytes(lower.as_bytes()).ok()?,
                HeaderValue::from_bytes(value.as_bytes()).ok()?,
            );
        }
    }
    if !req.body.is_empty() && !req.headers.contains("content-length") {
        head.headers_mut().append(
            hyper::header::CONTENT_LENGTH,
            HeaderValue::from(req.body.len()),
        );
    }
    Some(Planned {
        head,
        body: Bytes::copy_from_slice(&req.body),
        head_only: req.method.eq_ignore_ascii_case("HEAD"),
    })
}

/// What a release over one connection came to.
pub(crate) struct Released {
    /// Per request: the answer or why there is none, and the milliseconds from the release.
    pub answers: Vec<(Result<RawResponse, String>, u64)>,
    /// Bytes of the release, before TLS.
    pub bytes: usize,
    /// TCP segments it takes on any path: more than one when it is too long for the smallest
    /// segment, or TLS took it in parts.
    pub packets: usize,
    /// Final frames that were in that one write; fewer than the requests when a stream was
    /// reset or its frame could not be written with the rest.
    pub held: usize,
    /// The write did not wait for a final frame `h2` had taken but could not write.
    pub forced: bool,
    /// Requests the server had answered before their final frame left.
    pub answered_early: usize,
}

/// A request on its stream, everything but the final frame on its way.
struct Stream {
    send: SendStream<Bytes>,
    response: ResponseFuture,
    early: Option<Result<hyper::Response<h2::RecvStream>, h2::Error>>,
    /// The body's final piece: one byte, or nothing for an empty body.
    last: Bytes,
}

/// Send `planned` over `link`, a fresh connection that agreed on HTTP/2, and release their
/// final frames together. An error means nothing was released.
pub(crate) async fn run(
    link: RawLink,
    planned: Vec<Planned>,
    timeout: Duration,
) -> Result<Released, ReplayError> {
    let RawLink {
        io,
        cert_error,
        remote_ip,
        timeouts,
    } = link;
    let failed = ReplayError::Http2;
    let (gate, watch) = Gate::new(io);
    // Aborts the connection when the race is over or stopped.
    let mut connection = JoinSet::new();
    let head_only: Vec<bool> = planned.iter().map(|p| p.head_only).collect();
    let prepared = tokio::time::timeout(timeout, async {
        let (sender, mut conn) = h2::client::Builder::new()
            .enable_push(false)
            .initial_window_size(1 << 20)
            .initial_connection_window_size(16 << 20)
            .max_header_list_size(MAX_HEADER_LIST)
            .handshake::<_, Bytes>(gate)
            .await
            .map_err(|e| format!("HTTP/2 handshake failed: {e}"))?;
        let pings = conn.ping_pong().ok_or("HTTP/2 ping unavailable")?;
        connection.spawn(async move {
            let _ = conn.await;
        });
        prepare(sender, pings, &watch, planned).await
    })
    .await;
    let Prepared {
        mut streams,
        mut pings,
        sender: _sender,
    } = match prepared {
        Ok(prepared) => prepared.map_err(failed)?,
        Err(_) => {
            return Err(failed(
                "the server did not take every request before the timeout (its flow control \
                 window may be too small for the bodies)"
                    .into(),
            ));
        }
    };

    tokio::time::sleep(SETTLE).await;
    // A connection that failed over a request says why there, not in the ping's error.
    let own_reason = |ping: String| {
        streams
            .iter()
            .find_map(|s| s.as_ref().err().cloned())
            .unwrap_or(ping)
    };
    // Warms the connection, and says the server has read what went before.
    tokio::time::timeout(timeout, pings.ping(Ping::opaque()))
        .await
        .map_err(|_| failed(own_reason("the server did not answer a ping".into())))?
        .map_err(|e| failed(own_reason(format!("the ping failed: {e}"))))?;
    let mut answered_early = 0;
    for s in streams.iter_mut().flatten() {
        s.early = (&mut s.response).now_or_never();
        answered_early += usize::from(matches!(s.early, Some(Ok(_))));
    }

    watch.hold();
    let mut finals = 0;
    for s in streams.iter_mut().flatten() {
        // A stream the server has reset takes none.
        finals += usize::from(s.send.send_data(std::mem::take(&mut s.last), true).is_ok());
    }
    let release = watch
        .release(finals)
        .await
        .ok_or_else(|| failed("the connection was lost before the release".into()))?;
    let released = release.at;
    let by = AnswerBy::new(timeouts, timeout);

    let answers = futures_util::future::join_all(streams.into_iter().zip(head_only).map(
        |(stream, head_only)| {
            let cert_error = cert_error.clone();
            let remote_ip = remote_ip.clone();
            async move {
                let answer = match stream {
                    Ok(s) => read(s, head_only, by).await,
                    Err(why) => Err(why),
                };
                let ms = u64::try_from(released.elapsed().as_millis()).unwrap_or(u64::MAX);
                (
                    answer.map(|mut r| {
                        r.cert_error = cert_error;
                        r.remote_ip = remote_ip;
                        r
                    }),
                    ms,
                )
            }
        },
    ))
    .await;
    Ok(Released {
        answers,
        bytes: release.bytes,
        packets: release
            .writes
            .max((release.bytes + TLS_OVERHEAD).div_ceil(MIN_SEGMENT)),
        held: release.held,
        forced: release.forced,
        answered_early,
    })
}

/// Every stream sent but for its final piece, and the handles that keep the connection open
/// until the release, whatever the server does to the streams.
struct Prepared {
    streams: Vec<Result<Stream, String>>,
    pings: PingPong,
    sender: SendRequest<Bytes>,
}

/// Open every stream and send it all but its final piece, leaving room in the flow-control
/// windows for that. A stream that cannot be opened keeps its place as an error.
async fn prepare(
    mut sender: SendRequest<Bytes>,
    mut pings: PingPong,
    watch: &Watch,
    planned: Vec<Planned>,
) -> Result<Prepared, String> {
    // The server's SETTINGS come first, so they are applied by the time it answers a ping.
    pings
        .ping(Ping::opaque())
        .await
        .map_err(|e| format!("the ping failed: {e}"))?;
    let allowed = sender.current_max_send_streams();
    if allowed < planned.len() {
        return Err(format!(
            "the server allows {allowed} requests at once on a connection, fewer than the {}",
            planned.len()
        ));
    }
    let mut streams = Vec::with_capacity(planned.len());
    for p in planned {
        let cut = p.body.len().saturating_sub(1);
        let opened = match poll_fn(|cx| sender.poll_ready(cx)).await {
            Ok(()) => sender.send_request(p.head, false),
            Err(e) => Err(e),
        };
        let opened = opened.and_then(|(response, mut send)| {
            if cut > 0 {
                send.send_data(p.body.slice(..cut), false)?;
            }
            Ok(Stream {
                send,
                response,
                early: None,
                last: p.body.slice(cut..),
            })
        });
        streams.push(opened.map(|s| (s, cut)).map_err(|e| said(&e)));
    }
    let mut ready = Vec::with_capacity(streams.len());
    for stream in streams {
        ready.push(match stream {
            Ok((mut s, cut)) => {
                written(&mut s, watch, cut).await;
                Ok(s)
            }
            Err(e) => Err(e),
        });
    }
    if let Some(Err(why)) = ready.first()
        && ready.iter().all(Result::is_err)
    {
        return Err(why.clone());
    }
    Ok(Prepared {
        streams: ready,
        pings,
        sender,
    })
}

/// Wait until the server has been sent all of `s` but its final piece and has a window for
/// that, or has reset the stream.
async fn written(s: &mut Stream, watch: &Watch, prefix: usize) {
    let id = s.send.stream_id().as_u32();
    let mut sent = pin!(watch.sent(id, prefix));
    let reset = poll_fn(|cx| match s.send.poll_reset(cx) {
        Poll::Ready(_) => Poll::Ready(true),
        Poll::Pending => sent.as_mut().poll(cx).map(|()| false),
    })
    .await;
    if reset || s.last.is_empty() {
        return;
    }
    s.send.reserve_capacity(s.last.len());
    poll_fn(|cx| {
        while s.send.capacity() < s.last.len() {
            if s.send.poll_reset(cx).is_ready() {
                break;
            }
            if !matches!(ready!(s.send.poll_capacity(cx)), Some(Ok(_))) {
                break;
            }
        }
        Poll::Ready(())
    })
    .await;
}

/// The response on `s`, its body cut at [`MAX_RAW_RESPONSE_BYTES`]. Once the head is in, a body
/// that breaks off or does not end in time is kept as far as it came, with the reason in
/// [`RawResponse::cut`].
async fn read(s: Stream, head_only: bool, by: AnswerBy) -> Result<RawResponse, String> {
    let response = match s.early {
        Some(early) => early,
        None => tokio::time::timeout(by.head().next_read(), s.response)
            .await
            .map_err(|_| "no response before the timeout".to_string())?,
    }
    .map_err(|e| said(&e))?;
    let (parts, mut body) = response.into_parts();
    let by = by.body();
    let mut bytes = Vec::new();
    let cut = loop {
        if head_only {
            break None;
        }
        let why = match tokio::time::timeout(by.next_read(), body.data()).await {
            Ok(None) => break None,
            Ok(Some(Ok(chunk))) => {
                let room = MAX_RAW_RESPONSE_BYTES - bytes.len();
                bytes.extend_from_slice(&chunk[..chunk.len().min(room)]);
                if chunk.len() >= room {
                    break None;
                }
                // Fails only on a stream that is over, which the next read says.
                let _ = body.flow_control().release_capacity(chunk.len());
                continue;
            }
            Ok(Some(Err(e))) => said(&e),
            Err(_) => "the server neither sent more nor ended the answer in time".to_string(),
        };
        break Some(format!(
            "{CUT_BODY_REASON} after {} bytes: {why}",
            bytes.len()
        ));
    };
    Ok(RawResponse {
        status: parts.status.as_u16(),
        headers: crate::capture_headers(&parts.headers),
        body: bytes,
        cert_error: None,
        remote_ip: String::new(),
        reusable: false,
        version: HttpVersion::Http2,
        cut,
    })
}

fn said(e: &h2::Error) -> String {
    match e.reason() {
        Some(reason) if e.is_go_away() => {
            format!("the server closed the connection (GOAWAY {reason:?})")
        }
        Some(reason) if e.is_reset() => format!("the stream was reset ({reason:?})"),
        _ => e.to_string(),
    }
}

/// When the held frames left, how long they were and in how many writes TLS took them.
#[derive(Debug, Clone, Copy)]
struct Release {
    at: Instant,
    bytes: usize,
    writes: usize,
    held: usize,
    forced: bool,
}

/// What has passed the [`Gate`], and what it holds.
#[derive(Default)]
struct Frames {
    /// Bytes of the client preface still to come.
    preface: usize,
    head: [u8; 9],
    head_len: usize,
    /// Payload of the current frame still to come, and its stream when it is DATA.
    left: usize,
    data_of: Option<u32>,
    /// Per stream: whether its header block is complete, and its DATA bytes.
    streams: HashMap<u32, (bool, usize)>,
    /// While set, writes are kept until this many DATA frames ending a stream are among them.
    holding: Option<usize>,
    ends: usize,
    /// Write what is held now, complete or not.
    forced: bool,
    held: Vec<u8>,
    drained: usize,
    writes: usize,
    first_write: Option<Instant>,
    released: Option<Release>,
    /// The task that writes, to be woken for a release it has no other reason to flush.
    writer: Option<Waker>,
}

impl Frames {
    fn saw(&mut self, mut bytes: &[u8]) {
        let preface = self.preface.min(bytes.len());
        self.preface -= preface;
        bytes = &bytes[preface..];
        while !bytes.is_empty() {
            if self.left > 0 {
                let take = self.left.min(bytes.len());
                if let Some(id) = self.data_of {
                    self.streams.entry(id).or_default().1 += take;
                }
                self.left -= take;
                bytes = &bytes[take..];
                continue;
            }
            let take = (9 - self.head_len).min(bytes.len());
            self.head[self.head_len..self.head_len + take].copy_from_slice(&bytes[..take]);
            self.head_len += take;
            bytes = &bytes[take..];
            if self.head_len < 9 {
                return;
            }
            self.head_len = 0;
            let [a, b, c, kind, flags, d, e, f, g] = self.head;
            self.left = usize::from(a) << 16 | usize::from(b) << 8 | usize::from(c);
            let id = u32::from_be_bytes([d, e, f, g]) & 0x7fff_ffff;
            // DATA, HEADERS and CONTINUATION; END_STREAM and END_HEADERS.
            self.data_of = (kind == 0).then_some(id);
            if kind == 0 && flags & 0x1 != 0 && self.holding.is_some() {
                self.ends += 1;
            }
            if matches!(kind, 1 | 9) && flags & 0x4 != 0 {
                self.streams.entry(id).or_default().0 = true;
            }
        }
    }
}

#[derive(Default)]
struct Shared {
    frames: Mutex<Frames>,
    /// One waiter, the race: told of every write.
    changed: Notify,
}

impl Shared {
    fn frames(&self) -> MutexGuard<'_, Frames> {
        self.frames.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The connection under `h2`.
struct Gate {
    io: Box<dyn RawIo>,
    shared: Arc<Shared>,
}

/// The race's side of a [`Gate`].
struct Watch(Arc<Shared>);

impl Gate {
    fn new(io: Box<dyn RawIo>) -> (Self, Watch) {
        let shared = Arc::new(Shared::default());
        shared.frames().preface = 24;
        let watch = Watch(Arc::clone(&shared));
        (Self { io, shared }, watch)
    }
}

impl Watch {
    async fn until<T>(&self, done: impl Fn(&Frames) -> Option<T>) -> T {
        loop {
            if let Some(done) = done(&self.0.frames()) {
                return done;
            }
            self.0.changed.notified().await;
        }
    }

    /// Until stream `id`'s headers and `len` bytes of its body are written.
    async fn sent(&self, id: u32, len: usize) {
        self.until(|f| {
            f.streams
                .get(&id)
                .is_some_and(|&(headers, data)| headers && data >= len)
                .then_some(())
        })
        .await;
    }

    /// Keep every write from here until [`Watch::release`] has what it waits for.
    fn hold(&self) {
        self.0.frames().holding = Some(usize::MAX);
    }

    /// Write what is held once it ends `streams` streams; `None` when the connection is gone.
    async fn release(&self, streams: usize) -> Option<Release> {
        let wake = |force: bool| {
            let writer = {
                let mut f = self.0.frames();
                f.holding = f.holding.map(|_| streams);
                f.forced = force;
                f.writer.take()
            };
            if let Some(writer) = writer {
                writer.wake();
            }
        };
        for force in [false, true] {
            wake(force);
            let released = self.until(|f| f.released);
            if let Ok(release) = tokio::time::timeout(RELEASE_WAIT, released).await {
                return Some(release);
            }
        }
        None
    }
}

impl AsyncRead for Gate {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_read(cx, buf)
    }
}

impl AsyncWrite for Gate {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let mut frames = this.shared.frames();
        let n = if frames.holding.is_some() {
            frames.held.extend_from_slice(buf);
            buf.len()
        } else {
            ready!(Pin::new(&mut this.io).poll_write(cx, buf))?
        };
        frames.saw(&buf[..n]);
        this.shared.changed.notify_one();
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let mut frames = this.shared.frames();
        let f = &mut *frames;
        f.writer = Some(cx.waker().clone());
        if let Some(expected) = f.holding {
            // Says flushed, so that `h2` goes on to queue the rest.
            if f.ends < expected && !f.forced {
                return Poll::Ready(Ok(()));
            }
            while f.drained < f.held.len() {
                let at = Instant::now();
                let n = ready!(Pin::new(&mut this.io).poll_write(cx, &f.held[f.drained..]))?;
                if n == 0 {
                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                }
                f.first_write.get_or_insert(at);
                f.drained += n;
                f.writes += 1;
            }
            ready!(Pin::new(&mut this.io).poll_flush(cx))?;
            f.released = Some(Release {
                at: f.first_write.unwrap_or_else(Instant::now),
                bytes: f.held.len(),
                writes: f.writes,
                held: f.ends,
                forced: f.ends < expected,
            });
            f.holding = None;
            f.held = Vec::new();
            this.shared.changed.notify_one();
        }
        Pin::new(&mut this.io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_shutdown(cx)
    }
}

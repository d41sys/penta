//! The listener's upstream connections, kept between the requests of one client connection.
//!
//! Only the socket is reused: every request has been judged, routed, paced and rewritten before
//! it asks for a connection. A kept one carries it only to the same scheme, host, port, pinned
//! address, upstream proxy, client certificate, certificate checking, TLS versions and time
//! limits, and only while the scope
//! and upstream settings it was opened under are still the current ones. A pool belongs to one
//! client connection and no other ever sees it, because servers tie a sign-in (NTLM, Negotiate)
//! to the connection that made it.

use std::collections::HashMap;
use std::io::IoSlice;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::task::{Context, Poll};
use std::time::Duration;

use domain::HeaderList;
use hyper::body::Incoming;
use hyper::client::conn::{http1, http2};
use hyper::{Request, Response, Version};
use hyper_util::rt::{TokioExecutor, TokioIo};
use policy::ScopePolicy;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::Instant;

use crate::dial::{ReuseKey, Route};
use crate::reach::TargetTimeouts;
use crate::relay::ProxyBody;
use crate::replay::{KEPT_CONNECTION_IDLE_LIMIT, asks_to_close};
use crate::upstream::Upstream;

/// Most connections one client connection keeps waiting for its next request.
const MAX_IDLE: usize = 16;
/// How long a kept connection may take to accept its next request.
const READY_TIMEOUT: Duration = Duration::from_secs(2);
/// HTTP/2 flow control: what one unread response may buffer, and what all of one connection's
/// may. A connection carries no more streams than fit, so responses nobody reads can never use
/// up the window the others need.
const STREAM_WINDOW: u32 = 1 << 20;
const CONNECTION_WINDOW: u32 = 32 << 20;
const MAX_STREAMS: usize = (CONNECTION_WINDOW / STREAM_WINDOW) as usize - 1;
/// The most header bytes one HTTP/2 message may have, from a client or from a server. The
/// library's own 16 KB is less than many sites and the browsers on them use.
pub(crate) const MAX_HEADER_LIST_BYTES: u32 = 256 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Key {
    https: bool,
    route: ReuseKey,
}

/// What one request connects by, and the settings it was judged under.
pub(crate) struct Target<'a> {
    pub route: &'a Route,
    pub https: bool,
    pub policy: &'a Arc<ScopePolicy>,
    pub upstream: &'a Arc<Upstream>,
}

impl Target<'_> {
    fn key(&self) -> Key {
        Key {
            https: self.https,
            route: self.route.reuse_key(),
        }
    }
}

#[derive(Clone)]
enum Sender {
    H1(Arc<Mutex<Option<http1::SendRequest<ProxyBody>>>>),
    H2(http2::SendRequest<ProxyBody>),
}

/// One stream of an HTTP/2 connection, for as long as its response may still be coming.
struct Lease(Arc<AtomicUsize>);

impl Lease {
    fn take(streams: &Arc<AtomicUsize>) -> Self {
        streams.fetch_add(1, Ordering::AcqRel);
        Self(Arc::clone(streams))
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// An open connection to a target, for one request (HTTP/1) or shared (HTTP/2).
pub(crate) struct Conn {
    sender: Sender,
    /// Why the server certificate failed verification, when it was accepted anyway.
    pub cert_error: Option<String>,
    /// The destination address as History records it.
    pub remote_ip: String,
    /// A request on it has been answered.
    answered: Arc<AtomicBool>,
    /// Bytes read from the server so far.
    received: Arc<AtomicU64>,
    /// Streams open on the connection, and this request's own among them.
    streams: Arc<AtomicUsize>,
    lease: Option<Lease>,
    key: Key,
    policy: Arc<ScopePolicy>,
    upstream: Arc<Upstream>,
    /// The proxy's sign-in and address are part of the settings; this is the pinned destination.
    addr: Option<SocketAddr>,
    timeouts: TargetTimeouts,
}

/// Why a request got no response.
pub(crate) enum SendError {
    /// The server did not process it: it was never written, or HTTP/2 says so (`REFUSED_STREAM`,
    /// or a `GOAWAY` without an error that stops short of this stream).
    Unsent(String),
    /// The connection went away before a byte of the response, so the server may or may not
    /// have read the request.
    Dropped(String),
    /// Anything else.
    Failed(String),
}

impl std::fmt::Display for SendError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (Self::Unsent(text) | Self::Dropped(text) | Self::Failed(text)) = self;
        f.write_str(text)
    }
}

/// Whether HTTP/2 says the server did not process the stream. A `GOAWAY` with an error code is
/// also given to streams it did process, so only one without counts.
fn refused(err: &hyper::Error) -> bool {
    let mut source = std::error::Error::source(err);
    while let Some(cause) = source {
        if let Some(h2) = cause.downcast_ref::<h2::Error>() {
            return h2.is_remote()
                && ((h2.is_reset() && h2.reason() == Some(h2::Reason::REFUSED_STREAM))
                    || (h2.is_go_away() && h2.reason() == Some(h2::Reason::NO_ERROR)));
        }
        source = cause.source();
    }
    false
}

/// Whether the connection itself failed, rather than the server answering with something.
fn connection_lost(err: &hyper::Error) -> bool {
    if err.is_closed() || err.is_canceled() || err.is_incomplete_message() {
        return true;
    }
    let mut source = std::error::Error::source(err);
    while let Some(cause) = source {
        if cause.is::<std::io::Error>()
            || cause
                .downcast_ref::<h2::Error>()
                .is_some_and(h2::Error::is_io)
        {
            return true;
        }
        source = cause.source();
    }
    false
}

/// Counts the bytes read from the server, to know whether a response had begun.
struct Counted<S> {
    io: S,
    received: Arc<AtomicU64>,
}

impl<S: AsyncRead + Unpin> AsyncRead for Counted<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let read = Pin::new(&mut self.io).poll_read(cx, buf);
        self.received
            .fetch_add((buf.filled().len() - before) as u64, Ordering::Release);
        read
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Counted<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.io).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

impl Conn {
    pub(crate) fn version(&self) -> Version {
        match self.sender {
            Sender::H1(_) => Version::HTTP_11,
            Sender::H2(_) => Version::HTTP_2,
        }
    }

    pub(crate) async fn send(
        &mut self,
        req: Request<ProxyBody>,
    ) -> Result<Response<Incoming>, SendError> {
        let before = self.received.load(Ordering::Acquire);
        let multiplexed = self.version() == Version::HTTP_2;
        let (sent, label) = match &mut self.sender {
            Sender::H1(slot) => {
                // Taken out for the await; a connection has one request at a time.
                let Some(mut sender) = lock(slot).take() else {
                    return Err(SendError::Unsent(
                        "request failed: connection in use".into(),
                    ));
                };
                // Not put back when it is late: the answer may still come, and would be taken
                // for the next request's.
                let sent = self.timeouts.answer(sender.try_send_request(req)).await;
                if sent.is_ok() {
                    *lock(slot) = Some(sender);
                }
                (sent, "request failed")
            }
            Sender::H2(sender) => (
                self.timeouts.answer(sender.try_send_request(req)).await,
                "HTTP/2 request failed",
            ),
        };
        let sent = sent.map_err(|late| SendError::Failed(format!("{label}: {late}")))?;
        if sent.is_ok() {
            self.answered.store(true, Ordering::Release);
        }
        sent.map_err(|err| {
            let unwritten = err.message().is_some();
            let err = err.into_error();
            let text = format!("{label}: {err}");
            // HTTP/2 answers other streams on the same connection, so bytes say nothing there.
            let silent = multiplexed || self.received.load(Ordering::Acquire) == before;
            if unwritten || refused(&err) {
                SendError::Unsent(text)
            } else if silent && connection_lost(&err) {
                SendError::Dropped(text)
            } else {
                SendError::Failed(text)
            }
        })
    }

    /// Kept from an earlier request, not opened for this one and still unproven.
    pub(crate) fn reused(&self) -> bool {
        self.answered.load(Ordering::Acquire)
    }

    fn is_open(&self) -> bool {
        match &self.sender {
            Sender::H1(slot) => lock(slot).as_ref().is_some_and(|s| !s.is_closed()),
            Sender::H2(sender) => !sender.is_closed(),
        }
    }

    fn share(&self) -> Self {
        Self {
            sender: self.sender.clone(),
            cert_error: self.cert_error.clone(),
            remote_ip: self.remote_ip.clone(),
            answered: Arc::clone(&self.answered),
            received: Arc::clone(&self.received),
            streams: Arc::clone(&self.streams),
            lease: None,
            key: self.key.clone(),
            policy: Arc::clone(&self.policy),
            upstream: Arc::clone(&self.upstream),
            addr: self.addr,
            timeouts: self.timeouts,
        }
    }

    /// Whether this connection was opened as `target` would open one now.
    fn serves(&self, target: &Target<'_>) -> bool {
        Arc::ptr_eq(&self.policy, target.policy)
            && Arc::ptr_eq(&self.upstream, target.upstream)
            && match self.addr {
                Some(addr) => target.route.addrs().contains(&addr),
                None => target.route.addrs().is_empty(),
            }
    }
}

struct Idle {
    id: u64,
    conn: Conn,
    expires: Instant,
    idle_limit: Duration,
}

#[derive(Default)]
struct Inner {
    idle: Vec<Idle>,
    /// One gate per destination, so that a burst opens one HTTP/2 connection, not one each.
    gates: HashMap<Key, Arc<Gate>>,
    next_id: u64,
}

#[derive(Default)]
struct Gate {
    /// Requests to this destination need not wait for each other: it speaks HTTP/1, or could not
    /// be reached.
    open: AtomicBool,
    dialing: tokio::sync::Mutex<()>,
}

/// The kept upstream connections of one client connection; dropping it closes them.
#[derive(Default)]
pub(crate) struct Pool {
    inner: Arc<Mutex<Inner>>,
}

/// The way an HTTP/1 connection goes back once its response body has been read to the end.
/// Dropped without [`Checkin::done`], the connection is closed.
pub(crate) struct Checkin {
    back: Option<(Arc<Pool>, Conn, Duration)>,
    /// The stream of an HTTP/2 connection, open until this is dropped.
    _lease: Option<Lease>,
}

impl Checkin {
    pub(crate) fn done(self) {
        if let Some((pool, conn, idle_limit)) = self.back {
            pool.insert(conn, idle_limit);
        }
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Pool {
    /// A kept connection for `target`, or a new one.
    pub(crate) async fn connect(&self, target: &Target<'_>) -> Result<Conn, String> {
        let key = target.key();
        if let Some(conn) = self.take(&key, target).await {
            return Ok(conn);
        }
        if !target.https {
            return self.dial(key, target).await;
        }
        let gate = Arc::clone(lock(&self.inner).gates.entry(key.clone()).or_default());
        if gate.open.load(Ordering::Relaxed) {
            return self.dial(key, target).await;
        }
        let waiting = gate.dialing.lock().await;
        if let Some(conn) = self.take(&key, target).await {
            return Ok(conn);
        }
        if gate.open.load(Ordering::Relaxed) {
            drop(waiting);
            return self.dial(key, target).await;
        }
        let dialed = self.dial(key, target).await;
        if !matches!(&dialed, Ok(conn) if conn.version() == Version::HTTP_2) {
            gate.open.store(true, Ordering::Relaxed);
        }
        dialed
    }

    /// A new connection, whatever is kept.
    pub(crate) async fn connect_new(&self, target: &Target<'_>) -> Result<Conn, String> {
        self.dial(target.key(), target).await
    }

    async fn take(&self, key: &Key, target: &Target<'_>) -> Option<Conn> {
        loop {
            let mut conn = {
                let mut inner = lock(&self.inner);
                let now = Instant::now();
                inner.idle.retain(|idle| {
                    idle.expires > now
                        && idle.conn.is_open()
                        && (idle.conn.key != *key || idle.conn.serves(target))
                });
                let at = inner.idle.iter().rposition(|idle| {
                    idle.conn.key == *key && idle.conn.streams.load(Ordering::Acquire) < MAX_STREAMS
                })?;
                if let Sender::H2(_) = inner.idle[at].conn.sender {
                    let idle = &mut inner.idle[at];
                    idle.expires = now + idle.idle_limit;
                    let mut conn = idle.conn.share();
                    conn.lease = Some(Lease::take(&conn.streams));
                    return Some(conn);
                }
                inner.idle.remove(at).conn
            };
            let Sender::H1(slot) = &mut conn.sender else {
                return Some(conn);
            };
            let Some(mut sender) = lock(slot).take() else {
                continue;
            };
            // Closed while it waited: nothing was written to it.
            let ready = tokio::time::timeout(READY_TIMEOUT, sender.ready()).await;
            if matches!(ready, Ok(Ok(()))) {
                *lock(slot) = Some(sender);
                return Some(conn);
            }
        }
    }

    async fn dial(&self, key: Key, target: &Target<'_>) -> Result<Conn, String> {
        let route = target.route;
        let tcp = route
            .connect(target.https)
            .await
            .map_err(|err| format!("upstream connect failed: {err}"))?;
        let remote_ip = route.remote_ip(&tcp);
        let addr = match route.proxy() {
            Some(_) => route.addr(),
            None => tcp.tcp().peer_addr().ok(),
        };
        let received = Arc::new(AtomicU64::new(0));
        let (sender, cert_error) = if target.https {
            let tls = route
                .tls(tcp, &[b"h2", b"http/1.1"], None)
                .await
                .map_err(|err| format!("upstream TLS handshake failed: {err}"))?;
            let h2 = tls.stream.get_ref().1.alpn_protocol() == Some(b"h2");
            let io = Counted {
                io: tls.stream,
                received: Arc::clone(&received),
            };
            (handshake(io, h2).await?, tls.cert_error)
        } else {
            let io = Counted {
                io: tcp,
                received: Arc::clone(&received),
            };
            (handshake(io, false).await?, None)
        };
        let conn = Conn {
            sender,
            cert_error,
            remote_ip,
            answered: Arc::default(),
            received,
            streams: Arc::default(),
            lease: None,
            key,
            policy: Arc::clone(target.policy),
            upstream: Arc::clone(target.upstream),
            addr,
            timeouts: route.timeouts(),
        };
        let mut conn = conn;
        if conn.version() == Version::HTTP_2 {
            self.insert(conn.share(), kept_limit(conn.timeouts));
            conn.lease = Some(Lease::take(&conn.streams));
        }
        Ok(conn)
    }

    /// What to do with `conn` once the response to `request` headers has been read.
    pub(crate) fn checkin(
        self: &Arc<Self>,
        conn: Conn,
        request: &HeaderList,
        response: &HeaderList,
    ) -> Checkin {
        let mut conn = conn;
        let lease = conn.lease.take();
        if conn.version() == Version::HTTP_2 || asks_to_close(request) || asks_to_close(response) {
            return Checkin {
                back: None,
                _lease: lease,
            };
        }
        let idle_limit = idle_limit(response).min(kept_limit(conn.timeouts));
        if idle_limit.is_zero() {
            return Checkin {
                back: None,
                _lease: lease,
            };
        }
        Checkin {
            back: Some((Arc::clone(self), conn, idle_limit)),
            _lease: None,
        }
    }

    fn insert(&self, conn: Conn, idle_limit: Duration) {
        let id = {
            let mut inner = lock(&self.inner);
            inner.next_id += 1;
            let id = inner.next_id;
            if inner.idle.len() >= MAX_IDLE {
                inner.idle.remove(0);
            }
            inner.idle.push(Idle {
                id,
                conn,
                expires: Instant::now() + idle_limit,
                idle_limit,
            });
            id
        };
        tokio::spawn(expire(Arc::downgrade(&self.inner), id, idle_limit));
    }
}

/// Close the kept connection `id` once it has waited its idle limit.
async fn expire(inner: Weak<Mutex<Inner>>, id: u64, mut wait: Duration) {
    loop {
        tokio::time::sleep(wait).await;
        let Some(inner) = inner.upgrade() else {
            return;
        };
        let mut inner = lock(&inner);
        let Some(at) = inner.idle.iter().position(|idle| idle.id == id) else {
            return;
        };
        wait = inner.idle[at]
            .expires
            .saturating_duration_since(Instant::now());
        if wait.is_zero() {
            inner.idle.remove(at);
            return;
        }
    }
}

/// How long a connection of a workspace with these limits is kept without a request.
pub(crate) fn kept_limit(timeouts: TargetTimeouts) -> Duration {
    timeouts
        .idle()
        .unwrap_or(KEPT_CONNECTION_IDLE_LIMIT)
        .min(KEPT_CONNECTION_IDLE_LIMIT)
}

/// The listener's limit, or a second less than the server says it will wait.
fn idle_limit(response: &HeaderList) -> Duration {
    response
        .get_all("keep-alive")
        .flat_map(|value| value.split(','))
        .find_map(|part| {
            let (name, seconds) = part.split_once('=')?;
            name.trim()
                .eq_ignore_ascii_case("timeout")
                .then(|| seconds.trim().parse::<u64>().ok())?
        })
        .map_or(KEPT_CONNECTION_IDLE_LIMIT, |seconds| {
            Duration::from_secs(seconds.saturating_sub(1)).min(KEPT_CONNECTION_IDLE_LIMIT)
        })
}

async fn handshake<S>(io: S, h2: bool) -> Result<Sender, String>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    if h2 {
        let (sender, conn) = http2::Builder::new(TokioExecutor::new())
            .initial_stream_window_size(STREAM_WINDOW)
            .initial_connection_window_size(CONNECTION_WINDOW)
            .max_header_list_size(MAX_HEADER_LIST_BYTES)
            .handshake(TokioIo::new(io))
            .await
            .map_err(|err| format!("upstream HTTP/2 handshake failed: {err}"))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        Ok(Sender::H2(sender))
    } else {
        let (sender, conn) = http1::handshake(TokioIo::new(io))
            .await
            .map_err(|err| format!("upstream HTTP/1 handshake failed: {err}"))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        Ok(Sender::H1(Arc::new(Mutex::new(Some(sender)))))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::sync::atomic::AtomicUsize;

    use bytes::Bytes;
    use http_body_util::{BodyExt, Full};
    use policy::{ActionRisk, PinnedResolver};
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
    use rustls::server::WebPkiClientVerifier;
    use tokio::net::TcpListener;

    use super::*;
    use crate::ca::ClientIdentity;
    use crate::routing::HostPattern;

    /// An origin that asks for a client certificate and does without one. It counts its
    /// connections and those that presented a certificate.
    async fn origin(
        h2: bool,
        root: &rcgen::Certificate,
    ) -> (u16, Arc<AtomicUsize>, Arc<AtomicUsize>) {
        let crypto = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut roots = rustls::RootCertStore::empty();
        roots.add(root.der().clone()).unwrap();
        let verifier =
            WebPkiClientVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&crypto))
                .allow_unauthenticated()
                .build()
                .unwrap();
        let server = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(server.key_pair.serialize_der()));
        let mut config = rustls::ServerConfig::builder_with_provider(crypto)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_client_cert_verifier(verifier)
            .with_single_cert(vec![server.cert.der().clone()], key)
            .unwrap();
        config.alpn_protocols = vec![if h2 {
            b"h2".to_vec()
        } else {
            b"http/1.1".to_vec()
        }];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let connections = Arc::new(AtomicUsize::new(0));
        let certified = Arc::new(AtomicUsize::new(0));
        let counts = (Arc::clone(&connections), Arc::clone(&certified));
        tokio::spawn(async move {
            while let Ok((sock, _)) = listener.accept().await {
                counts.0.fetch_add(1, Ordering::SeqCst);
                let acceptor = acceptor.clone();
                let certified = Arc::clone(&counts.1);
                tokio::spawn(async move {
                    let tls = acceptor.accept(sock).await.unwrap();
                    if tls.get_ref().1.peer_certificates().is_some() {
                        certified.fetch_add(1, Ordering::SeqCst);
                    }
                    let ok = hyper::service::service_fn(|_: Request<Incoming>| async {
                        Ok::<_, std::convert::Infallible>(Response::new(Full::new(
                            Bytes::from_static(b"ok"),
                        )))
                    });
                    let io = TokioIo::new(tls);
                    if h2 {
                        let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                            .serve_connection(io, ok)
                            .await;
                    } else {
                        let _ = hyper::server::conn::http1::Builder::new()
                            .serve_connection(io, ok)
                            .await;
                    }
                });
            }
        });
        (port, connections, certified)
    }

    #[tokio::test]
    async fn a_connection_is_never_shared_across_client_certificates() {
        let mut params = rcgen::CertificateParams::new(Vec::new()).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let ca = params.self_signed(&ca_key).unwrap();
        let mut params = rcgen::CertificateParams::new(Vec::new()).unwrap();
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
        let key = rcgen::KeyPair::generate().unwrap();
        let leaf = params.signed_by(&key, &ca, &ca_key).unwrap();
        let identity =
            ClientIdentity::from_pem(leaf.pem().as_bytes(), key.serialize_pem().as_bytes())
                .unwrap();
        let with_certificate = Upstream::default()
            .with_client_identity(HostPattern::parse("localhost").unwrap(), Arc::new(identity));

        for h2 in [false, true] {
            let (port, connections, certified) = origin(h2, &ca).await;
            let policy = Arc::new(
                ScopePolicy::new(vec!["localhost".to_string()], vec![], true).for_operator(),
            );
            let resolver = PinnedResolver::from_system().unwrap();
            let mut routes = Vec::new();
            for upstream in [&with_certificate, &Upstream::default()] {
                routes.push(
                    crate::dial::route(
                        &policy,
                        &resolver,
                        None,
                        upstream,
                        "localhost",
                        port,
                        ActionRisk::Passive,
                    )
                    .await
                    .unwrap(),
                );
            }
            // The same settings for both, so that only the route tells them apart.
            let upstream = Arc::new(Upstream::default());
            let pool = Arc::new(Pool::default());
            for route in routes.iter().chain(&routes) {
                let target = Target {
                    route,
                    https: true,
                    policy: &policy,
                    upstream: &upstream,
                };
                let mut conn = pool.connect(&target).await.unwrap();
                let uri = format!("https://localhost:{port}/");
                let uri = if h2 { uri.as_str() } else { "/" };
                let request = Request::get(uri)
                    .body(crate::relay::full(Bytes::new()))
                    .unwrap();
                let Ok(response) = conn.send(request).await else {
                    panic!("no response");
                };
                response.into_body().collect().await.unwrap();
                pool.checkin(conn, &HeaderList::default(), &HeaderList::default())
                    .done();
            }
            assert_eq!(connections.load(Ordering::SeqCst), 2, "h2: {h2}");
            assert_eq!(certified.load(Ordering::SeqCst), 1, "h2: {h2}");
        }
    }
}

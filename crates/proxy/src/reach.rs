//! What a workspace says about reaching its targets, beside the upstream proxy: the address a name
//! is sent to, how long a target may take, and the TLS versions offered to it.

use std::fmt;
use std::net::IpAddr;
use std::ops::RangeInclusive;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker, ready};
use std::time::Duration;

use hyper::body::{Body, Frame, SizeHint};
use rustls::SupportedProtocolVersion;
use rustls::version::{TLS12, TLS13};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::{Instant, Sleep};

use crate::routing::HostPattern;

/// One host override as saved: `host` is sent to `address` instead of where its name resolves.
/// `Host`, SNI and the name the certificate is checked for stay `host`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct HostOverrideSetting {
    /// Letters, digits, `-` and `_`.
    pub id: String,
    pub enabled: bool,
    /// `example.com` or `*.example.com`, each with an optional `:port`.
    pub host: String,
    /// An IPv4 or IPv6 address, without a port.
    pub address: String,
}

/// Which part of a [`HostOverrideSetting`] cannot be used, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostOverrideError {
    Host(String),
    Address(String),
}

impl fmt::Display for HostOverrideError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (Self::Host(why) | Self::Address(why)) = self;
        f.write_str(why)
    }
}

impl HostOverrideSetting {
    /// The names this override is for.
    ///
    /// # Errors
    /// The host is not a name or `*.domain`.
    pub(crate) fn names(&self) -> Result<HostPattern, HostOverrideError> {
        let host = HostPattern::parse(&self.host).map_err(HostOverrideError::Host)?;
        if !host.is_for_names() {
            return Err(HostOverrideError::Host(format!(
                "'{}' must be a host name or '*.domain': an override is for names",
                self.host.trim()
            )));
        }
        Ok(host)
    }

    /// The names this override is for and the address they are sent to.
    ///
    /// # Errors
    /// As [`Self::names`], or the address is not an IP address.
    pub fn parse(&self) -> Result<(HostPattern, IpAddr), HostOverrideError> {
        let host = self.names()?;
        let address = self
            .address
            .trim()
            .trim_matches(['[', ']'])
            .parse::<IpAddr>()
            .map_err(|_| {
                HostOverrideError::Address(format!(
                    "'{}' must be an IPv4 or IPv6 address without a port",
                    self.address.trim()
                ))
            })?;
        Ok((host, address.to_canonical()))
    }
}

/// How long a target may take, in seconds. Without a value each sender keeps its own limit.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(default)]
pub struct TargetTimeouts {
    /// The connection, and again the TLS handshake on it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub connect: Option<u32>,
    /// From sending the request until the headers of the answer are in.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_byte: Option<u32>,
    /// Silence in the body of an answer, or both ways in a tunnel or WebSocket.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub idle: Option<u32>,
}

/// A wait the workspace's limit ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WaitedTooLong {
    what: &'static str,
    limit: Duration,
}

impl fmt::Display for WaitedTooLong {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} within {} s, the limit set for this workspace",
            self.what,
            self.limit.as_secs()
        )
    }
}

impl std::error::Error for WaitedTooLong {}

impl WaitedTooLong {
    /// The wait that ended a read with `err`, when a limit of the workspace did.
    pub(crate) fn behind(err: &std::io::Error) -> Option<Self> {
        err.get_ref()?.downcast_ref().copied()
    }
}

impl From<WaitedTooLong> for std::io::Error {
    fn from(late: WaitedTooLong) -> Self {
        Self::new(std::io::ErrorKind::TimedOut, late)
    }
}

fn seconds(limit: Option<u32>) -> Option<Duration> {
    limit.map(|s| Duration::from_secs(u64::from(s)))
}

async fn within<F: Future>(
    limit: Option<Duration>,
    what: &'static str,
    work: F,
) -> Result<F::Output, WaitedTooLong> {
    match limit {
        None => Ok(work.await),
        Some(limit) => tokio::time::timeout(limit, work)
            .await
            .map_err(|_| WaitedTooLong { what, limit }),
    }
}

impl TargetTimeouts {
    pub const CONNECT: RangeInclusive<u32> = 1..=120;
    pub const FIRST_BYTE: RangeInclusive<u32> = 1..=600;
    pub const IDLE: RangeInclusive<u32> = 1..=3600;

    pub(crate) fn check(&self) -> Result<(), String> {
        for (what, value, bounds) in [
            ("connection", self.connect, Self::CONNECT),
            ("first-byte", self.first_byte, Self::FIRST_BYTE),
            ("idle", self.idle, Self::IDLE),
        ] {
            if value.is_some_and(|v| !bounds.contains(&v)) {
                return Err(format!(
                    "the {what} limit must be {} to {} seconds",
                    bounds.start(),
                    bounds.end()
                ));
            }
        }
        Ok(())
    }

    pub(crate) fn connect(self) -> Option<Duration> {
        seconds(self.connect)
    }

    pub(crate) fn first_byte(self) -> Option<Duration> {
        seconds(self.first_byte)
    }

    pub(crate) fn idle(self) -> Option<Duration> {
        seconds(self.idle)
    }

    /// All the time a body may take where a sender gives it `otherwise`: never less than one
    /// silence the workspace allows.
    pub(crate) fn whole_body(self, otherwise: Duration) -> Duration {
        self.idle().unwrap_or_default().max(otherwise)
    }

    /// The time for all of a send whose sender has the built-in limit `built_in` for it: longer
    /// when the limits set here add up to more, so that they decide and not the sender.
    #[must_use]
    pub fn total(self, built_in: Duration) -> Duration {
        built_in.max(self.to_headers() + self.idle().unwrap_or_default())
    }

    /// [`Self::total`] for a send that ends with the headers of the answer.
    pub(crate) fn opening(self, built_in: Duration) -> Duration {
        built_in.max(self.to_headers())
    }

    /// The connection, its TLS handshake and the first answer, each as long as its limit.
    fn to_headers(self) -> Duration {
        self.connect().unwrap_or_default() * 2 + self.first_byte().unwrap_or_default()
    }

    /// Wait for the headers of an answer.
    ///
    /// # Errors
    /// The workspace's first-byte limit passed.
    pub async fn answer<F: Future>(self, work: F) -> Result<F::Output, WaitedTooLong> {
        within(self.first_byte(), "the server did not answer", work).await
    }

    /// Wait for the next part of an answer's body.
    ///
    /// # Errors
    /// The workspace's idle limit passed.
    pub async fn more<F: Future>(self, work: F) -> Result<F::Output, WaitedTooLong> {
        within(self.idle(), SILENT, work).await
    }
}

const SILENT: &str = "nothing more arrived";

/// The TLS versions offered to targets. The TLS library speaks no other.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TlsVersions {
    /// TLS 1.2 and 1.3.
    #[default]
    All,
    Tls12,
    Tls13,
}

impl TlsVersions {
    pub(crate) fn allows(self, version: &SupportedProtocolVersion) -> bool {
        self.offered().iter().any(|v| v.version == version.version)
    }

    pub(crate) const fn offered(self) -> &'static [&'static SupportedProtocolVersion] {
        static ALL: [&SupportedProtocolVersion; 2] = [&TLS13, &TLS12];
        static ONLY_12: [&SupportedProtocolVersion; 1] = [&TLS12];
        static ONLY_13: [&SupportedProtocolVersion; 1] = [&TLS13];
        match self {
            Self::All => &ALL,
            Self::Tls12 => &ONLY_12,
            Self::Tls13 => &ONLY_13,
        }
    }
}

/// Until when the parts of one answer are waited for: by `otherwise`, a sender's own limit for
/// all of it, where the workspace sets none.
#[derive(Debug, Clone, Copy)]
pub(crate) struct AnswerBy {
    timeouts: TargetTimeouts,
    sent: std::time::Instant,
    otherwise: Duration,
}

impl AnswerBy {
    /// For a request that has just been sent.
    pub(crate) fn new(timeouts: TargetTimeouts, otherwise: Duration) -> Self {
        Self {
            timeouts,
            sent: std::time::Instant::now(),
            otherwise,
        }
    }

    /// For the headers of the answer.
    pub(crate) fn head(&self) -> Until {
        let limit = self.timeouts.first_byte().unwrap_or(self.otherwise);
        Until::within(self.sent, limit)
    }

    /// For its body, once the headers are in.
    pub(crate) fn body(&self) -> Until {
        // A first-byte limit is for the headers alone, so the body has its own time.
        let from = match self.timeouts.first_byte {
            Some(_) => std::time::Instant::now(),
            None => self.sent,
        };
        Until {
            idle: self.timeouts.idle(),
            ..Until::within(from, self.timeouts.whole_body(self.otherwise))
        }
    }
}

/// When a read gives up: at a time, and once nothing has come for `idle`.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Until {
    at: std::time::Instant,
    idle: Option<Duration>,
}

impl Until {
    pub(crate) fn within(from: std::time::Instant, limit: Duration) -> Self {
        Self {
            at: from + limit,
            idle: None,
        }
    }

    /// How long the next read may wait.
    pub(crate) fn next_read(&self) -> Duration {
        let left = self.at.saturating_duration_since(std::time::Instant::now());
        self.idle.map_or(left, |idle| idle.min(left))
    }
}

/// Stops the silence of a [`TimedStream`] from counting while Penta itself holds what would
/// cross it.
#[derive(Debug, Clone, Default)]
pub(crate) struct Pauses(Arc<Mutex<Paused>>);

#[derive(Debug, Default)]
struct Paused {
    holding: usize,
    /// When the last one ended.
    until: Option<Instant>,
    /// Who waits on the stream meanwhile.
    waiting: Option<Waker>,
}

/// One pause, for as long as this lives.
#[derive(Debug)]
pub(crate) struct Pause(Pauses);

impl Pauses {
    fn lock(&self) -> MutexGuard<'_, Paused> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    #[must_use]
    pub(crate) fn pause(&self) -> Pause {
        self.lock().holding += 1;
        Pause(self.clone())
    }
}

impl Drop for Pause {
    fn drop(&mut self) {
        let mut paused = self.0.lock();
        paused.holding -= 1;
        if paused.holding == 0 {
            paused.until = Some(Instant::now());
            if let Some(waiting) = paused.waiting.take() {
                waiting.wake();
            }
        }
    }
}

/// When the silence on a stream or body has lasted too long. It runs only while something is
/// waited for, so a reader that is slow itself is not counted as silence.
#[derive(Debug)]
struct Silence {
    limit: Duration,
    sleep: Pin<Box<Sleep>>,
    /// Since when nothing has come, while something is waited for.
    since: Option<Instant>,
    /// It lasted for the limit.
    ended: bool,
    pauses: Pauses,
}

impl Silence {
    fn new(limit: Duration) -> Self {
        Self {
            limit,
            sleep: Box::pin(tokio::time::sleep(limit)),
            since: None,
            ended: false,
            pauses: Pauses::default(),
        }
    }

    /// What was waited for is there.
    fn over(&mut self) {
        self.since = None;
    }

    /// Something went the other way while this one waits.
    fn broken(&mut self) {
        if let Some(since) = &mut self.since {
            *since = Instant::now();
        }
    }

    /// Nothing is there yet: ready once that has been so for the limit.
    fn poll(&mut self, cx: &mut Context<'_>) -> Poll<std::io::Error> {
        let mut since = match self.since {
            Some(since) => since,
            None => {
                let now = Instant::now();
                self.since = Some(now);
                self.sleep.as_mut().reset(now + self.limit);
                now
            }
        };
        {
            let mut paused = self.pauses.lock();
            if paused.holding > 0 {
                paused.waiting = Some(cx.waker().clone());
                return Poll::Pending;
            }
            if let Some(until) = paused.until.take() {
                since = since.max(until);
                self.since = Some(since);
            }
        }
        let due = since + self.limit;
        loop {
            ready!(self.sleep.as_mut().poll(cx));
            if self.sleep.deadline() >= due {
                break;
            }
            self.sleep.as_mut().reset(due);
        }
        self.ended = true;
        Poll::Ready(
            WaitedTooLong {
                what: SILENT,
                limit: self.limit,
            }
            .into(),
        )
    }
}

/// A body that fails once nothing of it has arrived for the idle limit.
pub(crate) struct TimedBody<B> {
    body: B,
    /// Boxed: a body is part of every response the proxy hands around.
    silence: Option<Box<Silence>>,
}

impl<B> TimedBody<B> {
    pub(crate) fn new(body: B, timeouts: TargetTimeouts) -> Self {
        Self {
            body,
            silence: timeouts.idle().map(Silence::new).map(Box::new),
        }
    }

    /// Whether the idle limit ended it.
    pub(crate) fn fell_silent(&self) -> bool {
        self.silence.as_ref().is_some_and(|silence| silence.ended)
    }
}

impl<B> Body for TimedBody<B>
where
    B: Body + Unpin,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    type Data = B::Data;
    type Error = std::io::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<B::Data>, std::io::Error>>> {
        let this = self.get_mut();
        match Pin::new(&mut this.body).poll_frame(cx) {
            Poll::Ready(frame) => {
                if let Some(silence) = &mut this.silence {
                    silence.over();
                }
                Poll::Ready(frame.map(|f| f.map_err(std::io::Error::other)))
            }
            Poll::Pending => match &mut this.silence {
                Some(silence) => silence.poll(cx).map(|late| Some(Err(late))),
                None => Poll::Pending,
            },
        }
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }
}

/// A stream that fails once nothing has crossed it, either way, for the idle limit.
#[derive(Debug)]
pub(crate) struct TimedStream<S> {
    io: S,
    silence: Option<Silence>,
}

impl<S> TimedStream<S> {
    pub(crate) fn new(io: S, timeouts: TargetTimeouts) -> Self {
        Self {
            io,
            silence: timeouts.idle().map(Silence::new),
        }
    }

    /// What pauses its limit.
    pub(crate) fn pauses(&self) -> Pauses {
        self.silence
            .as_ref()
            .map(|silence| silence.pauses.clone())
            .unwrap_or_default()
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for TimedStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        match Pin::new(&mut this.io).poll_read(cx, buf) {
            Poll::Ready(read) => {
                if let Some(silence) = &mut this.silence {
                    silence.over();
                }
                Poll::Ready(read)
            }
            Poll::Pending => match &mut this.silence {
                Some(silence) => silence.poll(cx).map(Err),
                None => Poll::Pending,
            },
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for TimedStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        let written = ready!(Pin::new(&mut this.io).poll_write(cx, buf));
        if let Some(silence) = &mut this.silence {
            silence.broken();
        }
        Poll::Ready(written)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const TWO: TargetTimeouts = TargetTimeouts {
        connect: None,
        first_byte: None,
        idle: Some(2),
    };

    #[tokio::test(start_paused = true)]
    async fn traffic_either_way_keeps_a_stream_open_and_silence_ends_it() -> std::io::Result<()> {
        let (near, mut far) = tokio::io::duplex(64);
        let (mut reader, mut writer) = tokio::io::split(TimedStream::new(near, TWO));
        let reading = tokio::spawn(async move {
            let started = Instant::now();
            let mut buf = [0; 8];
            let ended = reader.read(&mut buf).await.map_err(|e| e.kind());
            (ended, started.elapsed())
        });
        // Only this side speaks, past the limit in all but never silent for it.
        for _ in 0..4 {
            tokio::time::sleep(Duration::from_millis(1500)).await;
            writer.write_all(b"up").await?;
            far.read_exact(&mut [0; 2]).await?;
        }
        let (ended, after) = reading.await?;
        assert_eq!(ended, Err(std::io::ErrorKind::TimedOut));
        // Two seconds after the last of it, which went at the sixth.
        assert_eq!(after.as_secs(), 8);
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn silence_does_not_count_while_penta_holds_a_message() {
        let (near, _far) = tokio::io::duplex(64);
        let mut stream = TimedStream::new(near, TWO);
        let pauses = stream.pauses();
        let started = Instant::now();
        let reading = async {
            let mut buf = [0; 8];
            let ended = stream.read(&mut buf).await;
            (ended.map_err(|e| e.kind()), started.elapsed().as_secs())
        };
        let holding = async {
            tokio::time::sleep(Duration::from_secs(1)).await;
            let pause = pauses.pause();
            tokio::time::sleep(Duration::from_secs(9)).await;
            drop(pause);
        };
        let (read, ()) = tokio::join!(reading, holding);
        // Two seconds after the message was let go, at the tenth.
        assert_eq!(read, (Err(std::io::ErrorKind::TimedOut), 12));
    }

    #[test]
    fn a_built_in_total_grows_to_the_limits_set_and_no_further() {
        let ten = Duration::from_secs(10);
        assert_eq!(TargetTimeouts::default().total(ten), ten);
        assert_eq!(TWO.total(ten), ten);
        let long = TargetTimeouts {
            connect: Some(20),
            first_byte: Some(60),
            idle: None,
        };
        assert_eq!(long.total(ten), Duration::from_secs(100));
    }

    #[test]
    fn an_override_is_for_names_and_goes_to_one_address() {
        let parse = |host: &str, address: &str| {
            HostOverrideSetting {
                host: host.to_string(),
                address: address.to_string(),
                ..HostOverrideSetting::default()
            }
            .parse()
        };
        for host in ["*", "127.0.0.1", "[::1]", "127.1", "", "a b", "*.*.x"] {
            assert!(
                matches!(parse(host, "192.0.2.1"), Err(HostOverrideError::Host(_))),
                "{host}"
            );
        }
        for address in ["", "other.test", "192.0.2.1:80", "127.1"] {
            assert!(
                matches!(parse("a.test", address), Err(HostOverrideError::Address(_))),
                "{address}"
            );
        }
        // An IPv4 address in its IPv6 spelling is judged as what it is.
        assert_eq!(
            parse("*.a.test:8443", "::ffff:127.0.0.1").map(|(_, ip)| ip),
            Ok(IpAddr::from([127, 0, 0, 1]))
        );
    }
}

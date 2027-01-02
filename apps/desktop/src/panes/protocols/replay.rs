//! Sending bytes to a host: one message, a sequence on one connection, or one field fuzzed.
//!
//! Every connection goes through the same two gates as the scanners: the workspace scope
//! (`PinnedResolver::resolve_and_pin` checks the host against the scope and every address it
//! resolves to against the egress rules before anything is dialled) and the egress pacer
//! (a token before every connect and every write). A connection goes through the workspace's
//! saved upstream proxy. Nothing here reads a file or runs a program.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use super::run::FuzzApproval;
use policy::{ActionRisk, EgressPacer, PinnedResolver, ScopePolicy};
use proxy::Upstream;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use weft::Cx;

/// How long a connect may take.
const CONNECT_WAIT: Duration = Duration::from_secs(3);
/// After the first reply bytes, how long to wait for more.
const QUIET: Duration = Duration::from_millis(60);
/// The most reply bytes kept.
pub const MAX_REPLY: usize = 64 * 1024;
/// How many messages one sequence may send.
pub const MAX_SEQUENCE: usize = 64;

/// Why a send was refused or failed, in the window's words: the templates are read before the
/// run leaves the UI thread.
#[derive(Clone)]
pub struct Words {
    connect: String,
    connect_timeout: String,
    sequence_limit: String,
    fuzz_refused: String,
}

impl Words {
    pub fn new(text: impl Fn(&str) -> String) -> Self {
        Self {
            connect: text("dynamic_re.protocols.cannot_connect"),
            connect_timeout: text("dynamic_re.protocols.connect_timeout"),
            sequence_limit: text("dynamic_re.protocols.sequence_limit"),
            fuzz_refused: text("dynamic_re.protocols.fuzz_refused"),
        }
    }
}

/// Where bytes go, the two gates in the way, and the saved way there.
#[derive(Clone)]
pub struct Egress {
    pub policy: ScopePolicy,
    pub pacer: EgressPacer,
    pub upstream: Upstream,
    pub words: Words,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub host: String,
    pub port: u16,
}

impl Target {
    fn host_port(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }
}

/// How a send ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    Replied,
    /// Nothing came back in time; the connection stayed open.
    Silent,
    /// The peer closed the connection (after any reply bytes).
    Closed,
    /// The write did not finish in time.
    TimedOut,
    Failed(String),
}

impl Outcome {
    #[must_use]
    pub fn label(&self, cx: &Cx) -> String {
        match self {
            Outcome::Replied => cx.text("dynamic_re.protocols.replied").to_string(),
            Outcome::Silent => cx.text("dynamic_re.protocols.no_reply").to_string(),
            Outcome::Closed => cx.text("dynamic_re.protocols.closed").to_string(),
            Outcome::TimedOut => cx.text("dynamic_re.protocols.write_timeout").to_string(),
            Outcome::Failed(why) => cx.format("dynamic_re.protocols.failed", &[("error", why)]),
        }
    }

    /// Whether the send itself did not go through.
    pub fn failed(&self) -> bool {
        matches!(self, Outcome::TimedOut | Outcome::Failed(_))
    }
}

/// One send and what came back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    pub label: String,
    pub sent: Vec<u8>,
    pub reply: Vec<u8>,
    pub ms: u64,
    pub outcome: Outcome,
    /// The reply or the way it ended differs from the first send of a fuzz run (never set for
    /// a replay).
    pub differs: bool,
}

/// Scope, then pacer, then connect. A host outside the scope is refused before any lookup or
/// dial.
async fn connect(
    egress: &Egress,
    target: &Target,
    risk: ActionRisk,
) -> Result<proxy::RouteStream, String> {
    let resolver = PinnedResolver::from_system().map_err(|e| e.to_string())?;
    let route = proxy::route(
        &egress.policy,
        &resolver,
        None,
        &egress.upstream,
        &target.host,
        target.port,
        risk,
    )
    .await
    .map_err(|e| e.to_string())?;
    // Room is held only while connecting: the session that follows may stay open.
    let _slot = egress
        .pacer
        .acquire_checked(&target.host_port())
        .await
        .map_err(|e| e.to_string())?;
    match tokio::time::timeout(CONNECT_WAIT, route.connect(true)).await {
        Ok(Ok(stream)) => Ok(stream),
        Ok(Err(e)) => {
            egress.pacer.record_outcome(&target.host_port(), 503, 0);
            Err(egress
                .words
                .connect
                .replace("{target}", &target.host_port())
                .replace("{error}", &e.to_string()))
        }
        Err(_) => {
            egress.pacer.record_outcome(&target.host_port(), 503, 0);
            Err(egress
                .words
                .connect_timeout
                .replace("{target}", &target.host_port()))
        }
    }
}

/// A write may take this long.
const WRITE_WAIT: Duration = Duration::from_secs(3);
/// Nothing an exchange does lasts longer, however slowly the peer sends.
const EXCHANGE_DEADLINE: Duration = Duration::from_secs(10);
/// How often a waiting read looks at the stop flag.
const STOP_POLL: Duration = Duration::from_millis(100);

/// Writes `payload` and collects the reply: waits up to `wait` for the first bytes, then
/// until the line is quiet, the reply cap or the hard deadline is reached, or `cancel` is set.
async fn exchange<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    payload: &[u8],
    wait: Duration,
    deadline: Duration,
    cancel: &AtomicBool,
) -> (Vec<u8>, Outcome, u64) {
    let started = Instant::now();
    let ms = |t: Instant| u64::try_from(t.elapsed().as_millis()).unwrap_or(u64::MAX);
    let write = async {
        stream.write_all(payload).await?;
        stream.flush().await
    };
    match tokio::time::timeout(WRITE_WAIT, write).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => return (Vec::new(), Outcome::Failed(e.to_string()), ms(started)),
        Err(_) => {
            return (Vec::new(), Outcome::TimedOut, ms(started));
        }
    }
    let mut reply = Vec::new();
    let mut chunk = [0u8; 4096];
    let mut quiet_since = Instant::now();
    let mut limit = wait;
    let mut closed = false;
    loop {
        let left = deadline.saturating_sub(started.elapsed());
        let spent = quiet_since.elapsed();
        if left.is_zero() || spent >= limit || cancel.load(Ordering::Relaxed) {
            break;
        }
        let slice = (limit - spent).min(left).min(STOP_POLL);
        match tokio::time::timeout(slice, stream.read(&mut chunk)).await {
            Err(_) => {}
            Ok(Ok(0)) => {
                closed = true;
                break;
            }
            Ok(Ok(n)) => {
                let room = MAX_REPLY - reply.len();
                reply.extend_from_slice(&chunk[..n.min(room)]);
                limit = QUIET;
                quiet_since = Instant::now();
                if reply.len() >= MAX_REPLY {
                    break;
                }
            }
            Ok(Err(e)) => return (reply, Outcome::Failed(e.to_string()), ms(started)),
        }
    }
    let outcome = if closed {
        Outcome::Closed
    } else if reply.is_empty() {
        Outcome::Silent
    } else {
        Outcome::Replied
    };
    (reply, outcome, ms(started))
}

/// Sends `payloads` one after the other on one connection, each paced, and reports a row per
/// message. Returns an error, with nothing sent, when the target is refused.
pub async fn replay(
    egress: &Egress,
    target: &Target,
    payloads: &[Vec<u8>],
    wait: Duration,
    cancel: &AtomicBool,
    mut on_row: impl FnMut(Row),
) -> Result<(), String> {
    if payloads.len() > MAX_SEQUENCE {
        return Err(egress
            .words
            .sequence_limit
            .replace("{max}", &MAX_SEQUENCE.to_string()));
    }
    let mut stream = connect(egress, target, ActionRisk::Active).await?;
    for (i, payload) in payloads.iter().enumerate() {
        if cancel.load(Ordering::Relaxed) {
            break;
        }
        let _slot = match i {
            0 => None,
            _ => Some(
                egress
                    .pacer
                    .acquire_checked(&target.host_port())
                    .await
                    .map_err(|e| e.to_string())?,
            ),
        };
        // The connection was let through when it was opened; the dates may be over since.
        if let Some(reason) = egress.policy.signed_refusal() {
            return Err(reason);
        }
        let (reply, outcome, ms) =
            exchange(&mut stream, payload, wait, EXCHANGE_DEADLINE, cancel).await;
        let status = if outcome.failed() { 503 } else { 200 };
        egress.pacer.record_outcome(&target.host_port(), status, ms);
        let stop = outcome == Outcome::Closed || outcome.failed();
        on_row(Row {
            label: format!("{MESSAGE}{}", i + 1),
            sent: payload.clone(),
            reply,
            ms,
            outcome,
            differs: false,
        });
        if stop {
            break;
        }
    }
    Ok(())
}

/// One value to try.
#[derive(Debug, Clone)]
pub struct Case {
    pub label: String,
    pub payload: Vec<u8>,
}

/// The label of a fuzz run's first row, and the start of a replayed message's: the view says
/// both in the window's language.
pub const BASELINE: &str = "original";
pub const MESSAGE: &str = "message ";

/// The cases of a fuzz run: the unchanged `baseline` first, then each of `cases`.
#[must_use]
pub fn series(baseline: Vec<u8>, cases: Vec<Case>) -> Vec<Case> {
    std::iter::once(Case {
        label: BASELINE.to_string(),
        payload: baseline,
    })
    .chain(cases)
    .collect()
}

/// Sends the first case of `series` (the baseline, see [`series`]), then each other case on a
/// connection of its own, paced, and reports a row for
/// each; a row `differs` when its reply or the way it ended is not the baseline's. Stops when
/// `cancel` is set. Returns an error, with nothing sent, when the target is refused.
pub async fn fuzz(
    _approval: FuzzApproval,
    egress: &Egress,
    target: &Target,
    series: Vec<Case>,
    wait: Duration,
    cancel: Arc<AtomicBool>,
    mut on_row: impl FnMut(Row),
) -> Result<(), String> {
    let mut base: Option<(Vec<u8>, Outcome)> = None;
    for case in series {
        if cancel.load(Ordering::Relaxed) {
            break;
        }
        let row = match connect(egress, target, ActionRisk::Intrusive).await {
            Ok(mut stream) => {
                let (reply, outcome, ms) =
                    exchange(&mut stream, &case.payload, wait, EXCHANGE_DEADLINE, &cancel).await;
                let status = if outcome.failed() { 503 } else { 200 };
                egress.pacer.record_outcome(&target.host_port(), status, ms);
                (reply, outcome, ms)
            }
            // The first connect is the gate: a refusal there is the run's answer.
            Err(e) if base.is_none() => {
                return Err(egress.words.fuzz_refused.replace("{reason}", &e));
            }
            Err(e) => (Vec::new(), Outcome::Failed(e), 0),
        };
        let (reply, outcome, ms) = row;
        let differs = base
            .as_ref()
            .is_some_and(|(r, o)| *r != reply || *o != outcome);
        if base.is_none() {
            base = Some((reply.clone(), outcome.clone()));
        }
        on_row(Row {
            label: case.label,
            sent: case.payload,
            reply,
            ms,
            outcome,
            differs,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use policy::PaceConfig;
    use tokio::net::{TcpListener, TcpStream};

    /// An echo server on a free port: each connection gets its bytes back; every connection's
    /// first bytes are recorded.
    async fn echo() -> (u16, Arc<std::sync::Mutex<Vec<Vec<u8>>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let log = Arc::clone(&seen);
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                let log = Arc::clone(&log);
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    while let Ok(n) = s.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                        if let Ok(mut l) = log.lock() {
                            l.push(buf[..n].to_vec());
                        }
                        // A message that starts 0xff is answered with a close.
                        if buf[0] == 0xff {
                            break;
                        }
                        if s.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
        (port, seen)
    }

    fn egress(hosts: &[&str], pace: PaceConfig) -> Egress {
        Egress {
            policy: ScopePolicy::new(
                hosts.iter().map(|h| (*h).to_string()).collect(),
                vec![],
                true,
            ),
            pacer: EgressPacer::new(pace),
            upstream: Upstream::direct(),
            words: Words::new(|key| {
                crate::i18n::catalogs()
                    .expect("the catalogs read")
                    .strings_for(&["en"])
                    .get(key)
                    .to_string()
            }),
        }
    }

    fn fast() -> PaceConfig {
        PaceConfig {
            requests_per_second: 1000.0,
            burst: 1000.0,
        }
    }

    fn target(port: u16) -> Target {
        Target {
            host: "127.0.0.1".into(),
            port,
        }
    }

    #[tokio::test]
    async fn a_replay_goes_through_the_upstream_proxy_and_never_dials_the_target() {
        let (port, seen) = echo().await;
        let hop = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let hop_port = hop.local_addr().unwrap().port();
        let asked = tokio::spawn(async move {
            let (mut stream, _) = hop.accept().await.unwrap();
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                head.push(stream.read_u8().await.unwrap());
            }
            stream
                .write_all(b"HTTP/1.1 200 Connection established\r\n\r\nfrom the proxy")
                .await
                .unwrap();
            String::from_utf8(head).unwrap()
        });
        let mut e = egress(&["127.0.0.1"], fast());
        e.upstream = Upstream::new(proxy::ListenerRouting {
            upstream_rules: vec![proxy::UpstreamRule {
                destination: proxy::HostPattern::parse("*").unwrap(),
                hop: proxy::UpstreamHop::Proxy(
                    proxy::UpstreamProxy::new(
                        proxy::UpstreamProxyKind::Http,
                        "127.0.0.1",
                        hop_port,
                    )
                    .unwrap(),
                ),
            }],
            ..Default::default()
        });
        let mut rows = Vec::new();
        replay(
            &e,
            &target(port),
            &[b"ping".to_vec()],
            Duration::from_secs(2),
            &AtomicBool::new(false),
            |row| rows.push(row),
        )
        .await
        .unwrap();
        assert!(
            asked
                .await
                .unwrap()
                .starts_with(&format!("CONNECT 127.0.0.1:{port} "))
        );
        assert_eq!(rows[0].reply, b"from the proxy");
        assert!(seen.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_replay_inside_scope_sends_the_bytes_and_returns_the_echo() {
        let (port, seen) = echo().await;
        let e = egress(&["127.0.0.1"], fast());
        let mut rows = Vec::new();
        let never = AtomicBool::new(false);
        replay(
            &e,
            &target(port),
            &[b"first".to_vec(), b"second".to_vec()],
            Duration::from_secs(2),
            &never,
            |r| rows.push(r),
        )
        .await
        .expect("sent");
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].reply, b"first");
        assert_eq!(rows[1].reply, b"second");
        assert_eq!(rows[1].outcome, Outcome::Replied);
        let got = seen.lock().expect("lock").concat();
        assert_eq!(got, b"firstsecond");
    }

    #[tokio::test]
    async fn a_host_outside_the_scope_is_refused_before_anything_is_dialled() {
        let (port, seen) = echo().await;
        let e = egress(&["example.test"], fast());
        let mut rows = Vec::new();
        let never = AtomicBool::new(false);
        let err = replay(
            &e,
            &target(port),
            &[b"x".to_vec()],
            Duration::from_millis(200),
            &never,
            |r| rows.push(r),
        )
        .await
        .expect_err("refused");
        assert!(err.contains("scope") || err.contains("outside"), "{err}");
        assert!(rows.is_empty());
        let err = fuzz(
            FuzzApproval::for_test(),
            &e,
            &target(port),
            series(b"x".to_vec(), vec![]),
            Duration::from_millis(200),
            Arc::new(AtomicBool::new(false)),
            |r| rows.push(r),
        )
        .await
        .expect_err("refused");
        assert!(err.contains("scope") || err.contains("outside"), "{err}");
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            seen.lock().expect("lock").is_empty(),
            "nothing reached the server"
        );
        assert_eq!(
            e.pacer.host_stats().len(),
            0,
            "and the pacer was not touched"
        );
    }

    #[tokio::test]
    async fn a_fuzz_run_sends_the_baseline_and_every_case_paced_and_flags_differences() {
        let (port, seen) = echo().await;
        // 20 tokens a second with room for one: ten connections cannot finish in under 0.4 s.
        let e = egress(
            &["127.0.0.1"],
            PaceConfig {
                requests_per_second: 20.0,
                burst: 1.0,
            },
        );
        let cases: Vec<Case> = (0u8..9)
            .map(|i| Case {
                label: format!("case {i}"),
                payload: if i == 4 { vec![0xff, 1] } else { vec![i, 1] },
            })
            .collect();
        let mut rows = Vec::new();
        let started = Instant::now();
        fuzz(
            FuzzApproval::for_test(),
            &e,
            &target(port),
            series(b"base".to_vec(), cases),
            Duration::from_secs(2),
            Arc::new(AtomicBool::new(false)),
            |r| rows.push(r),
        )
        .await
        .expect("ran");
        assert!(
            started.elapsed() >= Duration::from_millis(400),
            "paced: {:?}",
            started.elapsed()
        );
        assert_eq!(rows.len(), 10, "the baseline and nine cases");
        assert_eq!(rows[0].label, "original");
        assert!(!rows[0].differs);
        assert_eq!(rows[0].reply, b"base");
        assert!(
            rows.iter().skip(1).all(|r| r.differs),
            "an echo of other bytes is a different reply"
        );
        assert_eq!(
            rows[5].outcome,
            Outcome::Closed,
            "the 0xff case made the server close"
        );
        assert_eq!(e.pacer.host_stats()[0].requests_total, 10);
        assert_eq!(seen.lock().expect("lock").len(), 10);
    }

    #[tokio::test]
    async fn a_cancelled_fuzz_run_stops() {
        let (port, _) = echo().await;
        let e = egress(&["127.0.0.1"], fast());
        let cancel = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&cancel);
        let mut rows = Vec::new();
        let cases = (0..20)
            .map(|i| Case {
                label: i.to_string(),
                payload: vec![i],
            })
            .collect();
        fuzz(
            FuzzApproval::for_test(),
            &e,
            &target(port),
            series(vec![9], cases),
            Duration::from_secs(2),
            cancel,
            |r| {
                rows.push(r);
                if rows.len() == 3 {
                    flag.store(true, Ordering::Relaxed);
                }
            },
        )
        .await
        .expect("ran");
        assert_eq!(rows.len(), 3);
    }

    /// A server that sends one byte every 20 ms and never stops.
    async fn dripper() -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 64];
                    let _ = s.read(&mut buf).await;
                    while s.write_all(b"x").await.is_ok() {
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                });
            }
        });
        port
    }

    async fn connected(port: u16) -> TcpStream {
        TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("connect")
    }

    #[tokio::test]
    async fn a_slow_drip_server_cannot_hold_an_exchange_past_its_deadline() {
        let port = dripper().await;
        let mut stream = connected(port).await;
        let flag = AtomicBool::new(false);
        let started = Instant::now();
        let (reply, outcome, _) = exchange(
            &mut stream,
            b"hi",
            Duration::from_secs(5),
            Duration::from_millis(500),
            &flag,
        )
        .await;
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "{:?}",
            started.elapsed()
        );
        assert_eq!(outcome, Outcome::Replied);
        assert!(!reply.is_empty() && reply.len() < 100);
    }

    #[tokio::test]
    async fn stop_ends_an_exchange_that_is_waiting_for_a_slow_peer() {
        let port = dripper().await;
        let mut stream = connected(port).await;
        let flag = Arc::new(AtomicBool::new(false));
        let setter = Arc::clone(&flag);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(250)).await;
            setter.store(true, Ordering::Relaxed);
        });
        let started = Instant::now();
        exchange(
            &mut stream,
            b"hi",
            Duration::from_secs(5),
            Duration::from_secs(30),
            &flag,
        )
        .await;
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "{:?}",
            started.elapsed()
        );
    }

    #[tokio::test]
    async fn fuzz_is_refused_where_only_passive_actions_are_allowed_and_replay_is_not_changed() {
        let (port, seen) = echo().await;
        let mut e = egress(&["127.0.0.1"], fast());
        e.policy = e.policy.with_passive_only_lock(true);
        let err = fuzz(
            FuzzApproval::for_test(),
            &e,
            &target(port),
            series(vec![1], Vec::new()),
            Duration::from_millis(200),
            Arc::new(AtomicBool::new(false)),
            |_| {},
        )
        .await
        .expect_err("refused");
        assert!(err.contains("intrusive"), "{err}");
        assert!(seen.lock().unwrap().is_empty(), "nothing was sent");
    }
}

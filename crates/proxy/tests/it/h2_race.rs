//! The one-packet race over HTTP/2: a TLS server of the test's own reads the raw frames, so
//! what arrived in which read, and what had arrived before the release, is seen rather than
//! assumed.

#![allow(clippy::unwrap_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use crate::alone::alone;
use bytes::Bytes;
use domain::{BlobStore, HeaderList, WorkspaceStore};
use http_body_util::{BodyExt, Full};
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::{TokioExecutor, TokioIo};
use policy::ScopePolicy;
use policy::stop::{self, WorkKind};
use proxy::egress::{
    HookHttpRequest, HookHttpResponse, ProxyPipelineControls, RequestResponseHook,
};
use proxy::group_send::{GroupRequest, GroupSendMode, send_group};
use proxy::race::{LastByteRaceReport, RaceRelease, run_last_byte_race};
use proxy::replay::{HttpVersion, RedirectMode, ReplayError, ReplayOptions, ReplayRequest};
use proxy::{ListenerSettings, SecretChanges, TargetTimeouts, WorkspaceCa};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;

type TestResult = Result<(), Box<dyn Error>>;

const DATA: u8 = 0;
const HEADERS: u8 = 1;
const RST_STREAM: u8 = 3;
const SETTINGS: u8 = 4;
const PING: u8 = 6;
const GOAWAY: u8 = 7;
const WINDOW_UPDATE: u8 = 8;
const END_STREAM: u8 = 0x1;
const ACK: u8 = 0x1;
const END_HEADERS: u8 = 0x4;

#[derive(Clone, Copy, Default)]
struct Behaviour {
    max_streams: Option<u32>,
    window: Option<u32>,
    /// Give the window back as body arrives.
    consume: bool,
    /// Reset this stream as soon as its headers are in.
    reset: Option<u32>,
    /// Reset every stream as soon as its headers are in.
    reset_all: bool,
    /// Answer the first stream only, then `GOAWAY`.
    goaway: bool,
    /// Answer a stream as soon as its headers are in.
    early: bool,
    /// Take every window away as the client warms the connection before the release.
    shrink: bool,
    /// Leave that ping unanswered.
    stall_ping: bool,
    /// Never answer a request.
    silent: bool,
    /// Start every answer and never end it.
    unfinished: bool,
    /// Start every answer, then reset its stream.
    breaks_off: bool,
}

#[derive(Default)]
struct Seen {
    connections: usize,
    /// Streams whose headers arrived.
    headers: BTreeSet<u32>,
    body: BTreeMap<u32, usize>,
    /// Per stream that ended: the plaintext read and the TCP reads made so far.
    ends: BTreeMap<u32, (usize, usize)>,
    /// Pings, by the plaintext read each came in.
    pings: Vec<usize>,
}

type Log = Arc<Mutex<Seen>>;

fn seen<T>(log: &Log, read: impl FnOnce(&mut Seen) -> T) -> T {
    read(
        &mut log
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
    )
}

/// Counts the reads that got bytes off the socket.
struct Counted {
    io: TcpStream,
    reads: Arc<AtomicUsize>,
}

impl AsyncRead for Counted {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let polled = Pin::new(&mut self.io).poll_read(cx, buf);
        if buf.filled().len() > before {
            self.reads.fetch_add(1, Ordering::SeqCst);
        }
        polled
    }
}

impl AsyncWrite for Counted {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

fn frame(out: &mut Vec<u8>, kind: u8, flags: u8, stream: u32, payload: &[u8]) {
    out.extend_from_slice(&u32::try_from(payload.len()).unwrap().to_be_bytes()[1..]);
    out.extend_from_slice(&[kind, flags]);
    out.extend_from_slice(&stream.to_be_bytes());
    out.extend_from_slice(payload);
}

/// `:status 200` from HPACK's static table, then `ok`.
fn answer(out: &mut Vec<u8>, stream: u32) {
    frame(out, HEADERS, END_HEADERS, stream, &[0x88]);
    frame(out, DATA, END_STREAM, stream, b"ok");
}

async fn serve(io: TcpStream, tls: TlsAcceptor, how: Behaviour, log: Log) -> io::Result<()> {
    let reads = Arc::new(AtomicUsize::new(0));
    let mut io = tls
        .accept(Counted {
            io,
            reads: Arc::clone(&reads),
        })
        .await?;
    if io.get_ref().1.alpn_protocol() != Some(b"h2") {
        return Ok(());
    }
    let mut out = Vec::new();
    let mut settings = Vec::new();
    for (id, value) in [(3_u16, how.max_streams), (4, how.window)] {
        if let Some(value) = value {
            settings.extend_from_slice(&id.to_be_bytes());
            settings.extend_from_slice(&value.to_be_bytes());
        }
    }
    frame(&mut out, SETTINGS, 0, 0, &settings);
    io.write_all(&out).await?;
    let mut preface = [0; 24];
    io.read_exact(&mut preface).await?;
    let mut buf = Vec::new();
    let mut chunk = vec![0; 64 * 1024];
    let mut answered = BTreeSet::new();
    for read in 0.. {
        let n = io.read(&mut chunk).await?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&chunk[..n]);
        let mut out = Vec::new();
        let mut ended = Vec::new();
        while buf.len() >= 9 {
            let len = usize::from(buf[0]) << 16 | usize::from(buf[1]) << 8 | usize::from(buf[2]);
            if buf.len() < 9 + len {
                break;
            }
            let (kind, flags) = (buf[3], buf[4]);
            let id = u32::from_be_bytes([buf[5], buf[6], buf[7], buf[8]]) & 0x7fff_ffff;
            let payload: Vec<u8> = buf.drain(..9 + len).skip(9).collect();
            match kind {
                SETTINGS if flags & ACK == 0 => frame(&mut out, SETTINGS, ACK, 0, &[]),
                PING if flags & ACK == 0 => {
                    // The first ping is for the settings, the second warms the connection.
                    let warming = seen(&log, |s| {
                        s.pings.push(read);
                        s.pings.len() == 2
                    });
                    if warming && how.shrink {
                        let mut none = 4_u16.to_be_bytes().to_vec();
                        none.extend_from_slice(&0_u32.to_be_bytes());
                        frame(&mut out, SETTINGS, 0, 0, &none);
                    }
                    if !(warming && how.stall_ping) {
                        frame(&mut out, PING, ACK, 0, &payload);
                    }
                }
                HEADERS => {
                    seen(&log, |s| s.headers.insert(id));
                    if how.reset == Some(id) || how.reset_all {
                        // REFUSED_STREAM.
                        frame(&mut out, RST_STREAM, 0, id, &7_u32.to_be_bytes());
                    } else if how.early {
                        answered.insert(id);
                        answer(&mut out, id);
                    }
                }
                DATA => {
                    seen(&log, |s| *s.body.entry(id).or_default() += len);
                    if how.consume && len > 0 {
                        let by = u32::try_from(len).unwrap().to_be_bytes();
                        frame(&mut out, WINDOW_UPDATE, 0, 0, &by);
                        frame(&mut out, WINDOW_UPDATE, 0, id, &by);
                    }
                }
                _ => {}
            }
            if matches!(kind, HEADERS | DATA) && flags & END_STREAM != 0 {
                let tcp = reads.load(Ordering::SeqCst);
                seen(&log, |s| s.ends.insert(id, (read, tcp)));
                ended.push(id);
            }
        }
        for id in ended {
            if how.silent
                || how.reset == Some(id)
                || answered.contains(&id)
                || (how.goaway && !answered.is_empty())
            {
                continue;
            }
            answered.insert(id);
            if how.unfinished || how.breaks_off {
                frame(&mut out, HEADERS, END_HEADERS, id, &[0x88]);
                frame(&mut out, DATA, 0, id, b"ok");
                if how.breaks_off {
                    // INTERNAL_ERROR.
                    frame(&mut out, RST_STREAM, 0, id, &2_u32.to_be_bytes());
                }
                continue;
            }
            answer(&mut out, id);
            if how.goaway {
                let mut last = id.to_be_bytes().to_vec();
                last.extend_from_slice(&0_u32.to_be_bytes());
                frame(&mut out, GOAWAY, 0, 0, &last);
            }
        }
        io.write_all(&out).await?;
    }
    Ok(())
}

fn acceptor(alpn: &[&[u8]]) -> Result<TlsAcceptor, Box<dyn Error>> {
    let ca = WorkspaceCa::generate("h2 race origin")?;
    let mut config = (*ca.server_config_for_host("127.0.0.1")?).clone();
    config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    Ok(TlsAcceptor::from(Arc::new(config)))
}

async fn start(how: Behaviour) -> Result<(SocketAddr, Log), Box<dyn Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let tls = acceptor(&[b"h2"])?;
    let log = Log::default();
    let at = Arc::clone(&log);
    tokio::spawn(async move {
        while let Ok((io, _)) = listener.accept().await {
            seen(&at, |s| s.connections += 1);
            tokio::spawn(serve(io, tls.clone(), how, Arc::clone(&at)));
        }
    });
    Ok((addr, log))
}

#[tokio::test]
async fn answers_before_the_release_are_counted() -> TestResult {
    let (addr, log) = start(Behaviour {
        early: true,
        ..Behaviour::default()
    })
    .await?;
    let store = WorkspaceStore::open_in_memory()?;
    let report = race(addr, &vec![post(addr, "/a", b"x=1"); 3], &store, WAIT).await?;
    let RaceRelease::Http2 { answered_early, .. } = report.release else {
        panic!("{:?}", report.release);
    };
    assert_eq!(answered_early, 3);
    assert!(report.outcomes.iter().all(|o| o.status_code == Some(200)));
    seen(&log, |s| assert_eq!(s.connections, 1));
    Ok(())
}

#[tokio::test]
async fn a_final_frame_that_cannot_be_written_is_not_waited_for_and_said() -> TestResult {
    let (addr, _) = start(Behaviour {
        window: Some(100),
        shrink: true,
        ..Behaviour::default()
    })
    .await?;
    let store = WorkspaceStore::open_in_memory()?;
    let mut get = post(addr, "/a", b"");
    get.method = "GET".into();
    let requests = [get, post(addr, "/a", &[b'a'; 100])];

    let report = race(addr, &requests, &store, Duration::from_secs(2)).await?;

    let RaceRelease::Http2 { held, forced, .. } = report.release else {
        panic!("{:?}", report.release);
    };
    assert_eq!((held, forced), (1, true));
    assert_eq!(report.outcomes[0].status_code, Some(200));
    assert!(report.outcomes[1].error.is_some(), "{report:?}");
    Ok(())
}

#[tokio::test]
async fn streams_all_reset_before_the_release_each_keep_their_own_reason() -> TestResult {
    let (addr, _) = start(Behaviour {
        reset_all: true,
        ..Behaviour::default()
    })
    .await?;
    let store = WorkspaceStore::open_in_memory()?;
    let report = race(addr, &vec![post(addr, "/a", b"x=1"); 3], &store, WAIT).await?;
    for outcome in &report.outcomes {
        let why = outcome.error.as_deref().unwrap();
        assert!(why.contains("REFUSED_STREAM"), "{why}");
    }
    Ok(())
}

/// A real HTTP server over TLS offering `alpn`, whose `/redeem` checks, waits, then acts.
/// Every other path says back the request's `x-` headers and `connection`.
async fn app(alpn: &[&[u8]]) -> Result<SocketAddr, Box<dyn Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let tls = acceptor(alpn)?;
    let used = Arc::new(AtomicBool::new(false));
    tokio::spawn(async move {
        while let Ok((io, _)) = listener.accept().await {
            let (tls, used) = (tls.clone(), Arc::clone(&used));
            tokio::spawn(async move {
                let Ok(io) = tls.accept(io).await else { return };
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let used = Arc::clone(&used);
                    async move {
                        let (parts, body) = req.into_parts();
                        let body = body.collect().await?.to_bytes();
                        let (status, said) = if parts.uri.path() == "/redeem" {
                            if used.load(Ordering::SeqCst) {
                                (409, "used".to_string())
                            } else {
                                tokio::time::sleep(Duration::from_millis(30)).await;
                                used.store(true, Ordering::SeqCst);
                                (200, "redeemed".to_string())
                            }
                        } else if parts.uri.path() == "/big" {
                            (200, "a".repeat(3 << 20))
                        } else {
                            let names: Vec<String> = parts
                                .headers
                                .iter()
                                .map(|(n, v)| format!("{n}={}", v.to_str().unwrap_or("?")))
                                .filter(|h| h.starts_with("x-") || h.starts_with("connection"))
                                .collect();
                            (
                                200,
                                format!(
                                    "{:?} {} {} {}",
                                    parts.version,
                                    parts.uri.authority().map_or("-", |a| a.as_str()),
                                    names.join(","),
                                    String::from_utf8_lossy(&body)
                                ),
                            )
                        };
                        let mut response = Response::new(Full::new(Bytes::from(said)));
                        *response.status_mut() = StatusCode::from_u16(status).unwrap();
                        Ok::<_, hyper::Error>(response)
                    }
                });
                let _ = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(io), svc)
                    .await;
            });
        }
    });
    Ok(addr)
}

fn scope(addr: SocketAddr) -> ScopePolicy {
    ScopePolicy::new(vec![addr.to_string()], vec![], true)
}

fn post(addr: SocketAddr, path: &str, body: &[u8]) -> ReplayRequest {
    ReplayRequest {
        method: "POST".into(),
        url: format!("https://{addr}{path}"),
        headers: HeaderList::new(),
        body: body.to_vec(),
    }
}

async fn race(
    addr: SocketAddr,
    requests: &[ReplayRequest],
    store: &WorkspaceStore,
    timeout: Duration,
) -> Result<LastByteRaceReport, ReplayError> {
    run_last_byte_race(
        requests,
        &scope(addr),
        store,
        &ReplayOptions::default(),
        timeout,
    )
    .await
}

const WAIT: Duration = Duration::from_secs(10);

#[tokio::test]
async fn every_final_frame_arrives_in_one_read() -> TestResult {
    for count in [2, 20, 32] {
        let (addr, log) = start(Behaviour::default()).await?;
        let store = WorkspaceStore::open_in_memory()?;
        let requests: Vec<_> = (0..count)
            .map(|i| {
                let mut r = post(addr, "/a", b"code=GIFT");
                if i % 2 == 1 {
                    r.method = "GET".into();
                    r.body.clear();
                }
                r
            })
            .collect();

        let report = race(addr, &requests, &store, WAIT).await?;

        assert!(
            report.outcomes.iter().all(|o| o.status_code == Some(200)),
            "{report:?}"
        );
        let RaceRelease::Http2 {
            bytes,
            packets,
            held,
            forced,
            answered_early,
            via_proxy,
            ..
        } = report.release
        else {
            panic!("{:?}", report.release);
        };
        assert!(bytes >= count * 9 && bytes < 1000, "{bytes}");
        assert_eq!((packets, answered_early, via_proxy), (1, 0, false));
        assert_eq!((held, forced), (count, false));
        seen(&log, |s| {
            // The ALPN connection carries everything.
            assert_eq!((s.connections, s.ends.len()), (1, count));
            let first = s.ends.values().next().copied().unwrap();
            assert!(
                s.ends.values().all(|&e| e == first),
                "not one read: {:?}",
                s.ends
            );
            // The release came in a read after the one of the ping that warmed the connection,
            // which the client waits to have answered.
            assert_eq!(s.pings.len(), 2);
            assert!(s.pings[1] < first.0, "{:?} {first:?}", s.pings);
            assert!(s.body.values().all(|&n| n == 0 || n == 9), "{:?}", s.body);
        });
        let rows = store.list_traffic(100)?;
        assert_eq!(rows.len(), count);
        assert!(rows.iter().all(|r| r.http_version == "HTTP/2"), "{rows:?}");
    }
    Ok(())
}

#[tokio::test]
async fn a_server_that_allows_fewer_streams_is_sent_nothing() -> TestResult {
    let (addr, log) = start(Behaviour {
        max_streams: Some(4),
        ..Behaviour::default()
    })
    .await?;
    let store = WorkspaceStore::open_in_memory()?;
    let result = race(addr, &vec![post(addr, "/a", b"x=1"); 8], &store, WAIT).await;
    let why = result.unwrap_err().to_string();
    assert!(
        why.contains("allows 4") && why.contains("nothing was released"),
        "{why}"
    );
    seen(&log, |s| assert!(s.headers.is_empty() && s.ends.is_empty()));
    Ok(())
}

#[tokio::test]
async fn a_body_larger_than_the_window_goes_as_the_server_reads_it() -> TestResult {
    let (addr, log) = start(Behaviour {
        window: Some(1000),
        consume: true,
        ..Behaviour::default()
    })
    .await?;
    let store = WorkspaceStore::open_in_memory()?;
    let body = vec![b'a'; 100_000];
    let report = race(addr, &vec![post(addr, "/a", &body); 3], &store, WAIT).await?;
    assert!(
        report.outcomes.iter().all(|o| o.status_code == Some(200)),
        "{report:?}"
    );
    seen(&log, |s| {
        assert!(s.body.values().all(|&n| n == body.len()), "{:?}", s.body);
    });
    Ok(())
}

#[tokio::test]
async fn a_window_that_never_opens_is_an_error_before_anything_is_released() -> TestResult {
    let (addr, log) = start(Behaviour {
        window: Some(1000),
        ..Behaviour::default()
    })
    .await?;
    let store = WorkspaceStore::open_in_memory()?;
    let requests = vec![post(addr, "/a", &[b'a'; 5000]); 2];
    let result = race(addr, &requests, &store, Duration::from_secs(1)).await;
    let why = result.unwrap_err().to_string();
    assert!(
        why.contains("flow control") && why.contains("nothing was released"),
        "{why}"
    );
    // A window that holds all but the final byte is no better.
    let exact = vec![post(addr, "/a", &[b'a'; 1001]); 2];
    let result = race(addr, &exact, &store, Duration::from_secs(1)).await;
    assert!(result.is_err(), "{result:?}");
    seen(&log, |s| assert!(s.ends.is_empty(), "{:?}", s.ends));
    assert!(store.list_traffic(5)?.is_empty());
    Ok(())
}

#[tokio::test]
async fn a_reset_stream_or_a_goaway_loses_no_other_answer() -> TestResult {
    for (how, answered) in [
        (
            Behaviour {
                reset: Some(3),
                ..Behaviour::default()
            },
            [true, false, true],
        ),
        (
            Behaviour {
                goaway: true,
                ..Behaviour::default()
            },
            [true, false, false],
        ),
    ] {
        let (addr, _) = start(how).await?;
        let store = WorkspaceStore::open_in_memory()?;
        let report = race(addr, &vec![post(addr, "/a", b"x=1"); 3], &store, WAIT).await?;
        let got: Vec<bool> = report
            .outcomes
            .iter()
            .map(|o| o.status_code == Some(200) && o.traffic_id.is_some())
            .collect();
        assert_eq!(got, answered, "{report:?}");
        assert!(
            report
                .outcomes
                .iter()
                .all(|o| o.status_code.is_some() != o.error.is_some()),
            "{report:?}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn an_answer_that_does_not_end_keeps_its_status_and_what_came() -> TestResult {
    for how in [
        Behaviour {
            unfinished: true,
            ..Behaviour::default()
        },
        Behaviour {
            breaks_off: true,
            ..Behaviour::default()
        },
    ] {
        let (addr, _) = start(how).await?;
        let store = WorkspaceStore::open_in_memory()?;
        // Only the silence in a body is short: the headers have all of `WAIT`.
        ListenerSettings {
            timeouts: TargetTimeouts {
                idle: Some(1),
                ..TargetTimeouts::default()
            },
            ..ListenerSettings::default()
        }
        .save(&store, SecretChanges::default())?;
        let report = race(addr, &vec![post(addr, "/a", b"x=1"); 2], &store, WAIT).await?;
        for outcome in &report.outcomes {
            assert_eq!(
                (outcome.status_code, outcome.body_len, outcome.cut),
                (Some(200), 2, true),
                "{report:?}"
            );
            assert!(outcome.traffic_id.is_some() && outcome.error.is_some());
        }
        assert_eq!(store.list_traffic(5)?.len(), 2);
    }
    Ok(())
}

#[tokio::test]
async fn out_of_scope_is_refused_before_connecting() -> TestResult {
    let (addr, log) = start(Behaviour::default()).await?;
    let store = WorkspaceStore::open_in_memory()?;
    let result = run_last_byte_race(
        &vec![post(addr, "/a", b"x=1"); 2],
        &ScopePolicy::new(vec!["other.test".into()], vec![], true),
        &store,
        &ReplayOptions::default(),
        WAIT,
    )
    .await;
    assert!(
        matches!(result, Err(ReplayError::PolicyDenied(_))),
        "{result:?}"
    );
    tokio::time::sleep(Duration::from_millis(50)).await;
    seen(&log, |s| assert_eq!(s.connections, 0));
    Ok(())
}

/// Race two requests against a server that behaves as `how`, and once `reached` says so, Stop
/// everything: the race ends at once. Gives how many streams the server saw end.
async fn stopped_once(
    how: Behaviour,
    reached: fn(&mut Seen) -> bool,
) -> Result<usize, Box<dyn Error>> {
    let (addr, log) = start(how).await?;
    let run: Pin<Box<dyn Future<Output = bool> + Send>> = Box::pin(async move {
        let Ok(store) = WorkspaceStore::open_in_memory() else {
            return false;
        };
        let requests = vec![post(addr, "/a", &[b'a'; 100]); 2];
        race(addr, &requests, &store, Duration::from_secs(60))
            .await
            .is_err()
    });
    let run = tokio::spawn(run);
    for _ in 0..400 {
        if seen(&log, reached) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(seen(&log, reached), "the race did not get that far");
    let report = stop::stop_all(Duration::from_secs(3)).await;
    assert!(
        report.stopped.contains_key(&WorkKind::Request),
        "{report:?}"
    );
    assert!(tokio::time::timeout(Duration::from_secs(1), run).await??);
    Ok(seen(&log, |s| s.ends.len()))
}

#[tokio::test]
async fn stop_all_while_a_window_is_shut_releases_nothing() -> TestResult {
    if !alone()? {
        return Ok(());
    }
    let how = Behaviour {
        window: Some(10),
        ..Behaviour::default()
    };
    assert_eq!(stopped_once(how, |s| s.headers.len() == 2).await?, 0);
    Ok(())
}

#[tokio::test]
async fn stop_all_as_the_connection_is_warmed_releases_nothing() -> TestResult {
    if !alone()? {
        return Ok(());
    }
    let how = Behaviour {
        stall_ping: true,
        ..Behaviour::default()
    };
    assert_eq!(stopped_once(how, |s| s.pings.len() == 2).await?, 0);
    Ok(())
}

#[tokio::test]
async fn stop_all_ends_a_released_race_waiting_for_answers() -> TestResult {
    if !alone()? {
        return Ok(());
    }
    let how = Behaviour {
        silent: true,
        ..Behaviour::default()
    };
    assert_eq!(stopped_once(how, |s| s.ends.len() == 2).await?, 2);
    Ok(())
}

fn grouped(request: ReplayRequest) -> GroupRequest {
    GroupRequest {
        request,
        redirect: RedirectMode::Never,
        redirect_cookies: true,
    }
}

#[tokio::test]
async fn a_parallel_group_takes_the_protocol_the_server_offers() -> TestResult {
    for (alpn, mode, version) in [
        (
            &[b"h2".as_slice(), b"http/1.1"][..],
            GroupSendMode::Parallel,
            "HTTP/2",
        ),
        (
            &[b"h2".as_slice(), b"http/1.1"][..],
            GroupSendMode::ParallelHttp1,
            "HTTP/1.1",
        ),
        (
            &[b"http/1.1".as_slice()][..],
            GroupSendMode::Parallel,
            "HTTP/1.1",
        ),
    ] {
        let addr = app(alpn).await?;
        let store = WorkspaceStore::open_in_memory()?;
        let group = vec![grouped(post(addr, "/redeem", b"code=GIFT")); 8];

        let out = send_group(&group, mode, &scope(addr), &store, ReplayOptions::default()).await;

        // The check and the act are apart: a race redeems one code several times.
        let redeemed = out.iter().filter(|o| o.status_code() == Some(200)).count();
        assert!(redeemed > 1, "{mode:?}: {redeemed} of {out:?}");
        for o in &out {
            assert_eq!(
                o.hops[0].http_version == HttpVersion::Http2,
                version == "HTTP/2",
                "{o:?}"
            );
            match (&o.release, version) {
                (Some(RaceRelease::Http2 { .. }), "HTTP/2")
                | (Some(RaceRelease::LastByte { .. }), "HTTP/1.1") => {}
                other => panic!("{mode:?}: {other:?}"),
            }
        }
        let rows = store.list_traffic(20)?;
        assert_eq!(rows.len(), 8);
        assert!(rows.iter().all(|r| r.http_version == version), "{rows:?}");
    }
    Ok(())
}

#[tokio::test]
async fn typed_headers_go_in_order_and_what_http2_cannot_carry_is_named() -> TestResult {
    let addr = app(&[b"h2", b"http/1.1"]).await?;
    let store = WorkspaceStore::open_in_memory()?;
    let mut request = post(addr, "/say", b"hello");
    request.headers = HeaderList::from_iter(
        [
            ("X-B", "2"),
            ("Connection", "keep-alive"),
            ("Host", "127.0.0.1"),
            ("X-A", "1"),
        ]
        .map(|(n, v)| (n.to_string(), v.to_string())),
    );

    let dir = tempfile::tempdir()?;
    let blobs = BlobStore::open(dir.path().join("blobs"))?;
    let options = ReplayOptions {
        blobs: Some(&blobs),
        ..ReplayOptions::default()
    };
    let report = run_last_byte_race(
        &vec![request.clone(); 2],
        &scope(addr),
        &store,
        &options,
        WAIT,
    )
    .await?;

    let RaceRelease::Http2 { dropped, .. } = &report.release else {
        panic!("{:?}", report.release);
    };
    assert_eq!(dropped, &["connection".to_string()]);
    let id = report.outcomes[0].traffic_id.unwrap();
    let row = store.get_traffic_by_id(id)?.unwrap();
    let said = blobs.get(&row.response_blob_hash.unwrap())?;
    assert_eq!(said, b"HTTP/2.0 127.0.0.1 x-b=2,x-a=1 hello");

    // Framing typed by hand is HTTP/1.1's to carry.
    request.headers.push("Content-Length", "99");
    request.headers.push("Transfer-Encoding", "chunked");
    let h1 = race(addr, &vec![request; 2], &store, Duration::from_secs(2)).await?;
    assert!(matches!(h1.release, RaceRelease::LastByte { .. }), "{h1:?}");
    Ok(())
}

#[tokio::test]
async fn two_host_lines_go_over_http1_and_te_trailers_goes_over_http2() -> TestResult {
    let addr = app(&[b"h2", b"http/1.1"]).await?;
    let store = WorkspaceStore::open_in_memory()?;
    let mut two = post(addr, "/say", b"x");
    two.headers = HeaderList::from_iter(
        [("Host", "127.0.0.1"), ("Host", "other.test")]
            .map(|(n, v)| (n.to_string(), v.to_string())),
    );
    let report = race(addr, &vec![two; 2], &store, WAIT).await?;
    assert!(
        matches!(report.release, RaceRelease::LastByte { .. }),
        "{report:?}"
    );

    let mut te = post(addr, "/say", b"x");
    te.headers.push("TE", " Trailers ");
    let report = race(addr, &vec![te; 2], &store, WAIT).await?;
    assert!(
        report.outcomes.iter().all(|o| o.status_code == Some(200)),
        "{report:?}"
    );
    assert!(
        matches!(&report.release, RaceRelease::Http2 { dropped, .. } if dropped.is_empty()),
        "{report:?}"
    );
    Ok(())
}

#[tokio::test]
async fn a_head_has_no_body_and_a_long_body_is_cut() -> TestResult {
    let addr = app(&[b"h2"]).await?;
    let store = WorkspaceStore::open_in_memory()?;
    let mut head = post(addr, "/say", b"");
    head.method = "HEAD".into();
    let report = race(addr, &[head, post(addr, "/big", b"x")], &store, WAIT).await?;
    let sizes: Vec<_> = report
        .outcomes
        .iter()
        .map(|o| (o.status_code, o.body_len))
        .collect();
    assert_eq!(sizes, [(Some(200), 0), (Some(200), 2 << 20)], "{report:?}");
    Ok(())
}

#[derive(Debug)]
struct Stamp;

impl RequestResponseHook for Stamp {
    fn on_request(&self, _: &mut HookHttpRequest) -> Result<(), String> {
        Ok(())
    }
    fn on_response(&self, resp: &mut HookHttpResponse) -> Result<(), String> {
        resp.body = b"stamped".to_vec();
        Ok(())
    }
}

#[tokio::test]
async fn response_hooks_see_what_came_over_http2() -> TestResult {
    let addr = app(&[b"h2"]).await?;
    let store = WorkspaceStore::open_in_memory()?;
    let pipeline = ProxyPipelineControls {
        hooks: Some(Arc::new(Stamp)),
        ..ProxyPipelineControls::default()
    };
    let options = ReplayOptions {
        pipeline: Some(&pipeline),
        ..ReplayOptions::default()
    };
    let requests = vec![post(addr, "/say", b"x"); 2];
    let report = run_last_byte_race(&requests, &scope(addr), &store, &options, WAIT).await?;
    assert!(matches!(report.release, RaceRelease::Http2 { .. }));
    assert!(
        report
            .outcomes
            .iter()
            .all(|o| o.body_len == b"stamped".len()),
        "{report:?}"
    );
    Ok(())
}

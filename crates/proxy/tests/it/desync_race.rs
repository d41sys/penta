//! Last-byte synchronised races and request-smuggling probes against toy HTTP/1.1 servers that
//! frame messages the way real front-end/back-end pairs disagree.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use domain::{HeaderList, TrafficState, WorkspaceStore};
use policy::{EgressPacer, PaceConfig, ScopePolicy};
use proxy::active::Confidence;
use proxy::api_audit::ApiAuditSeverity;
use proxy::desync::{DesyncEvent, DesyncOptions, run_desync_scan};
use proxy::intruder::{AttackContext, AttackControl};
use proxy::race::run_last_byte_race;
use proxy::replay::ReplayRequest;
use proxy::scan_report::UntestedReason;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Framing {
    /// RFC 9112: chunked wins, invalid chunk sizes are rejected.
    Honest,
    /// Front-end frames by Content-Length, back-end by chunks: an incomplete chunked body hangs.
    ClTe,
    /// Back-end ignores Content-Length: body bytes are parsed as the next request.
    Cl0,
}

/// (first byte seen, request complete) per request.
type Arrivals = Arc<Mutex<Vec<(Instant, Instant)>>>;

async fn start(framing: Framing) -> Result<(SocketAddr, Arrivals), Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let arrivals: Arrivals = Arc::default();
    let log = arrivals.clone();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(serve(stream, framing, log.clone()));
        }
    });
    Ok((addr, arrivals))
}

fn find(h: &[u8], n: &[u8]) -> Option<usize> {
    h.windows(n.len()).position(|w| w == n)
}

/// Length of a complete chunked body at the start of `buf`: `Some(Ok(n))` complete,
/// `Some(Err(()))` malformed, `None` needs more bytes.
fn chunked_len(buf: &[u8]) -> Option<Result<usize, ()>> {
    let mut at = 0;
    loop {
        // A parser rejects a bad size digit as soon as it sees it, without waiting for CRLF.
        let Some(line) = find(&buf[at..], b"\r\n") else {
            let partial = &buf[at..];
            return (!partial.iter().all(u8::is_ascii_hexdigit)).then_some(Err(()));
        };
        let text = std::str::from_utf8(&buf[at..at + line])
            .map_err(|_| ())
            .ok()?;
        let Ok(size) = usize::from_str_radix(text.trim(), 16) else {
            return Some(Err(()));
        };
        at += line + 2;
        if size == 0 {
            return (buf.len() >= at + 2).then_some(Ok(at + 2));
        }
        if buf.len() < at + size + 2 {
            return None;
        }
        at += size + 2;
    }
}

async fn serve(mut stream: TcpStream, framing: Framing, arrivals: Arrivals) {
    let mut buf = Vec::new();
    let mut chunk = [0_u8; 4096];
    let mut first_byte: Option<Instant> = None;
    loop {
        // Parse as many requests as the buffer holds, reading more when needed.
        let Some(head_end) = find(&buf, b"\r\n\r\n").map(|i| i + 4) else {
            match stream.read(&mut chunk).await {
                Ok(0) | Err(_) => return,
                Ok(n) => {
                    first_byte.get_or_insert_with(Instant::now);
                    buf.extend_from_slice(&chunk[..n]);
                    continue;
                }
            }
        };
        let head = String::from_utf8_lossy(&buf[..head_end]).to_ascii_lowercase();
        // A filter that knows Penta by name would drop the connection.
        if head.contains("penta") {
            return;
        }
        let path = head.split(' ').nth(1).unwrap_or("/").to_string();
        let header = |name: &str| {
            head.lines().find_map(|l| {
                l.strip_prefix(&format!("{name}:"))
                    .map(|v| v.trim().to_string())
            })
        };
        let cl = header("content-length").and_then(|v| v.parse::<usize>().ok());
        let te = header("transfer-encoding").is_some_and(|v| v.contains("chunked"));
        let rest = &buf[head_end..];
        let consumed = match (framing, te, cl) {
            (Framing::Cl0, _, _) => Some(Ok(0)),
            (Framing::ClTe, true, Some(len)) => {
                if rest.len() < len {
                    None
                } else {
                    match chunked_len(&rest[..len]) {
                        Some(Ok(_)) => Some(Ok(len)),
                        // The back-end waits for a chunk the front-end will never send.
                        _ => {
                            tokio::time::sleep(Duration::from_secs(30)).await;
                            return;
                        }
                    }
                }
            }
            (_, true, _) => chunked_len(rest),
            (_, false, Some(len)) => (rest.len() >= len).then_some(Ok(len)),
            (_, false, None) => Some(Ok(0)),
        };
        let consumed = match consumed {
            None => match stream.read(&mut chunk).await {
                Ok(0) | Err(_) => return,
                Ok(n) => {
                    buf.extend_from_slice(&chunk[..n]);
                    continue;
                }
            },
            Some(Err(())) => {
                let _ = stream
                    .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await;
                return;
            }
            Some(Ok(n)) => n,
        };
        if let (Some(first), Ok(mut log)) = (first_byte.take(), arrivals.lock()) {
            log.push((first, Instant::now()));
        }
        buf.drain(..head_end + consumed);
        let (status, body) = if path == "/" || path.starts_with("/app") {
            ("200 OK", "ok")
        } else {
            ("404 Not Found", "missing")
        };
        let resp = format!(
            "HTTP/1.1 {status}\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        if stream.write_all(resp.as_bytes()).await.is_err() {
            return;
        }
        if !buf.is_empty() {
            first_byte = Some(Instant::now());
        }
    }
}

fn request(addr: SocketAddr, method: &str, path: &str, body: &str) -> ReplayRequest {
    ReplayRequest {
        method: method.into(),
        url: format!("http://{addr}{path}"),
        headers: HeaderList::from_iter([("Cookie".to_string(), "session=abc".to_string())]),
        body: body.as_bytes().to_vec(),
    }
}

#[tokio::test]
async fn last_byte_race_releases_every_request_together() -> TestResult {
    let (addr, arrivals) = start(Framing::Honest).await?;
    let policy = ScopePolicy::new(vec![addr.to_string()], vec![], true);
    let store = WorkspaceStore::open_in_memory()?;
    let requests: Vec<_> = (0..6)
        .map(|i| request(addr, "POST", "/app/redeem", &format!("code=GIFT&n={i}")))
        .collect();

    let report = run_last_byte_race(
        &requests,
        &policy,
        &store,
        &proxy::ReplayOptions::default(),
        Duration::from_secs(5),
    )
    .await?;

    assert_eq!(report.outcomes.len(), 6);
    assert!(
        report
            .outcomes
            .iter()
            .all(|o| o.status_code == Some(200) && o.traffic_id.is_some())
    );
    assert_eq!(report.status_histogram, BTreeMap::from([(200, 6)]));
    assert_eq!(store.list_traffic(20)?.len(), 6);
    let arrivals = arrivals.lock().map_err(|_| "poisoned")?.clone();
    assert_eq!(arrivals.len(), 6);
    // Each request sat incomplete on the server until the release...
    assert!(
        arrivals
            .iter()
            .all(|(first, done)| done.duration_since(*first) >= Duration::from_millis(80))
    );
    // ...and all of them completed together.
    let done: Vec<Instant> = arrivals.iter().map(|(_, d)| *d).collect();
    let spread = done
        .iter()
        .max()
        .zip(done.iter().min())
        .map(|(a, b)| a.duration_since(*b));
    assert!(
        spread.is_some_and(|s| s < Duration::from_millis(30)),
        "spread {spread:?}"
    );
    Ok(())
}

/// Answers each request it gets whole, and resets the connection of one to `/reset` before that.
async fn resets_one() -> std::io::Result<SocketAddr> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut got = Vec::new();
                let mut chunk = [0_u8; 1024];
                while !got.ends_with(b"code=GIFT") {
                    match stream.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => got.extend_from_slice(&chunk[..n]),
                    }
                    if got.starts_with(b"POST /reset") {
                        let _ = stream.set_zero_linger();
                        return;
                    }
                }
                let _ = stream
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                    .await;
            });
        }
    });
    Ok(addr)
}

#[tokio::test]
async fn a_race_keeps_the_answers_of_the_others_when_one_connection_fails() -> TestResult {
    let addr = resets_one().await?;
    let policy = ScopePolicy::new(vec![addr.to_string()], vec![], true);
    let store = WorkspaceStore::open_in_memory()?;
    let requests = ["/first", "/reset", "/third"].map(|p| request(addr, "POST", p, "code=GIFT"));
    let report = run_last_byte_race(
        &requests,
        &policy,
        &store,
        &proxy::ReplayOptions::default(),
        Duration::from_secs(30),
    )
    .await?;
    let got: Vec<_> = report
        .outcomes
        .iter()
        .map(|o| (o.status_code, o.traffic_id.is_some(), o.error.is_some()))
        .collect();
    let answered = (Some(200), true, false);
    assert_eq!(got, [answered, (None, false, true), answered], "{report:?}");
    assert_eq!(store.list_traffic(5)?.len(), 2);
    Ok(())
}

#[tokio::test]
async fn last_byte_race_refuses_out_of_scope_targets() -> TestResult {
    let (addr, _) = start(Framing::Honest).await?;
    let policy = ScopePolicy::new(vec!["other.test".into()], vec![], true);
    let store = WorkspaceStore::open_in_memory()?;
    let requests = vec![request(addr, "GET", "/", ""); 2];
    let result = run_last_byte_race(
        &requests,
        &policy,
        &store,
        &proxy::ReplayOptions::default(),
        Duration::from_secs(1),
    )
    .await;
    assert!(result.is_err());
    assert!(store.list_traffic(5)?.is_empty());
    Ok(())
}

async fn scan(
    framing: Framing,
) -> Result<(Vec<String>, WorkspaceStore), Box<dyn std::error::Error>> {
    let (addr, _) = start(framing).await?;
    let policy = ScopePolicy::new(vec![addr.to_string()], vec![], true);
    let pacer = EgressPacer::new(PaceConfig {
        requests_per_second: 10_000.0,
        burst: 10_000.0,
    });
    let store = WorkspaceStore::open_in_memory()?;
    let ctx = AttackContext {
        policy: &policy,
        pacer: &pacer,
        store: &store,
        blobs: None,
        bus: None,
        sessions: None,
    };
    let mut found = Vec::new();
    let report = run_desync_scan(
        &[
            request(addr, "GET", "/app", ""),
            request(addr, "GET", "/app", ""),
        ],
        DesyncOptions {
            timeout_ms: 1_000,
            ..DesyncOptions::default()
        },
        ctx,
        &AttackControl::default(),
        |event| {
            if let DesyncEvent::Finding { finding } = event {
                found.push(finding.rule_id);
            }
        },
    )
    .await;
    assert_eq!(report.items_done, 1, "duplicate items are probed once");
    assert_eq!(report.findings, found.len());
    // A probe the server answers or turns away is not one that got no answer.
    assert_eq!(report.untested.total(), 0, "{:?}", report.untested);
    Ok((found, store))
}

#[tokio::test]
async fn cl_te_pair_is_reported_by_timing() -> TestResult {
    let (found, store) = scan(Framing::ClTe).await?;
    assert_eq!(found, ["desync-cl-te"]);
    assert_eq!(store.list_findings()?.len(), 1);
    Ok(())
}

#[tokio::test]
async fn back_end_ignoring_content_length_is_reported_as_cl_0() -> TestResult {
    let (found, store) = scan(Framing::Cl0).await?;
    assert!(found.contains(&"desync-cl-0".to_string()), "{found:?}");
    // The finding opens the request that carried the smuggled one.
    let stored = store.list_findings()?;
    let cl_0 = stored
        .iter()
        .find(|finding| finding.vuln_class == "desync-cl-0")
        .ok_or("no CL.0 finding")?;
    let own = store
        .get_traffic_by_id(cl_0.traffic_id.ok_or("no exchange")?)?
        .ok_or("the exchange is not in History")?;
    assert_eq!(own.method, "POST");
    Ok(())
}

#[tokio::test]
async fn a_server_that_frames_correctly_reports_nothing() -> TestResult {
    let (found, store) = scan(Framing::Honest).await?;
    assert!(found.is_empty(), "{found:?}");
    assert!(store.list_findings()?.is_empty());
    assert!(!store.list_traffic(50)?.is_empty(), "probes are recorded");
    Ok(())
}

/// A server that answers a well-formed request and only waits on any other: no front end, so
/// nothing here can be smuggled.
#[tokio::test]
async fn a_server_that_only_stalls_gives_a_tentative_result_on_its_own_probe() -> TestResult {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0_u8; 4096];
                let Ok(n) = stream.read(&mut buf).await else {
                    return;
                };
                if String::from_utf8_lossy(&buf[..n]).contains("Transfer-Encoding") {
                    tokio::time::sleep(Duration::from_secs(30)).await;
                    return;
                }
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .await;
            });
        }
    });
    let policy = ScopePolicy::new(vec![addr.to_string()], vec![], true);
    let pacer = EgressPacer::new(PaceConfig {
        requests_per_second: 10_000.0,
        burst: 10_000.0,
    });
    let store = WorkspaceStore::open_in_memory()?;
    let ctx = AttackContext {
        policy: &policy,
        pacer: &pacer,
        store: &store,
        blobs: None,
        bus: None,
        sessions: None,
    };
    let mut found = Vec::new();
    run_desync_scan(
        &[request(addr, "GET", "/app", "")],
        DesyncOptions {
            timeout_ms: 1_000,
            ..DesyncOptions::default()
        },
        ctx,
        &AttackControl::default(),
        |event| {
            if let DesyncEvent::Finding { finding } = event {
                found.push(*finding);
            }
        },
    )
    .await;

    let [finding] = found.as_slice() else {
        return Err(format!("one finding: {found:?}").into());
    };
    assert_eq!(finding.rule_id, "desync-cl-te");
    assert_eq!(finding.confidence, Some(Confidence::Tentative));
    assert_eq!(finding.severity, ApiAuditSeverity::Medium);
    let own = store
        .get_traffic_by_id(finding.traffic_id.ok_or("no exchange")?)?
        .ok_or("the exchange is not in History")?;
    assert_eq!(own.state, TrafficState::Failed);
    assert_eq!(own.method, "POST");
    assert!(
        own.request_headers_json.contains("Transfer-Encoding")
            && own.request_headers_json.contains("\"4\""),
        "{own:?}"
    );
    let stored = store.list_findings()?;
    assert_eq!(stored[0].traffic_id, finding.traffic_id);
    assert!(stored[0].summary.contains("Confidence: Tentative"));

    // One stored as an earlier Penta named it takes today's title and severity on a rescan.
    let old = domain::FindingRecord {
        title: "Possible CL.TE request smuggling".to_string(),
        severity: "high".to_string(),
        ..stored[0].clone()
    };
    store.upsert_finding(&old, domain::VerdictSource::Scan)?;
    run_desync_scan(
        &[request(addr, "GET", "/app", "")],
        DesyncOptions {
            timeout_ms: 1_000,
            ..DesyncOptions::default()
        },
        ctx,
        &AttackControl::default(),
        |_| {},
    )
    .await;
    let again = store.list_findings()?;
    assert_eq!(again.len(), 1);
    assert_eq!(again[0].title, finding.title);
    assert_eq!(again[0].severity, "medium");
    Ok(())
}

/// A server that answers `answers` requests, each on its own connection, and then is gone.
async fn start_leaving(answers: usize) -> Result<SocketAddr, Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        let mut listener = Some(listener);
        for left in (0..answers).rev() {
            let Some(Ok((mut stream, _))) = (match &listener {
                Some(listener) => Some(listener.accept().await),
                None => None,
            }) else {
                return;
            };
            let mut buf = [0_u8; 4096];
            let Ok(n) = stream.read(&mut buf).await else {
                return;
            };
            let head = String::from_utf8_lossy(&buf[..n]);
            let status = if head.starts_with("GET /app ") || head.starts_with("POST ") {
                "200 OK"
            } else {
                "404 Not Found"
            };
            // Closed before the last answer, so that the next connection is refused.
            if left == 0 {
                listener = None;
            }
            let reply =
                format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            let _ = stream.write_all(reply.as_bytes()).await;
        }
    });
    Ok(addr)
}

#[tokio::test]
async fn an_endpoint_that_stops_answering_is_counted_as_not_tested() -> TestResult {
    // Nothing answers the baseline; or the server leaves before the timing probes, or before the
    // CL.0 probe, connect.
    for (answers, timing, cl_0) in [(0, true, true), (1, true, false), (3, false, true)] {
        let addr = if answers == 0 {
            TcpListener::bind("127.0.0.1:0").await?.local_addr()?
        } else {
            start_leaving(answers).await?
        };
        let policy = ScopePolicy::new(vec![addr.to_string()], vec![], true);
        let pacer = EgressPacer::new(PaceConfig {
            requests_per_second: 10_000.0,
            burst: 10_000.0,
        });
        let store = WorkspaceStore::open_in_memory()?;
        let ctx = AttackContext {
            policy: &policy,
            pacer: &pacer,
            store: &store,
            blobs: None,
            bus: None,
            sessions: None,
        };
        let report = run_desync_scan(
            &[request(addr, "GET", "/app", "")],
            DesyncOptions {
                timeout_ms: 1_000,
                probe_cl_te: timing,
                probe_te_cl: timing,
                probe_cl_0: cl_0,
            },
            ctx,
            &AttackControl::default(),
            |_| {},
        )
        .await;
        assert_eq!(
            report.untested.count(UntestedReason::NoAnswer),
            1,
            "after {answers} answers"
        );
        assert_eq!(report.untested.total(), 1);
    }
    Ok(())
}

/// Answers every request, each after longer than half the scan's timeout.
async fn start_slow() -> Result<SocketAddr, Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0_u8; 4096];
                if stream.read(&mut buf).await.is_ok() {
                    tokio::time::sleep(Duration::from_millis(1_100)).await;
                    let _ = stream
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        )
                        .await;
                }
            });
        }
    });
    Ok(addr)
}

#[tokio::test]
async fn an_endpoint_too_slow_to_time_is_counted_as_not_tested() -> TestResult {
    let addr = start_slow().await?;
    for (timing, left_out) in [(true, 1), (false, 0)] {
        let policy = ScopePolicy::new(vec![addr.to_string()], vec![], true);
        let pacer = EgressPacer::new(PaceConfig {
            requests_per_second: 10_000.0,
            burst: 10_000.0,
        });
        let store = WorkspaceStore::open_in_memory()?;
        let ctx = AttackContext {
            policy: &policy,
            pacer: &pacer,
            store: &store,
            blobs: None,
            bus: None,
            sessions: None,
        };
        let report = run_desync_scan(
            &[request(addr, "GET", "/app", "")],
            DesyncOptions {
                timeout_ms: 2_000,
                probe_cl_te: timing,
                probe_te_cl: timing,
                probe_cl_0: true,
            },
            ctx,
            &AttackControl::default(),
            |_| {},
        )
        .await;
        assert_eq!(report.untested.count(UntestedReason::Untimed), left_out);
        assert_eq!(report.untested.total(), left_out);
        // The baseline, then the two requests CL.0 starts with: it needs no timing.
        assert_eq!(report.requests_sent, 3);
    }
    Ok(())
}

#[tokio::test]
async fn a_cl_0_probe_that_hangs_or_is_turned_away_is_counted_as_not_tested() -> TestResult {
    const MISSING: &str = "404 Not Found";
    const BUSY: &str = "503 Service Unavailable";
    // The answer to an unknown page, and those to the probe and the request behind it, after
    // which the connection closes. Without one the probe hangs.
    let cases: [(&str, &[&str], UntestedReason); 4] = [
        (MISSING, &[], UntestedReason::NoAnswer),
        (BUSY, &[], UntestedReason::Refused),
        (MISSING, &["200 OK", BUSY], UntestedReason::Refused),
        (MISSING, &[BUSY], UntestedReason::Refused),
    ];
    for (status, pair, reason) in cases {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0_u8; 4096];
                    let Ok(n) = stream.read(&mut buf).await else {
                        return;
                    };
                    let head = String::from_utf8_lossy(&buf[..n]).into_owned();
                    if head.contains("X-Ignore") {
                        if pair.is_empty() {
                            tokio::time::sleep(Duration::from_secs(5)).await;
                        }
                        let answers: String = pair
                            .iter()
                            .map(|one| format!("HTTP/1.1 {one}\r\nContent-Length: 0\r\n\r\n"))
                            .collect();
                        let _ = stream.write_all(answers.as_bytes()).await;
                        return;
                    }
                    let known = head.starts_with("GET /app ") || head.starts_with("POST ");
                    let status = if known { "200 OK" } else { status };
                    let reply = format!(
                        "HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    );
                    let _ = stream.write_all(reply.as_bytes()).await;
                });
            }
        });
        let policy = ScopePolicy::new(vec![addr.to_string()], vec![], true);
        let pacer = EgressPacer::new(PaceConfig {
            requests_per_second: 10_000.0,
            burst: 10_000.0,
        });
        let store = WorkspaceStore::open_in_memory()?;
        let ctx = AttackContext {
            policy: &policy,
            pacer: &pacer,
            store: &store,
            blobs: None,
            bus: None,
            sessions: None,
        };
        let report = run_desync_scan(
            &[request(addr, "GET", "/app", "")],
            DesyncOptions {
                timeout_ms: 1_000,
                probe_cl_te: false,
                probe_te_cl: false,
                probe_cl_0: true,
            },
            ctx,
            &AttackControl::default(),
            |_| {},
        )
        .await;
        assert_eq!(report.findings, 0);
        assert_eq!(report.untested.count(reason), 1, "{status} {pair:?}");
        assert_eq!(report.untested.total(), 1);
    }
    Ok(())
}

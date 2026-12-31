//! A response reaches the client as it arrives, whatever its size; History keeps its start.

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use domain::{BlobStore, CAPTURE_CUT_REASON, CUT_BODY_REASON, TrafficState, WorkspaceStore};
use flate2::{Compression, write::GzEncoder};
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::body::Frame;
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::{TokioExecutor, TokioIo};
use proxy::{ProxyStartOptions, RewriteAction, RewriteMatcher, RewritePhase, RewriteRule};
use std::io::Write as _;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{Notify, mpsc};

use crate::in_folder::ProxyInFolder;
use crate::mitm_client::{H1, TestResult, h2, listener, origin, read_request};

const CAPTURE: usize = 64 * 1024;
/// Past the most that is read whole.
const HUGE: usize = 33 * 1024 * 1024;
const WAIT: Duration = Duration::from_secs(20);

type Row = domain::TrafficRecord;

/// The newest row, once it is no longer pending.
async fn finished(store: &WorkspaceStore) -> Result<Row, Box<dyn std::error::Error>> {
    tokio::time::timeout(WAIT, async {
        loop {
            if let Some(row) = store.list_traffic(1)?.pop()
                && row.state != TrafficState::Pending
            {
                return Ok::<_, domain::StoreError>(row);
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await?
    .map_err(Into::into)
}

fn stored(blobs: &BlobStore, row: &Row) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    Ok(blobs.get(row.response_blob_hash.as_deref().ok_or("no body")?)?)
}

/// An HTTP/1.1 origin that answers every request with `head` and `body`, then closes.
async fn fixed(
    head: String,
    body: Vec<u8>,
) -> Result<std::net::SocketAddr, Box<dyn std::error::Error>> {
    let answer = Arc::new((head, body));
    let (addr, _) = origin(b"http/1.1", move |mut stream, _| {
        let answer = Arc::clone(&answer);
        async move {
            while read_request(&mut stream).await.is_some() {
                let _ = stream.write_all(answer.0.as_bytes()).await;
                let _ = stream.write_all(&answer.1).await;
                let _ = stream.flush().await;
                let _ = stream.shutdown().await;
            }
        }
    })
    .await?;
    Ok(addr)
}

fn ok_head(length: usize, extra: &str) -> String {
    format!("HTTP/1.1 200 OK\r\nContent-Length: {length}\r\n{extra}\r\n")
}

async fn start(
    tag: &str,
    store: &WorkspaceStore,
) -> Result<(ProxyInFolder, BlobStore), Box<dyn std::error::Error>> {
    listener(tag, store, CAPTURE, ProxyStartOptions::default()).await
}

#[tokio::test]
async fn a_response_over_the_limit_arrives_whole_and_is_recorded_as_cut() -> TestResult {
    let addr = fixed(ok_head(HUGE, ""), vec![b'a'; HUGE]).await?;
    let store = WorkspaceStore::open_in_memory()?;
    let (proxy, blobs) = start("huge", &store).await?;
    let mut client = H1::open(&proxy, addr.port()).await?;
    let (status, body) = client.get("/big").await?;
    assert_eq!((status, body.len()), (200, HUGE));
    let row = finished(&store).await?;
    assert_eq!(row.state, TrafficState::Complete);
    assert!(
        row.state_reason.contains(&format!(
            "{CAPTURE_CUT_REASON}: the first {CAPTURE} of {HUGE} bytes are kept"
        )),
        "{}",
        row.state_reason
    );
    assert_eq!(stored(&blobs, &row)?.len(), CAPTURE);
    proxy.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn a_slow_response_reaches_the_client_as_it_arrives() -> TestResult {
    let release = Arc::new(Notify::new());
    let held = Arc::clone(&release);
    let (addr, _) = origin(b"http/1.1", move |mut stream, _| {
        let held = Arc::clone(&held);
        async move {
            if read_request(&mut stream).await.is_some() {
                let _ = stream
                    .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTrailer: X-Sum\r\n\r\n5\r\nfirst\r\n")
                    .await;
                let _ = stream.flush().await;
                held.notified().await;
                let _ = stream
                    .write_all(b"4\r\nlast\r\n0\r\nX-Sum: 9\r\n\r\n")
                    .await;
                let _ = stream.flush().await;
                let _ = read_request(&mut stream).await;
            }
        }
    })
    .await?;
    let store = WorkspaceStore::open_in_memory()?;
    let (proxy, blobs) = start("slow", &store).await?;
    let mut client = H1::open(&proxy, addr.port()).await?;
    let resp =
        tokio::time::timeout(WAIT, client.request("GET", "/", &[("te", "trailers")])).await??;
    let mut body = resp.into_body();
    let first = tokio::time::timeout(WAIT, body.frame())
        .await?
        .ok_or("ended")??;
    assert_eq!(first.data_ref().map(AsRef::as_ref), Some(&b"first"[..]));
    release.notify_one();
    let rest = body.collect().await?;
    assert_eq!(
        rest.trailers().and_then(|t| t.get("x-sum")),
        Some(&hyper::header::HeaderValue::from_static("9"))
    );
    assert_eq!(rest.to_bytes(), "last");
    let row = finished(&store).await?;
    assert_eq!(stored(&blobs, &row)?, b"firstlast");
    assert!(row.state_reason.is_empty(), "{}", row.state_reason);
    proxy.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn trailers_pass_through_over_http2() -> TestResult {
    let (addr, _) = origin(b"h2", |stream, _| async move {
        let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
            .serve_connection(
                TokioIo::new(stream),
                service_fn(|_: Request<hyper::body::Incoming>| async {
                    let mut trailers = hyper::HeaderMap::new();
                    trailers.insert("grpc-status", hyper::header::HeaderValue::from_static("0"));
                    let frames = [
                        Ok::<_, std::convert::Infallible>(Frame::data(Bytes::from("message"))),
                        Ok(Frame::trailers(trailers)),
                    ];
                    Ok::<_, std::convert::Infallible>(Response::new(StreamBody::new(
                        futures_util::stream::iter(frames),
                    )))
                }),
            )
            .await;
    })
    .await?;
    let store = WorkspaceStore::open_in_memory()?;
    let (proxy, _) = start("trailers", &store).await?;
    let mut sender = h2(&proxy, addr.port()).await?;
    let req = Request::get(format!("https://localhost:{}/", addr.port()))
        .body(Full::new(Bytes::new()))?;
    let body = sender
        .send_request(req)
        .await?
        .into_body()
        .collect()
        .await?;
    assert_eq!(
        body.trailers().and_then(|t| t.get("grpc-status")),
        Some(&hyper::header::HeaderValue::from_static("0"))
    );
    assert_eq!(body.to_bytes(), "message");
    proxy.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn an_upstream_that_dies_midway_is_a_broken_transfer() -> TestResult {
    for (head, body) in [
        (ok_head(100, ""), b"only this".to_vec()),
        (
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_string(),
            b"9\r\nonly this\r\n".to_vec(),
        ),
    ] {
        let addr = fixed(head, body).await?;
        let store = WorkspaceStore::open_in_memory()?;
        let (proxy, _) = start("dies", &store).await?;
        let mut client = H1::open(&proxy, addr.port()).await?;
        let resp = client.request("GET", "/", &[]).await?;
        assert_eq!(resp.status(), 200);
        assert!(resp.into_body().collect().await.is_err(), "looks complete");
        let row = finished(&store).await?;
        assert_eq!(row.state, TrafficState::Failed);
        assert!(
            row.state_reason.starts_with(CUT_BODY_REASON),
            "{}",
            row.state_reason
        );
        proxy.shutdown().await;
    }
    Ok(())
}

#[tokio::test]
async fn a_client_that_goes_away_stops_the_upstream_read() -> TestResult {
    let (stopped_tx, mut stopped) = mpsc::unbounded_channel();
    let (addr, _) = origin(b"http/1.1", move |mut stream, _| {
        let stopped = stopped_tx.clone();
        async move {
            if read_request(&mut stream).await.is_some() {
                let _ = stream
                    .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
                    .await;
                let mut chunk = b"1000\r\n".to_vec();
                chunk.extend_from_slice(&[b'x'; 0x1000]);
                chunk.extend_from_slice(b"\r\n");
                while stream.write_all(&chunk).await.is_ok() {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                let _ = stopped.send(());
            }
        }
    })
    .await?;
    let store = WorkspaceStore::open_in_memory()?;
    let (proxy, _) = start("gone", &store).await?;
    let mut tls = crate::mitm_client::connect(&proxy, addr.port(), b"http/1.1").await?;
    tls.write_all(format!("GET / HTTP/1.1\r\nHost: localhost:{}\r\n\r\n", addr.port()).as_bytes())
        .await?;
    tls.read_exact(&mut [0; 1024]).await?;
    drop(tls);
    tokio::time::timeout(WAIT, stopped.recv()).await?;
    let row = finished(&store).await?;
    assert!(
        row.state_reason.contains("the client went away"),
        "{}",
        row.state_reason
    );
    assert_eq!(row.state, TrafficState::Failed, "never read as whole");
    proxy.shutdown().await;
    Ok(())
}

fn body_rule() -> RewriteRule {
    RewriteRule {
        id: "swap".to_string(),
        name: "Swap".to_string(),
        enabled: true,
        priority: 1,
        phase: RewritePhase::Response,
        matcher: RewriteMatcher::default(),
        actions: vec![RewriteAction::ReplaceBodyRegex {
            pattern: "aaaa".to_string(),
            replacement: "bbbb".to_string(),
            literal: false,
        }],
    }
}

#[tokio::test]
async fn a_body_rule_does_not_hold_back_a_response_over_the_limit() -> TestResult {
    // No length, so the limit is found out while reading.
    let head = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_string();
    let mut body = format!("{HUGE:x}\r\n").into_bytes();
    body.resize(body.len() + HUGE, b'a');
    body.extend_from_slice(b"\r\n0\r\n\r\n");
    let addr = fixed(head, body).await?;
    let store = WorkspaceStore::open_in_memory()?;
    let (proxy, _) = start("rule", &store).await?;
    proxy.rewrite.upsert_rule(body_rule())?;
    let mut client = H1::open(&proxy, addr.port()).await?;
    let (status, body) = client.get("/").await?;
    assert_eq!((status, body.len()), (200, HUGE));
    assert!(body.iter().all(|b| *b == b'a'), "passed on unchanged");
    let row = finished(&store).await?;
    assert!(
        row.state_reason.contains("response rules not applied"),
        "{}",
        row.state_reason
    );
    proxy.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn a_response_that_cannot_be_searched_for_a_secret_is_withheld() -> TestResult {
    const SECRET: &str = "largeBodyKey5Tn8Qw";
    let mut body = vec![b'a'; HUGE];
    body.extend_from_slice(SECRET.as_bytes());
    // Plain HTTP: a secret is never sent over a certificate nobody verified.
    let listening = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let target = format!("localhost:{}", listening.local_addr()?.port());
    let head = ok_head(body.len(), "");
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listening.accept().await {
            let mut request = [0; 4096];
            let _ = sock.read(&mut request).await;
            let _ = sock.write_all(head.as_bytes()).await;
            let _ = sock.write_all(&body).await;
        }
    });
    let broker = protect::AgentVaultBroker::ephemeral();
    broker.put_secret(
        "operator",
        "env",
        "",
        "key",
        SECRET,
        protect::AccessBundle::for_http(vec![target.clone()], vec!["GET".into()], vec![]),
    )?;
    let store = WorkspaceStore::open_in_memory()?;
    let (proxy, blobs) = listener(
        "huge-vault",
        &store,
        CAPTURE,
        ProxyStartOptions::default().with_vault(broker),
    )
    .await?;
    let mut client = tokio::net::TcpStream::connect(proxy.addr).await?;
    client
        .write_all(
            format!(
                "GET http://{target}/ HTTP/1.1\r\nHost: {target}\r\n{}X-Key: {{{{vault:env/key}}}}\r\nConnection: close\r\n\r\n",
                crate::asked_host::key_line(&proxy)
            )
            .as_bytes(),
        )
        .await?;
    let mut answer = Vec::new();
    tokio::time::timeout(WAIT, client.read_to_end(&mut answer)).await??;
    let answer = String::from_utf8_lossy(&answer);
    assert!(!answer.contains(SECRET), "the secret reached the client");
    assert!(
        answer.contains("response body withheld"),
        "{}",
        &answer[..200.min(answer.len())]
    );
    let row = finished(&store).await?;
    assert!(stored(&blobs, &row).map_or(true, |b| {
        !b.windows(SECRET.len()).any(|w| w == SECRET.as_bytes())
    }));
    proxy.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn passive_checks_read_the_kept_start_of_a_compressed_body() -> TestResult {
    let mut page =
        b"<html>\nTraceback (most recent call last):\n  File \"/app/a.py\", line 1\n".to_vec();
    // Text that does not compress away, so the cut falls inside the gzip stream.
    let mut seed = 1_u64;
    while page.len() < 6 * 1024 * 1024 {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        page.extend_from_slice(format!("{seed:x}\n").as_bytes());
    }
    let mut gzip = GzEncoder::new(Vec::new(), Compression::default());
    gzip.write_all(&page)?;
    let body = gzip.finish()?;
    let addr = fixed(
        ok_head(
            body.len(),
            "Content-Type: text/html\r\nContent-Encoding: gzip\r\n",
        ),
        body.clone(),
    )
    .await?;
    let store = WorkspaceStore::open_in_memory()?;
    let (proxy, _) = start("gzip-cut", &store).await?;
    let mut client = H1::open(&proxy, addr.port()).await?;
    assert_eq!(client.get("/").await?.1, body, "sent on as it was encoded");
    finished(&store).await?;
    let alerts = store.list_passive_alerts(50)?;
    assert!(
        alerts.iter().any(|a| a.rule_id == "PASSIVE-ERR-STACKTRACE"),
        "{alerts:?}"
    );
    proxy.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn head_and_304_keep_the_length_they_name() -> TestResult {
    for (method, head) in [
        ("HEAD", "HTTP/1.1 200 OK\r\nContent-Length: 4096\r\n\r\n"),
        (
            "GET",
            "HTTP/1.1 304 Not Modified\r\nContent-Length: 4096\r\n\r\n",
        ),
    ] {
        let addr = fixed(head.to_string(), Vec::new()).await?;
        let store = WorkspaceStore::open_in_memory()?;
        let (proxy, _) = start("bodiless", &store).await?;
        let mut client = H1::open(&proxy, addr.port()).await?;
        let resp = client.request(method, "/", &[]).await?;
        // The server library writes no length on a 304 it serves.
        if method == "HEAD" {
            assert_eq!(
                resp.headers().get("content-length").map(|v| v.as_bytes()),
                Some(&b"4096"[..])
            );
        }
        assert!(resp.into_body().collect().await?.to_bytes().is_empty());
        assert_eq!(finished(&store).await?.state, TrafficState::Complete);
        proxy.shutdown().await;
    }
    Ok(())
}

#[tokio::test]
async fn an_upload_over_the_limit_is_answered_and_recorded() -> TestResult {
    let (addr, connections) = origin(b"http/1.1", |_, _| async {}).await?;
    let store = WorkspaceStore::open_in_memory()?;
    let (proxy, _) = start("upload", &store).await?;
    let tls = crate::mitm_client::connect(&proxy, addr.port(), b"http/1.1").await?;
    let (mut from_proxy, mut to_proxy) = tokio::io::split(tls);
    let head = format!(
        "POST /upload HTTP/1.1\r\nHost: localhost:{}\r\nContent-Length: {HUGE}\r\n\r\n",
        addr.port()
    );
    to_proxy.write_all(head.as_bytes()).await?;
    // A browser sends all of it before it reads the answer.
    tokio::time::timeout(WAIT, to_proxy.write_all(&vec![b'u'; HUGE])).await??;
    let mut answer = vec![0; 512];
    let read = tokio::time::timeout(WAIT, from_proxy.read(&mut answer)).await??;
    let answer = String::from_utf8_lossy(&answer[..read]);
    assert!(answer.starts_with("HTTP/1.1 413"), "{answer}");
    let row = finished(&store).await?;
    assert_eq!(row.path, "/upload");
    assert_eq!(row.state, TrafficState::Failed);
    assert!(row.request_body_missing);
    assert!(row.state_reason.contains("413"), "{}", row.state_reason);
    assert_eq!(connections.load(std::sync::atomic::Ordering::SeqCst), 0);
    proxy.shutdown().await;
    Ok(())
}

/// The newest row, once it shows what has come of a response that is still arriving.
async fn arriving(store: &WorkspaceStore) -> Result<Row, Box<dyn std::error::Error>> {
    tokio::time::timeout(WAIT, async {
        loop {
            if let Some(row) = store.list_traffic(1)?.pop()
                && row.status_code != 0
            {
                return Ok::<_, domain::StoreError>(row);
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await?
    .map_err(Into::into)
}

#[tokio::test]
async fn a_response_that_never_ends_shows_what_came_and_stays_marked() -> TestResult {
    let (addr, _) = origin(b"http/1.1", |mut stream, _| async move {
        if read_request(&mut stream).await.is_some() {
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
                .await;
            while stream.write_all(b"6\r\ntick\n\n\r\n").await.is_ok() {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    })
    .await?;
    let store = WorkspaceStore::open_in_memory()?;
    let (proxy, blobs) = start("endless", &store).await?;
    let mut client = H1::open(&proxy, addr.port()).await?;
    let mut body = client.request("GET", "/feed", &[]).await?.into_body();
    let row = tokio::time::timeout(WAIT, async {
        loop {
            body.frame().await.ok_or("the body ended")??;
            if let Some(row) = store.list_traffic(1)?.pop()
                && row.status_code != 0
            {
                return Ok::<_, Box<dyn std::error::Error>>(row);
            }
        }
    })
    .await??;
    assert_eq!(row.state, TrafficState::Pending);
    assert!(row.response_body_cut(), "{}", row.state_reason);
    assert!(
        row.state_reason.contains("still arriving"),
        "{}",
        row.state_reason
    );
    assert!(stored(&blobs, &row)?.starts_with(b"tick"));
    // Nothing is called missing from a page that is not all there.
    assert!(store.list_passive_alerts(50)?.is_empty());
    let more = tokio::time::timeout(WAIT, body.frame())
        .await?
        .ok_or("the body ended")??;
    assert!(more.data_ref().is_some());
    // The client leaves: the row ends, marked, and is checked once.
    drop(body);
    drop(client);
    let row = finished(&store).await?;
    assert_eq!(row.state, TrafficState::Failed);
    assert!(row.response_body_cut(), "{}", row.state_reason);
    assert!(
        !row.state_reason.contains("still arriving"),
        "{}",
        row.state_reason
    );
    let alerts = store.list_passive_alerts(50)?;
    let mut rules: Vec<_> = alerts.iter().map(|a| a.rule_id.clone()).collect();
    rules.sort();
    rules.dedup();
    assert!(!rules.is_empty());
    assert_eq!(rules.len(), alerts.len(), "one alert for each rule");
    proxy.shutdown().await;
    Ok(())
}

/// An origin whose chunked answer pauses past the time a row waits for, then ends or breaks.
async fn slow(ends: bool) -> Result<std::net::SocketAddr, Box<dyn std::error::Error>> {
    let (addr, _) = origin(b"http/1.1", move |mut stream, _| async move {
        if read_request(&mut stream).await.is_some() {
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nfirst\r\n")
                .await;
            tokio::time::sleep(Duration::from_secs(3)).await;
            let rest: &[u8] = if ends {
                b"6\r\n, last\r\n0\r\n\r\n"
            } else {
                b"6\r\n, l"
            };
            let _ = stream.write_all(rest).await;
            let _ = stream.shutdown().await;
        }
    })
    .await?;
    Ok(addr)
}

#[tokio::test]
async fn a_body_that_ends_late_is_whole_in_history() -> TestResult {
    let addr = slow(true).await?;
    let store = WorkspaceStore::open_in_memory()?;
    let (proxy, blobs) = start("late", &store).await?;
    let mut client = H1::open(&proxy, addr.port()).await?;
    let (status, body) = client.get("/").await?;
    assert_eq!((status, &body[..]), (200, &b"first, last"[..]));
    let row = finished(&store).await?;
    assert_eq!(row.state, TrafficState::Complete);
    assert!(!row.response_body_cut(), "{}", row.state_reason);
    assert_eq!(stored(&blobs, &row)?, b"first, last");
    proxy.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn a_body_that_breaks_late_fails_its_row() -> TestResult {
    let addr = slow(false).await?;
    let store = WorkspaceStore::open_in_memory()?;
    let (proxy, _) = start("broke", &store).await?;
    let mut client = H1::open(&proxy, addr.port()).await?;
    assert!(client.get("/").await.is_err());
    let row = finished(&store).await?;
    assert_eq!(row.state, TrafficState::Failed, "{}", row.state_reason);
    assert!(row.response_body_cut(), "{}", row.state_reason);
    proxy.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn a_known_length_that_trickles_is_shown_before_it_ends() -> TestResult {
    let (addr, _) = origin(b"http/1.1", |mut stream, _| async move {
        if read_request(&mut stream).await.is_some() {
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1000000\r\n\r\nstart")
                .await;
            std::future::pending::<()>().await;
        }
    })
    .await?;
    let store = WorkspaceStore::open_in_memory()?;
    let (proxy, blobs) = start("trickle", &store).await?;
    let mut client = H1::open(&proxy, addr.port()).await?;
    let _body = client.request("GET", "/", &[]).await?.into_body();
    let row = arriving(&store).await?;
    assert_eq!(row.state, TrafficState::Pending);
    assert_eq!(stored(&blobs, &row)?, b"start");
    proxy.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn a_stream_that_never_says_it_ended_still_delivers_the_length_it_named() -> TestResult {
    let (addr, _) = origin(b"h2", |stream, _| async move {
        let Ok(mut conn) = h2::server::handshake(stream).await else {
            return;
        };
        let mut open = Vec::new();
        while let Some(Ok((_, mut respond))) = conn.accept().await {
            let head = Response::builder().header("content-length", "5").body(());
            let Ok(head) = head else { return };
            let Ok(mut body) = respond.send_response(head, false) else {
                return;
            };
            let _ = body.send_data(Bytes::from_static(b"hello"), false);
            open.push(body);
        }
    })
    .await?;
    let store = WorkspaceStore::open_in_memory()?;
    let (proxy, _) = start("unended", &store).await?;
    let mut client = H1::open(&proxy, addr.port()).await?;
    let (status, body) = tokio::time::timeout(WAIT, client.get("/")).await??;
    assert_eq!((status, &body[..]), (200, &b"hello"[..]));
    assert_eq!(finished(&store).await?.state, TrafficState::Complete);
    proxy.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn unread_downloads_do_not_freeze_the_other_requests_to_the_host() -> TestResult {
    let (addr, connections) = origin(b"h2", |stream, _| async move {
        let large = Bytes::from(vec![b'a'; 4 * 1024 * 1024]);
        let serve = service_fn(move |req: Request<hyper::body::Incoming>| {
            let body = if req.uri().path() == "/small" {
                Bytes::from_static(b"ok")
            } else {
                large.clone()
            };
            async move { Ok::<_, std::convert::Infallible>(Response::new(Full::new(body))) }
        });
        let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
            .serve_connection(TokioIo::new(stream), serve)
            .await;
    })
    .await?;
    let store = WorkspaceStore::open_in_memory()?;
    let (proxy, _) = start("stalled", &store).await?;
    // A client whose own window is wide, so only the streams it leaves unread are held up.
    let tls = crate::mitm_client::connect(&proxy, addr.port(), b"h2").await?;
    let (mut sender, conn) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
        .initial_connection_window_size(1 << 30)
        .handshake(TokioIo::new(tls))
        .await?;
    tokio::spawn(conn);
    let request = |path: &str| {
        Request::get(format!("https://localhost:{}{path}", addr.port()))
            .body(Full::new(Bytes::new()))
    };
    let mut unread = Vec::new();
    // More than one upstream connection may carry.
    for n in 0..40 {
        let response =
            tokio::time::timeout(WAIT, sender.send_request(request(&format!("/{n}"))?)).await??;
        unread.push(response);
    }
    // Let the unread ones fill what they can.
    tokio::time::sleep(Duration::from_millis(500)).await;
    let small = tokio::time::timeout(WAIT, async {
        sender
            .send_request(request("/small")?)
            .await?
            .into_body()
            .collect()
            .await
            .map_err(Box::<dyn std::error::Error>::from)
    })
    .await??;
    assert_eq!(small.to_bytes(), "ok");
    assert_eq!(connections.load(std::sync::atomic::Ordering::SeqCst), 2);
    proxy.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn header_rules_apply_to_a_held_response_over_the_limit() -> TestResult {
    let head = format!("HTTP/1.1 201 Created\r\nContent-Length: {HUGE}\r\n\r\n");
    let addr = fixed(head, vec![b'a'; HUGE]).await?;
    let store = WorkspaceStore::open_in_memory()?;
    let (proxy, _) = start("held-header", &store).await?;
    proxy.rewrite.upsert_rule(RewriteRule {
        // A pattern that matches nothing would write a body where there is none to edit.
        actions: ["^", "$"]
            .map(|pattern| RewriteAction::ReplaceBodyRegex {
                pattern: pattern.to_string(),
                replacement: "added".to_string(),
                literal: false,
            })
            .into_iter()
            .chain([RewriteAction::SetHeader {
                name: "x-marked".to_string(),
                value: "yes".to_string(),
            }])
            .collect(),
        ..body_rule()
    })?;
    let mut client = H1::open(&proxy, addr.port()).await?;
    let resp = client.request("GET", "/", &[]).await?;
    assert_eq!(resp.headers()["x-marked"], "yes");
    assert_eq!(resp.into_body().collect().await?.to_bytes().len(), HUGE);
    proxy.shutdown().await;
    Ok(())
}

/// An origin that sends the start of a long answer and then nothing.
async fn stalls() -> Result<std::net::SocketAddr, Box<dyn std::error::Error>> {
    let (addr, _) = origin(b"http/1.1", |mut stream, _| async move {
        if read_request(&mut stream).await.is_some() {
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1000000\r\n\r\nstart")
                .await;
            std::future::pending::<()>().await;
        }
    })
    .await?;
    Ok(addr)
}

#[tokio::test]
async fn nothing_is_left_of_a_row_deleted_before_it_showed_its_response() -> TestResult {
    let addr = stalls().await?;
    let store = WorkspaceStore::open_in_memory()?;
    let (proxy, blobs) = start("deleted", &store).await?;
    let mut client = H1::open(&proxy, addr.port()).await?;
    let _body = client.request("GET", "/", &[]).await?.into_body();
    let row = store.list_traffic(1)?.pop().ok_or("no row")?;
    assert_eq!(row.status_code, 0, "not shown yet");
    store.delete_traffic(&[row.id], &blobs)?;
    // The hash the partial body is stored under.
    let hash = blobs.put(b"start", &domain::blobs::pin())?;
    tokio::time::timeout(WAIT, async {
        while !store.queued_blob_removals()?.contains(&hash) {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        Ok::<_, domain::StoreError>(())
    })
    .await??;
    proxy.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn a_shown_part_stays_marked_as_cut_when_the_whole_cannot_be_recorded() -> TestResult {
    let end = Arc::new(Notify::new());
    let gate = end.clone();
    let (addr, _) = origin(b"http/1.1", move |mut stream, _| {
        let gate = gate.clone();
        async move {
            if read_request(&mut stream).await.is_some() {
                let _ = stream
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\nstart")
                    .await;
                gate.notified().await;
                let _ = stream.write_all(b"end").await;
            }
        }
    })
    .await?;
    let dir = std::env::temp_dir().join(format!("penta-unrecorded-db-{}", std::process::id()));
    std::fs::create_dir_all(&dir)?;
    let db = dir.join("workspace.db");
    let store = WorkspaceStore::open(&db)?;
    let (proxy, _) = start("unrecorded-end", &store).await?;
    let mut client = H1::open(&proxy, addr.port()).await?;
    let body = client.request("GET", "/", &[]).await?.into_body();
    arriving(&store).await?;
    rusqlite::Connection::open(&db)?.execute_batch(
        "CREATE TRIGGER refuse BEFORE UPDATE ON traffic_exchanges WHEN NEW.state = 'complete'
         BEGIN SELECT RAISE(ABORT, 'no room'); END;",
    )?;
    end.notify_one();
    assert_eq!(body.collect().await?.to_bytes(), "startend");
    let row = finished(&store).await?;
    assert_eq!(row.state, TrafficState::Failed);
    assert!(row.response_body_cut(), "{}", row.state_reason);
    assert!(row.state_reason.contains("no room"), "{}", row.state_reason);
    proxy.shutdown().await;
    std::fs::remove_dir_all(&dir)?;
    Ok(())
}

#[test]
fn a_row_abandoned_while_its_response_arrives_keeps_what_it_said() -> TestResult {
    let store = WorkspaceStore::open_in_memory()?;
    let runtime = tokio::runtime::Runtime::new()?;
    // Held until the runtime is gone, so that the client has not left first.
    let _held = runtime.block_on(async {
        let addr = stalls().await?;
        let (proxy, _) = start("abandoned", &store).await?;
        let mut client = H1::open(&proxy, addr.port()).await?;
        // Sent, but too large to keep.
        let upload = Bytes::from(vec![b'u'; CAPTURE + 1]);
        let body = client.send("POST", "/", &[], upload).await?.into_body();
        arriving(&store).await?;
        Ok::<_, Box<dyn std::error::Error>>((proxy, client, body))
    })?;
    // Takes the task that reads the body with it, as quitting does.
    drop(runtime);
    let row = store.list_traffic(1)?.pop().ok_or("no row")?;
    assert_eq!(row.state, TrafficState::Failed);
    assert!(row.response_body_cut(), "{}", row.state_reason);
    assert!(
        row.state_reason.ends_with("before the response ended"),
        "{}",
        row.state_reason
    );
    assert!(row.request_body_missing);
    let why = "request body not stored";
    assert_eq!(row.state_reason.matches(why).count(), 1, "{row:?}");
    Ok(())
}

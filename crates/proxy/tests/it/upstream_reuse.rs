//! The listener keeps upstream connections open between the requests of one client connection,
//! and never between two.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use domain::WorkspaceStore;
use http_body_util::{BodyExt, Full};
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::{TokioExecutor, TokioIo};
use policy::{AssetInterceptAction, AssetInterceptRule, AssetMatchKind, ScopePolicy};
use proxy::{
    InterceptPhase, ListenerSettings, ProxyPipelineControls, ProxyStartOptions, SecretChanges,
    Upstream, UpstreamKind, UpstreamRuleSetting,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::in_folder::ProxyInFolder;
use crate::mitm_client::{
    H1, ServerStream, TestResult, h2, listener, origin, origin_after, read_request, scope,
};

const OK: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";

async fn keep_alive(mut stream: ServerStream, _number: usize) {
    while read_request(&mut stream).await.is_some() {
        if stream.write_all(OK).await.is_err() {
            break;
        }
    }
}

#[tokio::test]
async fn requests_on_one_client_connection_share_one_upstream_connection() -> TestResult {
    let (addr, connections) = origin(b"http/1.1", keep_alive).await?;
    let store = WorkspaceStore::open_in_memory()?;
    let (proxy, _) = listener("reuse", &store, 1 << 20, ProxyStartOptions::default()).await?;

    let mut client = H1::open(&proxy, addr.port()).await?;
    for n in 0..10 {
        assert_eq!(client.get(&format!("/{n}")).await?.0, 200);
    }
    assert_eq!(connections.load(Ordering::SeqCst), 1);
    assert_eq!(
        store.list_traffic(20)?.len(),
        10,
        "each request is recorded"
    );

    // Another client connection gets its own: a sign-in on the first must not carry it.
    let mut other = H1::open(&proxy, addr.port()).await?;
    assert_eq!(other.get("/other").await?.0, 200);
    assert_eq!(connections.load(Ordering::SeqCst), 2);
    proxy.shutdown().await;
    Ok(())
}

async fn h2_origin(stream: ServerStream, _number: usize) {
    let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
        .serve_connection(
            TokioIo::new(stream),
            service_fn(|_: Request<hyper::body::Incoming>| async {
                tokio::time::sleep(Duration::from_millis(50)).await;
                Ok::<_, std::convert::Infallible>(Response::new(Full::new(Bytes::from("ok"))))
            }),
        )
        .await;
}

#[tokio::test]
async fn concurrent_requests_share_an_http2_upstream_connection() -> TestResult {
    let (addr, connections) = origin(b"h2", h2_origin).await?;
    let store = WorkspaceStore::open_in_memory()?;
    let (proxy, _) = listener("reuse-h2", &store, 1 << 20, ProxyStartOptions::default()).await?;
    let sender = h2(&proxy, addr.port()).await?;
    let requests = (0..20).map(|n| {
        let mut sender = sender.clone();
        let uri = format!("https://localhost:{}/{n}", addr.port());
        async move {
            let req = Request::get(uri).body(Full::new(Bytes::new()))?;
            let resp = sender.send_request(req).await?;
            Ok::<_, Box<dyn std::error::Error>>(resp.into_body().collect().await?.to_bytes())
        }
    });
    for body in futures_util::future::join_all(requests).await {
        assert_eq!(body?, "ok");
    }
    assert_eq!(connections.load(Ordering::SeqCst), 1);
    proxy.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn concurrent_requests_to_an_http1_server_are_all_answered_and_then_reused() -> TestResult {
    let (addr, connections) = origin(b"http/1.1", |mut stream, _| async move {
        while read_request(&mut stream).await.is_some() {
            tokio::time::sleep(Duration::from_millis(100)).await;
            if stream.write_all(OK).await.is_err() {
                break;
            }
        }
    })
    .await?;
    let store = WorkspaceStore::open_in_memory()?;
    let (proxy, _) = listener("reuse-burst", &store, 1 << 20, ProxyStartOptions::default()).await?;
    let sender = h2(&proxy, addr.port()).await?;
    let mut first_burst = 0;
    for round in 0..2 {
        let requests = (0..8).map(|n| {
            let mut sender = sender.clone();
            let uri = format!("https://localhost:{}/{round}/{n}", addr.port());
            async move {
                let req = Request::get(uri).body(Full::new(Bytes::new()))?;
                let resp = sender.send_request(req).await?;
                Ok::<_, Box<dyn std::error::Error>>(resp.into_body().collect().await?.to_bytes())
            }
        });
        for body in futures_util::future::join_all(requests).await {
            assert_eq!(body?, "ok");
        }
        if round == 0 {
            first_burst = connections.load(Ordering::SeqCst);
        }
    }
    assert!(first_burst <= 8, "{first_burst}");
    assert_eq!(
        connections.load(Ordering::SeqCst),
        first_burst,
        "the second burst opens none"
    );
    proxy.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn a_server_that_closes_after_each_answer_is_dialled_again() -> TestResult {
    // One says so, the other just closes.
    for (tag, answer) in [
        (
            "said",
            &b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nok"[..],
        ),
        ("unsaid", OK),
    ] {
        let (addr, connections) = origin(b"http/1.1", move |mut stream, _| async move {
            if read_request(&mut stream).await.is_some() {
                let _ = stream.write_all(answer).await;
                let _ = stream.shutdown().await;
            }
        })
        .await?;
        let store = WorkspaceStore::open_in_memory()?;
        let (proxy, _) = listener(tag, &store, 1 << 20, ProxyStartOptions::default()).await?;
        for _ in 0..3 {
            // The client's own connection may be told to close with the server's.
            let mut client = H1::open(&proxy, addr.port()).await?;
            assert_eq!(client.get("/").await?.0, 200, "{tag}");
        }
        let mut client = H1::open(&proxy, addr.port()).await?;
        assert_eq!(client.get("/a").await?.0, 200, "{tag}");
        if tag == "unsaid" {
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert_eq!(client.get("/b").await?.0, 200, "closed while idle");
            assert_eq!(connections.load(Ordering::SeqCst), 5);
        }
        proxy.shutdown().await;
    }
    Ok(())
}

#[tokio::test]
async fn a_post_the_server_may_have_read_is_not_sent_again() -> TestResult {
    let posts = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&posts);
    let (addr, connections) = origin(b"http/1.1", move |mut stream, _| {
        let seen = Arc::clone(&seen);
        async move {
            while let Some(head) = read_request(&mut stream).await {
                if head.starts_with("POST") {
                    seen.fetch_add(1, Ordering::SeqCst);
                    break;
                }
                let _ = stream.write_all(OK).await;
            }
        }
    })
    .await?;
    let store = WorkspaceStore::open_in_memory()?;
    let (proxy, _) = listener("once", &store, 1 << 20, ProxyStartOptions::default()).await?;
    let mut client = H1::open(&proxy, addr.port()).await?;
    assert_eq!(client.get("/").await?.0, 200);
    let resp = client.request("POST", "/pay", &[]).await?;
    assert_eq!(resp.status().as_u16(), 502);
    assert_eq!(posts.load(Ordering::SeqCst), 1);
    assert_eq!(connections.load(Ordering::SeqCst), 1);
    proxy.shutdown().await;
    Ok(())
}

/// Signs a connection in over three requests, as NTLM does: the last is accepted only on the
/// connection that sent the challenge, and that connection stays signed in.
async fn ntlm(mut stream: ServerStream, number: usize) {
    let mut challenged = false;
    let mut signed_in = false;
    while let Some(head) = read_request(&mut stream).await {
        signed_in |= challenged && head.contains("NTLM type3");
        let answer = if signed_in {
            format!("HTTP/1.1 200 OK\r\nX-Connection: {number}\r\nContent-Length: 2\r\n\r\nok")
        } else if head.contains("NTLM type1") {
            challenged = true;
            format!(
                "HTTP/1.1 401 Unauthorized\r\nX-Connection: {number}\r\nWWW-Authenticate: NTLM challenge{number}\r\nContent-Length: 0\r\n\r\n"
            )
        } else {
            format!(
                "HTTP/1.1 401 Unauthorized\r\nX-Connection: {number}\r\nWWW-Authenticate: NTLM\r\nContent-Length: 6\r\n\r\ndenied"
            )
        };
        if stream.write_all(answer.as_bytes()).await.is_err() {
            break;
        }
    }
}

/// One request and, of its answer, the status and the upstream connection that served it.
async fn over(client: &mut H1, auth: &str) -> Result<(u16, String), Box<dyn std::error::Error>> {
    let resp = client
        .request("GET", "/", &[("authorization", auth)])
        .await?;
    let status = resp.status().as_u16();
    let connection = resp.headers()["x-connection"].to_str()?.to_string();
    resp.into_body().collect().await?;
    Ok((status, connection))
}

#[tokio::test]
async fn an_ntlm_sign_in_stays_on_one_connection_and_to_one_client() -> TestResult {
    let (addr, connections) = origin(b"http/1.1", ntlm).await?;
    let store = WorkspaceStore::open_in_memory()?;
    let (proxy, _) = listener("ntlm", &store, 1 << 20, ProxyStartOptions::default()).await?;
    let mut client = H1::open(&proxy, addr.port()).await?;
    for (auth, expected) in [
        ("", 401),
        ("NTLM type1", 401),
        ("NTLM type3", 200),
        ("", 200),
    ] {
        assert_eq!(
            over(&mut client, auth).await?,
            (expected, "1".into()),
            "{auth}"
        );
    }
    // Its idle connection is signed in; another client must not be sent on it.
    let mut other = H1::open(&proxy, addr.port()).await?;
    assert_eq!(over(&mut other, "").await?, (401, "2".into()));
    assert_eq!(over(&mut other, "NTLM type3").await?, (401, "2".into()));
    assert_eq!(over(&mut client, "").await?, (200, "1".into()));
    assert_eq!(connections.load(Ordering::SeqCst), 2);
    proxy.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn a_settings_change_stops_reuse_at_once() -> TestResult {
    let (addr, connections) = origin(b"http/1.1", keep_alive).await?;
    let store = WorkspaceStore::open_in_memory()?;
    let (proxy, _) = listener("changed", &store, 1 << 20, ProxyStartOptions::default()).await?;
    let mut client = H1::open(&proxy, addr.port()).await?;
    client.get("/1").await?;
    proxy.update_scope(scope());
    client.get("/2").await?;
    assert_eq!(connections.load(Ordering::SeqCst), 2, "scope");
    proxy.update_upstream(Upstream::default())?;
    client.get("/3").await?;
    assert_eq!(connections.load(Ordering::SeqCst), 3, "upstream settings");
    client.get("/4").await?;
    assert_eq!(connections.load(Ordering::SeqCst), 3);
    proxy.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn a_host_denied_between_two_requests_is_not_reached_on_the_kept_connection() -> TestResult {
    let requests = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&requests);
    let (addr, _) = origin(b"http/1.1", move |mut stream, _| {
        let seen = Arc::clone(&seen);
        async move {
            while read_request(&mut stream).await.is_some() {
                seen.fetch_add(1, Ordering::SeqCst);
                let _ = stream.write_all(OK).await;
            }
        }
    })
    .await?;
    let store = WorkspaceStore::open_in_memory()?;
    let (proxy, _) = listener("denied", &store, 1 << 20, ProxyStartOptions::default()).await?;
    let mut client = H1::open(&proxy, addr.port()).await?;
    assert_eq!(client.get("/1").await?.0, 200);
    proxy.update_scope(
        ScopePolicy::new(
            vec!["localhost".to_string()],
            vec!["localhost".to_string()],
            true,
        )
        .for_operator(),
    );
    assert_eq!(client.get("/2").await?.0, 403);
    assert_eq!(requests.load(Ordering::SeqCst), 1);
    proxy.shutdown().await;
    Ok(())
}

/// An HTTP upstream proxy that tunnels every `CONNECT` to `origin` and counts them.
async fn connect_proxy(
    origin: std::net::SocketAddr,
) -> Result<(u16, Arc<AtomicUsize>), Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let tunnels = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&tunnels);
    tokio::spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            let counted = Arc::clone(&counted);
            tokio::spawn(async move {
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    head.push(client.read_u8().await?);
                }
                assert!(head.starts_with(b"CONNECT "));
                let mut target = TcpStream::connect(origin).await?;
                counted.fetch_add(1, Ordering::SeqCst);
                client
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await?;
                tokio::io::copy_bidirectional(&mut client, &mut target).await?;
                std::io::Result::Ok(())
            });
        }
    });
    Ok((port, tunnels))
}

#[tokio::test]
async fn a_request_held_while_an_upstream_proxy_is_added_goes_through_it() -> TestResult {
    let (addr, connections) = origin(b"http/1.1", keep_alive).await?;
    let (proxy_port, tunnels) = connect_proxy(addr).await?;
    let store = WorkspaceStore::open_in_memory()?;
    let (proxy, _) = listener("held-route", &store, 1 << 20, ProxyStartOptions::default()).await?;
    let mut client = H1::open(&proxy, addr.port()).await?;
    assert_eq!(client.get("/direct").await?.0, 200);

    proxy.intercept.set_enabled(true);
    let held = tokio::spawn(async move {
        let answer = client.get("/held").await.map(|(status, _)| status);
        answer.map_err(|err| err.to_string())
    });
    tokio::time::timeout(Duration::from_secs(10), async {
        while !proxy
            .intercept
            .list_pending()
            .iter()
            .any(|p| p.phase == InterceptPhase::Request)
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await?;
    let settings = ListenerSettings {
        upstream_rules: vec![UpstreamRuleSetting {
            id: "corp".to_string(),
            enabled: true,
            destination: "*".to_string(),
            kind: UpstreamKind::Http,
            proxy_host: "127.0.0.1".to_string(),
            proxy_port,
            username: String::new(),
            proxy_ca: String::new(),
        }],
        ..ListenerSettings::default()
    };
    proxy.update_upstream(settings.save(&store, SecretChanges::default())?)?;
    proxy.intercept.forward_all();

    assert_eq!(held.await??, 200);
    assert_eq!(tunnels.load(Ordering::SeqCst), 1, "sent through the proxy");
    assert_eq!(
        connections.load(Ordering::SeqCst),
        2,
        "not on the direct one"
    );
    proxy.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn an_asset_rule_added_between_two_requests_applies_to_the_kept_connection() -> TestResult {
    let requests = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&requests);
    let (addr, _) = origin(b"http/1.1", move |mut stream, _| {
        let seen = Arc::clone(&seen);
        async move {
            while read_request(&mut stream).await.is_some() {
                seen.fetch_add(1, Ordering::SeqCst);
                let _ = stream.write_all(OK).await;
            }
        }
    })
    .await?;
    let store = WorkspaceStore::open_in_memory()?;
    let (proxy, _) = listener("blocked", &store, 1 << 20, ProxyStartOptions::default()).await?;
    let mut client = H1::open(&proxy, addr.port()).await?;
    assert_eq!(client.get("/1").await?.0, 200);
    proxy.update_pipeline(ProxyPipelineControls::default().with_intercept_rules(vec![
        AssetInterceptRule {
            id: "block".to_string(),
            name: "Block".to_string(),
            enabled: true,
            match_kind: AssetMatchKind::Host,
            pattern: "localhost".to_string(),
            action: AssetInterceptAction::Block,
        },
    ]));
    assert_eq!(client.get("/2").await?.0, 403);
    assert_eq!(requests.load(Ordering::SeqCst), 1);
    proxy.shutdown().await;
    Ok(())
}

/// What an origin was sent: the connection's number and the request line.
type Sent = Arc<std::sync::Mutex<Vec<(usize, String)>>>;

fn noted(sent: &Sent) -> Vec<(usize, String)> {
    sent.lock().map(|s| s.clone()).unwrap_or_default()
}

/// An origin whose first connection answers one request, then reads the next and closes after
/// writing `last`: what a browser meets when a server gives up on an idle connection just as
/// the request arrives.
async fn gives_up(
    last: &'static [u8],
) -> Result<(std::net::SocketAddr, Sent), Box<dyn std::error::Error>> {
    let sent = Sent::default();
    let log = Arc::clone(&sent);
    let (addr, _) = origin(b"http/1.1", move |mut stream, number| {
        let log = Arc::clone(&log);
        async move {
            let mut answered = 0;
            while let Some(head) = read_request(&mut stream).await {
                let line = head.lines().next().unwrap_or_default().to_string();
                if let Ok(mut log) = log.lock() {
                    log.push((number, line));
                }
                if number == 1 && answered == 1 {
                    let _ = stream.write_all(last).await;
                    let _ = stream.shutdown().await;
                    break;
                }
                let _ = stream.write_all(OK).await;
                answered += 1;
            }
        }
    })
    .await?;
    Ok((addr, sent))
}

#[tokio::test]
async fn a_kept_connection_that_closes_under_a_get_is_tried_once_more() -> TestResult {
    let (addr, sent) = gives_up(b"").await?;
    let store = WorkspaceStore::open_in_memory()?;
    let (proxy, _) = listener("race", &store, 1 << 20, ProxyStartOptions::default()).await?;
    let mut client = H1::open(&proxy, addr.port()).await?;
    assert_eq!(client.get("/1").await?.0, 200);
    assert_eq!(client.get("/2").await?.0, 200);
    assert_eq!(
        noted(&sent),
        [
            (1, "GET /1 HTTP/1.1".to_string()),
            (1, "GET /2 HTTP/1.1".to_string()),
            (2, "GET /2 HTTP/1.1".to_string()),
        ]
    );
    let rows = store.list_traffic(10)?;
    assert_eq!(rows.len(), 2, "one row for each request");
    assert!(
        rows[0].state_reason.starts_with("sent twice: "),
        "{}",
        rows[0].state_reason
    );
    assert_eq!(rows[1].state_reason, "");
    proxy.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn nothing_that_may_have_done_something_is_sent_twice() -> TestResult {
    const NONE: &[(&str, &str)] = &[];
    // A POST without a body, a GET whose answer had begun, and GETs that ask for a change.
    for (tag, method, path, headers, last) in [
        ("race-post", "POST", "/2", NONE, &b""[..]),
        ("race-begun", "GET", "/2", NONE, &b"HTTP/1.1 2"[..]),
        ("race-query", "GET", "/2?_method=DELETE", NONE, &b""[..]),
        (
            "race-graphql",
            "GET",
            "/2?query=mutation%7Bban%7D",
            NONE,
            &b""[..],
        ),
        (
            "race-header",
            "GET",
            "/2",
            &[("X-HTTP-Method-Override", "PUT")][..],
            &b""[..],
        ),
    ] {
        let (addr, sent) = gives_up(last).await?;
        let store = WorkspaceStore::open_in_memory()?;
        let (proxy, _) = listener(tag, &store, 1 << 20, ProxyStartOptions::default()).await?;
        let mut client = H1::open(&proxy, addr.port()).await?;
        assert_eq!(client.get("/1").await?.0, 200);
        let resp = client.request(method, path, headers).await?;
        assert_eq!(resp.status().as_u16(), 502, "{tag}");
        assert_eq!(noted(&sent).len(), 2, "{tag}: {:?}", noted(&sent));
        proxy.shutdown().await;
    }
    Ok(())
}

#[tokio::test]
async fn a_new_connection_that_closes_is_not_tried_again() -> TestResult {
    let (addr, connections) = origin(b"http/1.1", |mut stream, _| async move {
        let _ = read_request(&mut stream).await;
    })
    .await?;
    let store = WorkspaceStore::open_in_memory()?;
    let (proxy, _) = listener("fresh", &store, 1 << 20, ProxyStartOptions::default()).await?;
    let mut client = H1::open(&proxy, addr.port()).await?;
    assert_eq!(client.get("/").await?.0, 502);
    assert_eq!(connections.load(Ordering::SeqCst), 1);
    proxy.shutdown().await;
    Ok(())
}

/// Serves every stream of `stream` with `ok`, except that the `refuse`th one (from 1) is reset
/// as not processed.
async fn h2_refusing(stream: ServerStream, refuse: usize) -> Result<(), h2::Error> {
    let mut conn = h2::server::handshake(stream).await?;
    let mut streams = 0;
    while let Some(accepted) = conn.accept().await {
        let (_, mut respond) = accepted?;
        streams += 1;
        if streams == refuse {
            respond.send_reset(h2::Reason::REFUSED_STREAM);
        } else {
            respond
                .send_response(Response::new(()), false)?
                .send_data(Bytes::from_static(b"ok"), true)?;
        }
    }
    Ok(())
}

/// Speaks just enough HTTP/2 to answer one request and meet the next with a `GOAWAY` that says
/// it was not processed.
async fn h2_going_away(mut stream: ServerStream) -> std::io::Result<()> {
    let mut preface = [0; 24];
    stream.read_exact(&mut preface).await?;
    // SETTINGS.
    stream.write_all(&[0, 0, 0, 4, 0, 0, 0, 0, 0]).await?;
    let mut requests = 0;
    loop {
        let mut frame = [0; 9];
        stream.read_exact(&mut frame).await?;
        let length = u32::from_be_bytes([0, frame[0], frame[1], frame[2]]);
        let mut payload = vec![0; length as usize];
        stream.read_exact(&mut payload).await?;
        let (kind, flags) = (frame[3], frame[4]);
        if kind == 4 && flags & 1 == 0 {
            stream.write_all(&[0, 0, 0, 4, 1, 0, 0, 0, 0]).await?;
        }
        if kind == 1 {
            requests += 1;
            if requests == 1 {
                // `:status: 200`, ending the stream.
                stream.write_all(&[0, 0, 1, 1, 5, 0, 0, 0, 1, 0x88]).await?;
            } else {
                // Last stream 1, no error.
                stream
                    .write_all(&[0, 0, 8, 7, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0])
                    .await?;
            }
        }
    }
}

#[tokio::test]
async fn what_http2_says_it_did_not_process_is_sent_again_whatever_the_method() -> TestResult {
    for goaway in [false, true] {
        let (addr, connections) = origin(b"h2", move |stream, number| async move {
            if goaway && number == 1 {
                let _ = h2_going_away(stream).await;
            } else {
                let _ = h2_refusing(stream, if number == 1 { 2 } else { 0 }).await;
            }
        })
        .await?;
        let store = WorkspaceStore::open_in_memory()?;
        let (proxy, _) =
            listener("unprocessed", &store, 1 << 20, ProxyStartOptions::default()).await?;
        let mut client = H1::open(&proxy, addr.port()).await?;
        for _ in 0..2 {
            let resp = client.request("POST", "/pay", &[]).await?;
            assert_eq!(resp.status().as_u16(), 200, "goaway: {goaway}");
            resp.into_body().collect().await?;
        }
        assert_eq!(connections.load(Ordering::SeqCst), 2, "goaway: {goaway}");
        proxy.shutdown().await;
    }
    Ok(())
}

/// Not a check: prints the connections and time 300 HTTPS requests on one client connection
/// take. `cargo nextest run -p proxy --release --run-ignored all -E 'test(measure_reuse)' --no-capture`
#[tokio::test(flavor = "multi_thread")]
#[ignore = "a measurement"]
async fn measure_reuse() -> TestResult {
    let (addr, connections) = origin(b"http/1.1", keep_alive).await?;
    let store = WorkspaceStore::open_in_memory()?;
    let (proxy, _) = listener("measure", &store, 1 << 20, ProxyStartOptions::default()).await?;
    let mut client = H1::open(&proxy, addr.port()).await?;
    let started = std::time::Instant::now();
    for n in 0..300 {
        assert_eq!(client.get(&format!("/{n}")).await?.0, 200);
    }
    println!(
        "300 requests: {} upstream connections, {:?}",
        connections.load(Ordering::SeqCst),
        started.elapsed()
    );
    proxy.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn a_request_that_failed_on_both_sends_says_it_went_twice() -> TestResult {
    let (addr, connections) = origin(b"http/1.1", |mut stream, number| async move {
        let mut answered = 0;
        while read_request(&mut stream).await.is_some() {
            if number > 1 || answered == 1 {
                break;
            }
            let _ = stream.write_all(OK).await;
            answered += 1;
        }
    })
    .await?;
    let store = WorkspaceStore::open_in_memory()?;
    let (proxy, _) = listener("twice", &store, 1 << 20, ProxyStartOptions::default()).await?;
    let mut client = H1::open(&proxy, addr.port()).await?;
    assert_eq!(client.get("/1").await?.0, 200);
    assert_eq!(client.get("/2").await?.0, 502);
    assert_eq!(connections.load(Ordering::SeqCst), 2);
    let row = &store.list_traffic(1)?[0];
    assert!(
        row.state_reason.contains("sent twice: "),
        "{}",
        row.state_reason
    );
    proxy.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn a_host_withdrawn_while_the_second_connection_opens_is_not_sent_to() -> TestResult {
    let sent = Sent::default();
    let log = Arc::clone(&sent);
    let proxy: Arc<std::sync::OnceLock<ProxyInFolder>> = Arc::default();
    let running = Arc::clone(&proxy);
    let (addr, _) = origin_after(
        b"http/1.1",
        move |number| {
            if number == 2
                && let Some(proxy) = running.get()
            {
                proxy.update_scope(
                    ScopePolicy::new(vec![], vec!["localhost".to_string()], true).for_operator(),
                );
            }
        },
        move |mut stream, number| {
            let log = Arc::clone(&log);
            async move {
                let mut answered = 0;
                while let Some(head) = read_request(&mut stream).await {
                    if let Ok(mut log) = log.lock() {
                        log.push((number, head.lines().next().unwrap_or_default().to_string()));
                    }
                    if answered == 1 {
                        break;
                    }
                    let _ = stream.write_all(OK).await;
                    answered += 1;
                }
            }
        },
    )
    .await?;
    let store = WorkspaceStore::open_in_memory()?;
    let (started, _) = listener("withdrawn", &store, 1 << 20, ProxyStartOptions::default()).await?;
    let proxy = proxy.get_or_init(|| started);
    let mut client = H1::open(proxy, addr.port()).await?;
    assert_eq!(client.get("/1").await?.0, 200);
    assert_eq!(client.get("/2").await?.0, 502);
    assert_eq!(noted(&sent).len(), 2, "{:?}", noted(&sent));
    Ok(())
}

#[tokio::test]
async fn a_connection_that_has_answered_nothing_is_not_taken_for_a_kept_one() -> TestResult {
    // Reads two requests, sharing one connection, and drops it.
    let (addr, connections) = origin(b"h2", |stream, _| async move {
        let Ok(mut conn) = h2::server::handshake(stream).await else {
            return;
        };
        let _first = conn.accept().await;
        let _second = conn.accept().await;
    })
    .await?;
    let store = WorkspaceStore::open_in_memory()?;
    let (proxy, _) = listener("unproven", &store, 1 << 20, ProxyStartOptions::default()).await?;
    let tls = crate::mitm_client::connect(&proxy, addr.port(), b"h2").await?;
    let (mut sender, conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls)).await?;
    tokio::spawn(conn);
    let request = |path: &str| {
        Request::get(format!("https://localhost:{}{path}", addr.port()))
            .body(Full::new(Bytes::new()))
    };
    let (mut other, one, two) = (sender.clone(), request("/1")?, request("/2")?);
    let both = async { tokio::join!(sender.send_request(one), other.send_request(two)) };
    let (one, two) = tokio::time::timeout(Duration::from_secs(20), both).await?;
    assert_eq!((one?.status().as_u16(), two?.status().as_u16()), (502, 502));
    assert_eq!(connections.load(Ordering::SeqCst), 1);
    proxy.shutdown().await;
    Ok(())
}

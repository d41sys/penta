//! Browser crawl against a local app with script-built pages, a fetch call and DOM sinks.
//! Needs a Chromium-family browser; the test returns early when none is installed.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use domain::{BlobStore, EventBus, TrafficTool, WorkspaceStore};
use http_body_util::Full;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use policy::{EgressPacer, NoiseProfile, PaceConfig, ScopePolicy};
use proxy::browser::{
    Browser, BrowserCrawlConfig, BrowserCrawlEvent, browser_crawl, find_chromium,
};
use proxy::intruder::{AttackContext, AttackControl};
use proxy::{ProxyConfig, ProxyStartOptions, start_proxy, start_proxy_with_options};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use crate::mitm_client;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const HOME: &str = r#"<!doctype html><title>Home</title>
<div id="out"></div>
<a href="/page2?q=hello">next</a>
<a href="http://out-of-scope.invalid/">elsewhere</a>
<button onclick="fetch('/api/more')">Load more</button>
<button onclick="fetch('/api/delete', { method: 'POST' })">Delete account</button>
<script>
  document.getElementById("out").innerHTML = decodeURIComponent(location.hash.slice(1));
  fetch("/api/data?x=1", { headers: { "X-Requested-With": "fetch" } });
</script>"#;

const PAGE2: &str = r#"<!doctype html><title>Two</title>
<script>document.write(new URLSearchParams(location.search).get("q"));</script>
<form action="/login" method="post"><input name="user"><input name="pass" type="password"></form>"#;

async fn start_app() -> Result<SocketAddr, Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| async move {
                    let (ctype, body) = match req.uri().path() {
                        "/" => ("text/html", HOME),
                        "/page2" => ("text/html", PAGE2),
                        "/api/data" => ("application/json", r#"{"ok":true}"#),
                        _ => ("text/plain", "missing"),
                    };
                    Ok::<_, Infallible>(
                        Response::builder()
                            .header("content-type", ctype)
                            .body(Full::new(Bytes::from(body)))
                            .unwrap_or_default(),
                    )
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    Ok(addr)
}

#[tokio::test]
async fn crawl_runs_scripts_captures_fetch_and_reports_dom_sinks() -> TestResult {
    let Some(chrome) = find_chromium() else {
        eprintln!("no Chromium-family browser installed; skipping");
        return Ok(());
    };
    let addr = start_app().await?;
    let profile = tempfile::tempdir()?;
    let browser = Browser::launch(&chrome, profile.path(), &[]).await?;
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
    let mut dom_events = 0;
    let report = browser_crawl(
        &browser,
        &[format!("http://{addr}/")],
        &BrowserCrawlConfig::default(),
        ctx,
        &AttackControl::default(),
        |event| {
            if matches!(event, BrowserCrawlEvent::DomHit { .. }) {
                dom_events += 1;
            }
        },
    )
    .await?;
    browser.close().await;

    let pages: Vec<&str> = report.pages.iter().map(|p| p.url.as_str()).collect();
    assert_eq!(
        pages,
        [
            format!("http://{addr}/"),
            format!("http://{addr}/page2?q=hello")
        ],
        "canaries never leak into crawled URLs"
    );
    assert_eq!(report.skipped_out_of_scope, 1);
    let fetch = report
        .script_requests
        .iter()
        .find(|r| r.url == format!("http://{addr}/api/data?x=1"))
        .ok_or("fetch call not captured")?;
    assert_eq!(
        (fetch.method.as_str(), fetch.kind.as_str()),
        ("GET", "Fetch")
    );
    assert_eq!(
        fetch.headers.get("X-Requested-With").map(String::as_str),
        Some("fetch")
    );
    assert!(
        report
            .forms
            .iter()
            .any(|f| f.action == format!("http://{addr}/login")
                && f.method == "POST"
                && f.fields == ["user", "pass"])
    );

    let hit = |sink: &str, source: &str| {
        report
            .dom_hits
            .iter()
            .find(|h| h.sink == sink && h.source == source)
    };
    let fragment = hit("innerHTML", "URL fragment").ok_or("fragment -> innerHTML not reported")?;
    assert!(fragment.unencoded.contains('<'), "{fragment:?}");
    assert!(
        hit("document.write", "URL query").is_some(),
        "{:?}",
        report.dom_hits
    );
    assert_eq!(dom_events, report.dom_hits.len());
    assert_eq!(store.list_findings()?.len(), report.dom_hits.len());
    Ok(())
}

#[tokio::test]
async fn clicking_reaches_interaction_calls_but_skips_destructive_buttons() -> TestResult {
    let Some(chrome) = find_chromium() else {
        eprintln!("no Chromium-family browser installed; skipping");
        return Ok(());
    };
    let addr = start_app().await?;
    let profile = tempfile::tempdir()?;
    let browser = Browser::launch(&chrome, profile.path(), &[]).await?;
    let policy = ScopePolicy::new(vec![addr.to_string()], vec![], true);
    let pacer = EgressPacer::from_profile(NoiseProfile::Off);
    let store = WorkspaceStore::open_in_memory()?;
    let ctx = AttackContext {
        policy: &policy,
        pacer: &pacer,
        store: &store,
        blobs: None,
        bus: None,
        sessions: None,
    };
    let config = BrowserCrawlConfig {
        max_depth: 0,
        click_elements: true,
        dom_hooks: false,
        ..BrowserCrawlConfig::default()
    };
    let report = browser_crawl(
        &browser,
        &[format!("http://{addr}/")],
        &config,
        ctx,
        &AttackControl::default(),
        |_| {},
    )
    .await?;
    browser.close().await;

    let urls: Vec<&str> = report
        .script_requests
        .iter()
        .map(|r| r.url.as_str())
        .collect();
    assert!(
        urls.contains(&format!("http://{addr}/api/more").as_str()),
        "{urls:?}"
    );
    assert!(!urls.iter().any(|u| u.ends_with("/api/delete")), "{urls:?}");
    assert!(report.dom_hits.is_empty());
    Ok(())
}

/// A page may load from an HTTPS server the proxy does not decrypt, so whatever Penta added to
/// the browser's requests would be seen there.
#[tokio::test]
async fn what_a_crawled_page_loads_is_requested_without_a_mark_of_penta() -> TestResult {
    let Some(chrome) = find_chromium() else {
        eprintln!("no Chromium-family browser installed; skipping");
        return Ok(());
    };
    let (heads_tx, mut heads) = tokio::sync::mpsc::unbounded_channel();
    let origin = |name: &'static str| {
        let heads = heads_tx.clone();
        mitm_client::origin(b"http/1.1", move |mut stream, _| {
            let heads = heads.clone();
            async move {
                while let Some(head) = mitm_client::read_request(&mut stream).await {
                    let _ = heads.send((name, head));
                    let _ = stream
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                        .await;
                }
            }
        })
    };
    let (inside, _) = origin("inside").await?;
    let (outside, _) = origin("outside").await?;
    let app = TcpListener::bind("127.0.0.1:0").await?;
    let addr = app.local_addr()?;
    let page = format!(
        "<img src='https://localhost:{}/in.png'><img src='https://localhost:{}/out.png'>",
        inside.port(),
        outside.port()
    );
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = app.accept().await {
            let mut head = [0_u8; 4096];
            let _ = stream.read(&mut head).await;
            let _ = stream
                .write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\
                         Connection: close\r\n\r\n{page}",
                        page.len()
                    )
                    .as_bytes(),
                )
                .await;
        }
    });

    let policy = ScopePolicy::new(
        vec![addr.to_string(), format!("localhost:{}", inside.port())],
        vec![],
        true,
    );
    let store = WorkspaceStore::open_in_memory()?;
    let blobs = tempfile::tempdir()?;
    let proxy = start_proxy_with_options(
        ProxyConfig {
            listen_addr: "127.0.0.1:0".into(),
            ..ProxyConfig::default()
        },
        policy.clone().for_operator(),
        store.clone(),
        BlobStore::open(blobs.path())?,
        EventBus::new(),
        "crawl-unseen",
        ProxyStartOptions::default().with_passthrough_out_of_scope(true),
    )
    .await?;
    proxy.intercept.set_enabled(true);
    let listener = proxy.crawler_listener().await?;
    let profile = tempfile::tempdir()?;
    let flags = [
        format!("--proxy-server=http://{}", listener.addr),
        "--proxy-bypass-list=<-loopback>".to_string(),
        "--ignore-certificate-errors".to_string(),
    ];
    let browser = Browser::launch(&chrome, profile.path(), &flags).await?;
    let pacer = EgressPacer::from_profile(NoiseProfile::Off);
    let crawl_store = WorkspaceStore::open_in_memory()?;
    let ctx = AttackContext {
        policy: &policy,
        pacer: &pacer,
        store: &crawl_store,
        blobs: None,
        bus: None,
        sessions: None,
    };
    browser_crawl(
        &browser,
        &[format!("http://{addr}/")],
        &BrowserCrawlConfig::default(),
        ctx,
        &AttackControl::default(),
        |_| {},
    )
    .await?;
    browser.close().await;
    proxy.shutdown().await;

    let mut reached = std::collections::BTreeSet::new();
    while let Ok((name, head)) = heads.try_recv() {
        reached.insert(name);
        assert!(!head.to_lowercase().contains("penta"), "{name}: {head}");
    }
    assert_eq!(
        reached.into_iter().collect::<Vec<_>>(),
        ["inside", "outside"]
    );
    // Read through its TLS, still known as the crawler's; what passed through has no row.
    let traffic = store.list_traffic(50)?;
    assert!(traffic.iter().any(|t| t.path == "/in.png"), "{traffic:?}");
    assert!(!traffic.iter().any(|t| t.path == "/out.png"), "{traffic:?}");
    assert!(traffic.iter().all(|t| t.tool == TrafficTool::Crawler));
    Ok(())
}

/// The answer of the proxy listening at `via` to a request with these lines.
async fn send_via(via: SocketAddr, lines: &str) -> std::io::Result<String> {
    let mut stream = tokio::net::TcpStream::connect(via).await?;
    stream
        .write_all(format!("{lines}Connection: close\r\n\r\n").as_bytes())
        .await?;
    let mut answer = String::new();
    stream.read_to_string(&mut answer).await?;
    Ok(answer)
}

async fn get_via(via: SocketAddr, url: &str) -> std::io::Result<String> {
    let host = url.trim_start_matches("http://").trim_end_matches('/');
    send_via(via, &format!("GET {url} HTTP/1.1\r\nHost: {host}\r\n")).await
}

/// What Penta's own SOCKS5 listener answers to a CONNECT for `target`.
async fn socks5_reply(socks: SocketAddr, target: SocketAddr) -> std::io::Result<u8> {
    let mut stream = tokio::net::TcpStream::connect(socks).await?;
    stream.write_all(&[5, 1, 0]).await?;
    stream.read_exact(&mut [0; 2]).await?;
    let [hi, lo] = target.port().to_be_bytes();
    stream
        .write_all(&[5, 1, 0, 1, 127, 0, 0, 1, hi, lo])
        .await?;
    let mut reply = [0; 10];
    stream.read_exact(&mut reply).await?;
    Ok(reply[1])
}

/// The proxy may reach the SOCKS5 listener, so that must not lead to the crawl port either.
#[tokio::test]
async fn socks5_does_not_relay_to_a_crawl_port() -> TestResult {
    let app = start_app().await?;
    let scope = ScopePolicy::new(vec!["127.0.0.1".to_string()], vec![], true).for_operator();
    let blobs = tempfile::tempdir()?;
    let proxy = start_proxy(
        ProxyConfig {
            listen_addr: "127.0.0.1:0".into(),
            ..ProxyConfig::default()
        },
        scope.clone(),
        WorkspaceStore::open_in_memory()?,
        BlobStore::open(blobs.path())?,
        EventBus::new(),
        "crawl-socks",
    )
    .await?;
    let socks = proxy::start_socks5_proxy(
        "127.0.0.1:0",
        std::sync::Arc::new(scope),
        proxy::Upstream::direct(),
        EventBus::new(),
    )
    .await?;
    let listener = proxy.crawler_listener().await?;
    assert_eq!(socks5_reply(socks.listen_addr, app).await?, 0);
    assert_eq!(socks5_reply(socks.listen_addr, listener.addr).await?, 2);
    proxy.shutdown().await;
    Ok(())
}

/// A confined command may use the proxy's port only, so that must not lead to the crawl port.
#[tokio::test]
async fn the_proxy_does_not_relay_to_a_crawl_port() -> TestResult {
    for in_scope in [false, true] {
        let app = start_app().await?;
        let mut allow = vec![app.to_string()];
        if in_scope {
            allow.extend(["127.0.0.1".to_string(), "localhost".to_string()]);
        }
        let store = WorkspaceStore::open_in_memory()?;
        let blobs = tempfile::tempdir()?;
        let proxy = start_proxy_with_options(
            ProxyConfig {
                listen_addr: "127.0.0.1:0".into(),
                ..ProxyConfig::default()
            },
            ScopePolicy::new(allow, vec![], true).for_operator(),
            store.clone(),
            BlobStore::open(blobs.path())?,
            EventBus::new(),
            "crawl-relay",
            ProxyStartOptions::default().with_passthrough_out_of_scope(true),
        )
        .await?;
        let listener = proxy.crawler_listener().await?;
        let port = listener.addr.port();
        for host in ["127.0.0.1", "localhost"] {
            for request in [
                format!("GET http://{host}:{port}/ HTTP/1.1\r\nHost: {app}\r\n"),
                format!("GET http://{host}:{port}/ HTTP/1.1\r\nHost: {host}:{port}\r\n"),
                format!(
                    "GET http://{host}:{port}/ HTTP/1.1\r\nHost: {host}:{port}\r\n\
                     Upgrade: websocket\r\nConnection: Upgrade\r\n"
                ),
            ] {
                let answer = send_via(proxy.addr, &request).await?;
                assert!(answer.contains("browser crawl"), "{request}: {answer}");
            }
            if !in_scope {
                let request = format!("CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n");
                let answer = send_via(proxy.addr, &request).await?;
                assert!(answer.contains("browser crawl"), "{request}: {answer}");
            }
        }
        assert!(
            store
                .list_traffic(50)?
                .iter()
                .all(|t| t.tool != TrafficTool::Crawler)
        );
        proxy.shutdown().await;
    }
    Ok(())
}

#[tokio::test]
async fn only_the_crawl_port_is_the_crawlers_and_it_follows_scope_and_closes() -> TestResult {
    let addr = start_app().await?;
    let url = format!("http://{addr}/");
    let store = WorkspaceStore::open_in_memory()?;
    let blobs = tempfile::tempdir()?;
    let proxy = start_proxy(
        ProxyConfig {
            listen_addr: "127.0.0.1:0".into(),
            ..ProxyConfig::default()
        },
        ScopePolicy::new(vec![addr.to_string()], vec![], true).for_operator(),
        store.clone(),
        BlobStore::open(blobs.path())?,
        EventBus::new(),
        "crawl-port",
    )
    .await?;
    let listener = proxy.crawler_listener().await?;
    let tool = || store.list_traffic(1).map(|rows| rows[0].tool);
    assert!(get_via(proxy.addr, &url).await?.contains("200 OK"));
    assert_eq!(tool()?, TrafficTool::Proxy);
    assert!(get_via(listener.addr, &url).await?.contains("200 OK"));
    assert_eq!(tool()?, TrafficTool::Crawler);

    // Scope changed on the running proxy counts here too.
    proxy.update_scope(ScopePolicy::new(vec![], vec![addr.to_string()], true).for_operator());
    let refused = get_via(listener.addr, &url).await?;
    assert!(refused.contains("403 Forbidden"), "{refused}");

    let closed = |at: SocketAddr| async move {
        for _ in 0..100 {
            if tokio::net::TcpStream::connect(at).await.is_err() {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        false
    };
    let first = listener.addr;
    drop(listener);
    assert!(closed(first).await, "open after the crawl");
    let second = proxy.crawler_listener().await?;
    proxy.shutdown().await;
    assert!(closed(second.addr).await, "open after the proxy stopped");
    Ok(())
}

/// A page that sends more events than the crawl can hold still loads and is crawled, and the
/// loss is said, not silent.
#[tokio::test(flavor = "multi_thread")]
async fn a_crawl_that_drops_events_says_so() -> TestResult {
    let Some(chrome) = find_chromium() else {
        eprintln!("no Chromium-family browser installed; skipping");
        return Ok(());
    };
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let (flooded, all_sent) = std::sync::mpsc::channel();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let flooded = flooded.clone();
            tokio::spawn(async move {
                let mut buf = [0_u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                if buf[..n].starts_with(b"GET /flooded ") {
                    let _ = flooded.send(());
                }
                // Port 1 is one a browser refuses at once: many events, no traffic.
                let body = "<script>for (let i = 0; i < 20000; i++) \
                    fetch('http://127.0.0.1:1/' + i).catch(() => {}); \
                    fetch('/flooded')</script>";
                let _ = sock
                    .write_all(
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                        .as_bytes(),
                    )
                    .await;
            });
        }
    });
    let profile = tempfile::tempdir()?;
    let browser = Browser::launch(&chrome, profile.path(), &[]).await?;
    let policy = ScopePolicy::new(vec![addr.to_string()], vec![], true);
    let pacer = EgressPacer::from_profile(NoiseProfile::Off);
    let store = WorkspaceStore::open_in_memory()?;
    let ctx = AttackContext {
        policy: &policy,
        pacer: &pacer,
        store: &store,
        blobs: None,
        bus: None,
        sessions: None,
    };
    let config = BrowserCrawlConfig {
        max_depth: 0,
        dom_hooks: false,
        // Runs on while this test stalls the crawl below, for up to a minute.
        page_timeout_ms: 120_000,
        ..BrowserCrawlConfig::default()
    };
    let mut errors = Vec::new();
    let mut stalled = false;
    let report = browser_crawl(
        &browser,
        &[format!("http://{addr}/")],
        &config,
        ctx,
        &AttackControl::default(),
        |event| match event {
            // Fall behind once, until the page has asked for everything, so the events pile up
            // whatever the machine's speed.
            BrowserCrawlEvent::ScriptRequest { .. } if !stalled => {
                stalled = true;
                tokio::task::block_in_place(|| {
                    let _ = all_sent.recv_timeout(Duration::from_secs(60));
                    // The connection may still be reading what the page caused.
                    std::thread::sleep(Duration::from_secs(1));
                });
            }
            BrowserCrawlEvent::Error { message, .. } => errors.push(message),
            _ => {}
        },
    )
    .await?;
    browser.close().await;
    assert_eq!(report.pages.len(), 1, "{errors:?}");
    assert!(
        matches!(&errors[..], [e] if e.contains("more events")),
        "{errors:?}"
    );
    Ok(())
}

/// Pages that each pass one source to one sink, or try to fool the crawl.
fn source_page(path: &str) -> &'static str {
    match path {
        "/seed" => {
            "<script>if (Object.getOwnPropertyNames(window).some((n) => /penta/i.test(n)))
               fetch('/penta-in-window');
             localStorage.setItem('banner', 'hello'); localStorage.theme = 'dark';
             localStorage.setItem('unread', 'kept'); sessionStorage.setItem('tab', 'one');
             document.cookie = 'pref=blue'; document.cookie = 'other=1';</script>"
        }
        "/ref" => {
            "<div id=o></div><script>o.innerHTML = decodeURIComponent(document.referrer);</script>"
        }
        "/attribution" => {
            "<script>localStorage.from = JSON.stringify({ token: 't1', from: document.referrer });
             if (localStorage.from.includes('r%3C')) fetch('/reads-its-own');
             document.cookie = 'from=' + document.referrer;</script>"
        }
        "/local" => {
            "<div id=o></div><script>o.innerHTML = localStorage.getItem('banner');
             localStorage.setItem('banner', localStorage.getItem('banner'));
             localStorage.visits = Number(localStorage.visits || 0) + 1;</script>"
        }
        "/prop" => "<div id=o></div><script>o.innerHTML = localStorage.theme;</script>",
        "/missing" => {
            "<div id=o></div><script>const v = localStorage.getItem('never-set');
             if (v !== null) o.innerHTML = v;</script>"
        }
        "/session" => {
            "<div id=o></div><script>o.innerHTML = sessionStorage.getItem('tab');</script>"
        }
        "/cookie" => {
            "<div id=o></div><script>const pref = document.cookie.split('; ')
               .find((c) => c.startsWith('pref=')).slice(5);
             o.innerHTML = pref; document.cookie = 'pref=' + pref;
             // Signs out on a value it does not know, as apps do.
             if (pref !== 'blue') {
               while (localStorage.length) localStorage.removeItem(localStorage.key(0));
               localStorage.after = 1; Object.defineProperty(localStorage, 'defined', { value: 1 });
               const listed = Object.keys(localStorage).join() === 'after,defined';
               localStorage.clear(); delete localStorage.theme;
               document.cookie = 'probe=1';
               if (listed && localStorage.length === 0 && document.cookie.includes('probe=1'))
                 fetch('/consistent');
               localStorage.removeItem('banner'); sessionStorage.clear();
               document.cookie = 'other=; max-age=0'; cookieStore.delete('other');
             }</script>"
        }
        "/href" => {
            "<script>location.href = new URLSearchParams(location.search).get('next');</script>"
        }
        "/assign" => {
            "<script>location.assign(new URLSearchParams(location.search).get('next'));</script>"
        }
        "/replace" => {
            "<script>location.replace(new URLSearchParams(location.search).get('next'));</script>"
        }
        // Sends a visitor to sign in and back, as most apps do.
        "/guard" => {
            "<script>location.replace('/signin?back=' + encodeURIComponent(location.href));</script>"
        }
        // Redirects as many apps do on their first page, keeping the query.
        "/splash" => "<script>location.replace('/landing' + location.search);</script>",
        // The server sends this one on, not the page's script.
        "/meta" => "<meta http-equiv=refresh content='0;url=/refreshed?{query}'>",
        "/landing" => "<title>Landing</title>",
        // Carries its own address along, as routers and tab strips do.
        "/router" => {
            "<script>history.replaceState(null, '', location.href + '&tab=1');
             location.hash = 'section'; history.pushState(null, '', location.href);</script>"
        }
        "/forge" => {
            "<div id=o></div><script>
             const [mark] = new URLSearchParams(location.search).values();
             const fake = JSON.stringify({ sink: 'forged', source: 'q', url: location.href,
               value: mark, unencoded: '<', stack: '' });
             const names = (w) => Object.getOwnPropertyNames(w)
               .filter((n) => n === '__pentaSink' || /[0-9a-f]{8}/.test(n));
             const frame = document.body.appendChild(document.createElement('iframe'));
             // No script runs in this one, the crawl's included.
             const still = document.createElement('iframe');
             still.sandbox = 'allow-same-origin';
             document.body.appendChild(still);
             for (const w of [window, frame.contentWindow, still.contentWindow])
               for (const n of names(w)) try { w[n](fake); } catch (_) {}
             Error.prepareStackTrace = (_, sites) => {
               for (const s of sites) {
                 const f = s.getFunction();
                 if (f) try { f('forged', mark); } catch (_) {}
               }
               return '';
             };
             JSON.stringify = () => fake;
             Object.prototype.toJSON = () => JSON.parse(fake);
             String.prototype.indexOf = () => 0;
             const event = new Event('navigate', { cancelable: true });
             Object.defineProperty(event, 'destination',
               { value: { url: '/' + mark, sameDocument: false } });
             navigation.dispatchEvent(event);
             const text = window.String;
             window.String = () => mark.replace('q<', 'c<');
             window.URL = location.href;
             o.innerHTML = 'plain';
             window.String = text;
             o.innerHTML = mark;
             </script>"
        }
        "/storage-event" => {
            "<script>
             addEventListener('storage', (e) => {
               if (e.storageArea === localStorage) fetch('/same-area');
             });
             dispatchEvent(new StorageEvent('storage', { key: 'k', storageArea: localStorage }));
             localStorage.setItem('k', 1); const kept = localStorage.k === '1';
             delete localStorage.k;
             if (kept && localStorage.k === undefined && !('k' in localStorage))
               fetch('/storage-works');</script>"
        }
        // Puts its marker into a sink under the names of sources a first visit plants nothing in.
        "/forge-source" => {
            "<div id=o></div><script>
             const [mark] = new URLSearchParams(location.search).values();
             for (const tag of ['l', 's', 'c']) o.innerHTML = mark.replace('q<', tag + '<');
             o.insertAdjacentHTML('beforeend', mark);</script>"
        }
        "/spin-later" => {
            "<script>const v = localStorage.getItem('spin');
             setTimeout(() => { if (v) for (;;); }, 200);</script>"
        }
        // Each drops a value it cannot read and starts over, as apps do.
        "/reset" => {
            "<script>if (localStorage.getItem('user')) {
               localStorage.removeItem('user'); location.reload();
             }</script>"
        }
        "/bounce" => {
            "<script>if (localStorage.getItem('user')) location.href = '/bounced';</script>"
        }
        "/bounced" => {
            "<script>if (localStorage.getItem('user')) location.href = '/bounce';</script>"
        }
        // Start over on a value they do not know, slower than the crawl's count of pages catches:
        // too few times in the usual wait, as on a busy machine. They ask their server meanwhile,
        // so the network is never quiet.
        "/slow" => {
            "<script>if (localStorage.getItem('user')) {
               setInterval(() => fetch('/ping'), 100);
               setTimeout(() => location.href = '/slow-again', 1200); }</script>"
        }
        "/slow-again" => {
            "<script>if (localStorage.getItem('user')) {
               setInterval(() => fetch('/ping'), 100);
               setTimeout(() => location.href = '/slow', 1200); }</script>"
        }
        // What a script sends the page to, and runs.
        "/script-address" => {
            "<script>location.href = 'javascript:' + location.hash.slice(1);</script>"
        }
        "/script-address-stored" => {
            "<script>const next = localStorage.getItem('next');
             if (next) location.assign('javascript:go(\"' + encodeURIComponent(next) + '\")');</script>"
        }
        "/script-address-fixed" => {
            "<script>const a = location.hash; location.href = 'javascript:void(0)';</script>"
        }
        // Hands its marker to a frame of another origin, which runs it in itself.
        "/framer" => {
            "<body><script>const port = parseInt(new URLSearchParams(location.search).get('port'));
             const frame = document.createElement('iframe');
             frame.onload = () => {
               frame.contentWindow.postMessage(location.hash, '*');
               setTimeout(() => fetch('/framer-told'), 200);
             };
             frame.src = `http://127.0.0.1:${port}/framed`; document.body.append(frame);</script>"
        }
        // Each frame sends itself, or is sent, to what the page was given.
        "/outer" => "<iframe src=/inner></iframe>",
        "/inner" => {
            "<script>if (parent !== window)
               location.href = 'javascript:' + parent.location.hash.slice(1);</script>"
        }
        "/outer-blank" => {
            "<iframe id=f></iframe><script>
             f.contentWindow.location.href = 'javascript:' + location.hash.slice(1);</script>"
        }
        "/framed" => {
            "<script>addEventListener('message', (e) => {
               location.href = 'javascript:void(0)//' + e.data; });</script>"
        }
        // Each sends a value it read to the server, in the ways a page can.
        "/saves" => {
            "<form id=f method=post action=/form><input name=v></form><script>
             const v = localStorage.getItem('token');
             fetch('/again', { method: 'POST', body: `v=${v}` });
             if (v === null) localStorage.setItem('token', 'real-secret');
             else {
               const encoded = encodeURIComponent(v);
               navigator.sendBeacon('/beacon', new Blob([encoded]));
               const post = (to, body) => fetch(to, { method: 'POST', body });
               const pixel = (src) => new Promise((done) => {
                 const image = new Image(); image.onload = image.onerror = done; image.src = src;
               });
               Promise.all([
                 post('/json', JSON.stringify({ v })), post('/json', JSON.stringify({ v, n: 2 })),
                 post('/blob', new Blob([v])), post('/clean', 'nothing'), post('/clean', new Blob(['-'])),
                 pixel('/pixel?v=' + encoded), pixel('/name-pixel?' + encoded),
                 pixel(`/path/${encoded}/end`), pixel('/clean-pixel'),
                 pixel('/app?action=save&v=' + encoded), pixel('/app?action=add&v=' + encoded),
                 pixel('/app?note=' + encoded),
                 fetch('/header', { headers: { 'X-Note': encoded } }),
                 fetch('/method', { method: v.replace(/[<>\"]/g, '') }),
                 new Promise((done) => {
                   const x = new XMLHttpRequest(); x.onloadend = done; x.open('PUT', '/put'); x.send(v);
                 }),
               ]).then(() => { f.v.value = v; f.submit(); });
             }</script>"
        }
        // The server sends the visitor on to it from /moved, with the query.
        "/landed" => {
            "<script>const v = localStorage.getItem('never-set');
             if (v !== null) fetch('/landed-saves', { method: 'POST', body: v });</script>"
        }
        // Says it saved in a dialog, which stops the page while its upload is looked at.
        "/saves-and-says-so" => {
            "<script>const v = localStorage.getItem('never-set');
             const post = (to, body) => fetch(to, { method: 'POST', body });
             if (v !== null) addEventListener('load', () => setTimeout(() => {
               post('/before', new Blob([v])); post('/clean', new Blob(['-'])); alert('Saved');
               setTimeout(() => post('/after', new Blob([v])), 300);
             }, 200));</script>"
        }
        // Opens one dialog after another.
        "/says-much" => {
            "<script>if (localStorage.getItem('never-set') !== null)
               setInterval(() => alert('Still here'), 20);</script>"
        }
        "/saves-much" => {
            "<script>const v = localStorage.getItem('never-set');
             if (v !== null) for (let i = 0; i < 60; i++) fetch(`/many/${i < 2 ? 'a'.repeat(600) : ''}${i}`, { headers: { v: encodeURIComponent(v) } });</script>"
        }
        // Keeps the browser from telling what it sent.
        "/saves-and-hangs" => {
            "<script>const v = localStorage.getItem('never-set');
             if (v !== null) { navigator.sendBeacon('/unread', new Blob(['-'])); for (;;); }</script>"
        }
        // Asks its server again and again, and stays where it is.
        "/poll" => {
            "<script>localStorage.getItem('user'); setInterval(() => fetch('/ping'), 300);</script>"
        }
        "/spin" => "<script>if (localStorage.getItem('spin')) for (;;);</script>",
        "/state" => {
            "<script>fetch('/save?' + new URLSearchParams({ cookie: document.cookie,
               banner: localStorage.banner, theme: localStorage.theme,
               unread: localStorage.unread, tab: sessionStorage.tab,
               visits: localStorage.visits, from: String(localStorage.from),
               missing: String(localStorage.getItem('never-set')) }));</script>"
        }
        _ => "",
    }
}

/// [`source_page`]s, and the target and Cookie header of every request for one.
async fn source_app()
-> Result<(SocketAddr, Arc<std::sync::Mutex<Vec<(String, String)>>>), Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let asked = Arc::new(std::sync::Mutex::new(Vec::new()));
    let log = Arc::clone(&asked);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let log = Arc::clone(&log);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let cookie = req
                        .headers()
                        .get("cookie")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or_default();
                    if let Ok(mut log) = log.lock() {
                        log.push((req.uri().to_string(), cookie.to_string()));
                    }
                    async move {
                        let body = format!(
                            "<!doctype html><body>{}",
                            source_page(req.uri().path())
                                .replace("{query}", req.uri().query().unwrap_or_default())
                        );
                        let mut answer = Response::builder().header("content-type", "text/html");
                        if req.uri().path() == "/moved" {
                            let query = req.uri().query().unwrap_or_default();
                            answer = answer
                                .status(302)
                                .header("location", format!("/landed?{query}"));
                        }
                        Ok::<_, Infallible>(
                            answer
                                .body(Full::new(Bytes::from(body)))
                                .unwrap_or_default(),
                        )
                    }
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    Ok((addr, asked))
}

async fn crawl_seeds(
    browser: &Browser,
    addr: SocketAddr,
    paths: &[&str],
    config: BrowserCrawlConfig,
) -> Result<proxy::browser::BrowserCrawlReport, Box<dyn std::error::Error>> {
    crawl_seeds_with(browser, addr, paths, config, |_| {}).await
}

async fn crawl_seeds_with(
    browser: &Browser,
    addr: SocketAddr,
    paths: &[&str],
    config: BrowserCrawlConfig,
    on_event: impl FnMut(BrowserCrawlEvent),
) -> Result<proxy::browser::BrowserCrawlReport, Box<dyn std::error::Error>> {
    let policy = ScopePolicy::new(vec![addr.to_string()], vec![], true);
    let pacer = EgressPacer::from_profile(NoiseProfile::Off);
    let store = WorkspaceStore::open_in_memory()?;
    let seeds: Vec<String> = paths.iter().map(|p| format!("http://{addr}{p}")).collect();
    Ok(browser_crawl(
        browser,
        &seeds,
        &config,
        AttackContext {
            policy: &policy,
            pacer: &pacer,
            store: &store,
            blobs: None,
            bus: None,
            sessions: None,
        },
        &AttackControl::default(),
        on_event,
    )
    .await?)
}

#[tokio::test]
async fn every_page_source_is_tainted_and_storage_and_cookies_are_left_as_they_were() -> TestResult
{
    let Some(chrome) = find_chromium() else {
        eprintln!("no Chromium-family browser installed; skipping");
        return Ok(());
    };
    let (addr, asked) = source_app().await?;
    let profile = tempfile::tempdir()?;
    let browser = Browser::launch(&chrome, profile.path(), &[]).await?;
    let paths = [
        "/seed",
        "/ref",
        "/attribution",
        "/local",
        "/prop",
        "/missing",
        "/session",
        "/cookie",
        "/storage-event",
        "/state",
    ];
    let report = crawl_seeds(&browser, addr, &paths, BrowserCrawlConfig::default()).await?;
    let state = crawl_seeds(
        &browser,
        addr,
        &["/state"],
        BrowserCrawlConfig {
            dom_hooks: false,
            ..BrowserCrawlConfig::default()
        },
    )
    .await?;
    browser.close().await;

    let mut hits: Vec<(&str, &str, String)> = report
        .dom_hits
        .iter()
        .map(|h| {
            let page = h.page_url.replace(&format!("http://{addr}"), "");
            (h.sink.as_str(), h.source.as_str(), page)
        })
        .collect();
    hits.sort();
    let expect = |source: &'static str, page: &str| ("innerHTML", source, page.to_string());
    assert_eq!(
        hits,
        [
            expect("cookie", "/cookie"),
            expect("localStorage", "/local"),
            expect("localStorage", "/missing"),
            expect("localStorage", "/prop"),
            expect("referrer", "/ref"),
            expect("sessionStorage", "/session"),
        ]
    );
    assert!(
        report.dom_hits.iter().all(|h| h.unencoded.contains('<')),
        "{:?}",
        report.dom_hits
    );
    assert_eq!(report.pages.len(), paths.len());

    let asked = asked.lock().map_err(|_| "poisoned")?;
    let visits = |path: &str| {
        asked
            .iter()
            .filter(|(uri, _)| uri.split('?').next() == Some(path))
            .count()
    };
    // A page that reads neither storage nor cookies is not visited again.
    assert_eq!((visits("/seed"), visits("/ref")), (1, 1));
    assert_eq!((visits("/local"), visits("/cookie")), (2, 2));
    let first = &asked.first().ok_or("no request")?.0;
    let first = url::Url::parse(&format!("http://a{first}"))?;
    let (param, value) = first.query_pairs().next().ok_or("no canary")?;
    let canary = value.strip_suffix("q<>\"'").ok_or("not a canary")?;
    // Nothing the server is sent names Penta.
    let names = |s: &str| s.contains("penta") || s.contains("pnt");
    assert!(
        !asked.iter().any(|(uri, c)| names(uri) || names(c)),
        "{asked:?}"
    );
    // No canary ever reaches the server in a cookie.
    assert!(asked.iter().all(|(_, c)| !c.contains(canary)), "{asked:?}");
    let saves = asked
        .iter()
        .filter(|(uri, _)| uri.starts_with("/save?"))
        .map(|(uri, _)| {
            Ok(url::Url::parse(&format!("http://a{uri}"))?
                .query_pairs()
                .into_owned()
                .collect())
        })
        .collect::<Result<Vec<std::collections::BTreeMap<String, String>>, url::ParseError>>()?;
    // The tab's own storage lives as long as the crawl's tab, so that crawl reads it back.
    assert_eq!(saves[0]["tab"], "one");
    let saved = saves.last().ok_or("the state was not read back")?;
    assert!(saved["cookie"].contains("pref=blue") && saved["cookie"].contains("other=1"));
    // What a page stores is kept without the canary.
    let referrer = format!("http://{addr}/?{param}=");
    assert_eq!(
        saved["from"],
        format!(r#"{{"token":"t1","from":"{referrer}"}}"#)
    );
    assert!(saved["cookie"].contains(&format!("from={referrer}")));
    assert!(!saved["cookie"].contains("probe"));
    for page in [
        "/same-area",
        "/storage-works",
        "/consistent",
        "/reads-its-own",
    ] {
        assert!(visits(page) > 0, "{page}");
    }
    assert_eq!(saved["banner"], "hello");
    assert_eq!(saved["theme"], "dark");
    assert_eq!(saved["unread"], "kept");
    assert_eq!(saved["missing"], "null");
    // What the page wrote of its own accord stays: the first visit counted once.
    assert_eq!(saved["visits"], "1");
    assert_eq!(state.pages.len(), 1);
    Ok(())
}

#[tokio::test]
async fn navigations_to_a_tainted_address_are_reported_and_the_crawl_goes_on() -> TestResult {
    let Some(chrome) = find_chromium() else {
        eprintln!("no Chromium-family browser installed; skipping");
        return Ok(());
    };
    let (addr, asked) = source_app().await?;
    let profile = tempfile::tempdir()?;
    let browser = Browser::launch(&chrome, profile.path(), &[]).await?;
    let report = crawl_seeds(
        &browser,
        addr,
        &[
            "/href?next=https://elsewhere.invalid/",
            "/assign?next=/tabs%3Ftab=1",
            "/replace?next=away",
            "/splash",
            "/guard",
            "/router?x=1",
            "/meta?x=1",
        ],
        BrowserCrawlConfig::default(),
    )
    .await?;
    browser.close().await;

    let mut hits: Vec<(&str, &str, &str)> = report
        .dom_hits
        .iter()
        .map(|h| {
            let path = h.page_url.split(['/', '?']).nth(3).unwrap_or_default();
            (h.sink.as_str(), h.source.as_str(), path)
        })
        .collect();
    hits.sort_unstable();
    assert_eq!(
        hits,
        ["assign", "href", "replace"].map(|page| ("location", "URL query", page))
    );
    // The page stays, and where it was going is crawled like a link, without the canary.
    let titles: Vec<&str> = report.pages.iter().map(|p| p.title.as_str()).collect();
    assert!(titles.contains(&"Landing"), "{:?}", report.pages);
    let asked = asked.lock().map_err(|_| "poisoned")?;
    assert!(
        ["/refreshed", "/signin", "/away", "/tabs"]
            .iter()
            .all(|page| asked.iter().any(|(uri, _)| uri.starts_with(page))),
        "{asked:?}"
    );
    assert!(
        asked
            .iter()
            .filter_map(|(uri, _)| uri.split('?').next())
            .all(|path| !path.starts_with("/away") || path == "/away"),
        "{asked:?}"
    );
    assert_eq!(report.skipped_out_of_scope, 1, "{:?}", report.pages);
    Ok(())
}

#[tokio::test]
async fn a_script_navigation_to_a_javascript_address_is_reported_as_script() -> TestResult {
    let Some(chrome) = find_chromium() else {
        eprintln!("no Chromium-family browser installed; skipping");
        return Ok(());
    };
    let (addr, asked) = source_app().await?;
    let (other, _) = source_app().await?;
    let profile = tempfile::tempdir()?;
    let browser = Browser::launch(&chrome, profile.path(), &[]).await?;
    let framer = format!("/framer?port={}", other.port());
    let paths = [
        "/script-address",
        "/script-address-stored",
        "/script-address-fixed",
        "/outer",
        "/outer-blank",
        &framer,
    ];
    let mut found = Vec::new();
    let config = BrowserCrawlConfig::default();
    crawl_seeds_with(&browser, addr, &paths, config, |event| {
        if let BrowserCrawlEvent::DomHit { finding } = event {
            found.push((finding.title, finding.cwe, finding.url));
        }
    })
    .await?;
    browser.close().await;
    found.sort();
    let expect = |source: &str, page: &str| {
        (
            format!("DOM XSS: {source} reaches javascript: URL"),
            "CWE-79".to_string(),
            format!("http://{addr}{page}"),
        )
    };
    assert_eq!(
        found,
        [
            expect("URL fragment", "/inner"),
            expect("URL fragment", "/outer-blank"),
            expect("URL fragment", "/script-address"),
            expect("localStorage", "/script-address-stored"),
        ]
    );
    // The frame of the other origin had its turn.
    let asked = asked.lock().map_err(|_| "poisoned")?;
    assert!(
        asked.iter().any(|(uri, _)| uri == "/framer-told"),
        "{asked:?}"
    );
    Ok(())
}

#[tokio::test]
async fn requests_that_carry_the_marker_on_a_second_visit_are_listed() -> TestResult {
    let Some(chrome) = find_chromium() else {
        eprintln!("no Chromium-family browser installed; skipping");
        return Ok(());
    };
    let (addr, _) = source_app().await?;
    let profile = tempfile::tempdir()?;
    let browser = Browser::launch(&chrome, profile.path(), &[]).await?;
    // No links are followed: each address is visited as itself.
    let config = BrowserCrawlConfig {
        max_depth: 0,
        page_timeout_ms: 5_000,
        ..BrowserCrawlConfig::default()
    };
    let saves = crawl_seeds(&browser, addr, &["/saves"], config).await?;
    let hangs = crawl_seeds(&browser, addr, &["/saves-and-hangs"], config).await?;
    let moved = crawl_seeds(&browser, addr, &["/moved?x=1"], config).await?;
    let many = crawl_seeds(&browser, addr, &["/saves-much"], config).await?;
    browser.close().await;

    let listed = |report: &proxy::browser::BrowserCrawlReport| {
        let mut listed: Vec<(String, String, bool)> = report
            .marked_requests
            .iter()
            .map(|r| {
                let path = r.url.replace(&format!("http://{addr}"), "");
                (r.method.clone(), path, r.body_unread)
            })
            .collect();
        listed.sort();
        listed
    };
    let sent = |method: &str, path: &str| (method.to_string(), path.to_string(), false);
    assert_eq!(
        listed(&saves),
        [
            sent("GET", "/app?action=…&v=…"),
            sent("GET", "/app?note=…"),
            sent("GET", "/header"),
            sent("GET", "/name-pixel?…"),
            sent("GET", "/path/…/end"),
            sent("GET", "/pixel?v=…"),
            sent("POST", "/again"),
            sent("POST", "/beacon"),
            sent("POST", "/blob"),
            sent("POST", "/form"),
            sent("POST", "/json"),
            sent("PUT", "/put"),
            sent("…", "/method"),
        ]
    );
    assert_eq!(saves.marked_requests_unlisted, 0);
    assert_eq!(saves.second_visits, 1);
    // They are no targets of a scan; the call of the first visit still is.
    let calls: Vec<&str> = saves
        .script_requests
        .iter()
        .map(|r| r.url.as_str())
        .collect();
    assert_eq!(calls, [format!("http://{addr}/again")]);
    assert_eq!(
        listed(&hangs),
        [("POST".to_string(), "/unread".to_string(), true)]
    );
    // Where the server sends the crawl's own request is asked for on a first visit too.
    assert_eq!(listed(&moved), [sent("POST", "/landed-saves")]);
    // Two addresses alike as far as they are shown are still two.
    assert_eq!(
        (many.marked_requests.len(), many.marked_requests_unlisted),
        (50, 10)
    );
    Ok(())
}

#[tokio::test]
async fn a_dialog_on_a_second_visit_holds_up_neither_the_crawl_nor_what_follows_it() -> TestResult {
    let Some(chrome) = find_chromium() else {
        eprintln!("no Chromium-family browser installed; skipping");
        return Ok(());
    };
    let (addr, _) = source_app().await?;
    let profile = tempfile::tempdir()?;
    let browser = Browser::launch(&chrome, profile.path(), &[]).await?;
    let config = BrowserCrawlConfig::default();
    let started = std::time::Instant::now();
    let paths = ["/saves-and-says-so", "/says-much", "/landing"];
    let report = crawl_seeds(&browser, addr, &paths, config).await?;
    let took = started.elapsed();
    browser.close().await;
    let mut marked: Vec<(&str, bool)> = report
        .marked_requests
        .iter()
        .map(|r| (r.url.rsplit('/').next().unwrap_or_default(), r.body_unread))
        .collect();
    marked.sort_unstable();
    assert_eq!(marked, [("after", false), ("before", false)]);
    assert_eq!(report.pages.len(), 3, "{:?}", report.pages);
    // A call the dialog holds back ends after 30 seconds.
    assert!(took < Duration::from_secs(25), "{took:?}");
    Ok(())
}

#[tokio::test]
async fn a_redirect_parameter_that_is_a_bare_origin_is_reported() -> TestResult {
    let Some(chrome) = find_chromium() else {
        eprintln!("no Chromium-family browser installed; skipping");
        return Ok(());
    };
    let (addr, _) = source_app().await?;
    let profile = tempfile::tempdir()?;
    let browser = Browser::launch(&chrome, profile.path(), &[]).await?;
    let report = crawl_seeds(
        &browser,
        addr,
        &[
            "/href?next=https://elsewhere.invalid",
            "/assign?next=https://elsewhere.invalid:8443",
            "/replace?next=//elsewhere.invalid",
        ],
        BrowserCrawlConfig::default(),
    )
    .await?;
    browser.close().await;

    let next = |url: &str| {
        url::Url::parse(url)
            .ok()
            .and_then(|u| u.query_pairs().next().map(|(_, v)| v.into_owned()))
            .unwrap_or_default()
    };
    let real = [
        "https://elsewhere.invalid",
        "https://elsewhere.invalid:8443",
        "//elsewhere.invalid",
    ];
    let mut hits: Vec<(&str, String)> = report
        .dom_hits
        .iter()
        .map(|h| (h.sink.as_str(), next(&h.page_url)))
        .collect();
    hits.sort_by_key(|(_, next)| real.iter().position(|r| r == next));
    assert_eq!(hits, real.map(|r| ("location", r.to_string())));
    let crawled: Vec<String> = report.pages.iter().map(|p| next(&p.url)).collect();
    assert_eq!(crawled, real);
    // Where each page was going is a link of it, out of scope.
    assert_eq!(report.skipped_out_of_scope, 3, "{:?}", report.pages);
    Ok(())
}

#[tokio::test]
async fn a_hit_naming_a_source_the_first_visit_planted_nothing_in_is_not_reported() -> TestResult {
    let Some(chrome) = find_chromium() else {
        eprintln!("no Chromium-family browser installed; skipping");
        return Ok(());
    };
    let (addr, _) = source_app().await?;
    let profile = tempfile::tempdir()?;
    let browser = Browser::launch(&chrome, profile.path(), &[]).await?;
    let report = crawl_seeds(
        &browser,
        addr,
        &["/forge-source"],
        BrowserCrawlConfig::default(),
    )
    .await?;
    browser.close().await;
    let hits: Vec<(&str, &str)> = report
        .dom_hits
        .iter()
        .map(|h| (h.sink.as_str(), h.source.as_str()))
        .collect();
    assert_eq!(
        hits,
        [("insertAdjacentHTML", "URL query")],
        "{:?}",
        report.dom_hits
    );
    Ok(())
}

#[tokio::test]
async fn a_page_that_starts_over_slowly_is_said_and_one_that_polls_is_not() -> TestResult {
    let Some(chrome) = find_chromium() else {
        eprintln!("no Chromium-family browser installed; skipping");
        return Ok(());
    };
    let (addr, _) = source_app().await?;
    let profile = tempfile::tempdir()?;
    let browser = Browser::launch(&chrome, profile.path(), &[]).await?;
    let mut ended = Vec::new();
    // No links are followed: each address is visited as itself.
    let config = BrowserCrawlConfig {
        max_depth: 0,
        ..BrowserCrawlConfig::default()
    };
    crawl_seeds_with(&browser, addr, &["/slow", "/poll"], config, |event| {
        if let BrowserCrawlEvent::Error { url, message } = event {
            ended.push((url, message));
        }
    })
    .await?;
    browser.close().await;
    assert!(
        matches!(&ended[..], [(url, m)] if url.ends_with("/slow") && m.contains("kept loading")),
        "{ended:?}"
    );
    Ok(())
}

#[tokio::test]
async fn a_page_cannot_forge_a_hit() -> TestResult {
    let Some(chrome) = find_chromium() else {
        eprintln!("no Chromium-family browser installed; skipping");
        return Ok(());
    };
    let (addr, _) = source_app().await?;
    let profile = tempfile::tempdir()?;
    let browser = Browser::launch(&chrome, profile.path(), &[]).await?;
    let report = crawl_seeds(&browser, addr, &["/forge"], BrowserCrawlConfig::default()).await?;
    browser.close().await;
    let hits: Vec<(&str, &str)> = report
        .dom_hits
        .iter()
        .map(|h| (h.sink.as_str(), h.source.as_str()))
        .collect();
    assert_eq!(hits, [("innerHTML", "URL query")], "{:?}", report.dom_hits);
    Ok(())
}

#[tokio::test]
async fn a_page_that_hangs_on_a_tainted_value_does_not_stop_the_crawl() -> TestResult {
    let Some(chrome) = find_chromium() else {
        eprintln!("no Chromium-family browser installed; skipping");
        return Ok(());
    };
    let (addr, _) = source_app().await?;
    let profile = tempfile::tempdir()?;
    let browser = Browser::launch(&chrome, profile.path(), &[]).await?;
    let config = BrowserCrawlConfig {
        page_timeout_ms: 5_000,
        ..BrowserCrawlConfig::default()
    };
    let report = crawl_seeds(
        &browser,
        addr,
        &["/spin", "/spin-later", "/landing", "/ref"],
        config,
    )
    .await?;
    browser.close().await;
    assert_eq!(report.pages.len(), 4, "{:?}", report.pages);
    let sources: Vec<&str> = report.dom_hits.iter().map(|h| h.source.as_str()).collect();
    assert_eq!(sources, ["referrer"]);
    Ok(())
}

#[tokio::test]
async fn a_page_that_starts_over_on_a_tainted_value_is_not_loaded_without_end() -> TestResult {
    let Some(chrome) = find_chromium() else {
        eprintln!("no Chromium-family browser installed; skipping");
        return Ok(());
    };
    let (addr, asked) = source_app().await?;
    let profile = tempfile::tempdir()?;
    let browser = Browser::launch(&chrome, profile.path(), &[]).await?;
    let config = BrowserCrawlConfig {
        page_timeout_ms: 5_000,
        ..BrowserCrawlConfig::default()
    };
    let mut ended = Vec::new();
    let paths = ["/reset", "/bounce", "/ref"];
    let report = crawl_seeds_with(&browser, addr, &paths, config, |event| {
        if let BrowserCrawlEvent::Error { url, message } = event {
            ended.push((url, message));
        }
    })
    .await?;
    browser.close().await;
    let asked = asked.lock().map_err(|_| "poisoned")?;
    let loads = |path: &str| {
        asked
            .iter()
            .filter(|(target, _)| target.split('?').next() == Some(path))
            .count()
    };
    // The first visit and the second.
    assert_eq!(loads("/reset"), 2);
    let bounces = loads("/bounce") + loads("/bounced");
    // On a slow machine the visit ends late, but never at the page's own speed.
    assert!(bounces < 80, "{bounces}");
    assert!(
        !ended.is_empty()
            && ended
                .iter()
                .all(|(url, m)| url.contains("/bounce") && m.contains("kept loading")),
        "{ended:?}"
    );
    let sources: Vec<&str> = report.dom_hits.iter().map(|h| h.source.as_str()).collect();
    assert_eq!(sources, ["referrer"]);
    Ok(())
}

#[tokio::test]
async fn pictures_and_words_on_buttons_are_read_in_the_browser_too() -> TestResult {
    let Some(chrome) = find_chromium() else {
        eprintln!("no Chromium-family browser installed; skipping");
        return Ok(());
    };
    let page = r#"<meta charset="utf-8">
        <form method="post" action="/a"><input type="image" src="/bin.png" alt="Delete"></form>
        <form method="post" action="/b"><button><img src="/bin.png" alt="Delete"></button></form>
        <form id="c" method="post" action="/c"></form><input type="image" form="c" src="/bin.png" alt="Delete">
        <form method="post" action="/d"><input type="image" src="/bin.png" alt="Save"></form>
        <button onclick="fetch('/api/wipe')">Xóa</button>
        <button onclick="fetch('/api/more')">More</button>"#;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let svc = service_fn(move |_: Request<hyper::body::Incoming>| async move {
                    Ok::<_, std::convert::Infallible>(
                        Response::builder()
                            .header("content-type", "text/html; charset=utf-8")
                            .body(Full::new(Bytes::from(page)))
                            .unwrap_or_default(),
                    )
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    let profile = tempfile::tempdir()?;
    let browser = Browser::launch(&chrome, profile.path(), &[]).await?;
    let policy = ScopePolicy::new(vec![addr.to_string()], vec![], true);
    let pacer = EgressPacer::from_profile(NoiseProfile::Off);
    let store = WorkspaceStore::open_in_memory()?;
    let ctx = AttackContext {
        policy: &policy,
        pacer: &pacer,
        store: &store,
        blobs: None,
        bus: None,
        sessions: None,
    };
    let config = BrowserCrawlConfig {
        max_depth: 0,
        click_elements: true,
        dom_hooks: false,
        ..BrowserCrawlConfig::default()
    };
    let report = browser_crawl(
        &browser,
        &[format!("http://{addr}/")],
        &config,
        ctx,
        &AttackControl::default(),
        |_| {},
    )
    .await?;
    browser.close().await;

    let destroys: Vec<(&str, bool)> = report
        .forms
        .iter()
        .map(|form| (form.action.rsplit('/').next().unwrap_or(""), form.destroys))
        .collect();
    assert_eq!(
        destroys,
        [("a", true), ("b", true), ("c", true), ("d", false)]
    );
    let asked = |path: &str| report.script_requests.iter().any(|r| r.url.ends_with(path));
    assert!(asked("/api/more") && !asked("/api/wipe"), "{report:?}");
    Ok(())
}

const TRAPS: &str = r#"<!doctype html><title>Traps</title>
<a href="/logout">bye</a> <a href="/kept">kept</a>
<button onclick="confirm('Delete all?') ? fetch('/api/yes') : fetch('/api/no')">Go</button>
<button onclick="alert(1); fetch('/api/after')">Hi</button>
<button title="Delete user" onclick="fetch('/api/icon')">x</button>
<a href="/signout" onclick="fetch('/api/onclick'); return false">see</a>"#;

/// The first button puts a sign-out link where the second button was counted.
const SHIFTING: &str = r#"<!doctype html><title>Shifting</title>
<button onclick="this.insertAdjacentHTML('afterend', document.querySelector('template').innerHTML)">add</button>
<button>second</button>
<template><a href="/logout" onclick="fetch('/api/shifted'); return false">x</a></template>"#;

/// `/` is [`TRAPS`] and `/away` redirects to `away`.
async fn trap_app(away: String) -> Result<SocketAddr, Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let away = away.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let away = away.clone();
                    async move {
                        let path = req.uri().path();
                        let mut response = Response::builder().header("content-type", "text/html");
                        if path == "/away" {
                            response = response.status(302).header("location", away);
                        }
                        let body = match path {
                            "/" => TRAPS,
                            "/sub/base" => r#"<base href="/"><a href="based">on</a>"#,
                            "/shift" => SHIFTING,
                            _ => "<p>here</p>",
                        };
                        Ok::<_, Infallible>(
                            response
                                .body(Full::new(Bytes::from(body)))
                                .unwrap_or_default(),
                        )
                    }
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    Ok(addr)
}

#[tokio::test]
async fn the_crawl_refuses_questions_and_leaves_what_signs_out_or_deletes() -> TestResult {
    let Some(chrome) = find_chromium() else {
        eprintln!("no Chromium-family browser installed; skipping");
        return Ok(());
    };
    // Not in the scope: its buttons are not pressed.
    let outside = start_app().await?;
    let addr = trap_app(format!("http://{outside}/")).await?;
    let profile = tempfile::tempdir()?;
    let browser = Browser::launch(&chrome, profile.path(), &[]).await?;
    let config = BrowserCrawlConfig {
        max_depth: 1,
        click_elements: true,
        dom_hooks: false,
        ..BrowserCrawlConfig::default()
    };
    let report = crawl_seeds(
        &browser,
        addr,
        &["/", "/away", "/sub/base", "/shift"],
        config,
    )
    .await?;
    browser.close().await;

    let asked: Vec<&str> = report
        .script_requests
        .iter()
        .map(|r| r.url.as_str())
        .collect();
    let called = |path: &str| asked.contains(&format!("http://{addr}{path}").as_str());
    assert!(called("/api/no") && called("/api/after"), "{asked:?}");
    for path in ["/api/yes", "/api/icon", "/api/onclick", "/api/shifted"] {
        assert!(!called(path), "{path}: {asked:?}");
    }
    assert!(
        !asked.contains(&format!("http://{outside}/api/more").as_str()),
        "{asked:?}"
    );
    assert_eq!(report.skipped_out_of_scope, 1);
    let opened: Vec<&str> = report.pages.iter().map(|p| p.url.as_str()).collect();
    assert!(
        opened.contains(&format!("http://{addr}/kept").as_str()),
        "{opened:?}"
    );
    assert!(!opened.iter().any(|u| u.ends_with("/logout")), "{opened:?}");
    assert!(
        opened.contains(&format!("http://{addr}/based").as_str()),
        "{opened:?}"
    );
    let left: Vec<&str> = report.left_out.iter().map(|l| l.url.as_str()).collect();
    assert!(
        left.contains(&format!("http://{addr}/logout").as_str()),
        "{left:?}"
    );
    assert_eq!(report.left_out_count, report.left_out.len());
    Ok(())
}

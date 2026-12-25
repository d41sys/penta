//! Browser crawl against a local app with script-built pages, a fetch call and DOM sinks.
//! Needs a Chromium-family browser; the test returns early when none is installed.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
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
use proxy::{ProxyConfig, start_proxy};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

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
    Ok(start_app_watching_tag().await?.0)
}

/// The app, plus a flag set when any request reaches it carrying the crawler tag header.
async fn start_app_watching_tag()
-> Result<(SocketAddr, Arc<AtomicBool>), Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let tag_seen = Arc::new(AtomicBool::new(false));
    let seen = Arc::clone(&tag_seen);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let seen = Arc::clone(&seen);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                    if req.headers().contains_key("x-penta-tool") {
                        seen.store(true, Ordering::SeqCst);
                    }
                    async move {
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
                    }
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    Ok((addr, tag_seen))
}

#[tokio::test]
async fn crawl_runs_scripts_captures_fetch_and_reports_dom_sinks() -> TestResult {
    let Some(chrome) = find_chromium() else {
        eprintln!("no Chromium-family browser installed; skipping");
        return Ok(());
    };
    let addr = start_app().await?;
    let profile = std::env::temp_dir().join(format!("penta-crawl-test-{}", addr.port()));
    let browser = Browser::launch(&chrome, &profile, &[]).await?;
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
    drop(browser);
    let _ = std::fs::remove_dir_all(&profile);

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
    let profile = std::env::temp_dir().join(format!("penta-click-test-{}", addr.port()));
    let browser = Browser::launch(&chrome, &profile, &[]).await?;
    let policy = ScopePolicy::new(vec![addr.to_string()], vec![], true);
    let pacer = EgressPacer::from_profile(NoiseProfile::Off);
    let store = WorkspaceStore::open_in_memory()?;
    let ctx = AttackContext {
        policy: &policy,
        pacer: &pacer,
        store: &store,
        blobs: None,
        bus: None,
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
    drop(browser);
    let _ = std::fs::remove_dir_all(&profile);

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

#[tokio::test]
async fn crawl_through_the_proxy_is_recorded_as_crawler_and_never_intercepted() -> TestResult {
    let Some(chrome) = find_chromium() else {
        eprintln!("no Chromium-family browser installed; skipping");
        return Ok(());
    };
    let (addr, tag_seen) = start_app_watching_tag().await?;
    let store = WorkspaceStore::open_in_memory()?;
    let blobs_dir = std::env::temp_dir().join(format!("penta-crawl-proxy-blobs-{}", addr.port()));
    let policy = ScopePolicy::new(vec![addr.to_string()], vec![], true);
    let proxy = start_proxy(
        ProxyConfig {
            listen_addr: "127.0.0.1:0".into(),
            ..ProxyConfig::default()
        },
        policy.clone().for_operator(),
        store.clone(),
        BlobStore::open(&blobs_dir)?,
        EventBus::new(),
        "crawl-proxy",
    )
    .await?;
    proxy.intercept.set_enabled(true);

    let profile = std::env::temp_dir().join(format!("penta-crawl-proxy-{}", addr.port()));
    let flags = [
        format!("--proxy-server=http://{}", proxy.addr),
        "--proxy-bypass-list=<-loopback>".to_string(),
    ];
    let browser = Browser::launch(&chrome, &profile, &flags)
        .await?
        .via_penta_proxy();
    let pacer = EgressPacer::from_profile(NoiseProfile::Off);
    let crawl_store = WorkspaceStore::open_in_memory()?;
    let ctx = AttackContext {
        policy: &policy,
        pacer: &pacer,
        store: &crawl_store,
        blobs: None,
        bus: None,
    };
    let report = browser_crawl(
        &browser,
        &[format!("http://{addr}/")],
        &BrowserCrawlConfig::default(),
        ctx,
        &AttackControl::default(),
        |_| {},
    )
    .await?;
    drop(browser);
    let held = proxy.intercept.list_pending().len();
    proxy.shutdown();
    let _ = std::fs::remove_dir_all(&profile);
    let _ = std::fs::remove_dir_all(&blobs_dir);

    assert_eq!(report.pages.len(), 2, "{report:?}");
    assert_eq!(held, 0);
    let traffic = store.list_traffic(50)?;
    assert!(
        traffic.iter().any(|t| t.path.starts_with("/api/data")),
        "{traffic:?}"
    );
    assert!(traffic.iter().all(|t| t.tool == TrafficTool::Crawler));
    assert!(
        !tag_seen.load(Ordering::SeqCst),
        "the tag header must not reach the target"
    );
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
    let profile = std::env::temp_dir().join(format!("penta-flood-test-{}", addr.port()));
    let browser = Browser::launch(&chrome, &profile, &[]).await?;
    let policy = ScopePolicy::new(vec![addr.to_string()], vec![], true);
    let pacer = EgressPacer::from_profile(NoiseProfile::Off);
    let store = WorkspaceStore::open_in_memory()?;
    let ctx = AttackContext {
        policy: &policy,
        pacer: &pacer,
        store: &store,
        blobs: None,
        bus: None,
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
    drop(browser);
    // The killed browser's helpers may still write into the profile for a moment.
    for _ in 0..10 {
        let _ = std::fs::remove_dir_all(&profile);
        tokio::time::sleep(Duration::from_millis(300)).await;
        if !profile.exists() {
            break;
        }
    }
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
            "<script>localStorage.setItem('banner', 'hello'); localStorage.theme = 'dark';
             localStorage.setItem('unread', 'kept'); sessionStorage.setItem('tab', 'one');
             document.cookie = 'pref=blue'; document.cookie = 'other=1';</script>"
        }
        "/ref" => {
            "<div id=o></div><script>o.innerHTML = decodeURIComponent(document.referrer);</script>"
        }
        "/attribution" => {
            "<script>localStorage.from = JSON.stringify({ token: 't1', from: document.referrer });
             if (localStorage.from.includes('pnt')) fetch('/reads-its-own');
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
             const mark = new URLSearchParams(location.search).get('penta_canary');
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
                        Ok::<_, Infallible>(
                            Response::builder()
                                .header("content-type", "text/html")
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
    let profile = std::env::temp_dir().join(format!("penta-sources-test-{}", addr.port()));
    let browser = Browser::launch(&chrome, &profile, &[]).await?;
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
    drop(browser);
    let _ = std::fs::remove_dir_all(&profile);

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
    // No canary ever reaches the server in a cookie.
    assert!(asked.iter().all(|(_, c)| !c.contains("pnt")), "{asked:?}");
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
    let referrer = format!("http://{addr}/?penta_canary=");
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
    let profile = std::env::temp_dir().join(format!("penta-navigate-test-{}", addr.port()));
    let browser = Browser::launch(&chrome, &profile, &[]).await?;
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
    drop(browser);
    let _ = std::fs::remove_dir_all(&profile);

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
        !asked.iter().any(|(uri, _)| uri.starts_with("/awaypnt")),
        "{asked:?}"
    );
    assert_eq!(report.skipped_out_of_scope, 1, "{:?}", report.pages);
    Ok(())
}

#[tokio::test]
async fn a_page_cannot_forge_a_hit() -> TestResult {
    let Some(chrome) = find_chromium() else {
        eprintln!("no Chromium-family browser installed; skipping");
        return Ok(());
    };
    let (addr, _) = source_app().await?;
    let profile = std::env::temp_dir().join(format!("penta-forge-test-{}", addr.port()));
    let browser = Browser::launch(&chrome, &profile, &[]).await?;
    let report = crawl_seeds(&browser, addr, &["/forge"], BrowserCrawlConfig::default()).await?;
    drop(browser);
    let _ = std::fs::remove_dir_all(&profile);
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
    let profile = std::env::temp_dir().join(format!("penta-spin-test-{}", addr.port()));
    let browser = Browser::launch(&chrome, &profile, &[]).await?;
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
    drop(browser);
    let _ = std::fs::remove_dir_all(&profile);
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
    let profile = std::env::temp_dir().join(format!("penta-reload-test-{}", addr.port()));
    let browser = Browser::launch(&chrome, &profile, &[]).await?;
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
    drop(browser);
    let _ = std::fs::remove_dir_all(&profile);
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

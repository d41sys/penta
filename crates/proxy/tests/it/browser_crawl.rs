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
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0_u8; 4096];
                let _ = sock.read(&mut buf).await;
                // Port 1 is one a browser refuses at once: many events, no traffic.
                let body = "<script>for (let i = 0; i < 20000; i++) \
                    fetch('http://127.0.0.1:1/' + i).catch(() => {})</script>";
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
            // Fall behind once, so the events pile up whatever the machine's speed.
            BrowserCrawlEvent::ScriptRequest { .. } if !stalled => {
                stalled = true;
                std::thread::sleep(Duration::from_secs(3));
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

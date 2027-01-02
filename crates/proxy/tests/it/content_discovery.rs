//! Content discovery against an app that answers unknown paths with a soft 404.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};

use bytes::Bytes;
use domain::{TrafficTool, WorkspaceStore};
use http_body_util::Full;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use policy::{EgressPacer, NoiseProfile, PaceConfig, ScopePolicy};
use proxy::discovery::{DiscoveryConfig, resume_content_discovery, run_content_discovery};
use proxy::intruder::{AttackContext, AttackControl};
use proxy::scan_report::UntestedReason;
use proxy::wordlists::WordSource;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn route(path: &str) -> (u16, Option<&'static str>, String) {
    match path {
        "/admin" => (301, Some("/admin/"), String::new()),
        "/admin/" => (200, None, "index of /admin".into()),
        "/admin/db.bak" => (200, None, "-- dump".into()),
        "/robots.txt" => (200, None, "User-agent: *".into()),
        "/private" => (403, None, "forbidden".into()),
        // Everything else: 200 with a page that echoes the path (a soft 404).
        other => (
            200,
            None,
            format!("<h1>Sorry</h1><p>We looked everywhere for {other}.</p>"),
        ),
    }
}

async fn start_app() -> Result<SocketAddr, Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let svc = service_fn(|req: Request<hyper::body::Incoming>| async move {
                    let (status, location, body) = route(req.uri().path());
                    let mut builder = Response::builder().status(status);
                    if let Some(loc) = location {
                        builder = builder.header("Location", loc);
                    }
                    Ok::<_, hyper::Error>(
                        builder
                            .body(Full::new(Bytes::from(body)))
                            .unwrap_or_else(|_| Response::new(Full::new(Bytes::new()))),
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
async fn finds_real_paths_recurses_into_directories_and_ignores_soft_404s()
-> Result<(), Box<dyn std::error::Error>> {
    let addr = start_app().await?;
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
    let cfg = DiscoveryConfig {
        base_url: format!("http://{addr}"),
        wordlist: WordSource::Words(
            ["admin", "robots.txt", "private", "db", "missing", "backup"]
                .map(String::from)
                .to_vec(),
        ),
        extensions: vec!["bak".into()],
        max_depth: 1,
        max_requests: 500,
        concurrency: 4,
        ..DiscoveryConfig::default()
    };
    let report = run_content_discovery(&cfg, ctx, &AttackControl::default(), |_| {}).await;
    assert_eq!(report.error, None);
    let mut found: Vec<(String, u16, bool)> = report
        .found
        .iter()
        .map(|f| {
            (
                f.url.replace(&format!("http://{addr}"), ""),
                f.shape.status,
                f.is_directory,
            )
        })
        .collect();
    found.sort();
    assert_eq!(
        found,
        [
            ("/admin".to_string(), 301, true),
            ("/admin/db.bak".into(), 200, false),
            ("/private".into(), 403, true),
            ("/robots.txt".into(), 200, false),
        ]
    );
    // Root plus the two directories found at depth 1.
    assert_eq!(report.directories_scanned, 3);
    let first = store
        .get_traffic_by_id(report.found[0].traffic_id)?
        .ok_or("discovery traffic not recorded")?;
    assert_eq!(first.tool, TrafficTool::Discovery);
    Ok(())
}

#[tokio::test]
async fn refuses_an_out_of_scope_base() -> Result<(), Box<dyn std::error::Error>> {
    let addr = start_app().await?;
    let policy = ScopePolicy::new(vec!["other.test".into()], vec![], true);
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
    let cfg = DiscoveryConfig {
        base_url: format!("http://{addr}/"),
        wordlist: WordSource::Words(vec!["admin".into()]),
        max_depth: 0,
        max_requests: 10,
        concurrency: 1,
        ..DiscoveryConfig::default()
    };
    let report = run_content_discovery(&cfg, ctx, &AttackControl::default(), |_| {}).await;
    assert!(report.error.is_some_and(|e| e.contains("out of scope")));
    assert_eq!(report.requests_sent, 0);
    Ok(())
}

/// A server that hangs up without answering the paths `answered` turns down.
async fn start_dropping(
    answered: fn(&str) -> bool,
) -> Result<SocketAddr, Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0_u8; 4096];
                let Ok(n) = stream.read(&mut buf).await else {
                    return;
                };
                let head = String::from_utf8_lossy(&buf[..n]);
                let path = head.split(' ').nth(1).unwrap_or_default();
                if !answered(path) {
                    return;
                }
                let body = if path == "/admin" {
                    "the admin panel, which is a much longer page than the other one".repeat(3)
                } else {
                    "sorry".to_string()
                };
                let reply = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(reply.as_bytes()).await;
            });
        }
    });
    Ok(addr)
}

#[tokio::test]
async fn paths_with_no_answer_are_counted_and_nothing_is_claimed_without_a_not_found()
-> Result<(), Box<dyn std::error::Error>> {
    static DROPPED_ONE: AtomicBool = AtomicBool::new(false);
    // The first drops one name, the second the "not found" probes too, the third only the first
    // connection; the last answers all, and scope refuses one name.
    let no_answer = UntestedReason::NoAnswer;
    let not_sent = UntestedReason::NotSent;
    type Case = (
        fn(&str) -> bool,
        &'static [&'static str],
        Option<(&'static str, UntestedReason)>,
    );
    let servers: [Case; 4] = [
        (
            |path| path != "/slow",
            &["/admin"],
            Some(("/slow", no_answer)),
        ),
        (|path| path == "/admin", &[], Some(("/", no_answer))),
        (
            |_| DROPPED_ONE.swap(true, Ordering::SeqCst),
            &["/admin"],
            None,
        ),
        (|_| true, &["/admin"], Some(("/slow", not_sent))),
    ];
    for (answered, found, left_out) in servers {
        let addr = start_dropping(answered).await?;
        let refused = match left_out {
            Some((path, UntestedReason::NotSent)) => vec![path.to_string()],
            _ => Vec::new(),
        };
        let policy =
            ScopePolicy::new(vec![addr.to_string()], vec![], true).with_deny_paths(refused);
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
        let cfg = DiscoveryConfig {
            base_url: format!("http://{addr}/"),
            wordlist: WordSource::Words(vec!["admin".into(), "slow".into()]),
            max_depth: 0,
            max_requests: 20,
            concurrency: 1,
            ..DiscoveryConfig::default()
        };
        let report = run_content_discovery(&cfg, ctx, &AttackControl::default(), |_| {}).await;
        let paths: Vec<String> = report
            .found
            .iter()
            .map(|f| f.url.replace(&format!("http://{addr}"), ""))
            .collect();
        assert_eq!(paths, found);
        let listed: Vec<_> = report
            .untested
            .listed()
            .iter()
            .map(|left| (left.url.replace(&format!("http://{addr}"), ""), left.reason))
            .collect();
        let expected: Vec<_> = left_out
            .iter()
            .map(|(path, reason)| (path.to_string(), *reason))
            .collect();
        assert_eq!(listed, expected);
    }
    Ok(())
}

#[tokio::test]
async fn a_run_that_goes_on_gets_past_the_names_that_got_no_answer()
-> Result<(), Box<dyn std::error::Error>> {
    let addr = start_dropping(|path| !path.starts_with("/dead")).await?;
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
    let mut words: Vec<String> = (0..12).map(|n| format!("dead{n}")).collect();
    words.push("admin".into());
    let cfg = DiscoveryConfig {
        base_url: format!("http://{addr}/"),
        wordlist: WordSource::Words(words),
        max_depth: 0,
        max_requests: 200,
        concurrency: 1,
        ..DiscoveryConfig::default()
    };
    let control = AttackControl::default();
    let first = run_content_discovery(&cfg, ctx, &control, |_| {}).await;
    assert!(first.found.is_empty(), "{:?}", first.found);
    let from = first.checkpoint.map(|c| *c);
    assert!(from.is_some(), "the run can go on");
    let second = resume_content_discovery(&cfg, from, ctx, &control, |_| {}).await;
    assert!(
        second.found.iter().any(|f| f.url.ends_with("/admin")),
        "{:?}",
        second.found
    );
    Ok(())
}

#[tokio::test]
async fn a_length_no_page_can_have_ends_nothing() -> Result<(), Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut buf = [0_u8; 4096];
            let _ = stream.read(&mut buf).await;
            let _ = stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 18446744073709551000\r\nConnection: close\r\n\r\n",
                )
                .await;
        }
    });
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
    let cfg = DiscoveryConfig {
        base_url: format!("http://{addr}/"),
        method: "HEAD".into(),
        wordlist: WordSource::Words(vec!["admin".into()]),
        max_depth: 0,
        ..DiscoveryConfig::default()
    };
    let report = run_content_discovery(&cfg, ctx, &AttackControl::default(), |_| {}).await;
    assert!(report.found.is_empty(), "{:?}", report.found);
    Ok(())
}

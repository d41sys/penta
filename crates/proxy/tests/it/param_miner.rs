//! Hidden parameter discovery against an app with a few undocumented inputs and a noisy body.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};

use bytes::Bytes;
use domain::{HeaderList, WorkspaceStore};
use http_body_util::{BodyExt, Full};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use policy::{EgressPacer, NoiseProfile, ScopePolicy};
use proxy::active::AuditRequest;
use proxy::intruder::{AttackContext, AttackControl};
use proxy::param_miner::{ParamLocation, ParamMinerConfig, run_param_miner};
use proxy::scan_report::{Halt, ScanEnding, UntestedReason};
use tokio::net::TcpListener;

type TestResult = Result<(), Box<dyn std::error::Error>>;

static NONCE: AtomicUsize = AtomicUsize::new(0);
static FLAKY: AtomicUsize = AtomicUsize::new(0);

async fn start_app() -> Result<SocketAddr, Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let svc = service_fn(|req: Request<hyper::body::Incoming>| async move {
                    let path = req.uri().path().to_string();
                    let query = req.uri().query().unwrap_or_default().to_string();
                    let params: BTreeMap<String, String> =
                        url::form_urlencoded::parse(query.as_bytes())
                            .into_owned()
                            .collect();
                    let original_url = req.headers().contains_key("x-original-url");
                    let body = req
                        .into_body()
                        .collect()
                        .await
                        .map(|b| b.to_bytes())
                        .unwrap_or_default();
                    // A few bytes of per-response noise, like a CSRF token of varying length.
                    let noise = "n".repeat(NONCE.fetch_add(1, Ordering::Relaxed) % 4);
                    let (status, text) = match path.as_str() {
                        "/search" if original_url => (404, "not found".to_string()),
                        "/search" => {
                            let mut text = format!(
                                "<p>results for {}</p>{noise}",
                                params.get("q").map_or("", String::as_str).replace('<', "")
                            );
                            if params.contains_key("debug") {
                                text.push_str("<pre>sql: SELECT * FROM items WHERE name LIKE ? -- 12 rows, 3ms</pre>");
                            }
                            if let Some(cb) = params.get("callback") {
                                text = format!("{}({text})", cb.replace(['<', '>'], ""));
                            }
                            (200, text)
                        }
                        "/api" => {
                            let json: serde_json::Value =
                                serde_json::from_slice(&body).unwrap_or_default();
                            let mut text = format!("{{\"ok\":true,\"n\":\"{noise}\"}}");
                            if json.get("role").is_some() {
                                text = format!(
                                    "{{\"ok\":true,\"n\":\"{noise}\",\"permissions\":[\"read\",\"write\",\"delete\",\"admin\"]}}"
                                );
                            }
                            (200, text)
                        }
                        // Echoes the whole query string, so every name changes the response.
                        "/echo" => (200, format!("<p>{}</p>", query.replace('<', ""))),
                        // Another status every time.
                        "/flaky" => {
                            let n = FLAKY.fetch_add(1, Ordering::Relaxed) % 80;
                            (210 + u16::try_from(n).unwrap_or_default(), String::new())
                        }
                        "/strict" if query.is_empty() => (200, String::new()),
                        "/strict" => (400, String::new()),
                        _ => (404, String::new()),
                    };
                    Ok::<_, std::convert::Infallible>(
                        Response::builder()
                            .status(status)
                            .body(Full::new(Bytes::from(text)))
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
async fn hidden_query_header_and_json_names_are_found() -> TestResult {
    let addr = start_app().await?;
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
    let requests = [
        AuditRequest {
            method: "GET".into(),
            url: format!("http://{addr}/search?q=shoes"),
            headers: HeaderList::new(),
            body: Vec::new(),
        },
        AuditRequest {
            method: "POST".into(),
            url: format!("http://{addr}/api"),
            headers: HeaderList::from_iter([("Content-Type", "application/json")]),
            body: r#"{"item":5}"#.into(),
        },
        AuditRequest {
            method: "GET".into(),
            url: format!("http://{addr}/echo?a=1"),
            headers: HeaderList::new(),
            body: Vec::new(),
        },
    ];
    let report = run_param_miner(
        &requests,
        &ParamMinerConfig {
            confirmed: true,
            ..ParamMinerConfig::default()
        },
        ctx,
        &AttackControl::default(),
        |_| {},
    )
    .await;
    assert_eq!(report.ending, ScanEnding::Completed);
    // /echo repeats any name, which is told from a name that does something.
    assert_eq!(report.items_done, requests.len());
    assert_eq!(report.untested.total(), 0);
    let mut found: Vec<(String, ParamLocation, String, String)> = report
        .discovered
        .iter()
        .map(|p| {
            let path = url::Url::parse(&p.url).map_or_else(|_| String::new(), |u| u.path().into());
            (path, p.location, p.name.clone(), p.reason.clone())
        })
        .collect();
    found.sort();
    let want = |path: &str, loc, name: &str, reason: &str| {
        (path.to_string(), loc, name.to_string(), reason.to_string())
    };
    assert_eq!(
        found,
        [
            want("/api", ParamLocation::Json, "role", "length"),
            want("/search", ParamLocation::Query, "callback", "reflected"),
            want("/search", ParamLocation::Query, "debug", "length"),
            want("/search", ParamLocation::Header, "X-Original-URL", "status"),
        ]
    );
    // Binary search keeps the request count far below one request per name.
    assert!(
        report.requests_sent < 200,
        "{} requests",
        report.requests_sent
    );
    Ok(())
}

#[tokio::test]
async fn a_spent_budget_or_a_silent_server_leaves_mining_unfinished() -> TestResult {
    let addr = start_app().await?;
    // A port nothing listens on.
    let closed = TcpListener::bind("127.0.0.1:0").await?.local_addr()?;
    let policy = ScopePolicy::new(vec!["127.0.0.1".into()], vec![], true);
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
    let get = |addr: SocketAddr, path: &str| AuditRequest {
        method: "GET".into(),
        url: format!("http://{addr}{path}"),
        headers: HeaderList::new(),
        body: Vec::new(),
    };
    let control = AttackControl::default();

    let cfg = ParamMinerConfig {
        max_requests: 6,
        ..ParamMinerConfig::default()
    };
    let requests = [get(addr, "/search?q=a"), get(addr, "/echo?a=1")];
    let report = run_param_miner(&requests, &cfg, ctx, &control, |_| {}).await;
    assert_eq!(report.ending, ScanEnding::BudgetSpent);
    assert_eq!(report.items_done, 0);
    assert_eq!(report.untested.count(UntestedReason::BudgetSpent), 2);

    let requests = [get(closed, "/search?q=a"), get(addr, "/search?q=a")];
    let report = run_param_miner(
        &requests,
        &ParamMinerConfig::default(),
        ctx,
        &control,
        |_| {},
    )
    .await;
    assert_eq!(
        report.ending,
        ScanEnding::Halted {
            halt: Halt::NoAnswer
        }
    );
    assert_eq!(report.items_done, 1);
    assert_eq!(report.untested.count(UntestedReason::NoAnswer), 1);
    assert!(report.untested.is_incomplete());
    Ok(())
}

#[tokio::test]
async fn a_request_whose_answers_cannot_be_compared_is_listed_as_not_tested() -> TestResult {
    let addr = start_app().await?;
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
    let cfg = ParamMinerConfig {
        headers: false,
        body: false,
        ..ParamMinerConfig::default()
    };
    // One path's status changes between identical requests. The other refuses any parameter it
    // does not know, so one that it knows would show.
    let requests = ["flaky", "strict"].map(|path| AuditRequest {
        method: "GET".into(),
        url: format!("http://{addr}/{path}"),
        headers: HeaderList::new(),
        body: Vec::new(),
    });
    let report = run_param_miner(&requests, &cfg, ctx, &AttackControl::default(), |_| {}).await;
    assert_eq!(report.ending, ScanEnding::Completed);
    assert_eq!(report.items_done, 1);
    assert_eq!(report.untested.count(UntestedReason::Unstable), 1);
    assert!(report.untested.listed()[0].url.ends_with("/flaky"));
    assert!(report.untested.is_incomplete());
    Ok(())
}

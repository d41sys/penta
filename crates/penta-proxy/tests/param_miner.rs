//! Hidden parameter discovery against an app with a few undocumented inputs and a noisy body.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use penta_core::{HeaderList, WorkspaceStore};
use penta_policy::{EgressPacer, NoiseProfile, ScopePolicy};
use penta_proxy::active::AuditRequest;
use penta_proxy::intruder::{AttackContext, AttackControl};
use penta_proxy::param_miner::{ParamLocation, ParamMinerConfig, run_param_miner};
use tokio::net::TcpListener;

type TestResult = Result<(), Box<dyn std::error::Error>>;

static NONCE: AtomicUsize = AtomicUsize::new(0);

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
    };
    let requests = [
        AuditRequest {
            method: "GET".into(),
            url: format!("http://{addr}/search?q=shoes"),
            headers: HeaderList::new(),
            body: String::new(),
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
            body: String::new(),
        },
    ];
    let report = run_param_miner(
        &requests,
        &ParamMinerConfig::default(),
        ctx,
        &AttackControl::default(),
        |_| {},
    )
    .await;
    assert!(report.error.is_none(), "{:?}", report.error);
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

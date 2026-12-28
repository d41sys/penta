//! Web cache poisoning and error-based / blind template injection checks against an in-process
//! app with a toy cache.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use domain::{HeaderList, WorkspaceStore};
use http_body_util::Full;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use policy::{EgressPacer, NoiseProfile, ScopePolicy};
use proxy::active::{ActiveAuditConfig, AuditRequest, CheckId, run_active_audit};
use proxy::intruder::{AttackContext, AttackControl};
use tokio::net::TcpListener;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn param(query: &str, key: &str) -> String {
    url::form_urlencoded::parse(query.as_bytes())
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.into_owned())
        .unwrap_or_default()
}

/// Cache key: path plus query without `utm_*` parameters (a common CDN normalisation).
fn cache_key(path: &str, query: &str) -> String {
    let kept: Vec<String> = url::form_urlencoded::parse(query.as_bytes())
        .filter(|(k, _)| !k.starts_with("utm_"))
        .map(|(k, v)| format!("{k}={v}"))
        .collect();
    format!("{path}?{}", kept.join("&"))
}

async fn start_app() -> Result<SocketAddr, Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let cache: Arc<Mutex<HashMap<String, String>>> = Arc::default();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let cache = Arc::clone(&cache);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let cache = Arc::clone(&cache);
                    async move {
                        let path = req.uri().path().to_string();
                        let query = req.uri().query().unwrap_or_default().to_string();
                        let host = req
                            .headers()
                            .get("x-forwarded-host")
                            .or_else(|| req.headers().get("host"))
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or_default()
                            .to_string();
                        let page = format!("<link href=\"//{host}/app.css\"><p>home</p>");
                        let (status, body, x_cache) = match path.as_str() {
                            "/cached" => {
                                let key = cache_key(&path, &query);
                                let mut cache = cache.lock().unwrap_or_else(|e| e.into_inner());
                                match cache.get(&key) {
                                    Some(hit) => (200, hit.clone(), "hit"),
                                    None => {
                                        cache.insert(key, page.clone());
                                        (200, page, "miss")
                                    }
                                }
                            }
                            "/uncached" => (200, page, "miss"),
                            "/ssti-error" => {
                                let name = param(&query, "name");
                                if name.contains("${{<%") {
                                    (
                                        500,
                                        "jinja2.exceptions.TemplateSyntaxError: unexpected '<'"
                                            .to_string(),
                                        "miss",
                                    )
                                } else {
                                    (200, "<p>hello</p>".to_string(), "miss")
                                }
                            }
                            "/ssti-blind" => {
                                let name = param(&query, "name");
                                if let Some(secs) = name
                                    .split("popen('sleep ")
                                    .nth(1)
                                    .and_then(|rest| rest.split('\'').next())
                                    .and_then(|n| n.parse::<u64>().ok())
                                {
                                    tokio::time::sleep(Duration::from_secs(secs)).await;
                                }
                                (200, "<p>ok</p>".to_string(), "miss")
                            }
                            _ => (200, "<p>safe</p>".to_string(), "miss"),
                        };
                        let resp = Response::builder()
                            .status(status)
                            .header("Content-Type", "text/html")
                            .header("X-Cache", x_cache)
                            .body(Full::new(Bytes::from(body)))
                            .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())));
                        Ok::<_, std::convert::Infallible>(resp)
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

fn get(url: String) -> AuditRequest {
    AuditRequest {
        method: "GET".into(),
        url,
        headers: HeaderList::new(),
        body: String::new(),
    }
}

#[tokio::test]
async fn cache_poisoning_and_template_errors_and_delays_are_found() -> TestResult {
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
    let cfg = ActiveAuditConfig {
        checks: vec![CheckId::CachePoisoning, CheckId::TemplateInjection],
        test_headers: Vec::new(),
        time_delay_secs: 2,
        ..ActiveAuditConfig::default()
    };
    let requests = [
        get(format!("http://{addr}/cached")),
        get(format!("http://{addr}/uncached")),
        get(format!("http://{addr}/ssti-error?name=ann")),
        get(format!("http://{addr}/ssti-blind?name=ann")),
        get(format!("http://{addr}/safe?name=ann")),
    ];
    let report = run_active_audit(&requests, &cfg, ctx, &AttackControl::default(), |_| {}).await;
    let mut found: Vec<(String, String, CheckId)> = report
        .issues
        .iter()
        .map(|i| {
            let path = url::Url::parse(&i.url).map_or_else(|_| String::new(), |u| u.path().into());
            (path, i.insertion_point.name.clone(), i.check)
        })
        .collect();
    found.sort();
    assert_eq!(
        found,
        [
            (
                "/cached".into(),
                "X-Forwarded-Host".into(),
                CheckId::CachePoisoning
            ),
            (
                "/ssti-blind".into(),
                "name".into(),
                CheckId::TemplateInjection
            ),
            (
                "/ssti-error".into(),
                "name".into(),
                CheckId::TemplateInjection
            ),
        ]
    );
    let cached = &report.issues[report
        .issues
        .iter()
        .position(|i| i.check == CheckId::CachePoisoning)
        .ok_or("no cache issue")?];
    assert!(
        cached.evidence.iter().any(|e| e == "x-cache: hit"),
        "{:?}",
        cached.evidence
    );
    let error = report
        .issues
        .iter()
        .find(|i| i.url.contains("ssti-error"))
        .ok_or("no error issue")?;
    assert!(error.evidence[0].contains("TemplateSyntaxError"));
    Ok(())
}

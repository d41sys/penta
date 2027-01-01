//! API scan against a local API whose CORS policy reflects any origin and whose GraphQL endpoint
//! answers introspection.

use std::net::SocketAddr;

use bytes::Bytes;
use domain::{HeaderList, TrafficTool, WorkspaceStore};
use http_body_util::{BodyExt, Full};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use policy::{EgressPacer, NoiseProfile, PaceConfig, ScopePolicy};
use proxy::api_scan::{ApiScanEvent, ApiScanOptions, requests_from_spec, run_api_scan};
use proxy::intruder::{AttackContext, AttackControl};
use proxy::scan_report::UntestedReason;
use tokio::net::TcpListener;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const SCHEMA: &str = r#"{"data":{"__schema":{"queryType":{"name":"Query"},"types":[{"name":"Query"},{"name":"User"}]}}}"#;

async fn start_api() -> Result<SocketAddr, Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let svc = service_fn(|req: Request<hyper::body::Incoming>| async move {
                    let origin = req
                        .headers()
                        .get("origin")
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_string);
                    let path = req.uri().path().to_string();
                    let body = req.into_body().collect().await?.to_bytes();
                    let text = if path == "/graphql"
                        && body.windows(8).any(|w| w == b"__schema")
                        // A filter that knows Penta by name would stop the probe.
                        && !String::from_utf8_lossy(&body).contains("Penta")
                    {
                        SCHEMA.to_string()
                    } else if path == "/graphql" {
                        r#"{"data":{"me":{"id":1}}}"#.to_string()
                    } else {
                        r#"{"id":1,"name":"alice"}"#.to_string()
                    };
                    let mut resp = Response::builder()
                        .status(200)
                        .header("Content-Type", "application/json");
                    if let Some(origin) = origin {
                        resp = resp
                            .header("Access-Control-Allow-Origin", origin)
                            .header("Access-Control-Allow-Credentials", "true");
                    }
                    Ok::<_, hyper::Error>(
                        resp.body(Full::new(Bytes::from(text)))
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
async fn spec_endpoints_are_sent_recorded_and_probed() -> TestResult {
    let addr = start_api().await?;
    let spec = r#"{"openapi":"3.0.0","info":{"title":"t","version":"1"},
        "servers":[{"url":"https://prod.example"}],
        "paths":{
          "/users/{id}":{"get":{"parameters":[{"name":"id","in":"path","schema":{"type":"integer"}}]}},
          "/graphql":{"post":{"requestBody":{"content":{"application/json":{"example":{"query":"{ me { id } }"}}}}}}
        }}"#;
    let headers = HeaderList::from_iter([("Authorization", "Bearer t")]);
    let requests = requests_from_spec(spec, &format!("http://{addr}"), &headers)?.requests;
    assert_eq!(requests.len(), 2, "{requests:?}");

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
    let mut rules = Vec::new();
    let report = run_api_scan(
        &requests,
        ApiScanOptions::default(),
        ctx,
        &AttackControl::default(),
        |event| {
            if let ApiScanEvent::Finding { finding } = event {
                rules.push(finding.rule_id.clone());
            }
        },
    )
    .await;

    assert_eq!(report.items_done, 2);
    // Two endpoints, one CORS probe for the origin, one introspection probe for /graphql.
    assert_eq!(report.requests_sent, 4, "{report:?}");
    assert!(
        rules
            .iter()
            .any(|r| r == "API8-ACTIVE-CORS-ORIGIN-REFLECTION"),
        "{rules:?}"
    );
    assert!(
        rules
            .iter()
            .any(|r| r == "API8-ACTIVE-GRAPHQL-INTROSPECTION"),
        "{rules:?}"
    );

    let traffic = store.list_traffic(10)?;
    assert_eq!(traffic.len(), 4);
    assert!(traffic.iter().all(|t| t.tool == TrafficTool::Scanner));
    let findings = store.list_findings()?;
    assert!(
        findings
            .iter()
            .any(|f| f.vuln_class == "API8-ACTIVE-GRAPHQL-INTROSPECTION" && f.traffic_id.is_some())
    );
    Ok(())
}

#[tokio::test]
async fn out_of_scope_endpoints_are_not_sent() -> TestResult {
    let addr = start_api().await?;
    let spec = r#"{"openapi":"3.0.0","info":{"title":"t","version":"1"},
        "paths":{"/users/1":{"get":{}}}}"#;
    let requests =
        requests_from_spec(spec, &format!("http://{addr}"), &HeaderList::new())?.requests;
    let policy = ScopePolicy::new(vec!["elsewhere.test".into()], vec![], true);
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
    let report = run_api_scan(
        &requests,
        ApiScanOptions::default(),
        ctx,
        &AttackControl::default(),
        |_| {},
    )
    .await;
    assert_eq!(report.requests_sent, 0);
    assert!(report.not_sent >= 1);
    // The request and the CORS probe that repeats it are one line.
    assert_eq!(report.untested.count(UntestedReason::NotSent), 1);
    assert!(store.list_traffic(10)?.is_empty());
    Ok(())
}

#[tokio::test]
async fn a_request_with_no_answer_is_listed_as_not_tested() -> TestResult {
    // A port nothing listens on.
    let closed = TcpListener::bind("127.0.0.1:0").await?.local_addr()?;
    let spec = r#"{"openapi":"3.0.0","info":{"title":"t","version":"1"},
        "paths":{"/users/1":{"get":{}}}}"#;
    let mut requests =
        requests_from_spec(spec, &format!("http://{closed}"), &HeaderList::new())?.requests;
    // Two operations at one address are two requests.
    for body in ["a", "b"] {
        let mut post = requests[0].clone();
        post.method = "POST".into();
        post.body = body.into();
        requests.push(post);
    }
    let policy = ScopePolicy::new(vec![closed.to_string()], vec![], true);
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
    let report = run_api_scan(
        &requests,
        ApiScanOptions::default(),
        ctx,
        &AttackControl::default(),
        |_| {},
    )
    .await;
    assert_eq!(report.untested.count(UntestedReason::NoAnswer), 3);
    assert_eq!(report.untested.total(), 3);
    Ok(())
}

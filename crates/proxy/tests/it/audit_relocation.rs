//! Parameters moved to another place, and repeated low alerts folded into a count.

use std::net::SocketAddr;

use bytes::Bytes;
use domain::{HeaderList, WorkspaceStore};
use http_body_util::{BodyExt, Full};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use policy::{EgressPacer, NoiseProfile, ScopePolicy};
use proxy::active::{
    ActiveAuditConfig, AuditReport, AuditRequest, CheckId, InsertionKind, run_active_audit,
};
use proxy::audit_config::{AuditStrategy, RelocationPlace};
use proxy::intruder::{AttackContext, AttackControl};
use proxy::scan_report::{ScanEnding, UntestedReason};
use tokio::net::TcpListener;

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// `/search` reflects only a JSON member `q` or the header `X-Term`. Every other path redirects
/// to whatever `next` or `url` says.
async fn app() -> Result<SocketAddr, Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let svc = service_fn(|req: Request<hyper::body::Incoming>| async move {
                    let (parts, body) = req.into_parts();
                    let body = body.collect().await.map(|b| b.to_bytes())?;
                    let mut response = Response::builder().header("Content-Type", "text/html");
                    let mut page = String::new();
                    if parts.uri.path() == "/search" {
                        let json = serde_json::from_slice::<serde_json::Value>(&body)
                            .ok()
                            .and_then(|v| Some(v.get("q")?.as_str()?.to_string()));
                        let header = parts
                            .headers
                            .get("x-term")
                            .and_then(|v| v.to_str().ok())
                            .map(str::to_string);
                        page = json.or(header).unwrap_or_default();
                    } else if let Some((_, to)) =
                        url::form_urlencoded::parse(parts.uri.query().unwrap_or("").as_bytes())
                            .find(|(name, _)| name == "next" || name == "url")
                    {
                        response = response.status(302).header("Location", to.as_ref());
                    }
                    Ok::<_, hyper::Error>(
                        response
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
    Ok(addr)
}

fn get(addr: SocketAddr, target: &str) -> AuditRequest {
    AuditRequest {
        method: "GET".into(),
        url: format!("http://{addr}{target}"),
        headers: HeaderList::new(),
        body: String::new(),
    }
}

fn only(check: CheckId) -> ActiveAuditConfig {
    ActiveAuditConfig {
        checks: vec![check],
        test_headers: Vec::new(),
        ..ActiveAuditConfig::default()
    }
}

async fn audit(
    store: &WorkspaceStore,
    requests: &[AuditRequest],
    cfg: &ActiveAuditConfig,
) -> AuditReport {
    let policy = ScopePolicy::new(vec!["127.0.0.1".into()], vec![], true);
    let pacer = EgressPacer::from_profile(NoiseProfile::Off);
    let ctx = AttackContext {
        policy: &policy,
        pacer: &pacer,
        store,
        blobs: None,
        bus: None,
        sessions: None,
    };
    run_active_audit(requests, cfg, ctx, &AttackControl::default(), |_| {}).await
}

#[tokio::test]
async fn a_flaw_behind_another_place_is_found_only_with_the_rule() -> TestResult {
    let addr = app().await?;
    let request = [get(addr, "/search?q=apple")];
    let store = WorkspaceStore::open_in_memory()?;
    let plain = audit(&store, &request, &only(CheckId::XssReflected)).await;
    assert!(plain.issues.is_empty(), "{plain:?}");

    for (place, kind, name) in [
        (RelocationPlace::Json, InsertionKind::Json, "/q"),
        (
            RelocationPlace::Header("X-Term".into()),
            InsertionKind::Header,
            "X-Term",
        ),
    ] {
        let store = WorkspaceStore::open_in_memory()?;
        let cfg = ActiveAuditConfig {
            relocations: vec![place],
            ..only(CheckId::XssReflected)
        };
        let report = audit(&store, &request, &cfg).await;
        let [issue] = report.issues.as_slice() else {
            return Err(format!("{report:?}").into());
        };
        assert_eq!(issue.insertion_point.kind, kind);
        assert_eq!(issue.insertion_point.name, name);
        assert!(issue.detail.contains("Reached by moving `q`"), "{issue:?}");
        assert_eq!(store.list_findings()?.len(), 1);
    }
    Ok(())
}

#[tokio::test]
async fn unsafe_header_targets_send_nothing() -> TestResult {
    let addr = app().await?;
    let request = [get(addr, "/search?q=apple")];
    let store = WorkspaceStore::open_in_memory()?;
    let plain = audit(&store, &request, &only(CheckId::XssReflected)).await;
    let cfg = ActiveAuditConfig {
        relocations: ["Host", "Transfer-Encoding", "X-A\r\nX-B"]
            .into_iter()
            .map(|name| RelocationPlace::Header(name.into()))
            .collect(),
        ..only(CheckId::XssReflected)
    };
    let report = audit(&store, &request, &cfg).await;
    assert_eq!(report.requests_sent, plain.requests_sent);
    let warning = report.warning.unwrap_or_default();
    assert!(warning.contains("Transfer-Encoding"), "{warning}");
    Ok(())
}

#[tokio::test]
async fn moved_parameters_keep_the_budgets() -> TestResult {
    let addr = app().await?;
    let store = WorkspaceStore::open_in_memory()?;
    let query: Vec<String> = (0..20).map(|i| format!("p{i}=1")).collect();
    let request = [get(addr, &format!("/search?{}", query.join("&")))];
    let cfg = ActiveAuditConfig {
        strategy: AuditStrategy::Fast,
        relocations: vec![RelocationPlace::Json],
        ..only(CheckId::XssReflected)
    };
    let report = audit(&store, &request, &cfg).await;
    // Fast takes 32 inputs of a request: the 20 and the path, then 11 of the moved ones.
    assert_eq!(report.untested.count(UntestedReason::OverRequestLimit), 9);

    let cfg = ActiveAuditConfig {
        max_requests: 7,
        ..cfg
    };
    let report = audit(&store, &request, &cfg).await;
    assert_eq!(report.requests_sent, 7);
    assert_eq!(report.ending, ScanEnding::BudgetSpent);
    Ok(())
}

#[tokio::test]
async fn repeated_low_alerts_are_counted_and_distinct_ones_stay() -> TestResult {
    let addr = app().await?;
    let mut requests: Vec<_> = ["a", "b", "c", "d", "e", "f"]
        .iter()
        .map(|page| get(addr, &format!("/{page}?next=/home")))
        .collect();
    requests.push(get(addr, "/g?url=/home"));
    for (max_repeats, listed, folded) in [(2, 3, 4), (0, 7, 0)] {
        let store = WorkspaceStore::open_in_memory()?;
        let cfg = ActiveAuditConfig {
            max_repeats,
            ..only(CheckId::OpenRedirect)
        };
        let report = audit(&store, &requests, &cfg).await;
        assert_eq!(report.issues.len(), listed, "{report:?}");
        assert_eq!(store.list_findings()?.len(), listed);
        assert_eq!(report.folded.iter().map(|f| f.count).sum::<usize>(), folded);
        assert!(
            report
                .issues
                .iter()
                .any(|i| i.insertion_point.name == "url")
        );
    }
    Ok(())
}

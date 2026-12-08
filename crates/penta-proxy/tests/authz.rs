//! Authorization testing against an app where one endpoint checks ownership and one does not.

use std::collections::BTreeMap;
use std::net::SocketAddr;

use bytes::Bytes;
use http_body_util::Full;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use penta_core::{TrafficTool, WorkspaceStore};
use penta_policy::{EgressPacer, PaceConfig, ScopePolicy};
use penta_proxy::authz::{
    AuthzConfig, AuthzIdentity, AuthzOriginal, AuthzVerdict, check_authorization,
};
use penta_proxy::intruder::{AttackContext, AttackControl};
use penta_proxy::replay::ReplayRequest;
use tokio::net::TcpListener;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const ALICE_ORDER: &str = r#"{"id":7,"owner":"alice","items":["lamp","desk"],"total":120}"#;

/// `/orders/7` belongs to alice but any logged-in user can read it (IDOR); `/admin/stats`
/// checks the role. Requests without a session get 401.
fn respond(path: &str, cookie: &str) -> (u16, String) {
    let user = cookie.strip_prefix("sid=").unwrap_or_default();
    match (path, user) {
        (_, "") => (401, "login required".into()),
        ("/orders/7", _) => (200, ALICE_ORDER.into()),
        ("/admin/stats", "admin") => (200, r#"{"users":12,"orders":340}"#.into()),
        ("/admin/stats", _) => (403, "forbidden".into()),
        _ => (404, String::new()),
    }
}

async fn start_app() -> Result<SocketAddr, Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let svc = service_fn(|req: Request<hyper::body::Incoming>| async move {
                    let cookie = req
                        .headers()
                        .get("cookie")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or_default()
                        .to_string();
                    let (status, body) = respond(req.uri().path(), &cookie);
                    Ok::<_, hyper::Error>(
                        Response::builder()
                            .status(status)
                            .header("Content-Type", "application/json")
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
async fn idor_is_flagged_and_role_checks_count_as_enforced() -> TestResult {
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
    };
    let bob = AuthzIdentity {
        name: "bob".into(),
        headers: BTreeMap::from([("Cookie".into(), "sid=bob".into())]),
    };
    let config = AuthzConfig::default();
    let control = AttackControl::default();
    let admin_request = |path: &str| ReplayRequest {
        method: "GET".into(),
        url: format!("http://{addr}{path}"),
        headers: BTreeMap::from([
            ("Cookie".into(), "sid=admin".into()),
            ("Accept".into(), "application/json".into()),
        ]),
        body: Vec::new(),
    };

    let order = admin_request("/orders/7");
    let result = check_authorization(
        AuthzOriginal {
            request: &order,
            status: 200,
            body: ALICE_ORDER.as_bytes(),
            traffic_id: Some(1),
        },
        std::slice::from_ref(&bob),
        &config,
        ctx,
        &control,
    )
    .await
    .ok_or("order check produced no result")?;
    let verdicts: Vec<_> = result
        .variants
        .iter()
        .map(|v| (v.identity.as_str(), v.status, v.verdict))
        .collect();
    assert_eq!(
        verdicts,
        vec![
            ("bob", 200, AuthzVerdict::Bypassed),
            ("Unauthenticated", 401, AuthzVerdict::Enforced),
        ]
    );
    assert_eq!(result.worst(), Some(AuthzVerdict::Bypassed));

    let stats = admin_request("/admin/stats");
    let result = check_authorization(
        AuthzOriginal {
            request: &stats,
            status: 200,
            body: br#"{"users":12,"orders":340}"#,
            traffic_id: Some(2),
        },
        std::slice::from_ref(&bob),
        &config,
        ctx,
        &control,
    )
    .await
    .ok_or("stats check produced no result")?;
    assert_eq!(result.worst(), Some(AuthzVerdict::Enforced));

    for variant in &result.variants {
        let record = store
            .get_traffic_by_id(variant.traffic_id)?
            .ok_or("variant not recorded")?;
        assert_eq!(record.tool, TrafficTool::Authz);
    }

    let delete = ReplayRequest {
        method: "DELETE".into(),
        ..admin_request("/orders/7")
    };
    let skipped = check_authorization(
        AuthzOriginal {
            request: &delete,
            status: 200,
            body: b"",
            traffic_id: None,
        },
        std::slice::from_ref(&bob),
        &config,
        ctx,
        &control,
    )
    .await;
    assert!(skipped.is_none(), "unsafe methods are skipped by default");
    Ok(())
}

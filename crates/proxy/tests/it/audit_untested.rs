//! What an active audit and the parameter miner say about the inputs they did not test.

use std::net::SocketAddr;
use std::sync::atomic::Ordering;

use bytes::Bytes;
use domain::{HeaderList, WorkspaceStore};
use http_body_util::Full;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use policy::{EgressPacer, NoiseProfile, ScopePolicy};
use proxy::active::{
    ActiveAuditConfig, AuditEvent, AuditReport, AuditRequest, CheckId, InsertionKind,
    run_active_audit,
};
use proxy::intruder::{AttackContext, AttackControl};
use proxy::scan_report::{MAX_LISTED_UNTESTED, ScanEnding, UntestedReason};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// Echoes the query back as HTML. Under `/open` every value comes back raw; elsewhere only the
/// value of `last` does, and the rest is escaped.
async fn echo_app() -> Result<SocketAddr, Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let svc = service_fn(|req: Request<hyper::body::Incoming>| async move {
                    let open = req.uri().path().starts_with("/open");
                    let body: String =
                        url::form_urlencoded::parse(req.uri().query().unwrap_or("").as_bytes())
                            .map(|(name, value)| {
                                if open || name == "last" {
                                    format!("<p>{value}</p>")
                                } else {
                                    format!("<p>{}</p>", value.replace('<', "&lt;"))
                                }
                            })
                            .collect();
                    Ok::<_, std::convert::Infallible>(
                        Response::builder()
                            .header("Content-Type", "text/html")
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

/// Accepts every connection and drops it.
async fn dead_app() -> Result<SocketAddr, Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            drop(stream);
        }
    });
    Ok(addr)
}

fn get(addr: SocketAddr, target: &str) -> AuditRequest {
    AuditRequest {
        method: "GET".into(),
        url: format!("http://{addr}{target}"),
        headers: HeaderList::new(),
        body: Vec::new(),
    }
}

/// The reflected XSS check alone, on query and path inputs, at the Balanced strategy.
fn xss_only() -> ActiveAuditConfig {
    ActiveAuditConfig {
        checks: vec![CheckId::XssReflected],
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

/// The names of the listed inputs left out for `reason`, with their targets.
fn listed(report: &AuditReport, reason: UntestedReason) -> Vec<(String, String)> {
    report
        .untested
        .listed()
        .iter()
        .filter(|u| u.reason == reason)
        .map(|u| {
            let target = u.url.splitn(4, '/').nth(3).unwrap_or_default();
            let name = u.input.as_ref().map_or("", |(_, name)| name);
            (format!("/{target}"), name.to_string())
        })
        .collect()
}

#[tokio::test]
async fn a_shared_parameter_name_is_tested_on_every_endpoint() -> TestResult {
    let addr = echo_app().await?;
    let safe = ["/a?id=1", "/b?id=1", "/c?id=1", "/d?id=1", "/e?id=1"];
    let open = ["/open/x?id=1", "/open/y?id=1", "/open/z?id=1"];
    for order in [
        [&safe[..], &open[..]].concat(),
        [&open[..], &safe[..]].concat(),
    ] {
        let store = WorkspaceStore::open_in_memory()?;
        let requests: Vec<_> = order.iter().map(|t| get(addr, t)).collect();
        let report = audit(&store, &requests, &xss_only()).await;
        assert_eq!(report.issues.len(), 3, "{report:?}");
        assert_eq!(store.list_findings()?.len(), 3, "{order:?}");
        assert_eq!(report.items_done, 8);
    }
    Ok(())
}

#[tokio::test]
async fn every_confirmed_issue_is_stored() -> TestResult {
    let addr = echo_app().await?;
    let store = WorkspaceStore::open_in_memory()?;
    let requests: Vec<_> = (0..8)
        .map(|i| get(addr, &format!("/open/{}?p{i}=1", char::from(b'a' + i))))
        .collect();
    let report = audit(&store, &requests, &xss_only()).await;
    assert_eq!(report.issues.len(), 8);
    assert_eq!(store.list_findings()?.len(), 8);
    Ok(())
}

#[tokio::test]
async fn inputs_over_the_request_limit_are_listed() -> TestResult {
    let addr = echo_app().await?;
    let store = WorkspaceStore::open_in_memory()?;
    let mut target: String = (0..100).map(|i| format!("p{i}=1&")).collect();
    target.insert_str(0, "/form?");
    target.push_str("last=1");
    let report = audit(&store, &[get(addr, &target)], &xss_only()).await;
    let names: Vec<String> = listed(&report, UntestedReason::OverRequestLimit)
        .into_iter()
        .map(|(_, name)| name)
        .collect();
    assert_eq!(names, ["p96", "p97", "p98", "p99", "last", "path[1]"]);
    // The strategy chose the limit, so the scan is whole.
    assert_eq!(report.ending, ScanEnding::Completed);
    assert!(!report.untested.is_incomplete());
    Ok(())
}

#[tokio::test]
async fn long_json_arrays_are_listed_past_their_limit() -> TestResult {
    let addr = echo_app().await?;
    let store = WorkspaceStore::open_in_memory()?;
    let request = AuditRequest {
        method: "POST".into(),
        body: r#"{"ids":[0,1,2,3,4,5,6,7,8,{"deep":9}]}"#.into(),
        ..get(addr, "/")
    };
    let report = audit(&store, &[request], &xss_only()).await;
    assert_eq!(
        listed(&report, UntestedReason::OverRequestLimit),
        [
            ("/".to_string(), "/ids/8".to_string()),
            ("/".to_string(), "/ids/9/deep".to_string())
        ]
    );
    Ok(())
}

#[tokio::test]
async fn a_server_that_never_answers_is_not_a_clean_result() -> TestResult {
    let addr = dead_app().await?;
    let store = WorkspaceStore::open_in_memory()?;
    let report = audit(&store, &[get(addr, "/a?id=1"), get(addr, "/")], &xss_only()).await;
    assert_eq!(report.items_done, 0);
    // A request without inputs is listed as a whole.
    assert_eq!(
        listed(&report, UntestedReason::NoAnswer),
        [("/a?id=1", "id"), ("/a?id=1", "path[1]"), ("/", "")]
            .map(|(target, name)| (target.to_string(), name.to_string()))
    );
    assert!(report.untested.is_incomplete());
    Ok(())
}

#[tokio::test]
async fn a_spent_budget_is_the_ending_and_lists_the_rest() -> TestResult {
    let addr = echo_app().await?;
    let store = WorkspaceStore::open_in_memory()?;
    let requests: Vec<_> = ["/?a=1", "/?b=1", "/?c=1", "/?d=1", "/?e=1"]
        .iter()
        .map(|t| get(addr, t))
        .collect();
    let cfg = ActiveAuditConfig {
        max_requests: 4,
        ..xss_only()
    };
    let report = audit(&store, &requests, &cfg).await;
    assert_eq!(report.items_done, 1);
    assert_eq!(report.ending, ScanEnding::BudgetSpent);
    assert_eq!(
        listed(&report, UntestedReason::BudgetSpent),
        [
            ("/?b=1", "b"),
            ("/?c=1", "c"),
            ("/?d=1", "d"),
            ("/?e=1", "e")
        ]
        .map(|(target, name)| (target.to_string(), name.to_string()))
    );
    assert_eq!(report.untested.total(), 4);
    Ok(())
}

#[tokio::test]
async fn a_stopped_scan_lists_what_was_left() -> TestResult {
    let addr = echo_app().await?;
    let store = WorkspaceStore::open_in_memory()?;
    let policy = ScopePolicy::new(vec!["127.0.0.1".into()], vec![], true);
    let pacer = EgressPacer::from_profile(NoiseProfile::Off);
    let ctx = AttackContext {
        policy: &policy,
        pacer: &pacer,
        store: &store,
        blobs: None,
        bus: None,
        sessions: None,
    };
    let requests: Vec<_> = ["/?a=1", "/?b=1", "/?c=1"].map(|t| get(addr, t)).into();
    let control = AttackControl::default();
    let report = run_active_audit(&requests, &xss_only(), ctx, &control, |event| {
        if matches!(event, AuditEvent::Item { index: 1, .. }) {
            control.stop();
        }
    })
    .await;
    assert_eq!(report.ending, ScanEnding::Stopped);
    assert_eq!(report.items_done, 1);
    assert_eq!(
        listed(&report, UntestedReason::Stopped),
        [("/?b=1", "b"), ("/?c=1", "c")]
            .map(|(target, name)| (target.to_string(), name.to_string()))
    );
    Ok(())
}

#[tokio::test]
async fn numbered_paths_are_one_route_and_methods_are_apart() -> TestResult {
    let addr = echo_app().await?;
    let store = WorkspaceStore::open_in_memory()?;
    let mut requests: Vec<_> = (1..=12)
        .map(|n| get(addr, &format!("/orders/{n}?id=1")))
        .collect();
    requests.push(AuditRequest {
        method: "POST".into(),
        ..get(addr, "/orders/1?id=1")
    });
    let report = audit(&store, &requests, &xss_only()).await;
    let ids: Vec<String> = listed(&report, UntestedReason::Repeated)
        .into_iter()
        .filter(|(_, name)| name == "id")
        .map(|(target, _)| target)
        .collect();
    let expected: Vec<String> = (6..=12).map(|n| format!("/orders/{n}?id=1")).collect();
    assert_eq!(ids, expected);
    assert_eq!(report.items_done, 13);
    // Six requests with a baseline pair and two probes on each of three inputs; the other
    // seven had nothing left to test and sent nothing.
    assert_eq!(report.requests_sent, 6 * (2 + 3 * 2));
    Ok(())
}

#[tokio::test]
async fn a_cookie_is_tested_a_few_times_per_site() -> TestResult {
    let addr = echo_app().await?;
    let store = WorkspaceStore::open_in_memory()?;
    let requests: Vec<_> = (0..20u8)
        .map(|i| AuditRequest {
            headers: HeaderList::from_iter([("Cookie", "sid=1; csrftoken=2")]),
            ..get(addr, &format!("/{}", char::from(b'a' + i)))
        })
        .collect();
    let report = audit(&store, &requests, &xss_only()).await;
    assert_eq!(report.untested.count(UntestedReason::Repeated), 15);
    assert_eq!(report.untested.count(UntestedReason::RarelyUseful), 20);
    assert!(report.untested.listed().iter().all(|u| {
        u.input
            .as_ref()
            .is_some_and(|(kind, _)| *kind == InsertionKind::Cookie)
    }));
    Ok(())
}

#[tokio::test]
async fn a_repeat_of_a_request_tests_only_the_cookie_it_adds() -> TestResult {
    let addr = echo_app().await?;
    let store = WorkspaceStore::open_in_memory()?;
    let with_cookie = AuditRequest {
        headers: HeaderList::from_iter([("Cookie", "sid=1")]),
        ..get(addr, "/?id=1")
    };
    let requests = [get(addr, "/?id=1"), with_cookie.clone(), with_cookie];
    let report = audit(&store, &requests, &xss_only()).await;
    assert_eq!(report.items_done, 3);
    assert_eq!(report.requests_sent, 2 * (2 + 2));
    assert_eq!(report.untested.total(), 0);
    Ok(())
}

#[tokio::test]
async fn the_counts_hold_past_the_list() -> TestResult {
    let addr = echo_app().await?;
    let store = WorkspaceStore::open_in_memory()?;
    let target: String = (0..1_200).map(|i| format!("p{i}=1&")).collect();
    let report = audit(&store, &[get(addr, &format!("/?{target}"))], &xss_only()).await;
    assert_eq!(report.untested.listed().len(), MAX_LISTED_UNTESTED);
    assert_eq!(
        report.untested.count(UntestedReason::OverRequestLimit),
        1_200 - 96
    );
    Ok(())
}

#[tokio::test]
async fn an_unanswered_try_leaves_the_input_to_the_next_request() -> TestResult {
    let (dead, addr) = (dead_app().await?, echo_app().await?);
    let store = WorkspaceStore::open_in_memory()?;
    // Seven tries on a route of the silent server: none is taken for a test.
    let mut requests: Vec<_> = (1..=7)
        .map(|n| get(dead, &format!("/orders/{n}?id=1")))
        .collect();
    requests.push(get(addr, "/?id=1"));
    let report = audit(&store, &requests, &xss_only()).await;
    assert_eq!(report.untested.count(UntestedReason::Repeated), 0);
    assert_eq!(report.untested.count(UntestedReason::NoAnswer), 7 * 3);
    assert_eq!(report.items_done, 1);
    Ok(())
}

/// A firewall that drops one kind of probe must not lift the limit for each route.
#[tokio::test]
async fn an_input_answered_in_part_counts_as_a_try() -> TestResult {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut buf = [0_u8; 4096];
            let n = stream.read(&mut buf).await.unwrap_or(0);
            let head = String::from_utf8_lossy(&buf[..n]).into_owned();
            if !head.contains('\'') && !head.contains("%27") {
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok",
                    )
                    .await;
            }
        }
    });
    let store = WorkspaceStore::open_in_memory()?;
    let requests: Vec<_> = (1..=7)
        .map(|n| get(addr, &format!("/orders/{n}?id=1")))
        .collect();
    let cfg = ActiveAuditConfig {
        checks: vec![CheckId::SqlError, CheckId::XssReflected],
        ..xss_only()
    };
    let report = audit(&store, &requests, &cfg).await;
    let repeated = listed(&report, UntestedReason::Repeated);
    assert!(
        repeated.iter().any(|(_, name)| name == "id"),
        "{repeated:?}"
    );
    Ok(())
}

#[tokio::test]
async fn a_repeat_of_an_unfinished_request_is_not_done() -> TestResult {
    let addr = echo_app().await?;
    let store = WorkspaceStore::open_in_memory()?;
    let with_cookie = AuditRequest {
        headers: HeaderList::from_iter([("Cookie", "sid=1")]),
        ..get(addr, "/?id=1")
    };
    let requests = [get(addr, "/?id=1"), with_cookie.clone(), with_cookie];
    let cfg = ActiveAuditConfig {
        max_requests: 4,
        ..xss_only()
    };
    let report = audit(&store, &requests, &cfg).await;
    assert_eq!(report.items_done, 1);
    assert_eq!(
        listed(&report, UntestedReason::BudgetSpent),
        [("/?id=1".to_string(), "sid".to_string())]
    );
    Ok(())
}

#[tokio::test]
async fn a_repeat_read_as_json_still_lists_its_long_array() -> TestResult {
    let addr = echo_app().await?;
    let store = WorkspaceStore::open_in_memory()?;
    let post = |content_type: &str| AuditRequest {
        method: "POST".into(),
        headers: HeaderList::from_iter([("Content-Type", content_type)]),
        body: "[0,1,2,3,4,5,6,7,8]".into(),
        ..get(addr, "/")
    };
    let requests = [
        post("application/x-www-form-urlencoded"),
        post("application/json"),
    ];
    let report = audit(&store, &requests, &xss_only()).await;
    assert_eq!(
        listed(&report, UntestedReason::OverRequestLimit),
        [("/".to_string(), "/8".to_string())]
    );
    Ok(())
}

/// Refuses a form without the right token with `refusal`, and takes one token only `uses`
/// times.
async fn token_app(
    refusal: &'static str,
    uses: usize,
) -> Result<SocketAddr, Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let left = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(uses));
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut got = vec![0_u8; 8192];
            let n = stream.read(&mut got).await.unwrap_or(0);
            let ok = String::from_utf8_lossy(&got[..n]).contains("csrf_token=good")
                && left
                    .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
                    .is_ok();
            let status = if ok { "200 OK" } else { refusal };
            let answer =
                format!("HTTP/1.1 {status}\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
            let _ = stream.write_all(answer.as_bytes()).await;
        }
    });
    Ok(addr)
}

#[tokio::test]
async fn the_inputs_of_a_refused_form_are_not_reported_as_tested() -> TestResult {
    // A token that is wrong, and one that is good for a single request.
    for (refusal, token, uses) in [
        ("403 Forbidden", "stale", usize::MAX),
        ("403 Forbidden", "good", 1),
        ("422 Unprocessable Content", "stale", usize::MAX),
        ("400 Bad Request", "good", 1),
    ] {
        let addr = token_app(refusal, uses).await?;
        let form = AuditRequest {
            method: "POST".into(),
            url: format!("http://{addr}/comment"),
            headers: HeaderList::from_iter([("Content-Type", "application/x-www-form-urlencoded")]),
            body: format!("csrf_token={token}&comment=1").into_bytes(),
        };
        let store = WorkspaceStore::open_in_memory()?;
        let config = ActiveAuditConfig {
            form_requests: vec![form.clone()],
            ..xss_only()
        };
        let report = audit(&store, &[form], &config).await;
        assert!(
            listed(&report, UntestedReason::Refused)
                .contains(&("/comment".to_string(), "comment".to_string())),
            "{token}: {report:?}"
        );
        assert_eq!(report.items_done, 0, "{token}");
        assert!(
            store
                .tries()?
                .iter()
                .all(|tried| tried.verdict != domain::Verdict::NoIssue),
            "{token}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn a_422_to_a_request_no_form_made_is_not_a_refusal() -> TestResult {
    // An imported API route answers its made-up values so.
    let addr = token_app("422 Unprocessable Content", 0).await?;
    let call = AuditRequest {
        method: "GET".into(),
        url: format!("http://{addr}/users?id=1"),
        headers: HeaderList::new(),
        body: Vec::new(),
    };
    let store = WorkspaceStore::open_in_memory()?;
    let report = audit(&store, &[call], &xss_only()).await;
    assert!(
        listed(&report, UntestedReason::Refused).is_empty(),
        "{report:?}"
    );
    Ok(())
}

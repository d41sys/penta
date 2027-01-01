//! Intruder's Follow redirects setting against two loopback servers: `Never` keeps the 30x row,
//! the other modes show the last response of the chain, and a redirect to another origin does
//! not carry Cookie or Authorization.

#![allow(clippy::unwrap_used, clippy::expect_used)]
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use domain::{HeaderList, WorkspaceStore};
use http_body_util::Full;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use policy::{EgressPacer, PaceConfig, ScopePolicy};
use proxy::intruder::{
    AttackContext, AttackControl, GrepSettings, IntruderAttack, IntruderConfig, IntruderMode,
    IntruderRow, ResourcePool, run_intruder_attack,
};
use proxy::payloads::{PayloadSet, PayloadSource};
use proxy::replay::RedirectMode;
use tokio::net::TcpListener;

/// The headers of each request a server saw, by path.
type Seen = Arc<Mutex<Vec<(String, BTreeMap<String, String>)>>>;

/// A server that answers `/hop/*` and `/away/*` with a 302 (to `/landed/*` on itself, or to
/// `elsewhere`) and everything else with 200 "landed".
async fn serve(elsewhere: Option<SocketAddr>) -> (SocketAddr, Seen) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen: Seen = Arc::default();
    let record = Arc::clone(&seen);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let record = Arc::clone(&record);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let record = Arc::clone(&record);
                    async move {
                        let path = req.uri().path().to_string();
                        let headers = req
                            .headers()
                            .iter()
                            .filter_map(|(k, v)| {
                                Some((k.as_str().to_string(), v.to_str().ok()?.to_string()))
                            })
                            .collect();
                        record.lock().unwrap().push((path.clone(), headers));
                        let tail = path.rsplit('/').next().unwrap_or_default();
                        let reply = Response::builder();
                        let left = path
                            .strip_prefix("/chain/")
                            .and_then(|n| n.parse::<usize>().ok());
                        let reply = if let Some(n) = left.filter(|&n| n > 0) {
                            reply
                                .status(307)
                                .header("location", format!("/chain/{}", n - 1))
                        } else if path == "/limited" {
                            reply.status(429)
                        } else if path == "/to-name" {
                            let other = elsewhere.map_or(0, |a| a.port());
                            reply
                                .status(302)
                                .header("location", format!("http://localhost:{other}/limited"))
                        } else if path.starts_with("/c/") {
                            reply
                                .status(302)
                                .header("location", path.replacen("/c/", "/landed/", 1))
                        } else if path == "/broken" {
                            reply
                                .status(307)
                                .header("location", "http://127.0.0.1:1/dead")
                        } else if path.starts_with("/hop/") {
                            reply
                                .status(302)
                                .header("location", format!("/landed/{tail}"))
                        } else if let (true, Some(other)) = (path.starts_with("/away/"), elsewhere)
                        {
                            reply
                                .status(302)
                                .header("location", format!("http://{other}/landed/{tail}"))
                        } else {
                            reply.status(200)
                        };
                        let body = match path.strip_prefix("/landed/") {
                            Some(p) => format!("/c/{p}|"),
                            None => "landed".to_string(),
                        };
                        Ok::<_, hyper::Error>(reply.body(Full::new(Bytes::from(body))).unwrap())
                    }
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    (addr, seen)
}

async fn attack(
    origin: SocketAddr,
    also: Option<SocketAddr>,
    path: &str,
    mode: RedirectMode,
) -> Vec<IntruderRow> {
    let allowed = std::iter::once(origin)
        .chain(also)
        .map(|a| a.to_string())
        .collect();
    let mut headers = HeaderList::new();
    headers.push("Cookie", "session=secret");
    headers.push("Authorization", "Bearer secret");
    let attack = IntruderAttack {
        request: IntruderConfig {
            method: "GET".to_string(),
            url_template: format!("http://{origin}{path}/§a§"),
            headers,
            body_template: String::new(),
            mode: IntruderMode::Sniper,
            payload_lists: Vec::new(),
            max_requests: 10,
            tags: false,
        },
        payload_sets: vec![PayloadSet {
            source: PayloadSource::List {
                items: vec!["one".to_string()],
            },
            processing: Vec::new(),
            url_encode_chars: None,
        }],
        grep: GrepSettings::default(),
        pool: ResourcePool {
            redirects: mode,
            ..ResourcePool::default()
        },
        send_baseline: false,
    };
    let policy = ScopePolicy::new(allowed, vec![], true);
    let pacer = EgressPacer::new(PaceConfig {
        requests_per_second: 1000.0,
        burst: 1000.0,
    });
    let store = WorkspaceStore::open_in_memory().unwrap();
    let ctx = AttackContext {
        policy: &policy,
        pacer: &pacer,
        store: &store,
        blobs: None,
        bus: None,
        sessions: None,
    };
    run_intruder_attack(&attack, ctx, &AttackControl::default(), |_| {})
        .await
        .rows
}

#[tokio::test]
async fn never_keeps_the_redirect_and_follow_shows_the_final_response() {
    let (origin, seen) = serve(None).await;
    let never = attack(origin, None, "/hop", RedirectMode::Never).await;
    assert_eq!(never.len(), 1);
    assert_eq!(never[0].status_code, Some(302));
    assert_eq!(seen.lock().unwrap().len(), 1, "nothing followed");

    for mode in [RedirectMode::SameHost, RedirectMode::Always] {
        seen.lock().unwrap().clear();
        let rows = attack(origin, None, "/hop", mode).await;
        assert_eq!(rows[0].status_code, Some(200), "{mode:?}");
        assert_eq!(rows[0].response_bytes, "/c/one|".len(), "{mode:?}");
        let paths: Vec<String> = seen
            .lock()
            .unwrap()
            .iter()
            .map(|(p, _)| p.clone())
            .collect();
        assert_eq!(paths, ["/hop/one", "/landed/one"], "{mode:?}");
    }
}

#[tokio::test]
async fn a_redirect_to_another_origin_leaves_cookie_and_authorization_behind() {
    let (elsewhere, other_seen) = serve(None).await;
    let (origin, origin_seen) = serve(Some(elsewhere)).await;

    let rows = attack(origin, Some(elsewhere), "/away", RedirectMode::Always).await;
    assert_eq!(rows[0].status_code, Some(200));
    let sent = origin_seen.lock().unwrap().clone();
    assert_eq!(
        sent[0].1.get("cookie").map(String::as_str),
        Some("session=secret")
    );
    assert_eq!(
        sent[0].1.get("authorization").map(String::as_str),
        Some("Bearer secret")
    );
    let landed = other_seen.lock().unwrap().clone();
    assert_eq!(landed.len(), 1, "the other origin was reached");
    assert_eq!(landed[0].0, "/landed/one");
    assert!(!landed[0].1.contains_key("cookie"), "{:?}", landed[0].1);
    assert!(
        !landed[0].1.contains_key("authorization"),
        "{:?}",
        landed[0].1
    );

    // On-site only does not leave the origin at all: the row keeps the 302.
    other_seen.lock().unwrap().clear();
    let rows = attack(origin, Some(elsewhere), "/away", RedirectMode::SameHost).await;
    assert_eq!(rows[0].status_code, Some(302));
    assert!(other_seen.lock().unwrap().is_empty());
}

/// What the pacer counted for one host: tokens taken and distress statuses seen.
#[derive(Debug, PartialEq, Eq)]
struct HostCounts {
    host: String,
    tokens: u64,
    distress: u64,
}

/// `POST` to `path` (with a payload in its query) under `redirects`, `retries` and
/// `max_requests`; the run and the pacer's count of tokens taken, by host.
async fn post(
    origin: SocketAddr,
    path: &str,
    retries: u8,
    max_requests: usize,
) -> (proxy::intruder::IntruderRunResult, Vec<HostCounts>) {
    let attack = IntruderAttack {
        request: IntruderConfig {
            method: "POST".to_string(),
            url_template: format!("http://{origin}{path}?p=§a§"),
            headers: HeaderList::new(),
            body_template: "x=1".to_string(),
            mode: IntruderMode::Sniper,
            payload_lists: Vec::new(),
            max_requests,
            tags: false,
        },
        payload_sets: vec![PayloadSet {
            source: PayloadSource::List {
                items: vec!["one".to_string()],
            },
            processing: Vec::new(),
            url_encode_chars: None,
        }],
        grep: GrepSettings::default(),
        pool: ResourcePool {
            redirects: RedirectMode::Always,
            retries,
            ..ResourcePool::default()
        },
        send_baseline: false,
    };
    run_with(&attack, vec![origin.to_string()]).await
}

/// Runs `attack` with `allowed` hosts in scope: the run and the pacer's per-host counts.
async fn run_with(
    attack: &IntruderAttack,
    allowed: Vec<String>,
) -> (proxy::intruder::IntruderRunResult, Vec<HostCounts>) {
    let policy = ScopePolicy::new(allowed, vec![], true);
    let pacer = EgressPacer::new(PaceConfig {
        requests_per_second: 1000.0,
        burst: 1000.0,
    });
    let store = WorkspaceStore::open_in_memory().unwrap();
    let ctx = AttackContext {
        policy: &policy,
        pacer: &pacer,
        store: &store,
        blobs: None,
        bus: None,
        sessions: None,
    };
    let run = run_intruder_attack(attack, ctx, &AttackControl::default(), |_| {}).await;
    let taken = pacer
        .host_stats()
        .into_iter()
        .map(|s| HostCounts {
            host: s.host,
            tokens: s.requests_total,
            distress: s.throttle_events,
        })
        .collect();
    (run, taken)
}

#[tokio::test]
async fn every_hop_is_paced_and_counted() {
    let (origin, seen) = serve(None).await;
    let (run, taken) = post(origin, "/chain/2", 0, 10).await;
    assert_eq!(run.rows[0].status_code, Some(200));
    assert_eq!(seen.lock().unwrap().len(), 3, "the chain has three hops");
    assert_eq!(run.total_sent, 3, "the count is what went on the wire");
    assert_eq!(
        taken,
        [HostCounts {
            host: "127.0.0.1".to_string(),
            tokens: 3,
            distress: 0
        }],
        "a token for each hop"
    );
    assert_eq!(run.rows[0].chain_stop, None);
}

#[tokio::test]
async fn hops_count_against_the_request_limit() {
    let (origin, seen) = serve(None).await;
    // One payload, a limit of two requests: the first hop is followed, the second is not.
    let (run, _) = post(origin, "/chain/5", 0, 2).await;
    assert_eq!(seen.lock().unwrap().len(), 2);
    assert_eq!(run.total_sent, 2);
    assert_eq!(run.rows[0].status_code, Some(307));
    assert!(
        run.rows[0]
            .chain_stop
            .as_deref()
            .is_some_and(|n| n.contains("request limit")),
        "{:?}",
        run.rows[0].chain_stop
    );
}

#[tokio::test]
async fn a_failed_later_hop_is_not_retried_from_the_start() {
    let (origin, seen) = serve(None).await;
    let (run, _) = post(origin, "/broken", 2, 10).await;
    let posts = seen.lock().unwrap().len();
    assert_eq!(
        posts, 1,
        "the first request was sent once, not once per retry"
    );
    let row = &run.rows[0];
    assert_eq!(row.status_code, Some(307), "the last good response stays");
    assert!(row.error.is_none());
    assert!(
        row.chain_stop
            .as_deref()
            .is_some_and(|n| n.starts_with("Redirect to http://127.0.0.1:1/dead failed")),
        "{:?}",
        row.chain_stop
    );
}

fn numbers(to: i64) -> PayloadSet {
    PayloadSet {
        source: PayloadSource::Numbers {
            from: 1,
            to,
            step: 1,
            format: proxy::payloads::NumberFormat::Decimal,
            min_digits: 0,
        },
        processing: Vec::new(),
        url_encode_chars: None,
    }
}

fn flood(origin: SocketAddr, payloads: i64, max_requests: usize) -> IntruderAttack {
    IntruderAttack {
        request: IntruderConfig {
            method: "GET".to_string(),
            url_template: format!("http://{origin}/chain/3?p=§a§"),
            headers: HeaderList::new(),
            body_template: String::new(),
            mode: IntruderMode::Sniper,
            payload_lists: Vec::new(),
            max_requests,
            tags: false,
        },
        payload_sets: vec![numbers(payloads)],
        grep: GrepSettings::default(),
        pool: ResourcePool {
            concurrency: 8,
            redirects: RedirectMode::Always,
            ..ResourcePool::default()
        },
        send_baseline: false,
    }
}

#[tokio::test]
async fn the_limit_holds_under_concurrency_and_every_payload_is_still_sent() {
    let (origin, seen) = serve(None).await;
    // 40 payloads of 4 requests each want 160; the limit is 60, of which 40 are the payloads'.
    let (run, _) = run_with(&flood(origin, 40, 60), vec![origin.to_string()]).await;
    assert_eq!(run.rows.len(), 40);
    assert!(run.total_sent <= 60, "{} requests sent", run.total_sent);
    let seen = seen.lock().unwrap().clone();
    assert_eq!(
        seen.len(),
        run.total_sent,
        "the count is what the server saw"
    );
    let first_hops = seen.iter().filter(|(p, _)| p == "/chain/3").count();
    assert_eq!(first_hops, 40, "each payload went out once");
    assert!(run.rows.iter().all(|r| r.status_code.is_some()));

    // With the limit equal to the payloads, there is no room for any hop.
    let (run, _) = run_with(&flood(origin, 40, 40), vec![origin.to_string()]).await;
    assert_eq!(run.total_sent, 40);
}

#[tokio::test]
async fn each_hops_status_is_charged_to_its_own_host() {
    let (limited, _) = serve(None).await;
    let (origin, _) = serve(Some(limited)).await;
    let mut attack = flood(origin, 1, 10);
    attack.request.url_template = format!("http://{origin}/to-name?p=§a§");
    let allowed = vec![origin.to_string(), format!("localhost:{}", limited.port())];
    let (run, taken) = run_with(&attack, allowed).await;
    assert_eq!(run.rows[0].status_code, Some(429));
    let of = |host: &str| taken.iter().find(|c| c.host == host);
    assert_eq!(of("127.0.0.1").map(|c| c.distress), Some(0), "{taken:?}");
    assert_eq!(of("localhost").map(|c| c.distress), Some(1), "{taken:?}");
}

#[tokio::test]
async fn a_redirect_that_is_not_followed_says_why() {
    let (elsewhere, _) = serve(None).await;
    let (origin, _) = serve(Some(elsewhere)).await;
    let mut attack = flood(origin, 1, 10);
    attack.request.url_template = format!("http://{origin}/away/§a§");
    attack.pool.redirects = RedirectMode::SameHost;
    let (run, _) = run_with(&attack, vec![origin.to_string()]).await;
    assert_eq!(run.rows[0].status_code, Some(302));
    assert_eq!(
        run.rows[0].chain_stop.as_deref(),
        Some("Redirect not followed: it goes to another site.")
    );
}

#[tokio::test]
async fn a_recursive_grep_end_keeps_the_redirect_note() {
    use proxy::payloads::{ProcessingRule, RecursiveGrep};
    let (origin, _) = serve(None).await;
    let mut attack = flood(origin, 1, 2);
    attack.request.url_template = format!("http://{origin}/c/§seed§");
    attack.payload_sets = vec![PayloadSet {
        source: PayloadSource::RecursiveGrep(RecursiveGrep {
            initial: "a".into(),
            start_after: String::new(),
            end_at: String::new(),
            regex: r"/c/(a{1,3})\|".into(),
            stop_on_duplicate: false,
            exclude_headers: true,
        }),
        processing: vec![ProcessingRule::Suffix { value: "a".into() }],
        url_encode_chars: Some(String::new()),
    }];
    let (run, _) = run_with(&attack, vec![origin.to_string()]).await;
    assert_eq!(run.rows.len(), 2);
    let note = run.rows[1].chain_stop.clone().unwrap_or_default();
    assert!(note.contains("request limit"), "{note}");
    assert!(note.contains("stopped"), "{note}");
}

//! How Intruder ranks the answers of an attack, over loopback: the odd answer of each made-up
//! attack is near the top and few others are flagged, on every way an attack can end.

#![allow(clippy::unwrap_used, clippy::expect_used)]
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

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
    IntruderRow, IntruderRunResult, ResourcePool, run_intruder_attack,
};
use proxy::payloads::{PayloadSet, PayloadSource, RecursiveGrep};
use proxy::{OddReason, replay::RedirectMode};
use tokio::net::TcpListener;

use crate::intruder_sets::{Reply, Set, held_out, html_lines, json_line, numbers};

/// A server that answers `/<payload>` with that payload's reply, and 404 to anything else.
async fn serve(exchanges: Vec<(String, Reply)>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let replies: Arc<HashMap<String, Reply>> = Arc::new(exchanges.into_iter().collect());
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let replies = Arc::clone(&replies);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let replies = Arc::clone(&replies);
                    async move {
                        let path = req.uri().path().trim_start_matches('/');
                        if path == "slow" {
                            tokio::time::sleep(Duration::from_millis(900)).await;
                        }
                        let mut reply = Response::builder();
                        let body = match replies.get(path) {
                            Some(r) => {
                                reply = reply.status(r.status);
                                for (name, value) in &r.headers {
                                    reply = reply.header(*name, value);
                                }
                                r.body.clone()
                            }
                            None => {
                                reply = reply.status(404);
                                String::new()
                            }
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
    addr
}

fn attack_on(addr: SocketAddr, source: PayloadSource, default: &str) -> IntruderAttack {
    IntruderAttack {
        request: IntruderConfig {
            method: "GET".to_string(),
            url_template: format!("http://{addr}/§{default}§"),
            headers: HeaderList::new(),
            body_template: String::new(),
            mode: IntruderMode::Sniper,
            payload_lists: Vec::new(),
            max_requests: 10_000,
            tags: false,
        },
        payload_sets: vec![PayloadSet {
            source,
            processing: Vec::new(),
            url_encode_chars: None,
        }],
        grep: GrepSettings::default(),
        pool: ResourcePool {
            concurrency: 8,
            redirects: RedirectMode::Never,
            ..ResourcePool::default()
        },
        send_baseline: !default.is_empty(),
    }
}

async fn run(
    attack: &IntruderAttack,
    control: &AttackControl,
    on_row: impl FnMut(&IntruderRow),
) -> IntruderRunResult {
    let host = attack.request.url_template.split('/').nth(2).unwrap();
    let policy = ScopePolicy::new(vec![host.to_string()], vec![], true);
    let pacer = EgressPacer::new(PaceConfig {
        requests_per_second: 100_000.0,
        burst: 100_000.0,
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
    run_intruder_attack(attack, ctx, control, on_row).await
}

/// Attacks a server that answers as `exchanges` say; the rows of the payloads.
async fn attack(exchanges: Vec<(String, Reply)>) -> Vec<IntruderRow> {
    let items = exchanges.iter().map(|(p, _)| p.clone()).collect();
    let addr = serve(exchanges).await;
    let attack = attack_on(addr, PayloadSource::List { items }, "");
    run(&attack, &AttackControl::default(), |_| {}).await.rows
}

fn score(row: &IntruderRow) -> u16 {
    row.odd.as_ref().map_or(0, |odd| odd.score)
}

fn flagged(rows: &[IntruderRow]) -> Vec<&str> {
    rows.iter()
        .filter(|r| r.anomaly)
        .map(|r| r.payloads.first().map_or("", String::as_str))
        .collect()
}

fn reply(status: u16, body: impl Into<String>) -> Reply {
    Reply {
        status,
        headers: Vec::new(),
        body: body.into(),
    }
}

async fn finds_the_odd_answer(set: Set) {
    let count = set.exchanges.len();
    let rows = attack(set.exchanges).await;
    assert_eq!(rows.len(), count, "{}", set.name);
    let mut order: Vec<&IntruderRow> = rows.iter().collect();
    order.sort_by_key(|r| std::cmp::Reverse(score(r)));
    let place = order.iter().position(|r| r.payloads == [set.odd.clone()]);
    let top: Vec<_> = order[..5]
        .iter()
        .map(|r| (&r.payloads, &r.odd, r.anomaly))
        .collect();
    let flags = rows.iter().filter(|r| r.anomaly).count();
    println!(
        "{}: place {place:?}, {flags} flagged, top {top:#?}",
        set.name
    );
    assert!(place.is_some_and(|p| p < 3), "{}: {place:?}", set.name);
    assert!(flags * 100 <= count, "{}: {flags} flagged", set.name);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_odd_page_of_many_lines_is_near_the_top() {
    finds_the_odd_answer(html_lines()).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_odd_answer_of_one_line_json_is_near_the_top() {
    finds_the_odd_answer(json_line()).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_odd_order_of_a_thousand_is_near_the_top() {
    finds_the_odd_answer(numbers()).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_odd_page_of_the_held_out_attack_is_near_the_top() {
    finds_the_odd_answer(held_out()).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn answers_that_are_all_alike_are_not_flagged() {
    let same = reply(200, "<p>hello</p>\n<p>there</p>");
    let rows = attack((0..300).map(|n| (n.to_string(), same.clone())).collect()).await;
    assert_eq!(flagged(&rows), [""; 0]);
    assert!(rows.iter().all(|r| score(r) == 0));
}

/// The page says `shop` and `cart` in the middle of several lines whatever is asked for.
#[tokio::test(flavor = "multi_thread")]
async fn a_payload_that_is_a_word_of_the_page_in_several_places_is_not_odd() {
    let page =
        "<h1>The shop is open</h1><p>Your cart in the shop is empty</p><a>Leave the shop now</a>";
    let same = reply(200, page);
    let mut payloads: Vec<String> = (0..300).map(|n| format!("w{n}")).collect();
    payloads[40] = "shop".to_string();
    payloads[90] = "cart".to_string();
    let rows = attack(payloads.into_iter().map(|p| (p, same.clone())).collect()).await;
    assert_eq!(flagged(&rows), [""; 0]);
    assert!(rows.iter().all(|r| score(r) == 0));
}

#[tokio::test(flavor = "multi_thread")]
async fn in_a_small_attack_the_one_other_status_is_flagged_wherever_it_comes() {
    for at in 0..4 {
        let exchanges = (0..4)
            .map(|n| (format!("p{n}"), reply(if n == at { 200 } else { 403 }, "")))
            .collect();
        let rows = attack(exchanges).await;
        assert!(rows[at].anomaly, "{at}");
        assert!(score(&rows[at]) > 0, "{at}");
        let why = &rows[at].odd.as_ref().unwrap().reasons;
        let status = OddReason::Status {
            got: Some(200),
            usual: Some(403),
        };
        assert_eq!(why, &[status], "{at}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_few_other_pages_with_the_usual_status_are_flagged_and_so_is_a_slow_answer() {
    let mut exchanges: Vec<(String, Reply)> = (0..500)
        .map(|n| {
            (
                format!("w{n}"),
                reply(200, format!("<h1>Not here</h1><p>No page w{n}</p>")),
            )
        })
        .collect();
    for (at, title) in [(40, "Blog"), (300, "Staff only"), (301, "Old shop")] {
        exchanges[at].1.body = format!("<h1>{title}</h1><ul><li>{at} things</li></ul>");
    }
    let body = exchanges[0].1.body.replace("w0", "slow");
    exchanges.push(("slow".to_string(), reply(200, body)));
    let rows = attack(exchanges).await;
    assert_eq!(flagged(&rows), ["w40", "w300", "w301", "slow"]);
    let slow = &rows.last().unwrap().odd.as_ref().unwrap().reasons;
    assert!(matches!(slow[..], [OddReason::Time { .. }]), "{slow:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_recursive_attack_and_a_stopped_one_are_ranked_too() {
    // Each answer names the next payload; one of them has a line the others do not.
    let chain = (0..60)
        .map(|n| {
            let more = if n == 33 { "<b>debug</b>" } else { "" };
            (
                format!("step{n}"),
                reply(200, format!("{more}<i>next=step{};</i>", n + 1)),
            )
        })
        .collect();
    let addr = serve(chain).await;
    let source = PayloadSource::RecursiveGrep(RecursiveGrep {
        initial: "step0".into(),
        start_after: "next=".into(),
        end_at: ";".into(),
        regex: String::new(),
        stop_on_duplicate: true,
        exclude_headers: true,
    });
    let mut recursive = attack_on(addr, source, "");
    recursive.request.max_requests = 60;
    let result = run(&recursive, &AttackControl::default(), |_| {}).await;
    assert_eq!(result.rows.len(), 60);
    assert_eq!(flagged(&result.rows), ["step33"]);

    let mut exchanges: Vec<(String, Reply)> = (0..200)
        .map(|n| (format!("w{n}"), reply(404, "gone")))
        .collect();
    exchanges.push(("start".to_string(), reply(200, "hello")));
    exchanges[10].1 = reply(200, "hello");
    let items = exchanges[..200].iter().map(|(p, _)| p.clone()).collect();
    let addr = serve(exchanges).await;
    let attack = attack_on(addr, PayloadSource::List { items }, "start");
    let control = AttackControl::default();
    let mut live = Vec::new();
    let result = run(&attack, &control, |row| {
        live.push(row.odd.clone());
        if live.len() == 60 {
            control.stop();
        }
    })
    .await;
    assert!(result.stopped && result.rows.len() < 200);
    assert!(live.iter().all(Option::is_none), "no score while it runs");
    assert_eq!(result.rows[0].odd, None, "the baseline has no score");
    assert!(!result.rows[0].anomaly);
    let answered = result.rows.iter().filter(|r| r.status_code.is_some());
    assert!(answered.filter(|r| r.index > 0).all(|r| r.odd.is_some()));
    let sent: Vec<&IntruderRow> = result
        .rows
        .iter()
        .filter(|r| r.anomaly && r.error.is_none())
        .collect();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].payloads, ["w10"]);
}

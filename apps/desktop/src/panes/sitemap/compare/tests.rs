use std::time::{Duration, Instant};

use domain::{TrafficRecord, TrafficScheme, TrafficState, TrafficTool};

use super::super::{Mime, Section, StatusClass, select_node, show_section};
use super::*;
use crate::panes::Pane;

fn seen(id: i64, account: &str, path: &str, status_code: u16) -> SiteMapRow {
    SiteMapRow {
        id,
        timestamp_ms: id,
        method: "GET".into(),
        scheme: "https",
        host: "shop.test:443".into(),
        path: path.into(),
        status_code,
        tool: TrafficTool::Proxy,
        in_scope: true,
        findings: 0,
        mime: Mime::Json,
        size: Some(1000),
        account: account.into(),
        answered_by_penta: false,
        response_cut: false,
    }
}

fn of(account: &str) -> Span {
    Span {
        who: Who::Account(account.into()),
        ..Span::default()
    }
}

fn two_accounts() -> Question {
    Question {
        left: of("admin"),
        right: of("user"),
        branch: None,
        filter: MapFilter::default(),
    }
}

fn paths(result: &Compared, group: Group) -> Vec<&str> {
    result.groups[group.index()]
        .iter()
        .map(|p| p.path.as_str())
        .collect()
}

#[test]
fn a_place_is_in_the_group_of_who_visited_it_and_ids_are_one_place() {
    let rows = [
        seen(1, "admin", "/admin/users?page=2", 200),
        seen(2, "admin", "/orders/1", 200),
        seen(3, "user", "/orders/2", 200),
        seen(4, "user", "/help", 200),
        seen(5, "admin", "/me", 200),
        seen(6, "user", "/me", 403),
        seen(7, "", "/login", 200),
        SiteMapRow {
            answered_by_penta: true,
            ..seen(8, "user", "/admin/users", 200)
        },
    ];
    let result = compare(&rows, &two_accounts());
    assert_eq!(paths(&result, Group::OnlyLeft), ["/admin/users?page"]);
    assert_eq!(paths(&result, Group::OnlyRight), ["/help"]);
    assert_eq!(paths(&result, Group::Different), ["/me"]);
    assert_eq!(result.same, 1, "/orders/1 and /orders/2 are one line");
    assert!(result.one_origin);

    let ask = Question {
        right: Span {
            who: Who::NoAccount,
            ..Span::default()
        },
        ..two_accounts()
    };
    assert_eq!(paths(&compare(&rows, &ask), Group::OnlyRight), ["/login"]);
}

#[test]
fn the_exchanges_held_against_each_other_are_of_one_address_when_there_is_one() {
    let rows = [
        seen(1, "admin", "/orders/1", 200),
        seen(2, "user", "/orders/1", 404),
        seen(3, "admin", "/orders/2", 200),
        seen(4, "user", "/orders/3", 200),
        // Both may read this one, which says nothing of the first.
        seen(5, "admin", "/orders/4", 200),
        seen(6, "user", "/orders/4", 200),
    ];
    let result = compare(&rows, &two_accounts());
    let place = &result.groups[Group::Different.index()][0];
    assert_eq!(
        (
            place.left.as_ref().unwrap().id,
            place.right.as_ref().unwrap().id
        ),
        (1, 2)
    );
}

#[test]
fn a_place_is_told_apart_by_its_parameters_names() {
    for (address, shaped) in [
        ("/index.php?b=2&a=1&b=3#top", "/index.php?a&b"),
        ("/app.js?1699999", "/app.js"),
        ("/orders/7?", "/orders/{id}"),
    ] {
        assert_eq!(shape(address), shaped);
    }
}

#[test]
fn what_the_filter_hides_was_still_visited() {
    let rows = [
        seen(1, "admin", "/admin", 200),
        seen(2, "user", "/admin", 403),
        seen(3, "admin", "/gone", 404),
    ];
    let mut ask = two_accounts();
    ask.filter.hidden_status.push(StatusClass::ClientError);
    let result = compare(&rows, &ask);
    assert_eq!(paths(&result, Group::OnlyLeft), [""; 0]);
    assert_eq!(result.hidden, [1, 0, 0]);
    assert_eq!(paths(&result, Group::Different), ["/admin"]);
}

#[test]
fn access_is_checked_with_a_request_that_succeeded() {
    let rows = [
        seen(1, "admin", "/a", 403),
        seen(2, "user", "/a", 200),
        seen(3, "admin", "/b", 500),
        seen(4, "user", "/b", 404),
    ];
    let result = compare(&rows, &two_accounts());
    let checks: Vec<_> = result.groups[Group::Different.index()]
        .iter()
        .map(|place| place.check.as_ref().map(|picked| picked.id))
        .collect();
    assert_eq!(checks, [Some(2), None]);
}

#[test]
fn a_request_authorization_leaves_out_is_not_offered_to_it() {
    let rows = [
        seen(1, "admin", "/admin/app.js", 200),
        SiteMapRow {
            in_scope: false,
            ..seen(2, "admin", "/admin/b", 200)
        },
        SiteMapRow {
            response_cut: true,
            ..seen(3, "admin", "/admin/c", 200)
        },
        seen(4, "admin", "/admin/d", 200),
    ];
    let result = compare(&rows, &two_accounts());
    let checks: Vec<_> = result.groups[Group::OnlyLeft.index()]
        .iter()
        .filter_map(|place| place.check.as_ref().map(|picked| picked.id))
        .collect();
    assert_eq!(checks, [4]);
}

#[test]
fn a_cached_answer_and_a_small_change_of_size_are_no_difference() {
    let pair = |change: &dyn Fn(&mut SiteMapRow)| {
        let mut other = seen(2, "user", "/a", 200);
        change(&mut other);
        compare(&[seen(1, "admin", "/a", 200), other], &two_accounts()).same == 1
    };
    assert!(pair(
        &|r| (r.status_code, r.mime, r.size) = (304, Mime::Other, None)
    ));
    assert!(pair(&|r| r.size = Some(1100)));
    assert!(!pair(&|r| r.size = Some(5000)));
    assert!(!pair(&|r| r.mime = Mime::Html));
    assert!(!pair(&|r| r.status_code = 0));
    // Of two visits the one with an answer counts, not the later one without.
    let rows = [
        seen(1, "admin", "/a", 200),
        seen(2, "user", "/a", 200),
        seen(3, "user", "/a", 304),
        seen(4, "user", "/a", 0),
    ];
    assert_eq!(compare(&rows, &two_accounts()).same, 1);
}

#[test]
fn dates_take_whole_days_and_the_branch_and_the_filter_limit_what_is_compared() {
    let at = |id, day: &str, path: &str| SiteMapRow {
        timestamp_ms: Date::parse(day).unwrap().days() * DAY_MS + DAY_MS - 1,
        ..seen(id, "", path, 200)
    };
    let rows = [
        at(1, "2026-03-01", "/old"),
        at(2, "2026-03-02", "/new"),
        at(3, "2026-03-02", "/new/deep"),
        at(4, "2026-03-02", "/newer"),
        at(5, "2026-03-03", "/late"),
    ];
    let side = |from: &str, to: &str| Side {
        who: Who::Everyone,
        from: from.into(),
        to: to.into(),
    };
    let mut ask = Question {
        left: side("", "2026-03-01").span().unwrap(),
        right: side("2026-03-02", " 2026-03-02 ").span().unwrap(),
        branch: None,
        filter: MapFilter::default(),
    };
    let result = compare(&rows, &ask);
    assert_eq!(paths(&result, Group::OnlyLeft), ["/old"]);
    assert_eq!(
        paths(&result, Group::OnlyRight),
        ["/new", "/new/deep", "/newer"]
    );
    ask.branch = Some(Branch {
        scheme: "https",
        host: "shop.test:443".into(),
        path: "/new".into(),
    });
    assert_eq!(
        paths(&compare(&rows, &ask), Group::OnlyRight),
        ["/new", "/new/deep"]
    );
    ask.filter.text = "deep".into();
    assert_eq!(
        paths(&compare(&rows, &ask), Group::OnlyRight),
        ["/new/deep"]
    );
    assert!(side("2026-02-30", "").span().is_err());
}

#[test]
fn fifty_thousand_exchanges_compare_quickly() {
    let rows: Vec<SiteMapRow> = (0..50_000)
        .map(|i| {
            let who = if i % 2 == 0 { "admin" } else { "user" };
            seen(
                i,
                who,
                &format!("/api/section{}/items/{i}?q={i}", i % 400),
                200,
            )
        })
        .collect();
    let started = Instant::now();
    let result = compare(&rows, &two_accounts());
    let took = started.elapsed();
    assert_eq!(paths(&result, Group::OnlyLeft).len(), 200);
    println!("50000 exchanges: {took:?}");
    // It runs off the UI thread; the bound is for an unoptimised build on a busy machine.
    assert!(took < Duration::from_secs(5), "{took:?}");
}

// ---- In the pane -------------------------------------------------------------------------

fn record(app: &App, account: &str, path: &str, status_code: u16, body: &str) -> i64 {
    let host = app.host.as_ref().unwrap();
    let mut headers = domain::HeaderList::new();
    headers.push("Content-Type", "application/json");
    let record = TrafficRecord {
        timestamp_ms: 1,
        method: "GET".into(),
        host: "shop.test:443".into(),
        path: path.into(),
        status_code,
        response_headers_json: headers.to_json(),
        response_blob_hash: Some(
            host.blobs
                .put(body.as_bytes(), &domain::blobs::pin())
                .unwrap(),
        ),
        scheme: TrafficScheme::Https,
        state: TrafficState::Complete,
        ..TrafficRecord::default()
    };
    let store = host.store.recording_as(account);
    store.record_traffic(&record).unwrap()
}

fn drive(rt: &mut weft::Runtime<App>, done: impl Fn(&App) -> bool) {
    let started = Instant::now();
    while !done(rt.state()) {
        assert!(started.elapsed() < Duration::from_secs(20), "timed out");
        rt.run_proxied();
        rt.advance(0.05);
        rt.frame();
    }
}

fn settled(app: &App) -> bool {
    !app.sitemap.compare.loading && app.sitemap.compare.result.is_some()
}

#[test]
fn a_different_line_opens_its_two_answers_in_comparer_and_the_shown_ones_go_to_authorization() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path().join("ws");
    std::fs::create_dir_all(&dir).unwrap();
    let mut rt = weft::Runtime::new(
        App::new(&dir, true),
        crate::view,
        (1280.0, 800.0),
        1.0,
        false,
    );
    crate::setup(&mut rt, true);
    let app = rt.state();
    record(app, "user", "/other", 500, "no");
    let secret = record(app, "admin", "/admin", 200, "{\"all\":1}");
    let left = record(app, "admin", "/me/7", 200, "{\"role\":\"admin\"}");
    let right = record(app, "user", "/me/7", 403, "{\"role\":\"none\"}");

    rt.update(|app, act| app.open_pane(act, Pane::SiteMap));
    drive(&mut rt, |app| !app.sitemap.visible.is_empty());
    rt.update(|app, _| show_section(app, Section::Compare));
    drive(&mut rt, settled);
    // The two accounts of the workspace are the sides until others are chosen.
    let s = &rt.state().sitemap.compare;
    assert_eq!(s.left.who, Who::Account("admin".into()));
    assert_eq!(s.right.who, Who::Account("user".into()));
    assert_eq!(s.shown().len(), 1);
    assert_eq!(s.shown()[0].left.as_ref().unwrap().id, secret);

    rt.update(check_shown);
    assert_eq!(rt.state().authz.only_ids(), [secret]);
    rt.update(|app, act| app.open_pane(act, Pane::SiteMap));

    rt.update(|app, _| show_group(app, Group::Different));
    rt.update(|app, _| choose(app, 0, false));
    assert_eq!(rt.state().sitemap.chosen_exchange(), Some(right));
    // Choosing the branch of the map keeps the line while the branch holds it.
    let key = rt.state().sitemap.visible[0].key.clone();
    rt.update(|app, _| select_node(app, key.clone()));
    drive(&mut rt, settled);
    assert_eq!(rt.state().sitemap.chosen_exchange(), Some(right));
    rt.update(|app, _| choose(app, 0, true));
    assert_eq!(rt.state().sitemap.chosen_exchange(), Some(left));

    rt.update(|app, _| open_in_comparer(app));
    drive(&mut rt, |app| app.comparer.given_pair().is_some());
    let (a, b) = rt.state().comparer.given_pair().unwrap();
    assert!(a.ends_with("{\"role\":\"admin\"}"), "{a}");
    assert!(b.ends_with("{\"role\":\"none\"}"), "{b}");
}

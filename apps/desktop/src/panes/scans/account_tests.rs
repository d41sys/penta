//! "Send as" in the scan form and what the result says of it, driven by the pane's own controls
//! against a server in this process.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::io::{BufRead, BufReader, Write as _};
use std::net::TcpListener;
use std::time::{Duration, Instant};

use proxy::session_rules::SessionRule;
use weft::Runtime;

use super::model::{ScanKind, ScanState};
use crate::{App, Pane};

/// Turns everyone away, so no login ever gets a session.
fn server() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            std::thread::spawn(move || {
                let mut line = String::new();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                while reader.read_line(&mut line).is_ok_and(|n| n > 2) {
                    line.clear();
                }
                let _ = stream.write_all(
                    b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
            });
        }
    });
    addr.to_string()
}

/// A login of `account`; without a check page it cannot be used.
fn rule(account: &str, addr: &str, page: bool) -> SessionRule {
    let check_page = page
        .then(|| serde_json::json!({ "url": format!("http://{addr}/me"), "holds": "signed in" }));
    serde_json::from_value(serde_json::json!({
        "id": account, "name": format!("{account} login"), "enabled": true,
        "tools": ["scanner"], "url_scope": "",
        "actions": [{
            "kind": "login_macro",
            "steps": [{
                "method": "POST", "url": format!("http://{addr}/login"), "headers": [],
                "body": "user=a", "extractor": { "kind": "set_cookie_only" }
            }],
            "check": { "invalid_statuses": [401], "invalid_body_regex": "", "page": check_page },
            "account": account,
            "hosts": [format!("http://{addr}")]
        }]
    }))
    .unwrap()
}

fn until(rt: &mut Runtime<App>, what: &str, done: impl Fn(&App) -> bool) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while !done(rt.state()) {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        rt.run_proxied();
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn said(rt: &mut Runtime<App>) -> String {
    rt.run_proxied();
    rt.advance(0.3);
    rt.a11y_tree_update();
    rt.a11y_json().expect("the tree").to_string()
}

fn press(rt: &mut Runtime<App>, key: &str) {
    assert!(rt.press_key(key), "{key}");
}

#[test]
fn a_scan_is_sent_as_the_account_chosen_and_its_result_says_so() {
    let temp = tempfile::tempdir().unwrap();
    let folder =
        crate::backend::workspace_catalog::create_workspace_dir(&temp.path().join("w"), "W")
            .unwrap();
    let mut rt = Runtime::new(
        App::new(&folder, true),
        crate::view,
        (1280.0, 2400.0),
        1.0,
        false,
    );
    crate::setup(&mut rt, true);
    let addr = server();
    let host = rt.state().host.clone().unwrap();
    host.runtime()
        .block_on(host.update_scope(vec![addr.clone()], vec![], true))
        .unwrap();

    // With no login there is nothing to choose.
    rt.update(|app, act| app.open_pane(act, Pane::Scans));
    rt.update(|app, _| super::open_wizard(app));
    rt.update(|app, _| app.scans.wizard.seeds_text = String::new());
    assert!(!said(&mut rt).contains("Send as"));

    proxy::session_rules::save_session_rules(
        &host.store,
        &[rule("alice", &addr, true), rule("bob", &addr, false)],
    )
    .unwrap();
    rt.update(|app, _| super::open_wizard(app));
    until(&mut rt, "the accounts", |a| {
        !a.scans.wizard.accounts.is_empty()
    });
    let url = format!("http://{addr}/");
    rt.update(move |app, _| app.scans.wizard.seeds_text = url);
    assert!(said(&mut rt).contains("Send as"));

    // Bob's login cannot be used: he is listed with why, and pressing him chooses nothing.
    press(&mut rt, "scans-wizard-account");
    let open = said(&mut rt);
    assert!(open.contains("needs a check page"));
    rt.press_key("scans-wizard-account:list:2");
    assert_eq!(rt.state().scans.wizard.account, None);
    press(&mut rt, "scans-wizard-account:list:1");
    assert_eq!(rt.state().scans.wizard.account.as_deref(), Some("alice"));

    // A kind with no account neither shows nor sends the choice, and keeps it.
    rt.update(|app, _| app.scans.wizard.kind = ScanKind::Discovery);
    assert!(!said(&mut rt).contains("Send as"));
    assert_eq!(rt.state().scans.wizard.build_spec().unwrap().account, None);
    rt.update(|app, _| app.scans.wizard.kind = ScanKind::Crawl);
    assert_eq!(
        rt.state()
            .scans
            .wizard
            .build_spec()
            .unwrap()
            .account
            .as_deref(),
        Some("alice")
    );

    press(&mut rt, "scans-wizard-start");
    let ended = |a: &App| {
        a.scans
            .detail
            .as_ref()
            .is_some_and(|d| !d.summary.state.is_running())
    };
    until(&mut rt, "the scan", ended);
    let detail = rt.state().scans.detail.clone().unwrap();
    assert_eq!(detail.summary.state, ScanState::Incomplete);
    let words = said(&mut rt);
    for expected in [
        "Sent as alice",
        "Signed out as alice:",
        "not visited. Nothing more was sent.",
        "the crawl ended signed out",
    ] {
        assert!(words.contains(expected), "{expected}: {words}");
    }

    press(&mut rt, "scans-task-rerun");
    until(&mut rt, "the second run", |a| {
        a.scans
            .detail
            .as_ref()
            .is_some_and(|d| d.summary.id != detail.summary.id && !d.summary.state.is_running())
    });
    let again = rt.state().scans.detail.clone().unwrap();
    assert_eq!(again.spec.account.as_deref(), Some("alice"));
}

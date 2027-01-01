//! Prove… as a person drives it, against a loopback target.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::io::{Read, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use domain::HeaderList;
use proxy::replay::{HttpVersion, RedirectStop};
use weft::Runtime;

use super::*;
use crate::panes::repeater::{Hop, Load};

const LEAK: &str = "template app/views/results.tpl failed at line 14";

/// A loopback target that gives the leak away on `q=%27`, waiting `delay` before each answer.
fn target(delay: Duration) -> (u16, Arc<AtomicUsize>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&seen);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            let mut buf = [0_u8; 8192];
            let n = stream.read(&mut buf).unwrap_or(0);
            let request = String::from_utf8_lossy(&buf[..n]).into_owned();
            count.fetch_add(1, Ordering::SeqCst);
            std::thread::sleep(delay);
            let body = if request.contains("q=%27") {
                LEAK
            } else {
                "no results"
            };
            let _ = write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });
    (port, seen)
}

/// The Repeater with two tabs on `port`: the attack `method /search?q=%27` and, beside it, the
/// same request with a harmless `q`.
fn window(port: u16, method: &str) -> (tempfile::TempDir, Runtime<App>) {
    let temp = tempfile::tempdir().unwrap();
    let dir = crate::backend::workspace_catalog::create_workspace_dir(&temp.path().join("w"), "W")
        .unwrap();
    let mut app = App::new(&dir, true);
    app.repeater.load = Load::Loaded;
    let request = |q: &str| {
        (
            format!("http://127.0.0.1:{port}"),
            format!("{method} /search?q={q} HTTP/1.1\nHost: 127.0.0.1:{port}\n\n"),
        )
    };
    let tab = &mut app.repeater.tabs[0];
    (tab.target, tab.text) = request("%27");
    let mut control = Tab::blank(2, "http://127.0.0.1");
    (control.target, control.text) = request("plain");
    app.repeater.tabs.push(control);
    let host = app.host.clone().unwrap();
    *host.scope.try_lock().unwrap() =
        policy::ScopePolicy::new(vec!["127.0.0.1".into()], vec![], true);
    let mut rt = Runtime::new(app, crate::view, (1600.0, 900.0), 1.0, false);
    crate::setup(&mut rt, true);
    rt.update(|app, act| app.open_in_new_tab(act, crate::panes::Pane::Repeater));
    rt.run_proxied();
    (temp, rt)
}

fn until(rt: &mut Runtime<App>, what: &str, done: impl Fn(&App) -> bool) {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        rt.run_proxied();
        rt.frame();
        if done(rt.state()) {
            return;
        }
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn press(rt: &mut Runtime<App>, key: &str) {
    rt.frame();
    assert!(rt.press_key(key), "{key} is not on screen");
    rt.run_proxied();
    rt.frame();
}

fn form(app: &App) -> &Form {
    app.repeater.prove.as_ref().expect("the dialog is open")
}

/// Ask for the dialog with `ask` and wait until it shows.
fn opened(rt: &mut Runtime<App>, ask: impl FnOnce(&mut App)) {
    rt.update(|app, _| ask(app));
    until(rt, "the dialog", |app| app.repeater.prove.is_some());
}

fn fill(rt: &mut Runtime<App>, change: impl FnOnce(&mut Form)) {
    opened(rt, |app| open(app, "results.tpl failed"));
    rt.update(|app, _| {
        let form = app.repeater.prove.as_mut().unwrap();
        form.title = "Template error leaks paths".to_string();
        form.cwe = "CWE-209".to_string();
        change(form);
    });
    rt.run_proxied();
}

fn findings(app: &App) -> usize {
    app.host
        .as_ref()
        .unwrap()
        .store
        .list_findings()
        .unwrap()
        .len()
}

fn settled(app: &App) -> bool {
    app.repeater.busy.is_none()
}

#[test]
fn prove_makes_a_finding_against_the_other_tab_and_says_so() {
    let (port, seen) = target(Duration::ZERO);
    let (_temp, mut rt) = window(port, "GET");
    fill(&mut rt, |_| {});
    assert_eq!(
        form(rt.state()).controls[form(rt.state()).control],
        Control::Tab("rep-2".to_string())
    );
    press(&mut rt, "repeater-prove-primary");
    until(&mut rt, "the proof", settled);
    let Step::Done { words, .. } = &form(rt.state()).step else {
        panic!("not proven: {:?}", form(rt.state()).error);
    };
    assert!(words.contains("Template error leaks paths"), "{words}");
    assert_eq!(seen.load(Ordering::SeqCst), 3);
    assert_eq!(findings(rt.state()), 1);
    // Nothing is left to cancel.
    let dismiss = rt.rect_of("repeater-prove-done-dismiss").unwrap();
    let close = middle_of(&rt.tree(), "Close").expect("the button says Close");
    assert!(
        dismiss.contains(weft::Point::new(close.0, close.1)),
        "{dismiss:?} {close:?}"
    );
    press(&mut rt, "repeater-prove-done-primary");
    assert!(rt.state().repeater.prove.is_none());
}

#[test]
fn prove_sends_what_the_tabs_tags_make() {
    let (port, seen) = target(Duration::ZERO);
    let (_temp, mut rt) = window(port, "GET");
    rt.update(|app, _| {
        let tab = &mut app.repeater.tabs[0];
        tab.text = tab
            .text
            .replace("%27", "<@url_encode_all>'</@url_encode_all>");
        tab.tags = true;
    });
    fill(&mut rt, |_| {});
    press(&mut rt, "repeater-prove-primary");
    until(&mut rt, "the proof", settled);
    let error = form(rt.state()).error.clone();
    assert!(
        matches!(form(rt.state()).step, Step::Done { .. }),
        "{error:?}"
    );
    assert_eq!(seen.load(Ordering::SeqCst), 3);
}

/// A proof sends a request again, so neither side can have a value that is new each time.
#[test]
fn prove_refuses_a_tag_that_makes_a_new_value_each_time() {
    let (port, seen) = target(Duration::ZERO);
    let (_temp, mut rt) = window(port, "GET");
    for (at, varies) in [(0, ATTACK_VARIES), (1, CONTROL_VARIES)] {
        rt.update(|app, _| {
            let tab = &mut app.repeater.tabs[at];
            tab.text = tab.text.replacen("\n\n", "\nX-N: <@uuid/>\n\n", 1);
            tab.tags = true;
        });
        // The first round has it in the attack, the second in the control alone.
        rt.update(|app, _| app.repeater.tabs[0].tags = at == 0);
        fill(&mut rt, |form| {
            let other = Control::Tab("rep-2".to_string());
            form.control = form.controls.iter().position(|c| *c == other).unwrap();
        });
        press(&mut rt, "repeater-prove-primary");
        until(&mut rt, "the refusal", |app| {
            settled(app) && form(app).error.is_some()
        });
        assert_eq!(
            form(rt.state()).error,
            Some(crate::i18n::format(varies, &[("tag", &"uuid")]))
        );
        rt.update(|app, _| close(app));
    }
    assert_eq!(seen.load(Ordering::SeqCst), 0);
}

/// Once the tag is replaced by a fixed value, the send that still has it is not offered first.
#[test]
fn a_send_with_a_new_value_each_time_is_not_the_first_control() {
    let (port, seen) = target(Duration::ZERO);
    let (_temp, mut rt) = window(port, "GET");
    rt.update(|app, _| {
        let tab = &mut app.repeater.tabs[0];
        tab.text = tab.text.replacen("\n\n", "\nX-N: <@uuid/>\n\n", 1);
        tab.tags = true;
    });
    answered(&mut rt, "no results");
    rt.update(|app, _| {
        let tab = &mut app.repeater.tabs[0];
        tab.sends[0].tags = true;
        tab.text = tab.text.replace("<@uuid/>", "1");
    });
    let first = |app: &App| form(app).controls[form(app).control].clone();
    opened(&mut rt, |app| open(app, "results.tpl failed"));
    assert_eq!(first(rt.state()), Control::Tab("rep-2".to_string()));
    rt.update(|app, _| {
        close(app);
        app.repeater.tabs.truncate(1);
    });
    opened(&mut rt, |app| open(app, "results.tpl failed"));
    assert_eq!(first(rt.state()), Control::NoLogin);
    rt.update(|app, _| close(app));

    // It can still be chosen, and the refusal names the control.
    fill(&mut rt, |form| {
        form.control = form
            .controls
            .iter()
            .position(|c| matches!(c, Control::Send(_)))
            .unwrap();
    });
    press(&mut rt, "repeater-prove-primary");
    until(&mut rt, "the refusal", |app| {
        settled(app) && form(app).error.is_some()
    });
    assert_eq!(
        form(rt.state()).error,
        Some(crate::i18n::format(CONTROL_VARIES, &[("tag", &"uuid")]))
    );
    assert_eq!(seen.load(Ordering::SeqCst), 0);
}

#[test]
fn prove_does_not_open_over_another_dialog() {
    let (port, _) = target(Duration::ZERO);
    let (_temp, mut rt) = window(port, "GET");
    rt.update(|app, _| {
        app.repeater.curl = Some(String::new());
        open(app, "results.tpl failed");
    });
    for _ in 0..40 {
        rt.run_proxied();
        rt.frame();
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(rt.state().repeater.prove.is_none());
    assert!(rt.state().repeater.curl.is_some());
}

#[test]
fn a_write_is_asked_before_anything_is_sent() {
    let (port, seen) = target(Duration::ZERO);
    let (_temp, mut rt) = window(port, "POST");
    fill(&mut rt, |_| {});
    press(&mut rt, "repeater-prove-primary");
    until(&mut rt, "the question", |app| {
        matches!(form(app).step, Step::Confirm(_))
    });
    assert_eq!(seen.load(Ordering::SeqCst), 0);
    // No goes back to the form with nothing sent.
    press(&mut rt, "repeater-prove-send-dismiss");
    assert!(matches!(form(rt.state()).step, Step::Ask));
    assert_eq!(seen.load(Ordering::SeqCst), 0);

    press(&mut rt, "repeater-prove-primary");
    until(&mut rt, "the question", |app| {
        matches!(form(app).step, Step::Confirm(_))
    });
    press(&mut rt, "repeater-prove-send-primary");
    until(&mut rt, "the proof", settled);
    assert!(matches!(form(rt.state()).step, Step::Done { .. }));
    assert_eq!(seen.load(Ordering::SeqCst), 3);
}

#[test]
fn an_unproven_try_stays_in_the_dialog_with_the_reason() {
    let (port, _) = target(Duration::ZERO);
    let (_temp, mut rt) = window(port, "GET");
    fill(&mut rt, |form| form.value = "never there".to_string());
    press(&mut rt, "repeater-prove-primary");
    until(&mut rt, "the answer", |app| {
        settled(app) && form(app).error.is_some()
    });
    assert_eq!(
        form(rt.state()).error.as_deref(),
        Some(why(&Unproven::AttackMissed).as_str())
    );
    assert_eq!(findings(rt.state()), 0);
    // The reason is in view above the buttons, however short the window.
    rt.resize((480.0, 520.0), 1.0);
    rt.frame();
    rt.frame();
    let reason = rt.rect_of("repeater-prove-error").unwrap();
    let button = rt.rect_of("repeater-prove-primary").unwrap();
    assert!(reason.y + reason.h <= button.y, "{reason:?} {button:?}");
}

#[test]
fn cancel_stops_the_run_and_nothing_else_starts_meanwhile() {
    let (port, seen) = target(Duration::from_millis(300));
    let (_temp, mut rt) = window(port, "GET");
    // Sends run beside the window, as in the app, so that one can be stopped half way.
    rt.update(|app, _| app.inline = false);
    fill(&mut rt, |_| {});
    press(&mut rt, "repeater-prove-primary");
    until(&mut rt, "the first request", |_| {
        seen.load(Ordering::SeqCst) == 1
    });
    rt.update(|app, _| {
        start(app);
        open(app, "");
    });
    rt.run_proxied();
    assert!(matches!(form(rt.state()).step, Step::Running));
    press(&mut rt, "repeater-prove-dismiss");
    assert!(rt.state().repeater.prove.is_none());
    assert!(settled(rt.state()));
    // The control and the repeat never leave.
    std::thread::sleep(Duration::from_millis(900));
    rt.run_proxied();
    assert_eq!(seen.load(Ordering::SeqCst), 1);
    assert_eq!(findings(rt.state()), 0);
}

#[test]
fn text_selected_in_the_response_opens_the_dialog_with_it() {
    let (port, _) = target(Duration::ZERO);
    let (_temp, mut rt) = window(port, "GET");
    answered(&mut rt, "needle-in-the-answer");
    rt.run_proxied();
    press(&mut rt, "repeater-response-mode:2");
    // Drag over the body's line, then ask for the selection's menu.
    let line = rt.rect_of("repeater-response-t3").unwrap();
    let (from, to, y) = (line.x + 1.0, line.x + line.w - 1.0, line.y + line.h / 2.0);
    rt.pointer_down(from, y);
    rt.frame();
    rt.pointer_move(to, y);
    rt.frame();
    rt.pointer_up(to, y);
    rt.frame();
    assert!(
        rt.selected_text()
            .is_some_and(|text| text.contains("needle")),
        "nothing selected"
    );
    rt.context_click(line.x + line.w / 2.0, y);
    rt.run_proxied();
    rt.frame();
    let (x, y) = middle_of(&rt.tree(), "Prove with this text…").expect("the item is offered");
    rt.press_at(x, y);
    rt.run_proxied();
    rt.frame();
    assert_eq!(form(rt.state()).value, "needle-in-the-answer");
}

/// Give the first tab a send answered 200 with `body`.
fn answered(rt: &mut Runtime<App>, body: &str) {
    rt.update(|app, _| {
        let tab = &mut app.repeater.tabs[0];
        let mut headers = HeaderList::new();
        headers.push("X-Debug-Trace", "worker (7)");
        let hop = Hop {
            method: "GET".into(),
            url: "http://127.0.0.1/search".into(),
            traffic_id: 1,
            status: 200,
            headers,
            body_text: body.to_string(),
            body: Arc::new(body.as_bytes().to_vec()),
            body_len: body.len(),
            duration_ms: 1,
            version: Some(HttpVersion::Http11),
            reused: Some(false),
            cut: None,
            restored: Restored::Live,
        };
        tab.sends.push(Sent {
            sent_at_ms: 0,
            target: tab.target.clone(),
            raw: tab.text.clone(),
            tags: false,
            hops: vec![Arc::new(hop)],
            stop: RedirectStop::Final,
            error: None,
        });
        tab.cursor = Some(0);
    });
    rt.run_proxied();
}

#[test]
fn a_selection_outside_the_body_asks_about_its_header_or_is_refused() {
    let (port, _) = target(Duration::ZERO);
    let (_temp, mut rt) = window(port, "GET");
    answered(&mut rt, "first line\nsecond line");
    for (selected, shows, value) in [
        ("first line", TEXT, "first line"),
        (
            "x-debug-trace: worker (7)",
            HEADER,
            "X-Debug-Trace: worker \\(7\\)",
        ),
        ("worker", HEADER, "X-Debug-Trace: worker"),
        ("X-Debug-Trace", HEADER, "X-Debug-Trace: worker \\(7\\)"),
    ] {
        opened(&mut rt, |app| from_selection(app, selected));
        let form = form(rt.state());
        assert_eq!(
            (form.shows, form.value.as_str()),
            (shows, value),
            "{selected}"
        );
        rt.update(|app, _| close(app));
    }
    for refused in ["HTTP/1.1 200 OK", "first line\nsecond line"] {
        rt.update(|app, _| from_selection(app, refused));
        rt.run_proxied();
        assert!(rt.state().repeater.prove.is_none(), "{refused}");
    }
}

#[test]
fn the_sender_is_filled_in_from_the_tabs_own_saved_sign_in() {
    let (port, _) = target(Duration::ZERO);
    let (_temp, mut rt) = window(port, "GET");
    rt.update(|app, _| {
        let origin = format!("http://127.0.0.1:{port}");
        app.host
            .as_ref()
            .unwrap()
            .store
            .set_kv(
                domain::AUTHZ_SETTINGS_KEY,
                &serde_json::json!({ "config": {
                    "identities": [
                        { "name": "alice", "headers": { "Cookie": "sid=alice" } },
                        { "name": "bob", "headers": { "Cookie": "sid=bob" } },
                    ],
                    "roleHosts": { "alice": [origin], "bob": [origin] },
                }})
                .to_string(),
                1,
            )
            .unwrap();
        let tab = &mut app.repeater.tabs[0];
        tab.text = tab.text.replacen("\n\n", "\nCookie: sid=bob\n\n", 1);
        app.inline = false;
    });
    // A run reads the scope meanwhile: the window does not wait for it, and bob is still found.
    let scope = Arc::clone(&rt.state().host.as_ref().unwrap().scope);
    let reading = scope.try_lock_owned().unwrap();
    rt.update(|app, _| open(app, ""));
    rt.run_proxied();
    assert!(rt.state().repeater.prove.is_none());
    drop(reading);
    until(&mut rt, "the dialog", |app| app.repeater.prove.is_some());
    let form = form(rt.state());
    assert_eq!(form.roles[form.attacker - 2], "bob");
}

#[test]
fn a_timed_write_is_asked_with_the_most_it_sends() {
    let (port, seen) = target(Duration::ZERO);
    let (_temp, mut rt) = window(port, "POST");
    fill(&mut rt, |form| {
        form.shows = 4;
        form.cwe = "CWE-89".to_string();
    });
    rt.update(|app, _| {
        let tab = &mut app.repeater.tabs[0];
        tab.text = tab.text.replace("q=%27", "q=1;sleep%20{{delay_s}}");
    });
    press(&mut rt, "repeater-prove-primary");
    until(&mut rt, "the question", |app| {
        matches!(form(app).step, Step::Confirm(_))
    });
    assert!(rt.tree().to_string().contains("up to 13"));
    assert_eq!(seen.load(Ordering::SeqCst), 0);
}

#[test]
fn the_words_of_a_proof_say_what_happened_to_the_finding() {
    let finding = domain::FindingRecord {
        id: "F".into(),
        title: "Leak".into(),
        severity: "high".into(),
        vuln_class: "CWE-209".into(),
        status: "verified".into(),
        asset_id: None,
        traffic_id: None,
        summary: String::new(),
        poc_script: None,
        created_at_ms: 1,
    };
    let proven = person::Proven {
        finding,
        joined: true,
        person: Some("A person marked this accepted risk.".into()),
        retest_kept: true,
        typed_secret: true,
    };
    let words = done_words(&proven);
    for part in [
        "was judged by a person",
        "accepted risk",
        "earlier check",
        "cookie or token you typed",
    ] {
        assert!(words.contains(part), "{words}");
    }
    assert!(!words.contains("Added this proof to"), "{words}");
}

/// The middle of the node of `tree` that reads `words`.
fn middle_of(tree: &serde_json::Value, words: &str) -> Option<(f32, f32)> {
    if tree["text"] == words || tree["label"] == words {
        let at = |side: &str| tree["bounds"][side].as_f64().map(|v| v as f32);
        return Some((at("x")? + at("w")? / 2.0, at("y")? + at("h")? / 2.0));
    }
    match tree {
        serde_json::Value::Object(map) => map.values().find_map(|v| middle_of(v, words)),
        serde_json::Value::Array(all) => all.iter().find_map(|v| middle_of(v, words)),
        _ => None,
    }
}

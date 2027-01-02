//! A request with conversion tags, as a loopback target receives it from each way to send it.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::io::{Read, Write};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use proxy::group_send::GroupSendMode;
use weft::Runtime;

use super::*;
use crate::panes::message::{Message, Part};

type Wire = Arc<Mutex<Vec<Vec<u8>>>>;

/// A loopback target that keeps the exact bytes of each request and answers 200.
fn target() -> (u16, Wire) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let wire = Wire::default();
    let seen = Arc::clone(&wire);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            let seen = Arc::clone(&seen);
            std::thread::spawn(move || {
                let mut got = Vec::new();
                let mut buf = [0_u8; 8192];
                while !whole(&got) {
                    match stream.read(&mut buf) {
                        Ok(n) if n > 0 => got.extend_from_slice(&buf[..n]),
                        _ => return,
                    }
                }
                seen.lock().unwrap().push(got);
                let _ = stream.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                );
            });
        }
    });
    (port, wire)
}

/// Whether `got` is a request with all of the body its Content-Length gives.
fn whole(got: &[u8]) -> bool {
    let Some(at) = got.windows(4).position(|w| w == b"\r\n\r\n") else {
        return false;
    };
    let head = String::from_utf8_lossy(&got[..at]).to_ascii_lowercase();
    let length = head
        .lines()
        .find_map(|l| l.strip_prefix("content-length:"))
        .map_or(0, |v| v.trim().parse().unwrap());
    got.len() >= at + 4 + length
}

fn split(got: &[u8]) -> (String, &[u8]) {
    let at = got.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    (
        String::from_utf8(got[..at].to_vec()).unwrap(),
        &got[at + 4..],
    )
}

/// The Repeater with one tab for `port` holding `request`, its tags on or off.
fn window(port: u16, request: &str, tags: bool) -> (tempfile::TempDir, Runtime<App>) {
    let temp = tempfile::tempdir().unwrap();
    let dir = crate::backend::workspace_catalog::create_workspace_dir(&temp.path().join("w"), "W")
        .unwrap();
    let mut app = App::new(&dir, true);
    app.repeater.load = Load::Loaded;
    let tab = &mut app.repeater.tabs[0];
    tab.target = format!("http://127.0.0.1:{port}");
    tab.tags = tags;
    let host = app.host.clone().unwrap();
    *host.scope.try_lock().unwrap() =
        policy::ScopePolicy::new(vec![format!("127.0.0.1:{port}")], vec![], true);
    let mut rt = Runtime::new(app, crate::view, (2400.0, 900.0), 1.0, false);
    crate::setup(&mut rt, true);
    rt.update(|app, act| app.open_in_new_tab(act, Pane::Repeater));
    rt.update(|app, _| set_text(app, request));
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

fn settled(app: &App) -> bool {
    app.repeater.busy.is_none()
}

fn press(rt: &mut Runtime<App>, key: &str) {
    rt.advance(0.1);
    assert!(rt.press_key(key), "{key} is not on screen");
    rt.advance(0.1);
}

fn send_it(rt: &mut Runtime<App>) {
    press(rt, "repeater-send");
    until(rt, "the send", settled);
}

fn tab(rt: &Runtime<App>) -> &Tab {
    rt.state().repeater.tab().unwrap()
}

fn recorded(rt: &Runtime<App>, id: i64) -> Detail {
    let host = rt.state().host.clone().unwrap();
    host.runtime().block_on(host.traffic_detail(id)).unwrap()
}

const TAGGED: &str = "POST /<@url_encode>a b</@url_encode>?k=1 HTTP/1.1
Host: shop.test
X-Sig: <@hmac_sha256('k')>body</@hmac_sha256>

data=<@base64_encode>é<@hex_decode>ff00</@hex_decode></@base64_encode>&raw=<@hex_decode>ff00fe0a</@hex_decode>";

const SIG: &str = "c6d811ef3aeb02437cd423f1abe13209041864630bdc4e2c04def5c7b0031a23";

/// What [`TAGGED`]'s body is sent as.
fn body() -> Vec<u8> {
    let mut body = b"data=w6n/AA==&raw=".to_vec();
    body.extend_from_slice(&[0xff, 0x00, 0xfe, 0x0a]);
    body
}

#[test]
fn a_send_runs_the_tags_and_the_tab_keeps_them() {
    let (port, wire) = target();
    let (_temp, mut rt) = window(port, TAGGED, true);
    rt.update(|app, _| preview(app));
    let shown = rt.state().tag_preview.as_ref().unwrap().shown.clone();
    rt.update(|app, _| app.tag_preview = None);
    send_it(&mut rt);

    let wire = wire.lock().unwrap();
    assert_eq!(wire.len(), 1);
    let (head, sent) = split(&wire[0]);
    assert!(head.starts_with("POST /a%20b?k=1 HTTP/1.1\r\n"), "{head}");
    assert!(head.contains(&format!("x-sig: {SIG}\r\n")), "{head}");
    assert_eq!(sent, body());
    let length = format!("content-length: {}", body().len());
    assert!(head.to_ascii_lowercase().contains(&length), "{head}");
    // What was shown before is what was received.
    assert_eq!(shown.unwrap(), tags::Shown::of(&head, sent, false));

    let tab = tab(&rt);
    let length = format!("\nContent-Length: {}\n", body().len());
    assert!(tab.text.contains(&length), "{}", tab.text);
    assert_eq!(tab.text.replacen(&length, "\n", 1), TAGGED);
    let sent = tab.shown().unwrap();
    assert!(sent.tags && sent.raw == tab.text);
    let record = recorded(&rt, sent.hops[0].traffic_id);
    assert!(record.url.ends_with("/a%20b?k=1"), "{}", record.url);
    assert_eq!(record.request_body.to_vec(), body());
    assert!(
        !record.request_text.contains("<@"),
        "{}",
        record.request_text
    );
}

/// The Host and Content-Length a send adds stand on lines of their own: what a tag holds, line
/// breaks and all, is the same the next time.
#[test]
fn a_header_a_send_adds_never_lands_in_a_tag() {
    let (port, wire) = target();
    let text = "POST /<@md5>a\nb</@md5> HTTP/1.1\nX-Sig: <@hmac_sha256('k')>POST\ncontent-length: 5\nhost: x</@hmac_sha256>\n\nhello <@hex_decode>21</@hex_decode>";
    let (_temp, mut rt) = window(port, text, true);
    send_it(&mut rt);
    send_it(&mut rt);
    let kept = text.replacen(
        "HTTP/1.1\n",
        &format!("HTTP/1.1\nHost: 127.0.0.1:{port}\n"),
        1,
    );
    let kept = kept.replacen(
        "</@hmac_sha256>\n",
        "</@hmac_sha256>\nContent-Length: 7\n",
        1,
    );
    assert_eq!(tab(&rt).text, kept);
    let wire = wire.lock().unwrap();
    assert_eq!(wire.len(), 2);
    for got in wire.iter() {
        let (head, body) = split(got);
        // The digests of "a\nb" and of the three lines.
        let path = "POST /8cdeb44417f3c26826595d5820cf5700 HTTP/1.1\r\n";
        assert!(head.starts_with(path), "{head}");
        assert!(
            head.contains(
                "x-sig: 0549f017559be29d4d87962526856d9669d0a2a526db4a8823fc4cbdd8c1b7e1"
            ),
            "{head}"
        );
        assert_eq!(body, b"hello !");
    }
}

/// A Content-Length whose value a tag makes stays the tag; the request has the right one.
#[test]
fn a_length_a_tag_makes_is_left_in_the_editor() {
    let (port, wire) = target();
    let text = "POST / HTTP/1.1\nHost: a\nContent-Length: <@url_decode>9</@url_decode>\n\nhello";
    let (_temp, mut rt) = window(port, text, true);
    send_it(&mut rt);
    assert_eq!(tab(&rt).text, text);
    let wire = wire.lock().unwrap();
    let (head, body) = split(&wire[0]);
    assert!(head.contains("content-length: 5"), "{head}");
    assert_eq!(body, b"hello");
}

#[test]
fn a_verbatim_send_writes_typed_line_breaks_and_leaves_what_a_tag_made() {
    let (port, wire) = target();
    let (_temp, mut rt) = window(port, "GET / HTTP/1.1\n\n", true);
    rt.update(|app, _| {
        toggle_auto_length(app);
        set_text(
            app,
            "POST / HTTP/1.1\nHost: a\nContent-Length: 6\nx-odd:  <@hex_encode>a</@hex_encode>\n\na\n<@hex_decode>0a0d62</@hex_decode>",
        );
    });
    send_it(&mut rt);
    assert_eq!(
        wire.lock().unwrap()[0],
        b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 6\r\nx-odd:  61\r\n\r\na\r\n\n\rb"
    );
}

#[test]
fn text_that_only_looks_like_a_tag_goes_out_as_it_is() {
    let (port, wire) = target();
    let captured = Message {
        request: "POST /?a=<@uuid/> HTTP/1.1\nHost: a\nContent-Length: 29\n\nq=<@uuid/>&bad=<@nope>&me=bob".into(),
        url: format!("http://127.0.0.1:{port}/"),
        method: "POST".into(),
        ..Message::default()
    };
    let text = captured.request.clone();
    let (_temp, mut rt) = window(port, "GET / HTTP/1.1\nHost: a\n\n", true);
    rt.update(|app, act| receive(app, act, &captured));
    rt.advance(0.1);
    assert!(!tab(&rt).tags);
    assert_eq!(tab(&rt).text, text);
    send_it(&mut rt);
    // Wrapping another part turns the tags on and leaves the look-alikes what they were.
    let at = text.find("bob").unwrap();
    rt.update(|_, act| {
        act.focus("repeater-request-edit:area");
        act.set_selection("repeater-request-edit:area", at, at + 3);
    });
    press(&mut rt, "repeater-req-tags");
    press(&mut rt, "repeater-req-tags:menu:0");
    press(&mut rt, "repeater-req-tags:menu:0:sub:2");
    assert!(tab(&rt).tags);
    send_it(&mut rt);
    let wire = wire.lock().unwrap();
    for (got, me) in wire.iter().zip(["bob", "Ym9i"]) {
        let (head, body) = split(got);
        assert!(head.starts_with("POST /?a=<@uuid/> HTTP/1.1\r\n"), "{head}");
        let want = format!("q=<@uuid/>&bad=<@nope>&me={me}");
        assert_eq!(String::from_utf8_lossy(body), want);
    }
    assert_eq!(wire.len(), 2);
}

#[test]
fn a_tag_that_cannot_run_sends_nothing_and_is_named() {
    let (port, wire) = target();
    let (_temp, mut rt) = window(port, "GET / HTTP/1.1\nHost: a\n\n", true);
    for (request, why) in [
        ("GET / HTTP/1.1\nHost: a\n\n<@uuid>", "a value is written"),
        (
            "GET /<@md5>x HTTP/1.1\nHost: a\n\n",
            "md5 on line 1: it is never closed",
        ),
        (
            "GET / HTTP/1.1\nHost: a\n\nx\n<@nope>x</@nope>",
            "nope on line 5: there is no such tag",
        ),
        (
            "GET / HTTP/1.1\nHost: a\n\n<@md5><@sha1>x</@md5></@sha1>",
            "it is closed before sha1",
        ),
        (
            "GET / HTTP/1.1\nHost: a\n\n<@base64_decode>!</@base64_decode>",
            "base64_decode on line 4",
        ),
        (
            "GET / HTTP/1.1\nHost: a\nX-A: <@hex_decode>0d0a583a2079</@hex_decode>\n\n",
            "hex_decode on line 3: it makes a line break",
        ),
        (
            "GET /<@url_decode>%20</@url_decode> HTTP/1.1\nHost: a\n\n",
            "it makes a space in the request line",
        ),
        (
            "GET / HTTP/1.1\nHost: a\nX: <@base64_encode>{{vault:prod/key}}</@base64_encode>\n\n",
            "a login session cannot go through a tag",
        ),
        (
            "GET / HTTP/1.1\nHost: a\nX: <@hmac_sha1('{{vault:prod/key}}')>a</@hmac_sha1>\n\n",
            "a login session cannot go through a tag",
        ),
        (
            "GET / HTTP/1.1\nHost: a\nX: <@base64_encode>[SESSION:alice]</@base64_encode>\n\n",
            "base64_encode on line 3: a Vault secret or a login session",
        ),
        (
            "GET / HTTP/1.1\n<@url_decode></@url_decode>\nAuthorization: x\nHost: a\n\n",
            "url_decode on line 2: it makes nothing and leaves an empty line",
        ),
    ] {
        rt.update(|app, _| set_text(app, request));
        rt.update(|app, _| preview(app));
        let shown = rt.state().tag_preview.as_ref().unwrap().shown.clone();
        let said = shown.expect_err(request);
        assert!(said.contains(why), "{said}");
        rt.update(|app, _| app.tag_preview = None);
        send_it(&mut rt);
        assert!(tab(&rt).sends.is_empty(), "{request}");
        rt.update(|app, _| assert!(read_request(app).is_none()));
    }
    assert!(wire.lock().unwrap().is_empty());
}

#[test]
fn a_handle_outside_a_tag_is_shown_as_the_handle() {
    let (port, _) = target();
    let text = "GET / HTTP/1.1\nHost: a\nX-K: {{vault:prod/key}}\nX-D: <@md5>a</@md5>\n\n";
    let (_temp, mut rt) = window(port, text, true);
    rt.update(|app, _| preview(app));
    let shown = rt.state().tag_preview.as_ref().unwrap().shown.clone();
    let head = "GET / HTTP/1.1\r\nhost: a\r\nx-k: {{vault:prod/key}}\r\nx-d: 0cc175b9c0f1b6a831c399e269772661";
    assert_eq!(shown.unwrap(), tags::Shown::of(head, b"", false));
}

#[test]
fn scope_is_checked_on_what_the_tags_made() {
    let (port, _) = target();
    let (other, hits) = target();
    let url = proxy::encode_body_b64(format!("http://127.0.0.1:{other}/x").as_bytes());
    let text = format!("GET <@base64_decode>{url}</@base64_decode> HTTP/1.1\nHost: a\n\n");
    let (_temp, mut rt) = window(port, &text, true);
    send_it(&mut rt);
    let sent = tab(&rt).shown().unwrap();
    assert!(sent.hops.is_empty());
    let why = sent.error.as_deref().unwrap();
    assert!(why.contains("scope"), "{why}");
    assert!(hits.lock().unwrap().is_empty());
}

#[test]
fn a_group_and_a_race_make_each_request_on_its_own() {
    let (port, wire) = target();
    let text = "GET /?u=<@uuid/>&m=<@md5>a</@md5> HTTP/1.1\nHost: a\n\n";
    let (_temp, mut rt) = window(port, text, true);
    let id = tab(&rt).id.clone();
    rt.update(|app, _| duplicate_tab(app, &id));
    let ids: Vec<String> = rt
        .state()
        .repeater
        .tabs
        .iter()
        .map(|t| t.id.clone())
        .collect();
    rt.update(|app, _| groups::send_tabs(app, ids, GroupSendMode::Parallel));
    until(&mut rt, "the group", settled);
    assert!(rt.state().repeater.tabs.iter().all(|t| t.sends[0].tags));
    rt.update(|app, _| {
        app.repeater.race_count = "3".into();
        race(app);
    });
    until(&mut rt, "the race", settled);
    let wire = wire.lock().unwrap();
    assert_eq!(wire.len(), 5);
    let mut seen = std::collections::HashSet::new();
    for got in wire.iter() {
        let line = split(got).0.lines().next().unwrap().to_string();
        assert!(
            line.contains("&m=0cc175b9c0f1b6a831c399e269772661 "),
            "{line}"
        );
        assert_eq!(line.len(), "GET /?u=&m= HTTP/1.1".len() + 36 + 32, "{line}");
        seen.insert(line);
    }
    assert_eq!(seen.len(), 5, "{seen:?}");
}

#[test]
fn copied_code_and_other_tools_get_what_is_sent() {
    let (port, wire) = target();
    let text = "POST /<@hex_encode>a</@hex_encode> HTTP/1.1\nHost: a\n\nx=<@base64_encode>bob</@base64_encode>&<@@uuid/>";
    let (_temp, mut rt) = window(port, text, true);
    rt.update(|app, _| {
        let request = read_request(app).unwrap();
        for (lang, _) in SNIPPETS {
            let code = generate_request_snippet(&request, lang, true);
            assert!(
                code.contains("/61") && code.contains("x=Ym9i&<@uuid/>"),
                "{code}"
            );
        }
    });
    let before = view::request_message(tab(&rt)).unwrap();
    assert!(before.record.is_none() && before.url.ends_with("/61"));
    send_it(&mut rt);
    let after = view::request_message(tab(&rt)).unwrap();
    assert!(after.record.is_some());
    for msg in [before, after] {
        rt.update(|app, act| {
            crate::panes::message::send_read(app, act, Pane::Repeater, &msg, Part::Request);
        });
        until(&mut rt, "the tab", |app| {
            app.repeater
                .tab()
                .is_some_and(|t| t.text.contains("POST /61"))
        });
        assert!(!tab(&rt).tags);
        send_it(&mut rt);
        rt.update(|app, _| app.repeater.active = 0);
    }
    let wire = wire.lock().unwrap();
    assert_eq!(wire.len(), 3);
    for got in wire.iter() {
        let (head, body) = split(got);
        assert!(head.starts_with("POST /61 HTTP/1.1"), "{head}");
        assert_eq!(String::from_utf8_lossy(body), "x=Ym9i&<@uuid/>");
    }
}

#[test]
fn a_request_gone_from_history_is_made_again_and_its_response_said_to_be_gone() {
    let (port, wire) = target();
    let text = "POST /<@hex_encode>a</@hex_encode> HTTP/1.1\nHost: a\n\nx=<@base64_encode>bob</@base64_encode>";
    let (_temp, mut rt) = window(port, text, true);
    send_it(&mut rt);
    let (request, response) = {
        let tab = tab(&rt);
        let sent = tab.shown().unwrap();
        let response = view::response_message(tab, sent, &sent.hops[0]);
        (view::request_message(tab).unwrap(), response)
    };
    let host = rt.state().host.clone().unwrap();
    let id = request.record.unwrap();
    let gone = host.store.delete_traffic(&[id], &host.blobs).unwrap();
    assert!(gone.kept.is_empty());
    assert!(
        host.runtime()
            .block_on(host.find_traffic_detail(id))
            .unwrap()
            .is_none()
    );

    // Nothing makes a response again, whichever half's menu asks for it.
    for msg in [&request, &response] {
        rt.update(|app, act| {
            app.toasts = crate::ToastQueue::default();
            crate::panes::message::send_read(app, act, Pane::Comparer, msg, Part::Response);
        });
        until(&mut rt, "the toast", |app| !app.toasts.shown().is_empty());
        let said = &rt.state().toasts.shown()[0].text;
        assert_eq!(*said, format!("#{id} is no longer in History."));
    }

    rt.update(|app, act| {
        crate::panes::message::send_read(app, act, Pane::Repeater, &request, Part::Request);
    });
    until(&mut rt, "the tab", |app| {
        app.repeater
            .tab()
            .is_some_and(|t| t.text.contains("POST /61") && t.text.ends_with("x=Ym9i"))
    });
    send_it(&mut rt);
    let wire = wire.lock().unwrap();
    assert_eq!(wire.len(), 2);
    assert_eq!(split(&wire[0]).1, split(&wire[1]).1);
}

/// The record of what was sent is gone: an issue on it says so only when the tags made other
/// values than were sent.
#[test]
fn an_issue_on_a_request_made_again_says_when_it_holds_a_value_never_sent() {
    let (port, _wire) = target();
    let note = crate::i18n::text("findings.edit.remade");
    let (varies, same) = ("/<@uuid/>", "/<@hex_encode>a</@hex_encode>");
    for (path, gone, says) in [
        (varies, true, true),
        (varies, false, false),
        (same, true, false),
    ] {
        let (_temp, mut rt) = window(port, &format!("GET {path} HTTP/1.1\nHost: a\n\n"), true);
        let unsent = view::request_message(tab(&rt)).unwrap();
        assert!(!unsent.remade, "it was never in History");
        send_it(&mut rt);
        let request = view::request_message(tab(&rt)).unwrap();
        if gone {
            let host = rt.state().host.clone().unwrap();
            let id = request.record.unwrap();
            host.store.delete_traffic(&[id], &host.blobs).unwrap();
        }
        rt.update(|app, act| crate::panes::message::record_issue(app, act, &request));
        let drafted = crate::panes::findings::drafted;
        until(&mut rt, "the draft", |app| drafted(app).is_some());
        let summary = drafted(rt.state()).unwrap();
        assert!(summary.starts_with("GET http"), "{summary}");
        assert_eq!(summary.contains(&note), says, "{path}, {gone}: {summary}");
    }
}

#[test]
fn a_row_of_the_headers_view_is_parted_outside_the_tags_while_they_run() {
    let text = "GET /?v=<@hmac_sha1('a&b')>x</@hmac_sha1>&k=1 HTTP/1.1\nHost: a\n\n";
    for (tags, left) in [
        (
            true,
            "GET /?v=<@hmac_sha1('a&b')>x</@hmac_sha1> HTTP/1.1\nHost: a\n\n",
        ),
        (false, "GET /?v=<@hmac_sha1('a&k=1 HTTP/1.1\nHost: a\n\n"),
    ] {
        let (_temp, mut rt) = window(1, text, tags);
        rt.update(|app, _| {
            app.repeater.pair.request = crate::panes::editor::view::Mode::Headers;
        });
        rt.run_proxied();
        press(&mut rt, "repeater-request-inspector-query-1-remove");
        assert_eq!(tab(&rt).text, left);
    }
}

#[test]
fn a_body_row_edit_of_a_request_sent_as_typed_keeps_its_length_right() {
    let (port, wire) = target();
    let (_temp, mut rt) = window(port, "GET / HTTP/1.1\n\n", true);
    rt.update(|app, _| {
        toggle_auto_length(app);
        set_text(
            app,
            "POST / HTTP/1.1\nHost: a\nContent-Type: application/x-www-form-urlencoded\nContent-Length: 10\n\na=<@base64_encode>bob</@base64_encode>&n=1",
        );
        app.repeater.pair.request = crate::panes::editor::view::Mode::Headers;
    });
    rt.run_proxied();
    press(&mut rt, "repeater-request-inspector-body-1-remove");
    send_it(&mut rt);
    let wire = wire.lock().unwrap();
    let (head, body) = split(&wire[0]);
    assert!(head.contains("Content-Length: 6"), "{head}");
    assert_eq!(body, b"a=Ym9i");
}

#[test]
fn a_body_held_as_bytes_goes_out_as_it_is_with_tags_on() {
    let (port, wire) = target();
    let bytes = vec![0x1f, 0x8b, 0x00, 0xff];
    let text = "POST /<@hex_encode>a</@hex_encode> HTTP/1.1\nHost: a\n\n<@uuid/> unpacked";
    let (_temp, mut rt) = window(port, "GET / HTTP/1.1\nHost: a\n\n", true);
    rt.update(|app, _| {
        let tab = app.repeater.tab_mut().unwrap();
        tab.held = Some(HeldBody {
            text: "<@uuid/> unpacked".into(),
            bytes: bytes.clone(),
        });
        set_text(app, text);
    });
    send_it(&mut rt);
    let wire = wire.lock().unwrap();
    let (head, body) = split(&wire[0]);
    assert!(head.starts_with("POST /61 "), "{head}");
    assert_eq!(body, bytes);
}

#[test]
fn an_attack_sends_its_payloads_through_the_templates_tags_as_shown() {
    use crate::panes::intruder;
    let (port, wire) = target();
    let (_temp, mut rt) = window(port, "GET / HTTP/1.1\n\n", false);
    rt.update(|app, act| {
        app.open_in_new_tab(act, Pane::Intruder);
        let s = &mut app.intruder;
        s.target = format!("http://127.0.0.1:{port}");
        s.raw = format!(
            "POST /<@url_encode>a b</@url_encode> HTTP/1.1\nHost: 127.0.0.1:{port}\n\nv=<@base64_encode>§x§</@base64_encode>"
        );
        s.payload_sets = vec![intruder::EditablePayloadSet::new(&["bob", "amy"])];
        s.send_baseline = false;
        intruder::recompute_preview(app);
    });
    press(&mut rt, "intruder-tags");
    press(&mut rt, "intruder-tags:menu:6");
    press(&mut rt, "intruder-tags");
    press(&mut rt, "intruder-tags:menu:7");
    let shown = rt.state().tag_preview.as_ref().unwrap().shown.clone();
    press(&mut rt, "tag-preview-dismiss");
    assert!(rt.state().tag_preview.is_none());
    press(&mut rt, "intruder-start");
    until(&mut rt, "the attack", |app| {
        app.intruder.status == Some(intruder::AttackStatus::Finished)
    });
    let wire = wire.lock().unwrap();
    let sent: Vec<_> = wire.iter().map(|got| split(got)).collect();
    assert_eq!(sent.len(), 2);
    assert_eq!((sent[0].1, sent[1].1), (&b"v=Ym9i"[..], &b"v=YW15"[..]));
    assert!(sent[0].0.starts_with("POST /a%20b "), "{}", sent[0].0);
    assert_eq!(
        shown.unwrap(),
        tags::Shown::of(&sent[0].0, sent[0].1, false)
    );
}

#[test]
fn a_pane_too_narrow_for_the_tags_button_has_its_entries_in_edit() {
    let (_temp, mut rt) = window(1, "GET / HTTP/1.1\n\n", true);
    press(&mut rt, "repeater-req-tags");
    press(&mut rt, "repeater-req-tags");
    rt.resize((300.0, 700.0), 1.0);
    rt.frame();
    assert!(!rt.press_key("repeater-req-tags"));
    press(&mut rt, "repeater-req-edit-menu");
    let last = (0..40)
        .rev()
        .find(|i| rt.press_key(&format!("repeater-req-edit-menu:menu:{i}")));
    assert!(last.is_some());
    assert!(rt.state().tag_preview.is_some());
}

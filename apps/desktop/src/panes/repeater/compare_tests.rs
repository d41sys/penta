//! What Compare says about two answers of a tab, read from the window.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::time::{Duration, Instant};

use serde_json::Value;
use weft::Runtime;

use super::super::{Load, duplicate_tab, new_tab, select_tab, show_send};
use super::*;
use crate::panes::Pane;

fn answer(status: u16, headers: &[(&str, &str)], body: &str) -> Hop {
    let mut list = HeaderList::new();
    for (name, value) in headers {
        list.push(*name, *value);
    }
    Hop {
        method: "GET".into(),
        url: "http://a.test/".into(),
        traffic_id: 1,
        status,
        headers: list,
        body_text: body.into(),
        body: Arc::new(body.as_bytes().to_vec()),
        body_len: body.len(),
        duration_ms: 1,
        version: None,
        reused: None,
        cut: None,
        restored: Restored::Live,
    }
}

/// An answer whose body has no text, as the sender gives one: not text, or over its limit.
fn raw(headers: &[(&str, &str)], body: Vec<u8>) -> Hop {
    Hop {
        body_len: body.len(),
        body: Arc::new(body),
        ..answer(200, headers, "")
    }
}

/// The Repeater with one tab and no sends. Work runs beside the window, as in a real one.
fn window() -> (tempfile::TempDir, Runtime<App>) {
    let temp = tempfile::tempdir().unwrap();
    let dir = crate::backend::workspace_catalog::create_workspace_dir(&temp.path().join("w"), "W")
        .unwrap();
    let mut app = App::new(&dir, true);
    app.repeater.load = Load::Loaded;
    let mut rt = Runtime::new(app, crate::view, (2400.0, 900.0), 1.0, false);
    crate::setup(&mut rt, true);
    rt.update(|app, act| app.open_in_new_tab(act, Pane::Repeater));
    rt.run_proxied();
    rt.update(|app, _| app.inline = false);
    rt.advance(0.1);
    (temp, rt)
}

/// A send of the shown tab ends with `got`, and is shown.
fn land(rt: &mut Runtime<App>, got: Result<Hop, &str>) {
    rt.update(|app, _| {
        let tab = app.repeater.tab_mut().unwrap();
        let (hops, error) = match got {
            Ok(hop) => (vec![Arc::new(hop)], None),
            Err(e) => (Vec::new(), Some(e.to_string())),
        };
        tab.sends.push(Sent {
            sent_at_ms: 1_000 * (tab.sends.len() as i64 + 1),
            target: tab.target.clone(),
            raw: tab.text.clone(),
            tags: false,
            stop: match error {
                Some(_) => RedirectStop::Failed,
                None => RedirectStop::Final,
            },
            hops,
            error,
        });
        tab.cursor = Some(tab.sends.len() - 1);
        changed(app);
    });
}

fn press(rt: &mut Runtime<App>, key: &str) {
    rt.advance(0.1);
    assert!(rt.press_key(key), "{key} is not on screen");
}

/// The words of the comparison once it is made, one text per line.
fn shown(rt: &mut Runtime<App>) -> String {
    fn words(node: &Value, out: &mut String) {
        if let Some(text) = node.get("text").and_then(Value::as_str) {
            out.push_str(text);
            out.push('\n');
        }
        for child in node
            .get("children")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            words(child, out);
        }
    }
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        rt.advance(0.1);
        let view = crate::testing::node(rt, "repeater-compare-view").expect("Compare is on");
        let mut out = String::new();
        words(&view, &mut out);
        if !out.contains("Comparing…") {
            return out;
        }
        assert!(Instant::now() < deadline, "the comparison never landed");
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// What Compare shows for two sends that got `left` and then `right`.
fn compared(left: Hop, right: Hop) -> String {
    let (_temp, mut rt) = window();
    land(&mut rt, Ok(left));
    land(&mut rt, Ok(right));
    press(&mut rt, "repeater-compare");
    shown(&mut rt)
}

fn has(text: &str, line: &str) -> bool {
    text.lines().any(|l| l == line)
}

/// The marked words of each side of a part.
fn marks(rows: &Rows) -> Vec<(Vec<&str>, Vec<&str>)> {
    fn of(mark: &LineMark) -> Vec<&str> {
        match mark {
            LineMark::Words { text, ranges } => ranges.iter().map(|r| &text[r.clone()]).collect(),
            _ => Vec::new(),
        }
    }
    rows.lines
        .iter()
        .filter(|line| is_changed(&line.row))
        .map(|line| (of(&line.marks.0), of(&line.marks.1)))
        .collect()
}

#[test]
fn one_header_and_one_value_are_all_that_shows() {
    let one = |role: &str, owner: &str| {
        let body = format!("{{\n  \"id\": 101,\n  \"owner\": \"{owner}\"\n}}");
        answer(
            200,
            &[("Content-Type", "application/json"), ("X-Role", role)],
            &body,
        )
    };
    let (left, right) = (one("user_a", "alice"), one("user_b", "bobby"));

    let out = compare(&left, &right, &DiffMasks::default());
    assert_eq!(marks(&out.headers), [(vec!["user_a"], vec!["user_b"])]);
    assert_eq!(marks(&out.body), [(vec!["alice"], vec!["bobby"])]);

    let text = compared(left, right);
    assert!(
        has(&text, "X-Role: user_a") && has(&text, "X-Role: user_b"),
        "{text}"
    );
    assert!(
        has(&text, "  \"owner\": \"alice\"") && has(&text, "  \"owner\": \"bobby\""),
        "{text}"
    );
    assert!(
        !text.contains("Content-Type"),
        "an equal header is not shown: {text}"
    );
    assert!(!has(&text, "Status") && !has(&text, "Cookies"), "{text}");
}

#[test]
fn a_status_that_differs_is_shown() {
    let text = compared(answer(200, &[], "ok"), answer(403, &[], "ok"));
    assert!(has(&text, "HTTP 200") && has(&text, "HTTP 403"), "{text}");
    assert!(!has(&text, "Body"), "{text}");
}

#[test]
fn a_repeated_header_is_compared_value_by_value() {
    // The last of each is the same: only the earlier ones tell the answers apart.
    let text = compared(
        answer(
            200,
            &[
                ("Set-Cookie", "sid=one; HttpOnly"),
                ("Set-Cookie", "theme=dark"),
                ("Vary", "Origin"),
                ("Vary", "Cookie"),
            ],
            "ok",
        ),
        answer(
            200,
            &[
                ("set-cookie", "sid=two; HttpOnly"),
                ("set-cookie", "theme=dark"),
                ("vary", "Accept"),
                ("vary", "Cookie"),
            ],
            "ok",
        ),
    );
    for line in [
        "set-cookie: sid=one; HttpOnly",
        "set-cookie: sid=two; HttpOnly",
        "vary: Origin",
        "vary: Accept",
    ] {
        assert!(has(&text, line), "{line} in {text}");
    }
    assert!(
        !text.contains("theme=dark") && !has(&text, "vary: Cookie"),
        "{text}"
    );
}

#[test]
fn equal_answers_say_so_and_say_when_it_is_the_masks() {
    let one = |id: &str| answer(200, &[("Date", id)], &format!("request {id}\nok"));
    assert!(has(&compared(one("41"), one("41")), "No difference"));

    let (_temp, mut rt) = window();
    land(&mut rt, Ok(one("41")));
    land(&mut rt, Ok(one("42")));
    press(&mut rt, "repeater-compare");
    assert!(shown(&mut rt).contains("request 41"));
    rt.update(|app, _| {
        edit(app, |c| {
            c.masks.set("\\d+".into());
        });
    });
    let text = shown(&mut rt);
    assert!(has(&text, "No difference with masks on"), "{text}");
    assert!(!has(&text, "No difference"), "{text}");

    // With another difference the masked one is still told of, each side in its own words.
    land(
        &mut rt,
        Ok(answer(200, &[("Date", "43")], "request 43\nno")),
    );
    let text = shown(&mut rt);
    assert!(text.contains("they hide some differences"), "{text}");
    assert!(
        has(&text, "request 42") && has(&text, "request 43"),
        "{text}"
    );
}

#[test]
fn a_send_with_nothing_to_compare_with_says_why() {
    let (_temp, mut rt) = window();
    press(&mut rt, "repeater-compare");
    assert!(has(&shown(&mut rt), "Nothing to compare with yet"));

    land(&mut rt, Ok(answer(200, &[], "ok")));
    let text = shown(&mut rt);
    assert!(has(&text, "Nothing to compare with yet"), "{text}");
    assert!(text.contains("the first send of this tab"), "{text}");

    land(&mut rt, Err("connection refused"));
    let text = shown(&mut rt);
    assert!(
        text.contains("Send #2 failed") && text.contains("connection refused"),
        "{text}"
    );

    land(&mut rt, Ok(answer(200, &[], "ok")));
    let text = shown(&mut rt);
    assert!(
        text.contains("Send #2 failed"),
        "the failed one is the send before: {text}"
    );

    // Another send of the history can be picked instead, and stays picked.
    press(&mut rt, "repeater-compare-with");
    press(&mut rt, "repeater-compare-with:list:1");
    assert!(has(&shown(&mut rt), "No difference"));
    rt.update(|app, _| show_send(app, 0));
    assert!(has(&shown(&mut rt), "This is the send you compare with"));
}

#[test]
fn a_cut_answer_is_named_and_never_called_equal() {
    let cut = || Hop {
        cut: Some("the connection closed early".into()),
        ..answer(200, &[], "the start")
    };
    for (left, right, n) in [
        (answer(200, &[], "the start"), cut(), 2),
        (cut(), answer(200, &[], "the start"), 1),
    ] {
        let text = compared(left, right);
        assert!(text.contains("Cannot tell"), "{text}");
        assert!(
            text.contains(&format!("send #{n} arrived: the connection")),
            "{text}"
        );
        assert!(!text.contains("No difference"), "{text}");
    }
    // A difference in what did arrive is still shown.
    let text = compared(answer(200, &[], "another"), cut());
    assert!(
        has(&text, "another") && text.contains("Only the start"),
        "{text}"
    );
}

#[test]
fn bodies_that_are_not_text_are_named_as_comparer_names_them() {
    let text = compared(raw(&[], vec![0, 1, 2]), raw(&[], vec![0, 1, 3, 4]));
    assert!(has(&text, "[Binary body, 3 bytes]"), "{text}");
    assert!(has(&text, "[Binary body, 4 bytes]"), "{text}");
    let same = compared(raw(&[], vec![0, 1, 2]), raw(&[], vec![0, 1, 2]));
    assert!(has(&same, "No difference"), "{same}");
    // Two bytes that are not UTF-8 read as the same mark; they are not the same.
    let text = compared(raw(&[], b"ab\xff".to_vec()), raw(&[], b"ab\xfe".to_vec()));
    assert!(has(&text, "The bytes differ."), "{text}");
}

#[test]
fn compressed_bodies_are_compared_unpacked() {
    // The sender unpacks: the same words can come packed as other bytes.
    let packed = |text: &str, level: u8| Hop {
        body_text: text.into(),
        ..raw(
            &[("Content-Encoding", "gzip")],
            vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, level, 3],
        )
    };
    let text = compared(packed("the same", 2), packed("the same", 4));
    assert!(has(&text, "No difference"), "{text}");
    let text = compared(packed("a owl", 2), packed("a fox", 4));
    assert!(has(&text, "a owl") && has(&text, "a fox"), "{text}");
}

#[test]
fn line_ends_alone_are_a_difference() {
    for (left, right) in [("a\nb", "a\r\nb"), ("a\nb", "a\nb\n")] {
        let text = compared(answer(200, &[], left), answer(200, &[], right));
        assert!(has(&text, "Only the line ends differ."), "{text}");
        assert!(!text.contains("No difference"), "{text}");
    }
}

/// 5 MB is over what the sender gives as text, so the body comes as bytes alone.
#[test]
fn five_megabytes_are_compared_off_the_drawing_thread_within_the_limit() {
    let line = "x".repeat(99);
    let body = |changed: usize| {
        let lines: Vec<String> = (0..50_000)
            .map(|i| {
                if i == changed {
                    "the change".into()
                } else {
                    line.clone()
                }
            })
            .collect();
        raw(&[], lines.join("\n").into_bytes())
    };
    let (_temp, mut rt) = window();
    land(&mut rt, Ok(body(usize::MAX)));
    land(&mut rt, Ok(body(40_000)));
    press(&mut rt, "repeater-compare");
    // The press returned with the work still to land: results land between frames only.
    assert!(rt.state().repeater.compared.running);
    assert!(rt.state().repeater.compared.done.is_none());
    let text = shown(&mut rt);
    assert!(text.contains("exceeded the diff limit"), "{text}");
    assert!(!text.contains("No difference"), "{text}");

    // One line of 5 MB: what is drawn stays small, and has the change in it.
    let one = |word: &str| {
        let half = "y ".repeat(1_250_000);
        raw(&[], format!("{half}{word} {half}").into_bytes())
    };
    land(&mut rt, Ok(one("before")));
    land(&mut rt, Ok(one("after")));
    let text = shown(&mut rt);
    assert!(
        text.contains(" before ") && text.contains(" after "),
        "{text}"
    );
    assert!(
        text.contains("1 line is too long to mark its words"),
        "{text}"
    );
    assert!(text.len() < 20_000, "{} bytes are drawn", text.len());
}

#[test]
fn a_long_line_shows_each_change_with_its_surroundings() {
    let one = |a: &str, b: &str| {
        let gap = "word ".repeat(2_000);
        format!("{gap}{a} {gap}{b} {gap}")
    };
    let out = compare(
        &answer(200, &[], &one("owl", "red")),
        &answer(200, &[], &one("fox", "blue")),
        &DiffMasks::default(),
    );
    assert_eq!(
        marks(&out.body),
        [(vec!["owl", "red"], vec!["fox", "blue"])]
    );
    let LineMark::Words { text, .. } = &out.body.lines[0].marks.0 else {
        panic!("the words are marked");
    };
    assert!(text.len() < 1_000 && text.starts_with('…') && text.ends_with('…'));
}

#[test]
fn a_change_far_down_shows_with_the_lines_near_it() {
    let body = |last: &str| {
        let mut lines: Vec<String> = (1..=900).map(|i| format!("line {i}")).collect();
        lines[799] = last.into();
        lines.join("\n")
    };
    let text = compared(
        answer(200, &[], &body("old")),
        answer(200, &[], &body("new")),
    );
    assert!(has(&text, "old") && has(&text, "new"), "{text}");
    assert!(has(&text, "796 lines same"), "{text}");
    assert!(has(&text, "line 797") && !has(&text, "line 796"), "{text}");
}

#[test]
fn a_result_for_an_older_send_is_dropped() {
    let (_temp, mut rt) = window();
    land(&mut rt, Ok(answer(200, &[], "first")));
    land(&mut rt, Ok(answer(200, &[], "second")));
    press(&mut rt, "repeater-compare");
    // The first comparison is on its way when the third answer comes.
    assert!(rt.state().repeater.compared.running);
    land(&mut rt, Ok(answer(200, &[], "third")));
    let text = shown(&mut rt);
    assert!(has(&text, "second") && has(&text, "third"), "{text}");
    assert!(!has(&text, "first"), "{text}");
}

#[test]
fn each_tab_keeps_its_own_choice() {
    let (_temp, mut rt) = window();
    land(&mut rt, Ok(answer(200, &[], "one")));
    press(&mut rt, "repeater-compare");
    let on = |rt: &mut Runtime<App>| {
        rt.advance(0.1);
        crate::testing::node(rt, "repeater-compare-view").is_some()
    };
    assert!(on(&mut rt));
    rt.update(|app, _| new_tab(app));
    assert!(!on(&mut rt), "a new tab shows its response");
    rt.update(|app, _| select_tab(app, 0));
    assert!(on(&mut rt));
    rt.update(|app, _| {
        let id = app.repeater.tab().unwrap().id.clone();
        duplicate_tab(app, &id);
    });
    assert!(
        on(&mut rt),
        "a copy keeps the choice, like the other settings"
    );
}

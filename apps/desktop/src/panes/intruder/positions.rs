//! The request template of Intruder: the raw HTTP request with its `§markers§`.

use std::ops::Range;
use std::sync::Arc;

use proxy::{IntruderMode, Refused, ReplayRequest, first_request};
use weft::kit::Tone;
use weft::{Cx, El};

use super::{
    State, auto_markers, build_attack, clear_markers, insert_marker_in_template, recompute_preview,
    run_tags, tag_written_wrong,
};
use crate::App;
use crate::panes::editor::{self, tags};
use crate::panes::repeater::wire::wire_head;
use ui::{self, Kind};

pub(super) fn set_mode(app: &mut App, mode: IntruderMode) {
    app.intruder.mode = mode;
    app.intruder.mode_open = false;
    recompute_preview(app);
}

/// Whether the positions of `marked` cut through a tag of the template, which then could not
/// run. Said in a toast.
fn cuts_tag(app: &mut App, marked: &str) -> bool {
    let s = &app.intruder;
    let cuts = s.tags && tag_written_wrong(marked).is_some() && tag_written_wrong(&s.raw).is_none();
    if cuts {
        app.toast(Tone::Warning, app.text("intruder.toast.cuts_tag"));
    }
    cuts
}

pub(super) fn add_marker(app: &mut App) {
    let marked = insert_marker_in_template(&app.intruder.raw);
    if cuts_tag(app, &marked) {
        return;
    }
    app.intruder.raw = marked;
    app.intruder.marker_note = None;
    recompute_preview(app);
}

/// Says what [`auto_markers`] left without a position, and why.
pub(super) fn say_unmarked(app: &mut App, left_out: usize, coded: bool) {
    if coded {
        app.toast(Tone::Neutral, app.text("intruder.toast.coded_body"));
    }
    if left_out > 0 {
        let why = app.format("intruder.toast.left_out", &[("n", &left_out)]);
        app.toast(Tone::Neutral, why);
    }
}

/// Auto §: every path segment, query and cookie value and every value of a form, JSON, XML or
/// multipart body becomes a position. A request with none of those keeps its template (and the
/// positions already in it). A toast says what is left unmarked and why.
pub(super) fn auto_mark(app: &mut App) {
    let (marked, left_out, coded) = auto_markers(&app.intruder.raw);
    let found = marked.matches('§').count() / 2;
    say_unmarked(app, left_out, coded);
    if found == 0 {
        if !coded {
            app.toast(Tone::Neutral, app.text("intruder.toast.nothing_to_mark"));
        }
        return;
    }
    if cuts_tag(app, &marked) {
        return;
    }
    app.intruder.raw = marked;
    app.intruder.marker_note = Some(app.plural("intruder.marked", found as f64, &[("n", &found)]));
    recompute_preview(app);
}

fn clear(app: &mut App) {
    app.intruder.raw = clear_markers(&app.intruder.raw);
    app.intruder.marker_note = None;
    recompute_preview(app);
}

fn set_tags(app: &mut App, on: bool) {
    app.intruder.tags = on;
    recompute_preview(app);
}

/// Show the attack's first request as it is sent, before any is.
fn preview(app: &mut App) {
    app.tag_preview = Some(tags::Preview {
        title: "tags.preview.attack",
        shown: first_shown(app),
    });
}

fn first_shown(app: &App) -> Result<tags::Shown, String> {
    let attack =
        build_attack(&app.intruder).map_err(|e| e.say(|key, args| app.format(key, args)))?;
    let request = first_request(&attack).map_err(|e| match e {
        Refused::Tag(error) => tags::say_in_part(&error),
        Refused::Other(why) => why,
    })?;
    let mut sent = ReplayRequest {
        method: request.method,
        url: request.url,
        headers: request.headers,
        body: request.body,
    };
    let framed =
        sent.headers.contains("content-length") || sent.headers.contains("transfer-encoding");
    if !framed && !sent.body.is_empty() {
        let length = sent.body.len().to_string();
        sent.headers.push("Content-Length", length);
    }
    let head = wire_head(&sent);
    let varies =
        app.intruder.tags && run_tags(&app.intruder.raw, true).is_ok_and(|(_, varies)| varies);
    Ok(tags::Shown::of(&head, &sent.body, varies))
}

const FIELD: &str = "intruder-template-code:area";

/// What a tag goes round: a position that is selected without its `§`s is taken with them, so
/// that its payload ends up inside the tag and not the tag inside the position.
fn whole_position(text: &str, range: Range<usize>) -> Range<usize> {
    let (before, after) = (&text[..range.start], &text[range.end..]);
    let inside =
        before.ends_with('§') && after.starts_with('§') && before.matches('§').count() % 2 == 1;
    match inside {
        true => range.start - '§'.len_utf8()..range.end + '§'.len_utf8(),
        false => range,
    }
}

fn template_tags(app: &App, cx: &Cx, s: &State) -> El<App> {
    tags::dropdown(app, cx, "intruder-tags", || {
        let apply: editor::OnText = Arc::new(|app: &mut App, _, next: String| {
            app.intruder.raw = next;
            app.intruder.marker_note = None;
            recompute_preview(app);
        });
        let current: editor::decoded::Current =
            Arc::new(|app: &App| Some(app.intruder.raw.as_str()));
        tags::menu(
            cx,
            tags::Tool {
                field: FIELD,
                text: &s.raw,
                on: s.tags,
                exact_from: None,
                round: whole_position,
                switch: set_tags,
                preview,
            },
            (&apply, &current),
        )
    })
}

pub fn view(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let s = &app.intruder;
    let marker_button = |key: &str, label: &str, tip: &str, press: fn(&mut App)| {
        ui::button(cx, key, label, Kind::Ghost)
            .on_press(move |app: &mut App, _| press(app))
            .build(cx)
            .tooltip(tip)
    };
    let marker_hint = cx.text("intruder.marker.hint");
    let strip = ui::part::title_strip(
        t,
        "intruder-template-strip",
        Some("Request"),
        None,
        None,
        [
            marker_button(
                "intruder-add-marker",
                cx.text("intruder.marker.add"),
                marker_hint,
                add_marker,
            ),
            marker_button(
                "intruder-auto-marker",
                cx.text("intruder.marker.auto"),
                cx.text("intruder.marker.auto_tip"),
                auto_mark,
            ),
            marker_button(
                "intruder-clear-marker",
                cx.text("intruder.marker.clear"),
                cx.text("intruder.marker.clear_tip"),
                clear,
            ),
            template_tags(app, cx, s),
        ],
    );
    // The request panel every tool shows: one strip over plain monospace text (`editor::pair`).
    let editor = ui::bounded_text_area(
        "intruder-template-code".to_string(),
        cx.text("intruder.template").to_string(),
        "intruder",
        &s.raw,
    )
    .mono()
    .fill()
    .on_change(|app: &mut App, _, next| {
        app.intruder.raw = next;
        app.intruder.marker_note = None;
        recompute_preview(app);
    })
    .build(cx);
    ui::part("intruder-template")
        .bar(strip)
        .body([editor])
        .build(t)
        .w_full()
        .h_full()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn a_position_is_wrapped_with_its_marks() {
        let text = "a=§1§&b=§2§";
        let wrap = |what: &str| {
            let at = text.find(what).unwrap();
            text[whole_position(text, at..at + what.len())].to_string()
        };
        assert_eq!(wrap("2"), "§2§");
        assert_eq!(wrap("a"), "a");
        // Between two positions is not a position.
        assert_eq!(wrap("&b="), "&b=");
    }
}

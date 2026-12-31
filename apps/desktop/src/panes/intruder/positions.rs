//! The request template of Intruder: the raw HTTP request with its `§markers§`.

use proxy::IntruderMode;
use weft::kit::Tone;
use weft::{Cx, El};

use super::{auto_markers, clear_markers, insert_marker_in_template, recompute_preview};
use crate::App;
use ui::{self, Kind};

pub(super) fn set_mode(app: &mut App, mode: IntruderMode) {
    app.intruder.mode = mode;
    app.intruder.mode_open = false;
    recompute_preview(app);
}

fn add_marker(app: &mut App) {
    app.intruder.raw = insert_marker_in_template(&app.intruder.raw);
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
    app.intruder.raw = marked;
    app.intruder.marker_note = Some(app.plural("intruder.marked", found as f64, &[("n", &found)]));
    recompute_preview(app);
}

fn clear(app: &mut App) {
    app.intruder.raw = clear_markers(&app.intruder.raw);
    app.intruder.marker_note = None;
    recompute_preview(app);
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
    // What the template needs to say sits in its strip, so the editor never moves.
    let status = s
        .marker_note
        .as_deref()
        .map(|note| (note.to_string(), Tone::Neutral));
    let strip = ui::part::title_strip(
        t,
        "intruder-template-strip",
        Some("Request"),
        None,
        status,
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

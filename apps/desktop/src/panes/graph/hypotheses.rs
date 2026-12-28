//! The Hypotheses tab: what is suspected, in a rail, beside forms that record a new
//! hypothesis and close or reopen the chosen one (a close needs a reason, a reopen new evidence).

use domain::HypothesisRecord;
use weft::kit::Tone;
use weft::{Builtin, Cx, El, col, el, row};

use super::actions::{add_hypothesis, toggle_hypothesis};
use super::graphs::graph_placeholder;
use crate::App;
use crate::panes::Pane;
use ui::{self, FadeScroll, Kind, Surface, form, space, text as role};

/// The latest word on a hypothesis: why it closed, why it reopened, or its new evidence;
/// empty when nothing was said.
fn note(cx: &Cx, h: &HypothesisRecord) -> String {
    let (key, said) = if !h.status.eq_ignore_ascii_case("open") {
        ("graph.hyp.note_closed", &h.close_reason)
    } else if !h.reopen_reason.is_empty() {
        ("graph.hyp.note_reopened", &h.reopen_reason)
    } else if !h.new_evidence.is_empty() {
        ("graph.hyp.note_evidence", &h.new_evidence)
    } else {
        return String::new();
    };
    cx.format(key, &[("note", said)])
}

pub fn view(app: &App, cx: &Cx) -> El<App> {
    if let Some(stand_in) = graph_placeholder(app, cx, "hyp") {
        return stand_in;
    }
    let split = ui::master_detail(
        "graph-hyp",
        cx.text("graph.hyp.resize"),
        &app.graph.hyp_split,
        app.body_box(cx, Pane::Graph),
    );
    split
        .build(cx, list(app, cx), editor(app, cx), |s: &mut App| {
            &mut s.graph.hyp_split
        })
        .w_full()
        .grow(1.0)
        .h(0.0)
}

/// The rail of hypotheses.
fn list(app: &App, cx: &Cx) -> El<App> {
    let g = &app.graph;
    let count = cx.plural(
        "graph.count.hypotheses",
        g.hypotheses.len() as f64,
        &[("count", &g.hypotheses.len())],
    );
    let head = ui::rail_head(cx, "graph-hyp-list-strip", &count, []);
    let body = if g.hypotheses.is_empty() {
        ui::empty_state(
            cx,
            "graph-hyp-empty",
            cx.text("graph.hyp.empty.title"),
            Some(cx.text("graph.hyp.empty.body")),
            None,
        )
    } else {
        let rows = g.hypotheses.iter().map(|h| {
            let open = h.status.eq_ignore_ascii_case("open");
            let id = h.id.clone();
            let said = note(cx, h);
            ui::rail_row(format!("graph-hyp-row-{}", h.id), h.hypothesis.clone())
                .detail(if said.is_empty() {
                    h.direction.clone()
                } else {
                    said
                })
                .trail(ui::tag(
                    cx,
                    cx.text(if open {
                        "graph.hyp.open"
                    } else {
                        "graph.hyp.closed"
                    }),
                    if open { Tone::Accent } else { Tone::Neutral },
                ))
                .selected(g.selected_hypothesis.as_deref() == Some(h.id.as_str()))
                .on_press(move |app: &mut App, _| {
                    app.graph.selected_hypothesis = Some(id.clone());
                    app.graph.hyp_transition_note.clear();
                })
        });
        ui::rail_list(cx, "graph-hyp-list", cx.text("graph.tab.hypotheses"), rows)
    };
    col().w_full().h_full().child(head).child(body)
}

/// The form part: a new hypothesis, and the chosen one's close or reopen.
fn editor(app: &App, cx: &Cx) -> El<App> {
    let g = &app.graph;
    let statement = ui::field(
        cx,
        "graph-hyp-statement",
        cx.text("graph.hyp.statement"),
        g.hyp_statement.clone(),
    )
    .placeholder(cx.text("graph.hyp.statement_hint"))
    .on_change(|app: &mut App, _, v| app.graph.hyp_statement = v)
    .on_submit(|app: &mut App, _| add_hypothesis(app))
    .build(cx)
    .w_full();
    let direction = ui::field(
        cx,
        "graph-hyp-direction",
        cx.text("graph.hyp.direction"),
        g.hyp_direction.clone(),
    )
    .placeholder(cx.text("graph.hyp.direction_hint"))
    .on_change(|app: &mut App, _, v| app.graph.hyp_direction = v)
    .on_submit(|app: &mut App, _| add_hypothesis(app))
    .build(cx)
    .w_full();
    let add = ui::button(cx, "graph-hyp-add", cx.text("ui.add"), Kind::Primary)
        .icon(Builtin::Plus)
        .disabled(g.hyp_statement.trim().is_empty() || g.hyp_busy)
        .on_press(|app: &mut App, _| add_hypothesis(app))
        .build(cx);
    let new = form::group(
        cx,
        "graph-hyp-new",
        cx.text("graph.hyp.new"),
        None,
        [
            form::field(
                cx,
                "graph-hyp-statement-field",
                cx.text("graph.hyp.statement"),
                statement,
            ),
            form::field(
                cx,
                "graph-hyp-direction-field",
                cx.text("graph.hyp.direction"),
                direction,
            ),
            row().w_full().child(el().grow(1.0)).child(add),
        ],
    );
    let mut parts = vec![new];
    if let Some(h) = g
        .selected_hypothesis
        .as_deref()
        .and_then(|id| g.hypotheses.iter().find(|h| h.id == id))
    {
        parts.insert(0, chosen(cx, h, &g.hyp_transition_note, g.hyp_busy));
    }
    let tk = ui::Tokens::of(cx.theme());
    col()
        .key("graph-hyp-editor")
        .w_full()
        .h_full()
        .fade_scroll_y(cx, "graph-hyp-editor-scroll", Surface::Island)
        .pad_xy(tk.inset, space::LG)
        .child(form::column(
            "graph-hyp-column",
            form::sections("graph-hyp-form", parts),
        ))
}

/// The chosen hypothesis: its words, its latest note, and what closes or reopens it.
fn chosen(cx: &Cx, h: &HypothesisRecord, typed: &str, busy: bool) -> El<App> {
    let t = cx.theme();
    let open = h.status.eq_ignore_ascii_case("open");
    let hid = h.id.clone();
    let note_label = cx.text(if open {
        "graph.hyp.close_reason"
    } else {
        "graph.hyp.new_evidence"
    });
    let reason = ui::field(cx, "graph-hyp-note", note_label, typed.to_string())
        .placeholder(cx.text(if open {
            "graph.hyp.close_hint"
        } else {
            "graph.hyp.evidence_hint"
        }))
        .on_change(|app: &mut App, _, v| app.graph.hyp_transition_note = v)
        .build(cx)
        .w_full();
    let toggle = ui::button(
        cx,
        "graph-hyp-toggle",
        cx.text(if open {
            "graph.hyp.close"
        } else {
            "graph.hyp.reopen"
        }),
        Kind::Quiet,
    )
    .disabled(busy)
    .on_press(move |app: &mut App, _| toggle_hypothesis(app, hid.clone()))
    .build(cx);
    let said = note(cx, h);
    let mut body = vec![
        role::title(t, h.hypothesis.clone()).min_w(0.0),
        role::label(t, h.direction.clone()).color(t.colors.text_muted),
    ];
    if !said.is_empty() {
        body.push(
            role::label(t, said.clone())
                .color(t.colors.text_muted)
                .max_lines(4)
                .tooltip(said),
        );
    }
    body.push(form::field(cx, "graph-hyp-note-field", note_label, reason));
    body.push(row().w_full().child(el().grow(1.0)).child(toggle));
    form::group(cx, "graph-hyp-detail", "", None, body)
}

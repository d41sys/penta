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
pub fn note(h: &HypothesisRecord) -> String {
    if !h.status.eq_ignore_ascii_case("open") {
        format!("Closed: {}", h.close_reason)
    } else if !h.reopen_reason.is_empty() {
        format!("Reopened: {}", h.reopen_reason)
    } else if !h.new_evidence.is_empty() {
        format!("Evidence: {}", h.new_evidence)
    } else {
        String::new()
    }
}

pub fn view(app: &App, cx: &Cx) -> El<App> {
    if let Some(stand_in) = graph_placeholder(app, cx, "hyp") {
        return stand_in;
    }
    let split = ui::master_detail(
        "graph-hyp",
        "Resize the hypotheses and the form",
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
    let count = ui::count_label(g.hypotheses.len(), "hypothesis", "hypotheses");
    let head = ui::rail_head(cx, "graph-hyp-list-strip", &count, []);
    let body = if g.hypotheses.is_empty() {
        ui::empty_state(
            cx,
            "graph-hyp-empty",
            "No hypotheses yet",
            Some(
                "Write what you suspect in the form. Closing one asks for a reason; reopening asks for new evidence.",
            ),
            None,
        )
    } else {
        let rows = g.hypotheses.iter().map(|h| {
            let open = h.status.eq_ignore_ascii_case("open");
            let id = h.id.clone();
            let said = note(h);
            ui::rail_row(format!("graph-hyp-row-{}", h.id), h.hypothesis.clone())
                .detail(if said.is_empty() {
                    h.direction.clone()
                } else {
                    said
                })
                .trail(ui::tag(
                    cx,
                    if open { "Open" } else { "Closed" },
                    if open { Tone::Accent } else { Tone::Neutral },
                ))
                .selected(g.selected_hypothesis.as_deref() == Some(h.id.as_str()))
                .on_press(move |app: &mut App, _| {
                    app.graph.selected_hypothesis = Some(id.clone());
                    app.graph.hyp_transition_note.clear();
                })
        });
        ui::rail_list(cx, "graph-hyp-list", "Hypotheses", rows)
    };
    col().w_full().h_full().child(head).child(body)
}

/// The form part: a new hypothesis, and the chosen one's close or reopen.
fn editor(app: &App, cx: &Cx) -> El<App> {
    let g = &app.graph;
    let statement = ui::field(
        cx,
        "graph-hyp-statement",
        "Hypothesis",
        g.hyp_statement.clone(),
    )
    .placeholder("Invoice download lacks a tenant check")
    .on_change(|app: &mut App, _, v| app.graph.hyp_statement = v)
    .on_submit(|app: &mut App, _| add_hypothesis(app))
    .build(cx)
    .w_full();
    let direction = ui::field(
        cx,
        "graph-hyp-direction",
        "Direction",
        g.hyp_direction.clone(),
    )
    .placeholder("IDOR, authorization")
    .on_change(|app: &mut App, _, v| app.graph.hyp_direction = v)
    .on_submit(|app: &mut App, _| add_hypothesis(app))
    .build(cx)
    .w_full();
    let add = ui::button(cx, "graph-hyp-add", "Add", Kind::Primary)
        .icon(Builtin::Plus)
        .disabled(g.hyp_statement.trim().is_empty() || g.hyp_busy)
        .on_press(|app: &mut App, _| add_hypothesis(app))
        .build(cx);
    let new = form::group(
        cx,
        "graph-hyp-new",
        "New hypothesis",
        None,
        [
            form::field(cx, "graph-hyp-statement-field", "Hypothesis", statement),
            form::field(cx, "graph-hyp-direction-field", "Direction", direction),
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
    let reason = ui::field(
        cx,
        "graph-hyp-note",
        if open { "Close reason" } else { "New evidence" },
        typed.to_string(),
    )
    .placeholder(if open {
        "Why it does not hold, e.g. 403 across tenants"
    } else {
        "What changed, e.g. a new response signal"
    })
    .on_change(|app: &mut App, _, v| app.graph.hyp_transition_note = v)
    .build(cx)
    .w_full();
    let toggle = ui::button(
        cx,
        "graph-hyp-toggle",
        if open {
            "Close hypothesis"
        } else {
            "Reopen hypothesis"
        },
        Kind::Quiet,
    )
    .disabled(busy)
    .on_press(move |app: &mut App, _| toggle_hypothesis(app, hid.clone()))
    .build(cx);
    let said = note(h);
    let mut body = vec![
        role::body_strong(t, h.hypothesis.clone()).min_w(0.0),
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
    body.push(form::field(
        cx,
        "graph-hyp-note-field",
        if open { "Close reason" } else { "New evidence" },
        reason,
    ));
    body.push(row().w_full().child(el().grow(1.0)).child(toggle));
    form::group(cx, "graph-hyp-detail", "Hypothesis", None, body)
}

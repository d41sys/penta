//! The Hypotheses tab: what is suspected, in a table, beside a part that records a new
//! hypothesis and closes or reopens the chosen one (a close needs a reason, a reopen new evidence).

use domain::HypothesisRecord;
use weft::kit::Tone;
use weft::{Align, Builtin, Cx, El, col, el, row};

use super::actions::{add_hypothesis, toggle_hypothesis};
use super::detail::{on_inset, section};
use super::graphs::graph_placeholder;
use crate::App;
use crate::panes::Pane;
use ui::{self, FadeScroll, Kind, Size, Surface, form, grid, space, text as role};

const COLS: [grid::Col<'static>; 4] = [
    grid::Col::text("Status", 96.0),
    grid::Col::fill("Hypothesis", 160.0),
    grid::Col::text("Direction", 156.0).drops(1),
    grid::Col::text("Latest note", 240.0).drops(2),
];

/// The latest word on a hypothesis: why it closed, why it reopened, or its new evidence.
pub fn note(h: &HypothesisRecord) -> String {
    if !h.status.eq_ignore_ascii_case("open") {
        format!("Closed: {}", h.close_reason)
    } else if !h.reopen_reason.is_empty() {
        format!("Reopened: {}", h.reopen_reason)
    } else if !h.new_evidence.is_empty() {
        format!("Evidence: {}", h.new_evidence)
    } else {
        "Under investigation".to_string()
    }
}

pub fn view(app: &App, cx: &Cx, size: Size, width: f32) -> El<App> {
    let (_, h) = crate::shell::pane_body_size(app, cx, Pane::Graph).unwrap_or((width, 600.0));
    let split = ui::split(
        "graph-hyp-split",
        "Resize the hypotheses and the form",
        &app.graph.hyp_split,
        (width, h),
    )
    .master(size);
    let left = split.layout().first.0;
    split
        .build(cx, list(app, cx, left), editor(app, cx), |s: &mut App| {
            &mut s.graph.hyp_split
        })
        .w_full()
        .grow(1.0)
        .h(0.0)
}

/// The hypotheses part.
fn list(app: &App, cx: &Cx, width: f32) -> El<App> {
    let t = cx.theme();
    let g = &app.graph;
    let count = ui::count_label(g.hypotheses.len(), "hypothesis", "hypotheses");
    let bar = ui::part::title_strip(
        t,
        "graph-hyp-list-strip",
        Some("Hypotheses"),
        (!g.hypotheses.is_empty()).then_some(count.as_str()),
        None,
        [],
    );
    let body = if let Some(stand_in) = graph_placeholder(app, cx, "hyp") {
        stand_in
    } else if g.hypotheses.is_empty() {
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
        let ink = grid::Ink::under_strip(t, ui::Surface::Island);
        let table = grid::Table::new(&ink, &COLS).fit(width);
        let rows = g
            .hypotheses
            .iter()
            .map(|h| {
                let open = h.status.eq_ignore_ascii_case("open");
                let id = h.id.clone();
                let chosen = g.selected_hypothesis.as_deref() == Some(h.id.as_str());
                let state = ui::tag(
                    cx,
                    if open { "Open" } else { "Closed" },
                    if open { Tone::Accent } else { Tone::Neutral },
                );
                table
                    .row(
                        chosen,
                        [
                            Some(state),
                            Some(grid::words(&ink, h.hypothesis.clone(), ink.body)),
                            Some(grid::words(&ink, h.direction.clone(), ink.muted)),
                            Some(grid::words(&ink, note(h), ink.muted)),
                        ],
                    )
                    .key(format!("graph-hyp-row-{}", h.id))
                    .cursor(weft::Cursor::Pointer)
                    .on_press(move |app: &mut App| {
                        app.graph.selected_hypothesis = Some(id.clone());
                        app.graph.hyp_transition_note.clear();
                    })
            })
            .collect();
        table.list(cx, "graph-hyp-table", "graph-hyp-list", rows, None)
    };
    ui::part("graph-hyp-list-part")
        .bar(bar)
        .body([body])
        .build(t)
}

/// The form part: a new hypothesis, and the chosen one's close or reopen.
fn editor(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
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
    let new = on_inset(
        cx,
        "graph-hyp-new",
        vec![
            form::field(cx, "graph-hyp-statement-field", "Hypothesis", statement),
            form::field(cx, "graph-hyp-direction-field", "Direction", direction),
            row()
                .w_full()
                .pad_xy(0.0, space::SM)
                .align(Align::Center)
                .child(el().grow(1.0))
                .child(add),
        ],
    );
    let mut sections = vec![new];
    if let Some(h) = g
        .selected_hypothesis
        .as_deref()
        .and_then(|id| g.hypotheses.iter().find(|h| h.id == id))
    {
        sections.push(chosen(cx, h, &g.hyp_transition_note, g.hyp_busy));
    }
    ui::part("graph-hyp-editor")
        .title("New hypothesis")
        .body([col()
            .w_full()
            .grow(1.0)
            .h(0.0)
            .fade_scroll_y(cx, "graph-hyp-editor-scroll", Surface::Island)
            .children(sections)])
        .build(t)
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
        if open { "Close" } else { "Reopen" },
        Kind::Quiet,
    )
    .disabled(busy)
    .on_press(move |app: &mut App, _| toggle_hypothesis(app, hid.clone()))
    .build(cx);
    section(
        cx,
        "graph-hyp-detail",
        "Chosen hypothesis",
        None,
        on_inset(
            cx,
            "graph-hyp-detail-rows",
            vec![
                col()
                    .w_full()
                    .pad_xy(0.0, space::SM)
                    .gap(space::XS)
                    .child(
                        role::body_strong(t, h.hypothesis.clone())
                            .tooltip(h.hypothesis.clone())
                            .max_lines(4)
                            .min_w(0.0),
                    )
                    .child(
                        role::label(t, note(h))
                            .color(t.colors.text_muted)
                            .max_lines(3),
                    ),
                form::field(
                    cx,
                    "graph-hyp-note-field",
                    if open { "Close reason" } else { "New evidence" },
                    reason,
                ),
                row()
                    .w_full()
                    .pad_xy(0.0, space::SM)
                    .align(Align::Center)
                    .child(el().grow(1.0))
                    .child(toggle),
            ],
        ),
    )
}

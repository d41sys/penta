//! The Regression bench's parts: suites, run history, the chosen run's cases and the chosen
//! case's expected and actual, under a run bar.

use weft::kit::{Banner, MenuOption, Tone};
use weft::{Align, Builtin, Cursor, Cx, El, col, row, wrap_row};

use super::{
    BudgetDraft, Run, RunKind, SUITE_ID, SUITE_NAME, Summary, case_notes, choose_case, choose_run,
    expected_actual, missed_measures, open_budgets, save_budgets, start, stop,
};
use crate::App;
use crate::panes::Pane;
use crate::panes::comparer::line_rows;
use ui::tool::tone_ink;
use ui::{self, FadeScroll, Item, Kind, Size, Tokens, form, grid, space};

const SUITES: [grid::Col<'static>; 3] = [
    grid::Col::fill("Suite", 120.0),
    grid::Col::num("Cases", 56.0),
    grid::Col::text("Last result", 120.0).drops(1),
];

const HISTORY: [grid::Col<'static>; 5] = [
    grid::Col::text("Time", 156.0),
    grid::Col::fill("Ran", 72.0).drops(1),
    grid::Col::num("Passed", 60.0),
    grid::Col::num("Failed", 60.0),
    grid::Col::num("Duration", 72.0).drops(2),
];

/// Under this width the case's expected and actual stack: side by side each gets too little.
const SIDE_BY_SIDE_MIN_W: f32 = 480.0;

const CASES: [grid::Col<'static>; 3] = [
    grid::Col::fill("Case", 160.0),
    grid::Col::text("Result", 72.0),
    grid::Col::num("Time", 72.0).drops(1),
];

fn result_words(run: &Run) -> (String, Tone) {
    let tone = if run.failed() > 0 {
        Tone::Danger
    } else {
        Tone::Success
    };
    (
        format!("{} of {} passed", run.passed(), run.cases.len()),
        tone,
    )
}

pub(in crate::panes::workflows) fn view(app: &App, cx: &Cx, size: Size, pane_w: f32) -> El<App> {
    let st = &app.workflows.regression;

    let outer = ui::split(
        "workflows-bench-split",
        "Drag to resize",
        &app.workflows.splits.get("workflows-bench-split"),
        app.body_span(cx, Pane::Workflows),
    )
    .master(size);
    let layout = outer.layout();
    let left = ui::split(
        "workflows-bench-left-split",
        "Drag to resize",
        &app.workflows.splits.get("workflows-bench-left-split"),
        layout.first,
    )
    .over(0.35)
    .build(
        cx,
        suites_part(app, cx, layout.first.0),
        history_part(app, cx, layout.first.0),
        |s| s.workflows.splits.at("workflows-bench-left-split"),
    )
    .grow(1.0)
    .h(0.0);
    let right = ui::split(
        "workflows-bench-right-split",
        "Drag to resize",
        &app.workflows.splits.get("workflows-bench-right-split"),
        layout.second,
    )
    .over(0.5)
    .build(
        cx,
        cases_part(app, cx, layout.second.0),
        case_part(app, cx, layout.second.0),
        |s| s.workflows.splits.at("workflows-bench-right-split"),
    )
    .grow(1.0)
    .h(0.0);
    let body = outer
        .build(cx, left, right, |s| {
            s.workflows.splits.at("workflows-bench-split")
        })
        .grow(1.0)
        .h(0.0);

    col()
        .key("workflows-bench-root")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(run_bar(app, cx, pane_w))
        .child(body)
        .children(
            st.dialog
                .as_ref()
                .map(|d| budgets_dialog(cx, d))
                .unwrap_or_default(),
        )
}

/// Run, Run failed again and Stop, then the suite's state in words; Budgets at the end.
fn run_bar(app: &App, cx: &Cx, pane_w: f32) -> El<App> {
    let st = &app.workflows.regression;
    let t = cx.theme();
    let tk = Tokens::of(t);
    let busy = st.running.is_some();
    let loading = st.loading;
    let button = |key: &str, label: &str, kind: Kind, icon: Builtin| {
        ui::button(cx, key, label, kind).icon(icon)
    };
    let width = |label: &str| ui::control_w(t, label, true);

    let run = button("workflows-bench-run", "Run", Kind::Primary, Builtin::Play)
        .disabled(busy || loading)
        .on_press(|s: &mut App, _| start(s, RunKind::All))
        .build(cx);
    let rerun = button(
        "workflows-bench-rerun",
        "Run failed again",
        Kind::Quiet,
        Builtin::RotateCcw,
    )
    .disabled(!st.can_rerun_failed())
    .on_press(|s: &mut App, _| start(s, RunKind::Failed))
    .build(cx);
    let stop_btn = button("workflows-bench-stop", "Stop", Kind::Quiet, Builtin::Stop)
        .disabled(!busy)
        .on_press(|s: &mut App, _| stop(s))
        .build(cx);
    let budgets = button(
        "workflows-bench-budgets",
        "Budgets",
        Kind::Ghost,
        Builtin::Sliders,
    )
    .disabled(loading)
    .on_press(|s: &mut App, _| open_budgets(s))
    .build(cx);

    let status = match (&st.running, st.runs.last()) {
        _ if loading => "Loading earlier runs…".to_string(),
        (Some(r), _) => format!("Running {}…", ui::count_label(r.total, "case", "cases")),
        (None, Some(last)) => {
            let (words, _) = result_words(last);
            format!("Last run {words}")
        }
        (None, None) => "No run yet".to_string(),
    };
    let status_w = ui::text_w(tk.text.label.size, &status);

    ui::toolbar("workflows-bench-toolbar", pane_w)
        .start(Item::new(run, width("Run")))
        .start(
            Item::new(rerun, width("Run failed again")).fold(
                2,
                MenuOption::new("Run failed again")
                    .disabled(!st.can_rerun_failed())
                    .on_press(|s: &mut App, _| start(s, RunKind::Failed)),
            ),
        )
        .start(
            Item::new(stop_btn, width("Stop")).fold(
                1,
                MenuOption::new("Stop")
                    .disabled(!busy)
                    .on_press(|s: &mut App, _| stop(s)),
            ),
        )
        .end(
            Item::new(budgets, width("Budgets")).fold(
                3,
                MenuOption::new("Budgets")
                    .disabled(loading)
                    .on_press(|s: &mut App, _| open_budgets(s)),
            ),
        )
        .end(Item::new(ui::text::label(t, status.clone()), status_w).fold_info(4, status))
        .build(app, cx)
}

fn suites_part(app: &App, cx: &Cx, width: f32) -> El<App> {
    let t = cx.theme();
    let ink = grid::Ink::under_strip(t, ui::Surface::Island);
    let st = &app.workflows.regression;
    let table = grid::Table::new(&ink, &SUITES).fit(width);
    let (last, tone) = match st.runs.last() {
        Some(run) => result_words(run),
        None => ("Not run".to_string(), Tone::Neutral),
    };
    let row = table
        .row(
            true,
            [
                Some(grid::words(&ink, SUITE_NAME, ink.strong)),
                Some(grid::figure(
                    &ink,
                    workflow::REGRESSION_CHECK_IDS.len().to_string(),
                )),
                Some(grid::words(&ink, last, tone_ink(t, tone))),
            ],
        )
        .key(format!("workflows-bench-suite-{SUITE_ID}"))
        .label(SUITE_NAME);
    ui::part("workflows-bench-suites")
        .bar(table.strip(t, "workflows-bench-suites-strip"))
        .body([table.body(
            cx,
            "workflows-bench-suites-table",
            "workflows-bench-suites-scroll",
            vec![row],
            None,
        )])
        .build(t)
}

fn history_part(app: &App, cx: &Cx, width: f32) -> El<App> {
    let t = cx.theme();
    let ink = grid::Ink::under_strip(t, ui::Surface::Island);
    let st = &app.workflows.regression;
    let table = grid::Table::new(&ink, &HISTORY).fit(width);
    let part =
        ui::part("workflows-bench-history").bar(table.strip(t, "workflows-bench-history-strip"));
    if st.loading {
        return part
            .body([ui::loading_state(
                cx,
                "workflows-bench-history-loading",
                "Loading earlier runs…",
            )])
            .build(t);
    }
    if st.runs.is_empty() {
        return part
            .body([ui::empty_state(
                cx,
                "workflows-bench-history-empty",
                "No runs yet",
                Some("Run the suite to record its first result here."),
                None,
            )])
            .build(t);
    }
    let rows = st
        .runs
        .iter()
        .rev()
        .map(|run| {
            let id = run.id;
            let failed_tone = if run.failed() > 0 {
                tone_ink(t, Tone::Danger)
            } else {
                ink.body
            };
            table
                .row(
                    st.chosen_run == Some(id),
                    [
                        Some(grid::data(&ink, ui::utc_stamp(run.finished_ms), ink.body)),
                        Some(grid::words(&ink, run.kind.label(), ink.body)),
                        Some(grid::figure(&ink, run.passed().to_string())),
                        Some(
                            grid::data(&ink, run.failed().to_string(), failed_tone)
                                .text_align(weft::TextAlign::End),
                        ),
                        Some(grid::figure(&ink, format!("{} ms", run.duration_ms))),
                    ],
                )
                .key(format!("workflows-bench-run-{id}"))
                .label(format!("Run at {}", ui::utc_stamp(run.finished_ms)))
                .cursor(Cursor::Pointer)
                .on_press(move |s: &mut App| choose_run(s, id))
        })
        .collect();
    part.body([table.body(
        cx,
        "workflows-bench-history-table",
        "workflows-bench-history-scroll",
        rows,
        None,
    )])
    .build(t)
}

fn cases_part(app: &App, cx: &Cx, width: f32) -> El<App> {
    let t = cx.theme();
    let ink = grid::Ink::of(t);
    let st = &app.workflows.regression;
    let part = ui::part("workflows-bench-cases");

    if st.loading {
        return part
            .title("Cases")
            .body([ui::loading_state(
                cx,
                "workflows-bench-loading",
                "Loading earlier runs…",
            )])
            .build(t);
    }
    if let Some(r) = &st.running {
        return part
            .title("Cases")
            .body([ui::loading_state(
                cx,
                "workflows-bench-running",
                &format!("Running {}…", ui::count_label(r.total, "case", "cases")),
            )])
            .build(t);
    }
    if let Some(err) = &st.error {
        return part
            .title("Cases")
            .body([ui::error_state(
                cx,
                "workflows-bench-error",
                err,
                |s: &mut App, _| start(s, RunKind::All),
            )])
            .build(t);
    }
    let Some(run) = st.chosen() else {
        return part
            .title("Cases")
            .body([ui::empty_state(
                cx,
                "workflows-bench-cases-empty",
                "No run chosen",
                Some("Run the suite, or choose a run from the history, to see its cases."),
                Some(
                    ui::button(cx, "workflows-bench-start", "Run", Kind::Quiet)
                        .icon(Builtin::Play)
                        .on_press(|s: &mut App, _| start(s, RunKind::All))
                        .build(cx),
                ),
            )])
            .build(t);
    };

    let table = grid::Table::new(&ink, &CASES).fit(width);
    let rows = run
        .cases
        .iter()
        .map(|case| {
            let id = case.id.clone();
            let (tag, tone) = if case.passed {
                ("Pass", Tone::Success)
            } else {
                ("Fail", Tone::Danger)
            };
            table
                .row(
                    st.chosen_case.as_deref() == Some(case.id.as_str()),
                    [
                        Some(grid::words(&ink, case.name.as_str(), ink.strong)),
                        Some(ui::tag(cx, tag, tone)),
                        Some(grid::figure(&ink, format!("{} ms", case.duration_ms))),
                    ],
                )
                .key(format!("workflows-bench-case-{}", case.id))
                .label(case.name.clone())
                .cursor(Cursor::Pointer)
                .on_press(move |s: &mut App| choose_case(s, &id))
        })
        .collect();
    let count = format!("{} of {} passed", run.passed(), run.cases.len());
    let status = run
        .stopped
        .then(|| ("Stopped early".to_string(), Tone::Warning));
    part.bar(ui::part::title_strip(
        t,
        "workflows-bench-cases-strip",
        Some("Cases"),
        Some(&count),
        status,
        Vec::<El<App>>::new(),
    ))
    .body([
        summary_row(cx, run),
        table.list(
            cx,
            "workflows-bench-cases-table",
            "workflows-bench-cases-scroll",
            rows,
            None,
        ),
    ])
    .build(t)
}

/// The run's figures as the suite reports them, a label and its value each.
fn summary_row(cx: &Cx, run: &Run) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let sum = Summary::of(run);
    let yes_no = |b: bool| if b { "Yes" } else { "No" };
    let mut figures = vec![
        (
            "det",
            "Deterministic",
            yes_no(sum.deterministic).to_string(),
            sum.deterministic,
        ),
        (
            "budget",
            "Within budgets",
            yes_no(sum.within_budget).to_string(),
            sum.within_budget,
        ),
    ];
    if let Some(f1) = sum.macro_f1 {
        figures.push(("f1", "Macro F1", format!("{f1:.3}"), true));
    }
    figures.push((
        "time",
        "Total time",
        format!("{} ms", sum.duration_ms),
        true,
    ));
    let mut line = wrap_row()
        .key("workflows-bench-summary")
        .w_full()
        .shrink(0.0)
        .pad_xy(tk.inset, tk.gap)
        .gap(tk.inset);
    for (key, label, value, good) in figures {
        let ink = if good {
            t.colors.text_body
        } else {
            t.colors.danger
        };
        line = line.child(
            row()
                .gap(space::XS)
                .align(Align::Center)
                .shrink(0.0)
                .child(ui::text::label(t, label).color(t.colors.text_muted))
                .child(
                    ui::text::figure(t, value)
                        .key(format!("workflows-bench-sum-{key}"))
                        .color(ink),
                ),
        );
    }
    line
}

/// The chosen case: what it said, then what it expected beside what it got.
fn case_part(app: &App, cx: &Cx, width: f32) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.workflows.regression;
    let part = ui::part("workflows-bench-detail").title("Case");
    let (Some((run, case)), Some(diff)) = (st.chosen_check(), st.diff.as_ref()) else {
        return part
            .body([ui::empty_state(
                cx,
                "workflows-bench-detail-empty",
                "No case chosen",
                Some("Choose a case to see what it expected beside what it got."),
                None,
            )])
            .build(t);
    };

    let (tag, tone) = if case.passed {
        ("Pass", Tone::Success)
    } else {
        ("Fail", Tone::Danger)
    };
    let mut head = col()
        .key("workflows-bench-detail-head")
        .w_full()
        .shrink(0.0)
        .pad_xy(tk.inset, tk.gap)
        .gap(space::XS)
        .child(
            row()
                .w_full()
                .gap(tk.gap)
                .align(Align::Center)
                .child(
                    ui::text::body_strong(t, case.name.as_str())
                        .min_w(0.0)
                        .grow(1.0)
                        .tooltip(case.id.clone()),
                )
                .child(ui::tag(cx, tag, tone)),
        )
        .child(
            ui::text::body(t, case.detail.as_str())
                .color(t.colors.text_muted)
                .w_full()
                .max_lines(4),
        );
    let notes = case_notes(case);
    if !notes.is_empty() {
        head = head.child(
            ui::text::label(t, notes.join(", "))
                .key("workflows-bench-notes")
                .color(t.colors.danger)
                .w_full(),
        );
    }
    let (expected, actual) = expected_actual(case, &run.budget);
    let missed = missed_measures(&expected, &actual);
    let words = if missed.is_empty() {
        "It held to everything it expected.".to_string()
    } else {
        format!("It missed: {}.", missed.join(", "))
    };
    let ink = if missed.is_empty() {
        t.colors.text_muted
    } else {
        t.colors.danger
    };
    head = head.child(
        ui::text::label(t, words)
            .key("workflows-bench-differs")
            .color(ink),
    );
    if let Some(m) = &case.metrics {
        let line = format!(
            "TP {} FP {} TN {} FN {}   P {:.2} R {:.2} F1 {:.3}",
            m.true_positives,
            m.false_positives,
            m.true_negatives,
            m.false_negatives,
            m.precision,
            m.recall,
            m.f1_score
        );
        head = head.child(ui::text::data_muted(t, line.as_str()).tooltip(line));
    }

    if width < SIDE_BY_SIDE_MIN_W {
        let block = |key: &str, label: &str, text: &str| {
            col()
                .w_full()
                .gap(space::XS)
                .child(ui::text::label(t, label).color(t.colors.text_muted))
                .child(
                    ui::code_view(key, text, ui::text_version(text))
                        .max_height(160.0)
                        .build(cx),
                )
        };
        let stacked = col()
            .w_full()
            .shrink(0.0)
            .pad_xy(tk.inset, tk.gap)
            .gap(tk.block)
            .child(block("workflows-bench-expected", "Expected", &expected))
            .child(block("workflows-bench-actual", "Actual", &actual));
        return part
            .well(
                col()
                    .w_full()
                    .grow(1.0)
                    .h(0.0)
                    .fade_scroll_y(cx, "workflows-bench-detail-scroll", ui::Surface::Well)
                    .child(head)
                    .child(stacked),
            )
            .build(t);
    }

    let side = |label: &str| {
        row().w(0.0).grow(1.0).min_w(0.0).pad_start(tk.inset).child(
            ui::text::label(t, label)
                .color(t.colors.text_muted)
                .max_lines(1),
        )
    };
    let sides = row()
        .key("workflows-bench-sides")
        .w_full()
        .shrink(0.0)
        .h(grid::Ink::of(t).row_h)
        .align(Align::Center)
        .child(side("Expected"))
        .child(ui::vdivider(t))
        .child(side("Actual"));

    part.well(
        col()
            .w_full()
            .grow(1.0)
            .h(0.0)
            .child(head)
            .child(sides)
            .child(line_rows(&diff.rows, &diff.marks, cx, "workflows-bench")),
    )
    .build(t)
}

/// Budgets: the three caps a case is held to, in the dialog's fields.
fn budgets_dialog(cx: &Cx, draft: &BudgetDraft) -> Vec<El<App>> {
    let field = |key: &str, label: &str, value: &str, set: fn(&mut BudgetDraft, String)| {
        let id = format!("{key}-field");
        form::field(
            cx,
            &id,
            label,
            ui::field(cx, key, label, value)
                .on_change(move |s: &mut App, _, v| {
                    if let Some(d) = s.workflows.regression.dialog.as_mut() {
                        set(d, v);
                    }
                })
                .build(cx),
        )
    };
    let parsed = draft.parse();
    let mut dialog = ui::dialog("workflows-bench-budgets-dialog", "Run budgets")
        .field(field(
            "workflows-bench-budget-latency",
            "Latency cap (ms)",
            &draft.latency,
            |d, v| d.latency = v,
        ))
        .field(field(
            "workflows-bench-budget-context",
            "Context cap (bytes)",
            &draft.context,
            |d, v| d.context = v,
        ))
        .field(field(
            "workflows-bench-budget-f1",
            "Minimum F1",
            &draft.f1,
            |d, v| d.f1 = v,
        ))
        .focus("workflows-bench-budget-latency:input")
        .on_dismiss(|s: &mut App, _| s.workflows.regression.dialog = None);
    if let Err(e) = &parsed {
        dialog = dialog.field(
            Banner::callout("workflows-bench-budgets-error", Tone::Danger, e.clone())
                .title("Cannot save")
                .build(cx),
        );
    }
    dialog
        .primary("Save", |s: &mut App, _| save_budgets(s))
        .primary_enabled(parsed.is_ok())
        .build(cx)
}

//! The Regression bench: the runs as a rail, the chosen run's cases over the chosen case's
//! expected and actual beside it.

use weft::kit::Tone;
use weft::{Align, Builtin, Cursor, Cx, El, Strings, col, row, wrap_row};

use super::{
    Against, BudgetDraft, Run, RunKind, SUITE_NAME, Summary, case_notes, choose_case, choose_run,
    expected_actual, missed_measures, open_budgets, save_baseline, save_budgets, start, stop,
    worse_words,
};
use crate::App;
use crate::panes::Pane;
use ui::{self, FadeScroll, Kind, Tokens, form, grid, space};
use workflow::BenchmarkCheckResult;

/// Under this width the case's expected and actual stack: side by side each gets too little.
const SIDE_BY_SIDE_MIN_W: f32 = 480.0;

fn case_cols(words: &Strings) -> [grid::Col<'_>; 3] {
    [
        grid::Col::fill(words.get("workflows.bench.case"), 160.0),
        grid::Col::text(words.get("workflows.bench.result"), 72.0),
        grid::Col::num(words.get("ui.time"), 72.0).drops(1),
    ]
}

fn result_words(run: &Run) -> String {
    crate::i18n::format(
        "workflows.bench.passed_of",
        &[("passed", &run.passed()), ("all", &run.cases.len())],
    )
}

fn case_count(n: usize) -> String {
    crate::i18n::plural("workflows.count.cases", n as f64, &[("count", &n)])
}

/// Whether there is nothing but the way to make a first run.
fn untouched(st: &super::State) -> bool {
    st.runs.is_empty() && !st.loading && st.running.is_none() && st.error.is_none()
}

/// The header: how the last run went, Re-run failed, Stop, Budgets, then Run. Before the
/// first run only Budgets: the empty page holds Run.
pub(in crate::panes::workflows) fn header_tools(
    app: &App,
    tools: ui::HeaderTools<App>,
) -> ui::HeaderTools<App> {
    let st = &app.workflows.regression;
    let busy = st.running.is_some();
    let loading = st.loading;
    let budgets = |tools: ui::HeaderTools<App>| {
        tools.tool(
            "workflows-bench-budgets",
            &app.text("workflows.bench.budgets"),
            Builtin::Sliders,
            loading,
            |s: &mut App, _| open_budgets(s),
        )
    };
    if untouched(st) {
        return budgets(tools);
    }
    let status = match (&st.running, st.runs.last()) {
        _ if loading => app.text("workflows.bench.loading"),
        (Some(r), _) => app.format(
            "workflows.bench.running",
            &[("cases", &case_count(r.total))],
        ),
        (None, Some(last)) => app.format(
            "workflows.bench.last_run",
            &[("result", &result_words(last))],
        ),
        (None, None) => app.text("workflows.bench.no_run"),
    };
    let tools = tools
        .count(status)
        .tool(
            "workflows-bench-rerun",
            &app.text("workflows.bench.rerun"),
            Builtin::RotateCcw,
            !st.can_rerun_failed(),
            |s: &mut App, _| start(s, RunKind::Failed),
        )
        .tool(
            "workflows-bench-stop",
            &app.text("ui.stop"),
            Builtin::Stop,
            !busy,
            |s: &mut App, _| stop(s),
        );
    budgets(tools).primary(
        "workflows-bench-run",
        &app.text("ui.run"),
        Some(Builtin::Play),
        busy || loading,
        |s: &mut App, _| start(s, RunKind::All),
    )
}

pub(in crate::panes::workflows) fn view(app: &App, cx: &Cx) -> El<App> {
    let st = &app.workflows.regression;
    let body = if st.loading {
        ui::loading_state(
            cx,
            "workflows-bench-loading",
            cx.text("workflows.bench.loading"),
        )
    } else if untouched(st) {
        ui::empty_state(
            cx,
            "workflows-bench-history-empty",
            cx.text("workflows.bench.no_runs"),
            Some(cx.text("workflows.bench.no_runs_body")),
            Some(
                ui::button(
                    cx,
                    "workflows-bench-start",
                    cx.text("ui.run"),
                    Kind::Primary,
                )
                .icon(Builtin::Play)
                .on_press(|s: &mut App, _| start(s, RunKind::All))
                .build(cx),
            ),
        )
    } else {
        let split = ui::master_detail(
            "workflows-bench-split",
            cx.text("workflows.bench.resize"),
            &app.workflows.splits.get("workflows-bench-split"),
            app.body_box(cx, Pane::Workflows),
        );
        let detail = run_detail(app, cx, split.layout().second);
        split
            .build(cx, history(app, cx), detail, |s: &mut App| {
                s.workflows.splits.at("workflows-bench-split")
            })
            .grow(1.0)
            .h(0.0)
    };
    col()
        .key("workflows-bench-root")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(body)
        .children(
            st.dialog
                .as_ref()
                .map(|d| budgets_dialog(cx, d))
                .unwrap_or_default(),
        )
}

/// The runs, newest first.
fn history(app: &App, cx: &Cx) -> El<App> {
    let st = &app.workflows.regression;
    let rows: Vec<ui::RailRow<App>> = st
        .runs
        .iter()
        .rev()
        .map(|run| {
            let id = run.id;
            let at = ui::utc_stamp(run.finished_ms);
            let row = ui::rail_row(format!("workflows-bench-run-{id}"), at)
                .detail(format!(
                    "{}, {}, {} ms",
                    cx.text(run.kind.key()),
                    result_words(run),
                    run.duration_ms
                ))
                .selected(st.chosen_run == Some(id))
                .on_press(move |s: &mut App, _| choose_run(s, id));
            if run.failed() > 0 {
                let t = cx.theme();
                row.trail(
                    ui::text::label(t, cx.text("workflows.bench.failed")).color(t.colors.danger),
                )
            } else {
                row
            }
        })
        .collect();
    let title = format!(
        "{SUITE_NAME}, {}",
        case_count(workflow::REGRESSION_CHECK_IDS.len())
    );
    col()
        .key("workflows-bench-history")
        .w_full()
        .h_full()
        .child(ui::rail_head(
            cx,
            "workflows-bench-history-head",
            &title,
            [],
        ))
        .child(ui::rail_list(
            cx,
            "workflows-bench-history-table",
            cx.text("workflows.bench.runs"),
            rows,
        ))
}

/// The chosen run: its cases over the chosen case.
fn run_detail(app: &App, cx: &Cx, size: (f32, f32)) -> El<App> {
    let st = &app.workflows.regression;
    if let Some(r) = &st.running {
        return ui::loading_state(
            cx,
            "workflows-bench-running",
            &cx.format(
                "workflows.bench.running",
                &[("cases", &case_count(r.total))],
            ),
        );
    }
    if let Some(err) = &st.error {
        return ui::error_state(cx, "workflows-bench-error", err, |s: &mut App, _| {
            start(s, RunKind::All)
        });
    }
    let Some(run) = st.chosen() else {
        return ui::empty_state(
            cx,
            "workflows-bench-cases-empty",
            cx.text("workflows.bench.no_run_chosen"),
            Some(cx.text("workflows.bench.no_run_chosen_body")),
            None,
        );
    };
    ui::split(
        "workflows-bench-right-split",
        cx.text("workflows.drag_resize"),
        &app.workflows.splits.get("workflows-bench-right-split"),
        size,
    )
    .over(0.5)
    .build(
        cx,
        cases_part(app, cx, run, size.0),
        case_part(app, cx, size.0),
        |s| s.workflows.splits.at("workflows-bench-right-split"),
    )
    .grow(1.0)
    .h(0.0)
}

/// How the case went: passed, worse than the baseline though it passed, or failed.
fn result_tag(cx: &Cx, st: &super::State, case: &BenchmarkCheckResult) -> El<App> {
    let (words, tone) = if !case.passed {
        ("workflows.bench.fail", Tone::Danger)
    } else if st.regressions.iter().any(|r| r.check_id == case.id) {
        ("workflows.bench.worse", Tone::Danger)
    } else {
        ("workflows.bench.pass", Tone::Success)
    };
    ui::tag(cx, cx.text(words), tone)
}

fn cases_part(app: &App, cx: &Cx, run: &Run, width: f32) -> El<App> {
    let t = cx.theme();
    let ink = grid::Ink::of(t);
    let st = &app.workflows.regression;
    let part = ui::part("workflows-bench-cases");

    let cols = case_cols(cx.strings());
    let table = grid::Table::new(&ink, &cols).fit(width);
    let rows = run
        .cases
        .iter()
        .map(|case| {
            let id = case.id.clone();
            table
                .row(
                    st.chosen_case.as_deref() == Some(case.id.as_str()),
                    [
                        Some(grid::words(&ink, case.name.as_str(), ink.strong)),
                        Some(result_tag(cx, st, case)),
                        Some(grid::figure(&ink, format!("{} ms", case.duration_ms))),
                    ],
                )
                .key(format!("workflows-bench-case-{}", case.id))
                .label(case.name.clone())
                .cursor(Cursor::Pointer)
                .on_press(move |s: &mut App| choose_case(s, &id))
        })
        .collect();
    let count = result_words(run);
    let status = run.stopped.then(|| {
        (
            cx.text("workflows.bench.stopped_early").to_string(),
            Tone::Warning,
        )
    });
    part.bar(ui::part::title_strip(
        t,
        "workflows-bench-cases-strip",
        Some(cx.text("workflows.bench.cases")),
        Some(&count),
        status,
        [ui::button(
            cx,
            "workflows-bench-save-baseline",
            cx.text("workflows.bench.save_baseline"),
            Kind::Quiet,
        )
        .disabled(!st.can_be_baseline())
        .on_press(|s: &mut App, _| save_baseline(s))
        .build(cx)
        .tooltip(cx.text(if st.is_baseline(run) {
            "workflows.bench.is_baseline"
        } else {
            "workflows.bench.baseline_help"
        }))],
    ))
    .body([
        summary_row(cx, st, run),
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
fn summary_row(cx: &Cx, st: &super::State, run: &Run) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let sum = Summary::of(run);
    let yes_no = |b: bool| {
        cx.text(if b {
            "workflows.bench.yes"
        } else {
            "workflows.bench.no"
        })
    };
    let ink = |good: bool| {
        if good {
            t.colors.text_body
        } else {
            t.colors.danger
        }
    };
    let mut figures = vec![
        (
            "det",
            cx.text("workflows.mode.deterministic"),
            yes_no(sum.deterministic).to_string(),
            ink(sum.deterministic),
        ),
        (
            "budget",
            cx.text("workflows.bench.within"),
            yes_no(sum.within_budget).to_string(),
            ink(sum.within_budget),
        ),
    ];
    if let Some(f1) = sum.macro_f1 {
        figures.push(("f1", "Macro F1", format!("{f1:.3}"), ink(true)));
    }
    figures.push((
        "time",
        cx.text("workflows.bench.total_time"),
        format!("{} ms", sum.duration_ms),
        ink(true),
    ));
    let baseline_at;
    if let (Some(baseline), Some(against)) = (&st.baseline, st.against(run)) {
        baseline_at = cx.format(
            "workflows.bench.against_baseline",
            &[("at", &ui::utc_stamp(baseline.run_ms))],
        );
        let said = match against {
            Against::Itself => cx.text("workflows.bench.this_run").to_string(),
            Against::OtherSuite => cx.text("workflows.bench.other_suite").to_string(),
            Against::NotWorse => cx.text("workflows.bench.not_worse").to_string(),
            Against::OtherLimits => cx
                .text("workflows.bench.not_worse_other_budget")
                .to_string(),
            Against::PartNotWorse(ran) => cx.plural(
                "workflows.bench.not_worse_part",
                ran as f64,
                &[("count", &ran)],
            ),
            Against::Worse(worse) => cx.plural(
                "workflows.bench.worse_count",
                worse as f64,
                &[("count", &worse)],
            ),
        };
        let ink = match against {
            Against::OtherSuite | Against::Worse(_) => t.colors.danger,
            Against::PartNotWorse(_) => t.colors.text_muted,
            Against::OtherLimits if run.failed() > 0 => t.colors.text_muted,
            Against::OtherLimits | Against::Itself | Against::NotWorse => t.colors.text_body,
        };
        figures.push(("baseline", &baseline_at, said, ink));
    }
    let mut line = wrap_row()
        .key("workflows-bench-summary")
        .w_full()
        .shrink(0.0)
        .pad_xy(tk.inset, tk.gap)
        .gap(tk.inset)
        .line_gap(tk.gap);
    for (key, label, value, ink) in figures {
        let value = if matches!(key, "f1" | "time") {
            ui::text::figure(t, value)
        } else {
            ui::text::label(t, value)
        };
        // In a narrow part the sentence about the baseline goes under its name.
        let figure = if key == "baseline" {
            wrap_row()
        } else {
            row().shrink(0.0)
        };
        line = line.child(
            figure
                .gap(space::XS)
                .align(Align::Center)
                .child(ui::text::label(t, label).color(t.colors.text_muted))
                .child(value.key(format!("workflows-bench-sum-{key}")).color(ink)),
        );
    }
    line
}

/// The chosen case: what it said, then what it expected beside what it got.
fn case_part(app: &App, cx: &Cx, width: f32) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.workflows.regression;
    let part = ui::part("workflows-bench-detail").title(cx.text("workflows.bench.case"));
    let Some((run, case)) = st.chosen_check() else {
        return part
            .body([ui::empty_state(
                cx,
                "workflows-bench-detail-empty",
                cx.text("workflows.bench.no_case"),
                Some(cx.text("workflows.bench.no_case_body")),
                None,
            )])
            .build(t);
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
                .child(result_tag(cx, st, case)),
        );
    // With metrics the detail is the suite's own key=value line, which the figures below say.
    if case.metrics.is_none() {
        head = head.child(
            ui::text::body(t, case.detail.as_str())
                .color(t.colors.text_muted)
                .w_full()
                .max_lines(4),
        );
    }
    let notes = case_notes(case);
    if !notes.is_empty() {
        head = head.child(
            ui::text::body(t, notes.join(", "))
                .key("workflows-bench-notes")
                .color(if case.passed {
                    t.colors.text_muted
                } else {
                    t.colors.danger
                })
                .w_full(),
        );
    }
    let worse: Vec<String> = st
        .regressions
        .iter()
        .filter(|r| r.check_id == case.id)
        .map(|r| worse_words(&r.what))
        .collect();
    if !worse.is_empty() {
        head = head.child(
            ui::text::body(
                t,
                cx.format("workflows.bench.worse_list", &[("list", &worse.join(", "))]),
            )
            .key("workflows-bench-worse")
            .color(t.colors.danger)
            .w_full(),
        );
    }
    let (expected, actual) = expected_actual(case, &run.budget);
    let missed = missed_measures(&expected, &actual);
    let words = if missed.is_empty() {
        cx.text("workflows.bench.held").to_string()
    } else {
        // The measure's name as `expected_actual` wrote its line, from the same key.
        let context = cx.text("workflows.line.context_name");
        let named: Vec<&str> = missed
            .iter()
            .map(|m| {
                if m == context {
                    cx.text("workflows.bench.context_size")
                } else {
                    m
                }
            })
            .collect();
        cx.format(
            "workflows.bench.failed_list",
            &[("list", &named.join(", "))],
        )
    };
    let ink = if missed.is_empty() {
        t.colors.text_muted
    } else {
        t.colors.danger
    };
    head = head.child(
        ui::text::body(t, words)
            .key("workflows-bench-differs")
            .color(ink)
            .w_full(),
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

    // Expected reads plainly; only what the run got wrong is marked.
    let block = |key: &str, label: &str, text: &str, against: Option<&str>| {
        let mut lines = col()
            .key(key)
            .w_full()
            .gap(space::XXS)
            .child(ui::text::label(t, label).color(t.colors.text_muted));
        for (i, line) in text.lines().enumerate() {
            let wrong = against.is_some_and(|a| a.lines().nth(i) != Some(line));
            let mut words = ui::text::data(t, line).w_full();
            if against.is_some() {
                words = words.key(format!("workflows-bench-row-{i}"));
            }
            if wrong {
                words = words.color(t.colors.danger);
            }
            lines = lines.child(words);
        }
        lines
    };
    let want = block(
        "workflows-bench-expected",
        cx.text("workflows.bench.expected"),
        &expected,
        None,
    );
    let got = block(
        "workflows-bench-actual",
        cx.text("workflows.bench.actual"),
        &actual,
        Some(expected.as_str()),
    );
    let sides = if width < SIDE_BY_SIDE_MIN_W {
        col().gap(tk.block).child(want).child(got)
    } else {
        row()
            .gap(tk.inset)
            .align(Align::Start)
            .child(want.w(0.0).grow(1.0))
            .child(got.w(0.0).grow(1.0))
    };
    part.well(
        col()
            .w_full()
            .grow(1.0)
            .h(0.0)
            .fade_scroll_y(cx, "workflows-bench-detail-scroll", ui::Surface::Well)
            .child(head)
            .child(
                sides
                    .key("workflows-bench-sides")
                    .w_full()
                    .shrink(0.0)
                    .pad_xy(tk.inset, tk.gap),
            ),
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
    let mut dialog = ui::dialog(
        "workflows-bench-budgets-dialog",
        cx.text("workflows.bench.run_budgets"),
    )
    .field(field(
        "workflows-bench-budget-latency",
        cx.text("workflows.bench.latency_cap"),
        &draft.latency,
        |d, v| d.latency = v,
    ))
    .field(field(
        "workflows-bench-budget-context",
        cx.text("workflows.bench.context_cap"),
        &draft.context,
        |d, v| d.context = v,
    ))
    .field(field(
        "workflows-bench-budget-f1",
        cx.text("workflows.bench.min_f1"),
        &draft.f1,
        |d, v| d.f1 = v,
    ))
    .focus("workflows-bench-budget-latency:input")
    .on_dismiss(|s: &mut App, _| s.workflows.regression.dialog = None);
    if let Err(e) = &parsed {
        dialog = dialog.field(ui::form::error(
            cx.theme(),
            "workflows-bench-budgets-error",
            &e.clone(),
        ));
    }
    dialog
        .primary(cx.text("ui.save"), |s: &mut App, _| save_budgets(s))
        .primary_enabled(parsed.is_ok())
        .build(cx)
}

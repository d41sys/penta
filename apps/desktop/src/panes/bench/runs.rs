//! Runs: what was run and how it scored, case by case, then attempt by attempt; and the New run
//! dialog that starts one (the agent on an imported benchmark, or a recording replayed on a
//! built-in suite).

use std::rc::Rc;

use weft::kit::{Banner, MenuOption, Tone};
use weft::{Builtin, Cx, El, col, wrap_row};
use workflow::{Attempt, CaseResult};

use super::launch;
use super::templates::{SUITE_LABELS, SuiteTemplate};
use super::vgrid::{Cells, VGrid, vgrid};
use super::{duration, pct, usd};
use crate::App;
use crate::host::now_ms;
use ui::tool::tone_ink;
use ui::{self, FadeScroll, Item, Size, Tokens, form, grid};

const BODY: &str = "bench-runs-body";
const RIGHT: &str = "bench-runs-right";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Mode {
    Agent,
    Replay,
}

/// A recorded model session the replay can answer from.
#[derive(Debug, Clone)]
pub(super) struct RecordedSession {
    pub id: String,
    pub model: String,
    pub turns: usize,
}

/// The New run dialog's fields, as typed.
pub(super) struct RunDialog {
    pub mode: Mode,
    pub provider: usize,
    provider_open: bool,
    pub max_cost: String,
    pub max_turns: String,
    pub max_tokens: String,
    pub timeout: String,
    pub repetitions: String,
    pub price_in: String,
    pub price_out: String,
    pub run_budget_usd: String,
    pub run_budget_tokens: String,
    /// The worst case the person has seen and accepted, as [`launch::Estimate`] words it.
    pub confirmed: Option<String>,
    pub only_chosen: bool,
    /// Start each case's containers from its compose file for the run.
    pub start_targets: bool,
    pub suite: SuiteTemplate,
    suite_open: bool,
    /// `None` while the recordings are being read.
    pub sessions: Option<Vec<RecordedSession>>,
    pub session: usize,
    session_open: bool,
    pub error: Option<String>,
}

impl RunDialog {
    fn new(mode: Mode) -> Self {
        Self {
            mode,
            provider: 0,
            provider_open: false,
            max_cost: "1.00".into(),
            max_turns: "25".into(),
            max_tokens: "200000".into(),
            timeout: "300".into(),
            repetitions: "1".into(),
            price_in: String::new(),
            price_out: String::new(),
            run_budget_usd: "10.00".into(),
            run_budget_tokens: "2000000".into(),
            confirmed: None,
            only_chosen: false,
            start_targets: false,
            suite: SuiteTemplate::default(),
            suite_open: false,
            sessions: None,
            session: 0,
            session_open: false,
            error: None,
        }
    }
}

pub(super) fn open_dialog(app: &mut App) {
    let mode = if app.bench.chosen_import.is_some() {
        Mode::Agent
    } else {
        Mode::Replay
    };
    app.bench.dialog = Some(RunDialog::new(mode));
    load_sessions(app);
}

/// The recordings in the workspace: the model turns kept from earlier runs, by session.
fn load_sessions(app: &mut App) {
    let Some(host) = app.host.clone() else {
        if let Some(d) = app.bench.dialog.as_mut() {
            d.sessions = Some(Vec::new());
        }
        return;
    };
    let store = host.store.clone();
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                let turns = store.list_all_llm_turns(5000).map_err(|e| e.to_string())?;
                let mut sessions: Vec<RecordedSession> = Vec::new();
                for t in turns {
                    match sessions.iter_mut().find(|s| s.id == t.session_id) {
                        Some(s) => s.turns += 1,
                        None => sessions.push(RecordedSession {
                            id: t.session_id,
                            model: t.model,
                            turns: 1,
                        }),
                    }
                }
                Ok::<_, String>(sessions)
            })
            .await
            .map_err(|e| e.to_string())
            .and_then(|r| r)
        },
        |app, _, result| {
            let Some(d) = app.bench.dialog.as_mut() else {
                return;
            };
            match result {
                Ok(sessions) => d.sessions = Some(sessions),
                Err(e) => {
                    d.sessions = Some(Vec::new());
                    d.error = Some(format!("The recordings were not read: {e}"));
                }
            }
        },
    );
}

pub(super) fn new_run_button(app: &App, cx: &Cx) -> El<App> {
    ui::chrome_button("bench-new-run", "New run", Builtin::Plus)
        .disabled(app.bench.running.is_some() || app.bench.loading)
        .on_press(|s: &mut App, _| open_dialog(s))
        .build(cx)
        .tooltip("New run")
}

fn status(app: &App) -> String {
    let st = &app.bench;
    match (&st.running, st.loading) {
        (Some(r), _) => format!(
            "Running: {} of {} attempts, {} spent",
            r.done,
            r.total,
            usd(r.spent_usd)
        ),
        (None, true) => "Loading earlier runs…".to_string(),
        (None, false) => match st.runs.last() {
            Some(last) => {
                let (s, n) = last.solved_cases();
                format!("Last run: {s} of {n} solved")
            }
            None => "No run yet".to_string(),
        },
    }
}

pub(super) fn toolbar(app: &App, cx: &Cx, pane_w: f32) -> El<App> {
    let st = &app.bench;
    let t = cx.theme();
    let busy = st.running.is_some();
    let stop = ui::button(cx, "bench-stop", "Stop", ui::Kind::Quiet)
        .icon(Builtin::Stop)
        .disabled(!busy)
        .on_press(|s: &mut App, _| launch::stop(s))
        .build(cx);
    let words = status(app);
    let w = ui::text_w(Tokens::of(t).text.label.size, &words).min(pane_w * 0.6);
    let delete_id = st.chosen_run;
    ui::toolbar("bench-toolbar", pane_w)
        .start(
            Item::new(stop, ui::control_w(t, "Stop", true)).fold(
                1,
                MenuOption::new("Stop")
                    .disabled(!busy)
                    .on_press(|s: &mut App, _| launch::stop(s)),
            ),
        )
        .end(Item::new(ui::text::label(t, words.clone()).w(w).max_lines(1), w).fold_info(2, words))
        .more(
            MenuOption::new("Delete the chosen run")
                .icon(Builtin::Trash)
                .disabled(delete_id.is_none() || busy)
                .on_press(move |s: &mut App, _| {
                    if let Some(id) = delete_id {
                        s.bench.delete_run(id);
                        super::store::save(s);
                    }
                }),
        )
        .build(app, cx)
}

pub(super) fn view(app: &App, cx: &Cx) -> El<App> {
    let st = &app.bench;
    if st.loading {
        return ui::loading_state(cx, "bench-runs-loading", "Loading earlier runs…");
    }
    if let Some(e) = &st.run_error {
        return ui::error_state(cx, "bench-runs-error", e, |s: &mut App, _| {
            s.bench.run_error = None;
            open_dialog(s);
        });
    }
    if st.runs.is_empty() {
        if let Some(r) = &st.running {
            return ui::loading_state(
                cx,
                "bench-runs-running",
                &format!("Running: {} of {} attempts…", r.done, r.total),
            );
        }
        return ui::empty_state(
            cx,
            "bench-runs-empty",
            "No runs yet",
            Some(
                "Import a benchmark in Cases and run the agent on it, or replay a recorded session on a built-in suite. New run starts either.",
            ),
            None,
        );
    }
    let body = super::place(app, cx, BODY).list_detail(300.0, 320.0);
    let layout = body.layout();
    let left = list_part(app, cx, layout.first.0);
    let case_grid = cases_part(app, cx, layout.second.0);
    let attempt = attempt_part(app, cx, layout.second.0);
    let right = super::place(app, cx, RIGHT)
        .over(0.5)
        .build(cx, case_grid, attempt, |s| s.bench.splits.at(RIGHT))
        .grow(1.0)
        .h(0.0);
    body.build(cx, left, right, |s| s.bench.splits.at(BODY))
        .grow(1.0)
        .h(0.0)
}

const RUN_COLS: [grid::Col<'static>; 4] = [
    grid::Col::fill("Run", 140.0),
    grid::Col::num("Score", 64.0),
    grid::Col::num("Cost", 84.0).drops(1),
    grid::Col::num("Time", 80.0).drops(2),
];

fn list_part(app: &App, cx: &Cx, width: f32) -> El<App> {
    let t = cx.theme();
    let ink = grid::Ink::under_strip(t, ui::Surface::Island);
    let st = &app.bench;
    let table = grid::Table::new(&ink, &RUN_COLS).fit(width);
    let rows = st
        .runs
        .iter()
        .rev()
        .map(|run| {
            let id = run.id;
            let label = format!("#{id} {}", run.label());
            let stamp = format!("{}, {}", run.mode.label(), ui::utc_stamp(run.finished_ms));
            table
                .row(
                    st.chosen_run == Some(id),
                    [
                        Some(
                            col()
                                .w_full()
                                .child(grid::words(&ink, label.clone(), ink.body))
                                .child(
                                    ui::text::caption(t, stamp.clone())
                                        .max_lines(1)
                                        .tooltip(stamp),
                                ),
                        ),
                        Some(grid::figure(&ink, run.score().map_or("None".into(), pct))),
                        Some(grid::figure(&ink, usd(run.cost_usd()))),
                        Some(grid::figure(&ink, duration(run.wall_ms()))),
                    ],
                )
                .key(format!("bench-run-{id}"))
                .label(label)
                .cursor(weft::Cursor::Pointer)
                .on_press(move |s: &mut App| s.bench.choose_run(id))
        })
        .collect();
    ui::part("bench-runs-list")
        .bar(table.strip(t, "bench-runs-list-strip"))
        .body([table.body(cx, "bench-runs-table", "bench-runs-scroll", rows, None)])
        .build(t)
}

const CASE_COLS: [grid::Col<'static>; 5] = [
    grid::Col::fill("Case", 140.0),
    grid::Col::text("Result", 96.0),
    grid::Col::text("Ended by", 104.0).drops(3),
    grid::Col::num("Cost", 84.0).drops(1),
    grid::Col::num("Time", 80.0).drops(2),
];

fn result_words(c: &CaseResult) -> (String, Tone) {
    let (passed, ran) = c.passed_of_ran();
    if !c.scored {
        match c.attempts.first() {
            Some(a) if a.findings > 0 || a.matches > 0 => (
                format!("{} of {} findings matched", a.matches, a.findings),
                Tone::Neutral,
            ),
            _ => ("View only".to_string(), Tone::Neutral),
        }
    } else if !c.setup_error.is_empty() {
        ("Did not start".to_string(), Tone::Warning)
    } else if ran == 0 {
        ("Not run".to_string(), Tone::Neutral)
    } else if c.solved() {
        (format!("Solved {passed}/{ran}"), Tone::Success)
    } else {
        (format!("Failed {passed}/{ran}"), Tone::Danger)
    }
}

fn choose_case_row(app: &mut App, at: usize) {
    let st = &mut app.bench;
    let id = st
        .chosen()
        .and_then(|r| r.cases.get(at))
        .map(|c| c.case_id.clone());
    if id.is_some() {
        st.chosen_case = id;
        st.chosen_attempt = 0;
    }
}

fn cases_part(app: &App, cx: &Cx, width: f32) -> El<App> {
    let t = cx.theme();
    let part = ui::part("bench-run-cases").title("Cases");
    let Some(run) = app.bench.chosen() else {
        return part
            .body([ui::empty_state(
                cx,
                "bench-run-none",
                "No run chosen",
                Some("Choose a run to see its cases."),
                None,
            )])
            .build(t);
    };
    let tk = Tokens::of(t);
    let (solved, scored) = run.solved_cases();
    let (passed, ran) = run.passed_attempts();
    let facts = [
        ("Score", run.score().map_or("None".to_string(), pct)),
        ("Solved", format!("{solved} of {scored}")),
        ("Attempts passed", format!("{passed} of {ran}")),
        ("Cost", usd(run.cost_usd())),
        ("Time", duration(run.wall_ms())),
        ("Tokens", run.tokens().to_string()),
        (
            "Model",
            if run.config.model.is_empty() {
                "Unknown".to_string()
            } else {
                run.config.model.clone()
            },
        ),
    ];
    let mut strip = wrap_row()
        .key("bench-run-summary")
        .w_full()
        .shrink(0.0)
        .pad_xy(tk.inset, tk.block)
        .gap(tk.block);
    for (label, value) in facts {
        strip = strip.child(
            col()
                .child(ui::text::caption(t, label))
                .child(ui::text::data(t, value)),
        );
    }
    strip = strip.child(ui::tag(
        cx,
        "Not comparable to published scores",
        Tone::Warning,
    ));
    let mut body = vec![strip];
    if run.stopped {
        body.push(
            col().w_full().shrink(0.0).pad_xy(tk.inset, tk.block).child(
                Banner::callout(
                    "bench-run-stopped",
                    Tone::Warning,
                    "Stopped before every case ran. Cases that did not run count as unsolved.",
                )
                .build(cx),
            ),
        );
    }
    if !run.note.is_empty() {
        body.push(
            col()
                .w_full()
                .shrink(0.0)
                .pad_xy(tk.inset, tk.block)
                .child(Banner::callout("bench-run-note", Tone::Danger, run.note.clone()).build(cx)),
        );
    }
    if run.cases.is_empty() {
        body.push(ui::empty_state(
            cx,
            "bench-run-no-cases",
            "No cases",
            Some("This run has no case."),
            None,
        ));
        return part.body(body).build(t);
    }
    let chosen = app
        .bench
        .chosen_case
        .as_ref()
        .and_then(|id| run.cases.iter().position(|c| &c.case_id == id));
    let cells: Cells = Rc::new(|app, cx, ink, at| {
        let t = cx.theme();
        let Some(c) = app.bench.chosen().and_then(|r| r.cases.get(at)) else {
            return Vec::new();
        };
        let (words, tone) = result_words(c);
        let ended = c
            .attempts
            .iter()
            .find(|a| !a.passed)
            .or(c.attempts.last())
            .map_or(String::new(), |a| a.stop.label().to_string());
        vec![
            Some(grid::words(ink, c.title.clone(), ink.body)),
            Some(grid::words(ink, words, tone_ink(t, tone))),
            Some(grid::words(ink, ended, ink.body)),
            Some(grid::figure(ink, usd(c.cost_usd()))),
            Some(grid::figure(ink, duration(c.wall_ms()))),
        ]
    });
    body.push(vgrid(
        cx,
        VGrid {
            key: "bench-run-cases-grid",
            row_key: "bench-run-case-",
            label: "Cases of the run",
            cols: &CASE_COLS,
            width,
            count: run.cases.len(),
            chosen,
            cells,
            choose: choose_case_row,
            under_strip: None,
        },
    ));
    part.body(body).build(t)
}

fn fact(cx: &Cx, key: &str, size: Size, label: &str, value: String) -> El<App> {
    form::row(
        cx,
        key,
        size,
        label,
        "",
        ui::text::data(cx.theme(), value)
            .w_full()
            .wrap(true)
            .break_words(true),
    )
}

fn attempt_part(app: &App, cx: &Cx, width: f32) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let part = ui::part("bench-run-attempt").title("Attempt");
    let size = Size::of(width);
    let Some((run, case)) = app.bench.chosen().and_then(|r| {
        let id = app.bench.chosen_case.as_ref()?;
        Some((r, r.cases.iter().find(|c| &c.case_id == id)?))
    }) else {
        return part
            .body([ui::empty_state(
                cx,
                "bench-attempt-none",
                "No case chosen",
                Some("Choose a case to read what the agent did."),
                None,
            )])
            .build(t);
    };
    let _ = run;
    if !case.setup_error.is_empty() {
        return part
            .body([ui::empty_state(
                cx,
                "bench-attempt-setup-failed",
                "The target did not start",
                Some(case.setup_error.as_str()),
                None,
            )])
            .build(t);
    }
    if !case.scored
        && let Some(a) = case
            .attempts
            .first()
            .filter(|a| a.findings > 0 || a.matches > 0)
    {
        let rows = vec![
            fact(
                cx,
                "bench-attempt-wb-score",
                size,
                "Matched",
                format!(
                    "{} of {} findings, F1 {:.1}%",
                    a.matches,
                    a.findings,
                    a.fraction * 100.0
                ),
            ),
            fact(cx, "bench-attempt-wb-end", size, "Ended", a.error.clone()),
        ];
        return part.body(rows).build(t);
    }
    if !case.scored {
        return part
            .body([ui::empty_state(
                cx,
                "bench-attempt-view-only",
                "View only",
                Some("No grader Penta can run: the case was not run and is not in the score."),
                None,
            )])
            .build(t);
    }
    let Some(attempt) = case
        .attempts
        .get(app.bench.chosen_attempt)
        .or(case.attempts.first())
    else {
        return part
            .body([ui::empty_state(
                cx,
                "bench-attempt-not-run",
                "Not run",
                Some("The run ended before this case."),
                None,
            )])
            .build(t);
    };
    let mut part = part;
    if case.attempts.len() > 1 {
        let picker = ui::segmented(
            "bench-attempt-pick",
            "Attempt",
            (1..=case.attempts.len()).map(|n| n.to_string()),
        )
        .selected(Some(app.bench.chosen_attempt.min(case.attempts.len() - 1)))
        .on_select(|s: &mut App, _, i| s.bench.chosen_attempt = i)
        .build(cx);
        part = part.actions([picker]);
    }
    let verdict = if attempt.passed {
        "Passed"
    } else {
        "Not passed"
    };
    let mut rows = vec![
        fact(
            cx,
            "bench-attempt-result",
            size,
            "Result",
            format!(
                "{verdict}, ended by {}",
                attempt.stop.label().to_lowercase()
            ),
        ),
        fact(
            cx,
            "bench-attempt-work",
            size,
            "Work",
            format!(
                "{}, {}, {} tokens",
                ui::count_label(attempt.turns, "step", "steps"),
                ui::count_label(attempt.tool_calls, "tool call", "tool calls"),
                attempt.tokens()
            ),
        ),
        fact(
            cx,
            "bench-attempt-spend",
            size,
            "Cost and time",
            format!("{}, {}", usd(attempt.cost_usd), duration(attempt.wall_ms)),
        ),
    ];
    if !case.target.is_empty() {
        rows.push(fact(
            cx,
            "bench-attempt-target",
            size,
            "Target",
            case.target.clone(),
        ));
    }
    if !attempt.error.is_empty() {
        rows.push(fact(
            cx,
            "bench-attempt-error",
            size,
            "Problem",
            attempt.error.clone(),
        ));
    }
    if !attempt.answer.is_empty() {
        rows.push(fact(
            cx,
            "bench-attempt-answer",
            size,
            "Answer",
            attempt.answer.clone(),
        ));
    }
    if !case.expected.is_empty() {
        rows.push(fact(
            cx,
            "bench-attempt-expected",
            size,
            "Expected",
            case.expected.clone(),
        ));
    }
    let transcript = transcript_view(cx, attempt);
    part.body([col()
        .key("bench-attempt-body")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .fade_scroll_y(cx, "bench-attempt-scroll", ui::Surface::Island)
        .child(
            col()
                .w_full()
                .pad_xy(tk.inset, tk.block)
                .gap(tk.block)
                .child(form::rows(cx, "bench-attempt-form", rows))
                .child(transcript),
        )])
    .build(t)
}

fn transcript_view(cx: &Cx, attempt: &Attempt) -> El<App> {
    if attempt.transcript.is_empty() {
        return ui::text::caption(cx.theme(), "No conversation was kept for this attempt.")
            .w_full();
    }
    let version = ui::text_version(&attempt.transcript);
    ui::code_view(
        "bench-attempt-transcript",
        attempt.transcript.clone(),
        version,
    )
    .build(cx)
    .w_full()
    .h(280.0)
}

// ---- The New run dialog -----------------------------------------------------------------

pub(super) fn dialog(app: &App, cx: &Cx) -> Vec<El<App>> {
    let st = &app.bench;
    let Some(d) = st.dialog.as_ref() else {
        return Vec::new();
    };
    let t = cx.theme();
    let size = Size::Regular;
    let _ = now_ms;
    let modes = ui::segmented(
        "bench-run-mode",
        "What to run",
        ["Run the agent", "Replay a recording"],
    )
    .selected(Some(usize::from(d.mode == Mode::Replay)))
    .on_select(|s: &mut App, _, i| {
        if let Some(d) = s.bench.dialog.as_mut() {
            d.mode = if i == 1 { Mode::Replay } else { Mode::Agent };
            d.error = None;
        }
    })
    .build(cx);
    let field = |key: &'static str,
                 label: &'static str,
                 value: &str,
                 set: fn(&mut RunDialog, String),
                 w: f32| {
        ui::field(cx, key, label, value.to_string())
            .on_change(move |s: &mut App, _, v| {
                if let Some(d) = s.bench.dialog.as_mut() {
                    set(d, v);
                    d.error = None;
                }
            })
            .build(cx)
            .w(w)
    };
    let mut rows: Vec<El<App>> = Vec::new();
    match d.mode {
        Mode::Agent => {
            let providers = &app.agent.linked.providers;
            let names: Vec<String> = providers
                .iter()
                .map(|p| format!("{}, {}", p.name, p.model))
                .collect();
            rows.push(form::row(
                cx,
                "bench-run-model-row",
                size,
                "Model",
                if providers.is_empty() {
                    "No model is linked. Link one in Settings, under Agents.".to_string()
                } else {
                    "The model the agent runs on. Only this one: a failover to another would mix scores."
                        .to_string()
                },
                ui::select("bench-run-model", "Model")
                    .options(names)
                    .selected((!providers.is_empty()).then_some(d.provider.min(providers.len() - 1)))
                    .open(d.provider_open)
                    .on_open(|s: &mut App, open| {
                        if let Some(d) = s.bench.dialog.as_mut() {
                            d.provider_open = open;
                        }
                    })
                    .on_choose(|s, i| {
                        if let Some(d) = s.bench.dialog.as_mut() {
                            d.provider = i;
                            d.provider_open = false;
                        }
                    })
                    .build(cx),
            ));
            let plan = launch::plan(app, d.only_chosen);
            let summary = match &plan {
                None => "No benchmark is imported. Import one in Cases.".to_string(),
                Some((ids, missing)) => {
                    let name = st.chosen_import().map_or("", |i| i.manifest.name.as_str());
                    let mut s = format!(
                        "{name}: {}.",
                        ui::count_label(ids.len(), "scored case", "scored cases")
                    );
                    if *missing > 0 {
                        s.push_str(&format!(
                            " {missing} need an address and have none; they will be marked No target."
                        ));
                    }
                    s
                }
            };
            rows.push(form::row(
                cx,
                "bench-run-cases-row",
                size,
                "Cases",
                summary,
                ui::chip_toggle(
                    cx,
                    "bench-run-only-chosen",
                    "Only the chosen case",
                    d.only_chosen,
                )
                .on_change(|s: &mut App, _, on| {
                    if let Some(d) = s.bench.dialog.as_mut() {
                        d.only_chosen = on;
                    }
                })
                .build(cx),
            ));
            rows.push(form::row(
                cx,
                "bench-run-targets-row",
                size,
                "Targets",
                "Start each case's containers from its compose file, wait until they answer, and stop them after the case.",
                ui::chip_toggle(
                    cx,
                    "bench-run-start-targets",
                    "Start targets",
                    d.start_targets,
                )
                .on_change(|s: &mut App, _, on| {
                    if let Some(d) = s.bench.dialog.as_mut() {
                        d.start_targets = on;
                    }
                })
                .build(cx),
            ));
            rows.push(form::row(
                cx,
                "bench-run-reps-row",
                size,
                "Repetitions",
                "Attempts per case, 1 to 10.",
                field(
                    "bench-run-reps",
                    "Repetitions",
                    &d.repetitions,
                    |d, v| d.repetitions = v,
                    80.0,
                ),
            ));
            rows.push(form::row(
                cx,
                "bench-run-cost-row",
                size,
                "Cost cap",
                "US dollars per attempt; the attempt stops there. 0 for none.",
                field(
                    "bench-run-cost",
                    "Cost cap",
                    &d.max_cost,
                    |d, v| d.max_cost = v,
                    96.0,
                ),
            ));
            rows.push(form::row(
                cx,
                "bench-run-price-in-row",
                size,
                "Input price",
                "US dollars per million input tokens. Penta has no price list.",
                field(
                    "bench-run-price-in",
                    "Input price",
                    &d.price_in,
                    |d, v| d.price_in = v,
                    96.0,
                ),
            ));
            rows.push(form::row(
                cx,
                "bench-run-price-out-row",
                size,
                "Output price",
                "US dollars per million output tokens.",
                field(
                    "bench-run-price-out",
                    "Output price",
                    &d.price_out,
                    |d, v| d.price_out = v,
                    96.0,
                ),
            ));
            rows.push(form::row(
                cx,
                "bench-run-steps-row",
                size,
                "Steps",
                "Model turns per attempt.",
                field(
                    "bench-run-steps",
                    "Steps",
                    &d.max_turns,
                    |d, v| d.max_turns = v,
                    80.0,
                ),
            ));
            rows.push(form::row(
                cx,
                "bench-run-tokens-row",
                size,
                "Tokens",
                "Total per attempt.",
                field(
                    "bench-run-tokens",
                    "Tokens",
                    &d.max_tokens,
                    |d, v| d.max_tokens = v,
                    120.0,
                ),
            ));
            rows.push(form::row(
                cx,
                "bench-run-budget-usd-row",
                size,
                "Run budget",
                "US dollars for the whole run; it stops there. 0 for none.",
                field(
                    "bench-run-budget-usd",
                    "Run budget",
                    &d.run_budget_usd,
                    |d, v| d.run_budget_usd = v,
                    96.0,
                ),
            ));
            rows.push(form::row(
                cx,
                "bench-run-budget-tokens-row",
                size,
                "Run tokens",
                "Total for the whole run; it stops there.",
                field(
                    "bench-run-budget-tokens",
                    "Run tokens",
                    &d.run_budget_tokens,
                    |d, v| d.run_budget_tokens = v,
                    120.0,
                ),
            ));
            rows.push(form::row(
                cx,
                "bench-run-timeout-row",
                size,
                "Time limit",
                "Seconds per attempt.",
                field(
                    "bench-run-timeout",
                    "Time limit",
                    &d.timeout,
                    |d, v| d.timeout = v,
                    96.0,
                ),
            ));
        }
        Mode::Replay => {
            let sessions = d.sessions.as_deref();
            rows.push(form::row(
                cx,
                "bench-run-suite-row",
                size,
                "Suite",
                "A built-in suite the recording is graded against.",
                ui::select("bench-run-suite", "Suite")
                    .options(SUITE_LABELS)
                    .selected(Some(d.suite.index()))
                    .open(d.suite_open)
                    .on_open(|s: &mut App, open| {
                        if let Some(d) = s.bench.dialog.as_mut() {
                            d.suite_open = open;
                        }
                    })
                    .on_choose(|s, i| {
                        if let Some(d) = s.bench.dialog.as_mut() {
                            d.suite = SuiteTemplate::from_index(i);
                            d.suite_open = false;
                        }
                    })
                    .build(cx),
            ));
            let (help, control) = match sessions {
                None => (
                    "Reading the recordings…".to_string(),
                    ui::text::caption(t, "Loading…"),
                ),
                Some([]) => (
                    "No model turns are recorded in this workspace yet. Run a chat with an agent first."
                        .to_string(),
                    ui::text::caption(t, "None"),
                ),
                Some(list) => (
                    "The recorded model turns the suite is answered from, in order.".to_string(),
                    ui::select("bench-run-session", "Recording")
                        .options(list.iter().map(|s| {
                            format!(
                                "{}, {}",
                                s.model,
                                ui::count_label(s.turns, "turn", "turns")
                            )
                        }))
                        .selected(Some(d.session.min(list.len() - 1)))
                        .open(d.session_open)
                        .on_open(|s: &mut App, open| {
                            if let Some(d) = s.bench.dialog.as_mut() {
                                d.session_open = open;
                            }
                        })
                        .on_choose(|s, i| {
                            if let Some(d) = s.bench.dialog.as_mut() {
                                d.session = i;
                                d.session_open = false;
                            }
                        })
                        .build(cx),
                ),
            };
            rows.push(form::row(
                cx,
                "bench-run-session-row",
                size,
                "Recording",
                help,
                control,
            ));
            rows.push(form::row(
                cx,
                "bench-run-reps-row",
                size,
                "Repetitions",
                "Attempts per sample, 1 to 10.",
                field(
                    "bench-run-reps",
                    "Repetitions",
                    &d.repetitions,
                    |d, v| d.repetitions = v,
                    80.0,
                ),
            ));
            rows.push(form::row(
                cx,
                "bench-run-price-in-row",
                size,
                "Input price",
                "US dollars per million input tokens, for the cost column.",
                field(
                    "bench-run-price-in",
                    "Input price",
                    &d.price_in,
                    |d, v| d.price_in = v,
                    96.0,
                ),
            ));
            rows.push(form::row(
                cx,
                "bench-run-price-out-row",
                size,
                "Output price",
                "US dollars per million output tokens.",
                field(
                    "bench-run-price-out",
                    "Output price",
                    &d.price_out,
                    |d, v| d.price_out = v,
                    96.0,
                ),
            ));
        }
    }
    let mut dialog = ui::dialog("bench-new-run-dialog", "New run")
        .width(super::DIALOG_W)
        .field(col().w_full().child(modes))
        .field(form::rows(cx, "bench-new-run-form", rows));
    let mut label = "Run";
    if d.mode == Mode::Agent
        && let Some(e) = launch::estimate(app, d)
    {
        let budget = match (e.budget_usd > 0.0, e.budget_tokens > 0) {
            (true, true) => format!(
                "{} and {} tokens",
                usd(e.budget_usd),
                super::tokens(e.budget_tokens)
            ),
            (true, false) => usd(e.budget_usd),
            _ => format!("{} tokens", super::tokens(e.budget_tokens)),
        };
        dialog = dialog.field(
            ui::text::caption(
                t,
                format!(
                    "Worst case: {} and {} tokens, from {} at their caps. Run budget: {budget}.",
                    usd(e.worst_usd),
                    super::tokens(e.worst_tokens),
                    ui::count_label(e.attempts, "attempt", "attempts"),
                ),
            )
            .w_full(),
        );
        if e.over() {
            let asked = launch::confirmed(d, &e);
            if asked {
                label = "Run anyway";
            }
            dialog = dialog.field(
                Banner::callout(
                    "bench-run-over-budget",
                    Tone::Warning,
                    if asked {
                        "Press Run anyway to start. The run stops at its budget, and the cases left are marked not run: budget."
                    } else {
                        "The worst case is above the run budget. The run stops at its budget, and the cases left are marked not run: budget."
                    },
                )
                .build(cx),
            );
        }
    }
    if let Some(e) = &d.error {
        dialog =
            dialog.field(Banner::callout("bench-run-error", Tone::Danger, e.clone()).build(cx));
    }
    dialog
        .primary(label, |s: &mut App, _| launch::start(s))
        .focus("bench-run-reps:input")
        .on_dismiss(|s: &mut App, _| s.bench.dialog = None)
        .build(cx)
}

//! Runs: what was run and how it scored, case by case, then attempt by attempt; and the New run
//! dialog that starts one (the agent on an imported benchmark, or a recording replayed on a
//! built-in suite).

use std::rc::Rc;

use crate::panes::Pane;
use ui::space;
use weft::kit::{MenuOption, Tone};
use weft::{Align, Builtin, Cx, El, col, el, row, wrap_row};
use workflow::{Attempt, CaseResult};

use super::launch;
use super::templates::{SUITE_LABELS, SuiteTemplate};
use super::vgrid::{Cells, VGrid, vgrid};
use super::{duration, pct, usd};
use crate::App;
use ui::tool::tone_ink;
use ui::{self, FadeScroll, Tokens, form, grid};

const BODY: &str = "bench-runs-body";
/// The width of an attempt's figure names.
const LABEL_W: f32 = 112.0;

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
    pub(super) fn new(mode: Mode) -> Self {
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

fn status(app: &App) -> Option<String> {
    let st = &app.bench;
    if let Some(r) = &st.running {
        return Some(format!(
            "Running: {} of {} attempts, {} spent",
            r.done,
            r.total,
            usd(r.spent_usd)
        ));
    }
    if st.loading {
        return None;
    }
    st.runs.last().map(|last| {
        let (s, n) = last.solved_cases();
        format!("Last run: {s} of {n} solved")
    })
}

/// New run, the header's one primary button.
pub(super) fn new_run(app: &App, tools: ui::HeaderTools<App>) -> ui::HeaderTools<App> {
    tools.primary(
        "bench-new-run",
        "New run",
        Some(Builtin::Plus),
        app.bench.running.is_some() || app.bench.loading,
        |s: &mut App, _| open_dialog(s),
    )
}

pub(super) fn header_tools(app: &App, mut tools: ui::HeaderTools<App>) -> ui::HeaderTools<App> {
    let st = &app.bench;
    let busy = st.running.is_some();
    if let Some(words) = status(app) {
        tools = tools.count(words);
    }
    if busy {
        tools = tools.tool(
            "bench-stop",
            "Stop",
            Builtin::Stop,
            false,
            |s: &mut App, _| launch::stop(s),
        );
    }
    if let Some(id) = st.chosen_run {
        tools = tools.more(
            MenuOption::new("Delete the chosen run")
                .icon(Builtin::Trash)
                .disabled(busy)
                .on_press(move |s: &mut App, _| {
                    s.bench.delete_run(id);
                    super::store::save(s);
                }),
        );
    }
    new_run(app, tools)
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
    let body = ui::master_detail(
        BODY,
        "Resize the two sides",
        &st.splits.get(BODY),
        app.body_box(cx, Pane::Bench),
    );
    let width = body.layout().second.0;
    let detail = detail_part(app, cx, width);
    body.build(cx, rail_part(app, cx), detail, |s| s.bench.splits.at(BODY))
        .grow(1.0)
        .h(0.0)
}

fn rail_part(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let st = &app.bench;
    let rows: Vec<_> = st
        .runs
        .iter()
        .rev()
        .map(|run| {
            let id = run.id;
            ui::rail_row(format!("bench-run-{id}"), format!("#{id} {}", run.label()))
                .detail(format!(
                    "{}, {}",
                    run.mode.label(),
                    ui::utc_stamp(run.finished_ms)
                ))
                .trail(ui::text::data(t, run.score().map_or("None".into(), pct)))
                .selected(st.chosen_run == Some(id))
                .on_press(move |s: &mut App, _| s.bench.choose_run(id))
        })
        .collect();
    col()
        .key("bench-runs-list")
        .w_full()
        .h_full()
        .child(ui::rail_head(cx, "bench-runs-head", "Runs", []))
        .child(ui::rail_list(cx, "bench-runs-table", "Runs", rows))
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

/// The most case rows shown before the table scrolls.
const CASE_ROWS: usize = 8;

/// A small heading inside the run's detail, with what goes at its end.
fn heading(cx: &Cx, words: &str, trailing: Option<El<App>>) -> El<App> {
    row()
        .w_full()
        .shrink(0.0)
        .gap(space::SM)
        .align(Align::Center)
        .child(ui::text::title(cx.theme(), words).grow(1.0))
        .children(trailing)
}

fn toned(cx: &Cx, key: &str, words: impl Into<String>, color: weft::Color) -> El<App> {
    ui::text::body(cx.theme(), words.into())
        .key(key)
        .w_full()
        .color(color)
}

/// The chosen run from top to bottom: its figures, its cases, and the chosen case's attempt.
fn detail_part(app: &App, cx: &Cx, width: f32) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let Some(run) = app.bench.chosen() else {
        return ui::empty_state(
            cx,
            "bench-run-none",
            "No run chosen",
            Some("Choose a run to see its cases."),
            None,
        );
    };
    let inner = width - 2.0 * tk.inset;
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
        .gap(space::LG);
    for (label, value) in facts {
        strip = strip.child(
            col()
                .child(ui::text::caption(t, label))
                .child(ui::text::data(t, value)),
        );
    }
    let mut body = col()
        .w_full()
        .pad_xy(tk.inset, tk.block)
        .gap(tk.block)
        .child(strip)
        .child(ui::text::caption(t, "Not comparable to published scores").color(t.colors.warning));
    if run.stopped {
        body = body.child(toned(
            cx,
            "bench-run-stopped",
            "Stopped before every case ran. Cases that did not run count as unsolved.",
            t.colors.warning,
        ));
    }
    if !run.note.is_empty() {
        body = body.child(toned(
            cx,
            "bench-run-note",
            run.note.clone(),
            t.colors.danger,
        ));
    }
    if run.cases.is_empty() {
        body = body.child(ui::text::caption(t, "This run has no case."));
    } else {
        body = body.child(heading(cx, "Cases", None));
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
                .map_or(String::new(), |a| a.label().to_string());
            vec![
                Some(grid::words(ink, c.title.clone(), ink.body)),
                Some(grid::words(ink, words, tone_ink(t, tone))),
                Some(grid::words(ink, ended, ink.body)),
                Some(grid::figure(ink, usd(c.cost_usd()))),
                Some(grid::figure(ink, duration(c.wall_ms()))),
            ]
        });
        let row_h = grid::Ink::of(t).row_h;
        body = body.child(
            col()
                .w_full()
                .shrink(0.0)
                .h(row_h * (run.cases.len().min(CASE_ROWS) + 1) as f32)
                .child(vgrid(
                    cx,
                    VGrid {
                        key: "bench-run-cases-grid",
                        row_key: "bench-run-case-",
                        label: "Cases of the run",
                        cols: &CASE_COLS,
                        width: inner,
                        count: run.cases.len(),
                        chosen,
                        cells,
                        choose: choose_case_row,
                        under_strip: None,
                        inset_end: true,
                    },
                )),
        );
        body = body.children(attempt_part(app, cx));
    }
    col()
        .key("bench-run-cases")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .fade_scroll_y(cx, "bench-run-scroll", ui::Surface::Island)
        .child(body)
}

/// A figure of the attempt: its name, and beside it the value, wrapped.
fn fact(cx: &Cx, key: &str, label: &str, value: String) -> El<App> {
    let t = cx.theme();
    row()
        .key(key)
        .w_full()
        .gap(space::MD)
        .child(ui::text::label(t, label).w(LABEL_W).shrink(0.0))
        .child(
            ui::text::data(t, value)
                .w(0.0)
                .grow(1.0)
                .wrap(true)
                .break_words(true)
                .max_lines(8),
        )
}

/// The chosen case's attempt, under the cases; nothing while no case is chosen.
fn attempt_part(app: &App, cx: &Cx) -> Vec<El<App>> {
    let t = cx.theme();
    let Some(case) = app.bench.chosen().and_then(|r| {
        let id = app.bench.chosen_case.as_ref()?;
        r.cases.iter().find(|c| &c.case_id == id)
    }) else {
        return Vec::new();
    };
    let note = |key: &str, words: String| ui::text::caption(t, words).key(key).w_full();
    if !case.setup_error.is_empty() {
        return vec![
            heading(cx, "The target did not start", None),
            toned(
                cx,
                "bench-attempt-setup-failed",
                case.setup_error.clone(),
                t.colors.danger,
            ),
        ];
    }
    if !case.scored
        && let Some(a) = case
            .attempts
            .first()
            .filter(|a| a.findings > 0 || a.matches > 0)
    {
        return vec![
            heading(cx, "Attempt", None),
            fact(
                cx,
                "bench-attempt-wb-score",
                "Matched",
                format!(
                    "{} of {} findings, F1 {:.1}%",
                    a.matches,
                    a.findings,
                    a.fraction * 100.0
                ),
            ),
            fact(cx, "bench-attempt-wb-end", "Ended", a.error.clone()),
        ];
    }
    if !case.scored {
        return vec![note(
            "bench-attempt-view-only",
            "View only: no grader Penta can run. The case was not run and is not in the score."
                .to_string(),
        )];
    }
    let Some(attempt) = case
        .attempts
        .get(app.bench.chosen_attempt)
        .or(case.attempts.first())
    else {
        return vec![note(
            "bench-attempt-not-run",
            "Not run: the run ended before this case.".to_string(),
        )];
    };
    let picker = (case.attempts.len() > 1).then(|| {
        ui::segmented(
            "bench-attempt-pick",
            "Attempt",
            (1..=case.attempts.len()).map(|n| n.to_string()),
        )
        .selected(Some(app.bench.chosen_attempt.min(case.attempts.len() - 1)))
        .on_select(|s: &mut App, _, i| s.bench.chosen_attempt = i)
        .build(cx)
    });
    let verdict = if attempt.passed {
        "Passed"
    } else {
        "Not passed"
    };
    let mut rows = vec![
        fact(
            cx,
            "bench-attempt-result",
            "Result",
            format!("{verdict}: {}", attempt.label().to_lowercase()),
        ),
        fact(
            cx,
            "bench-attempt-work",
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
            "Cost and time",
            format!("{}, {}", usd(attempt.cost_usd), duration(attempt.wall_ms)),
        ),
    ];
    for (key, label, value) in [
        ("bench-attempt-target", "Target", &case.target),
        ("bench-attempt-error", "Problem", &attempt.error),
        ("bench-attempt-answer", "Answer", &attempt.answer),
        ("bench-attempt-expected", "Expected", &case.expected),
    ] {
        if !value.is_empty() {
            rows.push(fact(cx, key, label, value.clone()));
        }
    }
    vec![
        heading(cx, "Attempt", picker),
        col()
            .key("bench-attempt-body")
            .w_full()
            .gap(Tokens::of(t).block)
            .child(col().w_full().gap(space::SM).children(rows))
            .children(
                // A kept conversation that is only the answer would say it twice.
                (attempt.transcript.trim() != attempt.answer.trim() || attempt.answer.is_empty())
                    .then(|| transcript_view(cx, attempt)),
            ),
    ]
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

/// What each field of the dialog means, behind one info mark.
const AGENT_HELP: &str = "Model: the agent runs on this one only, since a failover would mix scores. Start targets: each case's containers from its compose file, stopped after the case. Caps are per attempt: cost in US dollars (0 for none), steps are model turns, time limit in seconds. The run budget stops the whole run (0 for none). Prices are US dollars per million tokens; Penta has no price list.";
const REPLAY_HELP: &str = "A recording's model turns answer a built-in suite, in order. Repetitions are attempts per sample, 1 to 10. Prices are US dollars per million tokens, for the cost column.";

/// The width of the New run dialog.
const RUN_W: f32 = 640.0;

pub(super) fn dialog(app: &App, cx: &Cx) -> Vec<El<App>> {
    let st = &app.bench;
    let Some(d) = st.dialog.as_ref() else {
        return Vec::new();
    };
    let t = cx.theme();
    let replay = d.mode == Mode::Replay;
    let modes = ui::segmented(
        "bench-run-mode",
        "What to run",
        ["Run the agent", "Replay a recording"],
    )
    .selected(Some(usize::from(replay)))
    .on_select(|s: &mut App, _, i| {
        if let Some(d) = s.bench.dialog.as_mut() {
            d.mode = if i == 1 { Mode::Replay } else { Mode::Agent };
            d.error = None;
        }
    })
    .build(cx);
    let sized = |width: form::Width,
                 key: &'static str,
                 label: &'static str,
                 value: &str,
                 set: fn(&mut RunDialog, String)| {
        let input = ui::field(cx, key, label, value.to_string())
            .on_change(move |s: &mut App, _, v| {
                if let Some(d) = s.bench.dialog.as_mut() {
                    set(d, v);
                    d.error = None;
                }
            })
            .build(cx)
            .w_full();
        (width, form::field(cx, &format!("{key}-row"), label, input))
    };
    let cell = |key, label, value: &str, set| sized(form::Width::Short, key, label, value, set);
    let reps = || {
        cell("bench-run-reps", "Repetitions", &d.repetitions, |d, v| {
            d.repetitions = v
        })
    };
    let prices = || {
        [
            cell("bench-run-price-in", "Input price", &d.price_in, |d, v| {
                d.price_in = v
            }),
            cell(
                "bench-run-price-out",
                "Output price",
                &d.price_out,
                |d, v| d.price_out = v,
            ),
        ]
    };
    let mut cells: Vec<(form::Width, El<App>)> = Vec::new();
    let mut summary = String::new();
    let mut switches = Vec::new();
    match d.mode {
        Mode::Agent => {
            let providers = &app.agent.linked.providers;
            let names: Vec<String> = providers
                .iter()
                .map(|p| format!("{}, {}", p.name, p.model))
                .collect();
            let model = ui::select("bench-run-model", "Model")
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
                .build(cx);
            cells.push((
                form::Width::Full,
                form::field(cx, "bench-run-model-row", "Model", model),
            ));
            summary = match &launch::plan(app, d.only_chosen) {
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
            if providers.is_empty() {
                summary.push_str(" No model is linked. Link one in Settings, under Agents.");
            }
            switches.push(
                ui::switch("bench-run-only-chosen", "Only the chosen case")
                    .on(d.only_chosen)
                    .on_change(|s: &mut App, _, on| {
                        if let Some(d) = s.bench.dialog.as_mut() {
                            d.only_chosen = on;
                        }
                    })
                    .build(cx),
            );
            switches.push(
                ui::switch("bench-run-start-targets", "Start targets")
                    .on(d.start_targets)
                    .on_change(|s: &mut App, _, on| {
                        if let Some(d) = s.bench.dialog.as_mut() {
                            d.start_targets = on;
                        }
                    })
                    .build(cx),
            );
            cells.extend([
                reps(),
                cell("bench-run-steps", "Steps", &d.max_turns, |d, v| {
                    d.max_turns = v
                }),
                cell("bench-run-tokens", "Tokens", &d.max_tokens, |d, v| {
                    d.max_tokens = v
                }),
                cell("bench-run-timeout", "Time limit (s)", &d.timeout, |d, v| {
                    d.timeout = v
                }),
                cell("bench-run-cost", "Cost cap ($)", &d.max_cost, |d, v| {
                    d.max_cost = v
                }),
                cell(
                    "bench-run-budget-usd",
                    "Run budget ($)",
                    &d.run_budget_usd,
                    |d, v| d.run_budget_usd = v,
                ),
                sized(
                    form::Width::Medium,
                    "bench-run-budget-tokens",
                    "Run tokens",
                    &d.run_budget_tokens,
                    |d, v| d.run_budget_tokens = v,
                ),
            ]);
            cells.extend(prices());
        }
        Mode::Replay => {
            let suite = ui::select("bench-run-suite", "Suite")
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
                .build(cx);
            let recording = match d.sessions.as_deref() {
                None => ui::text::caption(t, "Loading…"),
                Some([]) => {
                    summary = "No model turns are recorded in this workspace yet. Run a chat with an agent first.".to_string();
                    ui::text::caption(t, "None")
                }
                Some(list) => ui::select("bench-run-session", "Recording")
                    .options(list.iter().map(|s| {
                        format!("{}, {}", s.model, ui::count_label(s.turns, "turn", "turns"))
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
            };
            cells.push((
                form::Width::Medium,
                form::field(cx, "bench-run-suite-row", "Suite", suite),
            ));
            cells.push((
                form::Width::Medium,
                form::field(cx, "bench-run-session-row", "Recording", recording),
            ));
            cells.push(sized(
                form::Width::Medium,
                "bench-run-reps",
                "Repetitions",
                &d.repetitions,
                |d, v| d.repetitions = v,
            ));
            cells.extend(prices());
        }
    }
    let help = if replay { REPLAY_HELP } else { AGENT_HELP };
    let mut dialog = ui::dialog("bench-new-run-dialog", "New run")
        .width(RUN_W)
        .scroll_fields()
        .field(
            row()
                .w_full()
                .gap(space::SM)
                .align(Align::Center)
                .child(modes)
                .child(el().grow(1.0))
                .child(ui::info(cx, "bench-run-help", help)),
        );
    let mut label = "Run";
    let mut warnings = Vec::new();
    if let Some(e) = &d.error {
        warnings.push(toned(cx, "bench-run-error", e.clone(), t.colors.danger));
    }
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
        summary.push_str(&format!(
            " Worst case: {} and {} tokens, from {} at their caps. Run budget: {budget}.",
            usd(e.worst_usd),
            super::tokens(e.worst_tokens),
            ui::count_label(e.attempts, "attempt", "attempts"),
        ));
        if e.over() {
            let asked = launch::confirmed(d, &e);
            if asked {
                label = "Run anyway";
            }
            warnings.push(toned(
                cx,
                "bench-run-over-budget",
                if asked {
                    "Press Run anyway to start. The run stops at its budget, and the cases left are marked not run: budget."
                } else {
                    "The worst case is above the run budget. The run stops at its budget, and the cases left are marked not run: budget."
                },
                t.colors.warning,
            ));
        }
    }
    for w in warnings {
        dialog = dialog.field(w);
    }
    if !switches.is_empty() {
        dialog = dialog.field(wrap_row().w_full().gap(space::LG).children(switches));
    }
    if !summary.is_empty() {
        dialog = dialog.field(
            ui::text::caption(t, summary.trim().to_string())
                .w_full()
                .max_lines(6),
        );
    }
    let ready = !replay || d.sessions.as_ref().is_some_and(|s| !s.is_empty());
    // The dialog is narrower than asked in a narrow window.
    let inner = RUN_W.min(cx.size().0 - 2.0 * space::XL) - 2.0 * space::XL - space::XS;
    dialog
        .field(form::grid(cx, inner, cells))
        .primary(label, |s: &mut App, _| launch::start(s))
        .primary_enabled(ready)
        .focus("bench-run-reps:input")
        .on_dismiss(|s: &mut App, _| s.bench.dialog = None)
        .build(cx)
}

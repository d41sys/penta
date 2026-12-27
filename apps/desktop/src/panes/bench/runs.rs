//! Runs: what was run and how it scored, case by case, then attempt by attempt; and the New run
//! dialog that starts one (the agent on an imported benchmark, or a recording replayed on a
//! built-in suite).

use std::rc::Rc;

use crate::panes::Pane;
use ui::space;
use weft::kit::{MenuOption, Tone};
use weft::{Align, Builtin, Cx, El, Strings, col, el, row, wrap_row};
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
                    d.error = Some(crate::i18n::format(
                        "bench.run.recordings_failed",
                        &[("error", &e)],
                    ));
                }
            }
        },
    );
}

fn status(app: &App) -> Option<String> {
    let st = &app.bench;
    if let Some(r) = &st.running {
        return Some(app.format(
            "bench.run.running_spent",
            &[
                ("done", &r.done),
                ("total", &r.total),
                ("cost", &usd(r.spent_usd)),
            ],
        ));
    }
    if st.loading {
        return None;
    }
    st.runs.last().map(|last| {
        let (s, n) = last.solved_cases();
        app.format("bench.run.last", &[("solved", &s), ("scored", &n)])
    })
}

/// New run, the header's one primary button.
pub(super) fn new_run(app: &App, tools: ui::HeaderTools<App>) -> ui::HeaderTools<App> {
    tools.primary(
        "bench-new-run",
        &app.text("bench.new_run"),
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
            &app.text("ui.stop"),
            Builtin::Stop,
            false,
            |s: &mut App, _| launch::stop(s),
        );
    }
    if let Some(id) = st.chosen_run {
        tools = tools.more(
            MenuOption::new(app.text("bench.run.delete"))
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
        return ui::loading_state(cx, "bench-runs-loading", cx.text("bench.loading_runs"));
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
                &cx.format(
                    "bench.run.running",
                    &[("done", &r.done), ("total", &r.total)],
                ),
            );
        }
        return ui::empty_state(
            cx,
            "bench-runs-empty",
            cx.text("bench.runs_empty.title"),
            Some(cx.text("bench.runs_empty.body")),
            None,
        );
    }
    let body = ui::master_detail(
        BODY,
        cx.text("bench.resize_sides"),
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
            ui::rail_row(
                format!("bench-run-{id}"),
                format!("#{id} {}", super::run_name(run)),
            )
            .detail(format!(
                "{}, {}",
                cx.text(super::mode_key(run.mode)),
                ui::utc_stamp(run.finished_ms)
            ))
            .trail(ui::text::data(
                t,
                run.score()
                    .map_or_else(|| cx.text("ui.none").to_string(), pct),
            ))
            .selected(st.chosen_run == Some(id))
            .on_press(move |s: &mut App, _| s.bench.choose_run(id))
        })
        .collect();
    col()
        .key("bench-runs-list")
        .w_full()
        .h_full()
        .child(ui::rail_head(
            cx,
            "bench-runs-head",
            cx.text("bench.tab.runs"),
            [],
        ))
        .child(ui::rail_list(
            cx,
            "bench-runs-table",
            cx.text("bench.tab.runs"),
            rows,
        ))
}

fn case_cols(words: &Strings) -> Vec<grid::Col<'_>> {
    vec![
        grid::Col::fill(words.get("bench.col.case"), 140.0),
        grid::Col::text(words.get("bench.col.result"), 96.0),
        grid::Col::text(words.get("bench.col.ended_by"), 104.0).drops(3),
        grid::Col::num(words.get("bench.col.cost"), 84.0).drops(1),
        grid::Col::num(words.get("ui.time"), 80.0).drops(2),
    ]
}

fn result_words(cx: &Cx, c: &CaseResult) -> (String, Tone) {
    let (passed, ran) = c.passed_of_ran();
    let said = |key: &str| cx.text(key).to_string();
    let tally = |key: &str| cx.format(key, &[("passed", &passed), ("ran", &ran)]);
    if !c.scored {
        match c.attempts.first() {
            Some(a) if a.findings > 0 || a.matches > 0 => (
                cx.format(
                    "bench.result.matched",
                    &[("matches", &a.matches), ("findings", &a.findings)],
                ),
                Tone::Neutral,
            ),
            _ => (said("bench.result.view_only"), Tone::Neutral),
        }
    } else if !c.setup_error.is_empty() {
        (said("bench.result.did_not_start"), Tone::Warning)
    } else if ran == 0 {
        (said("bench.result.not_run"), Tone::Neutral)
    } else if c.solved() {
        (tally("bench.result.solved"), Tone::Success)
    } else {
        (tally("bench.result.failed"), Tone::Danger)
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
            cx.text("bench.run_none.title"),
            Some(cx.text("bench.run_none.body")),
            None,
        );
    };
    let inner = width - 2.0 * tk.inset;
    let (solved, scored) = run.solved_cases();
    let (passed, ran) = run.passed_attempts();
    let of = |done: usize, all: usize| cx.format("bench.of", &[("done", &done), ("all", &all)]);
    let facts = [
        (
            cx.text("bench.fact.score"),
            run.score()
                .map_or_else(|| cx.text("ui.none").to_string(), pct),
        ),
        (cx.text("bench.fact.solved"), of(solved, scored)),
        (cx.text("bench.fact.passed"), of(passed, ran)),
        (cx.text("bench.col.cost"), usd(run.cost_usd())),
        (cx.text("ui.time"), duration(run.wall_ms())),
        (cx.text("bench.field.tokens"), run.tokens().to_string()),
        (
            cx.text("bench.fact.model"),
            if run.config.model.is_empty() {
                cx.text("bench.fact.unknown").to_string()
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
        .child(ui::text::caption(t, cx.text("bench.not_comparable")).color(t.colors.warning));
    if run.stopped {
        body = body.child(toned(
            cx,
            "bench-run-stopped",
            cx.text("bench.run.stopped_note"),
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
        body = body.child(ui::text::caption(t, cx.text("bench.run.no_cases")));
    } else {
        body = body.child(heading(cx, cx.text("bench.tab.cases"), None));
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
            let (words, tone) = result_words(cx, c);
            let ended = c
                .attempts
                .iter()
                .find(|a| !a.passed)
                .or(c.attempts.last())
                .map_or(String::new(), |a| cx.text(super::stop_key(a)).to_string());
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
                        label: cx.text("bench.run.cases_label").to_string(),
                        cols: case_cols,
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
            heading(cx, cx.text("bench.attempt.setup_failed"), None),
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
            heading(cx, cx.text("bench.attempt.title"), None),
            fact(
                cx,
                "bench-attempt-wb-score",
                cx.text("bench.attempt.matched"),
                cx.format(
                    "bench.attempt.matched_value",
                    &[
                        ("matches", &a.matches),
                        ("findings", &a.findings),
                        ("f1", &format!("{:.1}%", a.fraction * 100.0)),
                    ],
                ),
            ),
            fact(
                cx,
                "bench-attempt-wb-end",
                cx.text("bench.attempt.ended"),
                a.error.clone(),
            ),
        ];
    }
    if !case.scored {
        return vec![note(
            "bench-attempt-view-only",
            cx.text("bench.attempt.view_only").to_string(),
        )];
    }
    let Some(attempt) = case
        .attempts
        .get(app.bench.chosen_attempt)
        .or(case.attempts.first())
    else {
        return vec![note(
            "bench-attempt-not-run",
            cx.text("bench.attempt.not_run").to_string(),
        )];
    };
    let picker = (case.attempts.len() > 1).then(|| {
        ui::segmented(
            "bench-attempt-pick",
            cx.text("bench.attempt.title"),
            (1..=case.attempts.len()).map(|n| n.to_string()),
        )
        .selected(Some(app.bench.chosen_attempt.min(case.attempts.len() - 1)))
        .on_select(|s: &mut App, _, i| s.bench.chosen_attempt = i)
        .build(cx)
    });
    let verdict = cx.text(if attempt.passed {
        "bench.attempt.passed"
    } else {
        "bench.attempt.not_passed"
    });
    let count = |key: &str, n: usize| cx.plural(key, n as f64, &[("count", &n)]);
    let mut rows = vec![
        fact(
            cx,
            "bench-attempt-result",
            cx.text("bench.col.result"),
            format!(
                "{verdict}: {}",
                cx.text(super::stop_key(attempt)).to_lowercase()
            ),
        ),
        fact(
            cx,
            "bench-attempt-work",
            cx.text("bench.attempt.work"),
            cx.format(
                "bench.attempt.work_value",
                &[
                    ("steps", &count("bench.count.steps", attempt.turns)),
                    ("calls", &count("bench.count.calls", attempt.tool_calls)),
                    ("tokens", &attempt.tokens()),
                ],
            ),
        ),
        fact(
            cx,
            "bench-attempt-spend",
            cx.text("bench.attempt.spend"),
            format!("{}, {}", usd(attempt.cost_usd), duration(attempt.wall_ms)),
        ),
    ];
    for (key, label, value) in [
        (
            "bench-attempt-target",
            cx.text("bench.attempt.target"),
            &case.target,
        ),
        (
            "bench-attempt-error",
            cx.text("bench.attempt.problem"),
            &attempt.error,
        ),
        (
            "bench-attempt-answer",
            cx.text("bench.grader.answer"),
            &attempt.answer,
        ),
        (
            "bench-attempt-expected",
            cx.text("bench.attempt.expected"),
            &case.expected,
        ),
    ] {
        if !value.is_empty() {
            rows.push(fact(cx, key, label, value.clone()));
        }
    }
    vec![
        heading(cx, cx.text("bench.attempt.title"), picker),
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
        return ui::text::caption(cx.theme(), cx.text("bench.attempt.no_conversation")).w_full();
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
        cx.text("bench.dialog.what"),
        [
            cx.text("bench.dialog.agent"),
            cx.text("bench.dialog.replay"),
        ],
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
                 label: &str,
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
        cell(
            "bench-run-reps",
            cx.text("bench.field.repetitions"),
            &d.repetitions,
            |d, v| d.repetitions = v,
        )
    };
    let prices = || {
        [
            cell(
                "bench-run-price-in",
                cx.text("bench.dialog.input_price"),
                &d.price_in,
                |d, v| d.price_in = v,
            ),
            cell(
                "bench-run-price-out",
                cx.text("bench.dialog.output_price"),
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
            let model = ui::select("bench-run-model", cx.text("bench.fact.model"))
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
                form::field(
                    cx,
                    "bench-run-model-row",
                    cx.text("bench.fact.model"),
                    model,
                ),
            ));
            summary = match &launch::plan(app, d.only_chosen) {
                None => cx.text("bench.dialog.no_benchmark").to_string(),
                Some((ids, missing)) => {
                    let name = st.chosen_import().map_or("", |i| i.manifest.name.as_str());
                    let cases = cx.plural(
                        "bench.count.scored",
                        ids.len() as f64,
                        &[("count", &ids.len())],
                    );
                    let mut s = format!("{name}: {cases}.");
                    if *missing > 0 {
                        s.push(' ');
                        s.push_str(&cx.format("bench.dialog.missing", &[("count", missing)]));
                    }
                    s
                }
            };
            if providers.is_empty() {
                summary.push(' ');
                summary.push_str(cx.text("bench.run.no_model"));
            }
            switches.push(
                ui::switch("bench-run-only-chosen", cx.text("bench.dialog.only_chosen"))
                    .on(d.only_chosen)
                    .on_change(|s: &mut App, _, on| {
                        if let Some(d) = s.bench.dialog.as_mut() {
                            d.only_chosen = on;
                        }
                    })
                    .build(cx),
            );
            switches.push(
                ui::switch(
                    "bench-run-start-targets",
                    cx.text("bench.dialog.start_targets"),
                )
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
                cell(
                    "bench-run-steps",
                    cx.text("bench.field.steps"),
                    &d.max_turns,
                    |d, v| d.max_turns = v,
                ),
                cell(
                    "bench-run-tokens",
                    cx.text("bench.field.tokens"),
                    &d.max_tokens,
                    |d, v| d.max_tokens = v,
                ),
                cell(
                    "bench-run-timeout",
                    cx.text("bench.dialog.time_limit"),
                    &d.timeout,
                    |d, v| d.timeout = v,
                ),
                cell(
                    "bench-run-cost",
                    cx.text("bench.dialog.cost_cap"),
                    &d.max_cost,
                    |d, v| d.max_cost = v,
                ),
                cell(
                    "bench-run-budget-usd",
                    cx.text("bench.dialog.run_budget"),
                    &d.run_budget_usd,
                    |d, v| d.run_budget_usd = v,
                ),
                sized(
                    form::Width::Medium,
                    "bench-run-budget-tokens",
                    cx.text("bench.dialog.run_tokens"),
                    &d.run_budget_tokens,
                    |d, v| d.run_budget_tokens = v,
                ),
            ]);
            cells.extend(prices());
        }
        Mode::Replay => {
            let suite = ui::select("bench-run-suite", cx.text("bench.dialog.suite"))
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
                None => ui::text::caption(t, cx.text("bench.dialog.loading")),
                Some([]) => {
                    summary = cx.text("bench.dialog.no_turns").to_string();
                    ui::text::caption(t, cx.text("ui.none"))
                }
                Some(list) => ui::select("bench-run-session", cx.text("bench.mode.recording"))
                    .options(list.iter().map(|s| {
                        format!(
                            "{}, {}",
                            s.model,
                            cx.plural("bench.count.turns", s.turns as f64, &[("count", &s.turns)])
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
            };
            cells.push((
                form::Width::Medium,
                form::field(
                    cx,
                    "bench-run-suite-row",
                    cx.text("bench.dialog.suite"),
                    suite,
                ),
            ));
            cells.push((
                form::Width::Medium,
                form::field(
                    cx,
                    "bench-run-session-row",
                    cx.text("bench.mode.recording"),
                    recording,
                ),
            ));
            cells.push(sized(
                form::Width::Medium,
                "bench-run-reps",
                cx.text("bench.field.repetitions"),
                &d.repetitions,
                |d, v| d.repetitions = v,
            ));
            cells.extend(prices());
        }
    }
    let help = cx.text(if replay {
        "bench.dialog.replay_help"
    } else {
        "bench.dialog.agent_help"
    });
    let mut dialog = ui::dialog("bench-new-run-dialog", cx.text("bench.new_run"))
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
    let mut label = cx.text("ui.run");
    let mut warnings = Vec::new();
    if let Some(e) = &d.error {
        warnings.push(toned(cx, "bench-run-error", e.clone(), t.colors.danger));
    }
    if d.mode == Mode::Agent
        && let Some(e) = launch::estimate(app, d)
    {
        let budget = match (e.budget_usd > 0.0, e.budget_tokens > 0) {
            (true, true) => cx.format(
                "bench.dialog.budget_both",
                &[
                    ("cost", &usd(e.budget_usd)),
                    ("tokens", &super::tokens(e.budget_tokens)),
                ],
            ),
            (true, false) => usd(e.budget_usd),
            _ => cx.format(
                "bench.dialog.tokens",
                &[("tokens", &super::tokens(e.budget_tokens))],
            ),
        };
        let attempts = cx.plural(
            "bench.count.attempts",
            e.attempts as f64,
            &[("count", &e.attempts)],
        );
        summary.push(' ');
        summary.push_str(&cx.format(
            "bench.dialog.worst",
            &[
                ("cost", &usd(e.worst_usd)),
                ("tokens", &super::tokens(e.worst_tokens)),
                ("attempts", &attempts),
                ("budget", &budget),
            ],
        ));
        if e.over() {
            let asked = launch::confirmed(d, &e);
            if asked {
                label = cx.text("bench.dialog.run_anyway");
            }
            warnings.push(toned(
                cx,
                "bench-run-over-budget",
                cx.text(if asked {
                    "bench.dialog.over_asked"
                } else {
                    "bench.dialog.over"
                }),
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

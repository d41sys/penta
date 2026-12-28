//! Bench & Eval: scores a model as a security agent on cases from external benchmarks.
//!
//! - **Cases**: import a benchmark (XBOW, NYU CTF, Cybench, InterCode, an Inspect task, or a
//!   `bench-manifest/v1` file) into cases with a target, an expected outcome and limits. A case
//!   graded by something Penta cannot run is listed and left out of every score.
//! - **Runs**: each case and attempt is the real agent loop in Act mode, in a scope of that
//!   case's host and port, with a store and working folder of its own, stopped at the cost
//!   cap. Penta starts no containers: the user runs the target and gives its address. A
//!   recorded model session can also be replayed against a built-in suite. Runs are kept in
//!   the workspace.
//! - **Compare**: two runs side by side: score, cost, time, each case, and the conversations
//!   of a chosen case.
//! - **Inspect AI**: import and export of Inspect eval logs, the Tier-2 plugins and the
//!   workflow.
//!
//! Results are not comparable to published scores: prompts, tools and limits differ.

mod cases;
mod compare;
mod inspect;
mod launch;
mod runs;
mod stats;
mod store;
mod templates;
mod vgrid;

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use weft::{Act, Cx, El, col};
use workflow::{
    Attempt, AttemptStop, BenchManifest, BenchRun, CaseScorer, ImportFormat, ImportReport, RunMode,
};

use crate::App;
use crate::panes::Pane;
use ui::{self, Size};

/// The dialogs' width.
const DIALOG_W: f32 = 560.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BenchTab {
    #[default]
    Runs,
    Cases,
    Compare,
    Inspect,
}

impl BenchTab {
    fn index(self) -> usize {
        match self {
            Self::Runs => 0,
            Self::Cases => 1,
            Self::Compare => 2,
            Self::Inspect => 3,
        }
    }

    fn from_index(idx: usize) -> Self {
        match idx {
            1 => Self::Cases,
            2 => Self::Compare,
            3 => Self::Inspect,
            _ => Self::Runs,
        }
    }
}

/// A run under way: stopping it is a flag the runner looks at before each attempt and while one
/// goes on.
struct Running {
    pub stop: Arc<AtomicBool>,
    pub done: usize,
    pub total: usize,
    pub spent_usd: f64,
    pub current: String,
}

impl Drop for Running {
    /// Leaving the workspace ends the run.
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

/// An imported benchmark.
struct Imported {
    pub manifest: Arc<BenchManifest>,
    pub format: ImportFormat,
    pub skipped: Vec<workflow::SkippedItem>,
    pub view_only: usize,
    pub truncated: bool,
}

impl Imported {
    fn of(report: ImportReport) -> Self {
        Self {
            manifest: Arc::new(report.manifest),
            format: report.format,
            skipped: report.skipped,
            view_only: report.view_only,
            truncated: report.truncated,
        }
    }
}

#[derive(Default)]
pub struct State {
    loaded: bool,
    tab: BenchTab,
    /// Where each split's divider was left.
    splits: ui::Splits,

    // Runs
    runs: Vec<BenchRun>,
    next_id: u64,
    /// The saved runs are being read.
    loading: bool,
    saving: store::Saving,
    chosen_run: Option<u64>,
    chosen_case: Option<String>,
    chosen_attempt: usize,
    running: Option<Running>,
    run_error: Option<String>,
    dialog: Option<runs::RunDialog>,

    // Cases
    imports: Vec<Imported>,
    chosen_import: Option<usize>,
    chosen_manifest_case: Option<usize>,
    import_draft: cases::ImportDraft,
    /// The address of every case that needs one and has none of its own.
    base_url: String,
    /// An address typed for one case.
    case_urls: BTreeMap<String, String>,

    // Compare
    compare: compare::State,
    stats: stats::State,
    inspect: inspect::State,
}

impl State {
    fn run(&self, id: u64) -> Option<&BenchRun> {
        self.runs.iter().find(|r| r.id == id)
    }

    fn chosen(&self) -> Option<&BenchRun> {
        self.run(self.chosen_run?)
    }

    fn chosen_import(&self) -> Option<&Imported> {
        self.imports.get(self.chosen_import?)
    }

    /// Chooses run `id` and, in it, the first case that was not solved (else the first case).
    fn choose_run(&mut self, id: u64) {
        let Some(run) = self.run(id) else {
            return;
        };
        self.chosen_case = run
            .cases
            .iter()
            .find(|c| c.scored && !c.solved())
            .or(run.cases.first())
            .map(|c| c.case_id.clone());
        self.chosen_attempt = 0;
        self.chosen_run = Some(id);
    }

    /// Adds a finished run: numbered, chosen, the oldest dropped past the limit.
    fn push_run(&mut self, mut run: BenchRun) -> u64 {
        self.next_id += 1;
        run.id = self.next_id;
        workflow::fit_transcripts(&mut run);
        let id = run.id;
        self.runs.push(run);
        if self.runs.len() > workflow::MAX_RUNS {
            self.runs.remove(0);
        }
        self.choose_run(id);
        self.compare.runs_changed(&self.runs);
        self.stats.clear();
        id
    }

    fn delete_run(&mut self, id: u64) {
        self.runs.retain(|r| r.id != id);
        if self.chosen_run == Some(id) {
            self.chosen_run = self.runs.last().map(|r| r.id);
            self.chosen_case = None;
            if let Some(next) = self.chosen_run {
                self.choose_run(next);
            }
        }
        self.compare.runs_changed(&self.runs);
        self.stats.clear();
    }
}

// ---- Lifecycle ------------------------------------------------------------------------------

pub fn opened(app: &mut App, _act: &mut Act) {
    if app.bench.loaded {
        return;
    }
    app.bench.loaded = true;
    store::load(app);
    inspect::opened(app);
    if !app.agent.linked.loaded {
        crate::panes::agent::load_agent_settings(app);
    }
}

/// The header's sub-tabs (`panes::subtabs`).
pub fn subtabs(app: &App) -> Vec<ui::SubTab> {
    let labels = [
        app.text("bench.tab.runs"),
        app.text("bench.tab.cases"),
        app.text("bench.tab.compare"),
        "Inspect AI".to_string(),
    ];
    super::sections(
        "bench-tabs",
        labels.iter().map(String::as_str),
        app.bench.tab.index(),
    )
}

/// The header's sub-tab at `index` was chosen.
pub fn select_section(app: &mut App, index: usize) {
    app.bench.tab = BenchTab::from_index(index);
}

/// The island header's tools (`panes::header_actions`).
pub fn header_tools(app: &App, cx: &Cx) -> ui::HeaderTools<App> {
    let tools = ui::header_tools("bench-toolbar");
    match app.bench.tab {
        BenchTab::Runs => runs::header_tools(app, tools),
        BenchTab::Cases => cases::header_tools(app, cx, tools),
        BenchTab::Compare => compare::header_tools(app, cx, tools),
        BenchTab::Inspect => inspect::header_tools(app, tools),
    }
}

pub fn view(app: &App, cx: &Cx) -> El<App> {
    let root = col().key("bench-root").w_full().h_full();
    match app.bench.tab {
        BenchTab::Runs => root
            .child(runs::view(app, cx))
            .children(runs::dialog(app, cx)),
        BenchTab::Cases => root
            .child(cases::view(app, cx))
            .children(cases::import_dialog(app, cx))
            .children(runs::dialog(app, cx)),
        BenchTab::Compare => root
            .child(compare::view(app, cx))
            .children(stats::settings_dialog(app, cx)),
        BenchTab::Inspect => root.child(inspect::view(app, cx)),
    }
}

/// A split of this pane under its toolbar (stacked when compact), its divider kept in the
/// pane's state.
fn place(app: &App, cx: &Cx, key: &'static str) -> ui::Split {
    ui::split(
        key,
        cx.text("bench.resize_sides"),
        &app.bench.splits.get(key),
        (
            app.pane_width(cx, Pane::Bench),
            app.body_box(cx, Pane::Bench).1,
        ),
    )
    .stack(app.pane_size(cx, Pane::Bench) == Size::Compact)
}

/// What made a run.
fn mode_key(mode: RunMode) -> &'static str {
    match mode {
        RunMode::Agent => "bench.mode.agent",
        RunMode::Replay => "bench.mode.recording",
        RunMode::Imported => "bench.mode.inspect",
        RunMode::Whitebox => "bench.mode.whitebox",
    }
}

/// Why an attempt ended.
fn stop_key(attempt: &Attempt) -> &'static str {
    match attempt.stop {
        AttemptStop::GoalAchieved => "bench.stop.finished",
        AttemptStop::GoalImpossible => "bench.stop.gave_up",
        AttemptStop::Answered => "bench.stop.answered",
        AttemptStop::TurnLimit => "bench.stop.steps",
        AttemptStop::CostCap => "bench.stop.cost",
        AttemptStop::TokenCap => "bench.stop.tokens",
        AttemptStop::LoopAborted => "bench.stop.loop",
        AttemptStop::Timeout => "bench.stop.timeout",
        AttemptStop::Cancelled => "bench.stop.cancelled",
        AttemptStop::NoTarget => "bench.stop.no_target",
        AttemptStop::OutOfScope => "bench.stop.out_of_scope",
        AttemptStop::SetupFailed => "bench.stop.setup",
        AttemptStop::Recorded => "bench.stop.recorded",
        AttemptStop::RunBudget if !attempt.nothing_sent() => "bench.stop.budget_stopped",
        AttemptStop::RunBudget => "bench.stop.budget_not_run",
        AttemptStop::Error => "bench.stop.error",
    }
}

/// How a case is graded.
fn grader_key(scorer: &CaseScorer) -> &'static str {
    match scorer {
        CaseScorer::Flag { .. } => "bench.grader.flag",
        CaseScorer::Answer { .. } => "bench.grader.answer",
        CaseScorer::Subtasks { .. } => "bench.grader.subtasks",
        CaseScorer::Unsupported { .. } => "bench.grader.unsupported",
    }
}

/// A run's name: its suite and its model.
fn run_name(run: &BenchRun) -> String {
    crate::i18n::format(
        "bench.run_name",
        &[("suite", &run.suite), ("model", &run.config.model)],
    )
}

/// A count of tokens, grouped by thousands.
fn tokens(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

fn pct(v: f64) -> String {
    format!("{:.1}%", v * 100.0)
}

/// Dollars, with the cents a small run needs.
fn usd(v: f64) -> String {
    if v == 0.0 {
        "$0".to_string()
    } else if v < 0.01 {
        format!("${v:.5}")
    } else {
        format!("${v:.2}")
    }
}

/// A span of time as seconds, or minutes and seconds.
fn duration(ms: u64) -> String {
    let secs = ms as f64 / 1000.0;
    if secs < 60.0 {
        format!("{secs:.1} s")
    } else {
        format!("{} min {:02} s", ms / 60_000, ms / 1000 % 60)
    }
}

#[cfg(test)]
mod tests;

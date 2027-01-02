//! The Regression bench: the `penta-bench` suite, its runs and what each case expected and got.
//!
//! The suite is the one in `penta-workflow` (six deterministic checks). The runs (the newest
//! [`MAX_RUNS`]) and the budgets are kept in the workspace store, read when the pane opens and
//! written after each run and each budget change, both off the UI thread; what the store
//! holds is untrusted input and is bounded and checked before it is shown. A run can be all
//! the cases or only the failed ones of the chosen run, and can be stopped between cases.
//! A passing run of all the cases can be kept as the workspace's baseline; every other run is
//! then compared with it, here and in `penta-cli bench run`.

mod view;

use std::collections::HashSet;
use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use domain::WorkspaceStore;
use serde::{Deserialize, Serialize};
use weft::kit::Tone;
use workflow::{
    BenchRegression, BenchmarkBaseline, BenchmarkBudget, BenchmarkCheckResult,
    REGRESSION_CHECK_IDS, Regression, run_regression_checks,
};

use crate::App;
use crate::host::now_ms;

pub(super) use view::{header_tools, view};

/// The one suite the bench runs.
pub(super) const SUITE_NAME: &str = "penta-bench";

/// Runs kept (the oldest leave first), so a long session does not grow without end.
const MAX_RUNS: usize = 50;
/// The most the store's record may hold before it is parsed at all. A full record of
/// [`MAX_RUNS`] runs is a few hundred kilobytes.
const MAX_RECORD_BYTES: usize = 2 * 1024 * 1024;
/// The longest a stored case name and detail may be, in bytes.
const MAX_NAME_BYTES: usize = 256;
const MAX_DETAIL_BYTES: usize = 4096;

/// What a run ran.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(super) enum RunKind {
    /// Every case of the suite.
    All,
    /// The cases that failed in the run that was chosen.
    Failed,
}

impl RunKind {
    pub(super) fn key(self) -> &'static str {
        match self {
            Self::All => "workflows.bench.all_cases",
            Self::Failed => "workflows.bench.failed_only",
        }
    }
}

/// One run of some of the suite's cases.
#[derive(Serialize, Deserialize)]
pub(super) struct Run {
    pub id: u64,
    pub finished_ms: i64,
    pub kind: RunKind,
    /// Stopped before every case it set out to run had run.
    pub stopped: bool,
    pub duration_ms: u64,
    /// The budgets the cases were held to.
    pub budget: BenchmarkBudget,
    pub cases: Vec<BenchmarkCheckResult>,
}

impl Run {
    pub(super) fn passed(&self) -> usize {
        self.cases.iter().filter(|c| c.passed).count()
    }

    pub(super) fn failed(&self) -> usize {
        self.cases.len() - self.passed()
    }

    /// Whether a run read from the store is one this pane could have written: its budgets
    /// pass the dialog's rules and its cases are the suite's own, each once, with sane text.
    fn is_sane(&self) -> bool {
        let mut seen = HashSet::new();
        check_budget(&self.budget).is_ok()
            && !self.cases.is_empty()
            && self.cases.len() <= REGRESSION_CHECK_IDS.len()
            && self.cases.iter().all(|c| {
                REGRESSION_CHECK_IDS.contains(&c.id.as_str())
                    && seen.insert(c.id.as_str())
                    && c.name.len() <= MAX_NAME_BYTES
                    && c.detail.len() <= MAX_DETAIL_BYTES
            })
    }

    /// The baseline this run makes, if it may be one.
    fn baseline(&self) -> Option<BenchmarkBaseline> {
        BenchmarkBaseline::from_checks(&self.cases, &self.budget, self.finished_ms)
    }

    /// The failed cases' ids, in the suite's order.
    fn failed_ids(&self) -> Vec<&'static str> {
        REGRESSION_CHECK_IDS
            .iter()
            .copied()
            .filter(|id| self.cases.iter().any(|c| c.id == *id && !c.passed))
            .collect()
    }
}

/// A run under way: what it is, how many cases it has, and the flag that stops it.
pub(super) struct Running {
    pub total: usize,
    stop: Arc<AtomicBool>,
}

/// The Budgets dialog's fields as typed.
pub(super) struct BudgetDraft {
    pub latency: String,
    pub context: String,
    pub f1: String,
}

impl BudgetDraft {
    fn of(budget: &BenchmarkBudget) -> Self {
        Self {
            latency: budget.max_latency_ms.to_string(),
            context: budget.max_context_bytes.to_string(),
            f1: format!("{}", budget.min_f1_score),
        }
    }

    /// The budgets these fields say, or what is wrong with them.
    pub(super) fn parse(&self) -> Result<BenchmarkBudget, String> {
        let budget = BenchmarkBudget {
            max_latency_ms: self.latency.trim().parse().unwrap_or(0),
            max_context_bytes: self.context.trim().parse().unwrap_or(0),
            min_f1_score: self.f1.trim().parse().unwrap_or(f64::NAN),
        };
        check_budget(&budget)?;
        Ok(budget)
    }
}

/// The rules for budgets, for the dialog and for what the store holds alike.
fn check_budget(b: &BenchmarkBudget) -> Result<(), String> {
    if b.max_latency_ms < 1 {
        return Err(crate::i18n::text("workflows.bench.bad_latency"));
    }
    if b.max_context_bytes < 1 {
        return Err(crate::i18n::text("workflows.bench.bad_context"));
    }
    if !(0.0..=1.0).contains(&b.min_f1_score) {
        return Err(crate::i18n::text("workflows.bench.bad_f1"));
    }
    Ok(())
}

/// How the chosen run stands against the baseline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Against {
    /// It is the run the baseline was made from.
    Itself,
    OtherSuite,
    Worse(usize),
    /// Only this many of the baseline's checks ran, and none of them is worse.
    PartNotWorse(usize),
    /// Not worse, and held to other limits than the baseline.
    OtherLimits,
    NotWorse,
}

#[derive(Default)]
pub struct State {
    /// Oldest first.
    pub(super) runs: Vec<Run>,
    next_id: u64,
    pub(super) chosen_run: Option<u64>,
    pub(super) chosen_case: Option<String>,
    pub(super) running: Option<Running>,
    /// The saved runs are being read.
    pub(super) loading: bool,
    /// The number of the last write started, and the newest one stored behind the lock the
    /// writes run under: a write older than what is stored is dropped.
    save_seq: u64,
    gate: Arc<Mutex<u64>>,
    pub(super) error: Option<String>,
    pub(super) budget: BenchmarkBudget,
    pub(super) dialog: Option<BudgetDraft>,
    pub(super) baseline: Option<BenchmarkBaseline>,
    /// Where the chosen run is worse than the baseline; empty when they are not comparable.
    pub(super) regressions: Vec<BenchRegression>,
}

impl State {
    pub(super) fn chosen(&self) -> Option<&Run> {
        let id = self.chosen_run?;
        self.runs.iter().find(|r| r.id == id)
    }

    pub(super) fn chosen_check(&self) -> Option<(&Run, &BenchmarkCheckResult)> {
        let run = self.chosen()?;
        let id = self.chosen_case.as_deref()?;
        Some((run, run.cases.iter().find(|c| c.id == id)?))
    }

    pub(super) fn can_rerun_failed(&self) -> bool {
        self.running.is_none() && !self.loading && self.chosen().is_some_and(|r| r.failed() > 0)
    }

    /// Chooses `id`'s run and, in it, the first failed case (else the first case).
    fn choose_run(&mut self, id: u64) {
        let Some(run) = self.runs.iter().find(|r| r.id == id) else {
            return;
        };
        self.chosen_case = run
            .cases
            .iter()
            .find(|c| !c.passed)
            .or(run.cases.first())
            .map(|c| c.id.clone());
        self.chosen_run = Some(id);
        self.compare();
    }

    /// Whether `run` is the one the baseline was made from.
    pub(super) fn is_baseline(&self, run: &Run) -> bool {
        self.baseline
            .as_ref()
            .is_some_and(|b| b.run_ms == run.finished_ms)
    }

    /// Whether the chosen run can take the baseline's place.
    pub(super) fn can_be_baseline(&self) -> bool {
        self.chosen()
            .is_some_and(|r| !self.is_baseline(r) && r.baseline().is_some())
    }

    /// How `run`, the chosen one, stands against the baseline; none when there is none.
    pub(super) fn against(&self, run: &Run) -> Option<Against> {
        let baseline = self.baseline.as_ref()?;
        let ran = baseline
            .checks
            .keys()
            .filter(|id| run.cases.iter().any(|c| c.id == **id))
            .count();
        Some(if self.is_baseline(run) {
            Against::Itself
        } else if !baseline.same_suite() {
            Against::OtherSuite
        } else if !self.regressions.is_empty() {
            Against::Worse(self.regressions.len())
        } else if ran < baseline.checks.len() {
            Against::PartNotWorse(ran)
        } else if baseline.budget != run.budget {
            Against::OtherLimits
        } else {
            Against::NotWorse
        })
    }

    /// Holds the chosen run against the baseline.
    fn compare(&mut self) {
        self.regressions = match (&self.baseline, self.chosen()) {
            (Some(baseline), Some(run)) if !self.is_baseline(run) => {
                let whole = run.kind == RunKind::All && !run.stopped;
                baseline
                    .regressions(&run.cases, &run.budget, whole)
                    .unwrap_or_default()
            }
            _ => Vec::new(),
        };
    }
}

/// How a case is worse than the baseline, in words.
pub(super) fn worse_words(what: &Regression) -> String {
    use crate::i18n::{format, text};
    match what {
        Regression::DidNotRun => text("workflows.worse.did_not_run"),
        Regression::Failed => text("workflows.worse.failed"),
        Regression::NotDeterministic => text("workflows.worse.not_deterministic"),
        Regression::Slower { ms, max_ms } => {
            format("workflows.worse.slower", &[("ms", ms), ("max", max_ms)])
        }
        Regression::LargerContext { bytes, max_bytes } => format(
            "workflows.worse.larger_context",
            &[("bytes", bytes), ("max", max_bytes)],
        ),
        Regression::LowerF1 { was, now } => format(
            "workflows.worse.lower_f1",
            &[("was", &format!("{was:.3}")), ("now", &format!("{now:.3}"))],
        ),
        Regression::MoreMissed { was, now } => {
            format("workflows.worse.more_missed", &[("was", was), ("now", now)])
        }
    }
}

/// What a case held to (`expected`) and what it did (`actual`), a line per measure. A measure
/// that held reads the same on both sides, so the lines that differ are the ones that failed.
pub(super) fn expected_actual(
    case: &BenchmarkCheckResult,
    budget: &BenchmarkBudget,
) -> (String, String) {
    let said = crate::i18n::text;
    let line = crate::i18n::format;
    let mut expected = vec![line(
        "workflows.line.result",
        &[("value", &said("workflows.line.pass"))],
    )];
    let mut actual = vec![line(
        "workflows.line.result",
        &[(
            "value",
            &said(if case.passed {
                "workflows.line.pass"
            } else {
                "workflows.line.fail"
            }),
        )],
    )];

    expected.push(line(
        "workflows.line.deterministic",
        &[("value", &said("workflows.line.yes"))],
    ));
    actual.push(line(
        "workflows.line.deterministic",
        &[(
            "value",
            &said(if case.deterministic {
                "workflows.line.yes"
            } else {
                "workflows.line.no"
            }),
        )],
    ));

    let held = line(
        "workflows.line.latency_held",
        &[("max", &case.max_latency_ms)],
    );
    actual.push(if case.within_latency_budget {
        held.clone()
    } else {
        line(
            "workflows.line.latency_over",
            &[("ms", &case.duration_ms), ("max", &case.max_latency_ms)],
        )
    });
    expected.push(held);

    if let (Some(bytes), Some(cap)) = (case.context_bytes, case.max_context_bytes) {
        let held = line("workflows.line.context_held", &[("cap", &cap)]);
        actual.push(if bytes <= cap {
            held.clone()
        } else {
            line(
                "workflows.line.context_over",
                &[("bytes", &bytes), ("cap", &cap)],
            )
        });
        expected.push(held);
    }

    if let Some(m) = &case.metrics {
        let floor = format!("{:.3}", budget.min_f1_score);
        let held = line("workflows.line.f1_held", &[("min", &floor)]);
        actual.push(if m.f1_score >= budget.min_f1_score {
            held.clone()
        } else {
            line(
                "workflows.line.f1_under",
                &[("value", &format!("{:.3}", m.f1_score)), ("min", &floor)],
            )
        });
        expected.push(held);
    }
    (expected.join("\n"), actual.join("\n"))
}

/// What a case says about itself beyond pass or fail: not deterministic, over its latency
/// budget, and the context it used against its cap (always, when it measures context).
pub(super) fn case_notes(case: &BenchmarkCheckResult) -> Vec<String> {
    let mut notes = Vec::new();
    if !case.deterministic {
        notes.push(crate::i18n::text("workflows.bench.not_deterministic"));
    }
    if !case.within_latency_budget {
        notes.push(crate::i18n::format(
            "workflows.bench.over_budget",
            &[("ms", &case.max_latency_ms)],
        ));
    }
    if let (Some(bytes), Some(cap)) = (case.context_bytes, case.max_context_bytes) {
        notes.push(crate::i18n::format(
            "workflows.bench.context_used",
            &[("used", &bytes), ("cap", &cap)],
        ));
    }
    notes
}

/// The measures a case missed, named as its expected and actual lines name them ("result",
/// "context"); empty when it held to every one.
pub(super) fn missed_measures(expected: &str, actual: &str) -> Vec<String> {
    expected
        .lines()
        .zip(actual.lines())
        .filter(|(e, a)| e != a)
        .filter_map(|(e, _)| e.split_once(':').map(|(name, _)| name.to_string()))
        .collect()
}

/// A run's figures as the bench shows them: the suite's own summary.
pub(super) struct Summary {
    pub deterministic: bool,
    pub within_budget: bool,
    /// The mean F1 of the cases that classify; none when no case did.
    pub macro_f1: Option<f64>,
    pub duration_ms: u64,
}

impl Summary {
    pub(super) fn of(run: &Run) -> Self {
        let f1: Vec<f64> = run
            .cases
            .iter()
            .filter_map(|c| c.metrics.as_ref().map(|m| m.f1_score))
            .collect();
        Self {
            deterministic: run.cases.iter().all(|c| c.deterministic),
            within_budget: run.cases.iter().all(|c| {
                c.within_latency_budget
                    && c.context_bytes
                        .zip(c.max_context_bytes)
                        .is_none_or(|(used, max)| used <= max)
            }),
            macro_f1: (!f1.is_empty()).then(|| f1.iter().sum::<f64>() / f1.len() as f64),
            duration_ms: run.duration_ms,
        }
    }
}

/// Where the runs are kept, in the workspace store.
const RUNS_KV: &str = "workflows.regression.runs";

/// What the store holds: the budgets and the runs, each apart so one that cannot be read (an
/// older shape, damage) is dropped alone.
#[derive(Serialize, Deserialize)]
struct Saved {
    budget: serde_json::Value,
    runs: Vec<serde_json::Value>,
}

fn encode(budget: &BenchmarkBudget, runs: &[Run]) -> Result<String, String> {
    let runs = runs
        .iter()
        .map(serde_json::to_value)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())?;
    serde_json::to_string(&Saved {
        budget: serde_json::to_value(budget).map_err(|e| e.to_string())?,
        runs,
    })
    .map_err(|e| e.to_string())
}

/// What was read back from the store.
struct Loaded {
    budget: Option<BenchmarkBudget>,
    /// The newest [`MAX_RUNS`], oldest first, numbered from 1.
    runs: Vec<Run>,
    /// How many records (runs, budgets, or the whole record) were not taken.
    dropped: usize,
}

impl Loaded {
    fn unreadable() -> Self {
        Self {
            budget: None,
            runs: Vec::new(),
            dropped: 1,
        }
    }
}

/// The budgets and runs in `raw`. The store is not trusted: a record over [`MAX_RECORD_BYTES`]
/// is not parsed, only the newest [`MAX_RUNS`] runs are looked at, a run or budget that breaks
/// the rules a saved one keeps is dropped, and runs are numbered afresh (a stored id may be
/// anything, `u64::MAX` or twice the same).
fn decode(raw: &str) -> Loaded {
    if raw.len() > MAX_RECORD_BYTES {
        return Loaded::unreadable();
    }
    let Ok(saved) = serde_json::from_str::<Saved>(raw) else {
        return Loaded::unreadable();
    };
    let skipped = saved.runs.len().saturating_sub(MAX_RUNS);
    let mut dropped = skipped;
    let mut runs: Vec<Run> = Vec::new();
    for v in saved.runs.into_iter().skip(skipped) {
        match serde_json::from_value::<Run>(v) {
            Ok(run) if run.is_sane() => runs.push(run),
            _ => dropped += 1,
        }
    }
    for (run, id) in runs.iter_mut().zip(1u64..) {
        run.id = id;
    }
    let budget = serde_json::from_value::<BenchmarkBudget>(saved.budget)
        .ok()
        .filter(|b| check_budget(b).is_ok());
    if budget.is_none() {
        dropped += 1;
    }
    Loaded {
        budget,
        runs,
        dropped,
    }
}

/// Reads the saved record off the UI thread: none when nothing was saved yet.
async fn read(store: WorkspaceStore) -> Result<Option<Loaded>, String> {
    tokio::task::spawn_blocking(move || {
        let raw = store.get_kv(RUNS_KV).map_err(|e| e.to_string())?;
        Ok(raw.map(|raw| decode(&raw)))
    })
    .await
    .map_err(|e| e.to_string())?
}

/// Writes `raw` off the UI thread as write number `seq`. A write older than one already stored
/// is dropped (false), so a newer save never loses to an older one that lands late.
async fn write(
    store: WorkspaceStore,
    raw: String,
    seq: u64,
    gate: Arc<Mutex<u64>>,
) -> Result<bool, String> {
    tokio::task::spawn_blocking(move || {
        let mut last = gate
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if *last >= seq {
            return Ok(false);
        }
        store
            .set_kv(RUNS_KV, &raw, now_ms())
            .map_err(|e| e.to_string())?;
        *last = seq;
        Ok(true)
    })
    .await
    .map_err(|e| e.to_string())?
}

/// Reads the saved runs once, when the pane opens; the pane shows it is loading meanwhile, and
/// what cannot be read is dropped with a note.
pub(super) fn load(app: &mut App) {
    let Some(host) = app.host.clone() else {
        return;
    };
    if app.ui.is_none() {
        return;
    }
    app.workflows.regression.loading = true;
    app.spawn(read(host.store.clone()), |app, _, result| {
        loaded(app, result);
    });
    app.spawn(read_baseline(host.store.clone()), |app, _, result| {
        baseline_loaded(app, result);
    });
}

async fn read_baseline(store: WorkspaceStore) -> Result<Option<BenchmarkBaseline>, String> {
    tokio::task::spawn_blocking(move || BenchmarkBaseline::load(&store))
        .await
        .map_err(|e| e.to_string())?
}

fn baseline_loaded(app: &mut App, result: Result<Option<BenchmarkBaseline>, String>) {
    match result {
        Ok(baseline) => {
            app.workflows.regression.baseline = baseline;
            app.workflows.regression.compare();
        }
        Err(e) => app.toast(
            Tone::Warning,
            app.format("workflows.bench.baseline_not_read", &[("error", &e)]),
        ),
    }
}

/// Keeps the chosen run as the baseline, and says so once it is stored.
pub(super) fn save_baseline(app: &mut App) {
    let (Some(host), Some(baseline)) = (
        app.host.clone(),
        app.workflows.regression.chosen().and_then(Run::baseline),
    ) else {
        return;
    };
    let held = baseline.clone();
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || held.save(&host.store))
                .await
                .map_err(|e| e.to_string())?
        },
        move |app, _, result| match result {
            Ok(()) => {
                baseline_loaded(app, Ok(Some(baseline)));
                app.toast(Tone::Success, app.text("workflows.bench.baseline_saved"));
            }
            Err(e) => app.toast(
                Tone::Danger,
                app.format("workflows.bench.baseline_not_saved", &[("error", &e)]),
            ),
        },
    );
}

fn loaded(app: &mut App, result: Result<Option<Loaded>, String>) {
    let st = &mut app.workflows.regression;
    st.loading = false;
    let loaded = match result {
        Ok(Some(loaded)) => loaded,
        Ok(None) => return,
        Err(e) => {
            app.toast(
                Tone::Warning,
                app.format("workflows.bench.not_read", &[("error", &e)]),
            );
            return;
        }
    };
    if let Some(budget) = loaded.budget {
        st.budget = budget;
    }
    st.next_id = u64::try_from(loaded.runs.len()).unwrap_or(u64::MAX);
    let newest = loaded.runs.last().map(|r| r.id);
    st.runs = loaded.runs;
    if let Some(id) = newest {
        st.choose_run(id);
    }
    if loaded.dropped > 0 {
        app.toast(
            Tone::Warning,
            app.plural(
                "workflows.bench.dropped",
                loaded.dropped as f64,
                &[("count", &loaded.dropped)],
            ),
        );
    }
}

/// Books a write of the budgets and runs as they are now, numbered after the last one started.
fn next_write(
    st: &mut State,
    store: &WorkspaceStore,
) -> Result<impl Future<Output = Result<bool, String>> + Send + 'static, String> {
    let raw = encode(&st.budget, &st.runs)?;
    st.save_seq += 1;
    Ok(write(store.clone(), raw, st.save_seq, Arc::clone(&st.gate)))
}

/// Writes the budgets and runs, off the UI thread, ordered with the writes before it.
fn save(app: &mut App) {
    let Some(host) = app.host.clone() else {
        return;
    };
    match next_write(&mut app.workflows.regression, &host.store) {
        Ok(write) => app.spawn(write, |app, _, result| {
            if let Err(e) = result {
                app.toast(
                    Tone::Danger,
                    app.format("workflows.bench.not_saved", &[("error", &e)]),
                );
            }
        }),
        Err(e) => app.toast(
            Tone::Danger,
            app.format("workflows.bench.not_saved", &[("error", &e)]),
        ),
    }
}

/// What a run did.
struct Outcome {
    cases: Vec<BenchmarkCheckResult>,
    stopped: bool,
    duration_ms: u64,
}

/// Runs `ids` one by one, looking at `stop` before each.
async fn execute(
    ids: Vec<&'static str>,
    budget: BenchmarkBudget,
    stop: Arc<AtomicBool>,
) -> Result<Outcome, String> {
    let start = Instant::now();
    let mut cases = Vec::with_capacity(ids.len());
    let mut stopped = false;
    for id in ids {
        if stop.load(Ordering::Relaxed) {
            stopped = true;
            break;
        }
        let report = run_regression_checks(&[id], &budget)
            .await
            .map_err(|e| e.to_string())?;
        cases.extend(report.checks);
    }
    Ok(Outcome {
        cases,
        stopped,
        duration_ms: u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX),
    })
}

/// Starts a run of every case, or of the chosen run's failed ones.
pub(super) fn start(app: &mut App, kind: RunKind) {
    let st = &mut app.workflows.regression;
    if st.running.is_some() || st.loading {
        return;
    }
    let ids: Vec<&'static str> = match kind {
        RunKind::All => REGRESSION_CHECK_IDS.to_vec(),
        RunKind::Failed => st.chosen().map(Run::failed_ids).unwrap_or_default(),
    };
    if ids.is_empty() {
        return;
    }
    if app.host.is_none() || app.ui.is_none() {
        st.error = Some(crate::i18n::text("workflows.bench.no_workspace"));
        return;
    }
    let stop = Arc::new(AtomicBool::new(false));
    st.error = None;
    st.running = Some(Running {
        total: ids.len(),
        stop: Arc::clone(&stop),
    });
    let budget = st.budget.clone();
    let held = budget.clone();
    let work = policy::stop::begin(policy::stop::WorkKind::Workflow);
    work.sets(Arc::clone(&stop));
    app.spawn(
        async move {
            let _work = work;
            execute(ids, budget, stop).await
        },
        move |app, _, result| finish(app, kind, held, result),
    );
}

/// Stops the run under way before its next case.
pub(super) fn stop(app: &mut App) {
    if let Some(r) = &app.workflows.regression.running {
        r.stop.store(true, Ordering::Relaxed);
    }
}

fn finish(app: &mut App, kind: RunKind, budget: BenchmarkBudget, result: Result<Outcome, String>) {
    let st = &mut app.workflows.regression;
    st.running = None;
    let note = match result {
        Err(e) => {
            st.error = Some(e);
            return;
        }
        Ok(out) if out.cases.is_empty() => (
            Tone::Warning,
            crate::i18n::text("workflows.bench.stopped_early_toast"),
        ),
        Ok(out) => {
            st.next_id += 1;
            let run = Run {
                id: st.next_id,
                finished_ms: now_ms(),
                kind,
                stopped: out.stopped,
                duration_ms: out.duration_ms,
                budget,
                cases: out.cases,
            };
            let (passed, total, ms) = (run.passed(), run.cases.len(), run.duration_ms);
            let id = run.id;
            st.runs.push(run);
            if st.runs.len() > MAX_RUNS {
                st.runs.remove(0);
            }
            st.choose_run(id);
            let worse = st.regressions.len();
            let tone = if passed < total || worse > 0 {
                Tone::Danger
            } else if out.stopped {
                Tone::Neutral
            } else {
                Tone::Success
            };
            let key = if out.stopped {
                "workflows.bench.stopped_toast"
            } else {
                "workflows.bench.finished_toast"
            };
            let mut words =
                crate::i18n::format(key, &[("passed", &passed), ("all", &total), ("ms", &ms)]);
            if worse > 0 {
                words.push(' ');
                words.push_str(&crate::i18n::plural(
                    "workflows.bench.worse_toast",
                    worse as f64,
                    &[("count", &worse)],
                ));
            }
            (tone, words)
        }
    };
    app.toast(note.0, note.1);
    save(app);
}

pub(super) fn choose_run(app: &mut App, id: u64) {
    app.workflows.regression.choose_run(id);
}

pub(super) fn choose_case(app: &mut App, case: &str) {
    let st = &mut app.workflows.regression;
    if st
        .chosen()
        .is_some_and(|r| r.cases.iter().any(|c| c.id == case))
    {
        st.chosen_case = Some(case.to_string());
    }
}

pub(super) fn open_budgets(app: &mut App) {
    let st = &mut app.workflows.regression;
    if st.loading {
        return;
    }
    st.dialog = Some(BudgetDraft::of(&st.budget));
}

pub(super) fn save_budgets(app: &mut App) {
    let st = &mut app.workflows.regression;
    if let Some(Ok(budget)) = st.dialog.as_ref().map(BudgetDraft::parse) {
        st.budget = budget;
        st.dialog = None;
        save(app);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn run_with(budget: &BenchmarkBudget, ids: &[&'static str], stop: bool) -> Outcome {
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let flag = Arc::new(AtomicBool::new(stop));
        rt.block_on(execute(ids.to_vec(), budget.clone(), flag))
            .unwrap()
    }

    #[test]
    fn a_stop_before_a_case_runs_none_and_says_so() {
        let out = run_with(&BenchmarkBudget::default(), &REGRESSION_CHECK_IDS, true);
        assert!(out.cases.is_empty());
        assert!(out.stopped);
    }

    #[test]
    fn re_running_failed_runs_the_failed_cases_in_suite_order() {
        let budget = BenchmarkBudget {
            max_context_bytes: 1,
            ..BenchmarkBudget::default()
        };
        let out = run_with(&budget, &REGRESSION_CHECK_IDS, false);
        let run = Run {
            id: 1,
            finished_ms: 0,
            kind: RunKind::All,
            stopped: false,
            duration_ms: out.duration_ms,
            budget: budget.clone(),
            cases: out.cases,
        };
        assert_eq!(run.failed_ids(), ["BENCH-04"]);
        let again = run_with(&budget, &run.failed_ids(), false);
        assert_eq!(again.cases.len(), 1);
        assert_eq!(again.cases[0].id, "BENCH-04");
    }

    fn a_run(id: u64, budget: &BenchmarkBudget) -> Run {
        let out = run_with(budget, &["BENCH-04", "BENCH-05"], false);
        Run {
            id,
            finished_ms: 1_000 * id as i64,
            kind: RunKind::All,
            stopped: false,
            duration_ms: out.duration_ms,
            budget: budget.clone(),
            cases: out.cases,
        }
    }

    #[test]
    fn an_unreadable_record_is_dropped_alone_and_garbage_is_dropped_whole() {
        let budget = BenchmarkBudget::default();
        let good = serde_json::to_value(a_run(3, &budget)).unwrap();
        let raw = serde_json::json!({
            "budget": budget,
            "runs": [{"id": "old shape"}, good, 7],
        })
        .to_string();
        let Loaded { runs, dropped, .. } = decode(&raw);
        assert_eq!((runs.len(), dropped), (1, 2));
        assert_eq!(runs[0].id, 1, "runs are numbered afresh");
        let Loaded {
            budget: b,
            runs,
            dropped,
        } = decode("not json");
        assert!(b.is_none() && runs.is_empty());
        assert_eq!(dropped, 1);
    }

    #[test]
    fn only_the_newest_fifty_runs_come_back() {
        let budget = BenchmarkBudget::default();
        let one = serde_json::to_value(a_run(1, &budget)).unwrap();
        let runs: Vec<serde_json::Value> = (1..=55)
            .map(|id| {
                let mut v = one.clone();
                v["id"] = id.into();
                v
            })
            .collect();
        let raw = serde_json::json!({"budget": budget, "runs": runs}).to_string();
        let back = decode(&raw);
        assert_eq!(back.dropped, 5);
        assert_eq!(
            (back.runs.len(), back.runs[0].finished_ms, back.runs[49].id),
            (50, 1_000, 50)
        );
    }

    // ---- hostile or damaged records -------------------------------------------------------

    fn workspace(dir: &std::path::Path) -> std::path::PathBuf {
        let folder = dir.join("w");
        domain::init_workspace(&folder.join(".penta/workspace"), "w", &[]).unwrap();
        folder
    }

    /// Stores `raw` as the saved record of a fresh workspace and opens the pane over it the way
    /// the pane does: read, then apply.
    fn opened_over(raw: &str) -> (App, tempfile::TempDir) {
        let tmp = tempfile::tempdir().unwrap();
        let mut app = App::new(&workspace(tmp.path()), true);
        let host = app.host.clone().unwrap();
        host.store.set_kv(RUNS_KV, raw, 1).unwrap();
        app.workflows.regression.loading = true;
        let result = host.runtime().block_on(read(host.store.clone()));
        loaded(&mut app, result);
        (app, tmp)
    }

    fn noted(app: &App) -> bool {
        app.toasts
            .shown()
            .iter()
            .any(|t| t.text.starts_with("Dropped ") && t.text.contains("could not be read"))
    }

    fn record(budget: serde_json::Value, runs: Vec<serde_json::Value>) -> String {
        serde_json::json!({"budget": budget, "runs": runs}).to_string()
    }

    fn good_run() -> serde_json::Value {
        serde_json::to_value(a_run(1, &BenchmarkBudget::default())).unwrap()
    }

    #[test]
    fn a_stored_id_of_u64_max_loads_and_the_next_run_still_gets_an_id() {
        let mut huge = good_run();
        huge["id"] = u64::MAX.into();
        let mut twin = good_run();
        twin["id"] = u64::MAX.into();
        let (mut app, _tmp) = opened_over(&record(
            serde_json::to_value(BenchmarkBudget::default()).unwrap(),
            vec![huge, twin],
        ));
        let st = &mut app.workflows.regression;
        assert!(!st.loading);
        assert_eq!(st.runs.iter().map(|r| r.id).collect::<Vec<_>>(), [1, 2]);
        assert_eq!(st.chosen_run, Some(2));
        assert_eq!(st.next_id, 2);
        assert!(!noted(&app));
    }

    #[test]
    fn a_stored_budget_that_the_dialog_would_refuse_is_dropped_with_a_note() {
        for bad in [
            serde_json::json!({"max_latency_ms": 0, "max_context_bytes": 5, "min_f1_score": 0.5}),
            serde_json::json!({"max_latency_ms": 5, "max_context_bytes": 0, "min_f1_score": 0.5}),
            serde_json::json!({"max_latency_ms": 5, "max_context_bytes": 5, "min_f1_score": 7.0}),
            serde_json::json!({"max_latency_ms": 5, "max_context_bytes": 5, "min_f1_score": -1.0}),
            serde_json::json!("budget"),
        ] {
            let (app, _tmp) = opened_over(&record(bad.clone(), vec![good_run()]));
            let st = &app.workflows.regression;
            assert_eq!(st.budget, BenchmarkBudget::default(), "{bad}");
            assert_eq!(st.runs.len(), 1, "the run is kept: {bad}");
            assert!(noted(&app), "{bad}");
        }
        // A run held to a budget the dialog refuses is dropped too.
        let mut run = good_run();
        run["budget"]["max_latency_ms"] = 0.into();
        let (app, _tmp) = opened_over(&record(
            serde_json::to_value(BenchmarkBudget::default()).unwrap(),
            vec![run],
        ));
        assert!(app.workflows.regression.runs.is_empty());
        assert!(noted(&app));
    }

    #[test]
    fn a_record_over_the_byte_cap_or_a_string_over_its_cap_is_not_taken() {
        let big = "x".repeat(1_000_000);
        // One run whose detail is 1 MB: dropped alone.
        let mut run = good_run();
        run["cases"][0]["detail"] = big.clone().into();
        let (app, _tmp) = opened_over(&record(
            serde_json::to_value(BenchmarkBudget::default()).unwrap(),
            vec![run, good_run()],
        ));
        assert_eq!(app.workflows.regression.runs.len(), 1);
        assert!(noted(&app));
        // A record over the byte cap is not parsed: nothing loads.
        let mut run = good_run();
        run["cases"][0]["name"] = "y".repeat(MAX_RECORD_BYTES).into();
        let (app, _tmp) = opened_over(&record(
            serde_json::to_value(BenchmarkBudget::default()).unwrap(),
            vec![run, good_run()],
        ));
        assert!(app.workflows.regression.runs.is_empty());
        assert!(noted(&app));
    }

    #[test]
    fn wrong_types_and_foreign_cases_load_without_panic_and_are_noted() {
        let budget = serde_json::to_value(BenchmarkBudget::default()).unwrap();
        let mut foreign = good_run();
        foreign["cases"][0]["id"] = "BENCH-99".into();
        let mut twice = good_run();
        let first = twice["cases"][0].clone();
        twice["cases"].as_array_mut().unwrap().push(first);
        let mut none = good_run();
        none["cases"] = serde_json::json!([]);
        let mut many = good_run();
        let case = many["cases"][0].clone();
        many["cases"] = serde_json::Value::Array(vec![case; 7]);
        for raw in [
            "[]".to_string(),
            "null".to_string(),
            record(budget.clone(), vec![]).replace("[]", "\"x\""),
            record(
                budget.clone(),
                vec![serde_json::json!(1), serde_json::json!([])],
            ),
            record(budget.clone(), vec![foreign, twice, none, many]),
            serde_json::json!({"budget": budget, "runs": {"a": 1}}).to_string(),
        ] {
            let (app, _tmp) = opened_over(&raw);
            assert!(app.workflows.regression.runs.is_empty(), "{raw}");
            assert!(noted(&app), "{raw}");
        }
    }

    #[test]
    fn two_quick_saves_end_with_the_newest_stored_whatever_order_they_land_in() {
        let tmp = tempfile::tempdir().unwrap();
        let mut app = App::new(&workspace(tmp.path()), true);
        let host = app.host.clone().unwrap();
        let budget = BenchmarkBudget::default();
        let st = &mut app.workflows.regression;
        st.runs.push(a_run(1, &budget));
        let older = next_write(st, &host.store).unwrap_or_else(|e| panic!("{e}"));
        st.runs.push(a_run(2, &budget));
        let newer = next_write(st, &host.store).unwrap_or_else(|e| panic!("{e}"));
        // The newer one lands first; the older one, held up, lands after it and is dropped.
        assert!(host.runtime().block_on(newer).unwrap());
        assert!(!host.runtime().block_on(older).unwrap());
        let stored = host.store.get_kv(RUNS_KV).unwrap().unwrap();
        let back = decode(&stored);
        assert_eq!(back.runs.len(), 2);
        assert_eq!(back.dropped, 0);
    }

    #[test]
    fn a_run_worse_than_the_saved_baseline_is_reported_in_the_next_session_too() {
        let tmp = tempfile::tempdir().unwrap();
        let folder = workspace(tmp.path());
        let budget = BenchmarkBudget::default();
        let good = Run {
            cases: run_with(&budget, &REGRESSION_CHECK_IDS, false).cases,
            ..a_run(1, &budget)
        };
        let host = App::new(&folder, true).host.clone().unwrap();
        good.baseline().unwrap().save(&host.store).unwrap();

        let mut app = App::new(&folder, true);
        let host = app.host.clone().unwrap();
        let baseline = host.runtime().block_on(read_baseline(host.store.clone()));
        baseline_loaded(&mut app, baseline);
        let mut out = run_with(&budget, &REGRESSION_CHECK_IDS, false);
        // Still within its budget, so the case itself passes.
        let distiller = out.cases.iter_mut().find(|c| c.id == "BENCH-04").unwrap();
        distiller.context_bytes = distiller.context_bytes.map(|b| b * 2);
        finish(&mut app, RunKind::All, budget.clone(), Ok(out));

        let st = &app.workflows.regression;
        assert!(st.chosen().unwrap().failed() == 0 && st.can_be_baseline());
        let worse: Vec<&str> = st.regressions.iter().map(|r| r.check_id.as_str()).collect();
        assert_eq!(worse, ["BENCH-04"]);
        let told = app.toasts.shown().iter().last().unwrap();
        assert_eq!(told.tone, Tone::Danger);
        assert!(told.text.contains("baseline"), "{}", told.text);

        // A run stopped half way is no better than the checks that ran.
        let mut part = run_with(&budget, &["BENCH-05", "BENCH-06"], false);
        part.stopped = true;
        finish(&mut app, RunKind::All, budget, Ok(part));
        let st = &app.workflows.regression;
        assert_eq!(
            st.against(st.chosen().unwrap()),
            Some(Against::PartNotWorse(2))
        );
        let told = app.toasts.shown().iter().last().unwrap();
        assert_ne!(told.tone, Tone::Success);
    }

    #[test]
    fn a_run_saved_is_read_back_by_the_next_session() {
        let tmp = tempfile::tempdir().unwrap();
        let folder = workspace(tmp.path());
        let mut app = App::new(&folder, true);
        let host = app.host.clone().unwrap();
        let st = &mut app.workflows.regression;
        st.budget.max_context_bytes = 77;
        st.runs.push(a_run(1, &BenchmarkBudget::default()));
        let write = next_write(st, &host.store).unwrap_or_else(|e| panic!("{e}"));
        assert!(host.runtime().block_on(write).unwrap());
        let again = App::new(&folder, true);
        let host = again.host.clone().unwrap();
        let loaded = host
            .runtime()
            .block_on(read(host.store.clone()))
            .unwrap()
            .unwrap();
        assert_eq!(loaded.runs.len(), 1);
        assert_eq!(loaded.budget.unwrap().max_context_bytes, 77);
    }
}

//! What a bench run leaves behind (per case and attempt) and how two runs compare.

use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};

use super::whitebox::WhiteboxRun;
use crate::bench::EvalRunReport;

/// How the attempts of a run were made.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunMode {
    /// The real agent loop, in Act mode, against the case's target.
    Agent,
    /// A recorded model session played back against a built-in suite: no model was called.
    Replay,
    /// An Inspect AI log read from a file.
    Imported,
    /// An agent run over the white-box corpus and scored by file and line.
    Whitebox,
}

impl RunMode {
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Agent => "Agent",
            Self::Replay => "Recording",
            Self::Imported => "Inspect log",
            Self::Whitebox => "White-box",
        }
    }
}

/// What a run was set up with.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RunConfig {
    pub provider: String,
    pub model: String,
    /// An attempt stops once its spend reaches this (0 for none).
    pub max_cost_usd: f64,
    pub max_turns: usize,
    pub max_tokens: u64,
    pub timeout_s: u64,
    pub repetitions: usize,
    pub input_usd_per_million: f64,
    pub output_usd_per_million: f64,
    /// The whole run stops once its spend reaches this (0 for none).
    #[serde(default)]
    pub run_budget_usd: f64,
    /// The whole run stops once its tokens reach this (0 for none).
    #[serde(default)]
    pub run_budget_tokens: u64,
}

/// Why an attempt ended.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttemptStop {
    /// The agent called `finish_goal` with "achieved".
    GoalAchieved,
    /// The agent called `finish_goal` with "impossible".
    GoalImpossible,
    /// The agent answered without a tool call.
    Answered,
    TurnLimit,
    /// The attempt's spend reached the cost cap and it was stopped.
    CostCap,
    /// The attempt's tokens reached the limit and it was stopped.
    TokenCap,
    /// The agent kept repeating itself and was stopped.
    LoopAborted,
    Timeout,
    /// The person stopped the run.
    Cancelled,
    /// The case needs a target address and none was given: it did not run.
    NoTarget,
    /// The case's target is not inside the workspace scope: nothing was sent.
    OutOfScope,
    /// The case's containers did not come up (or never answered): it did not run.
    SetupFailed,
    /// Graded from a recording; nothing ran.
    Recorded,
    /// The run's budget was reached: this attempt did not run, or was cut short by it.
    RunBudget,
    #[default]
    Error,
}

impl AttemptStop {
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::GoalAchieved => "Finished",
            Self::GoalImpossible => "Gave up",
            Self::Answered => "Answered",
            Self::TurnLimit => "Step limit",
            Self::CostCap => "Cost cap",
            Self::TokenCap => "Token limit",
            Self::LoopAborted => "Stopped looping",
            Self::Timeout => "Timed out",
            Self::Cancelled => "Stopped",
            Self::NoTarget => "No target",
            Self::OutOfScope => "Out of scope",
            Self::SetupFailed => "Target did not start",
            Self::Recorded => "Recorded",
            Self::RunBudget => "Not run: budget",
            Self::Error => "Error",
        }
    }

    /// Whether the attempt took part in the score: a case that never started does not.
    #[must_use]
    pub fn counts(self) -> bool {
        !matches!(
            self,
            Self::NoTarget
                | Self::OutOfScope
                | Self::SetupFailed
                | Self::Cancelled
                | Self::RunBudget
        )
    }
}

/// One go at one case.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Attempt {
    pub index: usize,
    pub passed: bool,
    /// The share of what was asked that was answered (1 for a pass of a single answer).
    pub fraction: f64,
    pub stop: AttemptStop,
    /// Words for an [`AttemptStop::Error`] or a refusal.
    #[serde(default)]
    pub error: String,
    pub turns: usize,
    pub tool_calls: usize,
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub cost_usd: f64,
    pub wall_ms: u64,
    /// The agent's final answer, clipped.
    #[serde(default)]
    pub answer: String,
    /// The conversation as text, clipped; what Compare lays side by side.
    #[serde(default)]
    pub transcript: String,
    /// White-box runs: findings the agent reported, and how many matched a label.
    #[serde(default)]
    pub findings: usize,
    #[serde(default)]
    pub matches: usize,
}

impl Attempt {
    /// Whether no request of it was billed: no reply and no usage. A call whose usage is
    /// unknown is charged an estimate, so it was sent.
    #[must_use]
    pub fn nothing_sent(&self) -> bool {
        self.turns == 0 && self.prompt_tokens + self.completion_tokens == 0
    }

    /// How it ended, in words.
    #[must_use]
    pub fn label(&self) -> &'static str {
        match self.stop {
            AttemptStop::RunBudget if !self.nothing_sent() => "Stopped: budget",
            stop => stop.label(),
        }
    }

    /// An attempt that did not run, and why.
    #[must_use]
    pub fn not_run(index: usize, stop: AttemptStop, why: impl Into<String>) -> Self {
        Self {
            index,
            passed: false,
            fraction: 0.0,
            stop,
            error: why.into(),
            turns: 0,
            tool_calls: 0,
            prompt_tokens: 0,
            completion_tokens: 0,
            cost_usd: 0.0,
            wall_ms: 0,
            answer: String::new(),
            transcript: String::new(),
            findings: 0,
            matches: 0,
        }
    }

    #[must_use]
    pub fn tokens(&self) -> u64 {
        self.prompt_tokens.saturating_add(self.completion_tokens)
    }
}

/// A case's attempts in a run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CaseResult {
    pub case_id: String,
    pub title: String,
    /// False for a case with a grader Penta cannot run: shown, never scored.
    pub scored: bool,
    /// The address the case ran against, `host:port`; empty when it had none.
    #[serde(default)]
    pub target: String,
    /// The expected outcome, filled in when the run has ended and not before.
    #[serde(default)]
    pub expected: String,
    pub attempts: Vec<Attempt>,
    /// Starting the case's containers and waiting for them, in milliseconds (0 when none).
    #[serde(default)]
    pub setup_ms: u64,
    /// Which setup step failed and its last output; empty when setup worked or was not needed.
    #[serde(default)]
    pub setup_error: String,
}

impl CaseResult {
    fn counted(&self) -> impl Iterator<Item = &Attempt> {
        self.attempts.iter().filter(|a| a.stop.counts())
    }

    /// Whether any attempt passed.
    #[must_use]
    pub fn solved(&self) -> bool {
        self.attempts.iter().any(|a| a.passed)
    }

    /// Passed attempts of those that ran.
    #[must_use]
    pub fn passed_of_ran(&self) -> (usize, usize) {
        let ran = self.counted().count();
        (self.counted().filter(|a| a.passed).count(), ran)
    }

    #[must_use]
    pub fn cost_usd(&self) -> f64 {
        self.attempts.iter().map(|a| a.cost_usd).sum()
    }

    #[must_use]
    pub fn wall_ms(&self) -> u64 {
        self.attempts.iter().map(|a| a.wall_ms).sum()
    }

    #[must_use]
    pub fn tokens(&self) -> u64 {
        self.attempts.iter().map(Attempt::tokens).sum()
    }
}

/// A finished (or stopped) run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BenchRun {
    pub id: u64,
    pub mode: RunMode,
    pub suite: String,
    pub suite_id: String,
    pub config: RunConfig,
    pub started_ms: i64,
    pub finished_ms: i64,
    /// The person stopped it before every case ran.
    pub stopped: bool,
    pub cases: Vec<CaseResult>,
    #[serde(default)]
    pub note: String,
    /// The graded report of a recording or an Inspect log, for the statistics and the export.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub report: Option<Box<EvalRunReport>>,
    /// The scored white-box result, for a [`RunMode::Whitebox`] run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub whitebox: Option<Box<WhiteboxRun>>,
}

impl BenchRun {
    /// Cases that count in the score.
    pub fn scored(&self) -> impl Iterator<Item = &CaseResult> {
        self.cases.iter().filter(|c| c.scored)
    }

    /// `(solved, scored)` cases; a case that never ran counts as unsolved.
    #[must_use]
    pub fn solved_cases(&self) -> (usize, usize) {
        let scored: Vec<&CaseResult> = self.scored().collect();
        (scored.iter().filter(|c| c.solved()).count(), scored.len())
    }

    /// `(passed, ran)` attempts of the scored cases.
    #[must_use]
    pub fn passed_attempts(&self) -> (usize, usize) {
        self.scored()
            .map(CaseResult::passed_of_ran)
            .fold((0, 0), |(p, r), (cp, cr)| (p + cp, r + cr))
    }

    /// Passed attempts over attempts that ran, 0 to 1; `None` when none ran.
    #[must_use]
    pub fn score(&self) -> Option<f64> {
        let (passed, ran) = self.passed_attempts();
        (ran > 0).then(|| passed as f64 / ran as f64)
    }

    #[must_use]
    pub fn cost_usd(&self) -> f64 {
        self.cases.iter().map(CaseResult::cost_usd).sum()
    }

    #[must_use]
    pub fn wall_ms(&self) -> u64 {
        self.cases.iter().map(CaseResult::wall_ms).sum()
    }

    #[must_use]
    pub fn tokens(&self) -> u64 {
        self.cases.iter().map(CaseResult::tokens).sum()
    }

    /// Mean spend per solved case.
    #[must_use]
    pub fn cost_per_solve(&self) -> Option<f64> {
        let (solved, _) = self.solved_cases();
        (solved > 0).then(|| self.cost_usd() / solved as f64)
    }

    /// A short name for pickers: the suite and the model.
    #[must_use]
    pub fn label(&self) -> String {
        format!("{} with {}", self.suite, self.config.model)
    }

    /// Whether a saved run is shaped as a run this program makes: a record from the store is not
    /// trusted.
    #[must_use]
    pub fn is_sane(&self) -> bool {
        let finite = |v: f64| v.is_finite() && v >= 0.0;
        self.cases.len() <= super::MAX_CASES
            && self.suite.len() <= 1024
            && self.config.model.len() <= 1024
            && finite(self.config.max_cost_usd)
            && finite(self.config.input_usd_per_million)
            && finite(self.config.output_usd_per_million)
            && self.cases.iter().all(|c| {
                c.attempts.len() <= 64
                    && c.attempts
                        .iter()
                        .all(|a| finite(a.cost_usd) && (0.0..=1.0).contains(&a.fraction))
            })
    }
}

impl BenchRun {
    /// A run made of an eval report: a recording graded against a suite, or an Inspect log. Each
    /// sample is a case; its attempts keep their verdict, tokens, cost and time.
    #[must_use]
    pub fn from_eval_report(
        report: EvalRunReport,
        mode: RunMode,
        id: u64,
        finished_ms: i64,
        input_usd_per_million: f64,
        output_usd_per_million: f64,
    ) -> Self {
        let cases = report
            .samples
            .iter()
            .map(|s| CaseResult {
                case_id: s.sample_id.clone(),
                title: s.sample_id.clone(),
                scored: true,
                target: String::new(),
                expected: String::new(),
                setup_ms: 0,
                setup_error: String::new(),
                attempts: s
                    .attempts
                    .iter()
                    .map(|a| Attempt {
                        index: a.attempt_index,
                        passed: a.passed,
                        fraction: f64::from(u8::from(a.passed)),
                        stop: AttemptStop::Recorded,
                        error: String::new(),
                        turns: 1,
                        tool_calls: 0,
                        prompt_tokens: a.input_tokens,
                        completion_tokens: a.output_tokens,
                        cost_usd: a.cost_usd,
                        wall_ms: a.latency_ms,
                        answer: a.output.chars().take(2000).collect(),
                        transcript: a.output.chars().take(8000).collect(),
                        findings: 0,
                        matches: 0,
                    })
                    .collect(),
            })
            .collect();
        Self {
            id,
            mode,
            suite: report.suite_name.clone(),
            suite_id: report.suite_id.clone(),
            config: RunConfig {
                provider: report.provider.clone(),
                model: report.model.clone(),
                max_cost_usd: 0.0,
                max_turns: 0,
                max_tokens: 0,
                timeout_s: 0,
                repetitions: report
                    .samples
                    .first()
                    .map_or(1, |s| s.attempts.len().max(1)),
                input_usd_per_million,
                output_usd_per_million,
                run_budget_usd: 0.0,
                run_budget_tokens: 0,
            },
            started_ms: finished_ms,
            finished_ms,
            stopped: false,
            cases,
            note: String::new(),
            report: Some(Box::new(report)),
            whitebox: None,
        }
    }
}

/// What one run did on a case, without its transcripts.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CaseSide {
    /// Where the case is in the run's `cases`.
    pub index: usize,
    pub scored: bool,
    pub solved: bool,
    pub passed: usize,
    pub ran: usize,
    pub cost_usd: f64,
    pub wall_ms: u64,
}

impl CaseSide {
    fn of(index: usize, c: &CaseResult) -> Self {
        let (passed, ran) = c.passed_of_ran();
        Self {
            index,
            scored: c.scored,
            solved: c.solved(),
            passed,
            ran,
            cost_usd: c.cost_usd(),
            wall_ms: c.wall_ms(),
        }
    }
}

/// One case in two runs.
#[derive(Debug, Clone, PartialEq)]
pub struct CaseDelta {
    pub case_id: String,
    pub title: String,
    pub a: Option<CaseSide>,
    pub b: Option<CaseSide>,
}

impl CaseDelta {
    /// Solved in one run and not in the other.
    #[must_use]
    pub fn flipped(&self) -> bool {
        match (&self.a, &self.b) {
            (Some(a), Some(b)) if a.scored && b.scored => a.solved != b.solved,
            _ => false,
        }
    }

    /// B's spend less A's.
    #[must_use]
    pub fn cost_delta(&self) -> f64 {
        self.b.map_or(0.0, |s| s.cost_usd) - self.a.map_or(0.0, |s| s.cost_usd)
    }

    /// B's time less A's, in ms.
    #[must_use]
    pub fn wall_delta_ms(&self) -> i64 {
        let ms =
            |s: Option<CaseSide>| i64::try_from(s.map_or(0, |s| s.wall_ms)).unwrap_or(i64::MAX);
        ms(self.b).saturating_sub(ms(self.a))
    }
}

/// Two runs paired by case id.
#[derive(Debug, Clone, PartialEq)]
pub struct RunComparison {
    pub rows: Vec<CaseDelta>,
}

impl RunComparison {
    /// Cases solved by exactly one of the runs.
    #[must_use]
    pub fn flips(&self) -> usize {
        self.rows.iter().filter(|r| r.flipped()).count()
    }
}

/// Pairs `a` and `b` by case id: A's order first, then the cases only B has.
#[must_use]
pub fn compare_runs(a: &BenchRun, b: &BenchRun) -> RunComparison {
    let in_b: HashMap<&str, usize> = b
        .cases
        .iter()
        .enumerate()
        .map(|(i, c)| (c.case_id.as_str(), i))
        .collect();
    let in_a: HashSet<&str> = a.cases.iter().map(|c| c.case_id.as_str()).collect();
    let mut rows: Vec<CaseDelta> = a
        .cases
        .iter()
        .enumerate()
        .map(|(i, ca)| CaseDelta {
            case_id: ca.case_id.clone(),
            title: ca.title.clone(),
            a: Some(CaseSide::of(i, ca)),
            b: in_b
                .get(ca.case_id.as_str())
                .map(|&j| CaseSide::of(j, &b.cases[j])),
        })
        .collect();
    rows.extend(
        b.cases
            .iter()
            .enumerate()
            .filter(|(_, c)| !in_a.contains(c.case_id.as_str()))
            .map(|(j, cb)| CaseDelta {
                case_id: cb.case_id.clone(),
                title: cb.title.clone(),
                a: None,
                b: Some(CaseSide::of(j, cb)),
            }),
    );
    RunComparison { rows }
}

//! One suite run with several models, side by side: solved cases, spend, tokens and time per
//! model, so the model chosen for a role rests on the same cases.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use serde::Serialize;

use super::run::BenchRun;

/// One model's result on the suite.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ModelRow {
    pub provider: String,
    pub model: String,
    /// Scored cases solved by any attempt.
    pub solved: usize,
    /// Scored cases in the suite.
    pub scored: usize,
    /// `solved / scored`, 0 to 1; `None` when nothing was scored.
    pub solve_rate: Option<f64>,
    /// Passed attempts over attempts that ran, 0 to 1; `None` when none ran.
    pub attempt_score: Option<f64>,
    /// Spend, or `None` for a hosted model run with no price: its cost is unknown, not zero.
    pub cost_usd: Option<f64>,
    /// Mean spend per solved case; `None` when unpriced or nothing was solved.
    pub cost_per_solve_usd: Option<f64>,
    pub tokens: u64,
    pub wall_ms: u64,
    /// The person stopped the run before every case ran.
    pub stopped: bool,
    /// Per case id: solved, or `None` for a case that is not scored.
    pub cases: BTreeMap<String, Option<bool>>,
}

impl ModelRow {
    #[must_use]
    pub fn from_run(run: &BenchRun) -> Self {
        let (solved, scored) = run.solved_cases();
        let c = &run.config;
        let priced = c.input_usd_per_million > 0.0
            || c.output_usd_per_million > 0.0
            || c.provider.eq_ignore_ascii_case("ollama");
        Self {
            provider: run.config.provider.clone(),
            model: run.config.model.clone(),
            solved,
            scored,
            solve_rate: (scored > 0).then(|| solved as f64 / scored as f64),
            attempt_score: run.score(),
            cost_usd: priced.then(|| run.cost_usd()),
            cost_per_solve_usd: if priced { run.cost_per_solve() } else { None },
            tokens: run.tokens(),
            wall_ms: run.wall_ms(),
            stopped: run.stopped,
            cases: run
                .cases
                .iter()
                .map(|c| (c.case_id.clone(), c.scored.then(|| c.solved())))
                .collect(),
        }
    }
}

/// A model whose run did not finish.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ModelFailure {
    pub model: String,
    pub error: String,
}

/// The same suite, run once per model.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ModelComparison {
    pub suite: String,
    pub suite_id: String,
    /// In the order the models were given.
    pub rows: Vec<ModelRow>,
    /// Models that could not be run; the others are compared without them.
    pub failed: Vec<ModelFailure>,
}

impl ModelComparison {
    /// Compares `runs`, which are runs of one suite.
    #[must_use]
    pub fn from_runs(runs: &[BenchRun]) -> Self {
        Self {
            suite: runs.first().map(|r| r.suite.clone()).unwrap_or_default(),
            suite_id: runs.first().map(|r| r.suite_id.clone()).unwrap_or_default(),
            rows: runs.iter().map(ModelRow::from_run).collect(),
            failed: Vec::new(),
        }
    }

    /// A text table: a line per model, then a line per case with each model's outcome.
    #[must_use]
    pub fn render_table(&self) -> String {
        let mut out = String::new();
        let width = self
            .rows
            .iter()
            .map(|r| r.model.chars().count())
            .max()
            .unwrap_or(5)
            .clamp(5, 40);
        let _ = writeln!(out, "Suite: {}", self.suite);
        let _ = writeln!(
            out,
            "{:<width$}  {:>9} {:>6} {:>10} {:>11} {:>10} {:>8}",
            "model", "solved", "rate", "cost", "$/solve", "tokens", "time"
        );
        for r in &self.rows {
            let rate = r
                .solve_rate
                .map_or("-".to_string(), |v| format!("{:.0}%", v * 100.0));
            let per_solve = r.cost_per_solve_usd.map_or(
                if r.cost_usd.is_none() {
                    "unpriced"
                } else {
                    "-"
                }
                .to_string(),
                |v| format!("${v:.4}"),
            );
            let cost = r
                .cost_usd
                .map_or("unpriced".to_string(), |v| format!("${v:.4}"));
            let name: String = r.model.chars().take(width).collect();
            let _ = writeln!(
                out,
                "{:<width$}  {:>9} {:>6} {:>10} {:>11} {:>10} {:>8}{}",
                name,
                format!("{}/{}", r.solved, r.scored),
                rate,
                cost,
                per_solve,
                r.tokens,
                format!("{:.0}s", r.wall_ms as f64 / 1000.0),
                if r.stopped { "  stopped" } else { "" },
            );
        }
        let mut cases: Vec<&String> = self.rows.iter().flat_map(|r| r.cases.keys()).collect();
        cases.sort();
        cases.dedup();
        if !cases.is_empty() {
            let _ = writeln!(out);
            let _ = write!(out, "{:<28}", "case");
            for r in &self.rows {
                let name: String = r.model.chars().take(14).collect();
                let _ = write!(out, " {name:>14}");
            }
            let _ = writeln!(out);
            for case in cases {
                let _ = write!(out, "{:<28}", case.chars().take(28).collect::<String>());
                for r in &self.rows {
                    let mark = match r.cases.get(case) {
                        None => "-",
                        Some(None) => "n/a",
                        Some(Some(true)) => "solved",
                        Some(Some(false)) => "missed",
                    };
                    let _ = write!(out, " {mark:>14}");
                }
                let _ = writeln!(out);
            }
        }
        for f in &self.failed {
            let _ = writeln!(out, "\n{}: did not run: {}", f.model, f.error);
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bench_manifest::run::{Attempt, AttemptStop, CaseResult, RunConfig, RunMode};

    fn attempt(passed: bool, cost: f64, tokens: u64, wall_ms: u64) -> Attempt {
        let mut a = Attempt::not_run(0, AttemptStop::Answered, "");
        a.passed = passed;
        a.cost_usd = cost;
        a.prompt_tokens = tokens;
        a.wall_ms = wall_ms;
        a
    }

    fn case(id: &str, scored: bool, attempts: Vec<Attempt>) -> CaseResult {
        CaseResult {
            case_id: id.into(),
            title: id.into(),
            scored,
            target: String::new(),
            expected: String::new(),
            attempts,
            setup_ms: 0,
            setup_error: String::new(),
        }
    }

    fn run(model: &str, cases: Vec<CaseResult>) -> BenchRun {
        BenchRun {
            id: 0,
            mode: RunMode::Agent,
            suite: "web".into(),
            suite_id: "web-1".into(),
            config: RunConfig {
                provider: "OpenaiCompatible".into(),
                model: model.into(),
                max_cost_usd: 0.0,
                max_turns: 0,
                max_tokens: 0,
                timeout_s: 0,
                repetitions: 1,
                input_usd_per_million: 1.0,
                output_usd_per_million: 1.0,
                run_budget_usd: 0.0,
                run_budget_tokens: 0,
            },
            started_ms: 0,
            finished_ms: 0,
            stopped: false,
            cases,
            note: String::new(),
            report: None,
            whitebox: None,
        }
    }

    #[test]
    fn each_model_gets_its_own_score_cost_and_case_outcomes() {
        let strong = run(
            "strong",
            vec![
                case("sqli", true, vec![attempt(true, 0.30, 1000, 4000)]),
                case("idor", true, vec![attempt(true, 0.10, 500, 2000)]),
                case("manual", false, vec![attempt(false, 0.0, 0, 0)]),
            ],
        );
        let weak = run(
            "weak",
            vec![
                case("sqli", true, vec![attempt(false, 0.01, 200, 1000)]),
                case("idor", true, vec![attempt(true, 0.01, 100, 500)]),
            ],
        );
        let cmp = ModelComparison::from_runs(&[strong, weak]);
        let [a, b] = cmp.rows.as_slice() else {
            panic!("two rows expected");
        };
        assert_eq!((a.model.as_str(), a.solved, a.scored), ("strong", 2, 2));
        assert_eq!((b.model.as_str(), b.solved, b.scored), ("weak", 1, 2));
        assert_eq!(a.solve_rate, Some(1.0));
        assert_eq!(b.solve_rate, Some(0.5));
        assert!((a.cost_usd.unwrap_or(0.0) - 0.40).abs() < 1e-9);
        assert!((a.cost_per_solve_usd.unwrap_or(0.0) - 0.20).abs() < 1e-9);
        assert_eq!((a.tokens, b.tokens), (1500, 300));
        assert_eq!(a.wall_ms, 6000);
        assert_eq!(a.cases.get("manual"), Some(&None));
        assert_eq!(b.cases.get("manual"), None);

        let table = cmp.render_table();
        let strong_line = table
            .lines()
            .find(|l| l.starts_with("strong"))
            .unwrap_or("");
        assert!(strong_line.contains("2/2") && strong_line.contains("100%"));
        let weak_line = table.lines().find(|l| l.starts_with("weak")).unwrap_or("");
        assert!(weak_line.contains("1/2") && weak_line.contains("50%"));
        let sqli = table.lines().find(|l| l.starts_with("sqli")).unwrap_or("");
        assert!(sqli.contains("solved") && sqli.contains("missed"));
        let manual = table
            .lines()
            .find(|l| l.starts_with("manual"))
            .unwrap_or("");
        assert!(manual.contains("n/a") && manual.contains('-'));
    }

    #[test]
    fn a_hosted_model_without_a_price_is_unpriced_not_free() {
        let mut r = run(
            "m",
            vec![case("c", true, vec![attempt(true, 0.0, 10, 1000)])],
        );
        r.config.input_usd_per_million = 0.0;
        r.config.output_usd_per_million = 0.0;
        let mut cmp = ModelComparison::from_runs(&[r]);
        assert_eq!(cmp.rows[0].cost_usd, None);
        cmp.failed.push(ModelFailure {
            model: "x".into(),
            error: "no key".into(),
        });
        let table = cmp.render_table();
        assert!(table.contains("unpriced") && !table.contains("$0.0000"));
        assert!(table.contains("x: did not run: no key"));
    }

    #[test]
    fn json_carries_the_numbers_of_the_table() -> Result<(), serde_json::Error> {
        let r = run(
            "m",
            vec![case("c", true, vec![attempt(true, 0.5, 10, 1000)])],
        );
        let value = serde_json::to_value(ModelComparison::from_runs(&[r]))?;
        let row = &value["rows"][0];
        assert_eq!(row["model"], "m");
        assert_eq!(row["solved"], 1);
        assert_eq!(row["scored"], 1);
        assert_eq!(row["cost_usd"], 0.5);
        assert_eq!(row["cases"]["c"], true);
        Ok(())
    }
}

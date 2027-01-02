//! The run of `penta-bench` a workspace keeps, and how a later run is worse than it.

use std::collections::BTreeMap;
use std::fmt;

use domain::WorkspaceStore;
use serde::{Deserialize, Serialize};

use super::{BenchmarkBudget, BenchmarkCheckResult, REGRESSION_CHECK_IDS};

/// The suite this build runs, by the hash of its source: the corpora are written in it.
fn suite() -> String {
    blake3::hash(include_bytes!("suite.rs"))
        .to_hex()
        .to_string()
}

/// Where a workspace keeps its baseline, for the desktop and the CLI alike.
const BASELINE_KV: &str = "workflows.regression.baseline";
/// The most a stored baseline may hold before it is parsed: one is under a kilobyte.
const MAX_BASELINE_BYTES: usize = 64 * 1024;
/// A check is slower than its baseline past three times the baseline's time, and never under
/// this: what a busy computer adds to a check of a few milliseconds says nothing.
const LATENCY_FLOOR_MS: u64 = 250;

/// What one check did in the baseline run, as the worst a later run may do.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CheckBaseline {
    pub min_f1: Option<f64>,
    pub max_false_negatives: Option<usize>,
    pub max_latency_ms: u64,
    pub max_context_bytes: Option<usize>,
}

/// A passing run of the whole suite that later runs are compared with.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BenchmarkBaseline {
    /// When the run it was made from finished.
    pub run_ms: i64,
    /// The suite it ran, as [`suite`] names it.
    suite: String,
    /// What the run was held to.
    pub budget: BenchmarkBudget,
    pub checks: BTreeMap<String, CheckBaseline>,
}

impl BenchmarkBaseline {
    /// The baseline a run of `checks` held to `budget` makes: none unless every check of the
    /// suite ran and passed under budgets no looser than the built-in ones, so that a lowered
    /// budget cannot hide a drop.
    #[must_use]
    pub fn from_checks(
        checks: &[BenchmarkCheckResult],
        budget: &BenchmarkBudget,
        run_ms: i64,
    ) -> Option<Self> {
        let built_in = BenchmarkBudget::default();
        let strict = budget.max_latency_ms <= built_in.max_latency_ms
            && budget.max_context_bytes <= built_in.max_context_bytes
            && budget.min_f1_score >= built_in.min_f1_score;
        let whole = REGRESSION_CHECK_IDS
            .iter()
            .all(|id| checks.iter().any(|c| c.id == *id && c.passed));
        (strict && whole).then(|| Self {
            run_ms,
            suite: suite(),
            budget: budget.clone(),
            checks: checks
                .iter()
                .map(|check| {
                    let held = CheckBaseline {
                        min_f1: check.metrics.as_ref().map(|m| m.f1_score),
                        max_false_negatives: check.metrics.as_ref().map(|m| m.false_negatives),
                        max_latency_ms: check.duration_ms.saturating_mul(3).max(LATENCY_FLOOR_MS),
                        // A tenth more is a reworded line, not a context that grew.
                        max_context_bytes: check.context_bytes.map(|b| b.saturating_add(b / 10)),
                    };
                    (check.id.clone(), held)
                })
                .collect(),
        })
    }

    /// The baseline `store` keeps, if any.
    ///
    /// # Errors
    /// When it cannot be read.
    pub fn load(store: &WorkspaceStore) -> Result<Option<Self>, String> {
        let Some(raw) = store.get_kv(BASELINE_KV).map_err(|e| e.to_string())? else {
            return Ok(None);
        };
        if raw.len() > MAX_BASELINE_BYTES {
            return Err(format!(
                "the saved baseline is larger than {MAX_BASELINE_BYTES} bytes"
            ));
        }
        serde_json::from_str(&raw)
            .map(Some)
            .map_err(|e| format!("the saved baseline is not readable: {e}"))
    }

    /// Keeps this baseline in `store` in place of the one before.
    ///
    /// # Errors
    /// When it cannot be written.
    pub fn save(&self, store: &WorkspaceStore) -> Result<(), String> {
        let raw = serde_json::to_string(self).map_err(|e| e.to_string())?;
        store
            .set_kv(BASELINE_KV, &raw, self.run_ms)
            .map_err(|e| e.to_string())
    }

    /// Whether it ran the suite this build runs; if not, the two are not comparable.
    #[must_use]
    pub fn same_suite(&self) -> bool {
        self.suite == suite()
    }

    /// Where a run of `checks` held to `budget` is worse than this baseline; none when they are
    /// not of the same suite. A baseline check that did not run counts only when the run was of
    /// the `whole` suite, and one that failed by its limits alone only
    /// when the baseline was held to the same.
    #[must_use]
    pub fn regressions(
        &self,
        checks: &[BenchmarkCheckResult],
        budget: &BenchmarkBudget,
        whole: bool,
    ) -> Option<Vec<BenchRegression>> {
        if !self.same_suite() {
            return None;
        }
        let mut found = Vec::new();
        for (id, base) in &self.checks {
            let mut add = |what| {
                found.push(BenchRegression {
                    check_id: id.clone(),
                    what,
                });
            };
            let Some(now) = checks.iter().find(|c| c.id == *id) else {
                if whole {
                    add(Regression::DidNotRun);
                }
                continue;
            };
            if !now.passed && (!now.correct || *budget == self.budget) {
                add(Regression::Failed);
            }
            if !now.deterministic {
                add(Regression::NotDeterministic);
            }
            if now.duration_ms > base.max_latency_ms {
                add(Regression::Slower {
                    ms: now.duration_ms,
                    max_ms: base.max_latency_ms,
                });
            }
            if let (Some(bytes), Some(max_bytes)) = (now.context_bytes, base.max_context_bytes)
                && bytes > max_bytes
            {
                add(Regression::LargerContext { bytes, max_bytes });
            }
            if let Some(m) = &now.metrics {
                if let Some(was) = base.min_f1
                    && m.f1_score < was
                {
                    add(Regression::LowerF1 {
                        was,
                        now: m.f1_score,
                    });
                }
                if let Some(was) = base.max_false_negatives
                    && m.false_negatives > was
                {
                    add(Regression::MoreMissed {
                        was,
                        now: m.false_negatives,
                    });
                }
            }
        }
        Some(found)
    }
}

/// How a check is worse than its baseline.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Regression {
    DidNotRun,
    Failed,
    NotDeterministic,
    Slower { ms: u64, max_ms: u64 },
    LargerContext { bytes: usize, max_bytes: usize },
    LowerF1 { was: f64, now: f64 },
    MoreMissed { was: usize, now: usize },
}

impl fmt::Display for Regression {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DidNotRun => f.write_str("did not run"),
            Self::Failed => f.write_str("failed"),
            Self::NotDeterministic => f.write_str("gave different answers to the same input"),
            Self::Slower { ms, max_ms } => {
                write!(f, "took {ms} ms, the baseline allows {max_ms} ms")
            }
            Self::LargerContext { bytes, max_bytes } => {
                write!(
                    f,
                    "made {bytes} bytes of context, the baseline allows {max_bytes}"
                )
            }
            Self::LowerF1 { was, now } => write!(f, "F1 fell from {was:.3} to {now:.3}"),
            Self::MoreMissed { was, now } => {
                write!(f, "missed {now} labeled cases, the baseline missed {was}")
            }
        }
    }
}

/// One check that is worse than its baseline.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct BenchRegression {
    pub check_id: String,
    #[serde(flatten)]
    pub what: Regression,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bench::{ClassificationMetrics, run_regression_benchmark};

    #[tokio::test]
    async fn a_run_is_compared_with_its_baseline_and_every_way_to_be_worse_is_named() {
        let budget = BenchmarkBudget::default();
        let run = run_regression_benchmark()
            .await
            .unwrap_or_else(|e| panic!("known ids: {e}"))
            .checks;
        let baseline = BenchmarkBaseline::from_checks(&run, &budget, 1)
            .unwrap_or_else(|| panic!("the suite passes: {run:?}"));
        assert_eq!(baseline.regressions(&run, &budget, true), Some(Vec::new()));

        let mut worse = run.clone();
        for c in &mut worse {
            match c.id.as_str() {
                "BENCH-02" => {
                    c.metrics = Some(ClassificationMetrics::from_counts(4, 1, 4, 2));
                    c.passed = false;
                }
                // Within the suite's own budgets, so only the baseline can tell.
                "BENCH-04" => {
                    c.context_bytes = c.context_bytes.map(|b| b * 2);
                    c.duration_ms = c.duration_ms * 4 + LATENCY_FLOOR_MS + 1;
                }
                "BENCH-06" => c.deterministic = false,
                _ => {}
            }
        }
        worse.retain(|c| c.id != "BENCH-05");
        let named = |whole| -> Vec<String> {
            baseline
                .regressions(&worse, &budget, whole)
                .unwrap_or_default()
                .iter()
                .map(|r| {
                    let what = serde_json::to_value(&r.what).unwrap_or_default();
                    format!(
                        "{} {}",
                        r.check_id,
                        what["kind"].as_str().unwrap_or_default()
                    )
                })
                .collect()
        };
        let whole = [
            "BENCH-02 failed",
            "BENCH-02 lower_f1",
            "BENCH-02 more_missed",
            "BENCH-04 slower",
            "BENCH-04 larger_context",
            "BENCH-05 did_not_run",
            "BENCH-06 not_deterministic",
        ];
        assert_eq!(named(true), whole);
        // A run of some checks is not worse for the ones it left out.
        assert!(!named(false).contains(&"BENCH-05 did_not_run".to_string()));
        // Neither a run with a failed check nor part of the suite can become the baseline.
        assert!(BenchmarkBaseline::from_checks(&worse, &budget, 2).is_none());
        assert!(BenchmarkBaseline::from_checks(&run[..3], &budget, 2).is_none());

        // The same answers under a smaller budget are no regression, and a looser budget would
        // hide one.
        let capped = BenchmarkBudget {
            max_context_bytes: 1,
            ..budget.clone()
        };
        let mut failed = run.clone();
        for c in failed.iter_mut().filter(|c| c.id == "BENCH-04") {
            c.passed = false;
        }
        assert_eq!(
            baseline.regressions(&failed, &capped, true),
            Some(Vec::new())
        );
        // A broken answer is one under any budget, in a check that has no F1 too.
        for c in failed.iter_mut().filter(|c| c.id == "BENCH-01") {
            (c.passed, c.correct) = (false, false);
        }
        assert_eq!(
            baseline.regressions(&failed, &capped, true),
            Some(vec![BenchRegression {
                check_id: "BENCH-01".to_string(),
                what: Regression::Failed,
            }])
        );
        let loose = BenchmarkBudget {
            min_f1_score: 0.5,
            ..budget.clone()
        };
        assert!(BenchmarkBaseline::from_checks(&run, &loose, 3).is_none());

        // A baseline of another suite is not compared at all.
        let other = BenchmarkBaseline {
            suite: "another".to_string(),
            ..baseline
        };
        assert_eq!(other.regressions(&worse, &budget, true), None);
    }
}

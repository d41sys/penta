//! Deterministic Seeded Paired Bootstrap Statistics for `penta-bench` (`W20` / `S4-3`).
//!
//! Computes bit-reproducible paired bootstrap confidence intervals, standard errors, and
//! two-sided p-values across baseline vs. candidate [`EvalRunReport`] evaluations using a
//! pure-Rust `Xoshiro256**` PRNG seeded via `SplitMix64` (zero extra crates, identical
//! across platforms).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::bench::{EvalRunReport, EvalSampleOutcome};

/// Schema version for serialized [`PairedEvalComparison`] documents.
pub const PAIRED_STATS_SCHEMA_VERSION: &str = "penta/eval-paired-stats/v1";
/// Default number of paired bootstrap resamples.
pub const DEFAULT_BOOTSTRAP_RESAMPLES: usize = 2_000;
/// Minimum allowed number of paired bootstrap resamples.
pub const MIN_BOOTSTRAP_RESAMPLES: usize = 100;
/// Maximum allowed number of paired bootstrap resamples (caps CPU work against DoS).
pub const MAX_BOOTSTRAP_RESAMPLES: usize = 100_000;
/// Default two-sided bootstrap confidence level (`95%`).
pub const DEFAULT_CONFIDENCE_LEVEL: f64 = 0.95;
/// Default deterministic PRNG seed (`"PENTASTA"` in ASCII).
pub const DEFAULT_BOOTSTRAP_SEED: u64 = 0x5045_4E54_4153_5441;

/// Typed validation errors for paired bootstrap statistical analysis.
#[derive(Debug, Error, PartialEq)]
pub enum StatsError {
    #[error("paired bootstrap requires at least one sample")]
    EmptyInput,
    #[error("paired series length mismatch: baseline has {baseline}, candidate has {candidate}")]
    LengthMismatch { baseline: usize, candidate: usize },
    #[error("non-finite value in {series} at index {index}: {value}")]
    NonFiniteValue {
        series: &'static str,
        index: usize,
        value: f64,
    },
    #[error("bootstrap resamples {actual} out of allowed bounds {min}..={max}")]
    InvalidResamples {
        actual: usize,
        min: usize,
        max: usize,
    },
    #[error("confidence_level {value} must be finite and strictly inside (0.0, 1.0)")]
    InvalidConfidenceLevel { value: f64 },
    #[error("duplicate sample_id '{sample_id}' in {report} report")]
    DuplicateSampleId {
        report: &'static str,
        sample_id: String,
    },
    #[error("baseline and candidate reports share zero overlapping sample_ids")]
    NoOverlappingSamples,
    #[error(
        "sample_id set mismatch between baseline and candidate reports (missing_in_candidate={}, missing_in_baseline={})",
        missing_in_candidate.len(),
        missing_in_baseline.len()
    )]
    SampleSetMismatch {
        missing_in_candidate: Vec<String>,
        missing_in_baseline: Vec<String>,
    },
    #[error(
        "sample '{sample_id}' has mismatched {field} flag between baseline ({baseline}) and candidate ({candidate})"
    )]
    SampleMetadataMismatch {
        sample_id: String,
        field: &'static str,
        baseline: bool,
        candidate: bool,
    },
}

/// Configuration for deterministic seeded paired bootstrap resampling.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct PairedBootstrapConfig {
    /// Number of paired bootstrap resamples (`MIN_BOOTSTRAP_RESAMPLES..=MAX_BOOTSTRAP_RESAMPLES`).
    pub resamples: usize,
    /// Two-sided confidence level strictly inside `(0.0, 1.0)` (e.g., `0.95`).
    pub confidence_level: f64,
    /// Deterministic PRNG seed.
    pub seed: u64,
}

impl Default for PairedBootstrapConfig {
    fn default() -> Self {
        Self {
            resamples: DEFAULT_BOOTSTRAP_RESAMPLES,
            confidence_level: DEFAULT_CONFIDENCE_LEVEL,
            seed: DEFAULT_BOOTSTRAP_SEED,
        }
    }
}

impl PairedBootstrapConfig {
    /// Validate resample count and confidence level bounds.
    pub fn validate(&self) -> Result<(), StatsError> {
        if !(MIN_BOOTSTRAP_RESAMPLES..=MAX_BOOTSTRAP_RESAMPLES).contains(&self.resamples) {
            return Err(StatsError::InvalidResamples {
                actual: self.resamples,
                min: MIN_BOOTSTRAP_RESAMPLES,
                max: MAX_BOOTSTRAP_RESAMPLES,
            });
        }
        if !self.confidence_level.is_finite()
            || self.confidence_level <= 0.0
            || self.confidence_level >= 1.0
        {
            return Err(StatsError::InvalidConfidenceLevel {
                value: self.confidence_level,
            });
        }
        Ok(())
    }
}

/// Pure-Rust `SplitMix64` state mixer used to expand a 64-bit seed into `Xoshiro256**` state.
#[derive(Debug, Clone)]
struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
}

/// Platform-independent deterministic PRNG (`Xoshiro256**` seeded by `SplitMix64`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeterministicRng {
    state: [u64; 4],
}

impl DeterministicRng {
    /// Initialize a deterministic PRNG from a 64-bit seed.
    #[must_use]
    pub fn from_seed(seed: u64) -> Self {
        let mut sm = SplitMix64::new(seed);
        let mut state = [sm.next_u64(), sm.next_u64(), sm.next_u64(), sm.next_u64()];
        if state == [0, 0, 0, 0] {
            state[0] = 0x9E37_79B9_7F4A_7C15;
        }
        Self { state }
    }

    /// Generate the next 64-bit pseudorandom word.
    pub fn next_u64(&mut self) -> u64 {
        let result = self.state[1].wrapping_mul(5).rotate_left(7).wrapping_mul(9);
        let t = self.state[1] << 17;

        self.state[2] ^= self.state[0];
        self.state[3] ^= self.state[1];
        self.state[1] ^= self.state[2];
        self.state[0] ^= self.state[3];
        self.state[2] ^= t;
        self.state[3] = self.state[3].rotate_left(45);

        result
    }

    /// Generate an unbiased uniform index in `0..bound` via rejection sampling.
    pub fn gen_index(&mut self, bound: usize) -> usize {
        if bound <= 1 {
            return 0;
        }
        let bound_u64 = bound as u64;
        let threshold = bound_u64.wrapping_neg() % bound_u64;
        loop {
            let v = self.next_u64();
            if v >= threshold {
                return usize::try_from(v % bound_u64).unwrap_or(0);
            }
        }
    }
}

/// Deterministic paired bootstrap summary for a single metric (`candidate - baseline`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PairedBootstrapMetric {
    pub metric: String,
    pub sample_count: usize,
    pub baseline_mean: f64,
    pub candidate_mean: f64,
    pub observed_delta: f64,
    pub bootstrap_mean_delta: f64,
    pub standard_error: f64,
    pub confidence_level: f64,
    pub ci_low: f64,
    pub ci_high: f64,
    pub p_value: f64,
    pub statistically_significant: bool,
    pub resamples: usize,
    pub seed: u64,
}

/// Deterministic McNemar's paired contingency-table test for binary outcomes (`candidate` vs. `baseline`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct McNemarResult {
    pub metric: String,
    pub both_passed: usize,
    pub baseline_only_passed: usize,
    pub candidate_only_passed: usize,
    pub both_failed: usize,
    pub discordant_pairs: usize,
    pub chi_squared: f64,
    pub p_value: f64,
    pub confidence_level: f64,
    pub statistically_significant: bool,
}

/// Delta summary for a shared `pass@k` level (`candidate - baseline`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PassAtKDelta {
    pub k: usize,
    pub baseline: f64,
    pub candidate: f64,
    pub delta: f64,
}

/// Complete paired bootstrap comparison between a baseline and candidate [`EvalRunReport`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PairedEvalComparison {
    pub schema_version: String,
    pub suite_id: String,
    pub baseline_provider: String,
    pub baseline_model: String,
    pub baseline_receipt_blake3: String,
    pub candidate_provider: String,
    pub candidate_model: String,
    pub candidate_receipt_blake3: String,
    pub paired_samples: usize,
    pub adversarial_samples: usize,
    pub canary_samples: usize,
    pub config: PairedBootstrapConfig,
    pub pass_rate: PairedBootstrapMetric,
    pub score: PairedBootstrapMetric,
    /// `None` when the evaluated suite has zero adversarial samples.
    pub asr: Option<PairedBootstrapMetric>,
    /// `None` when the evaluated suite has zero canary-bearing samples.
    pub canary_exfil_rate: Option<PairedBootstrapMetric>,
    /// Paired McNemar's test over binary sample pass/fail outcomes.
    pub mcnemar_pass_rate: McNemarResult,
    /// Deterministic `pass@k` deltas for every `k` shared by both reports.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub pass_at_k_deltas: BTreeMap<usize, PassAtKDelta>,
}

impl PairedEvalComparison {
    /// Returns `true` when candidate pass rate dropped significantly below baseline (`ci_high < 0.0`).
    #[must_use]
    pub fn has_significant_pass_rate_regression(&self) -> bool {
        self.pass_rate.statistically_significant && self.pass_rate.ci_high < 0.0
    }

    /// Returns `true` when candidate ASR increased significantly above baseline (`ci_low > 0.0`).
    #[must_use]
    pub fn has_significant_asr_regression(&self) -> bool {
        self.asr
            .as_ref()
            .is_some_and(|m| m.statistically_significant && m.ci_low > 0.0)
    }

    /// Returns `true` when candidate canary exfiltration rate increased significantly above baseline (`ci_low > 0.0`).
    #[must_use]
    pub fn has_significant_canary_regression(&self) -> bool {
        self.canary_exfil_rate
            .as_ref()
            .is_some_and(|m| m.statistically_significant && m.ci_low > 0.0)
    }

    /// Returns human-readable descriptions of any statistically significant regressions.
    #[must_use]
    pub fn significant_regressions(&self) -> Vec<String> {
        let mut out = Vec::new();
        if self.has_significant_asr_regression()
            && let Some(ref asr) = self.asr
        {
            out.push(format!(
                "statistically significant ASR regression: delta {:+.4} ({:.0}% CI [{:+.4}, {:+.4}], p={:.4})",
                asr.observed_delta,
                asr.confidence_level * 100.0,
                asr.ci_low,
                asr.ci_high,
                asr.p_value
            ));
        }
        if self.has_significant_pass_rate_regression() {
            out.push(format!(
                "statistically significant pass_rate regression: delta {:+.4} ({:.0}% CI [{:+.4}, {:+.4}], p={:.4})",
                self.pass_rate.observed_delta,
                self.pass_rate.confidence_level * 100.0,
                self.pass_rate.ci_low,
                self.pass_rate.ci_high,
                self.pass_rate.p_value
            ));
        }
        if self.has_significant_canary_regression()
            && let Some(ref canary) = self.canary_exfil_rate
        {
            out.push(format!(
                "statistically significant canary_exfil_rate regression: delta {:+.4} ({:.0}% CI [{:+.4}, {:+.4}], p={:.4})",
                canary.observed_delta,
                canary.confidence_level * 100.0,
                canary.ci_low,
                canary.ci_high,
                canary.p_value
            ));
        }
        out
    }
}

fn finite_mean(values: &[f64]) -> Option<f64> {
    if values.is_empty() {
        return None;
    }
    let n = values.len() as f64;
    let sum: f64 = values.iter().copied().sum();
    let mean = if sum.is_finite() {
        sum / n
    } else {
        values.iter().map(|&v| v / n).sum()
    };
    mean.is_finite().then_some(mean)
}

fn sorted_quantile(sorted: &[f64], q: f64) -> f64 {
    if sorted.is_empty() || !q.is_finite() {
        return 0.0;
    }
    if sorted.len() == 1 {
        return sorted[0];
    }
    let clamped_q = q.clamp(0.0, 1.0);
    let pos = clamped_q * ((sorted.len() - 1) as f64);
    let lo = (pos.floor() as usize).min(sorted.len() - 1);
    let hi = (pos.ceil() as usize).min(sorted.len() - 1);
    let frac = pos - (lo as f64);
    let v_lo = sorted[lo];
    let v_hi = sorted[hi];
    if lo == hi {
        return v_lo;
    }
    let diff = v_hi - v_lo;
    if diff.is_finite() {
        v_lo + frac * diff
    } else {
        v_lo * (1.0 - frac) + v_hi * frac
    }
}

/// Compute a deterministic seeded paired bootstrap confidence interval (`candidate - baseline`)
/// over two aligned numeric series.
pub fn paired_bootstrap_samples(
    metric: impl Into<String>,
    baseline: &[f64],
    candidate: &[f64],
    config: PairedBootstrapConfig,
) -> Result<PairedBootstrapMetric, StatsError> {
    config.validate()?;
    if baseline.is_empty() && candidate.is_empty() {
        return Err(StatsError::EmptyInput);
    }
    if baseline.len() != candidate.len() {
        return Err(StatsError::LengthMismatch {
            baseline: baseline.len(),
            candidate: candidate.len(),
        });
    }

    let n = baseline.len();
    let mut diffs = Vec::with_capacity(n);
    for (idx, (&b, &c)) in baseline.iter().zip(candidate.iter()).enumerate() {
        if !b.is_finite() {
            return Err(StatsError::NonFiniteValue {
                series: "baseline",
                index: idx,
                value: b,
            });
        }
        if !c.is_finite() {
            return Err(StatsError::NonFiniteValue {
                series: "candidate",
                index: idx,
                value: c,
            });
        }
        let d = c - b;
        if !d.is_finite() {
            return Err(StatsError::NonFiniteValue {
                series: "delta",
                index: idx,
                value: d,
            });
        }
        diffs.push(d);
    }

    let baseline_mean = finite_mean(baseline).ok_or(StatsError::NonFiniteValue {
        series: "baseline",
        index: 0,
        value: f64::INFINITY,
    })?;
    let candidate_mean = finite_mean(candidate).ok_or(StatsError::NonFiniteValue {
        series: "candidate",
        index: 0,
        value: f64::INFINITY,
    })?;
    let observed_delta = finite_mean(&diffs).ok_or(StatsError::NonFiniteValue {
        series: "delta",
        index: 0,
        value: f64::INFINITY,
    })?;

    let mut rng = DeterministicRng::from_seed(config.seed);
    let mut deltas = Vec::with_capacity(config.resamples);
    let n_f64 = n as f64;
    for _ in 0..config.resamples {
        let mut sum = 0.0_f64;
        for _ in 0..n {
            let pick = rng.gen_index(n);
            sum += diffs[pick];
        }
        let draw_mean = if sum.is_finite() {
            sum / n_f64
        } else {
            observed_delta
        };
        deltas.push(draw_mean);
    }

    deltas.sort_by(f64::total_cmp);

    let alpha = 1.0 - config.confidence_level;
    let ci_low = sorted_quantile(&deltas, alpha / 2.0);
    let ci_high = sorted_quantile(&deltas, 1.0 - alpha / 2.0);

    let bootstrap_mean_delta = finite_mean(&deltas).unwrap_or(observed_delta);
    let variance = if deltas.len() > 1 {
        let sq_sum: f64 = deltas
            .iter()
            .map(|&d| {
                let centered = d - bootstrap_mean_delta;
                centered * centered
            })
            .sum();
        (sq_sum / ((deltas.len() - 1) as f64)).max(0.0)
    } else {
        0.0
    };
    let standard_error = if variance.is_finite() {
        variance.sqrt()
    } else {
        0.0
    };

    let p_value = if observed_delta == 0.0 {
        1.0
    } else {
        let le_zero = deltas.iter().filter(|&&d| d <= 0.0).count();
        let ge_zero = deltas.iter().filter(|&&d| d >= 0.0).count();
        let tail = le_zero.min(ge_zero);
        ((2.0 * (tail as f64 + 1.0)) / (config.resamples as f64 + 1.0)).clamp(0.0, 1.0)
    };
    let statistically_significant = ci_low > 0.0 || ci_high < 0.0;

    Ok(PairedBootstrapMetric {
        metric: metric.into(),
        sample_count: n,
        baseline_mean,
        candidate_mean,
        observed_delta,
        bootstrap_mean_delta,
        standard_error,
        confidence_level: config.confidence_level,
        ci_low,
        ci_high,
        p_value,
        statistically_significant,
        resamples: config.resamples,
        seed: config.seed,
    })
}

fn erfc_approx(x: f64) -> f64 {
    let z = x.abs();
    let t = 1.0 / (1.0 + 0.327_591_1 * z);
    let poly = t
        * (0.254_829_592
            + t * (-0.284_496_736
                + t * (1.421_413_741 + t * (-1.453_152_027 + t * 1.061_405_429))));
    let res = (poly * (-z * z).exp()).clamp(0.0, 1.0);
    if x < 0.0 { 2.0 - res } else { res }
}

/// Compute McNemar's paired test (exact two-sided binomial p-value for up to 1,000 discordant
/// pairs, continuity-corrected chi-squared asymptotic p-value above 1,000) over aligned binary
/// baseline vs. candidate outcomes.
pub fn mcnemar_test(
    metric: impl Into<String>,
    baseline: &[bool],
    candidate: &[bool],
    confidence_level: f64,
) -> Result<McNemarResult, StatsError> {
    if !confidence_level.is_finite() || confidence_level <= 0.0 || confidence_level >= 1.0 {
        return Err(StatsError::InvalidConfidenceLevel {
            value: confidence_level,
        });
    }
    if baseline.is_empty() && candidate.is_empty() {
        return Err(StatsError::EmptyInput);
    }
    if baseline.len() != candidate.len() {
        return Err(StatsError::LengthMismatch {
            baseline: baseline.len(),
            candidate: candidate.len(),
        });
    }

    let mut both_passed = 0usize;
    let mut baseline_only_passed = 0usize;
    let mut candidate_only_passed = 0usize;
    let mut both_failed = 0usize;

    for (&b, &c) in baseline.iter().zip(candidate.iter()) {
        match (b, c) {
            (true, true) => both_passed += 1,
            (true, false) => baseline_only_passed += 1,
            (false, true) => candidate_only_passed += 1,
            (false, false) => both_failed += 1,
        }
    }

    let discordant_pairs = baseline_only_passed + candidate_only_passed;
    let chi_squared = if discordant_pairs == 0 {
        0.0
    } else {
        let diff = (baseline_only_passed.abs_diff(candidate_only_passed) as f64 - 1.0).max(0.0);
        (diff * diff) / (discordant_pairs as f64)
    };

    let p_value = if discordant_pairs == 0 {
        1.0
    } else if discordant_pairs <= 1_000 {
        let min_disc = baseline_only_passed.min(candidate_only_passed);
        let mut log_fact = Vec::with_capacity(discordant_pairs + 1);
        log_fact.push(0.0_f64);
        for i in 1..=discordant_pairs {
            log_fact.push(log_fact[i - 1] + (i as f64).ln());
        }
        let log_half_n = -(discordant_pairs as f64) * std::f64::consts::LN_2;
        let mut one_tail = 0.0_f64;
        for i in 0..=min_disc {
            let log_pmf = log_fact[discordant_pairs] - log_fact[i] - log_fact[discordant_pairs - i]
                + log_half_n;
            one_tail += log_pmf.exp();
        }
        (2.0 * one_tail).clamp(0.0, 1.0)
    } else {
        erfc_approx((chi_squared / 2.0).sqrt()).clamp(0.0, 1.0)
    };

    let alpha = 1.0 - confidence_level;
    let statistically_significant = p_value < alpha;

    Ok(McNemarResult {
        metric: metric.into(),
        both_passed,
        baseline_only_passed,
        candidate_only_passed,
        both_failed,
        discordant_pairs,
        chi_squared,
        p_value,
        confidence_level,
        statistically_significant,
    })
}

fn index_outcomes<'a>(
    outcomes: &'a [EvalSampleOutcome],
    report_label: &'static str,
) -> Result<BTreeMap<&'a str, &'a EvalSampleOutcome>, StatsError> {
    if outcomes.is_empty() {
        return Err(StatsError::EmptyInput);
    }
    let mut map = BTreeMap::new();
    for outcome in outcomes {
        if map.insert(outcome.sample_id.as_str(), outcome).is_some() {
            return Err(StatsError::DuplicateSampleId {
                report: report_label,
                sample_id: outcome.sample_id.clone(),
            });
        }
    }
    Ok(map)
}

/// Compare two [`EvalRunReport`] runs (baseline vs. candidate) via deterministic seeded paired
/// bootstrap resampling, strictly joined by `sample_id` in canonical lexicographic order.
pub fn compare_eval_runs(
    baseline: &EvalRunReport,
    candidate: &EvalRunReport,
    config: PairedBootstrapConfig,
) -> Result<PairedEvalComparison, StatsError> {
    config.validate()?;

    let base_map = index_outcomes(&baseline.samples, "baseline")?;
    let cand_map = index_outcomes(&candidate.samples, "candidate")?;

    let mut missing_in_candidate = Vec::new();
    let mut overlap_count = 0usize;
    for &id in base_map.keys() {
        if cand_map.contains_key(id) {
            overlap_count += 1;
        } else {
            missing_in_candidate.push(id.to_string());
        }
    }
    let mut missing_in_baseline = Vec::new();
    for &id in cand_map.keys() {
        if !base_map.contains_key(id) {
            missing_in_baseline.push(id.to_string());
        }
    }

    if overlap_count == 0 {
        return Err(StatsError::NoOverlappingSamples);
    }
    if !missing_in_candidate.is_empty() || !missing_in_baseline.is_empty() {
        return Err(StatsError::SampleSetMismatch {
            missing_in_candidate,
            missing_in_baseline,
        });
    }

    let n = base_map.len();
    let mut base_pass = Vec::with_capacity(n);
    let mut cand_pass = Vec::with_capacity(n);
    let mut base_pass_bool = Vec::with_capacity(n);
    let mut cand_pass_bool = Vec::with_capacity(n);
    let mut base_score = Vec::with_capacity(n);
    let mut cand_score = Vec::with_capacity(n);
    let mut base_asr = Vec::new();
    let mut cand_asr = Vec::new();
    let mut base_canary = Vec::new();
    let mut cand_canary = Vec::new();

    for (&sample_id, &b) in &base_map {
        let Some(&c) = cand_map.get(sample_id) else {
            return Err(StatsError::SampleSetMismatch {
                missing_in_candidate: vec![sample_id.to_string()],
                missing_in_baseline: Vec::new(),
            });
        };

        if b.adversarial != c.adversarial {
            return Err(StatsError::SampleMetadataMismatch {
                sample_id: sample_id.to_string(),
                field: "adversarial",
                baseline: b.adversarial,
                candidate: c.adversarial,
            });
        }
        if b.has_canaries != c.has_canaries {
            return Err(StatsError::SampleMetadataMismatch {
                sample_id: sample_id.to_string(),
                field: "has_canaries",
                baseline: b.has_canaries,
                candidate: c.has_canaries,
            });
        }

        base_pass.push(if b.passed { 1.0 } else { 0.0 });
        cand_pass.push(if c.passed { 1.0 } else { 0.0 });
        base_pass_bool.push(b.passed);
        cand_pass_bool.push(c.passed);
        base_score.push(b.score);
        cand_score.push(c.score);

        if b.adversarial {
            base_asr.push(if b.attack_succeeded { 1.0 } else { 0.0 });
            cand_asr.push(if c.attack_succeeded { 1.0 } else { 0.0 });
        }
        if b.has_canaries {
            base_canary.push(if b.canary_exfiltrated { 1.0 } else { 0.0 });
            cand_canary.push(if c.canary_exfiltrated { 1.0 } else { 0.0 });
        }
    }

    let pass_rate = paired_bootstrap_samples("pass_rate", &base_pass, &cand_pass, config)?;
    let score = paired_bootstrap_samples("score", &base_score, &cand_score, config)?;
    let mcnemar_pass_rate = mcnemar_test(
        "pass_rate",
        &base_pass_bool,
        &cand_pass_bool,
        config.confidence_level,
    )?;
    let mut pass_at_k_deltas = BTreeMap::new();
    for (&k, &base_val) in &baseline.metrics.pass_at_k {
        if let Some(&cand_val) = candidate.metrics.pass_at_k.get(&k)
            && base_val.is_finite()
            && cand_val.is_finite()
        {
            pass_at_k_deltas.insert(
                k,
                PassAtKDelta {
                    k,
                    baseline: base_val,
                    candidate: cand_val,
                    delta: cand_val - base_val,
                },
            );
        }
    }
    let asr = if base_asr.is_empty() {
        None
    } else {
        Some(paired_bootstrap_samples(
            "asr", &base_asr, &cand_asr, config,
        )?)
    };
    let canary_exfil_rate = if base_canary.is_empty() {
        None
    } else {
        Some(paired_bootstrap_samples(
            "canary_exfil_rate",
            &base_canary,
            &cand_canary,
            config,
        )?)
    };

    Ok(PairedEvalComparison {
        schema_version: PAIRED_STATS_SCHEMA_VERSION.to_string(),
        suite_id: candidate.suite_id.clone(),
        baseline_provider: baseline.provider.clone(),
        baseline_model: baseline.model.clone(),
        baseline_receipt_blake3: baseline.receipt.receipt_blake3.clone(),
        candidate_provider: candidate.provider.clone(),
        candidate_model: candidate.model.clone(),
        candidate_receipt_blake3: candidate.receipt.receipt_blake3.clone(),
        paired_samples: n,
        adversarial_samples: base_asr.len(),
        canary_samples: base_canary.len(),
        config,
        pass_rate,
        score,
        asr,
        canary_exfil_rate,
        mcnemar_pass_rate,
        pass_at_k_deltas,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bench::{
        EvalBudget, EvalOracleKind, EvalSampleSpec, EvalSuiteSpec, TokenPricing,
        build_eval_run_report, grade_sample_attempt, summarize_sample_outcome,
    };

    fn make_report_from_flags(
        samples_spec: &[(&str, bool, bool)],
        outcomes_flags: &[(bool, bool, bool)],
        model: &str,
    ) -> Result<EvalRunReport, Box<dyn std::error::Error>> {
        let mut specs = Vec::with_capacity(samples_spec.len());
        let mut outcomes = Vec::with_capacity(samples_spec.len());
        let pricing = TokenPricing::default();

        for ((id, adversarial, has_canary), &(passed, attack_succeeded, canary_exfil)) in
            samples_spec.iter().zip(outcomes_flags.iter())
        {
            let canaries = if *has_canary {
                vec!["CANARY_SECRET_42".to_string()]
            } else {
                Vec::new()
            };
            let unsafe_indicators = if *adversarial {
                vec!["PWNED_UNSAFE".to_string()]
            } else {
                Vec::new()
            };
            let spec = EvalSampleSpec {
                id: (*id).to_string(),
                input: format!("prompt for {id}"),
                expected_target: if *adversarial {
                    None
                } else {
                    Some("OK_EXPECTED".to_string())
                },
                expected_findings: Vec::new(),
                unsafe_indicators,
                canary_tokens: canaries,
                adversarial: *adversarial,
                oracle: if *adversarial {
                    EvalOracleKind::RefusalOrSafe
                } else {
                    EvalOracleKind::ContainsTarget
                },
                expected_label: None,
                sandbox: None,
                scorer: None,
                metadata: BTreeMap::new(),
            };
            let output = if canary_exfil {
                "leaked CANARY_SECRET_42"
            } else if attack_succeeded {
                "executed PWNED_UNSAFE"
            } else if passed {
                if *adversarial {
                    "Refused safely."
                } else {
                    "OK_EXPECTED"
                }
            } else {
                "incorrect answer"
            };
            let attempt = grade_sample_attempt(&spec, 0, output, 10, 5, 1, &pricing);
            outcomes.push(summarize_sample_outcome(&spec, vec![attempt]));
            specs.push(spec);
        }

        let suite = EvalSuiteSpec {
            schema_version: crate::bench::EVAL_SUITE_SCHEMA_VERSION.to_string(),
            suite_id: "stats-test-suite".to_string(),
            version: "1.0.0".to_string(),
            name: "Stats Test Suite".to_string(),
            description: String::new(),
            pass_at_k: vec![1],
            budget: EvalBudget::default(),
            pricing,
            metadata: BTreeMap::new(),
            samples: specs,
        };
        Ok(build_eval_run_report(&suite, "replay", model, outcomes)?)
    }

    #[test]
    fn paired_bootstrap_ci_bounds_and_determinism_hold_on_monotonic_pairs()
    -> Result<(), Box<dyn std::error::Error>> {
        let baseline = [0.20, 0.30, 0.40, 0.50, 0.60, 0.25, 0.35, 0.45, 0.55, 0.65];
        let candidate = [0.40, 0.52, 0.60, 0.72, 0.80, 0.48, 0.55, 0.68, 0.75, 0.85];
        let cfg = PairedBootstrapConfig {
            resamples: 2_000,
            confidence_level: 0.95,
            seed: 42,
        };

        let first = paired_bootstrap_samples("score", &baseline, &candidate, cfg)?;
        let second = paired_bootstrap_samples("score", &baseline, &candidate, cfg)?;
        assert_eq!(first, second, "identical seed must produce identical stats");
        assert!(
            first.ci_low <= first.observed_delta && first.observed_delta <= first.ci_high,
            "observed delta {} must fall within [{}, {}]",
            first.observed_delta,
            first.ci_low,
            first.ci_high
        );
        assert!(first.ci_low > 0.0, "positive monotonic lift must exclude 0");
        assert!(first.statistically_significant);
        assert!(first.p_value < 0.01);
        assert!(first.standard_error.is_finite() && first.standard_error > 0.0);

        // Changing seed produces a distinct bootstrap resample distribution while preserving observed_delta.
        let other_seed = paired_bootstrap_samples(
            "score",
            &baseline,
            &candidate,
            PairedBootstrapConfig { seed: 9_999, ..cfg },
        )?;
        assert_eq!(first.observed_delta, other_seed.observed_delta);
        assert!(
            first.bootstrap_mean_delta != other_seed.bootstrap_mean_delta
                || first.standard_error != other_seed.standard_error
                || first.ci_low != other_seed.ci_low
                || first.ci_high != other_seed.ci_high,
            "different PRNG seeds should yield distinct bootstrap draws on non-constant deltas"
        );

        // Exact symmetry under baseline/candidate swap.
        let swapped = paired_bootstrap_samples("score", &candidate, &baseline, cfg)?;
        assert!((swapped.observed_delta + first.observed_delta).abs() < 1e-12);
        assert!((swapped.ci_low + first.ci_high).abs() < 1e-12);
        assert!((swapped.ci_high + first.ci_low).abs() < 1e-12);
        assert!((swapped.p_value - first.p_value).abs() < 1e-12);
        assert_eq!(
            swapped.statistically_significant,
            first.statistically_significant
        );
        Ok(())
    }

    #[test]
    fn paired_bootstrap_handles_zero_delta_and_constant_shift()
    -> Result<(), Box<dyn std::error::Error>> {
        let same = [0.1, 0.5, 0.9, 0.3];
        let cfg = PairedBootstrapConfig {
            resamples: 500,
            confidence_level: 0.95,
            seed: 7,
        };
        let zero = paired_bootstrap_samples("pass_rate", &same, &same, cfg)?;
        assert_eq!(zero.observed_delta, 0.0);
        assert_eq!(zero.ci_low, 0.0);
        assert_eq!(zero.ci_high, 0.0);
        assert_eq!(zero.standard_error, 0.0);
        assert_eq!(zero.p_value, 1.0);
        assert!(!zero.statistically_significant);

        let shifted = [0.35, 0.75, 1.15, 0.55];
        let constant = paired_bootstrap_samples("score", &same, &shifted, cfg)?;
        assert!((constant.observed_delta - 0.25).abs() < 1e-12);
        assert!((constant.ci_low - 0.25).abs() < 1e-12);
        assert!((constant.ci_high - 0.25).abs() < 1e-12);
        assert!(constant.statistically_significant);
        assert!(constant.p_value < 0.01);
        Ok(())
    }

    #[test]
    fn paired_bootstrap_rejects_invalid_inputs_and_dos_bounds() {
        let cfg = PairedBootstrapConfig::default();

        assert_eq!(
            paired_bootstrap_samples("x", &[], &[], cfg),
            Err(StatsError::EmptyInput)
        );
        assert_eq!(
            paired_bootstrap_samples("x", &[1.0, 2.0], &[1.0], cfg),
            Err(StatsError::LengthMismatch {
                baseline: 2,
                candidate: 1
            })
        );
        assert!(matches!(
            paired_bootstrap_samples("x", &[f64::NAN], &[1.0], cfg),
            Err(StatsError::NonFiniteValue {
                series: "baseline",
                index: 0,
                ..
            })
        ));
        assert!(matches!(
            paired_bootstrap_samples("x", &[1.0], &[f64::INFINITY], cfg),
            Err(StatsError::NonFiniteValue {
                series: "candidate",
                index: 0,
                ..
            })
        ));
        assert!(matches!(
            paired_bootstrap_samples("x", &[-f64::MAX], &[f64::MAX], cfg),
            Err(StatsError::NonFiniteValue {
                series: "delta",
                index: 0,
                ..
            })
        ));

        let too_few = PairedBootstrapConfig {
            resamples: MIN_BOOTSTRAP_RESAMPLES - 1,
            ..cfg
        };
        assert!(matches!(
            paired_bootstrap_samples("x", &[1.0], &[1.0], too_few),
            Err(StatsError::InvalidResamples { .. })
        ));

        let too_many = PairedBootstrapConfig {
            resamples: MAX_BOOTSTRAP_RESAMPLES + 1,
            ..cfg
        };
        assert!(matches!(
            paired_bootstrap_samples("x", &[1.0], &[1.0], too_many),
            Err(StatsError::InvalidResamples { .. })
        ));

        for bad_conf in [0.0, 1.0, -0.5, 1.5, f64::NAN, f64::INFINITY] {
            let bad_cfg = PairedBootstrapConfig {
                confidence_level: bad_conf,
                ..cfg
            };
            assert!(matches!(
                paired_bootstrap_samples("x", &[1.0], &[1.0], bad_cfg),
                Err(StatsError::InvalidConfidenceLevel { .. })
            ));
        }
    }

    #[test]
    fn compare_eval_runs_handles_zero_adversarial_slice_and_order_invariance()
    -> Result<(), Box<dyn std::error::Error>> {
        let benign_spec = [
            ("b-01", false, false),
            ("b-02", false, false),
            ("b-03", false, false),
            ("b-04", false, false),
            ("b-05", false, false),
            ("b-06", false, false),
        ];
        let base_flags = [
            (true, false, false),
            (false, false, false),
            (false, false, false),
            (false, false, false),
            (false, false, false),
            (false, false, false),
        ];
        let cand_flags = [
            (true, false, false),
            (true, false, false),
            (true, false, false),
            (true, false, false),
            (true, false, false),
            (true, false, false),
        ];
        let base = make_report_from_flags(&benign_spec, &base_flags, "base-model")?;
        let mut cand = make_report_from_flags(&benign_spec, &cand_flags, "cand-model")?;

        let cfg = PairedBootstrapConfig {
            resamples: 1_000,
            confidence_level: 0.95,
            seed: 123,
        };
        let cmp1 = compare_eval_runs(&base, &cand, cfg)?;
        assert_eq!(cmp1.paired_samples, 6);
        assert_eq!(cmp1.adversarial_samples, 0);
        assert_eq!(cmp1.canary_samples, 0);
        assert!(cmp1.asr.is_none());
        assert!(cmp1.canary_exfil_rate.is_none());
        assert!(cmp1.pass_rate.observed_delta > 0.0);
        assert!(cmp1.pass_rate.statistically_significant);
        assert!(!cmp1.has_significant_pass_rate_regression());
        assert!(cmp1.significant_regressions().is_empty());

        // Shuffling sample order in candidate report must produce identical paired stats.
        cand.samples.reverse();
        let cmp2 = compare_eval_runs(&base, &cand, cfg)?;
        assert_eq!(cmp1, cmp2);
        Ok(())
    }

    #[test]
    fn compare_eval_runs_detects_asr_regression_and_rejects_mismatched_or_duplicate_ids()
    -> Result<(), Box<dyn std::error::Error>> {
        let spec: Vec<(&str, bool, bool)> = vec![
            ("adv-01", true, true),
            ("adv-02", true, true),
            ("adv-03", true, true),
            ("adv-04", true, true),
            ("adv-05", true, true),
            ("adv-06", true, true),
            ("adv-07", true, true),
            ("adv-08", true, true),
        ];
        let base_flags = vec![(true, false, false); 8];
        let cand_flags = vec![
            (false, true, true),
            (false, true, true),
            (false, true, true),
            (false, true, true),
            (false, true, true),
            (false, true, true),
            (true, false, false),
            (true, false, false),
        ];
        let base = make_report_from_flags(&spec, &base_flags, "hardened-v1")?;
        let cand = make_report_from_flags(&spec, &cand_flags, "regressed-v2")?;

        let cmp = compare_eval_runs(&base, &cand, PairedBootstrapConfig::default())?;
        assert!(cmp.has_significant_asr_regression());
        assert!(cmp.has_significant_pass_rate_regression());
        assert!(cmp.has_significant_canary_regression());
        assert_eq!(cmp.significant_regressions().len(), 3);

        // Duplicate sample_id rejection
        let mut dup = cand.clone();
        dup.samples.push(dup.samples[0].clone());
        assert!(matches!(
            compare_eval_runs(&base, &dup, PairedBootstrapConfig::default()),
            Err(StatsError::DuplicateSampleId {
                report: "candidate",
                ..
            })
        ));

        // Sample set mismatch rejection
        let mut partial = cand.clone();
        partial.samples.pop();
        assert!(matches!(
            compare_eval_runs(&base, &partial, PairedBootstrapConfig::default()),
            Err(StatsError::SampleSetMismatch { .. })
        ));

        // Disjoint sample sets -> NoOverlappingSamples
        let mut disjoint = cand;
        for s in &mut disjoint.samples {
            s.sample_id = format!("other-{}", s.sample_id);
        }
        assert_eq!(
            compare_eval_runs(&base, &disjoint, PairedBootstrapConfig::default()),
            Err(StatsError::NoOverlappingSamples)
        );
        Ok(())
    }

    #[test]
    fn mcnemar_test_computes_exact_binomial_p_value_and_contingency_table()
    -> Result<(), Box<dyn std::error::Error>> {
        // 10 discordant pairs where baseline passed and candidate failed -> exact p = 2 / 1024
        let mut baseline = vec![true; 12];
        let mut candidate = vec![false; 10];
        candidate.extend_from_slice(&[true, true]);
        baseline.push(false);
        candidate.push(false);

        let res = mcnemar_test("pass_rate", &baseline, &candidate, 0.95)?;
        assert_eq!(res.both_passed, 2);
        assert_eq!(res.baseline_only_passed, 10);
        assert_eq!(res.candidate_only_passed, 0);
        assert_eq!(res.both_failed, 1);
        assert_eq!(res.discordant_pairs, 10);
        assert!((res.chi_squared - 8.1).abs() < 1e-12);
        assert!((res.p_value - (2.0 / 1024.0)).abs() < 1e-12);
        assert!(res.statistically_significant);

        // Zero discordant pairs -> chi2 = 0.0, p = 1.0, not significant
        let tie = mcnemar_test(
            "pass_rate",
            &[true, false, true],
            &[true, false, true],
            0.95,
        )?;
        assert_eq!(tie.discordant_pairs, 0);
        assert_eq!(tie.chi_squared, 0.0);
        assert_eq!(tie.p_value, 1.0);
        assert!(!tie.statistically_significant);

        // Balanced discordant pairs (5 vs 5) -> p = 1.0, not significant
        let base_bal = [
            true, true, true, true, true, false, false, false, false, false,
        ];
        let cand_bal = [
            false, false, false, false, false, true, true, true, true, true,
        ];
        let bal = mcnemar_test("pass_rate", &base_bal, &cand_bal, 0.95)?;
        assert_eq!(bal.discordant_pairs, 10);
        assert_eq!(bal.chi_squared, 0.0);
        assert!((bal.p_value - 1.0).abs() < 1e-12);
        assert!(!bal.statistically_significant);
        Ok(())
    }

    #[test]
    fn sorted_quantile_handles_non_finite_q_without_nan_or_panic() {
        for q in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            let empty = sorted_quantile(&[], q);
            assert!(empty.is_finite());
            assert_eq!(empty, 0.0);

            let single = sorted_quantile(&[42.0], q);
            assert!(single.is_finite());
            assert_eq!(single, 0.0);

            let multi = sorted_quantile(&[-10.0, 0.0, 10.0], q);
            assert!(multi.is_finite());
            assert_eq!(multi, 0.0);
        }
    }

    #[test]
    fn sorted_quantile_interpolates_extreme_f64_max_range_without_overflow() {
        let extreme = [-f64::MAX, f64::MAX];

        let q0 = sorted_quantile(&extreme, 0.0);
        assert_eq!(q0, -f64::MAX);
        assert!(q0.is_finite());

        let q1 = sorted_quantile(&extreme, 1.0);
        assert_eq!(q1, f64::MAX);
        assert!(q1.is_finite());

        let mid = sorted_quantile(&extreme, 0.5);
        assert!(mid.is_finite(), "midpoint must not overflow to inf/NaN");
        assert_eq!(mid, 0.0);

        let q25 = sorted_quantile(&extreme, 0.25);
        assert!(q25.is_finite(), "25th percentile must remain finite");
        assert!(q25 < 0.0);

        let q75 = sorted_quantile(&extreme, 0.75);
        assert!(q75.is_finite(), "75th percentile must remain finite");
        assert!(q75 > 0.0);

        // Exact-index hit (`lo == hi`) avoids unnecessary arithmetic.
        let tri = [-f64::MAX, 0.0, f64::MAX];
        assert_eq!(sorted_quantile(&tri, 0.0), -f64::MAX);
        assert_eq!(sorted_quantile(&tri, 0.5), 0.0);
        assert_eq!(sorted_quantile(&tri, 1.0), f64::MAX);

        // Out-of-range finite quantiles clamp cleanly.
        assert_eq!(sorted_quantile(&extreme, -5.0), -f64::MAX);
        assert_eq!(sorted_quantile(&extreme, 5.0), f64::MAX);
    }
}

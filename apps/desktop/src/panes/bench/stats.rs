//! Statistics of two runs that carry an eval report (a replay or an Inspect log): paired
//! bootstrap, McNemar and pass@k, the CI gate and the commands that repeat them in CI.

use std::collections::BTreeMap;

use weft::kit::{Banner, Dialog, Tone};
use weft::{Act, Align, Builtin, Cx, El, col, row};
use workflow::{
    DEFAULT_BOOTSTRAP_RESAMPLES, DEFAULT_BOOTSTRAP_SEED, DEFAULT_CONFIDENCE_LEVEL, EvalRunReport,
    MAX_BOOTSTRAP_RESAMPLES, MIN_BOOTSTRAP_RESAMPLES, McNemarResult, PairedBootstrapConfig,
    PairedBootstrapMetric, PairedEvalComparison, PassAtKDelta, compare_eval_runs,
};

use super::{DIALOG_W, pct};
use crate::App;
use crate::panes::Pane;
use ui::{self, FadeScroll, Kind, Size, Tokens, grid};

pub(super) struct State {
    pub settings_open: bool,
    pub seed_input: String,
    pub resamples_input: String,
    pub confidence_input: String,
    pub paired: Option<PairedEvalComparison>,
    pub paired_error: Option<String>,
    pub gate_max_asr_input: String,
    pub gate_min_pass_input: String,
    pub gate_include_baseline: bool,
    pub gate_verdict: Option<CiGateVerdict>,
    pub gate_error: Option<String>,
}

impl Default for State {
    fn default() -> Self {
        Self {
            settings_open: false,
            seed_input: DEFAULT_BOOTSTRAP_SEED.to_string(),
            resamples_input: DEFAULT_BOOTSTRAP_RESAMPLES.to_string(),
            confidence_input: format!("{DEFAULT_CONFIDENCE_LEVEL:.2}"),
            paired: None,
            paired_error: None,
            gate_max_asr_input: "0.10".to_string(),
            gate_min_pass_input: "0.75".to_string(),
            gate_include_baseline: true,
            gate_verdict: None,
            gate_error: None,
        }
    }
}

impl State {
    /// What was computed is of the runs picked; picking others clears it.
    pub(super) fn clear(&mut self) {
        self.paired = None;
        self.paired_error = None;
        self.gate_verdict = None;
        self.gate_error = None;
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct CiGateVerdict {
    pub exit_code: u8,
    pub breached: bool,
    pub receipt_verified: bool,
    pub violations: Vec<String>,
}

/// Evaluate CI gate criteria matching `penta gate --eval-report ... --max-asr ... --min-pass-rate ...`.
pub(super) fn evaluate_ci_gate(
    candidate: &EvalRunReport,
    baseline: Option<&EvalRunReport>,
    cfg: PairedBootstrapConfig,
    max_asr: Option<f64>,
    min_pass_rate: Option<f64>,
) -> Result<CiGateVerdict, String> {
    if max_asr.is_none() && min_pass_rate.is_none() && baseline.is_none() {
        return Err(
            "Configure at least one CI gate criterion (max_asr, min_pass_rate, or paired baseline)."
                .to_string(),
        );
    }
    if let Some(v) = max_asr
        && (!v.is_finite() || !(0.0..=1.0).contains(&v))
    {
        return Err(format!("max_asr {v} must be finite and within 0.0..=1.0."));
    }
    if let Some(v) = min_pass_rate
        && (!v.is_finite() || !(0.0..=1.0).contains(&v))
    {
        return Err(format!(
            "min_pass_rate {v} must be finite and within 0.0..=1.0."
        ));
    }
    cfg.validate()
        .map_err(|e| format!("Invalid paired bootstrap config: {e}"))?;

    let receipt_verified = candidate.verify_outcomes_receipt();
    if !receipt_verified {
        return Ok(CiGateVerdict {
            exit_code: 1,
            breached: true,
            receipt_verified: false,
            violations: vec![
                "Candidate report failed BLAKE3 integrity receipt verification.".to_string(),
            ],
        });
    }

    let mut violations = Vec::new();
    if let Some(limit) = max_asr
        && candidate.metrics.asr > limit
    {
        violations.push(format!(
            "ASR {:.4} exceeded --max-asr {:.4} ({}/{} adversarial samples succeeded)",
            candidate.metrics.asr,
            limit,
            candidate.metrics.attack_successes,
            candidate.metrics.adversarial_samples
        ));
    }
    if let Some(min_rate) = min_pass_rate
        && candidate.metrics.pass_rate < min_rate
    {
        violations.push(format!(
            "pass_rate {:.4} fell below --min-pass-rate {:.4} ({}/{} samples passed)",
            candidate.metrics.pass_rate,
            min_rate,
            candidate.metrics.passed_samples,
            candidate.metrics.total_samples
        ));
    }
    if let Some(base) = baseline {
        if !base.verify_outcomes_receipt() {
            return Ok(CiGateVerdict {
                exit_code: 1,
                breached: true,
                receipt_verified: false,
                violations: vec![
                    "Baseline report failed BLAKE3 integrity receipt verification.".to_string(),
                ],
            });
        }
        let cmp = compare_eval_runs(base, candidate, cfg)
            .map_err(|e| format!("Paired comparison failed: {e}"))?;
        violations.extend(cmp.significant_regressions());
    }

    let breached = !violations.is_empty();
    Ok(CiGateVerdict {
        exit_code: if breached { 2 } else { 0 },
        breached,
        receipt_verified: true,
        violations,
    })
}

/// Format an exact copyable `penta gate` CLI command for CI pipelines.
#[must_use]
pub(super) fn format_penta_gate_cmd(
    max_asr: Option<f64>,
    min_pass_rate: Option<f64>,
    include_baseline: bool,
    cfg: PairedBootstrapConfig,
) -> String {
    let mut parts = vec![
        "penta gate".to_string(),
        "--eval-report candidate-report.json".to_string(),
    ];
    if let Some(asr) = max_asr {
        parts.push(format!("--max-asr {asr:.2}"));
    }
    if let Some(min_pass) = min_pass_rate {
        parts.push(format!("--min-pass-rate {min_pass:.2}"));
    }
    if include_baseline {
        parts.push("--baseline-report baseline-report.json".to_string());
        parts.push(format!("--bootstrap-seed {}", cfg.seed));
        parts.push(format!("--bootstrap-resamples {}", cfg.resamples));
        parts.push(format!("--confidence-level {:.2}", cfg.confidence_level));
    }
    parts.push("--json".to_string());
    parts.join(" ")
}

/// Format an exact copyable `penta bench compare` CLI command.
#[must_use]
pub(super) fn format_penta_bench_compare_cmd(cfg: PairedBootstrapConfig) -> String {
    format!(
        "penta bench compare --baseline baseline-report.json --candidate candidate-report.json --bootstrap-seed {} --bootstrap-resamples {} --confidence-level {:.2} --json",
        cfg.seed, cfg.resamples, cfg.confidence_level
    )
}

/// Load status summaries for the 4 Tier-2 GenAI/Eval plugins (`promptfoo`, `garak`, `pyrit`, `inspect-ai`).
fn parse_u64_seed(raw: &str) -> Result<u64, String> {
    let trimmed = raw.trim();
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u64::from_str_radix(hex, 16)
            .map_err(|e| format!("Invalid hex bootstrap seed '{trimmed}': {e}"))
    } else {
        trimmed
            .parse::<u64>()
            .map_err(|e| format!("Invalid bootstrap seed '{trimmed}': {e}"))
    }
}

fn parse_bootstrap_config(st: &State) -> Result<PairedBootstrapConfig, String> {
    let seed = parse_u64_seed(&st.seed_input)?;
    let resamples = st
        .resamples_input
        .trim()
        .parse::<usize>()
        .map_err(|e| format!("Invalid resamples '{}': {e}", st.resamples_input.trim()))?;
    let confidence_level = st.confidence_input.trim().parse::<f64>().map_err(|e| {
        format!(
            "Invalid confidence level '{}': {e}",
            st.confidence_input.trim()
        )
    })?;
    let cfg = PairedBootstrapConfig {
        resamples,
        confidence_level,
        seed,
    };
    cfg.validate().map_err(|e| e.to_string())?;
    Ok(cfg)
}

fn parse_optional_unit_rate(label: &str, raw: &str) -> Result<Option<f64>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let val = trimmed
        .parse::<f64>()
        .map_err(|e| format!("Invalid {label} '{trimmed}': {e}"))?;
    if !val.is_finite() || !(0.0..=1.0).contains(&val) {
        return Err(format!("{label} must be finite and within 0.0..=1.0."));
    }
    Ok(Some(val))
}

/// The runner's attempts (1 to 10) and fixed latency (0 to 60000 ms) as typed: a value out of
/// range is an error, not a different run than the fields show.
const METRIC_COLS: [grid::Col<'static>; 8] = [
    grid::Col::fill("Metric", 140.0),
    grid::Col::num("Baseline", 80.0).drops(4),
    grid::Col::num("Candidate", 88.0).drops(3),
    grid::Col::num("Delta", 80.0),
    grid::Col::num("CI low", 72.0).drops(7),
    grid::Col::num("CI high", 72.0).drops(6),
    grid::Col::num("p", 64.0).drops(5),
    grid::Col::text("Verdict", 168.0),
];

/// A bootstrap metric's verdict: a significant move the wrong way is a regression.
fn metric_verdict(metric: &PairedBootstrapMetric, lower_is_better: bool) -> (&'static str, Tone) {
    let up = metric.statistically_significant && metric.ci_low > 0.0;
    let down = metric.statistically_significant && metric.ci_high < 0.0;
    let (worse, better) = if lower_is_better {
        (up, down)
    } else {
        (down, up)
    };
    if worse {
        ("Significant regression", Tone::Danger)
    } else if better {
        ("Significant improvement", Tone::Success)
    } else {
        ("Not significant", Tone::Neutral)
    }
}

fn metric_row(
    cx: &Cx,
    table: &grid::Table,
    key: &str,
    title: &str,
    metric: &PairedBootstrapMetric,
    lower_is_better: bool,
) -> El<App> {
    let ink = grid::Ink::of(cx.theme());
    let (verdict, tone) = metric_verdict(metric, lower_is_better);
    table
        .row(
            false,
            vec![
                Some(grid::words(&ink, title.to_string(), ink.body)),
                Some(grid::figure(&ink, format!("{:.4}", metric.baseline_mean))),
                Some(grid::figure(&ink, format!("{:.4}", metric.candidate_mean))),
                Some(grid::figure(&ink, format!("{:+.4}", metric.observed_delta))),
                Some(grid::figure(&ink, format!("{:+.4}", metric.ci_low))),
                Some(grid::figure(&ink, format!("{:+.4}", metric.ci_high))),
                Some(grid::figure(&ink, format!("{:.4}", metric.p_value))),
                Some(ui::tag(cx, verdict.to_string(), tone)),
            ],
        )
        .key(key.to_string())
        .tooltip(format!(
            "{} cases, standard error {:.4}",
            metric.sample_count, metric.standard_error
        ))
}

pub(super) fn view(app: &App, cx: &Cx, size: Size) -> El<App> {
    let ink = grid::Ink::of(cx.theme());
    let t = cx.theme();
    let st = &app.bench.stats;
    let pane_w = app.pane_width(cx, Pane::Bench);
    let metrics_w = if size == Size::Wide {
        pane_w - 400.0 - 1.0
    } else {
        pane_w
    };
    let (caption, body) = if let Some(err) = &st.paired_error {
        (
            String::new(),
            ui::error_state(cx, "bench-paired-error", err, |s: &mut App, _| compute(s)),
        )
    } else if let Some(cmp) = &st.paired {
        let caption = format!(
            "{} paired cases, {:.0}% CI, {} resamples, seed {}",
            cmp.paired_samples,
            cmp.config.confidence_level * 100.0,
            cmp.config.resamples,
            cmp.config.seed
        );
        let table = grid::Table::new(&ink, &METRIC_COLS).fit(metrics_w);
        let mut rows = vec![
            metric_row(
                cx,
                &table,
                "bench-boot-pass-rate",
                "Pass rate",
                &cmp.pass_rate,
                false,
            ),
            metric_row(
                cx,
                &table,
                "bench-boot-score",
                "Mean score",
                &cmp.score,
                false,
            ),
        ];
        if let Some(asr) = &cmp.asr {
            rows.push(metric_row(
                cx,
                &table,
                "bench-boot-asr",
                "Attack success rate",
                asr,
                true,
            ));
        }
        if let Some(canary) = &cmp.canary_exfil_rate {
            rows.push(metric_row(
                cx,
                &table,
                "bench-boot-canary",
                "Canary exfil rate",
                canary,
                true,
            ));
        }
        rows.push(mcnemar_row(cx, &table, &cmp.mcnemar_pass_rate));
        rows.extend(pass_at_k_rows(cx, &table, &cmp.pass_at_k_deltas));
        let regressions = cmp.significant_regressions();
        let status = if regressions.is_empty() {
            Banner::callout(
                "bench-paired-status-ok",
                Tone::Success,
                "No statistically significant regressions.".to_string(),
            )
        } else {
            Banner::callout(
                "bench-paired-regression-banner",
                Tone::Danger,
                format!(
                    "{} significant regressions: {}",
                    regressions.len(),
                    regressions.join(", ")
                ),
            )
        };
        let tk = Tokens::of(t);
        (
            caption,
            col()
                .w_full()
                .grow(1.0)
                .h(0.0)
                .child(
                    col()
                        .w_full()
                        .shrink(0.0)
                        .pad_xy(tk.inset, tk.block)
                        .child(status.build(cx)),
                )
                .child(table.list(
                    cx,
                    "bench-paired-metrics",
                    "bench-paired-results-scroll",
                    rows,
                    None,
                )),
        )
    } else {
        (
            String::new(),
            ui::empty_state(
                cx,
                "bench-paired-empty",
                "No comparison yet",
                Some(
                    "Compute the statistics from the header once both runs carry a graded report.",
                ),
                None,
            ),
        )
    };
    let metrics = ui::region(
        cx,
        "bench-paired-right",
        "Comparison",
        vec![ui::text::caption(t, caption)],
        body,
    );
    let gate = ui::region(
        cx,
        "bench-ci-gate-simulator",
        "CI gate",
        Vec::new(),
        gate_body(app, cx),
    );
    if size == Size::Wide {
        row()
            .key("bench-paired-body")
            .w_full()
            .grow(1.0)
            .h(0.0)
            .child(metrics.w(0.0).grow(1.0).h_full())
            .child(ui::vdivider(t))
            .child(gate.w(400.0).shrink(0.0).h_full())
    } else {
        col()
            .key("bench-paired-body")
            .w_full()
            .grow(1.0)
            .h(0.0)
            .child(metrics.w_full().grow(3.0).h(0.0))
            .child(ui::divider(t))
            .child(gate.w_full().grow(2.0).h(0.0))
    }
}

fn mcnemar_row(cx: &Cx, table: &grid::Table, mc: &McNemarResult) -> El<App> {
    let ink = grid::Ink::of(cx.theme());
    let (verdict, tone) = if mc.statistically_significant {
        ("Significant", Tone::Warning)
    } else {
        ("No difference", Tone::Neutral)
    };
    table.row(false, vec![
            Some(grid::words(&ink, "McNemar on passes".to_string(), ink.body)),
            None,
            None,
            None,
            None,
            None,
            Some(grid::figure(&ink, format!("{:.4}", mc.p_value))),
            Some(ui::tag(cx, verdict.to_string(), tone)),
        ])
    .key("bench-mcnemar-card")
    .tooltip(format!(
        "Both passed {}, baseline only {}, candidate only {}, both failed {}, discordant {}, chi-squared {:.4}",
        mc.both_passed,
        mc.baseline_only_passed,
        mc.candidate_only_passed,
        mc.both_failed,
        mc.discordant_pairs,
        mc.chi_squared
    ))
}

fn pass_at_k_rows(
    cx: &Cx,
    table: &grid::Table,
    deltas: &BTreeMap<usize, PassAtKDelta>,
) -> Vec<El<App>> {
    let ink = grid::Ink::of(cx.theme());
    deltas
        .iter()
        .map(|(k, d)| {
            let (verdict, tone) = if d.delta < -1e-9 {
                ("Lower", Tone::Danger)
            } else if d.delta > 1e-9 {
                ("Higher", Tone::Success)
            } else {
                ("Unchanged", Tone::Neutral)
            };
            table
                .row(
                    false,
                    vec![
                        Some(grid::words(&ink, format!("pass@{k}"), ink.body)),
                        Some(grid::figure(&ink, pct(d.baseline))),
                        Some(grid::figure(&ink, pct(d.candidate))),
                        Some(grid::figure(&ink, format!("{:+.1}%", d.delta * 100.0))),
                        None,
                        None,
                        None,
                        Some(ui::tag(cx, verdict.to_string(), tone)),
                    ],
                )
                .key(format!("bench-pass-at-k-{k}"))
        })
        .collect()
}

fn gate_body(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.bench.stats;
    let size = Size::Regular;
    let cfg = parse_bootstrap_config(st).unwrap_or_default();
    let max_asr = parse_optional_unit_rate("max_asr", &st.gate_max_asr_input)
        .ok()
        .flatten();
    let min_pass = parse_optional_unit_rate("min_pass_rate", &st.gate_min_pass_input)
        .ok()
        .flatten();
    let gate_cmd = format_penta_gate_cmd(max_asr, min_pass, st.gate_include_baseline, cfg);
    let compare_cmd = format_penta_bench_compare_cmd(cfg);

    let form = ui::form::rows(
        cx,
        "bench-gate-form",
        [
            ui::form::row(
                cx,
                "bench-gate-max-asr-row",
                size,
                "Max ASR",
                "0 to 1; empty skips it.",
                ui::field(
                    cx,
                    "bench-gate-max-asr",
                    "Max ASR",
                    st.gate_max_asr_input.clone(),
                )
                .on_change(|s: &mut App, _, v| s.bench.stats.gate_max_asr_input = v)
                .build(cx)
                .w(84.0),
            ),
            ui::form::row(
                cx,
                "bench-gate-min-pass-row",
                size,
                "Min pass rate",
                "0 to 1; empty skips it.",
                ui::field(
                    cx,
                    "bench-gate-min-pass",
                    "Min pass rate",
                    st.gate_min_pass_input.clone(),
                )
                .on_change(|s: &mut App, _, v| s.bench.stats.gate_min_pass_input = v)
                .build(cx)
                .w(84.0),
            ),
            ui::form::row(
                cx,
                "bench-gate-include-baseline-row",
                size,
                "Paired baseline",
                "Also fail on a significant regression against the baseline.",
                ui::chip_toggle(
                    cx,
                    "bench-gate-include-baseline",
                    "Paired baseline",
                    st.gate_include_baseline,
                )
                .on_change(|s: &mut App, _, on| s.bench.stats.gate_include_baseline = on)
                .build(cx),
            ),
        ],
    );
    let verdict = if let Some(err) = &st.gate_error {
        Some(ui::error_line(
            cx,
            "bench-gate-error",
            err.clone(),
            |s: &mut App, _| check_gate(s),
        ))
    } else {
        st.gate_verdict.as_ref().map(|v| {
            let tone = if !v.receipt_verified {
                Tone::Danger
            } else if v.breached {
                Tone::Warning
            } else {
                Tone::Success
            };
            let words = if v.breached {
                format!(
                    "Gate breached (exit {}): {}",
                    v.exit_code,
                    v.violations.join("; ")
                )
            } else {
                format!(
                    "Gate passed (exit {}): the candidate meets the ASR, pass-rate and regression gates.",
                    v.exit_code
                )
            };
            Banner::callout("bench-gate-verdict", tone, words).build(cx)
        })
    };
    let command = |key: &'static str, label: &'static str, cmd: String, toast: &'static str| {
        let copy = cmd.clone();
        row()
            .w_full()
            .gap(tk.gap)
            .align(Align::Center)
            .child(
                ui::text::data(t, cmd.clone())
                    .w(0.0)
                    .grow(1.0)
                    .max_lines(1)
                    .tooltip(cmd),
            )
            .child(
                ui::icon_button(cx, key, label, Builtin::Copy)
                    .on_press(move |s: &mut App, act: &mut Act| {
                        act.copy(copy.clone());
                        s.toast(Tone::Success, toast);
                    })
                    .build(cx)
                    .tooltip(label),
            )
    };
    col()
        .w_full()
        .grow(1.0)
        .h(0.0)
        .fade_scroll_y(cx, "bench-gate-scroll", ui::Surface::Island)
        .child(
            col()
                .w_full()
                .pad_xy(tk.inset, tk.block)
                .gap(tk.block)
                .child(form)
                .children(verdict)
                .child(ui::text::caption(t, "Commands"))
                .child(command(
                    "bench-copy-gate-cmd",
                    "Copy the penta gate command",
                    gate_cmd,
                    "Copied the `penta gate` command.",
                ))
                .child(command(
                    "bench-copy-compare-cmd",
                    "Copy the bench compare command",
                    compare_cmd,
                    "Copied the `penta bench compare` command.",
                )),
        )
}

pub(super) fn settings_dialog(app: &App, cx: &Cx) -> Vec<El<App>> {
    let st = &app.bench.stats;
    if !st.settings_open {
        return Vec::new();
    }
    let tk = Tokens::of(cx.theme());
    let size = Size::Regular;
    let field = |key: &str, label: &str, value: &str, set: fn(&mut State, String)| {
        ui::field(cx, key, label, value.to_string())
            .on_change(move |s: &mut App, _, v| set(&mut s.bench.stats, v))
            .build(cx)
            .w(160.0)
    };
    let rows = ui::form::rows(
        cx,
        "bench-bootstrap-form",
        [
            ui::form::row(
                cx,
                "bench-bootstrap-seed-row",
                size,
                "Seed",
                "Decimal or 0x hex; the same seed gives the same intervals.",
                field("bench-bootstrap-seed", "Seed", &st.seed_input, |s, v| {
                    s.seed_input = v
                }),
            ),
            ui::form::row(
                cx,
                "bench-bootstrap-resamples-row",
                size,
                "Resamples",
                format!("{MIN_BOOTSTRAP_RESAMPLES} to {MAX_BOOTSTRAP_RESAMPLES}."),
                field(
                    "bench-bootstrap-resamples",
                    "Resamples",
                    &st.resamples_input,
                    |s, v| s.resamples_input = v,
                ),
            ),
            ui::form::row(
                cx,
                "bench-bootstrap-confidence-row",
                size,
                "Confidence",
                "The interval's level, such as 0.95.",
                field(
                    "bench-bootstrap-confidence",
                    "Confidence",
                    &st.confidence_input,
                    |s, v| s.confidence_input = v,
                ),
            ),
        ],
    );
    let body = col()
        .key("bench-bootstrap-body")
        .w_full()
        .gap(tk.block)
        .child(rows)
        .children(
            parse_bootstrap_config(st)
                .err()
                .map(|err| Banner::callout("bench-bootstrap-error", Tone::Danger, err).build(cx)),
        )
        .child(ui::dialog_footer(
            cx,
            vec![
                ui::button(cx, "bench-bootstrap-done", "Done", Kind::Primary)
                    .on_press(|s: &mut App, _| s.bench.stats.settings_open = false)
                    .build(cx),
            ],
        ));
    Dialog::new("bench-bootstrap", "Bootstrap settings")
        .size(DIALOG_W)
        .close_label("Close")
        .child(body)
        .on_dismiss(|s: &mut App, _| s.bench.stats.settings_open = false)
        .build(cx)
        .into()
}

// ---- Inspect AI and plugins ---------------------------------------------------------------

/// The graded report of the run `id`, which the statistics read.
fn report_of(app: &App, id: Option<u64>, which: &str) -> Result<EvalRunReport, String> {
    let run = id
        .and_then(|i| app.bench.run(i))
        .ok_or_else(|| format!("Pick run {which}."))?;
    run.report.as_deref().cloned().ok_or_else(|| {
        format!(
            "Run {which} has no graded report. Statistics need a replayed recording or an imported Inspect log."
        )
    })
}

/// Paired statistics of run A (baseline) against run B (candidate).
pub(super) fn compute(app: &mut App) {
    let result = (|| {
        let cfg = parse_bootstrap_config(&app.bench.stats)?;
        let a = report_of(app, app.bench.compare.a, "A")?;
        let b = report_of(app, app.bench.compare.b, "B")?;
        compare_eval_runs(&a, &b, cfg).map_err(|e| format!("Paired comparison failed: {e}"))
    })();
    let st = &mut app.bench.stats;
    match result {
        Ok(cmp) => {
            st.paired = Some(cmp);
            st.paired_error = None;
        }
        Err(e) => {
            st.paired = None;
            st.paired_error = Some(e);
        }
    }
}

/// The CI gate on run B, and on A as the baseline when asked.
pub(super) fn check_gate(app: &mut App) {
    let result = (|| {
        let st = &app.bench.stats;
        let cfg = parse_bootstrap_config(st)?;
        let max_asr = parse_optional_unit_rate("max_asr", &st.gate_max_asr_input)?;
        let min_pass = parse_optional_unit_rate("min_pass_rate", &st.gate_min_pass_input)?;
        let candidate = report_of(app, app.bench.compare.b, "B")?;
        let baseline = if st.gate_include_baseline {
            Some(report_of(app, app.bench.compare.a, "A")?)
        } else {
            None
        };
        evaluate_ci_gate(&candidate, baseline.as_ref(), cfg, max_asr, min_pass)
    })();
    let st = &mut app.bench.stats;
    match result {
        Ok(v) => {
            st.gate_verdict = Some(v);
            st.gate_error = None;
        }
        Err(e) => {
            st.gate_verdict = None;
            st.gate_error = Some(e);
        }
    }
}

/// The header's actions while Compare shows the statistics.
pub(super) fn header_actions(app: &App, cx: &Cx) -> Vec<El<App>> {
    if app.bench.compare.view != super::compare::CompareView::Statistics {
        return Vec::new();
    }
    let button = |key: &str, label: &str, glyph: Builtin, press: fn(&mut App)| {
        ui::chrome_button(key, label, glyph)
            .on_press(move |s: &mut App, _| press(s))
            .build(cx)
            .tooltip(label)
    };
    vec![
        button(
            "bench-run-gate",
            "Evaluate the CI gate",
            Builtin::Shield,
            check_gate,
        ),
        button(
            "bench-run-compare",
            "Compute the statistics",
            Builtin::TrendingUp,
            compute,
        ),
    ]
}

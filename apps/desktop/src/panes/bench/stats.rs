//! Statistics of two runs that carry an eval report (a replay or an Inspect log): paired
//! bootstrap, McNemar and pass@k, the CI gate and the commands that repeat them in CI.

use std::collections::BTreeMap;

use weft::kit::{Dialog, MenuOption, Tone};
use weft::{Act, Align, Builtin, Cx, El, Strings, col, el, row};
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

/// Evaluate CI gate criteria matching `penta-cli gate --eval-report ... --max-asr ... --min-pass-rate ...`.
pub(super) fn evaluate_ci_gate(
    candidate: &EvalRunReport,
    baseline: Option<&EvalRunReport>,
    cfg: PairedBootstrapConfig,
    max_asr: Option<f64>,
    min_pass_rate: Option<f64>,
) -> Result<CiGateVerdict, String> {
    if max_asr.is_none() && min_pass_rate.is_none() && baseline.is_none() {
        return Err(crate::i18n::text("bench.gate.no_criterion"));
    }
    if let Some(v) = max_asr
        && (!v.is_finite() || !(0.0..=1.0).contains(&v))
    {
        return Err(crate::i18n::format(
            "bench.gate.rate_range",
            &[("name", &format!("max_asr {v}"))],
        ));
    }
    if let Some(v) = min_pass_rate
        && (!v.is_finite() || !(0.0..=1.0).contains(&v))
    {
        return Err(crate::i18n::format(
            "bench.gate.rate_range",
            &[("name", &format!("min_pass_rate {v}"))],
        ));
    }
    cfg.validate()
        .map_err(|e| crate::i18n::format("bench.gate.bad_config", &[("error", &e)]))?;

    let receipt_verified = candidate.verify_outcomes_receipt();
    if !receipt_verified {
        return Ok(CiGateVerdict {
            exit_code: 1,
            breached: true,
            receipt_verified: false,
            violations: vec![crate::i18n::text("bench.gate.candidate_receipt")],
        });
    }

    let mut violations = Vec::new();
    if let Some(limit) = max_asr
        && candidate.metrics.asr > limit
    {
        violations.push(crate::i18n::format(
            "bench.gate.asr",
            &[
                ("value", &format!("{:.4}", candidate.metrics.asr)),
                ("limit", &format!("{limit:.4}")),
                ("done", &candidate.metrics.attack_successes),
                ("all", &candidate.metrics.adversarial_samples),
            ],
        ));
    }
    if let Some(min_rate) = min_pass_rate
        && candidate.metrics.pass_rate < min_rate
    {
        violations.push(crate::i18n::format(
            "bench.gate.pass_rate",
            &[
                ("value", &format!("{:.4}", candidate.metrics.pass_rate)),
                ("limit", &format!("{min_rate:.4}")),
                ("done", &candidate.metrics.passed_samples),
                ("all", &candidate.metrics.total_samples),
            ],
        ));
    }
    if let Some(base) = baseline {
        if !base.verify_outcomes_receipt() {
            return Ok(CiGateVerdict {
                exit_code: 1,
                breached: true,
                receipt_verified: false,
                violations: vec![crate::i18n::text("bench.gate.baseline_receipt")],
            });
        }
        let cmp = compare_eval_runs(base, candidate, cfg).map_err(paired_failed)?;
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

fn paired_failed(error: impl std::fmt::Display) -> String {
    crate::i18n::format("bench.gate.paired_failed", &[("error", &error)])
}

/// Format an exact copyable `penta-cli gate` CLI command for CI pipelines.
#[must_use]
pub(super) fn format_penta_gate_cmd(
    max_asr: Option<f64>,
    min_pass_rate: Option<f64>,
    include_baseline: bool,
    cfg: PairedBootstrapConfig,
) -> String {
    let mut parts = vec![
        "penta-cli gate".to_string(),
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

/// Format an exact copyable `penta-cli bench compare` CLI command.
#[must_use]
pub(super) fn format_penta_bench_compare_cmd(cfg: PairedBootstrapConfig) -> String {
    format!(
        "penta-cli bench compare --baseline baseline-report.json --candidate candidate-report.json --bootstrap-seed {} --bootstrap-resamples {} --confidence-level {:.2} --json",
        cfg.seed, cfg.resamples, cfg.confidence_level
    )
}

fn parse_u64_seed(raw: &str) -> Result<u64, String> {
    let trimmed = raw.trim();
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u64::from_str_radix(hex, 16).map_err(|e| {
            crate::i18n::format("bench.gate.bad_hex", &[("value", &trimmed), ("error", &e)])
        })
    } else {
        trimmed.parse::<u64>().map_err(|e| {
            crate::i18n::format("bench.gate.bad_seed", &[("value", &trimmed), ("error", &e)])
        })
    }
}

fn parse_bootstrap_config(st: &State) -> Result<PairedBootstrapConfig, String> {
    let seed = parse_u64_seed(&st.seed_input)?;
    let resamples = st.resamples_input.trim().parse::<usize>().map_err(|e| {
        crate::i18n::format(
            "bench.gate.bad_resamples",
            &[("value", &st.resamples_input.trim()), ("error", &e)],
        )
    })?;
    let confidence_level = st.confidence_input.trim().parse::<f64>().map_err(|e| {
        crate::i18n::format(
            "bench.gate.bad_confidence",
            &[("value", &st.confidence_input.trim()), ("error", &e)],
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
    let val = trimmed.parse::<f64>().map_err(|e| {
        crate::i18n::format(
            "bench.gate.bad_rate",
            &[("name", &label), ("value", &trimmed), ("error", &e)],
        )
    })?;
    if !val.is_finite() || !(0.0..=1.0).contains(&val) {
        return Err(crate::i18n::format(
            "bench.gate.rate_range",
            &[("name", &label)],
        ));
    }
    Ok(Some(val))
}

/// The runner's attempts (1 to 10) and fixed latency (0 to 60000 ms) as typed: a value out of
/// range is an error, not a different run than the fields show.
fn metric_cols(words: &Strings) -> [grid::Col<'_>; 8] {
    [
        grid::Col::fill(words.get("bench.col.metric"), 140.0),
        grid::Col::num(words.get("bench.col.baseline"), 80.0).drops(4),
        grid::Col::num(words.get("bench.col.candidate"), 88.0).drops(3),
        grid::Col::num(words.get("bench.col.delta"), 80.0),
        grid::Col::num(words.get("bench.col.ci_low"), 72.0).drops(7),
        grid::Col::num(words.get("bench.col.ci_high"), 72.0).drops(6),
        grid::Col::num("p", 64.0).drops(5),
        grid::Col::text(words.get("bench.col.verdict"), 168.0),
    ]
}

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
        ("bench.verdict.regression", Tone::Danger)
    } else if better {
        ("bench.verdict.improvement", Tone::Success)
    } else {
        ("bench.verdict.not_significant", Tone::Neutral)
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
                Some(ui::tag(cx, cx.text(verdict), tone)),
            ],
        )
        .key(key.to_string())
        .tooltip(cx.format(
            "bench.stats.metric_tip",
            &[
                ("count", &metric.sample_count),
                ("error", &format!("{:.4}", metric.standard_error)),
            ],
        ))
}

pub(super) fn view(app: &App, cx: &Cx, size: Size, height: f32) -> El<App> {
    let ink = grid::Ink::of(cx.theme());
    let t = cx.theme();
    let st = &app.bench.stats;
    let pane_w = app.pane_width(cx, Pane::Bench);
    // The comparison beside the CI gate (over it unless the pane is wide), the divider moving
    // the share.
    let split = ui::split(
        "bench-stats-split",
        cx.text("bench.resize_sides"),
        &app.bench.splits.get("bench-stats-split"),
        (pane_w, height),
    )
    .stack(size != Size::Wide)
    .initial(if size == Size::Wide {
        ((pane_w - 400.0) / pane_w.max(1.0)).clamp(0.3, 0.7)
    } else {
        0.6
    })
    .min(360.0, 320.0);
    let metrics_w = split.layout().first.0;
    let gate_w = split.layout().second.0;
    let (caption, body) = if let Some(err) = &st.paired_error {
        (
            String::new(),
            ui::error_state(cx, "bench-paired-error", err, |s: &mut App, _| compute(s)),
        )
    } else if let Some(cmp) = &st.paired {
        let caption = cx.format(
            "bench.stats.caption",
            &[
                ("cases", &cmp.paired_samples),
                (
                    "level",
                    &format!("{:.0}", cmp.config.confidence_level * 100.0),
                ),
                ("resamples", &cmp.config.resamples),
                ("seed", &cmp.config.seed),
            ],
        );
        let cols = metric_cols(cx.strings());
        let table = grid::Table::new(&ink, &cols).fit(metrics_w);
        let mut rows = vec![
            metric_row(
                cx,
                &table,
                "bench-boot-pass-rate",
                cx.text("bench.metric.pass_rate"),
                &cmp.pass_rate,
                false,
            ),
            metric_row(
                cx,
                &table,
                "bench-boot-score",
                cx.text("bench.metric.score"),
                &cmp.score,
                false,
            ),
        ];
        if let Some(asr) = &cmp.asr {
            rows.push(metric_row(
                cx,
                &table,
                "bench-boot-asr",
                cx.text("bench.metric.asr"),
                asr,
                true,
            ));
        }
        if let Some(canary) = &cmp.canary_exfil_rate {
            rows.push(metric_row(
                cx,
                &table,
                "bench-boot-canary",
                cx.text("bench.metric.canary"),
                canary,
                true,
            ));
        }
        rows.push(mcnemar_row(cx, &table, &cmp.mcnemar_pass_rate));
        rows.extend(pass_at_k_rows(cx, &table, &cmp.pass_at_k_deltas));
        let regressions = cmp.significant_regressions();
        let status = if regressions.is_empty() {
            ui::text::body(t, cx.text("bench.stats.no_regressions"))
                .key("bench-paired-status-ok")
                .color(t.colors.success)
        } else {
            ui::text::body(
                t,
                cx.plural(
                    "bench.stats.regressions",
                    regressions.len() as f64,
                    &[
                        ("count", &regressions.len()),
                        ("list", &regressions.join(", ")),
                    ],
                ),
            )
            .key("bench-paired-regression-banner")
            .color(t.colors.danger)
        }
        .w_full();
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
                        .child(status),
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
                cx.text("bench.stats.empty.title"),
                Some(cx.text("bench.stats.empty.body")),
                None,
            ),
        )
    };
    let metrics = ui::region(
        cx,
        "bench-paired-right",
        cx.text("bench.stats.comparison"),
        vec![ui::text::caption(t, caption)],
        body,
    );
    let gate = ui::region(
        cx,
        "bench-ci-gate-simulator",
        cx.text("bench.stats.gate"),
        Vec::new(),
        gate_body(app, cx, gate_w - 2.0 * Tokens::of(t).inset),
    );
    split
        .build(cx, metrics, gate, |s| {
            s.bench.splits.at("bench-stats-split")
        })
        .key("bench-paired-body")
        .grow(1.0)
        .h(0.0)
}

fn mcnemar_row(cx: &Cx, table: &grid::Table, mc: &McNemarResult) -> El<App> {
    let ink = grid::Ink::of(cx.theme());
    let (verdict, tone) = if mc.statistically_significant {
        ("bench.verdict.significant", Tone::Warning)
    } else {
        ("bench.verdict.no_difference", Tone::Neutral)
    };
    table
        .row(
            false,
            vec![
                Some(grid::words(
                    &ink,
                    cx.text("bench.metric.mcnemar").to_string(),
                    ink.body,
                )),
                None,
                None,
                None,
                None,
                None,
                Some(grid::figure(&ink, format!("{:.4}", mc.p_value))),
                Some(ui::tag(cx, cx.text(verdict), tone)),
            ],
        )
        .key("bench-mcnemar-card")
        .tooltip(cx.format(
            "bench.stats.mcnemar_tip",
            &[
                ("both", &mc.both_passed),
                ("baseline", &mc.baseline_only_passed),
                ("candidate", &mc.candidate_only_passed),
                ("failed", &mc.both_failed),
                ("discordant", &mc.discordant_pairs),
                ("chi", &format!("{:.4}", mc.chi_squared)),
            ],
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
                ("bench.verdict.lower", Tone::Danger)
            } else if d.delta > 1e-9 {
                ("bench.verdict.higher", Tone::Success)
            } else {
                ("bench.verdict.unchanged", Tone::Neutral)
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
                        Some(ui::tag(cx, cx.text(verdict), tone)),
                    ],
                )
                .key(format!("bench-pass-at-k-{k}"))
        })
        .collect()
}

fn gate_body(app: &App, cx: &Cx, width: f32) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.bench.stats;
    let cfg = parse_bootstrap_config(st).unwrap_or_default();
    let max_asr = parse_optional_unit_rate("max_asr", &st.gate_max_asr_input)
        .ok()
        .flatten();
    let min_pass = parse_optional_unit_rate("min_pass_rate", &st.gate_min_pass_input)
        .ok()
        .flatten();
    let gate_cmd = format_penta_gate_cmd(max_asr, min_pass, st.gate_include_baseline, cfg);
    let compare_cmd = format_penta_bench_compare_cmd(cfg);

    let rate = |key: &'static str, label: &str, value: &str, set: fn(&mut State, String)| {
        let input = ui::field(cx, key, label, value.to_string())
            .on_change(move |s: &mut App, _, v| set(&mut s.bench.stats, v))
            .build(cx)
            .w_full();
        (
            ui::form::Width::Short,
            ui::form::field(cx, &format!("{key}-row"), label, input),
        )
    };
    let form = col()
        .w_full()
        .gap(tk.block)
        .child(ui::form::grid(
            cx,
            width,
            vec![
                rate(
                    "bench-gate-max-asr",
                    cx.text("bench.gate.max_asr"),
                    &st.gate_max_asr_input,
                    |s, v| s.gate_max_asr_input = v,
                ),
                rate(
                    "bench-gate-min-pass",
                    cx.text("bench.gate.min_pass"),
                    &st.gate_min_pass_input,
                    |s, v| s.gate_min_pass_input = v,
                ),
            ],
        ))
        .child(
            row()
                .w_full()
                .gap(tk.gap)
                .align(Align::Center)
                .child(
                    ui::switch(
                        "bench-gate-include-baseline",
                        cx.text("bench.gate.against_a"),
                    )
                    .on(st.gate_include_baseline)
                    .on_change(|s: &mut App, _, on| s.bench.stats.gate_include_baseline = on)
                    .build(cx),
                )
                .child(el().grow(1.0))
                .child(ui::info(cx, "bench-gate-help", cx.text("bench.gate.help"))),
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
                t.colors.danger
            } else if v.breached {
                t.colors.warning
            } else {
                t.colors.success
            };
            let words = if v.breached {
                cx.format(
                    "bench.gate.breached",
                    &[
                        ("code", &v.exit_code),
                        ("violations", &v.violations.join("; ")),
                    ],
                )
            } else {
                cx.format("bench.gate.passed", &[("code", &v.exit_code)])
            };
            ui::text::body(t, words)
                .key("bench-gate-verdict")
                .color(tone)
                .w_full()
        })
    };
    let command = |key: &'static str, label: &str, cmd: String, toast: &'static str| {
        let copy = cmd.clone();
        row()
            .w_full()
            .gap(tk.gap)
            .align(Align::Center)
            .child(
                ui::text::data(t, cmd.clone())
                    .w(0.0)
                    .grow(1.0)
                    .wrap(true)
                    .break_words(true)
                    .max_lines(4)
                    .tooltip(cmd),
            )
            .child(
                ui::icon_button(cx, key, label, Builtin::Copy)
                    .on_press(move |s: &mut App, act: &mut Act| {
                        act.copy(copy.clone());
                        s.toast(Tone::Success, s.text(toast));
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
                .child(ui::text::caption(t, cx.text("bench.gate.commands")))
                .child(command(
                    "bench-copy-gate-cmd",
                    cx.text("bench.gate.copy_gate"),
                    gate_cmd,
                    "bench.gate.copied_gate",
                ))
                .child(command(
                    "bench-copy-compare-cmd",
                    cx.text("bench.gate.copy_compare"),
                    compare_cmd,
                    "bench.gate.copied_compare",
                )),
        )
}

pub(super) fn settings_dialog(app: &App, cx: &Cx) -> Vec<El<App>> {
    let st = &app.bench.stats;
    if !st.settings_open {
        return Vec::new();
    }
    let t = cx.theme();
    let tk = Tokens::of(t);
    let field = |key: &'static str, label: &str, value: &str, set: fn(&mut State, String)| {
        let input = ui::field(cx, key, label, value.to_string())
            .on_change(move |s: &mut App, _, v| set(&mut s.bench.stats, v))
            .build(cx)
            .w_full();
        ui::form::field(cx, &format!("{key}-row"), label, input)
    };
    let body = col()
        .key("bench-bootstrap-body")
        .w_full()
        .gap(tk.block)
        .child(field(
            "bench-bootstrap-seed",
            cx.text("bench.boot.seed"),
            &st.seed_input,
            |s, v| s.seed_input = v,
        ))
        .child(field(
            "bench-bootstrap-resamples",
            &cx.format(
                "bench.boot.resamples",
                &[
                    ("min", &MIN_BOOTSTRAP_RESAMPLES),
                    ("max", &MAX_BOOTSTRAP_RESAMPLES),
                ],
            ),
            &st.resamples_input,
            |s, v| s.resamples_input = v,
        ))
        .child(field(
            "bench-bootstrap-confidence",
            cx.text("bench.boot.confidence"),
            &st.confidence_input,
            |s, v| s.confidence_input = v,
        ))
        .children(parse_bootstrap_config(st).err().map(|err| {
            ui::text::body(t, err)
                .key("bench-bootstrap-error")
                .color(t.colors.danger)
                .w_full()
        }))
        .child(ui::dialog_footer(
            cx,
            vec![
                ui::button(
                    cx,
                    "bench-bootstrap-done",
                    cx.text("ui.done"),
                    Kind::Primary,
                )
                .on_press(|s: &mut App, _| s.bench.stats.settings_open = false)
                .build(cx),
            ],
        ));
    Dialog::new("bench-bootstrap", cx.text("bench.boot.title"))
        .size(DIALOG_W)
        .close_label(cx.text("ui.close"))
        .child(body)
        .on_dismiss(|s: &mut App, _| s.bench.stats.settings_open = false)
        .build(cx)
        .into()
}

/// The graded report of the run `id`, which the statistics read.
fn report_of(app: &App, id: Option<u64>, which: &str) -> Result<EvalRunReport, String> {
    let run = id
        .and_then(|i| app.bench.run(i))
        .ok_or_else(|| app.format("bench.stats.pick", &[("run", &which)]))?;
    run.report
        .as_deref()
        .cloned()
        .ok_or_else(|| app.format("bench.stats.no_report", &[("run", &which)]))
}

/// Paired statistics of run A (baseline) against run B (candidate).
pub(super) fn compute(app: &mut App) {
    let result = (|| {
        let cfg = parse_bootstrap_config(&app.bench.stats)?;
        let a = report_of(app, app.bench.compare.a, "A")?;
        let b = report_of(app, app.bench.compare.b, "B")?;
        compare_eval_runs(&a, &b, cfg).map_err(paired_failed)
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

/// The header's tools while Compare shows the statistics.
pub(super) fn header_tools(app: &App, tools: ui::HeaderTools<App>) -> ui::HeaderTools<App> {
    let ready = app.bench.compare.a.is_some() && app.bench.compare.b.is_some();
    tools
        .tool(
            "bench-run-gate",
            &app.text("bench.gate.evaluate"),
            Builtin::Shield,
            !ready,
            |s: &mut App, _| check_gate(s),
        )
        .more(
            MenuOption::new(app.text("bench.boot.menu"))
                .icon(Builtin::Settings)
                .on_press(|s: &mut App, _| s.bench.stats.settings_open = true),
        )
        .primary(
            "bench-run-compare",
            &app.text("bench.stats.compute"),
            None,
            !ready,
            |s: &mut App, _| compute(s),
        )
}

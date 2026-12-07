use std::time::{Duration, Instant};

use penta_workflow::bench::{
    PERF_SCHEMA_VERSION, PerfBudgetSpec, PerfMetricSample, PerfSuiteReport,
    ZERO_BASELINE_NOISE_FLOOR_US, compare_perf_baselines, compute_percentile_us,
    run_core_perf_suite, run_perf_benchmark,
};
use penta_workflow::cross_plane::analyze_cbom_text;

fn sample_fixture(name: &str, p50_us: u64, p95_us: u64) -> PerfMetricSample {
    PerfMetricSample {
        name: name.to_string(),
        iterations: 50,
        min_us: p50_us / 2,
        p50_us,
        p95_us,
        p99_us: p95_us.saturating_add(10),
        max_us: p95_us.saturating_add(20),
        mean_us: p50_us as f64,
        ops_per_sec: 10_000.0,
        budget_p95_us: 100_000,
        budget_median_us: 50_000,
        passed_budget: true,
        work_checksum: 42,
    }
}

fn suite_fixture(samples: Vec<PerfMetricSample>) -> PerfSuiteReport {
    let all_passed = samples.iter().all(|s| s.passed_budget);
    PerfSuiteReport {
        schema_version: PERF_SCHEMA_VERSION.to_string(),
        suite_name: "fixture-suite".to_string(),
        all_passed,
        samples,
    }
}

#[test]
fn percentile_math_covers_empty_single_even_odd_and_nearest_rank() {
    // Empty slice always returns 0 without underflow/panic.
    assert_eq!(compute_percentile_us(&[], 0), 0);
    assert_eq!(compute_percentile_us(&[], 50), 0);
    assert_eq!(compute_percentile_us(&[], 95), 0);
    assert_eq!(compute_percentile_us(&[], 99), 0);
    assert_eq!(compute_percentile_us(&[], 100), 0);
    assert_eq!(compute_percentile_us(&[], 255), 0);

    // Single element returns that element for all percentiles.
    assert_eq!(compute_percentile_us(&[77], 0), 77);
    assert_eq!(compute_percentile_us(&[77], 50), 77);
    assert_eq!(compute_percentile_us(&[77], 95), 77);
    assert_eq!(compute_percentile_us(&[77], 99), 77);
    assert_eq!(compute_percentile_us(&[77], 100), 77);
    assert_eq!(compute_percentile_us(&[77], 255), 77);

    // Even-length slice: nearest-rank ceil(pct/100 * n).
    let even = [10, 20, 30, 40];
    assert_eq!(compute_percentile_us(&even, 0), 10);
    assert_eq!(compute_percentile_us(&even, 50), 20);
    assert_eq!(compute_percentile_us(&even, 75), 30);
    assert_eq!(compute_percentile_us(&even, 95), 40);
    assert_eq!(compute_percentile_us(&even, 100), 40);

    // Odd-length slice.
    let odd = [10, 20, 30, 40, 50];
    assert_eq!(compute_percentile_us(&odd, 0), 10);
    assert_eq!(compute_percentile_us(&odd, 50), 30);
    assert_eq!(compute_percentile_us(&odd, 95), 50);
    assert_eq!(compute_percentile_us(&odd, 99), 50);
    assert_eq!(compute_percentile_us(&odd, 100), 50);

    // 100-element exact nearest-rank verification.
    let hundred: Vec<u64> = (1..=100).collect();
    assert_eq!(compute_percentile_us(&hundred, 0), 1);
    assert_eq!(compute_percentile_us(&hundred, 50), 50);
    assert_eq!(compute_percentile_us(&hundred, 95), 95);
    assert_eq!(compute_percentile_us(&hundred, 99), 99);
    assert_eq!(compute_percentile_us(&hundred, 100), 100);
    assert_eq!(compute_percentile_us(&hundred, 250), 100);
}

#[test]
fn run_perf_benchmark_handles_submicrosecond_safety_and_anti_dce_checksum() {
    let spec = PerfBudgetSpec {
        name: "submicrosecond_work".to_string(),
        iterations: 100,
        warmup_iterations: 10,
        max_p95_us: 100_000,
        max_median_us: 50_000,
        min_ops_per_sec: 1.0,
    };

    let sample = run_perf_benchmark(&spec, |i| (i as u64).wrapping_add(1));

    assert_eq!(sample.name, "submicrosecond_work");
    assert_eq!(sample.iterations, 100);
    // Warmup iterations are excluded; timed iterations sum 1..=100 = 5050.
    assert_eq!(sample.work_checksum, 5050);
    assert!(sample.mean_us.is_finite());
    assert!(sample.ops_per_sec.is_finite());
    assert!(sample.ops_per_sec > 0.0);
    assert!(sample.min_us <= sample.p50_us);
    assert!(sample.p50_us <= sample.p95_us);
    assert!(sample.p95_us <= sample.p99_us);
    assert!(sample.p99_us <= sample.max_us);
    assert!(sample.passed_budget);

    // Zero iterations are clamped to 1.
    let clamped_spec = PerfBudgetSpec {
        name: "clamped_zero_iters".to_string(),
        iterations: 0,
        warmup_iterations: 0,
        max_p95_us: 100_000,
        max_median_us: 50_000,
        min_ops_per_sec: 0.0,
    };
    let clamped = run_perf_benchmark(&clamped_spec, |_| 99);
    assert_eq!(clamped.iterations, 1);
    assert_eq!(clamped.work_checksum, 99);
    assert!(clamped.ops_per_sec.is_finite());
}

#[test]
fn run_perf_benchmark_enforces_budget_pass_and_budget_fail() {
    let pass_spec = PerfBudgetSpec {
        name: "cbom_budget_pass".to_string(),
        iterations: 10,
        warmup_iterations: 2,
        max_p95_us: 250_000,
        max_median_us: 100_000,
        min_ops_per_sec: 5.0,
    };
    let pass_sample = run_perf_benchmark(&pass_spec, |_| {
        let rep = analyze_cbom_text("cipher = AES-256-GCM; tls_key = RSA-2048;", "bench.conf");
        rep.total_crypto_assets as u64
    });
    assert!(pass_sample.passed_budget);
    assert!(pass_sample.work_checksum > 0);

    // Zero-microsecond p95 budget with real timed work (> 100us per iter) must fail.
    let fail_spec = PerfBudgetSpec {
        name: "cbom_budget_fail_zero_p95".to_string(),
        iterations: 5,
        warmup_iterations: 1,
        max_p95_us: 0,
        max_median_us: 0,
        min_ops_per_sec: 0.0,
    };
    let fail_sample = run_perf_benchmark(&fail_spec, |_| {
        let start = Instant::now();
        let mut acc = 0u64;
        while start.elapsed() < Duration::from_micros(250) {
            let rep = analyze_cbom_text("ssl_ecdh_curve X25519MLKEM768;", "fail.conf");
            acc = acc.wrapping_add(rep.total_crypto_assets as u64);
        }
        acc.max(1)
    });
    assert!(fail_sample.p95_us > 0);
    assert!(fail_sample.work_checksum > 0);
    assert!(!fail_sample.passed_budget);
    assert_eq!(fail_sample.budget_p95_us, 0);
    assert_eq!(fail_sample.budget_median_us, 0);

    // Non-finite min_ops_per_sec fails closed.
    let nan_spec = PerfBudgetSpec {
        name: "nan_min_ops_fail_closed".to_string(),
        iterations: 5,
        warmup_iterations: 0,
        max_p95_us: 100_000,
        max_median_us: 100_000,
        min_ops_per_sec: f64::NAN,
    };
    let nan_sample = run_perf_benchmark(&nan_spec, |_| 1);
    assert!(!nan_sample.passed_budget);
}

#[test]
fn compare_perf_baselines_handles_improvements_tolerance_regressions_and_edge_cases() {
    // 1. Improvement passes.
    let base = suite_fixture(vec![
        sample_fixture("alpha", 1_000, 2_000),
        sample_fixture("beta", 500, 1_000),
    ]);
    let faster = suite_fixture(vec![
        sample_fixture("alpha", 800, 1_500),
        sample_fixture("beta", 450, 900),
    ]);
    let faster_diff = compare_perf_baselines(&base, &faster, 15.0);
    assert!(!faster_diff.has_regression);
    assert!(faster_diff.missing_benchmarks.is_empty());
    assert_eq!(faster_diff.entries.len(), 2);
    assert!(faster_diff.entries[0].p50_delta_pct < 0.0);
    assert!(faster_diff.entries[0].p95_delta_pct < 0.0);
    assert!(
        faster_diff
            .entries
            .iter()
            .all(|e| !e.regressed && e.reason.is_none())
    );

    // 2. Within-tolerance slowdown passes.
    let within_tol = suite_fixture(vec![
        sample_fixture("alpha", 1_100, 2_200), // +10%
        sample_fixture("beta", 575, 1_150),    // +15% exact boundary
    ]);
    let tol_diff = compare_perf_baselines(&base, &within_tol, 15.0);
    assert!(!tol_diff.has_regression);
    assert!(tol_diff.entries.iter().all(|e| !e.regressed));

    // 3. Above-threshold slowdown fails.
    let slower = suite_fixture(vec![
        sample_fixture("alpha", 1_300, 2_100), // p50 +30% > 15%
        sample_fixture("beta", 500, 1_500),    // p95 +50% > 15%
    ]);
    let slow_diff = compare_perf_baselines(&base, &slower, 15.0);
    assert!(slow_diff.has_regression);
    assert_eq!(slow_diff.entries.len(), 2);
    assert!(slow_diff.entries[0].regressed);
    assert!(slow_diff.entries[0].reason.is_some());
    assert!(slow_diff.entries[1].regressed);
    assert!(slow_diff.entries[1].reason.is_some());

    // 4. Negative or NaN max_regression_pct clamps fail-closed to 0.0.
    let tiny_slowdown = suite_fixture(vec![
        sample_fixture("alpha", 1_001, 2_000),
        sample_fixture("beta", 500, 1_000),
    ]);
    let neg_diff = compare_perf_baselines(&base, &tiny_slowdown, -25.0);
    assert_eq!(neg_diff.max_regression_pct, 0.0);
    assert!(neg_diff.has_regression);

    let nan_diff = compare_perf_baselines(&base, &tiny_slowdown, f64::NAN);
    assert_eq!(nan_diff.max_regression_pct, 0.0);
    assert!(nan_diff.has_regression);

    let inf_diff = compare_perf_baselines(&base, &tiny_slowdown, f64::INFINITY);
    assert_eq!(inf_diff.max_regression_pct, 0.0);
    assert!(inf_diff.has_regression);

    // 5. Missing benchmark fails.
    let missing_cur = suite_fixture(vec![sample_fixture("alpha", 1_000, 2_000)]);
    let missing_diff = compare_perf_baselines(&base, &missing_cur, 20.0);
    assert!(missing_diff.has_regression);
    assert_eq!(missing_diff.missing_benchmarks, vec!["beta".to_string()]);
    assert_eq!(missing_diff.entries.len(), 1);

    // 6. Zero-microsecond baseline safe without NaN/inf.
    let zero_base = suite_fixture(vec![sample_fixture("ultra_fast", 0, 0)]);
    let within_floor = suite_fixture(vec![sample_fixture(
        "ultra_fast",
        ZERO_BASELINE_NOISE_FLOOR_US,
        ZERO_BASELINE_NOISE_FLOOR_US,
    )]);
    let floor_ok = compare_perf_baselines(&zero_base, &within_floor, 10.0);
    assert!(!floor_ok.has_regression);
    assert!(floor_ok.entries[0].p50_delta_pct.is_finite());
    assert!(floor_ok.entries[0].p95_delta_pct.is_finite());

    let above_floor = suite_fixture(vec![sample_fixture(
        "ultra_fast",
        ZERO_BASELINE_NOISE_FLOOR_US + 100,
        ZERO_BASELINE_NOISE_FLOOR_US + 200,
    )]);
    let floor_reg = compare_perf_baselines(&zero_base, &above_floor, 10.0);
    assert!(floor_reg.has_regression);
    assert!(floor_reg.entries[0].regressed);
    assert!(floor_reg.entries[0].p50_delta_pct.is_finite());
    assert!(floor_reg.entries[0].p95_delta_pct.is_finite());
    assert!(floor_reg.entries[0].reason.is_some());

    // 7. Deterministic ordering across shuffled samples.
    let base_order_a = suite_fixture(vec![
        sample_fixture("zeta", 200, 400),
        sample_fixture("alpha", 100, 200),
        sample_fixture("mu", 300, 600),
    ]);
    let base_order_b = suite_fixture(vec![
        sample_fixture("mu", 300, 600),
        sample_fixture("zeta", 200, 400),
        sample_fixture("alpha", 100, 200),
    ]);
    let cur_order_a = suite_fixture(vec![
        sample_fixture("mu", 310, 610),
        sample_fixture("alpha", 105, 205),
    ]);
    let cur_order_b = suite_fixture(vec![
        sample_fixture("alpha", 105, 205),
        sample_fixture("mu", 310, 610),
    ]);

    let diff_a = compare_perf_baselines(&base_order_a, &cur_order_a, 20.0);
    let diff_b = compare_perf_baselines(&base_order_b, &cur_order_b, 20.0);
    assert_eq!(diff_a, diff_b);
    let names: Vec<&str> = diff_a.entries.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names, vec!["alpha", "mu"]);
    assert_eq!(diff_a.missing_benchmarks, vec!["zeta".to_string()]);
}

#[test]
fn core_perf_suite_passes_all_budgets_and_emits_valid_json()
-> Result<(), Box<dyn std::error::Error>> {
    let report = run_core_perf_suite();

    assert_eq!(report.schema_version, PERF_SCHEMA_VERSION);
    assert!(!report.suite_name.is_empty());
    assert!(
        report.all_passed,
        "core perf suite failed budgets: {:#?}",
        report.samples
    );
    assert_eq!(report.samples.len(), 3);

    let names: Vec<&str> = report.samples.iter().map(|s| s.name.as_str()).collect();
    assert!(names.contains(&"cbom_cyclonedx_1_6_generation"));
    assert!(names.contains(&"attack_d3fend_purple_correlation"));
    assert!(names.contains(&"workspace_store_findings_and_fts"));

    for sample in &report.samples {
        assert!(
            sample.passed_budget,
            "workload '{}' exceeded budget: {sample:?}",
            sample.name
        );
        assert!(
            sample.work_checksum > 0,
            "workload '{}' had zero work_checksum (possible DCE or failed op)",
            sample.name
        );
        assert!(sample.iterations > 0);
        assert!(sample.mean_us.is_finite());
        assert!(sample.ops_per_sec.is_finite() && sample.ops_per_sec > 0.0);
        assert!(sample.min_us <= sample.p50_us);
        assert!(sample.p50_us <= sample.p95_us);
        assert!(sample.p95_us <= sample.p99_us);
        assert!(sample.p99_us <= sample.max_us);
    }

    let json = serde_json::to_string_pretty(&report)?;
    let parsed: PerfSuiteReport = serde_json::from_str(&json)?;
    assert_eq!(parsed.schema_version, report.schema_version);
    assert_eq!(parsed.suite_name, report.suite_name);
    assert_eq!(parsed.all_passed, report.all_passed);
    assert_eq!(parsed.samples.len(), report.samples.len());
    for (p, r) in parsed.samples.iter().zip(report.samples.iter()) {
        assert_eq!(p.name, r.name);
        assert_eq!(p.iterations, r.iterations);
        assert_eq!(p.min_us, r.min_us);
        assert_eq!(p.p50_us, r.p50_us);
        assert_eq!(p.p95_us, r.p95_us);
        assert_eq!(p.p99_us, r.p99_us);
        assert_eq!(p.max_us, r.max_us);
        assert!((p.mean_us - r.mean_us).abs() < 1e-9);
        assert!((p.ops_per_sec - r.ops_per_sec).abs() < 1e-9);
        assert_eq!(p.budget_p95_us, r.budget_p95_us);
        assert_eq!(p.budget_median_us, r.budget_median_us);
        assert_eq!(p.passed_budget, r.passed_budget);
        assert_eq!(p.work_checksum, r.work_checksum);
    }

    Ok(())
}

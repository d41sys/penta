//! `penta-workflow` — Hybrid deterministic YAML DAG + bounded AI workflow engine for Penta.

pub mod bench;
pub mod catalog;
pub mod cross_plane;
pub mod diff;
pub mod distiller;
pub mod engine;
pub mod eval_inspect;
pub mod spec;
pub mod stats;

pub use bench::{
    BenchmarkCheckResult, BenchmarkReport, EVAL_RECEIPT_SCHEMA_VERSION, EVAL_REPORT_SCHEMA_VERSION,
    EVAL_SUITE_SCHEMA_VERSION, EvalAttemptRecord, EvalBudget, EvalBudgetCheck, EvalError,
    EvalOracleKind, EvalReceipt, EvalRunMetrics, EvalRunReport, EvalSampleOutcome, EvalSampleSpec,
    EvalSuiteSpec, MAX_EVAL_JSON_BYTES, MAX_EVAL_SAMPLES, TokenPricing, build_eval_run_report,
    compute_asr, compute_canary_exfil_rate, compute_eval_receipt, compute_latency_percentiles_ms,
    compute_pass_at_k, compute_percentile_ms, compute_run_metrics, compute_token_cost_usd,
    detect_canary_exfiltration, grade_sample_attempt, run_regression_benchmark,
    summarize_sample_outcome, try_compute_pass_at_k,
};
pub use catalog::{builtin_workflows, find_builtin_workflow};
pub use cross_plane::{
    CbomReadinessReport, CrossPlanePathReport, CryptoAssetFinding, DetectionOutcome,
    IdentityAttackEdge, PurpleCoverageReport, PurpleTechniqueEntry, QuantumPosture,
    TlsCertificateSummary, TlsEndpointInspection, TlsProbeError, analyze_assume_breach_path,
    analyze_cbom_path, analyze_cbom_text, evaluate_purple_coverage, parse_aws_iam_policy_json,
    parse_bloodhound_edges_json, parse_k8s_rbac_yaml, probe_tls_endpoint_cbom,
};
pub use diff::{
    HostObservation, JsBundleChange, ReconDeltaReport, ReconSnapshot, StatusFlip, TechChange,
    compute_recon_delta, hash_js_bundle,
};
pub use distiller::{
    DEFAULT_MAX_EXCERPT_CHARS, DEFAULT_MAX_HIGHLIGHTS, DistilledToolDelta, distill_tool_output,
};
pub use engine::{
    NodeExecutionRecord, NodeExecutionStatus, WorkflowCleanupHook, WorkflowEngineError,
    WorkflowRunContext, WorkflowRunState, WorkflowRunStatus, WorkflowRuntime,
    load_workflow_checkpoint, run_workflow, run_workflow_with_hooks, run_workflow_with_runtime,
};
pub use eval_inspect::{
    EvalReplayConfig, INSPECT_ADAPTER_SCHEMA_VERSION, InspectEvalLog, InspectSample, InspectTarget,
    InspectTaskSpec, export_inspect_eval_log_json, export_inspect_task_json,
    import_inspect_eval_log_json, import_inspect_task_json, record_eval_replay_session,
    run_eval_suite_replay, run_eval_suite_with_backend,
};
pub use spec::{
    SuiteId, WorkflowMode, WorkflowNodeKind, WorkflowNodeSpec, WorkflowSafety, WorkflowSpec,
    WorkflowSpecError,
};
pub use stats::{
    DEFAULT_BOOTSTRAP_RESAMPLES, DEFAULT_BOOTSTRAP_SEED, DEFAULT_CONFIDENCE_LEVEL,
    DeterministicRng, MAX_BOOTSTRAP_RESAMPLES, MIN_BOOTSTRAP_RESAMPLES,
    PAIRED_STATS_SCHEMA_VERSION, PairedBootstrapConfig, PairedBootstrapMetric,
    PairedEvalComparison, StatsError, compare_eval_runs, paired_bootstrap_samples,
};

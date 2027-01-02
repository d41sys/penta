//! `penta-workflow` — Hybrid deterministic YAML DAG + bounded AI workflow engine for Penta.

pub mod bench;
pub mod bench_manifest;
pub mod catalog;
pub mod cross_plane;
pub mod crypto_inventory;
pub mod detection_coverage;
pub mod detection_runner;
pub mod diff;
pub mod distiller;
pub mod engine;
pub mod eval_inspect;
pub mod identity_path;
pub mod policy_sspm;
pub mod spec;
pub mod stats;
pub mod stride;
pub mod traffic_detection;
pub mod variant;

pub use bench::{
    BenchRegression, BenchmarkBaseline, BenchmarkBudget, BenchmarkCheckResult, BenchmarkReport,
    EVAL_RECEIPT_SCHEMA_VERSION, EVAL_REPORT_SCHEMA_VERSION, EVAL_SUITE_SCHEMA_VERSION,
    EvalAttemptRecord, EvalBudget, EvalBudgetCheck, EvalError, EvalOracleKind, EvalReceipt,
    EvalRunMetrics, EvalRunReport, EvalSampleOutcome, EvalSampleSpec, EvalSuiteSpec,
    MAX_EVAL_JSON_BYTES, MAX_EVAL_SAMPLES, PreRegisteredThresholds, PreRegisteredVerdict,
    REGRESSION_CHECK_IDS, Regression, TokenPricing, VerdictDecision, build_eval_run_report,
    compute_asr, compute_canary_exfil_rate, compute_eval_receipt, compute_latency_percentiles_ms,
    compute_pass_at_k, compute_percentile_ms, compute_run_metrics, compute_token_cost_usd,
    detect_canary_exfiltration, evaluate_preregistered_verdict, grade_sample_attempt,
    run_regression_benchmark, run_regression_checks, summarize_sample_outcome,
    try_compute_pass_at_k,
};
pub use bench_manifest::TargetLifecycle;
pub use bench_manifest::lifecycle::{LoopbackProbe, UpOptions};
pub use bench_manifest::whitebox::{
    AcpWhiteboxAgent, AgentRun, Leaderboard, WhiteboxAgent, WhiteboxApp, WhiteboxOptions,
    WhiteboxRun, parse_leaderboard, render_table, run_whitebox, score_saved,
};
pub use bench_manifest::{
    Attempt, AttemptStop, BenchCase, BenchManifest, BenchRun, CaseDelta, CaseLimits, CaseResult,
    CaseScorer, CaseSide, CaseTarget, ComposeRef, ComposeRunner, EnvKind, EnvVar, ImportFormat,
    ImportReport, Job, JobOutcome, LifecycleError, Loaded, MANIFEST_SCHEMA, MAX_RUNS,
    ManifestError, OnAttempt, PolicyComposeRunner, RUNS_KV, RunComparison, RunConfig, RunMode,
    Score, SkippedItem, TargetKind, TargetUrl, compare_runs, decode, encode, fit_transcripts,
    import_benchmark, is_safe_relative, load_runs, parse_manifest, parse_target_url,
    resolve_targets, run_job, save_runs,
};
pub use catalog::{builtin_workflows, find_builtin_workflow};
pub use cross_plane::{
    CbomReadinessReport, CryptoAssetFinding, QuantumPosture, TlsCertificateSummary,
    TlsEndpointInspection, TlsProbeError, analyze_cbom_path, analyze_cbom_text,
    probe_tls_endpoint_cbom,
};
pub use detection_coverage::{
    Basis, DetectionCoverage, DetectionOutcome, RuleProof, RuleResult, RunProofs,
    TechniqueCoverage, attack_id, sigma_stub,
};
pub use detection_runner::{
    DetectionCaseResult, DetectionError, DetectionRuleInput, DetectionRuleKind, DetectionRulePack,
    DetectionTestCase, DetectionTestReport, MAX_CONDITION_DEPTH, MAX_CONDITION_TOKENS,
    MAX_DETECTION_CASES, MAX_DETECTION_FIXTURE_BYTES, MAX_DETECTION_RULE_BYTES, MAX_YARA_STRINGS,
    MissingCases, RuleOutcome, export_detection_rule_pack, run_detection_test_suite,
};
pub use diff::{
    HostObservation, JsBundleChange, ReconDeltaReport, ReconSnapshot, StatusFlip, TechChange,
    compute_recon_delta,
};
pub use distiller::{
    DEFAULT_MAX_EXCERPT_CHARS, DEFAULT_MAX_HIGHLIGHTS, DistilledToolDelta, distill_tool_output,
};
pub use engine::{
    NodeExecutionRecord, NodeExecutionStatus, WorkflowCleanupHook, WorkflowEngineError,
    WorkflowRunContext, WorkflowRunState, WorkflowRunStatus, WorkflowRuntime,
    load_workflow_checkpoint, run_workflow, run_workflow_with_hooks,
};
pub use eval_inspect::{
    EvalReplayConfig, INSPECT_ADAPTER_SCHEMA_VERSION, InspectCases, InspectEvalLog, InspectSample,
    InspectTarget, InspectTaskSpec, export_inspect_eval_log_json, export_inspect_task_json,
    import_inspect_eval_log_json, manifest_from_inspect_task_json, record_eval_replay_session,
    run_eval_suite_replay, run_eval_suite_with_backend,
};
pub use identity_path::{
    Doubt, FileId, FileSource, IdentityChange, IdentityFile, IdentityFileError, IdentityFiles,
    IdentityFormat, IdentityGraph, KeptFile, MAX_IDENTITY_BYTES, Missing, PathHop, is_identity,
    path_is_certain,
};
pub use policy_sspm::{
    AuditDomain, DEFAULT_MAX_PRIVILEGED_ADMINS, DEFAULT_MAX_SESSION_LIFETIME_HOURS,
    DEFAULT_MIN_DISK_ENCRYPTION_PCT, DEFAULT_MIN_MDM_ENROLLMENT_PCT,
    DEFAULT_MIN_OS_PATCH_COMPLIANCE_PCT, DeviceTrustPosture, MAX_EVIDENCE_CHARS,
    MAX_POLICY_ARTIFACTS, MAX_POLICY_BYTES, MAX_POLICY_FINDINGS, MAX_SSPM_SNAPSHOTS,
    POLICY_SSPM_REPORT_SCHEMA_VERSION, PolicyArtifact, PolicyArtifactKind, PolicySeverity,
    PolicySspmError, PolicySspmFinding, PolicySspmReport, SspmBaselinePolicy, SspmProvider,
    SspmSnapshot, audit_policy_and_sspm, audit_policy_and_sspm_with_policy,
};
pub use spec::{
    SuiteId, WorkflowMode, WorkflowNodeKind, WorkflowNodeSpec, WorkflowSafety, WorkflowSpec,
    WorkflowSpecError,
};
pub use stats::{
    DEFAULT_BOOTSTRAP_RESAMPLES, DEFAULT_BOOTSTRAP_SEED, DEFAULT_CONFIDENCE_LEVEL,
    DeterministicRng, MAX_BOOTSTRAP_RESAMPLES, MIN_BOOTSTRAP_RESAMPLES, McNemarResult,
    PAIRED_STATS_SCHEMA_VERSION, PairedBootstrapConfig, PairedBootstrapMetric,
    PairedEvalComparison, PassAtKDelta, StatsError, compare_eval_runs, mcnemar_test,
    paired_bootstrap_samples,
};
pub use stride::{
    ArchitectureComponent, AtlasThreatItem, ComponentKind, DataFlow, MAX_ARCHITECTURE_COMPONENTS,
    MAX_ARCHITECTURE_FLOWS, MAX_MERMAID_LABEL_CHARS, StrideCategory, StrideError, StrideThreatItem,
    SystemArchitectureInput, ThreatModelReport, ThreatSeverity, W14_WORKFLOW_ID, W14_WORKFLOW_SLUG,
    generate_stride_atlas_threat_model, sanitize_mermaid_id, sanitize_mermaid_label,
    w14_workflow_spec,
};
pub use variant::{
    AssetEndpointMatch, HttpMethod, MAX_LINE_SCAN_BYTES, MAX_ROUTE_PATH_LEN, MAX_ROUTES_PER_FILE,
    MAX_ROUTES_PER_REPO, MAX_RULE_ID_LEN, MAX_RULES_PER_FILE, MAX_SWEEP_FILES, MAX_YAML_RULE_BYTES,
    OpengrepPatternClause, OpengrepRuleFile, OpengrepRuleMetadata, OpengrepRuleSpec,
    OpengrepVariantRule, RouteCorrelation, RouteFramework, RouteJumpIndex, SourceJumpTarget,
    SourceRoute, TrafficRouteMatch, VariantError, VariantFindingInput, VariantSinkKind,
    build_opengrep_cli_args, correlate_routes_with_blackbox, extract_routes_from_repo,
    extract_routes_from_source, generate_opengrep_variant_rule, normalize_concrete_path,
    normalize_route_template, parse_opengrep_rule_yaml,
};

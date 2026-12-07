//! `penta-workflow` — Hybrid deterministic YAML DAG + bounded AI workflow engine for Penta.

pub mod bench;
pub mod catalog;
pub mod cross_plane;
pub mod diff;
pub mod distiller;
pub mod engine;
pub mod spec;

pub use bench::{BenchmarkCheckResult, BenchmarkReport, run_regression_benchmark};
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
pub use spec::{
    SuiteId, WorkflowMode, WorkflowNodeKind, WorkflowNodeSpec, WorkflowSafety, WorkflowSpec,
    WorkflowSpecError,
};

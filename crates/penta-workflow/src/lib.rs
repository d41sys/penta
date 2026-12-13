//! `penta-workflow` — Hybrid deterministic YAML DAG + bounded AI workflow engine for Penta.

pub mod bench;
pub mod catalog;
pub mod cross_plane;
pub mod diff;
pub mod distiller;
pub mod engine;
pub mod spec;
pub mod stride;
pub mod variant;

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
pub use stride::{
    ArchitectureComponent, AtlasThreatItem, ComponentKind, DataFlow, MAX_ARCHITECTURE_COMPONENTS,
    MAX_ARCHITECTURE_FLOWS, MAX_MERMAID_LABEL_CHARS, StrideCategory, StrideError, StrideThreatItem,
    SystemArchitectureInput, ThreatModelReport, ThreatSeverity, W14_WORKFLOW_ID, W14_WORKFLOW_SLUG,
    generate_stride_atlas_threat_model, sanitize_mermaid_id, sanitize_mermaid_label,
    w14_workflow_spec,
};
pub use variant::{
    AssetEndpointMatch, HttpMethod, MAX_LINE_SCAN_BYTES, MAX_ROUTE_PATH_LEN, MAX_ROUTES_PER_FILE,
    MAX_ROUTES_PER_REPO, MAX_RULE_ID_LEN, MAX_RULES_PER_FILE, MAX_SNIPPET_BYTES, MAX_SWEEP_FILES,
    MAX_VARIANT_MATCHES, MAX_YAML_RULE_BYTES, OpengrepPatternClause, OpengrepRuleFile,
    OpengrepRuleMetadata, OpengrepRuleSpec, OpengrepVariantRule, RouteCorrelation, RouteFramework,
    RouteJumpIndex, SourceJumpTarget, SourceRoute, TrafficRouteMatch, VariantError,
    VariantFindingInput, VariantMatch, VariantSinkKind, VariantSweepReport,
    build_opengrep_cli_args, correlate_routes_with_blackbox, extract_routes_from_repo,
    extract_routes_from_source, generate_opengrep_variant_rule, normalize_concrete_path,
    normalize_route_template, parse_opengrep_rule_yaml, run_local_variant_sweep,
};

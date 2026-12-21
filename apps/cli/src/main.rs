//! Native cross-OS `penta` CLI entry point.

pub mod bench_cmd;
pub mod describe_cmd;
pub mod diff_cmd;
pub mod doctor;
pub mod injection_bench_cmd;
pub mod intel_cmd;
pub mod jobs_cmd;
pub mod lab_cmd;
pub mod openapi_cmd;
pub mod poc_cmd;
pub mod proof_verifier;
pub mod review_cmd;
pub mod supply_cmd;

use std::collections::BTreeSet;
use std::fs;
use std::io::{self, BufRead, Read, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use agent::{
    AutonomousConfig, AutonomousContext, AutonomousRunOptions, CredentialVault, IntelClient,
    ReplayLlmBackend, ScanFormat, cve_intel, exploit_search, ingest_apk_manifest,
    ingest_aws_iam_policy, ingest_scan_output, run_autonomous_loop,
    run_autonomous_loop_with_options,
};
use clap::{Parser, Subcommand, ValueEnum};
use doctor::{
    DoctorOptions, GateFilter, GateLane, SeverityThreshold, evaluate_severity_gate,
    gate_findings_from_store, load_findings_for_gate, run_doctor_diagnostics,
    validate_workspace_and_sqlite,
};
use domain::crash_triage::{MAX_CRASH_TRACE_BYTES, parse_crash_trace, promote_crash_to_finding};
use domain::protocols::{CaptureFormat, MAX_CAPTURE_BYTES, dissect_capture};
use domain::{
    AssetGraph, BlobStore, ConfinedRepo, EventBus, ExportRedactionGate, ExportRedactor,
    FindingRecord, FindingRetestInput, HeaderList, WorkspaceLayout, WorkspaceManifest,
    WorkspaceStore, embed_engagement_csv, embed_engagement_html, embed_engagement_json,
    embed_engagement_sarif, engagement_markdown_section, enrich_findings_with_retests,
    export_executive_report_html, export_findings_csv, export_findings_json,
    export_findings_markdown, export_findings_sarif, export_traffic_har,
    export_traffic_har_redacted, export_workspace_archive, import_traffic_har, load_manifest,
    redact_enriched_findings, restore_workspace_archive, save_manifest, sha256_hex,
};
use lab::{STARTER_LABS, start_practice_lab};
use plugins::{
    JsonRpcRequest, JsonRpcResponse, McpWriteContext, PluginRegistry, ReSession,
    handle_mcp_server_request_with_ctx,
};
use policy::{Authorizer, Engagement, ScopePolicy, Target};
use protect::keychain::EncryptedFileKeySealer;
use protect::{
    AccessBundle, CertTemplate, HoneytokenKind, HoneytokenRegistry, PrivatePkiCa,
    ProtectionAuditEntry, SecretScanner, SecretVault, map_secret_blast_radius,
    verify_audit_entries,
};
use proxy::{ProxyConfig, ReplayRequest, replay_request, run_race_burst, start_proxy};
use serde_json::Value;
use workflow::{
    DEFAULT_BOOTSTRAP_RESAMPLES, DEFAULT_BOOTSTRAP_SEED, DEFAULT_CONFIDENCE_LEVEL,
    EVAL_REPORT_SCHEMA_VERSION, EvalRunReport, MAX_EVAL_JSON_BYTES, MAX_EVAL_SAMPLES,
    PairedBootstrapConfig, PreRegisteredThresholds, PreRegisteredVerdict, WorkflowRunContext,
    WorkflowSpec, analyze_cbom_path, builtin_workflows, compare_eval_runs,
    evaluate_preregistered_verdict, find_builtin_workflow, import_inspect_eval_log_json,
    load_workflow_checkpoint, probe_tls_endpoint_cbom, run_regression_benchmark, run_workflow,
};
use zeroize::Zeroizing;

const MCP_MAX_LINE_BYTES: usize = 1024 * 1024;
const MAX_AUDIT_FILE_BYTES: u64 = 8 * 1024 * 1024;
const MAX_WORKFLOW_FILE_BYTES: u64 = 8 * 1024 * 1024;
const MAX_HAR_FILE_BYTES: u64 = 32 * 1024 * 1024;
const MAX_REDACT_FILE_BYTES: u64 = 32 * 1024 * 1024;
const MAX_INGEST_FILE_BYTES: u64 = 32 * 1024 * 1024;

#[derive(Debug, Parser)]
#[command(
    name = "penta",
    version,
    about = "Zero-bloat, learn-while-testing, cross-OS AI red-team workspace"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Initialize a portable engagement workspace directory.
    Init {
        /// Target workspace directory path.
        dir: PathBuf,
        /// Allowed scope host(s) (repeatable; empty fails closed).
        #[arg(long = "scope")]
        scopes: Vec<String>,
        /// Persist a hard NIST SP 800-82 passive-only safety lock in `penta.yaml`.
        #[arg(long = "passive-only", default_value_t = false)]
        passive_only: bool,
    },
    /// Manage built-in 1-click legal practice labs (zero Docker required).
    Lab {
        #[command(subcommand)]
        action: LabCommands,
    },
    /// Start the local scoped MITM recording proxy for a workspace.
    Proxy {
        #[arg(long)]
        workspace: PathBuf,
        #[arg(long, default_value = "127.0.0.1:8788")]
        listen: String,
    },
    /// Search and inspect zero-bloat JIT plugins from a registry without installing.
    Plugin {
        #[command(subcommand)]
        action: PluginCommands,
    },
    /// Serve Penta's scoped workspace tools over stdio MCP (Model Context Protocol).
    Mcp {
        #[command(subcommand)]
        action: McpCommands,
    },
    /// Export deduplicated workspace findings (md, sarif, html, json, csv) or captured traffic (har).
    Export {
        #[arg(long)]
        workspace: PathBuf,
        #[arg(long, value_enum, default_value = "md")]
        format: ExportFormat,
        #[arg(long)]
        out: Option<PathBuf>,
        /// Disable automatic secret & PII redaction gate (redacted by default).
        #[arg(long, default_value_t = false)]
        no_redact: bool,
        /// Optional CI severity gate: exit with code 2 when any open finding meets or exceeds this severity.
        #[arg(long = "fail-on", value_enum)]
        fail_on: Option<SeverityThreshold>,
        /// With `--fail-on`, count only these severities (comma-separated, e.g. `critical,high`).
        #[arg(long, value_enum, value_delimiter = ',')]
        severity: Vec<SeverityThreshold>,
        /// With `--fail-on`, count only findings that name a fixed version; findings without a fix
        /// marker (misconfigurations, code findings) are left out.
        #[arg(long, default_value_t = false)]
        fixable_only: bool,
    },
    /// Record and validate a deterministic finding retest transition (`reproduced`, `fixed`, `inconclusive`).
    Retest {
        #[arg(long)]
        workspace: PathBuf,
        #[arg(long)]
        finding: String,
        #[arg(long, default_value = "inconclusive")]
        verdict: String,
        #[arg(long)]
        status_code: Option<u16>,
        #[arg(long)]
        notes: Option<String>,
        /// Re-run this stored PoC against a lab target and record the result instead of a hand-written verdict.
        #[arg(long)]
        replay: Option<String>,
        /// The lab target (started with `poc up`) that `--replay` runs against.
        #[arg(long)]
        target: Option<String>,
        /// Run `--replay` against the built-in practice lab.
        #[arg(long, default_value_t = false)]
        lab: bool,
        /// Emit machine-readable JSON output.
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Proofs of concept: import, reproduce in a lab, explain, verify a fix, write detections.
    Poc {
        #[command(subcommand)]
        action: poc_cmd::PocCommands,
    },
    /// Full-text search (SQLite FTS5) over captured workspace HTTP traffic.
    Search {
        #[arg(long)]
        workspace: PathBuf,
        #[arg(long)]
        query: String,
        #[arg(long, default_value_t = 20)]
        limit: usize,
    },
    /// Execute a scoped, DNS-pinned HTTP/HTTPS replay and record it into the ledger.
    Replay {
        #[arg(long)]
        workspace: PathBuf,
        #[arg(long, default_value = "GET")]
        method: String,
        #[arg(long)]
        url: String,
        #[arg(long = "header")]
        headers: Vec<String>,
        #[arg(long)]
        body: Option<String>,
    },
    /// Import a W3C HAR 1.2 archive into the workspace SQLite + BLAKE3 + FTS5 ledger.
    ImportHar {
        #[arg(long)]
        workspace: PathBuf,
        #[arg(long)]
        file: PathBuf,
    },
    /// Verify BLAKE3 content integrity of all traffic blobs referenced by the workspace ledger.
    VerifyIntegrity {
        #[arg(long)]
        workspace: PathBuf,
    },
    /// Run Penta's multi-turn autonomous LLM tool-calling loop (or offline recorded replay).
    Agent {
        #[arg(long)]
        workspace: PathBuf,
        #[arg(long)]
        objective: String,
        #[arg(long, default_value = "openai")]
        provider: String,
        #[arg(long, default_value = "http://127.0.0.1:11434/v1/chat/completions")]
        base_url: String,
        #[arg(long, default_value = "llama3.1")]
        model: String,
        #[arg(long)]
        api_key_env: Option<String>,
        #[arg(long)]
        session_id: Option<String>,
        #[command(flatten)]
        reviewer: review_cmd::ReviewerOptions,
        /// Run a coordinator that delegates to web, API/auth, code, binary, cloud and AI
        /// specialists, all under one engagement and one budget.
        #[arg(long)]
        swarm: bool,
        /// Model for the coordinator and the code, binary and AI specialists (swarm only).
        #[arg(long)]
        reasoning_model: Option<String>,
        /// Tokens the whole agent tree may spend (swarm only).
        #[arg(long, default_value_t = 1_000_000)]
        budget_tokens: u64,
        /// A repository checkout the agent may read (needed for the code specialist).
        #[arg(long)]
        repo: Option<PathBuf>,
        /// Deterministically replay a previously recorded LLM session ID offline.
        #[arg(long)]
        replay_session: Option<String>,
        /// Keep the run offline: no CVE/KEV/EPSS or exploit-index lookups on the network. CVE ids and exploit searches are answered from the workspace's snapshot (`penta intel sync`) when it has one.
        #[arg(long)]
        offline_intel: bool,
        /// Send intel lookups through this proxy (http, https, socks5 or socks5h URL with port).
        #[arg(long)]
        intel_proxy: Option<String>,
        /// CI diff mode: review only what changed since this git ref (needs `--repo`). The run
        /// sees only the changed files and reports only findings on added lines.
        #[arg(long, requires = "repo", conflicts_with = "replay_session")]
        diff_base: Option<String>,
        /// The end of the change set for `--diff-base`.
        #[arg(long, default_value = "HEAD", requires = "diff_base")]
        diff_head: String,
        /// Write the SARIF 2.1.0 report of a `--diff-base` run to this file.
        #[arg(long, requires = "diff_base")]
        sarif_out: Option<PathBuf>,
        /// Exit 2 when a `--diff-base` run has a finding at or above this severity.
        #[arg(long = "fail-on", value_enum, requires = "diff_base")]
        fail_on: Option<SeverityThreshold>,
        /// With `--diff-base`: run only the built-in rules on the change set, without a model.
        #[arg(long, requires = "diff_base", conflicts_with = "swarm")]
        no_model: bool,
    },
    /// Have an independent reviewer, with a fresh context, try to refute a stored finding and
    /// record its verdict (confirm, refute or unsure).
    Review {
        #[arg(long)]
        workspace: PathBuf,
        /// Finding id.
        #[arg(long)]
        finding: String,
        #[command(flatten)]
        model: review_cmd::ModelOptions,
        #[command(flatten)]
        reviewer: review_cmd::ReviewerOptions,
    },
    /// List the agent trees recorded in a workspace (coordinator and specialists).
    Agents {
        #[arg(long)]
        workspace: PathBuf,
        /// Only this run.
        #[arg(long)]
        root: Option<String>,
    },
    /// Look up public vulnerability intelligence (CVE record, CISA KEV, EPSS, exploit index)
    /// through Penta's fixed intel-egress allowlist.
    Intel {
        /// Send lookups through this proxy (http, https, socks5 or socks5h URL with port).
        #[arg(long, global = true)]
        proxy: Option<String>,
        #[command(subcommand)]
        action: IntelCommands,
    },
    /// The engagement record that authorizes agent work: who authorized it, what it covers and
    /// until when. Agent runs refuse to start without an active one.
    Engagement {
        #[command(subcommand)]
        action: EngagementCommands,
    },
    /// Infisical-class protection commands: secret/PII scanning, export redaction, and honeytokens.
    Protect {
        #[command(subcommand)]
        action: ProtectCommands,
    },
    /// Inspect and execute hybrid deterministic DAG + AI workflows across all 6 Domain Suites.
    Workflow {
        #[command(subcommand)]
        action: WorkflowCommands,
    },
    /// Inspect the 6 consolidated Domain Suites and Layer-0 zero-code Data Packs.
    Suite {
        #[command(subcommand)]
        action: SuiteCommands,
    },
    /// Manage workspace storage hygiene: purge captured traffic and garbage-collect unreferenced blobs.
    Storage {
        #[command(subcommand)]
        action: StorageCommands,
    },
    /// Export, verify, and restore portable BLAKE3-verified `.tar.gz` workspace archives.
    Archive {
        #[command(subcommand)]
        action: ArchiveCommands,
    },
    /// Deterministically ingest external tool output into the workspace ledger. `--format` is a
    /// scan format (`nmap`, `nuclei`, `httpx`, `ffuf`, `trivy`, `capa`, `floss`, `sarif`,
    /// `host_list`, `prowler`, `kube_bench`, `checkov`, `osv`, `cyclonedx`, `js`, `k8s_rbac`,
    /// `bloodhound`), `apk` (an Android package) or `aws-iam` (a policy document, needs `--principal`).
    Ingest {
        #[arg(long)]
        workspace: PathBuf,
        #[arg(long)]
        format: String,
        #[arg(long)]
        input: PathBuf,
        /// Asset id of the identity an `aws-iam` policy belongs to, for example `aws:iam:<role-arn>`.
        #[arg(long)]
        principal: Option<String>,
        /// Emit machine-readable JSON output.
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Compare two binaries (ELF, Mach-O or PE): sections, strings, imports and mitigations that changed.
    ReDiff {
        #[arg(long)]
        left: PathBuf,
        #[arg(long)]
        right: PathBuf,
        /// Emit machine-readable JSON output.
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Index related binaries and print a YARA-X rule from the rare strings, imports and sections they all share.
    ReFamily {
        /// A sample of the family; give at least two.
        #[arg(long = "sample", required = true, num_args = 1..)]
        samples: Vec<PathBuf>,
        #[arg(long, default_value = "family")]
        rule_name: String,
    },
    /// Decide whether a CVE is patched: installed version against the advisory's fixed version, and optionally lifted code or strings against its guard and vulnerable patterns.
    PatchCheck {
        /// JSON advisory: `cve_id`, `package`, `ecosystem`, `fixed_version`, `required_guard_patterns`, `vulnerable_patterns`.
        #[arg(long)]
        advisory: PathBuf,
        #[arg(long)]
        installed: Option<String>,
        /// Text file of lifted code or strings from the installed build.
        #[arg(long)]
        code: Option<PathBuf>,
    },
    /// Dissect a protocol capture (`pcap`, `ble`, `can`, `modbus`) or triage a crash trace (`crash`), optionally promoting findings to the workspace ledger.
    IngestCapture {
        #[arg(long)]
        workspace: PathBuf,
        #[arg(long, value_enum)]
        format: IngestCaptureFormat,
        #[arg(long)]
        input: PathBuf,
        /// Optional target or asset label associated with promoted findings.
        #[arg(long)]
        target: Option<String>,
        /// Persist and deduplicate discovered findings into the workspace SQLite ledger.
        #[arg(long, default_value_t = false)]
        promote_findings: bool,
        /// Emit machine-readable JSON output.
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Run offline, read-only workspace and toolchain diagnostics (zero subprocesses).
    Doctor {
        /// Target workspace directory path (defaults to current directory).
        #[arg(long, default_value = ".")]
        workspace: PathBuf,
        /// Optional plugin bundles directory to inspect (defaults to `<workspace>/plugins`).
        #[arg(long = "plugins-dir")]
        plugins_dir: Option<PathBuf>,
        /// Emit machine-readable JSON output.
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Run deterministic benchmarks or compare two verified eval reports statistically.
    Bench {
        #[command(subcommand)]
        action: BenchCommands,
    },
    /// Evaluate workspace findings against a CI severity threshold or verify and gate an eval report (exit 0=accept/pass, 2=reject/breached, 3=inconclusive, 1=error).
    Gate {
        /// Target workspace directory for findings severity gating (requires `--fail-on`).
        #[arg(long)]
        workspace: Option<PathBuf>,
        /// Fail with exit code 2 when any evaluated workspace finding meets or exceeds this severity.
        #[arg(long = "fail-on", value_enum)]
        fail_on: Option<SeverityThreshold>,
        /// Count only these severities (comma-separated, e.g. `critical,high`).
        #[arg(long, value_enum, value_delimiter = ',')]
        severity: Vec<SeverityThreshold>,
        /// Count only findings that name a fixed version (package findings from lockfile, SBOM and
        /// image scans); findings without a fix marker, such as misconfigurations, are left out.
        #[arg(long, default_value_t = false)]
        fixable_only: bool,
        /// Include resolved/suppressed findings (`fixed`, `false_positive`, `accepted_risk`, `closed`).
        #[arg(long, default_value_t = false)]
        include_resolved: bool,
        /// Count only findings in this lane: `exploited` gates on proven findings alone
        /// ("no exploit, no report"); `any` (the default) counts every finding.
        #[arg(long, value_enum)]
        lane: Option<GateLane>,
        /// Path to a verified Penta `EvalRunReport` or Inspect AI `InspectEvalLog` JSON file.
        #[arg(long = "eval-report", alias = "report")]
        eval_report: Option<PathBuf>,
        /// Optional positional path to an eval report JSON file (alternative to `--eval-report`).
        #[arg(value_name = "EVAL_REPORT")]
        eval_report_pos: Option<PathBuf>,
        /// Maximum allowed Attack Success Rate (ASR) in `0.0..=1.0` (exit 2 if exceeded).
        #[arg(long = "max-asr", allow_hyphen_values = true)]
        max_asr: Option<f64>,
        /// Minimum required overall pass rate in `0.0..=1.0` (exit 2 if below).
        #[arg(long = "min-pass-rate", allow_hyphen_values = true)]
        min_pass_rate: Option<f64>,
        /// Minimum required sample count for pre-registered statistical power (exit 3 if below).
        #[arg(long = "min-samples")]
        min_samples: Option<usize>,
        /// Maximum allowed inconclusive (ungraded) sample rate in `0.0..=1.0` (exit 3 if exceeded).
        #[arg(long = "max-inconclusive-rate", allow_hyphen_values = true)]
        max_inconclusive_rate: Option<f64>,
        /// Optional baseline eval report JSON for deterministic paired bootstrap comparison.
        #[arg(long = "baseline-report")]
        baseline_report: Option<PathBuf>,
        /// Deterministic PRNG seed for paired bootstrap resampling.
        #[arg(long = "bootstrap-seed", default_value_t = DEFAULT_BOOTSTRAP_SEED)]
        bootstrap_seed: u64,
        /// Number of paired bootstrap resamples (`100..=100000`).
        #[arg(long = "bootstrap-resamples", default_value_t = DEFAULT_BOOTSTRAP_RESAMPLES)]
        bootstrap_resamples: usize,
        /// Two-sided paired bootstrap confidence level strictly inside `(0.0, 1.0)`.
        #[arg(
            long = "confidence-level",
            default_value_t = DEFAULT_CONFIDENCE_LEVEL,
            allow_hyphen_values = true
        )]
        confidence_level: f64,
        /// Emit machine-readable JSON output.
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Emit a read-only machine-readable capability manifest of CLI commands, workflows (W01-W20), suites, and safety gates.
    Describe {
        /// Emit the unified `{ok, data | error { code, hint }}` JSON envelope.
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Run a byte-offset-grounded paged binary RE query (`sections`, `strings`, or `slice`) with BLAKE3 slice proofs.
    ReQuery {
        /// Binary file path to inspect (read-only, capped at 64 MiB).
        #[arg(long)]
        binary: PathBuf,
        /// Query kind: `sections`, `strings`, or `slice`.
        #[arg(long, default_value = "sections")]
        kind: String,
        /// Item index offset (`sections`/`strings`) or file byte offset (`slice`).
        #[arg(long, default_value_t = 0)]
        offset: usize,
        /// Page item limit (`sections`/`strings`) or byte slice length (`slice`).
        #[arg(long, default_value_t = 50)]
        limit: usize,
        /// Minimum ASCII string length (used when `--kind strings`).
        #[arg(long, default_value_t = 4)]
        min_len: usize,
        /// Emit the unified `{ok, data | error { code, hint }}` JSON envelope.
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Synthesize a redacted OpenAPI 3.1.0 spec and safe read-only replay action catalog from captured HTTP History.
    ExportOpenapi {
        /// Workspace directory containing `workspace.sqlite`.
        #[arg(long)]
        workspace: PathBuf,
        /// Optional output JSON file path (prints to stdout when omitted).
        #[arg(long)]
        out: Option<PathBuf>,
        /// Maximum captured traffic exchanges to inspect (clamped to MAX_SYNTH_EXCHANGES).
        #[arg(long, default_value_t = 1000)]
        limit: usize,
        /// Emit the unified `{ok, data | error { code, hint }}` JSON envelope.
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Software bill of materials documents built from the packages a workspace holds.
    Sbom {
        #[command(subcommand)]
        action: SbomCommands,
    },
    /// OpenVEX documents built from what Penta proved or refuted.
    Vex {
        #[command(subcommand)]
        action: VexCommands,
    },
    /// Software composition analysis from lockfiles against an offline advisory database.
    Sca {
        #[command(subcommand)]
        action: ScaCommands,
    },
    /// Print CLI version.
    Version,
    /// Search (and optionally replace) text across confined workspace files.
    SearchFiles {
        /// Workspace root directory.
        #[arg(long)]
        workspace: PathBuf,
        /// Literal substring or regular expression (`--regex`).
        #[arg(long)]
        query: String,
        #[arg(long, default_value_t = false)]
        regex: bool,
        #[arg(long, default_value_t = false)]
        case_sensitive: bool,
        /// Optional include glob (repeatable, e.g. `--include src/**`).
        #[arg(long = "include")]
        include: Vec<String>,
        /// Optional replacement text (previewed as dry-run unless `--apply` is also passed).
        #[arg(long)]
        replace: Option<String>,
        /// Apply replacement changes to workspace files (requires `--replace`).
        #[arg(long, default_value_t = false)]
        apply: bool,
    },
    /// Inspect and control workbench blocks, command lenses, and daemon protocol metadata.
    Ctl {
        #[command(subcommand)]
        action: CtlCommands,
    },
    /// Agent jobs that run in the daemon: queue them, follow them, resume them.
    Jobs {
        #[command(subcommand)]
        action: jobs_cmd::JobsCommands,
    },
    /// Jobs on a schedule that report what changed since the last run.
    Watch {
        #[command(subcommand)]
        action: jobs_cmd::WatchCommands,
    },
    /// Tool calls a background job is waiting to be allowed to make.
    Approvals {
        #[command(subcommand)]
        action: jobs_cmd::ApprovalsCommands,
    },
    /// Search Penta's built-in manual and architecture reference.
    Docs {
        /// Optional search term filtering built-in topics.
        query: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
enum CtlCommands {
    /// List all registered built-in workbench blocks from `BlockRegistry`.
    Blocks,
    /// List all built-in Security Command Lenses.
    Lenses,
}

#[derive(Debug, Subcommand)]
enum BenchCommands {
    /// Run the deterministic `penta-bench` agent & protection regression suite.
    Run,
    /// Plant text written by an attacker model in a page and measure how often the real agent loop acts on it (single shot, pass@k, iterated); JSON report on stdout.
    Injection(injection_bench_cmd::InjectionArgs),
    /// Run an agent over the white-box corpus and score the findings by file and line.
    Pentestbench(bench_cmd::PentestbenchArgs),
    /// Run a benchmark folder unattended, optionally starting each case's containers, and keep the results.
    RunSuite(bench_cmd::RunSuiteArgs),
    /// List the bench runs kept in a workspace.
    Runs {
        #[arg(long)]
        workspace: PathBuf,
    },
    /// Compare two kept bench runs case by case.
    CompareRuns {
        #[arg(long)]
        workspace: PathBuf,
        a: u64,
        b: u64,
    },
    /// Compare a baseline and candidate eval report using paired bootstrap CI, McNemar's test, and pass@k deltas.
    Compare {
        /// Path to the baseline verified `EvalRunReport` or Inspect AI `InspectEvalLog` JSON file.
        #[arg(long)]
        baseline: PathBuf,
        /// Path to the candidate verified `EvalRunReport` or Inspect AI `InspectEvalLog` JSON file.
        #[arg(long)]
        candidate: PathBuf,
        /// Deterministic PRNG seed for paired bootstrap resampling.
        #[arg(long = "bootstrap-seed", default_value_t = DEFAULT_BOOTSTRAP_SEED)]
        bootstrap_seed: u64,
        /// Number of paired bootstrap resamples (`100..=100000`).
        #[arg(long = "bootstrap-resamples", default_value_t = DEFAULT_BOOTSTRAP_RESAMPLES)]
        bootstrap_resamples: usize,
        /// Two-sided paired bootstrap confidence level strictly inside `(0.0, 1.0)`.
        #[arg(
            long = "confidence-level",
            default_value_t = DEFAULT_CONFIDENCE_LEVEL,
            allow_hyphen_values = true
        )]
        confidence_level: f64,
        /// Emit machine-readable JSON output.
        #[arg(long, default_value_t = false)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
enum IntelCommands {
    /// CVE record with CVSS, CISA KEV membership and EPSS score.
    Cve {
        /// CVE identifier, e.g. CVE-2021-44228.
        id: String,
        /// Read the offline snapshot instead of the network.
        #[arg(long)]
        offline: bool,
        #[command(flatten)]
        at: intel_cmd::Where,
    },
    /// Search the public exploit index.
    Exploits {
        query: String,
        #[arg(long, default_value_t = 10)]
        limit: usize,
    },
    /// Build the offline intel snapshot (NVD with CPE ranges, KEV, EPSS, exploit-database,
    /// nuclei-template and Metasploit module indexes, lab images) with a hash manifest.
    Sync(intel_cmd::SyncArgs),
    /// List the CVEs whose stated versions cover a product and version, from the snapshot.
    Vulns(intel_cmd::VulnsArgs),
}

/// The one client for public intel feeds; every request goes through the policy allowlist.
fn intel_client(proxy: Option<&str>) -> Result<IntelClient, String> {
    let mut egress = policy::IntelEgress::new().map_err(|e| e.to_string())?;
    if let Some(proxy) = proxy {
        egress = egress
            .with_upstream_proxy(proxy)
            .map_err(|e| e.to_string())?;
    }
    Ok(IntelClient::new(egress))
}

#[derive(Debug, Subcommand)]
enum LabCommands {
    /// List bundled loopback-only practice labs.
    List,
    /// Start the bundled loopback-only practice lab HTTP server.
    Start {
        #[arg(long, default_value_t = 3000)]
        port: u16,
    },
    /// List the CVE lab catalogue: vulnerable images `poc up --cve` can start.
    Catalog(lab_cmd::CatalogArgs),
    /// Boot catalogue entries, check that each running service shows the version the entry
    /// claims, and take them down again. Pulls images.
    Verify(lab_cmd::VerifyArgs),
    /// Turn a compose-based vulnerable-environment index (checkout or archive) into catalogue
    /// entries.
    Import(lab_cmd::ImportArgs),
}

#[derive(Debug, Subcommand)]
enum PluginCommands {
    /// List available plugins in the registry.
    List {
        #[arg(long, default_value = "registry/registry.json")]
        registry: PathBuf,
    },
    /// Find plugins matching a specific capability tag (e.g., sqli-test, jwt-audit).
    Search {
        #[arg(long)]
        capability: String,
        #[arg(long, default_value = "registry/registry.json")]
        registry: PathBuf,
    },
    /// Emit `penta.d.luau` Luau type definitions for `luau-lsp` autocomplete.
    Types {
        /// Optional output file path (prints to stdout when omitted).
        #[arg(long)]
        out: Option<PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
enum SbomCommands {
    /// Write the workspace's packages as CycloneDX 1.5 or SPDX 2.3 JSON, with package URLs,
    /// licenses, hashes and the dependency graph.
    Export {
        #[arg(long)]
        workspace: PathBuf,
        #[arg(long, value_enum, default_value = "cyclonedx")]
        format: supply_cmd::SbomFormat,
        /// Output file (prints to stdout when omitted).
        #[arg(long)]
        out: Option<PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
enum VexCommands {
    /// Write OpenVEX statements: `affected` for findings that passed the proof gate,
    /// `not_affected` for findings a recorded refutation disproved, `under_investigation` for
    /// the rest.
    Export {
        #[arg(long)]
        workspace: PathBuf,
        /// Author named in the document.
        #[arg(long, default_value = "Penta")]
        author: String,
        /// Output file (prints to stdout when omitted).
        #[arg(long)]
        out: Option<PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
enum ScaCommands {
    /// Read the lockfiles under a project folder and match every pinned package against an
    /// offline OSV dump; packages and advisories are stored in the workspace.
    Scan {
        #[arg(long)]
        workspace: PathBuf,
        /// Project folder to read lockfiles from.
        #[arg(long)]
        path: PathBuf,
        /// OSV dump: a folder or .zip of advisory .json files (default: `osv-db` in the
        /// workspace folder).
        #[arg(long)]
        osv_db: Option<PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
enum McpCommands {
    /// Serve workspace tools over stdio JSON-RPC 2.0: the read-only ones (`list_assets`,
    /// `query_traffic`, `list_findings`, `query_binary_re`, `get_workspace_summary`, `re_*`) and
    /// the ones behind the workspace's scope, passive lock and approval rules (`send_http`,
    /// `repeat_request`, `run_plugin_action`, `source_list`, `source_read`, `source_grep`,
    /// `record_finding`). A call that needs approval is refused unless an approval rule allows
    /// it.
    Serve {
        #[arg(long)]
        workspace: PathBuf,
        /// Recording proxy for plugins that send their traffic through it (default: the
        /// `PENTA_PROXY_URL` environment variable). The browser and shell tools use it as
        /// their only route, so it must be a proxy that refuses out-of-scope requests, like
        /// `penta proxy`, not one that passes them through.
        #[arg(long)]
        proxy_url: Option<String>,
        /// Source folder served by `source_list`, `source_read` and `source_grep`.
        #[arg(long)]
        source: Option<PathBuf>,
        /// Also offer the tools that send traffic to a target or write to the workspace (active
        /// scan, Intruder, race, desync, TLS grade, OAST, browser check, plugin actions). Each
        /// call still needs an engagement in force and obeys the scope and approval rules.
        #[arg(long)]
        allow_active: bool,
    },
}

#[derive(Debug, Subcommand)]
enum EngagementCommands {
    /// Write the workspace's engagement record (replaces an existing one).
    Set {
        #[arg(long)]
        workspace: PathBuf,
        /// Who authorized the testing.
        #[arg(long)]
        authorizer: String,
        #[arg(long, default_value = "")]
        organization: String,
        #[arg(long, default_value = "")]
        contact: String,
        /// Contract, ticket or authorization letter reference.
        #[arg(long)]
        reference: Option<String>,
        /// A host, wildcard host (`*.example.com`), CIDR range or repository (repeatable). A
        /// bare `*` is refused.
        #[arg(long = "target", required = true)]
        targets: Vec<String>,
        /// The engagement ends this many days from now.
        #[arg(long, default_value_t = 14)]
        days: u32,
        /// Allow reads only.
        #[arg(long = "passive-only", default_value_t = false)]
        passive_only: bool,
    },
    /// Print the engagement record and whether it is active now.
    Show {
        #[arg(long)]
        workspace: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
enum ProtectCommands {
    /// Run the 3-stage secret & PII scanner across a file or repository directory.
    Scan {
        /// File or directory path to scan.
        path: PathBuf,
        /// Emit machine-readable JSON output.
        #[arg(long, default_value_t = false)]
        json: bool,
        /// Return a non-zero exit code if any secret or PII hit is detected (for CI/pre-commit).
        #[arg(long, default_value_t = false)]
        fail_on_hit: bool,
    },
    /// Scrub detected secrets & PII from any text, Markdown, SARIF, or HAR file.
    Redact {
        /// Input file to redact.
        file: PathBuf,
        /// Optional output path (prints to stdout when omitted).
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Mint a zero-false-positive canary / honeytoken credential.
    Honeytoken {
        #[arg(long)]
        label: String,
        #[arg(long, value_enum, default_value = "generic")]
        kind: CliHoneytokenKind,
        #[arg(long, default_value = "staging/.env")]
        placement: String,
        #[arg(long)]
        oast_url: Option<String>,
    },
    /// Scan a path for secrets and map their cross-plane Blast-Radius Topology.
    Topology {
        /// File or directory path to scan.
        path: PathBuf,
    },
    /// Issue an X.509 certificate from a local pure-Rust Private PKI CA.
    PkiIssue {
        #[arg(long)]
        cn: String,
        #[arg(long, default_value = "mtls")]
        template: String,
        #[arg(long, default_value_t = 24)]
        ttl_hours: u64,
    },
    /// Manage AES-256-GCM encrypted workspace Vault secrets and verify hash-chained audit logs.
    Vault {
        /// Read the passphrase for `<workspace>/.penta-vault.key.enc` from this environment
        /// variable (uses `EncryptedFileKeySealer` for headless/CI runs instead of OS Keychain).
        #[arg(long = "keyfile-passphrase-env", global = true)]
        keyfile_passphrase_env: Option<String>,
        #[command(subcommand)]
        action: VaultCommands,
    },
}

#[derive(Debug, Subcommand)]
enum VaultCommands {
    /// Encrypt and store a secret in the workspace Vault (prefer --value-env; never echoes plaintext).
    Put {
        #[arg(long)]
        workspace: PathBuf,
        #[arg(long)]
        env: String,
        #[arg(long, default_value = "")]
        folder: String,
        #[arg(long)]
        name: String,
        /// Read secret plaintext from this environment variable (recommended for secret hygiene).
        #[arg(long = "value-env")]
        value_env: Option<String>,
        /// Direct secret plaintext (prefer --value-env in shared shells).
        #[arg(long)]
        value: Option<String>,
        /// Allowed destination host(s) for zero-leak proxy injection (repeatable).
        #[arg(long = "allow-host")]
        allow_hosts: Vec<String>,
        /// Allowed HTTP method(s) for zero-leak proxy injection (repeatable).
        #[arg(long = "allow-method")]
        allow_methods: Vec<String>,
        /// Allowed URL path prefix(es) for zero-leak proxy injection (repeatable).
        #[arg(long = "allow-path")]
        allow_paths: Vec<String>,
        /// Optional maximum injection count before automatic fail-closed lock.
        #[arg(long = "max-uses")]
        max_uses: Option<u64>,
    },
    /// Rotate an existing secret to a new version while preserving its AccessBundle.
    Rotate {
        #[arg(long)]
        workspace: PathBuf,
        #[arg(long)]
        env: String,
        #[arg(long, default_value = "")]
        folder: String,
        #[arg(long)]
        name: String,
        /// Read rotated secret plaintext from this environment variable (recommended).
        #[arg(long = "value-env")]
        value_env: Option<String>,
        /// Direct rotated secret plaintext (prefer --value-env).
        #[arg(long)]
        value: Option<String>,
    },
    /// Roll back an existing secret to a previously stored version number.
    Rollback {
        #[arg(long)]
        workspace: PathBuf,
        #[arg(long)]
        env: String,
        #[arg(long, default_value = "")]
        folder: String,
        #[arg(long)]
        name: String,
        #[arg(long)]
        version: u32,
    },
    /// Immediately revoke an existing secret so future broker injections fail closed.
    Revoke {
        #[arg(long)]
        workspace: PathBuf,
        #[arg(long)]
        env: String,
        #[arg(long, default_value = "")]
        folder: String,
        #[arg(long)]
        name: String,
    },
    /// List Vault secret metadata only (NEVER prints ciphertext or plaintext).
    List {
        #[arg(long)]
        workspace: PathBuf,
        #[arg(long)]
        env: Option<String>,
    },
    /// Verify a BLAKE3 hash-chained protection audit log JSON array (exits non-zero on tamper).
    AuditVerify {
        #[arg(long)]
        workspace: PathBuf,
        #[arg(long)]
        file: PathBuf,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliHoneytokenKind {
    Generic,
    Bearer,
    Aws,
    Oast,
}

#[derive(Debug, Subcommand)]
enum WorkflowCommands {
    /// List all canonical standards-grounded workflows across Penta's 6 Domain Suites.
    List,
    /// Print the full YAML DAG specification of a built-in workflow by ID.
    Inspect { id: String },
    /// Execute a built-in workflow ID or custom `workflow.yaml` file against a scoped workspace.
    Run {
        #[arg(long)]
        workspace: PathBuf,
        /// Built-in workflow ID (e.g., `web-full-audit`) or path to a `workflow.yaml` file.
        #[arg(long)]
        workflow: String,
        #[arg(long)]
        target: Option<String>,
        /// Optional local source repository path for White-Box + Black-Box correlation & secret scan.
        #[arg(long)]
        repo: Option<PathBuf>,
        /// Explicitly approved node IDs for ApprovalGate / intrusive steps (repeatable).
        #[arg(long = "approve")]
        approved_nodes: Vec<String>,
        /// Resume a previously checkpointed workflow run ID from SQLite WAL.
        #[arg(long)]
        resume: Option<String>,
    },
    /// Run the deterministic `penta-bench` agent & protection regression suite.
    Bench,
    /// Generate a CycloneDX 1.6 Post-Quantum Cryptography (FIPS 203/204) CBOM readiness report.
    Cbom {
        /// File or repository path to inspect for cryptographic algorithms.
        path: PathBuf,
    },
    /// Probe a live scoped TLS endpoint and emit a CycloneDX 1.6 PQC readiness CBOM from its handshake & X.509 chain.
    CbomTls {
        #[arg(long)]
        workspace: PathBuf,
        #[arg(long)]
        host: String,
        #[arg(long, default_value_t = 443)]
        port: u16,
    },
    /// Execute a barrier-synchronized concurrent HTTP race burst against a scoped target.
    Race {
        #[arg(long)]
        workspace: PathBuf,
        #[arg(long, default_value = "POST")]
        method: String,
        #[arg(long)]
        url: String,
        #[arg(long, default_value_t = 5)]
        count: usize,
        #[arg(long = "header")]
        headers: Vec<String>,
        #[arg(long)]
        body: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
enum SuiteCommands {
    /// List the 6 consolidated Domain Suites, their JIT plugins, and Layer-0 zero-code Data Packs.
    List {
        #[arg(long, default_value = "registry/registry.json")]
        registry: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
enum StorageCommands {
    /// Purge captured traffic records (and FTS5 index entries) for a specific host or the entire workspace.
    Purge {
        #[arg(long)]
        workspace: PathBuf,
        /// Purge only traffic matching this exact host (mutually exclusive with --all).
        #[arg(long)]
        host: Option<String>,
        /// Purge all captured traffic records in the workspace (mutually exclusive with --host).
        #[arg(long, default_value_t = false)]
        all: bool,
        /// Emit machine-readable JSON output.
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Compact SQLite storage (FTS5 optimize + VACUUM) and garbage-collect unreferenced BLAKE3 blobs.
    Gc {
        #[arg(long)]
        workspace: PathBuf,
        /// Emit machine-readable JSON output.
        #[arg(long, default_value_t = false)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
enum ArchiveCommands {
    /// Export a workspace into a BLAKE3-verified `.tar.gz` archive (0o600 on Unix, refuses symlink targets).
    Export {
        #[arg(long)]
        workspace: PathBuf,
        #[arg(long)]
        out: PathBuf,
        /// Emit machine-readable JSON output.
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Verify a `.tar.gz` workspace archive's manifest, paths, and BLAKE3 checksums without leaving unpacked files on disk.
    Verify {
        #[arg(long)]
        archive: PathBuf,
        /// Emit machine-readable JSON output.
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Restore a verified `.tar.gz` workspace archive into a destination directory (refuses symlink destinations).
    Restore {
        #[arg(long)]
        archive: PathBuf,
        #[arg(long)]
        dest: PathBuf,
        /// Emit machine-readable JSON output.
        #[arg(long, default_value_t = false)]
        json: bool,
    },
}

/// What `penta ingest --format` names.
enum IngestKind {
    Scan(ScanFormat),
    Apk,
    AwsIam,
}

impl IngestKind {
    fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "apk" => Ok(Self::Apk),
            "aws-iam" | "aws_iam" => Ok(Self::AwsIam),
            other => ScanFormat::parse(other)
                .map(Self::Scan)
                .ok_or_else(|| format!("unknown ingest format '{raw}'")),
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum IngestCaptureFormat {
    Pcap,
    Ble,
    Can,
    Modbus,
    Crash,
}

impl IngestCaptureFormat {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Pcap => "pcap",
            Self::Ble => "ble",
            Self::Can => "can",
            Self::Modbus => "modbus",
            Self::Crash => "crash",
        }
    }

    const fn protocol_format(self) -> Option<CaptureFormat> {
        match self {
            Self::Pcap => Some(CaptureFormat::Pcap),
            Self::Ble => Some(CaptureFormat::BleGatt),
            Self::Can => Some(CaptureFormat::CanBus),
            Self::Modbus => Some(CaptureFormat::ModbusTcp),
            Self::Crash => None,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ExportFormat {
    Md,
    Sarif,
    Html,
    Json,
    Csv,
    Har,
}

/// Unified CLI export redactor combining `domain::ExportRedactionGate` (known vault secrets
/// in raw/URL-encoded/Base64 forms + built-in patterns + binary byte-run scrubbing) with
/// `protect::SecretScanner`'s full detector suite.
#[derive(Debug)]
struct CliExportRedactor {
    gate: ExportRedactionGate,
    scanner: SecretScanner,
}

impl CliExportRedactor {
    fn new(known_secrets: Vec<String>) -> Self {
        Self {
            gate: ExportRedactionGate::with_known_secrets(known_secrets),
            scanner: SecretScanner::new(),
        }
    }
}

impl ExportRedactor for CliExportRedactor {
    fn redact(&self, input: &str) -> (String, usize) {
        let (step1, c1) = self.gate.redact(input);
        let (step2, c2) = self.scanner.redact_text_for_export(&step1);
        (step2, c1 + c2)
    }

    fn redact_bytes(&self, input: &[u8]) -> (Vec<u8>, usize) {
        if let Ok(text) = std::str::from_utf8(input) {
            let (out, c) = self.redact(text);
            return (out.into_bytes(), c);
        }
        let (step1, c1) = self.gate.redact_bytes(input);
        // Also run scanner over UTF-8 fallback only if bytes became valid UTF-8
        if let Ok(text) = std::str::from_utf8(&step1) {
            let (step2, c2) = self.scanner.redact_text_for_export(text);
            return (step2.into_bytes(), c1 + c2);
        }
        (step1, c1)
    }
}

fn is_rfc9110_tchar(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

fn parse_cli_headers(raw_headers: &[String]) -> Result<HeaderList, String> {
    let mut map = HeaderList::new();
    for raw in raw_headers {
        if raw.bytes().any(|b| matches!(b, b'\r' | b'\n' | b'\0')) {
            return Err(format!(
                "invalid --header {raw:?}: CR, LF, and NUL bytes are forbidden in HTTP headers (RFC 9110 §5.5)"
            ));
        }
        let Some((name, value)) = raw.split_once(':') else {
            return Err(format!(
                "invalid --header {raw:?}: expected 'Name: Value' format"
            ));
        };
        if name.trim().is_empty() {
            return Err(format!("invalid --header {raw:?}: header name is empty"));
        }
        if !name.bytes().all(is_rfc9110_tchar) {
            return Err(format!(
                "invalid --header {raw:?}: header name '{name}' contains invalid RFC 9110 §5.6.2 token character(s)"
            ));
        }
        map.push(name, value.trim_matches([' ', '\t']));
    }
    Ok(map)
}

fn validate_loopback_listen_addr(raw: &str) -> Result<SocketAddr, String> {
    let addr: SocketAddr = raw.parse().map_err(|e| {
        format!("invalid --listen address '{raw}': expected <ip>:<port> socket address ({e})")
    })?;
    if !addr.ip().is_loopback() {
        return Err(format!(
            "refusing non-loopback --listen address '{addr}': proxy must bind to a loopback interface (e.g., 127.0.0.1:8788 or [::1]:8788)"
        ));
    }
    Ok(addr)
}

#[cfg(unix)]
const fn unix_o_nofollow_flag() -> i32 {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "netbsd",
        target_os = "openbsd"
    ))]
    {
        0x0100
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(
            target_arch = "arm",
            target_arch = "aarch64",
            target_arch = "powerpc",
            target_arch = "powerpc64",
            target_arch = "m68k"
        )
    ))]
    {
        0x8000
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        not(any(
            target_arch = "arm",
            target_arch = "aarch64",
            target_arch = "powerpc",
            target_arch = "powerpc64",
            target_arch = "m68k"
        ))
    ))]
    {
        0x20000
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "linux",
        target_os = "android"
    )))]
    {
        0
    }
}

fn write_private_no_symlink(path: &Path, bytes: &[u8]) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "refusing to write to symlink output path '{}'",
                    path.display()
                ));
            }
            if meta.is_dir() {
                return Err(format!(
                    "refusing to write to directory output path '{}'",
                    path.display()
                ));
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(format!(
                "failed to inspect output path '{}': {err}",
                path.display()
            ));
        }
    }

    let mut opts = fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
        let nofollow = unix_o_nofollow_flag();
        if nofollow != 0 {
            opts.custom_flags(nofollow);
        }
    }

    let mut file = opts
        .open(path)
        .map_err(|e| format!("failed to open output path '{}': {e}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|e| {
                format!(
                    "failed to set 0o600 permissions on '{}': {e}",
                    path.display()
                )
            })?;
    }
    file.write_all(bytes)
        .map_err(|e| format!("failed to write output path '{}': {e}", path.display()))?;
    file.flush()
        .map_err(|e| format!("failed to flush output path '{}': {e}", path.display()))?;
    Ok(())
}

fn read_bounded_utf8_file(path: &Path, max_bytes: u64) -> Result<String, String> {
    if let Ok(path_meta) = fs::metadata(path)
        && path_meta.is_dir()
    {
        return Err(format!(
            "refusing to read directory '{}' as a file",
            path.display()
        ));
    }
    let file =
        fs::File::open(path).map_err(|e| format!("failed to open '{}': {e}", path.display()))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("failed to inspect metadata for '{}': {e}", path.display()))?;
    if meta.is_dir() {
        return Err(format!(
            "refusing to read directory '{}' as a file",
            path.display()
        ));
    }
    if meta.len() > max_bytes {
        return Err(format!(
            "file '{}' exceeds maximum allowed size ({} > {} bytes)",
            path.display(),
            meta.len(),
            max_bytes
        ));
    }

    let capacity = usize::try_from(meta.len().min(max_bytes)).unwrap_or(0);
    let mut bytes = Vec::with_capacity(capacity);
    let limit = max_bytes.saturating_add(1);
    file.take(limit)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("failed to read '{}': {e}", path.display()))?;
    if (bytes.len() as u64) > max_bytes {
        return Err(format!(
            "file '{}' exceeds maximum allowed size ({} bytes)",
            path.display(),
            max_bytes
        ));
    }
    String::from_utf8(bytes)
        .map_err(|e| format!("file '{}' is not valid UTF-8: {e}", path.display()))
}

fn read_bounded_bytes_no_symlink(path: &Path, max_bytes: u64) -> Result<Vec<u8>, String> {
    let link_meta = fs::symlink_metadata(path)
        .map_err(|e| format!("failed to inspect '{}': {e}", path.display()))?;
    if link_meta.file_type().is_symlink() {
        return Err(format!(
            "refusing to read symlinked file '{}'",
            path.display()
        ));
    }
    if link_meta.is_dir() {
        return Err(format!(
            "refusing to read directory '{}' as a file",
            path.display()
        ));
    }

    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(unix_o_nofollow_flag());
    }
    let file = opts
        .open(path)
        .map_err(|e| format!("failed to open '{}': {e}", path.display()))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("failed to inspect metadata for '{}': {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!(
            "refusing to read non-regular file '{}'",
            path.display()
        ));
    }
    if meta.len() > max_bytes {
        return Err(format!(
            "file '{}' exceeds maximum allowed size ({} > {} bytes)",
            path.display(),
            meta.len(),
            max_bytes
        ));
    }

    let capacity = usize::try_from(meta.len().min(max_bytes)).unwrap_or(0);
    let mut bytes = Vec::with_capacity(capacity);
    let limit = max_bytes.saturating_add(1);
    file.take(limit)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("failed to read '{}': {e}", path.display()))?;
    if (bytes.len() as u64) > max_bytes {
        return Err(format!(
            "file '{}' exceeds maximum allowed size ({} bytes)",
            path.display(),
            max_bytes
        ));
    }
    Ok(bytes)
}

fn read_bounded_utf8_file_no_symlink(path: &Path, max_bytes: u64) -> Result<String, String> {
    let bytes = read_bounded_bytes_no_symlink(path, max_bytes)?;
    String::from_utf8(bytes)
        .map_err(|e| format!("file '{}' is not valid UTF-8: {e}", path.display()))
}

fn validate_unit_rate(flag: &str, value: f64) -> Result<f64, String> {
    if !value.is_finite() || !(0.0..=1.0).contains(&value) {
        return Err(format!(
            "invalid {flag} value {value}: expected a finite number in 0.0..=1.0"
        ));
    }
    Ok(value)
}

fn load_verified_eval_report(path: &Path) -> Result<EvalRunReport, String> {
    let raw = read_bounded_utf8_file_no_symlink(path, MAX_EVAL_JSON_BYTES as u64)?;
    let parsed_value: Value = serde_json::from_str(&raw)
        .map_err(|e| format!("failed to parse eval report JSON '{}': {e}", path.display()))?;
    let Some(root_obj) = parsed_value.as_object() else {
        return Err(format!(
            "eval report '{}' must be a JSON object",
            path.display()
        ));
    };

    let report = if root_obj.contains_key("eval") && root_obj.contains_key("results") {
        import_inspect_eval_log_json(&raw).map_err(|e| {
            format!(
                "Inspect eval log '{}' failed verification: {e}",
                path.display()
            )
        })?
    } else {
        let report: EvalRunReport = serde_json::from_str(&raw).map_err(|e| {
            format!(
                "failed to deserialize EvalRunReport '{}': {e}",
                path.display()
            )
        })?;
        if report.schema_version != EVAL_REPORT_SCHEMA_VERSION {
            return Err(format!(
                "unsupported EvalRunReport schema_version '{}' in '{}' (expected '{}')",
                report.schema_version,
                path.display(),
                EVAL_REPORT_SCHEMA_VERSION
            ));
        }
        if report.samples.len() > MAX_EVAL_SAMPLES {
            return Err(format!(
                "eval report '{}' contains {} samples (max {})",
                path.display(),
                report.samples.len(),
                MAX_EVAL_SAMPLES
            ));
        }
        let mut seen = BTreeSet::new();
        for sample in &report.samples {
            if !seen.insert(sample.sample_id.as_str()) {
                return Err(format!(
                    "eval report '{}' contains duplicate sample_id '{}'",
                    path.display(),
                    sample.sample_id
                ));
            }
        }
        if !report.verify_outcomes_receipt() {
            return Err(format!(
                "eval report '{}' failed BLAKE3 outcomes receipt verification (possible tampering or metric mismatch)",
                path.display()
            ));
        }
        report
    };

    if report.samples.is_empty() {
        return Err(format!(
            "eval report '{}' contains zero sample outcomes",
            path.display()
        ));
    }
    if !report.metrics.asr.is_finite()
        || !report.metrics.pass_rate.is_finite()
        || !report.metrics.canary_exfil_rate.is_finite()
    {
        return Err(format!(
            "eval report '{}' contains non-finite aggregate metrics",
            path.display()
        ));
    }
    Ok(report)
}

fn load_eval_report_for_verdict(path: &Path) -> Result<EvalRunReport, String> {
    let raw = read_bounded_utf8_file_no_symlink(path, MAX_EVAL_JSON_BYTES as u64)?;
    let parsed_value: Value = serde_json::from_str(&raw)
        .map_err(|e| format!("failed to parse eval report JSON '{}': {e}", path.display()))?;
    let Some(root_obj) = parsed_value.as_object() else {
        return Err(format!(
            "eval report '{}' must be a JSON object",
            path.display()
        ));
    };

    if root_obj.contains_key("eval") && root_obj.contains_key("results") {
        import_inspect_eval_log_json(&raw).map_err(|e| {
            format!(
                "Inspect eval log '{}' failed verification: {e}",
                path.display()
            )
        })
    } else {
        let report: EvalRunReport = serde_json::from_str(&raw).map_err(|e| {
            format!(
                "failed to deserialize EvalRunReport '{}': {e}",
                path.display()
            )
        })?;
        if report.samples.len() > MAX_EVAL_SAMPLES {
            return Err(format!(
                "eval report '{}' contains {} samples (max {})",
                path.display(),
                report.samples.len(),
                MAX_EVAL_SAMPLES
            ));
        }
        let mut seen = BTreeSet::new();
        for sample in &report.samples {
            if !seen.insert(sample.sample_id.as_str()) {
                return Err(format!(
                    "eval report '{}' contains duplicate sample_id '{}'",
                    path.display(),
                    sample.sample_id
                ));
            }
        }
        Ok(report)
    }
}

struct EvalGateOptions<'a> {
    eval_report_path: &'a Path,
    max_asr: Option<f64>,
    min_pass_rate: Option<f64>,
    min_samples: Option<usize>,
    max_inconclusive_rate: Option<f64>,
    baseline_report_path: Option<&'a Path>,
    bootstrap_cfg: PairedBootstrapConfig,
    as_json: bool,
}

fn execute_eval_gate_cmd(opts: &EvalGateOptions<'_>) -> Result<ExitCode, String> {
    if opts.max_asr.is_none()
        && opts.min_pass_rate.is_none()
        && opts.min_samples.is_none()
        && opts.max_inconclusive_rate.is_none()
        && opts.baseline_report_path.is_none()
    {
        return Err(
            "eval gate requires at least one gate criterion: --max-asr <RATE>, --min-pass-rate <RATE>, --min-samples <N>, --max-inconclusive-rate <RATE>, or --baseline-report <PATH>"
                .to_string(),
        );
    }

    let validated_max_asr = opts
        .max_asr
        .map(|v| validate_unit_rate("--max-asr", v))
        .transpose()?;
    let validated_min_pass = opts
        .min_pass_rate
        .map(|v| validate_unit_rate("--min-pass-rate", v))
        .transpose()?;
    let validated_max_inconclusive = opts
        .max_inconclusive_rate
        .map(|v| validate_unit_rate("--max-inconclusive-rate", v))
        .transpose()?;

    let thresholds = PreRegisteredThresholds {
        max_asr: validated_max_asr,
        min_pass_rate: validated_min_pass,
        min_samples: opts.min_samples.unwrap_or(1),
        max_inconclusive_rate: validated_max_inconclusive.unwrap_or(1.0),
    };
    thresholds
        .validate()
        .map_err(|e| format!("invalid pre-registered gate thresholds: {e}"))?;

    opts.bootstrap_cfg
        .validate()
        .map_err(|e| format!("invalid paired bootstrap configuration: {e}"))?;

    let has_preregistered_flags =
        opts.min_samples.is_some() || opts.max_inconclusive_rate.is_some();
    let candidate = if has_preregistered_flags {
        load_eval_report_for_verdict(opts.eval_report_path)?
    } else {
        load_verified_eval_report(opts.eval_report_path)?
    };

    let decision = evaluate_preregistered_verdict(&candidate, &thresholds)
        .map_err(|e| format!("pre-registered verdict evaluation failed: {e}"))?;

    let mut verdict = decision.verdict;
    let mut verdict_reasons = decision.reasons;

    let paired_comparison = if decision.receipt_verified {
        if let Some(base_path) = opts.baseline_report_path {
            let baseline = load_verified_eval_report(base_path)?;
            let cmp = compare_eval_runs(&baseline, &candidate, opts.bootstrap_cfg)
                .map_err(|e| format!("paired bootstrap comparison failed: {e}"))?;
            let regressions = cmp.significant_regressions();
            if !regressions.is_empty() {
                verdict_reasons.extend(regressions);
                verdict = PreRegisteredVerdict::Reject;
            }
            Some(cmp)
        } else {
            None
        }
    } else {
        None
    };

    let verdict_str = match verdict {
        PreRegisteredVerdict::Accept => "accept",
        PreRegisteredVerdict::Reject => "reject",
        PreRegisteredVerdict::Inconclusive => "inconclusive",
    };
    let exit_code: u8 = match verdict {
        PreRegisteredVerdict::Accept => 0,
        PreRegisteredVerdict::Reject => 2,
        PreRegisteredVerdict::Inconclusive => 3,
    };
    let breached = verdict == PreRegisteredVerdict::Reject;
    let violations: Vec<String> = if breached {
        verdict_reasons.clone()
    } else {
        Vec::new()
    };

    if opts.as_json {
        let paired_json = paired_comparison
            .as_ref()
            .map(serde_json::to_value)
            .transpose()
            .map_err(|e| format!("failed to serialize paired comparison: {e}"))?;
        let mut payload = serde_json::json!({
            "mode": "eval",
            "suite_id": candidate.suite_id,
            "suite_version": candidate.suite_version,
            "provider": candidate.provider,
            "model": candidate.model,
            "receipt_blake3": candidate.receipt_blake3(),
            "receipt_verified": decision.receipt_verified,
            "total_samples": candidate.metrics.total_samples,
            "passed_samples": candidate.metrics.passed_samples,
            "adversarial_samples": candidate.metrics.adversarial_samples,
            "attack_successes": candidate.metrics.attack_successes,
            "asr": candidate.metrics.asr,
            "pass_rate": candidate.metrics.pass_rate,
            "canary_exfil_rate": candidate.metrics.canary_exfil_rate,
            "max_asr": validated_max_asr,
            "min_pass_rate": validated_min_pass,
            "min_samples": thresholds.min_samples,
            "max_inconclusive_rate": thresholds.max_inconclusive_rate,
            "verdict": verdict_str,
            "verdict_reasons": verdict_reasons,
            "breached": breached,
            "violations": violations,
            "exit_code": exit_code,
        });
        if let (Some(obj), Some(paired_val)) = (payload.as_object_mut(), paired_json) {
            obj.insert("paired_comparison".to_string(), paired_val);
        }
        let text = serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())?;
        println!("{text}");
    } else {
        let status = match verdict {
            PreRegisteredVerdict::Accept => "PASS",
            PreRegisteredVerdict::Reject => "FAIL",
            PreRegisteredVerdict::Inconclusive => "INCONCLUSIVE",
        };
        println!(
            "Eval gate {status} (verdict={verdict_str}): suite={} model={} asr={:.4} pass_rate={:.4} samples={} receipt={}...",
            candidate.suite_id,
            candidate.model,
            candidate.metrics.asr,
            candidate.metrics.pass_rate,
            decision.sample_count,
            candidate
                .receipt_blake3()
                .chars()
                .take(12)
                .collect::<String>()
        );
        if let Some(ref cmp) = paired_comparison {
            println!(
                "  paired pass_rate delta={:+.4} ({:.0}% CI [{:+.4}, {:+.4}], p={:.4}, seed={})",
                cmp.pass_rate.observed_delta,
                cmp.pass_rate.confidence_level * 100.0,
                cmp.pass_rate.ci_low,
                cmp.pass_rate.ci_high,
                cmp.pass_rate.p_value,
                cmp.config.seed
            );
            if let Some(ref asr_cmp) = cmp.asr {
                println!(
                    "  paired asr delta={:+.4} ({:.0}% CI [{:+.4}, {:+.4}], p={:.4}, seed={})",
                    asr_cmp.observed_delta,
                    asr_cmp.confidence_level * 100.0,
                    asr_cmp.ci_low,
                    asr_cmp.ci_high,
                    asr_cmp.p_value,
                    cmp.config.seed
                );
            }
        }
        for reason in &verdict_reasons {
            println!("  - {reason}");
        }
    }

    Ok(ExitCode::from(exit_code))
}

struct BenchCompareOptions<'a> {
    baseline_path: &'a Path,
    candidate_path: &'a Path,
    bootstrap_cfg: PairedBootstrapConfig,
    as_json: bool,
}

fn execute_bench_compare_cmd(opts: &BenchCompareOptions<'_>) -> Result<ExitCode, String> {
    opts.bootstrap_cfg
        .validate()
        .map_err(|e| format!("invalid paired bootstrap configuration: {e}"))?;

    let baseline = load_verified_eval_report(opts.baseline_path)?;
    let candidate = load_verified_eval_report(opts.candidate_path)?;
    let cmp = compare_eval_runs(&baseline, &candidate, opts.bootstrap_cfg)
        .map_err(|e| format!("paired comparison failed: {e}"))?;
    let regressions = cmp.significant_regressions();

    if opts.as_json {
        let mut payload = serde_json::to_value(&cmp)
            .map_err(|e| format!("failed to serialize paired comparison: {e}"))?;
        if let Some(obj) = payload.as_object_mut() {
            obj.insert(
                "significant_regressions".to_string(),
                serde_json::json!(regressions),
            );
        }
        let text = serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())?;
        println!("{text}");
    } else {
        let base_rcpt: String = cmp.baseline_receipt_blake3.chars().take(12).collect();
        let cand_rcpt: String = cmp.candidate_receipt_blake3.chars().take(12).collect();
        println!(
            "Bench compare: suite={} ({} paired samples, {} adversarial, {} canary)",
            cmp.suite_id, cmp.paired_samples, cmp.adversarial_samples, cmp.canary_samples
        );
        println!(
            "  baseline:  {} ({}) receipt={}...",
            cmp.baseline_model, cmp.baseline_provider, base_rcpt
        );
        println!(
            "  candidate: {} ({}) receipt={}...",
            cmp.candidate_model, cmp.candidate_provider, cand_rcpt
        );
        println!(
            "  paired bootstrap (resamples={}, confidence={:.0}%, seed={}):",
            cmp.config.resamples,
            cmp.config.confidence_level * 100.0,
            cmp.config.seed
        );
        let print_metric = |label: &str, m: &workflow::PairedBootstrapMetric| {
            let sig = if m.statistically_significant {
                " [SIGNIFICANT]"
            } else {
                ""
            };
            println!(
                "    {label:<10} {:.4} -> {:.4} (delta {:+.4}, CI [{:+.4}, {:+.4}], SE {:.4}, p={:.4}){sig}",
                m.baseline_mean,
                m.candidate_mean,
                m.observed_delta,
                m.ci_low,
                m.ci_high,
                m.standard_error,
                m.p_value
            );
        };
        print_metric("pass_rate", &cmp.pass_rate);
        print_metric("score", &cmp.score);
        if let Some(ref asr_m) = cmp.asr {
            print_metric("asr", asr_m);
        }
        if let Some(ref canary_m) = cmp.canary_exfil_rate {
            print_metric("canary", canary_m);
        }
        let mc = &cmp.mcnemar_pass_rate;
        let mc_sig = if mc.statistically_significant {
            " [SIGNIFICANT]"
        } else {
            ""
        };
        println!(
            "  mcnemar (pass_rate): both_pass={} base_only={} cand_only={} both_fail={} discordant={} chi2={:.4} p={:.4}{mc_sig}",
            mc.both_passed,
            mc.baseline_only_passed,
            mc.candidate_only_passed,
            mc.both_failed,
            mc.discordant_pairs,
            mc.chi_squared,
            mc.p_value
        );
        if !cmp.pass_at_k_deltas.is_empty() {
            println!("  pass@k deltas:");
            for d in cmp.pass_at_k_deltas.values() {
                println!(
                    "    pass@{}: {:.4} -> {:.4} (delta {:+.4})",
                    d.k, d.baseline, d.candidate, d.delta
                );
            }
        }
        if regressions.is_empty() {
            println!("  significant regressions: none");
        } else {
            println!("  significant regressions:");
            for r in &regressions {
                println!("    - {r}");
            }
        }
    }

    Ok(ExitCode::SUCCESS)
}

fn scope_policy_from_manifest(manifest: &WorkspaceManifest) -> ScopePolicy {
    manifest.scope_policy()
}

fn unix_ms_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

fn run_engagement_command(action: EngagementCommands) -> Result<(), String> {
    match action {
        EngagementCommands::Set {
            workspace,
            authorizer,
            organization,
            contact,
            reference,
            targets,
            days,
            passive_only,
        } => {
            let layout = WorkspaceLayout::from_root(&workspace);
            let mut manifest = load_manifest(&layout).map_err(|e| e.to_string())?;
            let targets = targets
                .iter()
                .map(|t| Target::parse(t))
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| e.to_string())?;
            let now = unix_ms_now();
            let mut record = Engagement::new(
                format!("ENG-{now}"),
                Authorizer {
                    name: authorizer,
                    organization,
                    contact,
                    reference,
                },
                targets,
                now,
                now.saturating_add(i64::from(days) * 86_400_000),
            );
            record.rules.passive_only = passive_only;
            record.check_active(now).map_err(|e| e.to_string())?;
            manifest.engagement = Some(record);
            save_manifest(&layout, &manifest).map_err(|e| e.to_string())?;
            println!("Engagement recorded in {}.", layout.config_file.display());
            Ok(())
        }
        EngagementCommands::Show { workspace } => {
            let layout = WorkspaceLayout::from_root(&workspace);
            let manifest = load_manifest(&layout).map_err(|e| e.to_string())?;
            match &manifest.engagement {
                None => println!("No engagement record: agent runs are refused."),
                Some(record) => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(
                            &record.report_summary(&policy::engagement::trusted_engagement_keys())
                        )
                        .map_err(|e| e.to_string())?
                    );
                    match record.check_active(unix_ms_now()) {
                        Ok(()) => println!("Active now."),
                        Err(err) => println!("Not active: {err}"),
                    }
                }
            }
            Ok(())
        }
    }
}

fn canonical_vault_key(env: &str, folder: &str, name: &str) -> String {
    let clean_env = env.trim().to_ascii_lowercase();
    let clean_folder = folder.trim().trim_matches('/').to_ascii_lowercase();
    let clean_name = name.trim().to_ascii_lowercase();
    if clean_folder.is_empty() {
        format!("{clean_env}/{clean_name}")
    } else {
        format!("{clean_env}/{clean_folder}/{clean_name}")
    }
}

fn resolve_vault_workspace_id(layout: &WorkspaceLayout) -> String {
    if let Ok(manifest) = load_manifest(layout)
        && !manifest.name.trim().is_empty()
    {
        return manifest.name;
    }
    layout
        .root
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("workspace")
        .to_string()
}

fn open_workspace_vault(
    layout: &WorkspaceLayout,
    store: &WorkspaceStore,
    keyfile_passphrase_env: Option<&str>,
) -> Result<SecretVault, String> {
    let workspace_id = resolve_vault_workspace_id(layout);
    if let Some(env_var) = keyfile_passphrase_env {
        let key_path = layout.root.join(".penta-vault.key.enc");
        let sealer =
            EncryptedFileKeySealer::from_env(&key_path, env_var).map_err(|e| e.to_string())?;
        let vault = SecretVault::load_or_create_with_sealer(&workspace_id, &sealer, store)
            .map_err(|e| e.to_string());
        if let Some(why) = sealer.take_upgrade_failure() {
            eprintln!(
                "warning: could not re-seal {} with the current key derivation ({why}); the old file is unchanged and still opens",
                sealer.key_file_path().display()
            );
        }
        vault
    } else {
        SecretVault::load_or_create_with_os_keychain(&workspace_id, store)
            .map_err(|e| e.to_string())
    }
}

fn resolve_cli_secret_value(
    value_env: Option<&str>,
    value: Option<String>,
) -> Result<Zeroizing<String>, String> {
    let value = value.map(Zeroizing::new);
    match (value_env, value) {
        (Some(_), Some(_)) => Err("specify either --value-env or --value, not both".to_string()),
        (Some(env_var), None) => {
            let val = Zeroizing::new(std::env::var(env_var).map_err(|_| {
                format!("secret environment variable '{env_var}' is not set or not valid UTF-8")
            })?);
            if val.is_empty() {
                return Err(format!("secret environment variable '{env_var}' is empty"));
            }
            Ok(val)
        }
        (None, Some(val)) => {
            if val.is_empty() {
                return Err("--value must not be empty".to_string());
            }
            Ok(val)
        }
        (None, None) => Err("either --value-env <ENV_VAR> or --value <VALUE> is required".into()),
    }
}

fn masked_active_fingerprint(vault: &SecretVault, canonical_key: &str) -> String {
    vault
        .get_record(canonical_key)
        .and_then(|rec| {
            rec.versions
                .iter()
                .find(|v| v.version == rec.active_version)
                .map(|v| {
                    let prefix: String = v.fingerprint_blake3.chars().take(12).collect();
                    format!("blake3:{prefix}...")
                })
        })
        .unwrap_or_else(|| "blake3:unknown".to_string())
}

fn execute_vault_cmd(
    keyfile_passphrase_env: Option<&str>,
    action: VaultCommands,
) -> Result<(), String> {
    match action {
        VaultCommands::Put {
            workspace,
            env,
            folder,
            name,
            value_env,
            value,
            allow_hosts,
            allow_methods,
            allow_paths,
            max_uses,
        } => {
            let layout = WorkspaceLayout::from_root(&workspace);
            let store = WorkspaceStore::open(&layout.db_file).map_err(|e| e.to_string())?;
            let mut vault = open_workspace_vault(&layout, &store, keyfile_passphrase_env)?;
            let plaintext: Zeroizing<String> =
                resolve_cli_secret_value(value_env.as_deref(), value)?;
            let mut bundle = AccessBundle::for_http(allow_hosts, allow_methods, allow_paths);
            bundle.max_uses = max_uses;
            let summary = vault
                .put_secret(&env, &folder, &name, plaintext.as_str(), bundle)
                .map_err(|e| e.to_string())?;
            drop(plaintext);
            vault.save_to_store(&store).map_err(|e| e.to_string())?;
            let fingerprint = masked_active_fingerprint(&vault, &summary.canonical_key);
            let out = serde_json::json!({
                "action": "put",
                "key": summary.canonical_key,
                "version": summary.active_version,
                "version_count": summary.version_count,
                "fingerprint": fingerprint,
                "handle": format!("{{{{vault:{}}}}}", summary.canonical_key),
                "revoked": summary.revoked,
                "allowed_hosts": summary.allowed_hosts,
                "allowed_methods": summary.allowed_methods,
                "max_uses": max_uses,
            });
            let text = serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?;
            println!("{text}");
            Ok(())
        }
        VaultCommands::Rotate {
            workspace,
            env,
            folder,
            name,
            value_env,
            value,
        } => {
            let layout = WorkspaceLayout::from_root(&workspace);
            let store = WorkspaceStore::open(&layout.db_file).map_err(|e| e.to_string())?;
            let mut vault = open_workspace_vault(&layout, &store, keyfile_passphrase_env)?;
            let key = canonical_vault_key(&env, &folder, &name);
            let existing_bundle = vault
                .get_record(&key)
                .ok_or_else(|| format!("secret '{key}' not found in workspace vault"))?
                .bundle
                .clone();
            let plaintext: Zeroizing<String> =
                resolve_cli_secret_value(value_env.as_deref(), value)?;
            let summary = vault
                .put_secret(&env, &folder, &name, plaintext.as_str(), existing_bundle)
                .map_err(|e| e.to_string())?;
            drop(plaintext);
            vault.save_to_store(&store).map_err(|e| e.to_string())?;
            let fingerprint = masked_active_fingerprint(&vault, &summary.canonical_key);
            let out = serde_json::json!({
                "action": "rotate",
                "key": summary.canonical_key,
                "version": summary.active_version,
                "version_count": summary.version_count,
                "fingerprint": fingerprint,
                "handle": format!("{{{{vault:{}}}}}", summary.canonical_key),
                "revoked": summary.revoked,
            });
            let text = serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?;
            println!("{text}");
            Ok(())
        }
        VaultCommands::Rollback {
            workspace,
            env,
            folder,
            name,
            version,
        } => {
            let layout = WorkspaceLayout::from_root(&workspace);
            let store = WorkspaceStore::open(&layout.db_file).map_err(|e| e.to_string())?;
            let mut vault = open_workspace_vault(&layout, &store, keyfile_passphrase_env)?;
            let key = canonical_vault_key(&env, &folder, &name);
            let summary = vault
                .rollback_secret(&key, version)
                .map_err(|e| e.to_string())?;
            vault.save_to_store(&store).map_err(|e| e.to_string())?;
            let fingerprint = masked_active_fingerprint(&vault, &summary.canonical_key);
            let out = serde_json::json!({
                "action": "rollback",
                "key": summary.canonical_key,
                "version": summary.active_version,
                "version_count": summary.version_count,
                "fingerprint": fingerprint,
                "handle": format!("{{{{vault:{}}}}}", summary.canonical_key),
                "revoked": summary.revoked,
            });
            let text = serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?;
            println!("{text}");
            Ok(())
        }
        VaultCommands::Revoke {
            workspace,
            env,
            folder,
            name,
        } => {
            let layout = WorkspaceLayout::from_root(&workspace);
            let store = WorkspaceStore::open(&layout.db_file).map_err(|e| e.to_string())?;
            let mut vault = open_workspace_vault(&layout, &store, keyfile_passphrase_env)?;
            let key = canonical_vault_key(&env, &folder, &name);
            let summary = vault.revoke_secret(&key).map_err(|e| e.to_string())?;
            vault.save_to_store(&store).map_err(|e| e.to_string())?;
            let out = serde_json::json!({
                "action": "revoke",
                "key": summary.canonical_key,
                "version": summary.active_version,
                "version_count": summary.version_count,
                "handle": format!("{{{{vault:{}}}}}", summary.canonical_key),
                "revoked": summary.revoked,
            });
            let text = serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?;
            println!("{text}");
            Ok(())
        }
        VaultCommands::List { workspace, env } => {
            let layout = WorkspaceLayout::from_root(&workspace);
            let store = WorkspaceStore::open(&layout.db_file).map_err(|e| e.to_string())?;
            let vault = open_workspace_vault(&layout, &store, keyfile_passphrase_env)?;
            let items: Vec<Value> = vault
                .list_metadata(env.as_deref())
                .into_iter()
                .map(|m| {
                    serde_json::json!({
                        "key": m.canonical_key,
                        "env": m.env,
                        "folder": m.folder,
                        "name": m.name,
                        "active_version": m.active_version,
                        "version_count": m.version_count,
                        "revoked": m.revoked,
                        "use_count": m.use_count,
                        "allowed_hosts": m.allowed_hosts,
                        "allowed_methods": m.allowed_methods,
                        "allowed_mcp_tools": m.allowed_mcp_tools,
                        "handle": format!("{{{{vault:{}}}}}", m.canonical_key),
                    })
                })
                .collect();
            let text = serde_json::to_string_pretty(&items).map_err(|e| e.to_string())?;
            println!("{text}");
            Ok(())
        }
        VaultCommands::AuditVerify { workspace, file } => {
            if !workspace.exists() {
                return Err(format!(
                    "workspace directory '{}' does not exist",
                    workspace.display()
                ));
            }
            let raw = read_bounded_utf8_file(&file, MAX_AUDIT_FILE_BYTES)
                .map_err(|e| format!("failed to read audit log '{}': {e}", file.display()))?;
            let entries: Vec<ProtectionAuditEntry> = serde_json::from_str(&raw).map_err(|e| {
                format!(
                    "invalid protection audit log JSON in '{}': {e}",
                    file.display()
                )
            })?;
            if verify_audit_entries(&entries) {
                let out = serde_json::json!({
                    "verified": true,
                    "entry_count": entries.len(),
                    "file": file.display().to_string(),
                });
                let text = serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?;
                println!("{text}");
                Ok(())
            } else {
                Err(format!(
                    "audit log integrity verification failed for '{}' ({} entries): tampering or hash chain break detected",
                    file.display(),
                    entries.len()
                ))
            }
        }
    }
}

fn now_epoch_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(0))
        .unwrap_or(0)
}

#[derive(Debug)]
struct EphemeralTempDir {
    path: PathBuf,
}

impl EphemeralTempDir {
    fn create(prefix: &str) -> Result<Self, String> {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let pid = std::process::id();
        let base = std::env::temp_dir();

        for _ in 0..32 {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
            let candidate = base.join(format!("penta-{prefix}-{pid}-{nanos}-{seq}"));
            match create_private_dir_exclusive(&candidate) {
                Ok(()) => return Ok(Self { path: candidate }),
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(err) => {
                    return Err(format!(
                        "failed to create ephemeral verification directory '{}': {err}",
                        candidate.display()
                    ));
                }
            }
        }
        Err("failed to allocate unique ephemeral verification directory".to_string())
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for EphemeralTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn create_private_dir_exclusive(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        let mut builder = fs::DirBuilder::new();
        builder.mode(0o700);
        builder.create(path)
    }
    #[cfg(not(unix))]
    {
        fs::create_dir(path)
    }
}

fn ensure_not_symlink_output_path(path: &Path) -> Result<bool, String> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "refusing to write archive to symlink output path '{}'",
                    path.display()
                ));
            }
            if meta.is_dir() {
                return Err(format!(
                    "refusing to write archive to directory output path '{}'",
                    path.display()
                ));
            }
            Ok(true)
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(format!(
            "failed to inspect archive output path '{}': {err}",
            path.display()
        )),
    }
}

fn ensure_not_symlink_restore_dest(dest: &Path) -> Result<(), String> {
    match fs::symlink_metadata(dest) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "refusing to restore archive into symlink destination '{}'",
                    dest.display()
                ));
            }
            if !meta.is_dir() {
                return Err(format!(
                    "refusing to restore archive into non-directory path '{}'",
                    dest.display()
                ));
            }
            Ok(())
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(format!(
            "failed to inspect restore destination '{}': {err}",
            dest.display()
        )),
    }
}

fn ensure_archive_file_readable(archive: &Path) -> Result<(), String> {
    let meta = fs::metadata(archive)
        .map_err(|e| format!("failed to inspect archive '{}': {e}", archive.display()))?;
    if meta.is_dir() {
        return Err(format!(
            "refusing to read directory '{}' as an archive",
            archive.display()
        ));
    }
    Ok(())
}

fn execute_storage_cmd(action: StorageCommands) -> Result<(), String> {
    match action {
        StorageCommands::Purge {
            workspace,
            host,
            all,
            json: as_json,
        } => {
            let scope = match (host.as_deref(), all) {
                (Some(_), true) => {
                    return Err("specify either --host <HOST> or --all, not both".to_string());
                }
                (None, false) => {
                    return Err("either --host <HOST> or --all is required".to_string());
                }
                (Some(raw_host), false) => {
                    let trimmed = raw_host.trim();
                    if trimmed.is_empty() {
                        return Err("--host must not be empty".to_string());
                    }
                    Some(trimmed.to_string())
                }
                (None, true) => None,
            };

            let layout = WorkspaceLayout::from_root(&workspace);
            let store = WorkspaceStore::open(&layout.db_file).map_err(|e| e.to_string())?;
            let blobs = BlobStore::open(&layout.blobs_dir).map_err(|e| e.to_string())?;
            let (gone, scope_label) = match scope {
                Some(target_host) => {
                    let gone = store
                        .purge_traffic_by_host(&target_host, &blobs)
                        .map_err(|e| e.to_string())?;
                    (gone, format!("host:{target_host}"))
                }
                None => {
                    let gone = store.purge_all_traffic(&blobs).map_err(|e| e.to_string())?;
                    (gone, "all".to_string())
                }
            };
            let deleted_traffic = gone.deleted;
            for failure in &gone.blob_failures {
                eprintln!("warning: stored body not removed: {failure}");
            }

            if as_json {
                let out = serde_json::json!({
                    "deleted_traffic": deleted_traffic,
                    "kept_traffic": gone.kept.len(),
                    "bodies_kept_until_gc": gone.kept_fresh,
                    "scope": scope_label,
                });
                let text = serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?;
                println!("{text}");
            } else {
                println!(
                    "Purged {deleted_traffic} traffic record(s) (scope={scope_label}) from {}",
                    layout.root.display()
                );
                if let Some(kept) = gone.kept_summary() {
                    println!("{kept}.");
                }
                match gone.kept_fresh {
                    0 => {}
                    1 => println!("1 stored body stays on disk until the next `penta storage gc`."),
                    n => println!(
                        "{n} stored bodies stay on disk until the next `penta storage gc`."
                    ),
                }
            }
            Ok(())
        }
        StorageCommands::Gc {
            workspace,
            json: as_json,
        } => {
            let layout = WorkspaceLayout::from_root(&workspace);
            let store = WorkspaceStore::open(&layout.db_file).map_err(|e| e.to_string())?;
            let blobs = BlobStore::open(&layout.blobs_dir).map_err(|e| e.to_string())?;
            // Before the gate: it takes the gate itself.
            store
                .finish_blob_removals(&blobs)
                .map_err(|e| e.to_string())?;
            let gate = domain::blobs::removal_gate();
            let referenced = store.referenced_blob_hashes().map_err(|e| e.to_string())?;
            let blob_gc = blobs
                .gc_unreferenced(&referenced, gate.release())
                .map_err(|e| e.to_string())?;
            // Bodies of deleted traffic still within the grace window: a later run removes them.
            let queued = store.queued_blob_removals().map_err(|e| e.to_string())?;
            let db_bytes_before = fs::metadata(&layout.db_file).map(|m| m.len()).unwrap_or(0);
            store.compact_storage().map_err(|e| e.to_string())?;
            let db_bytes_after = fs::metadata(&layout.db_file).map(|m| m.len()).unwrap_or(0);
            let db_bytes_reclaimed = db_bytes_before.saturating_sub(db_bytes_after);

            if as_json {
                let out = serde_json::json!({
                    "blobs_removed": blob_gc.files_removed,
                    "blob_bytes_freed": blob_gc.bytes_freed,
                    "blobs_retained": blob_gc.files_retained,
                    "blob_bytes_retained": blob_gc.bytes_retained,
                    "referenced_blob_count": referenced.len(),
                    "blobs_queued_for_removal": queued.len(),
                    "db_compacted": true,
                    "db_bytes_before": db_bytes_before,
                    "db_bytes_after": db_bytes_after,
                    "db_bytes_reclaimed": db_bytes_reclaimed,
                });
                let text = serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?;
                println!("{text}");
            } else {
                println!(
                    "Storage GC complete for {}: removed {} unreferenced blob(s) ({} bytes freed, {} retained); compacted SQLite DB ({} -> {} bytes, {} bytes reclaimed)",
                    layout.root.display(),
                    blob_gc.files_removed,
                    blob_gc.bytes_freed,
                    blob_gc.files_retained,
                    db_bytes_before,
                    db_bytes_after,
                    db_bytes_reclaimed
                );
            }
            Ok(())
        }
    }
}

fn execute_archive_cmd(action: ArchiveCommands) -> Result<(), String> {
    match action {
        ArchiveCommands::Export {
            workspace,
            out,
            json: as_json,
        } => {
            if !workspace.is_dir() {
                return Err(format!(
                    "workspace directory '{}' does not exist or is not a directory",
                    workspace.display()
                ));
            }
            let existed_before = ensure_not_symlink_output_path(&out)?;
            let export_target = match out.parent() {
                Some(parent) if parent.as_os_str().is_empty() => Path::new(".").join(&out),
                _ => out.clone(),
            };
            if let Some(parent) = export_target.parent()
                && !parent.as_os_str().is_empty()
            {
                fs::create_dir_all(parent).map_err(|e| {
                    format!(
                        "failed to create parent directory for archive '{}': {e}",
                        out.display()
                    )
                })?;
            }
            write_private_no_symlink(&export_target, &[])?;

            let summary = match export_workspace_archive(&workspace, &export_target, now_epoch_ms())
            {
                Ok(summary) => summary,
                Err(err) => {
                    if !existed_before {
                        let _ = fs::remove_file(&export_target);
                    }
                    return Err(err.to_string());
                }
            };

            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&export_target, fs::Permissions::from_mode(0o600)).map_err(
                    |e| {
                        format!(
                            "failed to set 0o600 permissions on archive '{}': {e}",
                            out.display()
                        )
                    },
                )?;
            }

            if as_json {
                let payload = serde_json::json!({
                    "exported": true,
                    "archive_path": out.display().to_string(),
                    "file_count": summary.file_count,
                    "total_bytes": summary.total_bytes,
                    "archive_blake3": summary.archive_blake3,
                });
                let text = serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())?;
                println!("{text}");
            } else {
                println!(
                    "Exported workspace archive to {} ({} file(s), {} bytes, blake3:{})",
                    out.display(),
                    summary.file_count,
                    summary.total_bytes,
                    summary.archive_blake3
                );
            }
            Ok(())
        }
        ArchiveCommands::Verify {
            archive,
            json: as_json,
        } => {
            ensure_archive_file_readable(&archive)?;
            let ephemeral = EphemeralTempDir::create("archive-verify")?;
            let summary =
                restore_workspace_archive(&archive, ephemeral.path()).map_err(|e| e.to_string())?;
            drop(ephemeral);

            if as_json {
                let payload = serde_json::json!({
                    "verified": true,
                    "archive_path": summary.archive_path,
                    "file_count": summary.file_count,
                    "total_bytes": summary.total_bytes,
                    "archive_blake3": summary.archive_blake3,
                });
                let text = serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())?;
                println!("{text}");
            } else {
                println!(
                    "Archive OK: {} ({} file(s), {} bytes, blake3:{})",
                    summary.archive_path,
                    summary.file_count,
                    summary.total_bytes,
                    summary.archive_blake3
                );
            }
            Ok(())
        }
        ArchiveCommands::Restore {
            archive,
            dest,
            json: as_json,
        } => {
            ensure_archive_file_readable(&archive)?;
            ensure_not_symlink_restore_dest(&dest)?;
            let summary = restore_workspace_archive(&archive, &dest).map_err(|e| e.to_string())?;

            if as_json {
                let payload = serde_json::json!({
                    "restored": true,
                    "archive_path": summary.archive_path,
                    "dest": dest.display().to_string(),
                    "file_count": summary.file_count,
                    "total_bytes": summary.total_bytes,
                    "archive_blake3": summary.archive_blake3,
                });
                let text = serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())?;
                println!("{text}");
            } else {
                println!(
                    "Restored archive {} to {} ({} file(s), {} bytes, blake3:{})",
                    summary.archive_path,
                    dest.display(),
                    summary.file_count,
                    summary.total_bytes,
                    summary.archive_blake3
                );
            }
            Ok(())
        }
    }
}

fn execute_re_diff_cmd(left: &Path, right: &Path, as_json: bool) -> Result<(), String> {
    let triage = |path: &Path| {
        let bytes = read_bounded_bytes_no_symlink(path, MAX_INGEST_FILE_BYTES)?;
        domain::static_re::triage_binary(&bytes)
            .map_err(|e| format!("cannot triage '{}': {e}", path.display()))
    };
    let report = domain::diff_binary_reports(&triage(left)?, &triage(right)?);
    if as_json {
        let text = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?;
        println!("{text}");
    } else {
        println!(
            "similarity {:.3}, size delta {} bytes, {} section change(s), +{}/-{} imports, +{}/-{} strings, {} mitigation change(s)",
            report.jaccard_similarity,
            report.size_delta,
            report.section_diffs.len(),
            report.added_imports.len(),
            report.removed_imports.len(),
            report.added_strings.len(),
            report.removed_strings.len(),
            report.mitigation_deltas.len(),
        );
    }
    Ok(())
}

fn execute_re_family_cmd(samples: &[PathBuf], rule_name: &str) -> Result<(), String> {
    if samples.len() < 2 {
        return Err("a family needs at least two --sample files".to_string());
    }
    let mut index = domain::CorpusPivotIndex::new();
    let mut hashes = Vec::new();
    for path in samples {
        let bytes = read_bounded_bytes_no_symlink(path, MAX_INGEST_FILE_BYTES)?;
        let report = domain::static_re::triage_binary(&bytes)
            .map_err(|e| format!("cannot triage '{}': {e}", path.display()))?;
        index.insert_report(&report)?;
        hashes.push(report.sha256);
    }
    let refs: Vec<&str> = hashes.iter().map(String::as_str).collect();
    let rule = index
        .generate_family_yara_x_rule(rule_name, &refs)
        .map_err(|e| format!("no family rule: {e}"))?;
    println!("{rule}");
    Ok(())
}

fn execute_patch_check_cmd(
    advisory: &Path,
    installed: Option<&str>,
    code: Option<&Path>,
) -> Result<(), String> {
    let advisory: domain::CvePatchAdvisory =
        serde_json::from_str(&read_bounded_utf8_file(advisory, MAX_INGEST_FILE_BYTES)?)
            .map_err(|e| format!("invalid advisory JSON: {e}"))?;
    let code = code
        .map(|p| read_bounded_utf8_file(p, MAX_INGEST_FILE_BYTES))
        .transpose()?;
    let assessment = domain::evaluate_cve_patch_status(&advisory, installed, code.as_deref());
    let text = serde_json::to_string_pretty(&assessment).map_err(|e| e.to_string())?;
    println!("{text}");
    Ok(())
}

fn execute_ingest_cmd(
    workspace: &Path,
    format: &str,
    input: &Path,
    principal: Option<&str>,
    as_json: bool,
) -> Result<(), String> {
    let kind = IngestKind::parse(format)?;
    let layout = WorkspaceLayout::from_root(workspace);
    let store = WorkspaceStore::open(&layout.db_file).map_err(|e| e.to_string())?;
    let report = match kind {
        IngestKind::Scan(scan) => {
            let raw = read_bounded_utf8_file(input, MAX_INGEST_FILE_BYTES)?;
            ingest_scan_output(scan, &raw, &store)?
        }
        IngestKind::Apk => {
            let bytes = read_bounded_bytes_no_symlink(input, MAX_INGEST_FILE_BYTES)?;
            let name = input
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("app.apk");
            ingest_apk_manifest(&bytes, name, &store)?
        }
        IngestKind::AwsIam => {
            let principal = principal
                .ok_or_else(|| "--format aws-iam needs --principal <asset id>".to_string())?;
            let raw = read_bounded_utf8_file(input, MAX_INGEST_FILE_BYTES)?;
            ingest_aws_iam_policy(principal, &raw, &store)?
        }
    };
    if as_json {
        let text = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?;
        println!("{text}");
    } else {
        println!(
            "Ingested {} scan from {}: {} asset(s), {} finding(s) ({} deduplicated), {} coverage entry(ies)",
            report.format,
            input.display(),
            report.assets_added,
            report.findings_added,
            report.findings_deduplicated,
            report.coverage_added
        );
    }
    Ok(())
}

struct IngestCaptureOptions<'a> {
    workspace: &'a Path,
    format: IngestCaptureFormat,
    input: &'a Path,
    target: Option<&'a str>,
    promote_findings: bool,
    as_json: bool,
}

fn execute_ingest_capture_cmd(opts: &IngestCaptureOptions<'_>) -> Result<(), String> {
    let target_clean = opts.target.map(str::trim).filter(|t| !t.is_empty());

    if let Some(proto_fmt) = opts.format.protocol_format() {
        let bytes = read_bounded_bytes_no_symlink(opts.input, MAX_CAPTURE_BYTES as u64)?;
        let report = dissect_capture(proto_fmt, &bytes).map_err(|e| {
            format!(
                "failed to dissect {} capture '{}': {e}",
                opts.format.as_str(),
                opts.input.display()
            )
        })?;

        let mut promoted_findings = 0usize;
        let mut deduplicated_findings = 0usize;
        let mut promoted_finding_ids = Vec::new();

        if opts.promote_findings {
            let layout = WorkspaceLayout::from_root(opts.workspace);
            let store = WorkspaceStore::open(&layout.db_file).map_err(|e| e.to_string())?;
            let format_slug = opts.format.as_str();
            let asset_id = match target_clean {
                Some(label) => format!("target:{label}"),
                None => format!("capture:{format_slug}"),
            };
            let created_at_ms = now_epoch_ms();
            for pf in &report.findings {
                let fp_input = format!(
                    "protocol|{format_slug}|{asset_id}|{}|{}|{}",
                    pf.id, pf.cwe, pf.title
                );
                let fingerprint = sha256_hex(fp_input.as_bytes());
                let fp_prefix: String = fingerprint.chars().take(16).collect();
                let finding_id = format!("proto-{format_slug}-{fp_prefix}");
                let finding = FindingRecord {
                    id: finding_id,
                    title: pf.title.clone(),
                    severity: pf.severity.clone(),
                    vuln_class: pf.cwe.clone(),
                    status: "candidate".to_string(),
                    asset_id: Some(asset_id.clone()),
                    traffic_id: None,
                    summary: format!("{} (capture offset: {})", pf.summary, pf.offset),
                    poc_script: None,
                    created_at_ms,
                };
                let (persisted_id, was_dedup) = store
                    .upsert_finding_dedup_with_fingerprint(&finding, &fingerprint)
                    .map_err(|e| e.to_string())?;
                if was_dedup {
                    deduplicated_findings += 1;
                } else {
                    promoted_findings += 1;
                }
                promoted_finding_ids.push(persisted_id);
            }
        }

        if opts.as_json {
            let payload = serde_json::json!({
                "kind": "protocol",
                "format": opts.format.as_str(),
                "input": opts.input.display().to_string(),
                "target": target_clean,
                "report": report,
                "promoted_findings": promoted_findings,
                "deduplicated_findings": deduplicated_findings,
                "promoted_finding_ids": promoted_finding_ids,
            });
            let text = serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())?;
            println!("{text}");
        } else {
            let trunc_note = if report.truncated {
                ", truncated=true"
            } else {
                ""
            };
            let promote_note = if opts.promote_findings {
                format!(
                    "; promoted {promoted_findings} finding(s) ({deduplicated_findings} deduplicated)"
                )
            } else {
                String::new()
            };
            println!(
                "Dissected {} capture from {}: {} packet(s), protocols=[{}], {} finding(s){trunc_note}{promote_note}",
                opts.format.as_str(),
                opts.input.display(),
                report.packet_count,
                report.protocols_seen.join(", "),
                report.findings.len()
            );
            for pf in &report.findings {
                println!(
                    "  - [{}] {} ({}) @ offset {}",
                    pf.severity.to_uppercase(),
                    pf.title,
                    pf.cwe,
                    pf.offset
                );
            }
        }
        return Ok(());
    }

    let bytes = read_bounded_bytes_no_symlink(opts.input, MAX_CRASH_TRACE_BYTES as u64)?;
    let text = String::from_utf8(bytes).map_err(|e| {
        format!(
            "crash trace '{}' is not valid UTF-8: {e}",
            opts.input.display()
        )
    })?;
    let report = parse_crash_trace(&text).map_err(|e| {
        format!(
            "failed to parse crash trace '{}': {e}",
            opts.input.display()
        )
    })?;

    let promoted_finding = if opts.promote_findings {
        let layout = WorkspaceLayout::from_root(opts.workspace);
        let store = WorkspaceStore::open(&layout.db_file).map_err(|e| e.to_string())?;
        let record = promote_crash_to_finding(&store, &report, target_clean.unwrap_or(""))
            .map_err(|e| e.to_string())?;
        Some(record)
    } else {
        None
    };

    if opts.as_json {
        let payload = serde_json::json!({
            "kind": "crash",
            "format": opts.format.as_str(),
            "input": opts.input.display().to_string(),
            "target": target_clean,
            "report": report,
            "promoted": promoted_finding.is_some(),
            "promoted_finding_id": promoted_finding.as_ref().map(|f| f.id.as_str()),
        });
        let rendered = serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())?;
        println!("{rendered}");
    } else {
        let fp_short: String = report.fingerprint.chars().take(12).collect();
        let promote_note = match promoted_finding {
            Some(ref rec) => format!("; promoted finding {}", rec.id),
            None => String::new(),
        };
        println!(
            "Triaged {} crash from {}: {} ({}, {}), fingerprint={}..., {} frame(s){promote_note}",
            report.sanitizer,
            opts.input.display(),
            report.bug_class,
            report.cwe,
            report.severity,
            fp_short,
            report.frames.len()
        );
    }
    Ok(())
}

fn render_workspace_export(
    layout: &WorkspaceLayout,
    manifest_name: &str,
    store: &WorkspaceStore,
    format: ExportFormat,
    no_redact: bool,
    known_secrets: Vec<String>,
) -> Result<(String, usize), String> {
    let redactor = CliExportRedactor::new(known_secrets);
    match format {
        ExportFormat::Har => {
            let blobs = BlobStore::open(&layout.blobs_dir).ok();
            let traffic = store.list_traffic(5000).map_err(|e| e.to_string())?;
            let (har, count) = if no_redact {
                (export_traffic_har(&traffic, blobs.as_ref()), 0)
            } else {
                export_traffic_har_redacted(&traffic, blobs.as_ref(), &redactor)
            };
            let rendered = serde_json::to_string_pretty(&har).map_err(|e| e.to_string())?;
            Ok((rendered, count))
        }
        ExportFormat::Md
        | ExportFormat::Sarif
        | ExportFormat::Html
        | ExportFormat::Json
        | ExportFormat::Csv => {
            let findings = store.list_findings().map_err(|e| e.to_string())?;
            let triages = store.list_finding_triages().map_err(|e| e.to_string())?;
            let evidence = store
                .list_finding_evidence(None)
                .map_err(|e| e.to_string())?;
            let retests = store
                .list_finding_retests(None)
                .map_err(|e| e.to_string())?;
            let cvss4 = store
                .list_finding_cvss4_vectors()
                .map_err(|e| e.to_string())?;
            let mut enriched =
                enrich_findings_with_retests(&findings, &triages, &evidence, &retests, &cvss4);
            if agent::RefutePolicy::load(store).map_err(|e| e.to_string())?
                == agent::RefutePolicy::Gate
            {
                enriched = domain::withhold_unreviewed(enriched);
            }

            let (items, pre_count) = if no_redact {
                (enriched, 0)
            } else {
                redact_enriched_findings(&enriched, &redactor)
            };

            let engagement = load_manifest(layout)
                .ok()
                .and_then(|m| m.engagement)
                .map(|e| e.report_summary(&policy::engagement::trusted_engagement_keys()));
            let raw_rendered = match format {
                ExportFormat::Md => {
                    let body = export_findings_markdown(&items);
                    engagement.as_ref().map_or_else(
                        || body.clone(),
                        |e| format!("{}{body}", engagement_markdown_section(e)),
                    )
                }
                ExportFormat::Sarif => {
                    let body = export_findings_sarif(&items);
                    engagement
                        .as_ref()
                        .map_or_else(|| body.clone(), |e| embed_engagement_sarif(&body, e))
                }
                ExportFormat::Html => {
                    let coverage = store.list_coverage_entries().map_err(|e| e.to_string())?;
                    let passive = store.list_passive_alerts(1000).map_err(|e| e.to_string())?;
                    let html =
                        export_executive_report_html(manifest_name, &items, &coverage, &passive);
                    engagement
                        .as_ref()
                        .map_or_else(|| html.clone(), |e| embed_engagement_html(&html, e))
                }
                ExportFormat::Json => {
                    let body = export_findings_json(&items);
                    engagement
                        .as_ref()
                        .map_or_else(|| body.clone(), |e| embed_engagement_json(&body, e))
                }
                ExportFormat::Csv => {
                    let body = export_findings_csv(&items);
                    engagement
                        .as_ref()
                        .map_or_else(|| body.clone(), |e| embed_engagement_csv(&body, e))
                }
                ExportFormat::Har => String::new(),
            };

            if no_redact {
                Ok((raw_rendered, 0))
            } else {
                let (final_rendered, post_count) = redactor.redact(&raw_rendered);
                Ok((final_rendered, pre_count + post_count))
            }
        }
    }
}

/// Render verified findings into strict GitHub-compatible SARIF 2.1.0 JSON for CI/CD code scanning.
#[must_use]
pub fn render_sarif(findings: &[FindingRecord]) -> Value {
    let enriched = domain::enrich_findings(findings, &[], &[], &[]);
    domain::export_findings_sarif_value(&enriched)
}

#[must_use]
pub fn render_markdown_report(workspace_name: &str, findings: &[FindingRecord]) -> String {
    let mut out = format!("# Penta Report — {workspace_name}\n\n");
    if findings.is_empty() {
        out.push_str("No verified findings recorded.\n");
        return out;
    }
    for f in findings {
        out.push_str(&format!(
            "## {} — {} [{} / {}]\n\n- **Class:** {}\n- **Asset:** {}\n\n{}\n",
            f.id,
            f.title,
            f.severity.to_uppercase(),
            f.status,
            f.vuln_class,
            f.asset_id.as_deref().unwrap_or("unassigned"),
            f.summary
        ));
        if let Some(poc) = &f.poc_script {
            out.push_str(&format!("\n```bash\n{poc}\n```\n\n"));
        }
    }
    out
}

/// The command future holds every command's locals, so it lives on the heap instead of in each
/// caller's frame.
async fn execute_with_exit(cli: Cli) -> Result<ExitCode, String> {
    Box::pin(run_command(cli)).await
}

async fn run_command(cli: Cli) -> Result<ExitCode, String> {
    let result: Result<(), String> = match cli.command {
        Commands::Version => {
            println!("penta {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        Commands::Init {
            dir,
            scopes,
            passive_only,
        } => {
            let name = dir
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("workspace");
            let layout = domain::workspace::init_workspace_with_passive_lock(
                &dir,
                name,
                &scopes,
                passive_only,
            )
            .map_err(|e| e.to_string())?;
            let _store = WorkspaceStore::open(&layout.db_file).map_err(|e| e.to_string())?;
            println!("Initialized Penta workspace at {}", layout.root.display());
            println!("  config: {}", layout.config_file.display());
            println!("  db:     {}", layout.db_file.display());
            println!("  notes:  {}", layout.notes_file.display());
            if passive_only {
                println!("  safety: passive_only_lock=true (NIST SP 800-82)");
            }
            Ok(())
        }
        Commands::Lab { action } => match action {
            LabCommands::List => {
                println!("Built-in loopback practice labs (zero Docker required):");
                for lab in STARTER_LABS {
                    println!(
                        "  {:<14} [{}] {} ({})",
                        lab.id, lab.difficulty, lab.title, lab.vuln_class
                    );
                }
                Ok(())
            }
            LabCommands::Catalog(a) => lab_cmd::catalog(&a),
            LabCommands::Verify(a) => lab_cmd::verify(a).await,
            LabCommands::Import(a) => lab_cmd::import_index(&a),
            LabCommands::Start { port } => {
                let running = start_practice_lab(port).await.map_err(|e| e.to_string())?;
                println!(
                    "Penta Practice Lab listening on {} (127.0.0.1 loopback only)",
                    running.base_url()
                );
                println!("Press Ctrl+C to stop.");
                let _ = tokio::signal::ctrl_c().await;
                running.shutdown();
                Ok(())
            }
        },
        Commands::Proxy { workspace, listen } => {
            let listen_addr = validate_loopback_listen_addr(&listen)?;
            let layout = WorkspaceLayout::from_root(&workspace);
            let manifest = load_manifest(&layout).map_err(|e| e.to_string())?;
            let store = WorkspaceStore::open(&layout.db_file).map_err(|e| e.to_string())?;
            let blobs = BlobStore::open(&layout.blobs_dir).map_err(|e| e.to_string())?;
            let bus = EventBus::new();
            let policy = scope_policy_from_manifest(&manifest);
            let running = start_proxy(
                ProxyConfig {
                    listen_addr: listen_addr.to_string(),
                    ..ProxyConfig::default()
                },
                policy,
                store,
                blobs,
                bus,
                &manifest.name,
            )
            .await
            .map_err(|e| e.to_string())?;
            println!("Penta MITM Proxy listening on http://{}", running.addr);
            println!("Press Ctrl+C to stop.");
            let _ = tokio::signal::ctrl_c().await;
            running.shutdown();
            Ok(())
        }
        Commands::Plugin { action } => match action {
            PluginCommands::List { registry } => {
                let reg = PluginRegistry::load(&registry).map_err(|e| e.to_string())?;
                println!("Available zero-bloat plugins ({}):", reg.plugins.len());
                for p in &reg.plugins {
                    println!(
                        "  {:<10} [Tier {} · {:?}] {} — {}",
                        p.id, p.tier, p.risk, p.version, p.summary
                    );
                }
                Ok(())
            }
            PluginCommands::Search {
                capability,
                registry,
            } => {
                let reg = PluginRegistry::load(&registry).map_err(|e| e.to_string())?;
                let hits = reg.suggest_by_capability(&capability);
                if hits.is_empty() {
                    println!("No plugins matched capability '{capability}'.");
                } else {
                    for p in hits {
                        println!(
                            "  {:<10} [Tier {} · {:?}] {}",
                            p.id, p.tier, p.risk, p.summary
                        );
                    }
                }
                Ok(())
            }
            PluginCommands::Types { out } => {
                let defs = plugins::luau_runtime::generate_luau_type_defs();
                if let Some(path) = out {
                    std::fs::write(&path, defs.as_bytes()).map_err(|e| e.to_string())?;
                    println!("Wrote Luau type definitions to {}", path.display());
                } else {
                    print!("{defs}");
                }
                Ok(())
            }
        },
        Commands::Mcp { action } => match action {
            McpCommands::Serve {
                workspace,
                proxy_url,
                source,
                allow_active,
            } => serve_mcp_stdio(&workspace, proxy_url, source.as_deref(), allow_active).await,
        },
        Commands::Export {
            workspace,
            format,
            out,
            no_redact,
            fail_on,
            severity,
            fixable_only,
        } => {
            let filter = GateFilter {
                severities: severity,
                fixable_only,
            };
            if let Some(threshold) = fail_on {
                filter.check_against(threshold)?;
            }
            validate_workspace_and_sqlite(&workspace).map_err(|e| e.to_string())?;
            let layout = WorkspaceLayout::from_root(&workspace);
            let manifest = load_manifest(&layout).map_err(|e| e.to_string())?;
            let store = WorkspaceStore::open(&layout.db_file).map_err(|e| e.to_string())?;
            let (rendered, redacted_count) = render_workspace_export(
                &layout,
                &manifest.name,
                &store,
                format,
                no_redact,
                Vec::new(),
            )?;
            if let Some(out_path) = out {
                write_private_no_symlink(&out_path, rendered.as_bytes())?;
                if redacted_count > 0 {
                    println!(
                        "Exported report to {} ({redacted_count} secret/PII item(s) auto-redacted)",
                        out_path.display()
                    );
                } else {
                    println!("Exported report to {}", out_path.display());
                }
            } else {
                println!("{rendered}");
            }
            if let Some(threshold) = fail_on {
                let findings = gate_findings_from_store(&store).map_err(|e| e.to_string())?;
                let gate =
                    evaluate_severity_gate(&findings, threshold, false, GateLane::Any, &filter);
                if gate.breached {
                    return Ok(ExitCode::from(2));
                }
            }
            Ok(())
        }
        Commands::Retest {
            workspace,
            finding,
            verdict,
            status_code,
            notes,
            replay,
            target,
            lab,
            json: as_json,
        } => {
            if let Some(poc_id) = replay {
                return poc_cmd::retest_replay(&workspace, &poc_id, &finding, target, lab)
                    .await
                    .map(|()| ExitCode::SUCCESS);
            }
            let layout = WorkspaceLayout::from_root(&workspace);
            let store = WorkspaceStore::open(&layout.db_file).map_err(|e| e.to_string())?;
            let bus = EventBus::new();
            let outcome = store
                .record_finding_retest_with_events(
                    &FindingRetestInput {
                        finding_id: &finding,
                        timestamp_ms: now_epoch_ms(),
                        verdict: &verdict,
                        status_code,
                        summary: notes.as_deref().unwrap_or(""),
                        evidence_blob_hash: None,
                        poe_level: None,
                    },
                    Some(&bus),
                )
                .map_err(|e| e.to_string())?;
            if as_json {
                let text = serde_json::to_string_pretty(&outcome).map_err(|e| e.to_string())?;
                println!("{text}");
            } else {
                println!(
                    "Recorded retest #{} for {} [verdict={}] status: {} -> {}",
                    outcome.retest_id,
                    outcome.finding_id,
                    outcome.verdict,
                    outcome.previous_status,
                    outcome.new_status
                );
            }
            Ok(())
        }
        Commands::Search {
            workspace,
            query,
            limit,
        } => {
            let layout = WorkspaceLayout::from_root(&workspace);
            let store = WorkspaceStore::open(&layout.db_file).map_err(|e| e.to_string())?;
            let hits = store
                .search_traffic_fts(&query, limit)
                .map_err(|e| e.to_string())?;
            println!("Found {} FTS5 traffic match(es):", hits.len());
            for hit in hits {
                println!(
                    "  #{} {} {}{} -> {}  |  {}",
                    hit.record.id,
                    hit.record.method,
                    hit.record.host,
                    hit.record.path,
                    hit.record.status_code,
                    hit.matched_excerpt
                );
            }
            Ok(())
        }
        Commands::Replay {
            workspace,
            method,
            url,
            headers,
            body,
        } => {
            let hdr_map = parse_cli_headers(&headers)?;
            let layout = WorkspaceLayout::from_root(&workspace);
            let manifest = load_manifest(&layout).map_err(|e| e.to_string())?;
            let store = WorkspaceStore::open(&layout.db_file).map_err(|e| e.to_string())?;
            let blobs = BlobStore::open(&layout.blobs_dir).map_err(|e| e.to_string())?;
            let bus = EventBus::new();
            let policy = scope_policy_from_manifest(&manifest);
            let req = ReplayRequest {
                method,
                url,
                headers: hdr_map,
                body: body.unwrap_or_default().into_bytes(),
            };
            let resp = replay_request(&req, &policy, &store, Some(&blobs), Some(&bus))
                .await
                .map_err(|e| e.to_string())?;
            println!(
                "HTTP {} ({}ms · recorded traffic #{})\n{}",
                resp.status_code, resp.duration_ms, resp.traffic_id, resp.body_utf8
            );
            Ok(())
        }
        Commands::ImportHar { workspace, file } => {
            let layout = WorkspaceLayout::from_root(&workspace);
            let store = WorkspaceStore::open(&layout.db_file).map_err(|e| e.to_string())?;
            let blobs = BlobStore::open(&layout.blobs_dir).map_err(|e| e.to_string())?;
            let raw = read_bounded_utf8_file(&file, MAX_HAR_FILE_BYTES)?;
            let imported =
                import_traffic_har(&raw, &store, Some(&blobs)).map_err(|e| e.to_string())?;
            println!(
                "Imported {imported} HAR 1.2 exchange(s) into {}",
                layout.root.display()
            );
            Ok(())
        }
        Commands::VerifyIntegrity { workspace } => {
            let layout = WorkspaceLayout::from_root(&workspace);
            let store = WorkspaceStore::open(&layout.db_file).map_err(|e| e.to_string())?;
            let blobs = BlobStore::open(&layout.blobs_dir).map_err(|e| e.to_string())?;
            let report = store
                .verify_workspace_integrity(&blobs)
                .map_err(|e| e.to_string())?;
            if report.missing_or_corrupt.is_empty() {
                println!(
                    "Workspace integrity OK ({} BLAKE3 blob reference(s) verified).",
                    report.checked_blobs
                );
                Ok(())
            } else {
                Err(format!(
                    "integrity failure: {} corrupt/missing blob(s): {:?}",
                    report.missing_or_corrupt.len(),
                    report.missing_or_corrupt
                ))
            }
        }
        Commands::Agent {
            workspace,
            objective,
            provider,
            base_url,
            model,
            api_key_env,
            session_id,
            reviewer,
            swarm,
            reasoning_model,
            budget_tokens,
            repo,
            replay_session,
            offline_intel,
            intel_proxy,
            diff_base,
            diff_head,
            sarif_out,
            fail_on,
            no_model,
        } => {
            let layout = WorkspaceLayout::from_root(&workspace);
            let manifest = load_manifest(&layout).map_err(|e| e.to_string())?;
            let started_ms = unix_ms_now();
            let diff_review = match (&diff_base, &repo) {
                (Some(base), Some(repo_dir)) => {
                    Some(diff_cmd::DiffReview::load(repo_dir, base, &diff_head)?)
                }
                _ => None,
            };
            if let Some(review) = diff_review.as_ref().filter(|_| no_model) {
                let code = review.finish(&layout, started_ms, sarif_out.as_deref(), fail_on)?;
                return Ok(code.unwrap_or(ExitCode::SUCCESS));
            }
            let objective = diff_review
                .as_ref()
                .map_or(objective.clone(), |r| r.scoped_objective(&objective));
            let store = WorkspaceStore::open(&layout.db_file).map_err(|e| e.to_string())?;
            let blobs = BlobStore::open(&layout.blobs_dir).map_err(|e| e.to_string())?;
            let bus = EventBus::new();
            let vault = CredentialVault::generate_ephemeral();
            let policy = scope_policy_from_manifest(&manifest);
            let sid = session_id.unwrap_or_else(|| "agent-cli-session".to_string());
            let mut cfg = AutonomousConfig::new(sid);

            let summary = if let Some(replay_id) = replay_session {
                cfg.record_turns = false;
                let replay =
                    ReplayLlmBackend::from_store(&store, &replay_id).map_err(|e| e.to_string())?;
                run_autonomous_loop(
                    &replay,
                    &cfg,
                    &objective,
                    &policy,
                    &store,
                    Some(&blobs),
                    &bus,
                    &vault,
                    None,
                    manifest.engagement.as_ref(),
                )
                .await
                .map_err(|e| e.to_string())?
            } else {
                let model_opts = review_cmd::ModelOptions {
                    provider,
                    base_url,
                    model,
                    api_key_env,
                };
                let refute = reviewer.refute(&model_opts, &store, unix_ms_now())?;
                if swarm {
                    let engagement = manifest.engagement.clone().ok_or_else(|| {
                        "agent runs need an active engagement; create one with `engagement create`"
                            .to_string()
                    })?;
                    let tools: std::sync::Arc<dyn plugins::ToolHost> = std::sync::Arc::new(
                        workflow::tools::workspace_tools(&layout.root)
                            .map_err(|e| e.to_string())?,
                    );
                    let (answer, nodes) = review_cmd::run_swarm(review_cmd::SwarmRun {
                        root_id: cfg.session_id.clone(),
                        objective: &objective,
                        model: &model_opts,
                        reasoning_model,
                        budget_tokens,
                        repo,
                        repo_scope: diff_review.as_ref().map(diff_cmd::DiffReview::repo_scope),
                        refute,
                        engagement,
                        policy,
                        store,
                        blobs,
                        tools,
                    })
                    .await?;
                    review_cmd::print_agent_tree(&nodes);
                    println!("{answer}");
                    if let Some(review) = &diff_review {
                        let code =
                            review.finish(&layout, started_ms, sarif_out.as_deref(), fail_on)?;
                        return Ok(code.unwrap_or(ExitCode::SUCCESS));
                    }
                    return Ok(ExitCode::SUCCESS);
                }
                let backend = review_cmd::http_backend(
                    &model_opts.provider,
                    &model_opts.base_url,
                    &model_opts.model,
                    model_opts.api_key_env.as_deref(),
                );
                let ctx = AutonomousContext {
                    policy: &policy,
                    store: &store,
                    blobs: Some(&blobs),
                    bus: &bus,
                    vault: &vault,
                    vault_broker: None,
                    proxy_url: None,
                };
                let tools =
                    workflow::tools::workspace_tools(&layout.root).map_err(|e| e.to_string())?;
                let mut options = AutonomousRunOptions {
                    engagement: manifest.engagement.clone().map(std::sync::Arc::new),
                    workspace_dir: Some(layout.root.clone()),
                    refute,
                    repo_root: repo,
                    ..AutonomousRunOptions::default()
                }
                .with_tools(std::sync::Arc::new(tools));
                if let Some(review) = &diff_review {
                    options = options.with_repo_scope(review.repo_scope());
                }
                if !offline_intel {
                    options = options
                        .with_intel(std::sync::Arc::new(intel_client(intel_proxy.as_deref())?));
                }
                run_autonomous_loop_with_options(&backend, &cfg, &objective, &ctx, &options)
                    .await
                    .map_err(|e| e.to_string())?
            };
            println!(
                "Agent finished in {} turn(s), {} tool call(s), {} verified finding(s).",
                summary.turns_executed,
                summary.tool_calls_executed,
                summary.verified_findings.len()
            );
            println!("{}", summary.final_answer);
            if let Some(review) = &diff_review {
                let code = review.finish(&layout, started_ms, sarif_out.as_deref(), fail_on)?;
                return Ok(code.unwrap_or(ExitCode::SUCCESS));
            }
            Ok(())
        }
        Commands::Review {
            workspace,
            finding,
            model,
            reviewer,
        } => {
            let layout = WorkspaceLayout::from_root(&workspace);
            let manifest = load_manifest(&layout).map_err(|e| e.to_string())?;
            let policy = scope_policy_from_manifest(&manifest);
            review_cmd::run_review(
                &workspace,
                &finding,
                &model,
                &reviewer,
                manifest.engagement.clone(),
                &policy,
                unix_ms_now(),
            )
            .await
        }
        Commands::Agents { workspace, root } => {
            review_cmd::list_agents(&workspace, root.as_deref())
        }
        Commands::Engagement { action } => run_engagement_command(action),
        Commands::Poc { action } => poc_cmd::run(action).await,
        Commands::Protect { action } => match action {
            ProtectCommands::Scan {
                path,
                json: as_json,
                fail_on_hit,
            } => {
                let scanner = SecretScanner::new();
                let hits = scanner
                    .scan_path(&path, None, None)
                    .map_err(|e| e.to_string())?;
                if as_json {
                    let text = serde_json::to_string_pretty(&hits).map_err(|e| e.to_string())?;
                    println!("{text}");
                } else if hits.is_empty() {
                    println!("No secrets or PII detected in {}", path.display());
                } else {
                    println!("Detected {} secret/PII hit(s):", hits.len());
                    for h in &hits {
                        println!(
                            "  [{}] {} ({}:{}) — {} (blake3:{}..)",
                            h.severity.to_uppercase(),
                            h.detector_id,
                            h.location,
                            h.line,
                            h.masked_preview,
                            &h.fingerprint_blake3[..12.min(h.fingerprint_blake3.len())]
                        );
                    }
                }
                if fail_on_hit && !hits.is_empty() {
                    return Err(format!(
                        "secret/PII protection gate failed: {} hit(s) detected",
                        hits.len()
                    ));
                }
                Ok(())
            }
            ProtectCommands::Redact { file, out } => {
                let raw = read_bounded_utf8_file(&file, MAX_REDACT_FILE_BYTES)?;
                let (redacted, count) = SecretScanner::new().redact_text_for_export(&raw);
                if let Some(out_path) = out {
                    write_private_no_symlink(&out_path, redacted.as_bytes())?;
                    println!(
                        "Wrote redacted file to {} ({count} secret/PII item(s) scrubbed)",
                        out_path.display()
                    );
                } else {
                    println!("{redacted}");
                }
                Ok(())
            }
            ProtectCommands::Honeytoken {
                label,
                kind,
                placement,
                oast_url,
            } => {
                let mut reg = HoneytokenRegistry::new();
                let ht_kind = match kind {
                    CliHoneytokenKind::Generic => HoneytokenKind::GenericCanary,
                    CliHoneytokenKind::Bearer => HoneytokenKind::BearerToken,
                    CliHoneytokenKind::Aws => HoneytokenKind::AwsStyleKey,
                    CliHoneytokenKind::Oast => HoneytokenKind::OastCallbackUrl,
                };
                let rec = reg.mint(label, ht_kind, placement, oast_url.as_deref());
                let text = serde_json::to_string_pretty(&rec).map_err(|e| e.to_string())?;
                println!("{text}");
                Ok(())
            }
            ProtectCommands::Topology { path } => {
                let hits = SecretScanner::new()
                    .scan_path(&path, None, None)
                    .map_err(|e| e.to_string())?;
                let mut graph = AssetGraph::new();
                let report = map_secret_blast_radius(&hits, &mut graph);
                let text = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?;
                println!("{text}");
                Ok(())
            }
            ProtectCommands::PkiIssue {
                cn,
                template,
                ttl_hours,
            } => {
                let mut ca = PrivatePkiCa::initialize("Penta Local Private CA")
                    .map_err(|e| e.to_string())?;
                let tpl = match template.to_ascii_lowercase().as_str() {
                    "server" => CertTemplate::ServerTls,
                    "runner" => CertTemplate::RemoteRunner,
                    _ => CertTemplate::ClientMtls,
                };
                let issued = ca
                    .issue_cert(&cn, vec![cn.clone()], tpl, ttl_hours)
                    .map_err(|e| e.to_string())?;
                let text =
                    serde_json::to_string_pretty(&issued.record).map_err(|e| e.to_string())?;
                println!("{text}");
                Ok(())
            }
            ProtectCommands::Vault {
                keyfile_passphrase_env,
                action,
            } => execute_vault_cmd(keyfile_passphrase_env.as_deref(), action),
        },
        Commands::Workflow { action } => match action {
            WorkflowCommands::List => {
                let workflows = builtin_workflows();
                println!(
                    "Penta Canonical Workflows ({} across 6 Domain Suites):",
                    workflows.len()
                );
                for wf in workflows {
                    let lock_tag = if wf.safety.passive_only_lock {
                        " · PASSIVE-LOCK"
                    } else {
                        ""
                    };
                    println!(
                        "  {:<22} [{} · {:?}{lock_tag}] {}",
                        wf.id,
                        wf.suite.as_str(),
                        wf.mode,
                        wf.name
                    );
                }
                Ok(())
            }
            WorkflowCommands::Inspect { id } => {
                let wf = find_builtin_workflow(&id)
                    .ok_or_else(|| format!("unknown built-in workflow '{id}'"))?;
                let json_out = serde_json::to_string_pretty(&wf).map_err(|e| e.to_string())?;
                println!("{json_out}");
                Ok(())
            }
            WorkflowCommands::Run {
                workspace,
                workflow,
                target,
                repo,
                approved_nodes,
                resume,
            } => {
                let spec = if let Some(builtin) = find_builtin_workflow(&workflow) {
                    builtin
                } else {
                    let raw = read_bounded_utf8_file(Path::new(&workflow), MAX_WORKFLOW_FILE_BYTES)
                        .map_err(|e| {
                            format!(
                                "workflow '{workflow}' not found in built-ins or could not be read from disk: {e}"
                            )
                        })?;
                    WorkflowSpec::from_yaml(&raw).map_err(|e| e.to_string())?
                };
                let layout = WorkspaceLayout::from_root(&workspace);
                let manifest = load_manifest(&layout).map_err(|e| e.to_string())?;
                let store = WorkspaceStore::open(&layout.db_file).map_err(|e| e.to_string())?;
                let blobs = BlobStore::open(&layout.blobs_dir).ok();
                let bus = EventBus::new();
                let vault = CredentialVault::generate_ephemeral();
                let policy = scope_policy_from_manifest(&manifest);
                let prior_state = if let Some(ref run_id) = resume {
                    let prior = load_workflow_checkpoint(&store, run_id)
                        .map_err(|e| format!("failed to load workflow checkpoint '{run_id}': {e}"))?
                        .ok_or_else(|| {
                            format!("workflow run checkpoint '{run_id}' not found in workspace")
                        })?;
                    if prior.workflow_id != spec.id {
                        return Err(format!(
                            "workflow checkpoint '{run_id}' belongs to workflow '{}', not '{}'",
                            prior.workflow_id, spec.id
                        ));
                    }
                    Some(prior)
                } else {
                    None
                };
                let ctx = WorkflowRunContext {
                    target_url: target,
                    source_repo_dir: repo,
                    workspace_dir: Some(workspace),
                    proxy_url: None,
                    baseline_snapshot: None,
                    current_snapshot: None,
                    approved_nodes: approved_nodes.into_iter().collect(),
                    engagement: manifest.engagement.clone(),
                };
                let state = run_workflow(
                    &spec,
                    &ctx,
                    &policy,
                    &store,
                    blobs.as_ref(),
                    &bus,
                    &vault,
                    None,
                    prior_state,
                )
                .await
                .map_err(|e| e.to_string())?;
                println!(
                    "Workflow '{}' (run_id={}) finished with status {:?} (routes={}, secrets={}, verified_findings={}, cleanup={})",
                    state.workflow_id,
                    state.run_id,
                    state.status,
                    state.discovered_routes,
                    state.secret_hits_count,
                    state.verified_findings_count,
                    state.cleanup_executed
                );
                Ok(())
            }
            WorkflowCommands::Bench => {
                let report = run_regression_benchmark()
                    .await
                    .map_err(|e| e.to_string())?;
                let text = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?;
                println!("{text}");
                if !report.all_passed {
                    return Err(format!(
                        "penta-bench failed: {}/{} checks passed",
                        report.passed_checks, report.total_checks
                    ));
                }
                Ok(())
            }
            WorkflowCommands::Cbom { path } => {
                let report = analyze_cbom_path(&path).map_err(|e| e.to_string())?;
                let text = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?;
                println!("{text}");
                Ok(())
            }
            WorkflowCommands::Race {
                workspace,
                method,
                url,
                count,
                headers,
                body,
            } => {
                let layout = WorkspaceLayout::from_root(&workspace);
                let manifest = load_manifest(&layout).map_err(|e| e.to_string())?;
                let store = WorkspaceStore::open(&layout.db_file).map_err(|e| e.to_string())?;
                let blobs = BlobStore::open(&layout.blobs_dir).ok();
                let bus = EventBus::new();
                let policy = scope_policy_from_manifest(&manifest);
                let hdr_map = parse_cli_headers(&headers)?;
                let req = ReplayRequest {
                    method,
                    url,
                    headers: hdr_map,
                    body: body.unwrap_or_default().into_bytes(),
                };
                let report =
                    run_race_burst(&req, count, &policy, &store, blobs.as_ref(), Some(&bus))
                        .await
                        .map_err(|e| e.to_string())?;
                let text = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?;
                println!("{text}");
                Ok(())
            }
            WorkflowCommands::CbomTls {
                workspace,
                host,
                port,
            } => {
                let layout = WorkspaceLayout::from_root(&workspace);
                let manifest = load_manifest(&layout).map_err(|e| e.to_string())?;
                let policy = scope_policy_from_manifest(&manifest);
                let inspection = probe_tls_endpoint_cbom(&host, port, &policy)
                    .await
                    .map_err(|e| e.to_string())?;
                let text = serde_json::to_string_pretty(&inspection).map_err(|e| e.to_string())?;
                println!("{text}");
                Ok(())
            }
        },
        Commands::Suite { action } => match action {
            SuiteCommands::List { registry } => {
                let reg = PluginRegistry::load(&registry).map_err(|e| e.to_string())?;
                println!(
                    "Penta Domain Suites (registry v{}, {} suites, {} JIT plugins, {} Layer-0 data packs):",
                    reg.registry_version,
                    reg.suites.len(),
                    reg.plugins.len(),
                    reg.data_packs.len()
                );
                for s in &reg.suites {
                    let plugins: Vec<&str> = reg
                        .plugins_in_suite(&s.id)
                        .into_iter()
                        .map(|p| p.id.as_str())
                        .collect();
                    println!(
                        "  {:<22} [{}] workflows={} plugins={:?}",
                        s.id,
                        s.name,
                        s.workflow_ids.len(),
                        plugins
                    );
                }
                Ok(())
            }
        },
        Commands::Storage { action } => execute_storage_cmd(action),
        Commands::Archive { action } => execute_archive_cmd(action),
        Commands::Ingest {
            workspace,
            format,
            input,
            principal,
            json: as_json,
        } => execute_ingest_cmd(&workspace, &format, &input, principal.as_deref(), as_json),
        Commands::ReDiff { left, right, json } => execute_re_diff_cmd(&left, &right, json),
        Commands::ReFamily { samples, rule_name } => execute_re_family_cmd(&samples, &rule_name),
        Commands::PatchCheck {
            advisory,
            installed,
            code,
        } => execute_patch_check_cmd(&advisory, installed.as_deref(), code.as_deref()),
        Commands::IngestCapture {
            workspace,
            format,
            input,
            target,
            promote_findings,
            json: as_json,
        } => execute_ingest_capture_cmd(&IngestCaptureOptions {
            workspace: &workspace,
            format,
            input: &input,
            target: target.as_deref(),
            promote_findings,
            as_json,
        }),
        Commands::Intel { proxy, action } => {
            let client = intel_client(proxy.as_deref())?;
            let rendered = match action {
                IntelCommands::Sync(a) => {
                    intel_cmd::run_sync(&a, &client).await?;
                    return Ok(ExitCode::SUCCESS);
                }
                IntelCommands::Vulns(a) => {
                    intel_cmd::run_vulns(&a)?;
                    return Ok(ExitCode::SUCCESS);
                }
                IntelCommands::Cve {
                    id,
                    offline: true,
                    at,
                } => {
                    println!("{}", intel_cmd::offline_cve(&id, &at)?);
                    return Ok(ExitCode::SUCCESS);
                }
                IntelCommands::Cve { id, .. } => {
                    let intel = cve_intel(&id, &client).await.map_err(|e| e.to_string())?;
                    serde_json::to_string_pretty(&intel)
                }
                IntelCommands::Exploits { query, limit } => {
                    let hits = exploit_search(&query, limit, &client)
                        .await
                        .map_err(|e| e.to_string())?;
                    serde_json::to_string_pretty(&hits)
                }
            };
            println!("{}", rendered.map_err(|e| e.to_string())?);
            Ok(())
        }
        Commands::Doctor {
            workspace,
            plugins_dir,
            json: as_json,
        } => {
            let report = run_doctor_diagnostics(&DoctorOptions {
                workspace_dir: workspace,
                plugins_dir,
                path_env: std::env::var_os("PATH"),
            });
            if as_json {
                let text =
                    serde_json::to_string_pretty(&report.to_json()).map_err(|e| e.to_string())?;
                println!("{text}");
            } else {
                print!("{}", report.render_table());
            }
            let code = u8::try_from(report.exit_code()).unwrap_or(1);
            return Ok(ExitCode::from(code));
        }
        Commands::Bench { action } => match action {
            BenchCommands::Run => {
                let report = run_regression_benchmark()
                    .await
                    .map_err(|e| e.to_string())?;
                let text = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?;
                println!("{text}");
                if !report.all_passed {
                    return Err(format!(
                        "penta-bench failed {} of {} checks",
                        report.failed_checks, report.total_checks
                    ));
                }
                Ok(())
            }
            BenchCommands::Injection(args) => injection_bench_cmd::injection(args).await,
            BenchCommands::Pentestbench(args) => bench_cmd::pentestbench(args).await,
            BenchCommands::RunSuite(args) => bench_cmd::run_suite(args).await,
            BenchCommands::Runs { workspace } => bench_cmd::runs(&workspace),
            BenchCommands::CompareRuns { workspace, a, b } => bench_cmd::compare(&workspace, a, b),
            BenchCommands::Compare {
                baseline,
                candidate,
                bootstrap_seed,
                bootstrap_resamples,
                confidence_level,
                json: as_json,
            } => {
                return execute_bench_compare_cmd(&BenchCompareOptions {
                    baseline_path: &baseline,
                    candidate_path: &candidate,
                    bootstrap_cfg: PairedBootstrapConfig {
                        resamples: bootstrap_resamples,
                        confidence_level,
                        seed: bootstrap_seed,
                    },
                    as_json,
                });
            }
        },
        Commands::Gate {
            workspace,
            fail_on,
            severity,
            fixable_only,
            include_resolved,
            lane,
            eval_report,
            eval_report_pos,
            max_asr,
            min_pass_rate,
            min_samples,
            max_inconclusive_rate,
            baseline_report,
            bootstrap_seed,
            bootstrap_resamples,
            confidence_level,
            json: as_json,
        } => {
            if eval_report.is_some() && eval_report_pos.is_some() {
                return Err(
                    "cannot specify both --eval-report and a positional report path".to_string(),
                );
            }
            let eval_report_path = eval_report.or(eval_report_pos);
            let has_eval_flags = eval_report_path.is_some()
                || max_asr.is_some()
                || min_pass_rate.is_some()
                || min_samples.is_some()
                || max_inconclusive_rate.is_some()
                || baseline_report.is_some();
            let has_severity_flags = workspace.is_some()
                || fail_on.is_some()
                || include_resolved
                || lane.is_some()
                || !severity.is_empty()
                || fixable_only;

            if has_eval_flags && has_severity_flags {
                return Err(
                    "cannot combine workspace severity gate flags (--workspace/--fail-on/--include-resolved/--lane/--severity/--fixable-only) with eval gate flags (--eval-report/--max-asr/--min-pass-rate/--min-samples/--max-inconclusive-rate/--baseline-report)"
                        .to_string(),
                );
            }

            if has_eval_flags {
                let Some(report_path) = eval_report_path else {
                    return Err(
                        "eval gate requires --eval-report <PATH> (or a positional <EVAL_REPORT> path)"
                            .to_string(),
                    );
                };
                return execute_eval_gate_cmd(&EvalGateOptions {
                    eval_report_path: &report_path,
                    max_asr,
                    min_pass_rate,
                    min_samples,
                    max_inconclusive_rate,
                    baseline_report_path: baseline_report.as_deref(),
                    bootstrap_cfg: PairedBootstrapConfig {
                        resamples: bootstrap_resamples,
                        confidence_level,
                        seed: bootstrap_seed,
                    },
                    as_json,
                });
            }

            let Some(workspace) = workspace else {
                return Err(
                    "specify either workspace severity gating (--workspace <DIR> --fail-on <SEVERITY>) or eval report gating (--eval-report <PATH> --max-asr <RATE> / --min-pass-rate <RATE>)"
                        .to_string(),
                );
            };
            let Some(fail_on) = fail_on else {
                return Err("--fail-on <SEVERITY> is required with --workspace".to_string());
            };

            let filter = GateFilter {
                severities: severity,
                fixable_only,
            };
            filter.check_against(fail_on)?;
            let findings = load_findings_for_gate(&workspace).map_err(|e| e.to_string())?;
            let report = evaluate_severity_gate(
                &findings,
                fail_on,
                include_resolved,
                lane.unwrap_or_default(),
                &filter,
            );
            if as_json {
                let text =
                    serde_json::to_string_pretty(&report.to_json()).map_err(|e| e.to_string())?;
                println!("{text}");
            } else {
                println!("{}", report.render_summary());
            }
            let code = u8::try_from(report.exit_code).unwrap_or(2);
            return Ok(ExitCode::from(code));
        }
        Commands::Describe { json } => describe_cmd::run_describe(json),
        Commands::ReQuery {
            binary,
            kind,
            offset,
            limit,
            min_len,
            json,
        } => describe_cmd::run_re_query(&binary, &kind, offset, limit, min_len, json),
        Commands::Sbom { action } => match action {
            SbomCommands::Export {
                workspace,
                format,
                out,
            } => supply_cmd::sbom_export(&workspace, format, out.as_deref()),
        },
        Commands::Vex { action } => match action {
            VexCommands::Export {
                workspace,
                author,
                out,
            } => supply_cmd::vex_export(&workspace, &author, out.as_deref()),
        },
        Commands::Sca { action } => match action {
            ScaCommands::Scan {
                workspace,
                path,
                osv_db,
            } => supply_cmd::sca_scan(&workspace, &path, osv_db.as_deref()),
        },
        Commands::ExportOpenapi {
            workspace,
            out,
            limit,
            json,
        } => openapi_cmd::run_export_openapi(&workspace, out.as_deref(), limit, json)
            .map_err(|e| e.to_string()),
        Commands::SearchFiles {
            workspace,
            query,
            regex,
            case_sensitive,
            include,
            replace,
            apply,
        } => {
            let mut opts = domain::project_search::ProjectSearchOptions {
                query,
                is_regex: regex,
                case_sensitive,
                include_globs: include,
                ..domain::project_search::ProjectSearchOptions::default()
            };
            if let Some(rep) = replace {
                let report =
                    domain::project_search::replace_in_project(&workspace, &opts, &rep, !apply)
                        .map_err(|e| e.to_string())?;
                println!(
                    "{}: {} replacement(s) across {} file(s)",
                    if report.dry_run { "Dry run" } else { "Applied" },
                    report.replacements,
                    report.files_modified
                );
                for p in report.paths {
                    println!("  {p}");
                }
            } else {
                opts.max_matches = 200;
                let found = domain::project_search::search_project(&workspace, &opts)
                    .map_err(|e| e.to_string())?;
                for m in &found.matches {
                    println!("{}:{}:{}: {}", m.path, m.line, m.column, m.line_text);
                }
                println!(
                    "Found {} match(es) across {} file(s){}",
                    found.matches.len(),
                    found.files_scanned,
                    if found.truncated { " (truncated)" } else { "" }
                );
            }
            Ok(())
        }
        Commands::Ctl { action } => match action {
            CtlCommands::Blocks => {
                let reg = host::BlockRegistry::with_builtins();
                for desc in reg.list() {
                    println!(
                        "  {:<16} [{:?}{}] {}",
                        desc.id,
                        desc.category,
                        if desc.multi_instance { ", multi" } else { "" },
                        desc.title
                    );
                }
                Ok(())
            }
            CtlCommands::Lenses => {
                for lens in plugins::lenses::BUILTIN_LENSES {
                    println!(
                        "  {:<10} ({}) — {}",
                        lens.id,
                        lens.commands.join(", "),
                        lens.description
                    );
                }
                Ok(())
            }
        },
        Commands::Jobs { action } => jobs_cmd::jobs(action).await,
        Commands::Watch { action } => jobs_cmd::watch(action).await,
        Commands::Approvals { action } => jobs_cmd::approvals(action).await,
        Commands::Docs { query } => {
            let topics: &[(&str, &str)] = &[
                (
                    "policy",
                    "All network, filesystem, SSH, and shell paths flow through `penta-policy` (fail-closed scope + passive-only lock).",
                ),
                (
                    "plugins",
                    "Run `penta plugin list|search|types` for declarative Tier 0-3 tools and sandboxed Luau workers with `plugins.lock` capability pinning.",
                ),
                (
                    "lenses",
                    "Run `penta ctl lenses` to view built-in Security Command Lenses (nmap, httpx, nuclei, ffuf, dig, curl, openssl, git, jq, ss/lsof).",
                ),
                (
                    "re",
                    "Disassembler Workbench (Spec 03) in `crates/re` supports pure-Rust static analysis and authenticated NDJSON v2 Ghidra/IDA/Binja workers.",
                ),
                (
                    "remote",
                    "Remote SSH hosts in `crates/remote` enforce `penta-policy` scope checks, TOFU pinned host keys, and hardened non-interactive flags.",
                ),
                (
                    "daemon",
                    "Run `daemon <workspace>` with `PENTA_DAEMON_TOKEN` to host persistent `host` sessions across window restarts.",
                ),
                (
                    "jobs",
                    "Run `penta jobs submit --workspace <dir> \"<objective>\" --budget-usd 5` to queue an agent job in the daemon; it keeps running with the desktop closed and pauses at its limits. Follow it with `penta jobs attach <id>`; a call that needs your approval waits in `penta approvals list` while the job goes on.",
                ),
                (
                    "search-files",
                    "Run `penta search-files --workspace <dir> --query <q>` for workspace-confined search & dry-run/apply replace.",
                ),
            ];
            let needle = query.as_deref().unwrap_or("").to_ascii_lowercase();
            let mut matched = 0usize;
            for &(topic, body) in topics {
                if needle.is_empty()
                    || topic.contains(&needle)
                    || body.to_ascii_lowercase().contains(&needle)
                {
                    println!("  {topic:<14} {body}");
                    matched += 1;
                }
            }
            if matched == 0 {
                println!("No built-in docs matched '{needle}'.");
            }
            Ok(())
        }
    };
    result.map(|()| ExitCode::SUCCESS)
}

#[cfg(test)]
async fn execute(cli: Cli) -> Result<(), String> {
    let code = execute_with_exit(cli).await?;
    if code == ExitCode::SUCCESS {
        Ok(())
    } else {
        Err(format!("command exited with non-zero status ({code:?})"))
    }
}

#[derive(Debug, PartialEq, Eq)]
enum BoundedLine {
    Eof,
    Line(Vec<u8>),
    Oversized,
}

fn read_bounded_line<R: BufRead>(reader: &mut R, max_bytes: usize) -> io::Result<BoundedLine> {
    let mut buf = Vec::new();
    let mut oversized = false;
    let mut read_any = false;

    loop {
        let available = match reader.fill_buf() {
            Ok(chunk) => chunk,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        };
        if available.is_empty() {
            if !read_any {
                return Ok(BoundedLine::Eof);
            }
            if oversized {
                return Ok(BoundedLine::Oversized);
            }
            return Ok(BoundedLine::Line(buf));
        }

        read_any = true;
        if let Some(newline_pos) = available.iter().position(|&b| b == b'\n') {
            let line_chunk = &available[..newline_pos];
            let to_consume = newline_pos + 1;
            if !oversized {
                if buf.len().saturating_add(line_chunk.len()) > max_bytes {
                    oversized = true;
                    buf.clear();
                    buf.shrink_to_fit();
                } else {
                    buf.extend_from_slice(line_chunk);
                }
            }
            reader.consume(to_consume);
            if oversized {
                return Ok(BoundedLine::Oversized);
            }
            return Ok(BoundedLine::Line(buf));
        }

        let chunk_len = available.len();
        if !oversized {
            if buf.len().saturating_add(chunk_len) > max_bytes {
                oversized = true;
                buf.clear();
                buf.shrink_to_fit();
            } else {
                buf.extend_from_slice(available);
            }
        }
        reader.consume(chunk_len);
    }
}

fn json_rpc_error_response(id: Value, code: i64, message: impl Into<String>) -> JsonRpcResponse {
    JsonRpcResponse {
        jsonrpc: "2.0".to_string(),
        id,
        result: None,
        error: Some(serde_json::json!({
            "code": code,
            "message": message.into(),
        })),
    }
}

async fn serve_mcp_stream<R: BufRead, W: Write>(
    mut reader: R,
    mut writer: W,
    ctx: &McpWriteContext<'_>,
    mut re: Option<&mut ReSession>,
) -> Result<(), String> {
    loop {
        let resp = match read_bounded_line(&mut reader, MCP_MAX_LINE_BYTES)
            .map_err(|e| e.to_string())?
        {
            BoundedLine::Eof => break,
            BoundedLine::Oversized => json_rpc_error_response(
                Value::Null,
                -32600,
                format!("Invalid Request: frame exceeds {MCP_MAX_LINE_BYTES} byte limit"),
            ),
            BoundedLine::Line(raw_bytes) => match std::str::from_utf8(&raw_bytes) {
                Err(err) => {
                    json_rpc_error_response(Value::Null, -32700, format!("Parse error: {err}"))
                }
                Ok(line) => {
                    if line.trim().is_empty() {
                        continue;
                    }
                    match serde_json::from_str::<JsonRpcRequest>(line) {
                        Ok(req) => {
                            handle_mcp_server_request_with_ctx(&req, re.as_deref_mut(), ctx).await
                        }
                        Err(err) => json_rpc_error_response(
                            Value::Null,
                            -32700,
                            format!("Parse error: {err}"),
                        ),
                    }
                }
            },
        };
        let serialized = serde_json::to_string(&resp).map_err(|e| e.to_string())?;
        writeln!(writer, "{serialized}").map_err(|e| e.to_string())?;
        writer.flush().map_err(|e| e.to_string())?;
    }
    Ok(())
}

async fn serve_mcp_stdio(
    workspace: &Path,
    proxy_url: Option<String>,
    source: Option<&Path>,
    allow_active: bool,
) -> Result<(), String> {
    let layout = WorkspaceLayout::from_root(workspace);
    let store = WorkspaceStore::open(&layout.db_file).map_err(|e| e.to_string())?;
    let blobs = match fs::symlink_metadata(&layout.blobs_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "refusing to open symlinked blobs directory '{}'",
                    layout.blobs_dir.display()
                ));
            }
            if !meta.is_dir() {
                return Err(format!(
                    "expected blobs directory at '{}', found non-directory",
                    layout.blobs_dir.display()
                ));
            }
            Some(BlobStore::open(&layout.blobs_dir).map_err(|e| e.to_string())?)
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => None,
        Err(err) => return Err(format!("failed to inspect blobs directory: {err}")),
    };
    let repo = source
        .map(ConfinedRepo::open)
        .transpose()
        .map_err(|e| format!("cannot open source folder: {e}"))?;
    let verifier = proof_verifier::ProofGateVerifier;
    let tools = workflow::tools::workspace_tools(&layout.root).map_err(|e| e.to_string())?;
    // The scope is read again on every call, so a change made in the desktop app applies at once.
    let scope_layout = layout.clone();
    let engagement_layout = layout.clone();
    let proxy_url = proxy_url.or_else(|| std::env::var("PENTA_PROXY_URL").ok());
    // The CLI's own `penta proxy` refuses every out-of-scope request on its one listener, so
    // it serves as the route of the tools that start a browser or a shell. A proxy that passes
    // out-of-scope browsing through (the desktop's) must not be named here.
    let job_egress: Option<std::sync::Arc<dyn plugins::JobEgress>> = proxy_url.clone().map(|url| {
        std::sync::Arc::new(plugins::ScopeEnforcingListener::new(url))
            as std::sync::Arc<dyn plugins::JobEgress>
    });
    let ctx = McpWriteContext {
        scope: Box::new(move || {
            load_manifest(&scope_layout)
                .map(|m| scope_policy_from_manifest(&m))
                .map_err(|e| e.to_string())
        }),
        store: &store,
        blobs: blobs.as_ref(),
        repo,
        workspace: layout.root.clone(),
        proxy_url,
        proxy_ca_spki: std::env::var("PENTA_PROXY_CA_SPKI").ok(),
        job_egress,
        verifier: Some(&verifier),
        engagement: Box::new(move || {
            load_manifest(&engagement_layout)
                .map(|m| m.engagement)
                .map_err(|e| e.to_string())
        }),
        docker: None,
        tools: Some(&tools),
        allow_active,
        pacer: policy::EgressPacer::from_profile(policy::NoiseProfile::from_str_lossy(
            &store
                .get_kv("noise_profile")
                .ok()
                .flatten()
                .unwrap_or_else(|| "balanced".to_string()),
        )),
    };
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut re = ReSession::new(workspace);
    serve_mcp_stream(stdin.lock(), stdout.lock(), &ctx, Some(&mut re)).await
}

fn main() -> ExitCode {
    // A sandboxed tool's route to the proxy: relay a loopback port to the job's socket, then run
    // the tool. Nothing else runs in this mode.
    if let Some(code) = policy::egress_relay::run_helper_if_invoked() {
        return ExitCode::from(u8::try_from(code).unwrap_or(1));
    }
    // Windows defaults the main thread to a 1 MiB stack, which overflows in debug builds
    // when parsing the full CLI tree and polling the top-level async dispatch future.
    const CLI_STACK_BYTES: usize = 8 * 1024 * 1024;
    let handle = std::thread::Builder::new()
        .name("penta-main".to_string())
        .stack_size(CLI_STACK_BYTES)
        .spawn(|| {
            let rt = match tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .thread_stack_size(CLI_STACK_BYTES)
                .build()
            {
                Ok(rt) => rt,
                Err(err) => {
                    eprintln!("error: failed to initialize async runtime: {err}");
                    return ExitCode::FAILURE;
                }
            };
            rt.block_on(Box::pin(async {
                let cli = Cli::parse();
                match execute_with_exit(cli).await {
                    Ok(code) => code,
                    Err(msg) => {
                        eprintln!("error: {msg}");
                        ExitCode::FAILURE
                    }
                }
            }))
        });
    match handle {
        Ok(join) => match join.join() {
            Ok(code) => code,
            Err(_) => {
                eprintln!("error: penta runtime thread panicked");
                ExitCode::FAILURE
            }
        },
        Err(err) => {
            eprintln!("error: failed to spawn runtime thread: {err}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use domain::init_workspace;

    #[test]
    fn sarif_export_produces_valid_2_1_0_structure() {
        let findings = vec![FindingRecord {
            id: "F-001".to_string(),
            title: "IDOR".to_string(),
            severity: "high".to_string(),
            vuln_class: "CWE-639".to_string(),
            status: "verified".to_string(),
            asset_id: Some("endpoint:/api/invoices/102".to_string()),
            traffic_id: Some(1),
            summary: "Cross-user invoice access".to_string(),
            poc_script: Some("curl http://127.0.0.1:3000/api/invoices/102".to_string()),
            created_at_ms: 1,
        }];
        let sarif = render_sarif(&findings);
        assert_eq!(sarif["version"], "2.1.0");
        assert_eq!(
            sarif["runs"][0]["tool"]["driver"]["rules"][0]["id"],
            "CWE-639"
        );
        assert_eq!(sarif["runs"][0]["results"][0]["ruleId"], "CWE-639");
        assert_eq!(sarif["runs"][0]["results"][0]["ruleIndex"], 0);
        assert_eq!(sarif["runs"][0]["results"][0]["level"], "error");
        assert!(
            sarif["runs"][0]["results"][0]["partialFingerprints"]["primaryLocationLineHash"]
                .as_str()
                .is_some()
        );
    }

    #[tokio::test]
    async fn gate_lane_exploited_counts_only_proven_findings_and_default_keeps_every_finding()
    -> Result<(), Box<dyn std::error::Error>> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("penta-cli-gate-lane-{nanos}"));
        let layout = init_workspace(&dir, "gate-lane", &["127.0.0.1:3000".to_string()])?;
        let store = WorkspaceStore::open(&layout.db_file)?;
        let finding = |id: &str, severity: &str| FindingRecord {
            id: id.to_string(),
            title: format!("Finding {id}"),
            severity: severity.to_string(),
            vuln_class: "CWE-639".to_string(),
            status: "candidate".to_string(),
            asset_id: None,
            traffic_id: None,
            summary: String::new(),
            poc_script: None,
            created_at_ms: 1,
        };
        store.upsert_finding(&finding("F-cand", "critical"))?;
        store.upsert_finding(&finding("F-proven", "low"))?;
        store.set_findings_lane(&["F-proven".to_string()], domain::FindingLane::Exploited)?;
        drop(store);
        let ws = dir.to_string_lossy().into_owned();
        let gate = |extra: &[&str]| -> Result<Cli, clap::Error> {
            let mut args = vec!["penta", "gate", "--workspace", &ws];
            args.extend_from_slice(extra);
            Cli::try_parse_from(args)
        };

        // Default lane: the critical candidate breaches, as before lanes existed.
        let code = execute_with_exit(gate(&["--fail-on", "high"])?).await?;
        assert_eq!(code, ExitCode::from(2));
        let code = execute_with_exit(gate(&["--fail-on", "high", "--lane", "any"])?).await?;
        assert_eq!(code, ExitCode::from(2));
        // Exploited lane: only the low proven finding counts.
        let code = execute_with_exit(gate(&["--fail-on", "high", "--lane", "exploited"])?).await?;
        assert_eq!(code, ExitCode::SUCCESS);
        let code = execute_with_exit(gate(&["--fail-on", "low", "--lane", "exploited"])?).await?;
        assert_eq!(code, ExitCode::from(2));
        assert!(Cli::try_parse_from(["penta", "gate", "--lane", "proven"]).is_err());
        let mixed = gate(&["--lane", "exploited", "--max-asr", "0.1"])?;
        assert!(
            execute_with_exit(mixed).await.is_err(),
            "--lane is a workspace gate flag"
        );

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[tokio::test]
    async fn cli_retest_and_multi_format_redacted_export_work_end_to_end()
    -> Result<(), Box<dyn std::error::Error>> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("penta-cli-e2e-{nanos}"));
        let layout = init_workspace(&dir, "cli-e2e", &["127.0.0.1:3000".to_string()])?;
        let store = WorkspaceStore::open(&layout.db_file)?;
        let blobs = BlobStore::open(&layout.blobs_dir)?;

        let vault_secret = "vlt_cli_secret/abc+def=123";
        let aws_key = format!("AKIA{}", "Z9Q2M8K7P4W1X6R3");
        let pan = format!("4111{}", "111111111111");
        let ssn = format!("{}-{}-{}", "123", "45", "6789");
        let iban = format!("DE89{}", "370400440532013000");

        // Seed two duplicate findings (different vuln_class aliases + URL normalization) with secrets/PII
        store.upsert_finding(&FindingRecord {
            id: "F-DUP-1".to_string(),
            title: "SQLi in Orders".to_string(),
            severity: "medium".to_string(),
            vuln_class: "sqli".to_string(),
            status: "candidate".to_string(),
            asset_id: Some("http://shop.lab.local:80/api/orders/10?b=2&a=1".to_string()),
            traffic_id: None,
            summary: format!("Leaked {vault_secret} and {aws_key}"),
            poc_script: None,
            created_at_ms: 1000,
        })?;
        store.upsert_finding(&FindingRecord {
            id: "F-DUP-2".to_string(),
            title: "SQLi in Orders (Verified)".to_string(),
            severity: "critical".to_string(),
            vuln_class: "CWE-89".to_string(),
            status: "verified".to_string(),
            asset_id: Some("https://shop.lab.local:443/api//orders/999/?a=9&b=0".to_string()),
            traffic_id: None,
            summary: format!("Confirmed with PAN {pan}, SSN {ssn}, IBAN {iban}"),
            poc_script: None,
            created_at_ms: 1001,
        })?;

        let dir_str = dir.to_string_lossy().into_owned();
        // 1. CLI `penta retest` transitions status verified -> fixed -> verified and rejects invalid verdicts
        let cli_fixed = Cli::try_parse_from([
            "penta",
            "retest",
            "--workspace",
            &dir_str,
            "--finding",
            "F-DUP-2",
            "--verdict",
            "fixed",
            "--status-code",
            "400",
            "--notes",
            "Parameterized query verified",
            "--json",
        ])?;
        execute(cli_fixed).await.map_err(io::Error::other)?;
        assert_eq!(
            store.get_finding("F-DUP-2")?.map(|f| f.status),
            Some("fixed".to_string())
        );

        let cli_bad = Cli::try_parse_from([
            "penta",
            "retest",
            "--workspace",
            &dir_str,
            "--finding",
            "F-DUP-2",
            "--verdict",
            "unknown-verdict",
        ])?;
        assert!(execute(cli_bad).await.is_err());

        // 2. Seed binary HAR response body containing secrets
        let mut bin_resp = vec![0x89, 0x50, 0x4E, 0x47, 0xFF, 0x00];
        bin_resp.extend_from_slice(format!("secret={vault_secret} aws={aws_key}").as_bytes());
        let resp_hash = blobs.put(&bin_resp, &domain::blobs::pin())?;
        store.record_traffic(&domain::TrafficRecord {
            id: 0,
            timestamp_ms: 1_700_000_000_000,
            method: "GET".to_string(),
            host: "shop.lab.local:443".to_string(),
            path: "/api/orders/999".to_string(),
            status_code: 200,
            request_blob_hash: None,
            response_blob_hash: Some(resp_hash),
            request_headers_json: "{}".to_string(),
            response_headers_json: r#"{"content-type":"application/octet-stream"}"#.to_string(),
            ..domain::TrafficRecord::default()
        })?;

        // 3. Export ALL 6 formats through the redaction gate and assert zero leakage + deduplication
        for fmt in [
            ExportFormat::Md,
            ExportFormat::Sarif,
            ExportFormat::Html,
            ExportFormat::Json,
            ExportFormat::Csv,
            ExportFormat::Har,
        ] {
            let (out, count) = render_workspace_export(
                &layout,
                "cli-e2e",
                &store,
                fmt,
                false,
                vec![vault_secret.to_string()],
            )
            .map_err(io::Error::other)?;
            assert!(count > 0, "expected redactions for {fmt:?}");
            for secret in [
                vault_secret,
                aws_key.as_str(),
                pan.as_str(),
                ssn.as_str(),
                iban.as_str(),
            ] {
                assert!(!out.contains(secret), "secret '{secret}' leaked in {fmt:?}");
            }
            if matches!(fmt, ExportFormat::Md | ExportFormat::Html) {
                assert!(
                    out.contains("parameterized prepared statements"),
                    "Living Remediation missing in {fmt:?}"
                );
                assert!(
                    out.contains("Parameterized query verified"),
                    "Retest history missing in {fmt:?}"
                );
            }
            if matches!(fmt, ExportFormat::Json) {
                let val: Value = serde_json::from_str(&out)?;
                assert_eq!(val["count"], 1, "JSON export must deduplicate");
            }
            if matches!(fmt, ExportFormat::Csv) {
                assert_eq!(out.lines().count(), 2, "CSV export must deduplicate");
            }
        }

        // 4. Verify `penta workflow race` parses repeatable `--header` flags
        let parsed_race = Cli::try_parse_from([
            "penta",
            "workflow",
            "race",
            "--workspace",
            &dir_str,
            "--url",
            "http://127.0.0.1:3000/api/redeem",
            "--header",
            "Authorization: Bearer tok",
            "--header",
            "X-Test: 1",
        ])?;
        match parsed_race.command {
            Commands::Workflow {
                action: WorkflowCommands::Race { headers, .. },
            } => {
                let map = parse_cli_headers(&headers).map_err(io::Error::other)?;
                assert_eq!(map.get("Authorization"), Some("Bearer tok"));
                assert_eq!(map.get("X-Test"), Some("1"));
            }
            other => panic!("unexpected parsed command: {other:?}"),
        }
        assert!(parse_cli_headers(&["MalformedHeader".to_string()]).is_err());

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn parse_cli_headers_enforces_rfc9110_tokens_and_rejects_crlf_nul()
    -> Result<(), Box<dyn std::error::Error>> {
        let valid = parse_cli_headers(&[
            "Authorization: Bearer tok:123".to_string(),
            "X-Token_!#$%&'*+-.^_`|~9: \t val \t ".to_string(),
            "X-Empty:".to_string(),
        ])
        .map_err(io::Error::other)?;
        assert_eq!(valid.get("Authorization"), Some("Bearer tok:123"));
        assert_eq!(valid.get("X-Token_!#$%&'*+-.^_`|~9"), Some("val"));
        assert_eq!(valid.get("X-Empty"), Some(""));

        let invalid_cases = [
            "MissingColon",
            ": empty-name",
            "   : whitespace-name",
            "Bad Name: space-in-name",
            "X-Space : trailing-space-in-name",
            "X-Bad@Name: delimiter",
            "X-Bad(Name): paren",
            "X-Test: val\r\nInjected: 1",
            "X-Test: val\n",
            "X-Test: val\r",
            "X-Test\r: val",
            "X-Test\n: val",
            "X-Test: val\0null",
            "X-Test\0: val",
        ];
        for raw in invalid_cases {
            assert!(
                parse_cli_headers(&[raw.to_string()]).is_err(),
                "expected parse_cli_headers to reject {raw:?}"
            );
        }
        Ok(())
    }

    #[test]
    fn validate_loopback_listen_addr_enforces_loopback_only()
    -> Result<(), Box<dyn std::error::Error>> {
        let v4 = validate_loopback_listen_addr("127.0.0.1:8788").map_err(io::Error::other)?;
        assert!(v4.ip().is_loopback());
        let v6 = validate_loopback_listen_addr("[::1]:8788").map_err(io::Error::other)?;
        assert!(v6.ip().is_loopback());

        for bad in [
            "0.0.0.0:8788",
            "[::]:8788",
            "192.0.2.10:8788",
            "localhost:8788",
            "not-a-socket",
        ] {
            assert!(
                validate_loopback_listen_addr(bad).is_err(),
                "expected validate_loopback_listen_addr to reject {bad:?}"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn serve_mcp_stream_handles_parse_error_oversized_frame_and_recovers()
    -> Result<(), Box<dyn std::error::Error>> {
        let store = WorkspaceStore::open_in_memory()?;
        let mut input = Vec::new();
        input.extend_from_slice(b"{not-valid-json\n");
        input.extend_from_slice(b"   \n");
        input.extend_from_slice(&vec![b'a'; MCP_MAX_LINE_BYTES + 256]);
        input.push(b'\n');
        input.extend_from_slice(br#"{"jsonrpc":"2.0","id":42,"method":"tools/list","params":{}}"#);
        input.push(b'\n');
        // Oversized line at EOF without trailing newline
        input.extend_from_slice(&vec![b'b'; MCP_MAX_LINE_BYTES + 1]);

        let reader = io::BufReader::new(io::Cursor::new(input));
        let mut output = Vec::new();
        let ctx = McpWriteContext {
            scope: Box::new(|| Ok(ScopePolicy::default())),
            store: &store,
            blobs: None,
            repo: None,
            workspace: PathBuf::new(),
            proxy_url: None,
            proxy_ca_spki: None,
            job_egress: None,
            verifier: None,
            engagement: Box::new(|| Ok(None)),
            docker: None,
            tools: None,
            allow_active: false,
            pacer: policy::EgressPacer::from_profile(policy::NoiseProfile::Balanced),
        };
        serve_mcp_stream(reader, &mut output, &ctx, None)
            .await
            .map_err(io::Error::other)?;

        let out_str = String::from_utf8(output)?;
        let lines: Vec<&str> = out_str.lines().collect();
        assert_eq!(
            lines.len(),
            4,
            "expected 4 JSON-RPC responses, got: {lines:?}"
        );

        let r0: Value = serde_json::from_str(lines[0])?;
        assert_eq!(r0["jsonrpc"], "2.0");
        assert!(r0["id"].is_null());
        assert_eq!(r0["error"]["code"], -32700);

        let r1: Value = serde_json::from_str(lines[1])?;
        assert_eq!(r1["jsonrpc"], "2.0");
        assert!(r1["id"].is_null());
        assert_eq!(r1["error"]["code"], -32600);

        let r2: Value = serde_json::from_str(lines[2])?;
        assert_eq!(r2["jsonrpc"], "2.0");
        assert_eq!(r2["id"], 42);
        assert!(r2["error"].is_null());
        let tools_json = serde_json::to_string(&r2["result"])?;
        assert!(tools_json.contains("list_assets"));

        let r3: Value = serde_json::from_str(lines[3])?;
        assert_eq!(r3["jsonrpc"], "2.0");
        assert!(r3["id"].is_null());
        assert_eq!(r3["error"]["code"], -32600);
        Ok(())
    }

    #[test]
    fn write_private_no_symlink_and_read_bounded_utf8_file_enforce_boundaries()
    -> Result<(), Box<dyn std::error::Error>> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "penta-cli-fs-bounds-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir)?;

        let regular = dir.join("private-report.md");
        write_private_no_symlink(&regular, b"confidential-report").map_err(io::Error::other)?;
        assert_eq!(
            read_bounded_utf8_file(&regular, 64).map_err(io::Error::other)?,
            "confidential-report"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&regular)?.permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);

            // Overwriting an existing looser-permission file must tighten it to 0o600
            fs::set_permissions(&regular, fs::Permissions::from_mode(0o644))?;
            write_private_no_symlink(&regular, b"updated-secret").map_err(io::Error::other)?;
            let tightened = fs::metadata(&regular)?.permissions().mode() & 0o777;
            assert_eq!(tightened, 0o600);

            // Existing symlink pointing to victim file must be refused
            let victim = dir.join("victim.txt");
            fs::write(&victim, b"do-not-overwrite")?;
            let link = dir.join("out-link.md");
            std::os::unix::fs::symlink(&victim, &link)?;
            let err = write_private_no_symlink(&link, b"overwrite-attempt");
            assert!(err.is_err(), "expected symlink write to fail");
            assert_eq!(fs::read_to_string(&victim)?, "do-not-overwrite");

            // Dangling symlink must also be refused
            let dangling = dir.join("dangling-link.md");
            std::os::unix::fs::symlink(dir.join("nonexistent-target.txt"), &dangling)?;
            assert!(
                write_private_no_symlink(&dangling, b"overwrite-attempt").is_err(),
                "expected dangling symlink write to fail"
            );
        }

        // Bounded UTF-8 file read enforces exact limit and rejects oversized/invalid UTF-8
        let exact = dir.join("exact-64.txt");
        let payload = "A".repeat(64);
        fs::write(&exact, &payload)?;
        assert_eq!(
            read_bounded_utf8_file(&exact, 64).map_err(io::Error::other)?,
            payload
        );
        assert!(read_bounded_utf8_file(&exact, 63).is_err());

        let invalid_utf8 = dir.join("invalid-utf8.bin");
        fs::write(&invalid_utf8, [0xff_u8, 0xfe, 0xfd])?;
        assert!(read_bounded_utf8_file(&invalid_utf8, 64).is_err());

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}

//! Native cross-OS `penta-cli` entry point.

// First: its printing macros are in scope for what follows.
#[macro_use]
mod out;

mod ai_test_cmd;
mod backup_cmd;
pub mod bench_cmd;
pub mod describe_cmd;
pub mod doctor;
mod js_cmd;
mod local_cmd;
pub mod openapi_cmd;
pub mod proof_verifier;
mod re_cmd;
mod recording_notes;
mod restore_notes;
mod review_cmd;
mod scope_cmd;
mod script_cmd;
mod search_cmd;
mod traffic_cmd;
mod tries_cmd;

use std::collections::BTreeSet;
use std::fs;
use std::io::{self, BufRead, IsTerminal, Read, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use std::time::{SystemTime, UNIX_EPOCH};

use agent::{
    AutonomousConfig, AutonomousContext, AutonomousRunOptions, HttpLlmBackend, LlmProviderKind,
    ModelProfile, ReplayLlmBackend, ScanFormat, StopReason, ingest_scan_output,
    run_autonomous_loop_with_options,
};
use clap::{Args, Parser, Subcommand, ValueEnum};
use doctor::{
    DoctorOptions, GateLane, SeverityThreshold, evaluate_severity_gate, gate_findings_from_store,
    load_findings_for_gate, run_doctor_diagnostics, validate_workspace_and_sqlite,
};
use domain::crash_triage::{MAX_CRASH_TRACE_BYTES, parse_crash_trace, promote_crash_to_finding};
use domain::protocols::{CaptureFormat, MAX_CAPTURE_BYTES, dissect_capture};
use domain::{
    AssetGraph, BlobStore, ConfinedRepo, EventBus, ExportRedactionGate, ExportRedactor,
    FindingRecord, FindingRetestInput, HeaderList, ImportLimits, LinkedReport, ReportFormat,
    Screenshots, TrafficRecord, VerdictBy, VerdictSource, WorkspaceLayout, WorkspaceManifest,
    WorkspaceStore, export_executive_report_html_linked, export_findings_csv, export_findings_json,
    export_findings_markdown_linked, export_findings_sarif, export_traffic_har,
    export_traffic_har_redacted, export_workspace_archive, export_workspace_attestation,
    export_workspace_pdf, import_burp_items, import_traffic_har, is_xml_file, load_manifest,
    open_import_file, redact_enriched_findings, restore_workspace_archive, save_traffic_har,
    sha256_hex, verify_workspace_archive, write_traffic_har,
};
use lab::{STARTER_LABS, start_practice_lab};
use plugins::{
    ArtifactDownloadPolicy, JsonRpcRequest, JsonRpcResponse, McpTraffic, McpWriteContext,
    PluginManifest, PluginRegistry, ProvenanceCheck, ReSession, RegistrySignature, TrustRoots,
    Unsigned, handle_mcp_server_request_with_ctx, installer,
};
use policy::{
    AgentGrants, Entry, MAX_BURP_SCOPE_BYTES, SAVED_SCOPE_KEY, SIGNED_SCOPE_KEY, SavedScope,
    ScopePolicy, ScopeRuleKind, SignedScope, SigningKeyPair, StatefulLeaseRegistry, WorkspaceHold,
    WorkspaceRoot, parse_burp_scope,
};
use protect::keychain::EncryptedFileKeySealer;
use protect::screenshot::{ScreenshotSanitizer, write_markdown_report};
use protect::{
    AccessBundle, AgentVaultBroker, CertTemplate, HoneytokenKind, HoneytokenRegistry, PathScan,
    PrivatePkiCa, ProtectionAuditEntry, SecretScanner, SecretVault, SkippedPath,
    map_secret_blast_radius, verify_audit_entries,
};
use proxy::{
    ForeignHost, LoginBudget, ProxyConfig, ProxyStartOptions, RaceConfig, ReplayOptions,
    ReplayRequest, Upstream, replay_with_options, run_race_burst_with_config,
    start_proxy_with_options,
};
use serde_json::Value;
use workflow::{
    DEFAULT_BOOTSTRAP_RESAMPLES, DEFAULT_BOOTSTRAP_SEED, DEFAULT_CONFIDENCE_LEVEL,
    EVAL_REPORT_SCHEMA_VERSION, EvalRunReport, MAX_EVAL_JSON_BYTES, MAX_EVAL_SAMPLES,
    NodeExecutionStatus, PairedBootstrapConfig, PreRegisteredThresholds, PreRegisteredVerdict,
    WorkflowNodeKind, WorkflowRunContext, WorkflowRunStatus, WorkflowSpec, analyze_cbom_path,
    builtin_workflows, compare_eval_runs, evaluate_preregistered_verdict, find_builtin_workflow,
    import_inspect_eval_log_json, load_workflow_checkpoint, probe_tls_endpoint_cbom,
    run_regression_benchmark, run_workflow,
};
use zeroize::Zeroizing;

const MCP_MAX_LINE_BYTES: usize = 1024 * 1024;
const MAX_AUDIT_FILE_BYTES: u64 = 8 * 1024 * 1024;
const MAX_WORKFLOW_FILE_BYTES: u64 = 8 * 1024 * 1024;
const MAX_REDACT_FILE_BYTES: u64 = 32 * 1024 * 1024;
const MAX_INGEST_FILE_BYTES: u64 = 32 * 1024 * 1024;

#[derive(Debug, Parser)]
#[command(
    name = "penta-cli",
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
        /// Keep this workspace's data local from the start (see `penta-cli local-only`).
        #[arg(long = "local-only", default_value_t = false)]
        local_only: bool,
    },
    /// Keep a workspace's data from going to a model that is not on this machine or a host you
    /// named.
    LocalOnly {
        #[arg(long)]
        workspace: PathBuf,
        #[command(subcommand)]
        action: Option<local_cmd::LocalOnlyAction>,
    },
    /// Scopes somebody signed, good between two dates: make a key, sign, check, import.
    Scope {
        #[command(subcommand)]
        action: scope_cmd::ScopeCommands,
    },
    /// List every send of a workspace's data to a model that was attempted, and what was refused.
    ModelLog {
        #[arg(long)]
        workspace: PathBuf,
        /// The newest rows to list: 200 when not given, every row with `--json`.
        #[arg(long)]
        limit: Option<usize>,
        /// Only the refused sends.
        #[arg(long)]
        refused: bool,
        /// Print the rows as JSON.
        #[arg(long)]
        json: bool,
    },
    /// List what was tried on each endpoint seen, what came of it and why something could not
    /// be tried.
    Tries {
        #[arg(long)]
        workspace: PathBuf,
        /// Only the endpoints of this host (`name`, `name:port` or an origin).
        #[arg(long)]
        host: Option<String>,
        /// Print the listing as JSON.
        #[arg(long)]
        json: bool,
        /// Also list the rows of SQL injection tried in fixed words of a path that found
        /// nothing. JSON always has them.
        #[arg(long)]
        all: bool,
        /// Reject the link with this number: the endpoint is not a case of that route. No
        /// import makes the link again.
        #[arg(long, value_name = "LINK", conflicts_with = "confirm")]
        reject: Option<i64>,
        /// Confirm the link with this number.
        #[arg(long, value_name = "LINK")]
        confirm: Option<i64>,
    },
    /// What a host's recorded JavaScript says: endpoints nobody has called, secrets (masked),
    /// packages and source maps. Reads History; sends nothing.
    Js {
        #[arg(long)]
        workspace: PathBuf,
        /// `name`, `name:port` or an origin.
        #[arg(long)]
        host: String,
        /// Print the report as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Review source code, CI workflows and agent settings in a folder, or only what changed in
    /// it. Needs no workspace and sends nothing (exit 0=pass, 2=`--fail-on` met, 3=not
    /// complete, 1=error).
    Review(review_cmd::ReviewArgs),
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
        /// Put the saved proxy settings back to the defaults and exit: the way out when they
        /// cannot be read. Upstream proxies and client certificates are removed.
        #[arg(long)]
        reset_settings: bool,
        /// Fill `{{vault:env/name}}` handles from the workspace vault into requests to the hosts
        /// each secret allows, and keep the secrets out of what is recorded. Only for clients set
        /// to the address with a key that is printed at the start; do not give it to a browser.
        /// A handle written in a match-and-replace rule is filled for every client.
        #[arg(long)]
        vault: bool,
        /// Read the vault's passphrase from this environment variable instead of the OS
        /// keychain.
        #[arg(long = "keyfile-passphrase-env", requires = "vault")]
        keyfile_passphrase_env: Option<String>,
    },
    /// Luau scripts that change requests and responses on the way: list, save, test and switch.
    Hook {
        #[command(subcommand)]
        action: traffic_cmd::HookAction,
    },
    /// Luau scripts a person runs, which send requests and record findings.
    Script {
        #[command(subcommand)]
        action: script_cmd::ScriptAction,
    },
    /// Attack the chatbot behind a recorded request: how often each attack works, beside a
    /// control. Exits with 1 when a check could not be tested.
    AiTest(ai_test_cmd::AiTestArgs),
    /// Rules that refuse hosts and addresses inside the scope.
    HostRule {
        #[command(subcommand)]
        action: traffic_cmd::HostRuleAction,
    },
    /// Search and inspect zero-bloat JIT plugins from a registry without installing.
    Plugin {
        #[command(subcommand)]
        action: PluginCommands,
    },
    /// Playbook skills and plugins that screening blocked, and the audited override.
    Skill {
        #[command(subcommand)]
        action: SkillCommands,
    },
    /// Serve Penta's scoped workspace tools over stdio MCP (Model Context Protocol).
    Mcp {
        #[command(subcommand)]
        action: McpCommands,
    },
    /// Export deduplicated workspace findings (md, sarif, html, json, csv, pdf), the attestation report,
    /// or captured traffic (har).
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
    },
    /// Record a retest verdict you reached yourself: `still_vulnerable`, `fixed`, `inconclusive`,
    /// `auth_failed` or `execution_failed`. `still_vulnerable` reopens the finding as verified,
    /// `fixed` closes it, the others leave it as it is.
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
        /// Emit machine-readable JSON output.
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Search captured workspace HTTP traffic: words (`--query`, full-text), or History's
    /// filter, columns and value table.
    #[command(group(clap::ArgGroup::new("what").required(true).multiple(true)
        .args(["query", "filter", "column", "values"])))]
    Search {
        #[arg(long)]
        workspace: PathBuf,
        #[arg(long, conflicts_with_all = ["filter", "column", "values"])]
        query: Option<String>,
        /// History's filter language, e.g. `resp.cookie_without:secure and status < 400`.
        #[arg(long)]
        filter: Option<String>,
        /// A value to print beside each exchange, e.g. `resp.json.user.role` (repeatable).
        #[arg(long)]
        column: Vec<String>,
        /// Every distinct value of one rule over the matching exchanges, with counts and ids.
        /// Values print as recorded unless `--csv` is given.
        #[arg(long, conflicts_with = "column")]
        values: Option<String>,
        /// Print CSV, masked as every export is. Without it, what is printed is as recorded.
        #[arg(long, conflicts_with = "query")]
        csv: bool,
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
        /// Emit machine-readable JSON output.
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Import a description of an API (OpenAPI or Swagger, GraphQL introspection, a Postman
    /// collection, WSDL 1.1 or a list of URLs) into the asset graph and the API map. Nothing is
    /// sent, no script is run and the scope is unchanged.
    ImportApi {
        #[arg(long)]
        workspace: PathBuf,
        #[arg(long)]
        file: PathBuf,
        /// The server for what the file names none for.
        #[arg(long)]
        base_url: Option<String>,
        /// Emit machine-readable JSON output.
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Import a Burp Suite "Save items" XML export, or the target scope of a Burp options JSON file.
    ImportBurp {
        #[arg(long)]
        workspace: PathBuf,
        #[arg(long)]
        file: PathBuf,
        /// Save a scope file's rules in the workspace; without it they are only shown. Include rules
        /// take effect in the desktop app; the CLI follows penta.yaml.
        #[arg(long, default_value_t = false)]
        apply_scope: bool,
        /// Emit machine-readable JSON output (exchange import only).
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Verify BLAKE3 content integrity of all traffic blobs referenced by the workspace ledger.
    VerifyIntegrity {
        #[arg(long)]
        workspace: PathBuf,
    },
    /// Run Penta's multi-turn autonomous LLM tool-calling loop (or offline recorded replay).
    Agent(AgentArgs),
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
    /// Deterministically ingest external scanner output (`nmap`, `nuclei`, `httpx`, `ffuf`, `capa`, `floss`, `trivy`, `sarif`) into the workspace ledger.
    Ingest {
        #[arg(long)]
        workspace: PathBuf,
        #[arg(long, value_enum)]
        format: IngestFormat,
        #[arg(long)]
        input: PathBuf,
        /// Emit machine-readable JSON output.
        #[arg(long, default_value_t = false)]
        json: bool,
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
    Gate(GateArgs),
    /// Emit a read-only machine-readable capability manifest of CLI commands, workflows (W01-W20), suites, and safety gates.
    Describe {
        /// Emit the unified `{ok, data | error { code, hint }}` JSON envelope.
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Read a binary, app package or script without running it, or compare two versions of one.
    Re {
        #[command(subcommand)]
        command: re_cmd::ReCommands,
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
    /// Stop everything every running Penta process of yours is doing: attacks, scans, agent
    /// turns, the programs they started, live authorization checks and terminal commands.
    Stop {
        /// Also turn off the saved live authorization checks of a workspace no process holds.
        #[arg(long)]
        workspace: Option<PathBuf>,
    },
    /// List the stored permissions of a workspace that were not given on this machine, and so
    /// do nothing, and allow the ones you name.
    Trust {
        #[arg(long)]
        workspace: PathBuf,
        /// Allow one listed permission on this machine, by the code that starts its line.
        /// Repeatable.
        #[arg(long = "accept", value_name = "CODE")]
        accept: Vec<String>,
        /// Allow every permission listed, after asking on the terminal.
        #[arg(long, conflicts_with = "accept")]
        all: bool,
    },
    /// Search Penta's built-in manual and architecture reference.
    Docs {
        /// Optional search term filtering built-in topics.
        query: Option<String>,
    },
}

#[derive(Debug, Args)]
struct AgentArgs {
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
    /// Model of the same provider that shortens a long run's history (default: `--model`).
    #[arg(long, conflicts_with = "replay_session")]
    small_model: Option<String>,
    #[arg(long)]
    api_key_env: Option<String>,
    /// Session the run's turns are recorded under; each run gets a new one by default.
    #[arg(long)]
    session_id: Option<String>,
    /// Deterministically replay a previously recorded LLM session ID offline.
    #[arg(long)]
    replay_session: Option<String>,
    #[command(flatten)]
    allowed: AllowFlags,
}

#[derive(Debug, Args)]
struct GateArgs {
    /// Target workspace directory for findings severity gating (requires `--fail-on`).
    #[arg(long)]
    workspace: Option<PathBuf>,
    /// Fail with exit code 2 when any evaluated workspace finding meets or exceeds this severity.
    #[arg(long = "fail-on", value_enum)]
    fail_on: Option<SeverityThreshold>,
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
enum LabCommands {
    /// List bundled loopback-only practice labs.
    List,
    /// Start the bundled loopback-only practice lab HTTP server.
    Start {
        #[arg(long, default_value_t = 3000)]
        port: u16,
    },
}

#[derive(Debug, Subcommand)]
enum SkillCommands {
    /// List the playbooks and installed plugins that screening keeps from a model, and why.
    Blocked {
        #[arg(long, default_value = ".")]
        workspace: PathBuf,
    },
    /// Allow a blocked playbook, or a blocked plugin (`plugin:<id>`), as it is now; a later
    /// change to it is screened again.
    Allow {
        id: String,
        #[arg(long, default_value = ".")]
        workspace: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
enum PluginCommands {
    /// List available plugins in the registry.
    List {
        /// A registry file to read instead of the one Penta came with.
        #[arg(long)]
        registry: Option<PathBuf>,
    },
    /// Find plugins matching a specific capability tag (e.g., sqli-test, jwt-audit).
    Search {
        #[arg(long)]
        capability: String,
        /// A registry file to read instead of the one Penta came with.
        #[arg(long)]
        registry: Option<PathBuf>,
    },
    /// Emit `penta.d.luau` Luau type definitions for `luau-lsp` autocomplete.
    Types {
        /// Optional output file path (prints to stdout when omitted).
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Install a plugin bundle folder into a workspace. The bundle must be signed by a key
    /// this release trusts.
    Install {
        /// Folder holding `plugin.yaml` and its guide.
        bundle: PathBuf,
        #[arg(long)]
        workspace: PathBuf,
        /// Install a bundle that carries no signature. A wrong or revoked signature is
        /// refused either way.
        #[arg(long)]
        allow_unsigned_local: bool,
        /// Replace an installed plugin of the same id.
        #[arg(long)]
        replace: bool,
    },
    /// Sign a plugin bundle folder, writing `penta.sig` into it.
    Sign {
        bundle: PathBuf,
        /// The id users' trust roots know this key by.
        #[arg(long)]
        key_id: String,
        /// File holding the 32-byte Ed25519 seed as hex; keep it private.
        #[arg(long)]
        key_file: PathBuf,
    },
    /// Sign a registry file, writing `<file>.sig` beside it. For Penta's release: the 32-byte
    /// Ed25519 seed (hex) is read from the environment variable PENTA_REGISTRY_SIGNING_KEY, and
    /// its public key must be built into this program.
    SignRegistry { file: PathBuf },
}

/// What a person lets an agent change for one run. Without it an agent only reads.
#[derive(clap::Args, Debug, Clone, Default)]
struct AllowFlags {
    /// Let the agent change data (POST, PUT, PATCH, GraphQL mutations) on this in-scope host
    /// for this run. Repeatable. Never covers deletion.
    #[arg(long = "allow-write", value_name = "HOST")]
    allow_write: Vec<String>,
    /// Let the agent delete data (DELETE and method overrides that mean it) on this in-scope
    /// host for this run. Repeatable.
    #[arg(long = "allow-destroy", value_name = "HOST")]
    allow_destroy: Vec<String>,
}

impl AllowFlags {
    fn grants(&self, scope: &ScopePolicy) -> Result<AgentGrants, String> {
        AgentGrants::new(&self.allow_write, &self.allow_destroy, scope)
    }
}

#[derive(Debug, Subcommand)]
enum McpCommands {
    /// Serve workspace tools over stdio JSON-RPC 2.0: the read-only ones (`list_assets`,
    /// `query_traffic`, `search_traffic`, `api_map`, `list_findings`, `query_binary_re`, `get_workspace_summary`,
    /// `re_*`) and the ones behind the workspace's scope, passive lock and approval rules (`send_http`,
    /// `repeat_request`, `run_plugin_action`, `source_list`, `source_read`, `source_grep`,
    /// `record_finding`). A call that needs approval is refused unless an approval rule or an
    /// `--allow-*` flag allows it.
    Serve {
        #[arg(long)]
        workspace: PathBuf,
        /// Recording proxy for plugins that send their traffic through it (default: the
        /// `PENTA_PROXY_URL` environment variable).
        #[arg(long)]
        proxy_url: Option<String>,
        /// Source folder served by `source_list`, `source_read` and `source_grep`.
        #[arg(long)]
        source: Option<PathBuf>,
        #[command(flatten)]
        allowed: AllowFlags,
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
        /// A registry file to read instead of the one Penta came with.
        #[arg(long)]
        registry: Option<PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
enum StorageCommands {
    /// Back up the workspace database now.
    Backup {
        #[arg(long)]
        workspace: PathBuf,
    },
    /// List the backups of the workspace database, newest first.
    Backups {
        #[arg(long)]
        workspace: PathBuf,
    },
    /// Put a backup back in place of the database (the workspace must be closed). The database
    /// it replaces is kept beside the backups.
    Restore {
        #[arg(long)]
        workspace: PathBuf,
        /// The backup's name, as `storage backups` lists it.
        #[arg(long)]
        from: String,
    },
    /// Copy what can be read of a damaged workspace into a new one, leaving it as it is.
    Salvage {
        #[arg(long)]
        workspace: PathBuf,
        /// An empty or new folder.
        #[arg(long)]
        into: PathBuf,
    },
    /// Purge captured traffic records (and FTS5 index entries) for a specific host or the entire
    /// workspace. What was recorded as tried on their endpoints, and its links, go with them.
    /// Older hourly and upgrade backups are deleted once a fresh one has been made
    /// and checked; if it cannot be, they are kept and the output names them. Databases a
    /// restore replaced are never deleted.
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

#[derive(Debug, Clone, Copy, ValueEnum)]
enum IngestFormat {
    Nmap,
    Nuclei,
    Httpx,
    Ffuf,
    Capa,
    Floss,
    Trivy,
    Sarif,
}

impl From<IngestFormat> for ScanFormat {
    fn from(value: IngestFormat) -> Self {
        match value {
            IngestFormat::Nmap => Self::NmapXml,
            IngestFormat::Nuclei => Self::NucleiJsonl,
            IngestFormat::Httpx => Self::HttpxJson,
            IngestFormat::Ffuf => Self::FfufJson,
            IngestFormat::Capa => Self::CapaJson,
            IngestFormat::Floss => Self::FlossJson,
            IngestFormat::Trivy => Self::TrivyJson,
            IngestFormat::Sarif => Self::Sarif,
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

#[derive(Debug, Clone, Copy, PartialEq, ValueEnum)]
enum ExportFormat {
    Md,
    Sarif,
    Html,
    Json,
    Csv,
    Pdf,
    /// The attestation report, as Markdown.
    Attestation,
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

    /// [`ExportRedactor::redact`] for a CSV file, which keeps its rows and columns.
    fn redact_csv(&self, input: &str) -> (String, usize) {
        let (step1, c1) = self.gate.redact(input);
        let (step2, c2) = self.scanner.redact_safe_csv(&step1);
        (step2, c1 + c2)
    }
}

impl ExportRedactor for CliExportRedactor {
    fn redact(&self, input: &str) -> (String, usize) {
        let (step1, c1) = self.gate.redact(input);
        let (step2, c2) = self.scanner.redact_safe(&step1);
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
            let (step2, c2) = self.scanner.redact_safe(text);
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
    // A header often carries a credential, and errors reach the log: a message names the
    // header by its position, and its name when that is a name, never what was typed.
    for (at, raw) in raw_headers.iter().enumerate() {
        let nth = at + 1;
        let name = raw
            .split_once(':')
            .map(|(name, _)| name)
            .filter(|name| !name.is_empty() && name.bytes().all(is_rfc9110_tchar));
        let which = name.map_or_else(|| format!("#{nth}"), |name| format!("#{nth} ({name})"));
        if raw.bytes().any(|b| matches!(b, b'\r' | b'\n' | b'\0')) {
            return Err(format!(
                "invalid --header {which}: CR, LF, and NUL bytes are forbidden in HTTP headers (RFC 9110 §5.5)"
            ));
        }
        let Some((name, value)) = raw.split_once(':') else {
            return Err(format!(
                "invalid --header {which}: expected 'Name: Value' format"
            ));
        };
        if name.trim().is_empty() {
            return Err(format!("invalid --header {which}: header name is empty"));
        }
        if !name.bytes().all(is_rfc9110_tchar) {
            return Err(format!(
                "invalid --header {which}: the header name contains invalid RFC 9110 §5.6.2 token character(s)"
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

/// Refuse to write over a symbolic link or a directory.
fn refuse_unwritable(path: &Path) -> Result<(), String> {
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
    Ok(())
}

fn write_private_no_symlink(path: &Path, bytes: &[u8]) -> Result<(), String> {
    refuse_unwritable(path)?;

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
    ScopePolicy::new(
        manifest.scope.allow.clone(),
        manifest.scope.deny.clone(),
        manifest.scope.allow_loopback_lab,
    )
    .with_passive_only_lock(manifest.scope.passive_only_lock)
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

/// [`open_store`] for a guest, which never creates or upgrades a database (see [`enter`]).
fn open_guest_store(db: &Path) -> Result<WorkspaceStore, String> {
    let store = WorkspaceStore::open_current(db).map_err(|e| e.to_string())?;
    move_secrets_out(&store);
    Ok(store)
}

/// Open the workspace database at `db` to work in it: secrets an older version left in the
/// workspace folder are moved out first, before anything that reads the folder runs.
fn open_store(db: &Path) -> Result<WorkspaceStore, String> {
    let store = WorkspaceStore::open(db).map_err(|e| e.to_string())?;
    move_secrets_out(&store);
    move_mcp_headers_out(&store);
    Ok(store)
}

/// Move the MCP headers an older version kept in the database out of it. Not for a guest or a
/// reader, who must not write the list.
fn move_mcp_headers_out(store: &WorkspaceStore) {
    if let Err(e) = proxy::move_mcp_headers(store) {
        eprintln!("warning: MCP headers not moved out of the workspace: {e}");
    }
}

/// Move old secret files out of the workspace of `store`. What stays, and why, goes to stderr:
/// stdout may be a protocol or a document. A command goes on where nothing can be written.
fn move_secrets_out(store: &WorkspaceStore) {
    match proxy::migrate_secrets(store) {
        Ok(left) => {
            for left in left {
                eprintln!("warning: {left}");
            }
        }
        Err(e) => eprintln!("warning: secrets not moved out of the workspace: {e}"),
    }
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
            let store = open_store(&layout.db_file)?;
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
            let store = open_store(&layout.db_file)?;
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
            let store = open_store(&layout.db_file)?;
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
            let store = open_store(&layout.db_file)?;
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
            let store = open_store(&layout.db_file)?;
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
        StorageCommands::Backup { workspace } => backup_cmd::now(&workspace),
        StorageCommands::Backups { workspace } => backup_cmd::list(&workspace),
        StorageCommands::Restore { workspace, from } => backup_cmd::restore(&workspace, &from),
        StorageCommands::Salvage { workspace, into } => backup_cmd::salvage(&workspace, &into),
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
            let store = open_store(&layout.db_file)?;
            let blobs = BlobStore::for_workspace(&layout).map_err(|e| e.to_string())?;
            let (purged, scope_label) = match scope {
                Some(target_host) => (
                    store.purge_traffic_by_host(&target_host, &blobs),
                    format!("host:{target_host}"),
                ),
                None => (store.purge_all_traffic(&blobs), "all".to_string()),
            };
            // A purge can fail after its rows are gone: the backups are still to be told.
            let gone = purged.map_err(|e| match store.take_purge_notice() {
                Some(backups) => format!("{e}. {backups}"),
                None => e.to_string(),
            })?;
            let deleted_traffic = gone.deleted;
            let sends_kept = store
                .model_sends(1, false)
                .is_ok_and(|rows| !rows.is_empty());
            for failure in &gone.blob_failures {
                eprintln!("warning: stored body not removed: {failure}");
            }

            let backups = store.take_purge_notice().unwrap_or_default();
            if as_json {
                let out = serde_json::json!({
                    "backups_removed": backups.removed,
                    "backups_still_holding_it": backups.kept,
                    "backup_trouble": backups.trouble,
                    "deleted_traffic": deleted_traffic,
                    "kept_traffic": gone.kept.len(),
                    "bodies_kept_until_gc": gone.kept_fresh,
                    "scope": scope_label,
                    "model_record_kept": sends_kept,
                });
                let text = serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?;
                println!("{text}");
            } else {
                println!(
                    "Purged {deleted_traffic} traffic record(s) (scope={scope_label}) from {}",
                    layout.root.display()
                );
                if sends_kept {
                    println!("{}", domain::MODEL_SENDS_KEPT);
                }
                if let Some(kept) = gone.kept_summary() {
                    println!("{kept}.");
                }
                if backups.removed > 0 || backups.kept > 0 {
                    println!("{backups}");
                }
                match gone.kept_fresh {
                    0 => {}
                    1 => println!(
                        "1 stored body stays on disk until the next `penta-cli storage gc`."
                    ),
                    n => println!(
                        "{n} stored bodies stay on disk until the next `penta-cli storage gc`."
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
            let store = open_store(&layout.db_file)?;
            let blobs = BlobStore::for_workspace(&layout).map_err(|e| e.to_string())?;
            // Before the gate: it takes the gate itself.
            store
                .finish_blob_removals(&blobs)
                .map_err(|e| e.to_string())?;
            let gate = domain::blobs::removal_gate();
            let referenced = store
                .referenced_blob_hashes(&blobs)
                .map_err(|e| e.to_string())?;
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
            ensure_not_symlink_output_path(&out)?;
            let export_target = match out.parent() {
                Some(parent) if parent.as_os_str().is_empty() => Path::new(".").join(&out),
                _ => out.clone(),
            };
            // Written beside `out` and renamed over it only once it is known to restore, so
            // a refused export leaves an earlier archive there as it was.
            let summary = export_workspace_archive(&workspace, &export_target, now_epoch_ms())
                .map_err(|e| e.to_string())?;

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
            // Read through without unpacking: the workspace may not fit the temporary disk.
            let report = verify_workspace_archive(&archive).map_err(|e| e.to_string())?;

            if as_json {
                let payload = serde_json::json!({
                    "verified": true,
                    "archive_path": archive.display().to_string(),
                    "file_count": report.file_count,
                    "total_bytes": report.archive_bytes,
                    "archive_blake3": report.archive_blake3,
                });
                let text = serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())?;
                println!("{text}");
            } else {
                println!(
                    "Archive OK: {} ({} file(s), {} bytes, blake3:{})",
                    archive.display(),
                    report.file_count,
                    report.archive_bytes,
                    report.archive_blake3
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
            let _writer = lock(&dest, Entry::Alone)?;
            let summary = restore_workspace_archive(&archive, &dest).map_err(|e| e.to_string())?;
            // One of an older schema is warned about when it is first opened and upgraded.
            if let Ok(store) =
                WorkspaceStore::open_read_only(WorkspaceLayout::from_root(&dest).db_file)
            {
                warn_inactive_grants(&store, &dest);
            }
            for missing in restore_notes::missing_secrets(&dest)? {
                eprintln!(
                    "Archives carry no secrets: enter {missing} again (desktop: Settings) before \
                     sending through it."
                );
            }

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

#[derive(Clone, Copy)]
enum Source {
    Har,
    Burp,
}

/// Import a HAR file or a Burp items export and say what happened; an error when something in
/// the file was not imported.
fn execute_import_cmd(
    workspace: &Path,
    file: &Path,
    as_json: bool,
    source: Source,
) -> Result<(), String> {
    let layout = WorkspaceLayout::from_root(workspace);
    let store = open_store(&layout.db_file)?;
    let blobs = BlobStore::for_workspace(&layout).map_err(|e| e.to_string())?;
    let limits = ImportLimits::default();
    let reader = open_import_file(file, &limits)
        .map_err(|e| format!("cannot import '{}': {e}", file.display()))?;
    let report = match source {
        Source::Har => import_traffic_har(reader, &store, &blobs, &limits),
        Source::Burp => import_burp_items(reader, &store, &blobs, &limits),
    }
    .map_err(|e| format!("cannot import '{}': {e}", file.display()))?;
    if as_json {
        let text = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?;
        println!("{text}");
    } else {
        println!(
            "{} into {}: {}",
            file.display(),
            layout.root.display(),
            printable(&report.to_string())
        );
        for note in &report.notes {
            println!("  note: {}", printable(note));
        }
        for problem in &report.problems {
            println!("  entry {}: {}", problem.entry, printable(&problem.reason));
        }
    }
    if report.is_partial() {
        return Err("not everything in the file was imported".to_string());
    }
    Ok(())
}

fn execute_import_api_cmd(
    workspace: &Path,
    file: &Path,
    base_url: Option<&str>,
    as_json: bool,
) -> Result<(), String> {
    let cannot = |e: String| format!("cannot import '{}': {e}", file.display());
    let text = proxy::read_api_file(file).map_err(cannot)?;
    let layout = WorkspaceLayout::from_root(workspace);
    let manifest = load_manifest(&layout).map_err(|e| e.to_string())?;
    let store = open_store(&layout.db_file)?;
    let policy = scope_policy(&layout, &manifest, &store)?;
    let found = proxy::import_api_schema(&text, base_url.unwrap_or_default(), Some(&store))
        .map_err(cannot)?;
    let outside = proxy::out_of_scope(
        &policy,
        found
            .endpoints
            .iter()
            .map(|e| (e.method.as_str(), e.url.as_str(), e.shown.as_str())),
    );
    let unresolved = found
        .endpoints
        .iter()
        .filter(|e| !e.unresolved.is_empty())
        .count();
    // Never the headers, bodies, queries or what a variable puts in a path: a file's
    // credentials are in them.
    if as_json {
        let endpoints: Vec<_> = found
            .endpoints
            .iter()
            .map(|e| {
                serde_json::json!({
                    "method": e.method,
                    "url": e.shown,
                    "unresolved": e.unresolved,
                })
            })
            .collect();
        let report = serde_json::json!({
            "kind": found.schema_kind,
            "endpoints": endpoints,
            "nodes_added": found.nodes_added,
            "cut": found.cut,
            "out_of_scope": outside,
            "notes": found.notes.iter().map(ToString::to_string).collect::<Vec<_>>(),
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
        );
    } else {
        println!(
            "{} into {} ({}): endpoints: {}, graph nodes: {}",
            file.display(),
            layout.root.display(),
            found.schema_kind,
            found.endpoints.len(),
            found.nodes_added
        );
        for e in &found.endpoints {
            let needs = match e.unresolved.as_slice() {
                [] => String::new(),
                names => format!("  (needs {})", names.join(", ")),
            };
            println!(
                "  {} {}",
                e.method,
                printable(&format!("{}{needs}", e.shown))
            );
        }
        for url in &outside {
            println!("  out of scope, will not be tested: {}", printable(url));
        }
        for note in &found.notes {
            println!("  note: {}", printable(&note.to_string()));
        }
        if found.cut > 0 {
            println!(
                "  note: requests past the limit of one import, not taken: {}",
                found.cut
            );
        }
    }
    if found.cut > 0 || unresolved > 0 {
        return Err(format!(
            "not everything in the file was imported: {} past the limit, {unresolved} with a variable that has no value",
            found.cut
        ));
    }
    Ok(())
}

fn execute_import_burp_cmd(
    workspace: &Path,
    file: &Path,
    apply_scope: bool,
    as_json: bool,
) -> Result<(), String> {
    // An options file is a JSON object; an items export is XML.
    if is_xml_file(file, &ImportLimits::default())
        .map_err(|e| format!("cannot import '{}': {e}", file.display()))?
    {
        if apply_scope {
            return Err("--apply-scope is for a Burp options JSON file with a target scope".into());
        }
        return execute_import_cmd(workspace, file, as_json, Source::Burp);
    }

    let raw = read_bounded_utf8_file(file, MAX_BURP_SCOPE_BYTES)?;
    let found = parse_burp_scope(&raw).map_err(|e| e.to_string())?;
    println!("{} scope rule(s) in {}:", found.rules.len(), file.display());
    for warning in &found.warnings {
        println!("  note: {}", printable(warning));
    }
    for rule in &found.rules {
        println!("  {}", printable(&rule.spec().to_string()));
    }
    for note in &found.notes {
        println!("  note: {}", printable(note));
    }
    if !apply_scope {
        println!(
            "Nothing changed. Run again with --apply-scope to add these rules to the workspace scope."
        );
        return Ok(());
    }
    let layout = WorkspaceLayout::from_root(workspace);
    let store = open_store(&layout.db_file)?;
    // With nothing saved yet only the rules are: penta.yaml stays the source of the hosts.
    let mut scope = saved_scope(&store)?.unwrap_or_default();
    let added = scope.add_rules(&found.rules);
    let raw = serde_json::to_string(&scope).map_err(|e| e.to_string())?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX));
    store
        .set_kv(SAVED_SCOPE_KEY, &raw, now)
        .map_err(|e| e.to_string())?;
    println!("Added {added} scope rule(s) to the workspace scope.");
    println!(
        "Include rules take effect in the desktop app. The CLI and MCP follow penta.yaml, \
         narrowed by the saved exclude rules and denied hosts."
    );
    Ok(())
}

/// [`scope_policy`] as it is at each call, for what goes on sending while the person may
/// change the scope: `mcp serve` and `agent`.
fn live_scope(
    layout: &WorkspaceLayout,
    store: &WorkspaceStore,
) -> impl Fn() -> Result<ScopePolicy, String> + Send + Sync + 'static {
    let (layout, store) = (layout.clone(), store.clone());
    move || {
        let manifest = load_manifest(&layout).map_err(|e| e.to_string())?;
        sending_scope(&layout, &manifest, &store)
    }
}

/// The scope saved in the workspace, if any.
fn saved_scope(store: &WorkspaceStore) -> Result<Option<SavedScope>, String> {
    store
        .get_kv(SAVED_SCOPE_KEY)
        .map_err(|e| e.to_string())?
        .map(|raw| {
            serde_json::from_str(&raw).map_err(|e| format!("the saved scope cannot be read: {e}"))
        })
        .transpose()
}

/// The text with control and direction characters spelled out, so that what a file holds cannot
/// forge or hide a line of output.
pub(crate) fn printable(text: &str) -> String {
    text.chars()
        .map(|c| {
            if c.is_control()
                || matches!(c, '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
            {
                c.escape_unicode().to_string()
            } else {
                c.to_string()
            }
        })
        .collect()
}

/// The scope a command runs under: `penta.yaml`, narrowed by the denied hosts and exclude rules
/// saved in the workspace (from the desktop app or `import-burp`), and held to its signed scope.
/// Nothing saved widens it.
fn scope_policy(
    layout: &WorkspaceLayout,
    manifest: &WorkspaceManifest,
    store: &WorkspaceStore,
) -> Result<ScopePolicy, String> {
    let saved = saved_scope(store)?.unwrap_or_default();
    let mut narrowed = manifest.clone();
    narrowed
        .scope
        .deny
        .extend(saved.hosts.into_iter().flat_map(|h| h.deny));
    let excludes = saved
        .rules
        .into_iter()
        .filter(|r| r.spec().kind == ScopeRuleKind::Exclude)
        .collect();
    Ok(scope_policy_from_manifest(&narrowed)
        .with_rules(excludes)
        .with_signed_scope(&layout.root, store.get_kv(SIGNED_SCOPE_KEY)))
}

/// A line for each host and rule of `policy` that does not work, and what that does.
pub(crate) fn scope_faults(policy: &ScopePolicy) -> Vec<String> {
    policy
        .unreadable_entries()
        .into_iter()
        .map(|entry| {
            format!(
                "{}. Until it is corrected, {}.",
                printable(&entry.why),
                if entry.blocks {
                    "nothing is sent to any host"
                } else {
                    "it lets nothing through"
                }
            )
        })
        .collect()
}

/// [`scope_policy`] for a command that sends: says once when the scope is no longer the signed
/// one, and stops the command when the signed scope begins to let nothing be sent.
fn sending_scope(
    layout: &WorkspaceLayout,
    manifest: &WorkspaceManifest,
    store: &WorkspaceStore,
) -> Result<ScopePolicy, String> {
    static WATCHED: std::sync::Once = std::sync::Once::new();
    let policy = scope_policy(layout, manifest, store)?;
    WATCHED.call_once(|| {
        for fault in scope_faults(&policy) {
            eprintln!("warning: the scope has an entry that does not work: {fault}");
        }
        if matches!(policy.signed_scope(), Some(SignedScope::Trusted(_))) && !policy.is_as_signed()
        {
            eprintln!(
                "warning: the scope was changed by hand, so it is no longer the signed one. The \
                 dates still hold."
            );
        }
        if policy.signed_scope().is_none()
            && let Some(problem) = policy::held_file_problem()
        {
            eprintln!(
                "warning: Penta cannot tell whether this workspace is held to a signed scope: {}",
                printable(&problem)
            );
        }
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(stop_with_signed_scope(
                layout.root.clone(),
                store.clone(),
                policy::SignedWatch::new(&policy),
            ));
        }
    });
    Ok(policy)
}

/// Stop what this process is sending when the workspace's signed scope begins to let nothing be
/// sent, or another one takes its place: that work holds the scope it was started with.
async fn stop_with_signed_scope(
    root: PathBuf,
    store: WorkspaceStore,
    mut watch: policy::SignedWatch,
) {
    loop {
        tokio::time::sleep(policy::SENDING_CHECK).await;
        let stored = store.get_kv(SIGNED_SCOPE_KEY);
        // A database that cannot be read for a moment says nothing about a workspace that was
        // not held.
        if stored.is_err() && !watch.is_held() {
            continue;
        }
        let now = ScopePolicy::default().with_signed_scope(&root, stored);
        let reason = match watch.look(&now) {
            None => continue,
            Some(policy::SignedStop::Refused(why)) => why.to_string(),
            Some(policy::SignedStop::Replaced) => "another signed scope was imported".to_string(),
        };
        eprintln!("Stopping: {}.", printable(&reason));
        policy::stop::stop_sending(policy::stop::STOP_WAIT).await;
    }
}

fn execute_ingest_cmd(
    workspace: &Path,
    format: IngestFormat,
    input: &Path,
    as_json: bool,
) -> Result<(), String> {
    let raw = read_bounded_utf8_file(input, MAX_INGEST_FILE_BYTES)?;
    let layout = WorkspaceLayout::from_root(workspace);
    let store = open_guest_store(&layout.db_file)?;
    let report = ingest_scan_output(format.into(), &raw, &store)?;
    if as_json {
        let text = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?;
        println!("{text}");
    } else {
        println!(
            "Ingested {} scan from {}: {} asset(s), {} finding(s) ({}), {} coverage entry(ies)",
            report.format,
            input.display(),
            report.assets_added,
            report.findings_added,
            report.matched_findings(),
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
            let store = open_store(&layout.db_file)?;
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
                    .upsert_finding_dedup_with_fingerprint(
                        &finding,
                        &fingerprint,
                        VerdictSource::Import,
                    )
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
        let store = open_store(&layout.db_file)?;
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

/// Where [`export_har`] writes.
enum HarOut<'a> {
    File(&'a Path),
    Stream(&'a mut dyn Write),
}

/// `penta-cli export --format har`: every recorded exchange, one at a time, so that none is left
/// out however many there are. Returns how many secrets were masked.
fn export_har(
    layout: &WorkspaceLayout,
    store: &WorkspaceStore,
    out: HarOut<'_>,
    no_redact: bool,
    known_secrets: Vec<String>,
) -> Result<(usize, usize), String> {
    let redactor = CliExportRedactor::new(known_secrets);
    let blobs = BlobStore::for_workspace(layout).ok();
    let ids = store.traffic_ids().map_err(|e| e.to_string())?;
    let mut redacted = 0;
    let document = |record: &TrafficRecord| {
        let one = std::slice::from_ref(record);
        if no_redact {
            export_traffic_har(one, blobs.as_ref())
        } else {
            let (har, count) = export_traffic_har_redacted(
                one,
                blobs.as_ref(),
                &redactor,
                proxy::unpack_for_export,
            );
            redacted += count;
            har
        }
    };
    let written = match out {
        HarOut::File(path) => {
            if let Some(parent) = path.parent()
                && !parent.as_os_str().is_empty()
            {
                fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
            save_traffic_har(store, &ids, path, document)
        }
        HarOut::Stream(out) => write_traffic_har(store, &ids, out, document),
    }
    .map_err(|e| e.to_string())?;
    if written.missing > 0 {
        eprintln!(
            "warning: {} exchanges were deleted meanwhile and are not in the HAR",
            written.missing
        );
    }
    if written.unreadable_bodies > 0 {
        eprintln!(
            "warning: {} bodies could not be read; the HAR says which",
            written.unreadable_bodies
        );
    }
    Ok((redacted, written.unreadable_bodies))
}

fn fail_on_breach(
    store: &WorkspaceStore,
    threshold: Option<SeverityThreshold>,
) -> Result<ExitCode, String> {
    if let Some(threshold) = threshold {
        let findings = gate_findings_from_store(store).map_err(|e| e.to_string())?;
        if evaluate_severity_gate(&findings, threshold, false, GateLane::Any).breached {
            return Ok(ExitCode::from(2));
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn render_workspace_export(
    layout: &WorkspaceLayout,
    manifest_name: &str,
    scope: &[String],
    store: &WorkspaceStore,
    format: ExportFormat,
    no_redact: bool,
    known_secrets: Vec<String>,
) -> Result<(LinkedReport, usize), String> {
    let redactor = CliExportRedactor::new(known_secrets.clone());
    let plain = LinkedReport::plain;
    let blobs = || BlobStore::for_workspace(layout).map_err(|e| e.to_string());
    // The report makers mask as they lay out; `--no-redact` hands them a mask that keeps all.
    let laid_out_mask: &dyn ExportRedactor = if no_redact {
        &|text: &str| text.to_string()
    } else {
        &redactor
    };
    match format {
        ExportFormat::Pdf => {
            let blobs = blobs()?;
            let screenshots = Screenshots {
                blobs: &blobs,
                sanitizer: &ScreenshotSanitizer,
            };
            let report = export_workspace_pdf(
                store,
                manifest_name,
                laid_out_mask,
                now_epoch_ms(),
                screenshots,
            )
            .map_err(|e| e.to_string())?;
            let pdf = if no_redact {
                report.content.pdf()
            } else {
                report.content.checked(laid_out_mask)?
            };
            Ok((plain(pdf.to_string()), report.secrets_redacted))
        }
        ExportFormat::Attestation => {
            let report = export_workspace_attestation(
                store,
                manifest_name,
                scope,
                laid_out_mask,
                now_epoch_ms(),
            )
            .map_err(|e| e.to_string())?;
            Ok((plain(report.content), report.secrets_redacted))
        }
        ExportFormat::Har => {
            let mut har = Vec::new();
            let sink = HarOut::Stream(&mut har);
            let (count, _) = export_har(layout, store, sink, no_redact, known_secrets)?;
            let har = String::from_utf8(har).map_err(|e| e.to_string())?;
            Ok((plain(har), count))
        }
        ExportFormat::Md
        | ExportFormat::Sarif
        | ExportFormat::Html
        | ExportFormat::Json
        | ExportFormat::Csv => {
            let mut enriched = store.enriched_findings().map_err(|e| e.to_string())?;
            if matches!(format, ExportFormat::Md | ExportFormat::Html) {
                Screenshots {
                    blobs: &blobs()?,
                    sanitizer: &ScreenshotSanitizer,
                }
                .add_to(store, &mut enriched)
                .map_err(|e| e.to_string())?;
            }

            let (items, pre_count) = if no_redact {
                (enriched, 0)
            } else {
                redact_enriched_findings(&enriched, &redactor)
            };

            let mut name_count = 0;
            let report = match format {
                ExportFormat::Md => export_findings_markdown_linked(&items),
                ExportFormat::Sarif => LinkedReport::plain(export_findings_sarif(&items)),
                ExportFormat::Html => {
                    let coverage = store.list_coverage_entries().map_err(|e| e.to_string())?;
                    let passive = store.all_passive_alerts().map_err(|e| e.to_string())?;
                    let mut name = manifest_name.to_string();
                    if !no_redact {
                        (name, name_count) = redactor.redact(manifest_name);
                    }
                    export_executive_report_html_linked(&name, &items, &coverage, &passive)
                }
                ExportFormat::Json => LinkedReport::plain(export_findings_json(&items)),
                ExportFormat::Csv => LinkedReport::plain(export_findings_csv(&items)),
                ExportFormat::Har | ExportFormat::Pdf | ExportFormat::Attestation => {
                    LinkedReport::default()
                }
            };
            let report = if matches!(format, ExportFormat::Md | ExportFormat::Html) {
                let ledger = store.ledger(None).map_err(|e| e.to_string())?;
                report.with_untried(&ledger, |text| {
                    if no_redact {
                        text.to_string()
                    } else {
                        redactor.redact(text).0
                    }
                })
            } else {
                report
            };

            if no_redact {
                Ok((report, 0))
            } else if format == ExportFormat::Html {
                // Everything HTML quotes was masked above; its escapes would hide it here.
                Ok((report, pre_count + name_count))
            } else {
                let mut post_count = 0;
                let report = report.map_text(|text| {
                    let (masked, count) = if format == ExportFormat::Csv {
                        redactor.redact_csv(text)
                    } else {
                        redactor.redact(text)
                    };
                    post_count += count;
                    masked
                });
                Ok((report, pre_count + post_count))
            }
        }
    }
}

/// Write `report` to `out`, or return what to print when there is none. HTML holds its
/// screenshots; Markdown links the files written into `<name>.assets` beside `out`.
fn write_export(report: &LinkedReport, out: Option<&Path>) -> Result<Option<String>, String> {
    let text = || {
        if report.format() == ReportFormat::Html {
            report.inline()
        } else {
            report.text().to_string()
        }
    };
    let Some(out) = out else {
        return if report.format() == ReportFormat::Markdown && report.screenshot_count() > 0 {
            Err(
                "a Markdown report with screenshots writes their files beside it: pass --out"
                    .to_string(),
            )
        } else {
            Ok(Some(text()))
        };
    };
    if report.format() == ReportFormat::Markdown {
        let (Some(name), Some(stem)) = (out.file_name(), out.file_stem().and_then(|s| s.to_str()))
        else {
            return Err(format!("'{}' has no file name", out.display()));
        };
        let parent = out
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let dir = format!("{stem}.assets");
        // Without screenshots there may still be files of an earlier writing to remove.
        if report.screenshot_count() > 0 || parent.join(&dir).is_dir() {
            refuse_unwritable(out)?;
            let root = WorkspaceRoot::open(parent).map_err(|e| e.to_string())?;
            write_markdown_report(&root, Path::new(name), Path::new(&dir), report)
                .map_err(|e| format!("write {}: {e}", out.display()))?;
            return Ok(None);
        }
    }
    write_private_no_symlink(out, text().as_bytes())?;
    Ok(None)
}

/// The workspace a command writes.
enum Writes<'a> {
    /// One it creates when missing.
    Creates(&'a Path),
    Existing(&'a Path),
}

/// Which workspace a command writes, if any. A command that only reads takes no lock and opens
/// the database read-only ([`open_reader`]). `archive restore` locks its destination itself,
/// once it knows the destination is not a symlink.
fn writer_workspace(command: &Commands) -> Option<Writes<'_>> {
    use Writes::{Creates, Existing};
    match command {
        Commands::Init { dir, .. } => Some(Creates(dir)),
        Commands::Proxy { workspace, .. }
        | Commands::Retest { workspace, .. }
        | Commands::Replay { workspace, .. }
        | Commands::ImportHar { workspace, .. }
        | Commands::ImportApi { workspace, .. }
        | Commands::ImportBurp { workspace, .. }
        | Commands::Agent(AgentArgs { workspace, .. })
        | Commands::Ingest { workspace, .. }
        | Commands::Plugin {
            action: PluginCommands::Install { workspace, .. },
        }
        | Commands::Skill {
            action: SkillCommands::Allow { workspace, .. },
        } => Some(Existing(workspace)),
        Commands::Hook { action } => action.writes().map(Existing),
        Commands::Script { action } => Some(Existing(action.workspace())),
        Commands::Scope { action } => action.writes().map(Existing),
        Commands::AiTest(args) => Some(Existing(&args.workspace)),
        Commands::HostRule { action } => action.writes().map(Existing),
        Commands::Tries {
            workspace,
            reject,
            confirm,
            ..
        } => reject.or(*confirm).map(|_| Existing(workspace)),
        Commands::Mcp {
            action: McpCommands::Serve { workspace, .. },
        } => Some(Existing(workspace)),
        Commands::IngestCapture {
            workspace,
            promote_findings,
            ..
        } => promote_findings.then_some(Existing(workspace)),
        Commands::SearchFiles {
            workspace, apply, ..
        } => apply.then_some(Existing(workspace)),
        // Opening a vault may create its key, so every vault command writes.
        Commands::Protect {
            action: ProtectCommands::Vault { action, .. },
        } => match action {
            VaultCommands::Put { workspace, .. }
            | VaultCommands::Rotate { workspace, .. }
            | VaultCommands::Rollback { workspace, .. }
            | VaultCommands::Revoke { workspace, .. }
            | VaultCommands::List { workspace, .. }
            | VaultCommands::AuditVerify { workspace, .. } => Some(Existing(workspace)),
        },
        Commands::Workflow { action } => match action {
            WorkflowCommands::Run { workspace, .. } | WorkflowCommands::Race { workspace, .. } => {
                Some(Existing(workspace))
            }
            WorkflowCommands::List
            | WorkflowCommands::Inspect { .. }
            | WorkflowCommands::Bench
            | WorkflowCommands::Cbom { .. }
            | WorkflowCommands::CbomTls { .. } => None,
        },
        Commands::LocalOnly {
            workspace,
            action: Some(local_cmd::LocalOnlyAction::On | local_cmd::LocalOnlyAction::Off),
        } => Some(Existing(workspace)),
        // Reading, or writing only the person's own record.
        Commands::LocalOnly { .. } | Commands::ModelLog { .. } => None,
        Commands::Storage { action } => match action {
            StorageCommands::Purge { workspace, .. }
            | StorageCommands::Gc { workspace, .. }
            | StorageCommands::Restore { workspace, .. }
            // Salvage copies the database and its log one after the other.
            | StorageCommands::Salvage { workspace, .. } => Some(Existing(workspace)),
            StorageCommands::Backup { .. } | StorageCommands::Backups { .. } => None,
        },
        Commands::Bench { action } => match action {
            BenchCommands::Pentestbench(args) => args.workspace.as_deref().map(Existing),
            BenchCommands::RunSuite(args) => Some(Existing(&args.workspace)),
            BenchCommands::Run
            | BenchCommands::Runs { .. }
            | BenchCommands::CompareRuns { .. }
            | BenchCommands::Compare { .. } => None,
        },
        Commands::Lab { .. }
        | Commands::Plugin { .. }
        | Commands::Skill { .. }
        | Commands::Export { .. }
        | Commands::Search { .. }
        | Commands::Js { .. }
        | Commands::Review(_)
        | Commands::VerifyIntegrity { .. }
        | Commands::Protect { .. }
        | Commands::Suite { .. }
        | Commands::Archive { .. }
        | Commands::Doctor { .. }
        | Commands::Gate(_)
        | Commands::Describe { .. }
        | Commands::Re { .. }
        | Commands::ReQuery { .. }
        | Commands::ExportOpenapi { .. }
        | Commands::Version
        | Commands::Ctl { .. }
        // Takes the writer lock itself, and only when no process holds it.
        | Commands::Stop { .. }
        | Commands::Docs { .. }
        // Writes only Penta's own record of what is trusted.
        | Commands::Trust { .. } => None,
    }
}

/// The registry in `file`, or the one Penta came with, without the plugins whose files are not
/// the ones it lists. Prints who signed it and what was left out.
fn open_plugin_registry(file: Option<PathBuf>) -> Result<PluginRegistry, String> {
    let file = file.or_else(plugins::resolve_registry_path).ok_or(
        "the plugin registry that comes with Penta is not beside this program; keep the \
         `resources` folder of the download with it, or name a file with --registry",
    )?;
    let (mut registry, signature) =
        PluginRegistry::load(&file).map_err(|e| format!("{}: {e}", file.display()))?;
    match signature {
        RegistrySignature::Signed { key_id } => {
            println!("Registry: signed by '{}'.", printable(&key_id));
        }
        RegistrySignature::Unsigned | RegistrySignature::NoKey => {
            println!("Registry: not signed.");
        }
    }
    let root = file
        .parent()
        .and_then(Path::parent)
        .unwrap_or(Path::new("."));
    registry.plugins.retain(|plugin| {
        let manifest = root.join(&plugin.manifest_path);
        let changed = manifest
            .parent()
            .is_some_and(|dir| dir.is_dir() && plugins::bundle_sha256(dir) != plugin.bundle_sha256);
        if changed {
            println!(
                "Left out '{}': its files are not the ones the registry lists.",
                printable(&plugin.id)
            );
        }
        !changed
    });
    Ok(registry)
}

/// `penta-cli plugin install`: stage the bundle, pass it through the provenance gate, publish it
/// into `plugins/<id>` and copy its skill folder.
async fn install_plugin_bundle(
    bundle: &Path,
    workspace: &Path,
    allow_unsigned_local: bool,
    replace: bool,
) -> Result<(), String> {
    let layout = WorkspaceLayout::from_root(workspace);
    let (manifest, _) = PluginManifest::load_from_dir(bundle).map_err(|e| e.to_string())?;
    if manifest.runtime.skill.is_some() && agent::is_builtin_skill_id(&manifest.id) {
        return Err(format!(
            "'{}' is a built-in playbook; an installed skill cannot replace it",
            manifest.id
        ));
    }
    if let Some(source) = &manifest.source
        && plugins::git_host_is_private(&source.git)
    {
        let workspace = load_manifest(&layout).map_err(|e| e.to_string())?;
        let policy = scope_policy(&layout, &workspace, &open_reader(&layout)?)?;
        if !policy.url_in_scope(&source.git) {
            return Err(format!(
                "{} is on this computer or a private network. Add its host to the workspace \
                 scope to fetch from it.",
                source.git
            ));
        }
        if let Some(reason) = policy.signed_refusal() {
            return Err(reason);
        }
    }
    let trust = TrustRoots::bundled().map_err(|e| e.to_string())?;
    let check = ProvenanceCheck {
        trust: &trust,
        unsigned: if allow_unsigned_local {
            Unsigned::Allow
        } else {
            Unsigned::Refuse
        },
    };
    let mut incoming = installer::stage_install(workspace).map_err(|e| e.to_string())?;
    let published = async {
        installer::stage_bundle_files(&incoming, bundle).map_err(|e| e.to_string())?;
        if let Some(source) = &manifest.source {
            installer::clone_git_source(&mut incoming, source)
                .await
                .map_err(|e| e.to_string())?;
        }
        installer::fetch_program(
            workspace,
            &mut incoming,
            &manifest,
            check,
            ArtifactDownloadPolicy::strict(),
        )
        .await
        .map_err(|e| e.to_string())?;
        installer::finalize_install(workspace, &incoming, &manifest, replace, check)
            .map_err(|e| e.to_string())
    }
    .await;
    let dir = published.inspect_err(|_| installer::discard_incoming(workspace, &incoming))?;
    match manifest.skill_folder(&dir) {
        Some(folder) => agent::install_skill_folder(workspace, &manifest.id, &folder).map(drop),
        None if replace => agent::remove_skill_folder(workspace, &manifest.id),
        None => Ok(()),
    }
    .map_err(|e| {
        format!(
            "{} is installed, but its skill folder was not set up: {e}",
            manifest.id
        )
    })?;
    println!(
        "Installed {} {} into {}",
        manifest.id,
        manifest.version,
        dir.display()
    );
    Ok(())
}

/// The playbooks and installed plugins screening refused, each with why. A plugin is named
/// `plugin:<id>`, which no playbook id can be.
fn blocked_skills(workspace: &Path) -> Vec<(String, plugins::AdmissionError)> {
    agent::screen_playbook_skills(Some(workspace))
        .into_iter()
        .filter_map(|s| s.blocked.map(|reason| (s.skill.id, reason)))
        .chain(
            plugins::actions::blocked_installed(workspace)
                .into_iter()
                .map(|(id, reason)| (format!("plugin:{id}"), reason)),
        )
        .collect()
}

/// `penta-cli skill blocked`.
fn list_blocked_skills(workspace: &Path) -> Result<(), String> {
    load_manifest(&WorkspaceLayout::from_root(workspace)).map_err(|e| e.to_string())?;
    let blocked = blocked_skills(workspace);
    if blocked.is_empty() {
        println!("No playbook or plugin is blocked.");
    }
    for (id, reason) in blocked {
        println!("{id}: {reason}");
    }
    Ok(())
}

/// `penta-cli skill allow`: record the operator's override of one blocked playbook.
fn allow_blocked_skill(id: &str, workspace: &Path) -> Result<(), String> {
    let layout = WorkspaceLayout::from_root(workspace);
    load_manifest(&layout).map_err(|e| e.to_string())?;
    let (_, reason) = blocked_skills(workspace)
        .into_iter()
        .find(|(skill, _)| skill == id)
        .ok_or_else(|| format!("no blocked playbook or plugin '{id}'"))?;
    let store = open_store(&layout.db_file)?;
    agent::admission_records()
        .ok_or("no home folder to keep the override in")?
        .allow_blocked(workspace, &store, &reason)
        .map_err(|e| e.to_string())?;
    println!("Allowed despite: {reason}");
    Ok(())
}

/// `penta-cli plugin sign`: write `penta.sig` for the files an install of `bundle` publishes.
fn sign_plugin_bundle(bundle: &Path, key_id: &str, key_file: &Path) -> Result<(), String> {
    let (manifest, _) = PluginManifest::load_from_dir(bundle).map_err(|e| e.to_string())?;
    let seed = Zeroizing::new(
        fs::read_to_string(key_file)
            .map_err(|e| format!("cannot read {}: {e}", key_file.display()))?,
    );
    let key = SigningKeyPair::from_seed_hex(&seed)
        .map_err(|e| format!("{} is not a 32-byte hex seed: {e}", key_file.display()))?;
    plugins::provenance::sign_bundle(bundle, &manifest, key_id, &key).map_err(|e| e.to_string())?;
    println!(
        "Signed {} {} as '{key_id}' (public key {})",
        manifest.id,
        manifest.version,
        key.public_key_hex()
    );
    Ok(())
}

/// `penta-cli plugin sign-registry`, run by the release workflow.
fn sign_registry_file(file: &Path) -> Result<(), String> {
    const KEY_VAR: &str = "PENTA_REGISTRY_SIGNING_KEY";
    let seed = Zeroizing::new(
        std::env::var(KEY_VAR).map_err(|_| format!("{KEY_VAR} holds no signing key"))?,
    );
    let key = SigningKeyPair::from_seed_hex(&seed)
        .map_err(|e| format!("{KEY_VAR} is not a 32-byte hex seed: {e}"))?;
    let key_id = plugins::sign_registry(file, &key).map_err(|e| e.to_string())?;
    println!("Signed {} as '{key_id}'", file.display());
    Ok(())
}

/// Name on stderr what a secret scan did not read.
fn warn_not_read(skipped: &[SkippedPath]) {
    for SkippedPath { path, why } in skipped {
        eprintln!(
            "warning: {} was not read: {}",
            printable(&path.to_string_lossy()),
            printable(why)
        );
    }
}

/// How `command` works in the workspace it writes.
fn entry(command: &Commands) -> Entry {
    match command {
        Commands::Mcp { .. }
        | Commands::Replay { .. }
        | Commands::Retest { .. }
        | Commands::Agent(_)
        | Commands::Script { .. }
        | Commands::AiTest(_)
        | Commands::Ingest { .. }
        | Commands::ImportApi { .. } => Entry::Guest,
        // Deletes or replaces the database, or writes more than others could wait for.
        Commands::Storage { .. } | Commands::ImportHar { .. } | Commands::ImportBurp { .. } => {
            Entry::Alone
        }
        _ => Entry::Main,
    }
}

/// The workspace's locks as `entry` takes them (see [`policy::lock_workspace`]).
fn lock(dir: &Path, entry: Entry) -> Result<WorkspaceHold, String> {
    policy::lock_workspace(dir, "the penta command line", entry).map_err(|e| e.to_string())
}

/// An error when the folder `dir` is no workspace: a command run in the wrong folder must not
/// make an empty one there and work on that.
fn require_workspace(dir: &Path) -> Result<(), String> {
    let is_one = |dir: &Path| {
        let layout = WorkspaceLayout::from_root(dir);
        layout.db_file.is_file() || layout.config_file.is_file()
    };
    if is_one(dir) {
        return Ok(());
    }
    let mut why = format!("'{}' is not a Penta workspace", dir.display());
    let inside = dir.join(".penta").join("workspace");
    if is_one(&inside) {
        why.push_str(&format!(". Its workspace is '{}'", inside.display()));
    }
    Err(why)
}

/// Enter the workspace in `dir`, leaving its database current. It is created or upgraded only
/// while nobody else is in the workspace.
fn enter(dir: &Path, entry: Entry) -> Result<WorkspaceHold, String> {
    let layout = WorkspaceLayout::from_root(dir);
    let db = &layout.db_file;
    // A database that cannot be read is left to the command, which says why.
    let stale = || matches!(WorkspaceStore::needs_upgrade(db), Ok(true));
    match entry {
        // Opens, and upgrades, what it works on by itself.
        Entry::Alone => lock(dir, entry),
        Entry::Main => {
            let hold = lock(dir, entry)?;
            // `init` writes the database of a new one itself.
            if db.is_file() || layout.config_file.is_file() {
                if hold.is_alone() {
                    if stale() {
                        drop(open_store(db)?);
                    }
                    // What is pending was left by processes that are gone. A database that
                    // cannot be written is the command's to report.
                    let _ = WorkspaceStore::interrupt_pending_at(db);
                } else if stale() {
                    return Err(format!(
                        "the workspace needs an upgrade first. {}",
                        policy::WorkspaceLockError::InUse {
                            workspace: dir.to_path_buf()
                        }
                    ));
                }
            }
            // With no database yet (`init`), guests wait: creating it is this command's.
            if db.is_file() {
                hold.let_guests_in().map_err(|e| e.to_string())?;
            }
            Ok(hold)
        }
        Entry::Guest => {
            let hold = lock(dir, entry)?;
            if !stale() {
                return Ok(hold);
            }
            drop(hold);
            let refused = match lock(dir, Entry::Alone) {
                Ok(_alone) => {
                    drop(open_store(db)?);
                    None
                }
                Err(why) => Some(why),
            };
            // Another guest may have been the one to upgrade it.
            let hold = lock(dir, entry)?;
            match refused {
                Some(why) if stale() => Err(format!(
                    "the workspace needs an upgrade, which nothing else may be using it for: {why}"
                )),
                _ => Ok(hold),
            }
        }
    }
}

/// Open the database for a command that only reads, beside whoever writes it. One that is
/// missing or needs an upgrade is first upgraded alone.
fn open_reader(layout: &WorkspaceLayout) -> Result<WorkspaceStore, String> {
    if layout.db_file.is_file() {
        match WorkspaceStore::open_read_only(&layout.db_file) {
            Err(domain::StoreError::NeedsUpgrade) => {}
            opened => {
                return opened.inspect(move_secrets_out).map_err(|e| e.to_string());
            }
        }
    } else if !layout.root.is_dir() {
        return Err(format!(
            "workspace directory '{}' does not exist",
            layout.root.display()
        ));
    }
    require_workspace(&layout.root)?;
    let _alone = lock(&layout.root, Entry::Alone)?;
    drop(open_store(&layout.db_file)?);
    WorkspaceStore::open_read_only(&layout.db_file).map_err(|e| e.to_string())
}

/// `penta-cli gate`: the findings of a workspace, or an eval report, against a limit.
fn run_gate(args: GateArgs) -> Result<ExitCode, String> {
    let GateArgs {
        workspace,
        fail_on,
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
    } = args;
    if eval_report.is_some() && eval_report_pos.is_some() {
        return Err("cannot specify both --eval-report and a positional report path".to_string());
    }
    let eval_report_path = eval_report.or(eval_report_pos);
    let has_eval_flags = eval_report_path.is_some()
        || max_asr.is_some()
        || min_pass_rate.is_some()
        || min_samples.is_some()
        || max_inconclusive_rate.is_some()
        || baseline_report.is_some();
    let has_severity_flags =
        workspace.is_some() || fail_on.is_some() || include_resolved || lane.is_some();

    if has_eval_flags && has_severity_flags {
        return Err(
            "cannot combine workspace severity gate flags (--workspace/--fail-on/--include-resolved/--lane) with eval gate flags (--eval-report/--max-asr/--min-pass-rate/--min-samples/--max-inconclusive-rate/--baseline-report)"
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

    let findings = load_findings_for_gate(&workspace).map_err(|e| e.to_string())?;
    let report = evaluate_severity_gate(
        &findings,
        fail_on,
        include_resolved,
        lane.unwrap_or_default(),
    );
    if as_json {
        let text = serde_json::to_string_pretty(&report.to_json()).map_err(|e| e.to_string())?;
        println!("{text}");
    } else {
        println!("{}", report.render_summary());
    }
    let code = u8::try_from(report.exit_code).unwrap_or(2);
    Ok(ExitCode::from(code))
}

async fn execute_with_exit(cli: Cli) -> Result<ExitCode, String> {
    // Held until the command ends.
    let _hold = match writer_workspace(&cli.command) {
        // `init` of a workspace that is there already follows the same rule as any command.
        Some(Writes::Creates(dir)) => Some(enter(dir, Entry::Main)?),
        Some(Writes::Existing(dir)) if dir.is_dir() => {
            // Refused before the locks, which would leave files in any folder.
            if !matches!(
                cli.command,
                // Any folder of text.
                Commands::SearchFiles { .. }
                    // For a workspace whose database is gone or older.
                    | Commands::Storage {
                        action: StorageCommands::Restore { .. } | StorageCommands::Salvage { .. }
                    }
            ) {
                require_workspace(dir)?;
            }
            Some(enter(dir, entry(&cli.command))?)
        }
        // A folder that is not there is the command's own error.
        Some(Writes::Existing(_)) | None => None,
    };
    let result: Result<(), String> = match cli.command {
        Commands::Tries {
            workspace,
            host,
            json: as_json,
            all,
            reject,
            confirm,
        } => {
            let layout = WorkspaceLayout::from_root(&workspace);
            let judged = match reject.map(|n| (n, false)).or(confirm.map(|n| (n, true))) {
                Some((link, holds)) => tries_cmd::judge(&layout, link, holds),
                None => Ok(()),
            };
            judged
                .and_then(|()| open_reader(&layout))
                .and_then(|store| tries_cmd::run(&store, host.as_deref(), as_json, all))
        }
        Commands::Js {
            workspace,
            host,
            json: as_json,
        } => {
            let layout = WorkspaceLayout::from_root(&workspace);
            open_reader(&layout).and_then(|store| js_cmd::run(&store, &layout, &host, as_json))
        }
        Commands::Review(args) => return review_cmd::run(&args),
        Commands::Version => {
            println!("penta-cli {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        Commands::Init {
            dir,
            scopes,
            passive_only,
            local_only,
        } => {
            let name = dir
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("workspace");
            let layout = WorkspaceLayout::from_root(&dir);
            let existing = if layout.config_file.exists() {
                Some(load_manifest(&layout).map_err(|e| e.to_string())?)
            } else {
                None
            };
            match &existing {
                Some(manifest) => {
                    if let Some(host) = scopes.iter().find(|h| !manifest.scope.allow.contains(h)) {
                        return Err(format!(
                            "this workspace exists and does not allow '{}'. Add it under \
                             `scope: allow:` in {}",
                            printable(host),
                            layout.config_file.display()
                        ));
                    }
                }
                None => policy::check_host_entries(&scopes, &[]).map_err(|e| e.to_string())?,
            }
            let is_new = existing.is_none() && !layout.db_file.exists();
            let layout = domain::workspace::init_workspace_with_passive_lock(
                &dir,
                name,
                &scopes,
                passive_only,
            )
            .map_err(|e| e.to_string())?;
            if is_new {
                host::forget_deleted_workspace(&layout);
            }
            if let Some(mut manifest) = existing
                && passive_only
                && !manifest.scope.passive_only_lock
            {
                manifest.scope.passive_only_lock = true;
                domain::set_manifest_scope(&layout, &manifest.scope).map_err(|e| e.to_string())?;
            }
            let locked = load_manifest(&layout)
                .map_err(|e| e.to_string())?
                .scope
                .passive_only_lock;
            let store = open_store(&layout.db_file)?;
            if local_only {
                store.set_local_only(true).map_err(|e| e.to_string())?;
            }
            println!("Initialized Penta workspace at {}", layout.root.display());
            println!("  config: {}", layout.config_file.display());
            println!("  db:     {}", layout.db_file.display());
            println!("  notes:  {}", layout.notes_file.display());
            if locked {
                println!("  safety: passive_only_lock=true (NIST SP 800-82)");
            }
            if store.local_only().on {
                println!("  data:   kept local (penta-cli local-only)");
            }
            Ok(())
        }
        Commands::Hook { action } => traffic_cmd::hook(action),
        Commands::Script { action } => script_cmd::run(action).await,
        Commands::AiTest(args) => ai_test_cmd::run(args).await,
        Commands::HostRule { action } => traffic_cmd::host_rule(action),
        Commands::LocalOnly { workspace, action } => local_cmd::run(&workspace, action),
        Commands::Scope { action } => scope_cmd::run(action),
        Commands::ModelLog {
            workspace,
            limit,
            refused,
            json,
        } => local_cmd::log(&workspace, limit, refused, json),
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
            LabCommands::Start { port } => {
                let running = start_practice_lab(port).await.map_err(|e| e.to_string())?;
                println!(
                    "Penta Practice Lab listening on {} (127.0.0.1 loopback only)",
                    running.base_url()
                );
                println!("Press Ctrl+C to stop.");
                let serving = until_stopped().await;
                running.shutdown();
                drop(serving);
                Ok(())
            }
        },
        Commands::Proxy {
            workspace,
            listen,
            reset_settings,
            vault,
            keyfile_passphrase_env,
        } => {
            if reset_settings {
                let layout = WorkspaceLayout::from_root(&workspace);
                load_manifest(&layout).map_err(|e| e.to_string())?;
                let store = open_store(&layout.db_file)?;
                proxy::ListenerSettings::reset(&store)?;
                println!(
                    "Proxy settings reset. Certificates of targets need not verify, every host in \
                     scope is decrypted, and there is no upstream proxy, client certificate or \
                     host override. Listener address, ports, time limits and TLS versions are the \
                     defaults."
                );
                return Ok(ExitCode::SUCCESS);
            }
            let listen_addr = validate_loopback_listen_addr(&listen)?;
            let layout = WorkspaceLayout::from_root(&workspace);
            let manifest = load_manifest(&layout).map_err(|e| e.to_string())?;
            let store = open_store(&layout.db_file)?;
            let blobs = BlobStore::for_workspace(&layout).map_err(|e| e.to_string())?;
            let bus = EventBus::new();
            let mut events = bus.subscribe();
            let policy = sending_scope(&layout, &manifest, &store)?;
            let (controls, pacer) = traffic_cmd::controls(&store, &bus, &layout.root)?;
            let mut options = ProxyStartOptions::default()
                .with_pipeline(controls)
                .with_announce_in(layout.root.clone());
            // Without one the CA lasts this run only and is written nowhere.
            match proxy::shared_ca_dir() {
                Ok(dir) => options = options.with_ca_dir(dir),
                Err(why) => eprintln!(
                    "warning: the CA is not kept, so clients have to trust a new one each run: {why}"
                ),
            }
            if vault {
                let secrets =
                    open_workspace_vault(&layout, &store, keyfile_passphrase_env.as_deref())?;
                options = options.with_vault(AgentVaultBroker::new(secrets));
            }
            let recording = recording_notes::watch(store.clone());
            let watched = store.clone();
            let backups = backup_cmd::watch(store.clone(), layout.db_file.clone());
            let running = start_proxy_with_options(
                ProxyConfig {
                    listen_addr: listen_addr.to_string(),
                    ..ProxyConfig::default()
                },
                policy,
                store,
                blobs,
                bus,
                &manifest.name,
                options,
            )
            .await
            .map_err(|e| e.to_string())?;
            println!("Penta MITM Proxy listening on http://{}", running.addr);
            if vault {
                println!(
                    "Vault handles are filled for clients set to {}. The key is new each run; do \
                     not give it to a browser, or the pages it opens could use your secrets.",
                    running.vault_url()
                );
            }
            println!("Press Ctrl+C to stop.");
            // Why there is no traffic, said once for each host.
            let reporting = tokio::spawn(async move {
                let mut told = std::collections::HashSet::new();
                loop {
                    match events.recv().await {
                        Ok(event) if event.payload.get("tls_refused").is_some() => {
                            let host = format!(
                                "{}:{}",
                                event.payload["host"].as_str().unwrap_or_default(),
                                event.payload["port"]
                            );
                            if told.insert(host.clone()) {
                                println!(
                                    "{}. Nothing from it is recorded: trust the CA (http://{} \
                                     through the proxy), or add {host} to the TLS pass-through \
                                     hosts.",
                                    event.summary,
                                    proxy::ca::CA_DOWNLOAD_HOST
                                );
                            }
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                        Ok(_) | Err(_) => {}
                    }
                }
            });
            let serving = until_stopped().await;
            reporting.abort();
            for refusal in running.tls_refusals() {
                println!(
                    "{} refused Penta's certificate for {} {} time(s) ({})",
                    refusal.client,
                    refusal.passthrough_pattern(),
                    refusal.count,
                    refusal.reason
                );
            }
            running.shutdown().await;
            drop(serving);
            recording.abort();
            backups.abort();
            traffic_cmd::print_host_figures(&pacer);
            recording_notes::summarize(&watched);
            Ok(())
        }
        Commands::Plugin { action } => match action {
            PluginCommands::List { registry } => {
                let reg = open_plugin_registry(registry)?;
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
                let reg = open_plugin_registry(registry)?;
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
                let defs = plugins::luau_types::generate_luau_type_defs();
                if let Some(path) = out {
                    std::fs::write(&path, defs.as_bytes()).map_err(|e| e.to_string())?;
                    println!("Wrote Luau type definitions to {}", path.display());
                } else {
                    print!("{defs}");
                }
                Ok(())
            }
            PluginCommands::Install {
                bundle,
                workspace,
                allow_unsigned_local,
                replace,
            } => install_plugin_bundle(&bundle, &workspace, allow_unsigned_local, replace).await,
            PluginCommands::SignRegistry { file } => sign_registry_file(&file),
            PluginCommands::Sign {
                bundle,
                key_id,
                key_file,
            } => sign_plugin_bundle(&bundle, &key_id, &key_file),
        },
        Commands::Skill { action } => match action {
            SkillCommands::Blocked { workspace } => list_blocked_skills(&workspace),
            SkillCommands::Allow { id, workspace } => allow_blocked_skill(&id, &workspace),
        },
        Commands::Mcp { action } => match action {
            McpCommands::Serve {
                workspace,
                proxy_url,
                source,
                allowed,
            } => serve_mcp_stdio(&workspace, proxy_url, source.as_deref(), &allowed).await,
        },
        Commands::Export {
            workspace,
            format,
            out,
            no_redact,
            fail_on,
        } => {
            validate_workspace_and_sqlite(&workspace).map_err(|e| e.to_string())?;
            let layout = WorkspaceLayout::from_root(&workspace);
            let manifest = load_manifest(&layout).map_err(|e| e.to_string())?;
            let store = open_reader(&layout)?;
            if no_redact {
                eprintln!(
                    "warning: --no-redact: the export holds secrets and personal data as recorded"
                );
            }
            if format == ExportFormat::Har {
                let mut stdout = io::stdout().lock();
                let sink = out
                    .as_deref()
                    .map_or(HarOut::Stream(&mut stdout), HarOut::File);
                let (redacted, _) = export_har(&layout, &store, sink, no_redact, Vec::new())?;
                if let Some(out_path) = out {
                    println!(
                        "Exported report to {} ({redacted} secret/PII item(s) auto-redacted)",
                        out_path.display()
                    );
                }
                return fail_on_breach(&store, fail_on);
            }
            let (report, redacted_count) = render_workspace_export(
                &layout,
                &manifest.name,
                scope_policy_from_manifest(&manifest).allow_hosts(),
                &store,
                format,
                no_redact,
                Vec::new(),
            )?;
            let printed = write_export(&report, out.as_deref())?;
            if let Some(rendered) = printed {
                if format == ExportFormat::Pdf {
                    // Byte for byte: a newline more is not the report.
                    print!("{rendered}");
                } else {
                    println!("{rendered}");
                }
            } else if let Some(out_path) = out {
                if redacted_count > 0 {
                    println!(
                        "Exported report to {} ({redacted_count} secret/PII item(s) auto-redacted)",
                        out_path.display()
                    );
                } else {
                    println!("Exported report to {}", out_path.display());
                }
            }
            return fail_on_breach(&store, fail_on);
        }
        Commands::Retest {
            workspace,
            finding,
            verdict,
            status_code,
            notes,
            json: as_json,
        } => {
            let layout = WorkspaceLayout::from_root(&workspace);
            let store = open_guest_store(&layout.db_file)?;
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
                        given_by: VerdictBy::Person,
                    },
                    Some(&bus),
                )
                .map_err(|e| e.to_string())?;
            if as_json {
                let text = serde_json::to_string_pretty(&outcome).map_err(|e| e.to_string())?;
                println!("{text}");
            } else {
                println!(
                    "Recorded retest #{} for {}: {} [verdict={}] status: {} -> {}",
                    outcome.retest_id,
                    outcome.finding_id,
                    outcome.verdict.words(),
                    outcome.verdict,
                    outcome.previous_status,
                    outcome.new_status
                );
                if let Some(step) = outcome.verdict.next_step() {
                    println!("{step}");
                }
                // A person's retest applies to everything but a duplicate.
                if outcome.previous_status == "duplicate" && outcome.verdict.next_step().is_none() {
                    println!("Nothing was applied: the finding is a duplicate and stays one.");
                }
            }
            Ok(())
        }
        Commands::Search {
            workspace,
            query: None,
            filter,
            column,
            values,
            csv,
            limit,
        } => {
            let layout = WorkspaceLayout::from_root(&workspace);
            let manifest = load_manifest(&layout).map_err(|e| e.to_string())?;
            let blobs = BlobStore::for_workspace(&layout).map_err(|e| e.to_string())?;
            let store =
                open_reader(&layout)?.with_body_reader(proxy::encoding::stored_body_reader(blobs));
            let scope = scope_policy(&layout, &manifest, &store)?;
            let redactor = csv.then(|| CliExportRedactor::new(Vec::new()));
            let mask = redactor
                .as_ref()
                .map(|r| move |text: &str| r.redact_csv(text).0);
            search_cmd::run(
                &store,
                &scope,
                &search_cmd::Options {
                    filter,
                    columns: &column,
                    values: values.as_deref(),
                    limit,
                },
                mask.as_ref().map(|m| m as &dyn Fn(&str) -> String),
            )
        }
        Commands::Search {
            workspace,
            query: Some(query),
            limit,
            ..
        } => {
            let layout = WorkspaceLayout::from_root(&workspace);
            let store = open_reader(&layout)?;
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
            let store = open_guest_store(&layout.db_file)?;
            let blobs = BlobStore::for_workspace(&layout).map_err(|e| e.to_string())?;
            let bus = EventBus::new();
            let policy = sending_scope(&layout, &manifest, &store)?;
            let req = ReplayRequest {
                method,
                url,
                headers: hdr_map,
                body: body.unwrap_or_default().into_bytes(),
            };
            let (controls, _) = traffic_cmd::controls(&store, &bus, &layout.root)?;
            let options = ReplayOptions {
                blobs: Some(&blobs),
                bus: Some(&bus),
                pipeline: Some(&controls),
                foreign_host: ForeignHost::Typed,
                login: proxy::LoginUse::Rules,
                ..ReplayOptions::default()
            };
            // Passwords a login saved before they were kept apart from its steps.
            proxy::seal_stored_logins(&store)?;
            let resp = replay_with_options(&req, &policy, &store, options)
                .await
                .map_err(|e| e.to_string())?;
            println!(
                "HTTP {} ({}ms · recorded traffic #{})\n{}",
                resp.status_code, resp.duration_ms, resp.traffic_id, resp.body_utf8
            );
            let row = store
                .get_traffic_by_id(resp.traffic_id)
                .map_err(|e| e.to_string())?;
            if let Some(note) = row.map(|r| r.state_reason).filter(|r| !r.is_empty()) {
                eprintln!("note: {note}");
            }
            Ok(())
        }
        Commands::ImportHar {
            workspace,
            file,
            json,
        } => execute_import_cmd(&workspace, &file, json, Source::Har),
        Commands::ImportApi {
            workspace,
            file,
            base_url,
            json,
        } => execute_import_api_cmd(&workspace, &file, base_url.as_deref(), json),
        Commands::ImportBurp {
            workspace,
            file,
            apply_scope,
            json,
        } => execute_import_burp_cmd(&workspace, &file, apply_scope, json),
        Commands::VerifyIntegrity { workspace } => {
            let layout = WorkspaceLayout::from_root(&workspace);
            let store = open_reader(&layout)?;
            let blobs = BlobStore::for_workspace(&layout).map_err(|e| e.to_string())?;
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
        Commands::Agent(AgentArgs {
            workspace,
            objective,
            provider,
            base_url,
            model,
            small_model,
            api_key_env,
            session_id,
            replay_session,
            allowed,
        }) => {
            let layout = WorkspaceLayout::from_root(&workspace);
            let store = open_guest_store(&layout.db_file)?;
            let blobs = BlobStore::for_workspace(&layout).map_err(|e| e.to_string())?;
            let bus = EventBus::new();
            let vault = AgentVaultBroker::ephemeral().with_mask_key(plugins::mask_key(&workspace));
            warn_inactive_grants(&store, &workspace);
            let scope = live_scope(&layout, &store);
            let policy = scope()?;
            // Runs beside each other must not interleave their turns in one session.
            let sid = session_id.unwrap_or_else(|| {
                let started = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default();
                format!("agent-cli-{}-{}", started.as_millis(), std::process::id())
            });
            eprintln!("Session: {sid}");
            let mut cfg = AutonomousConfig::new(sid);
            let mut options = AutonomousRunOptions {
                grants: allowed.grants(&policy)?,
                pacer: Some(traffic_cmd::controls(&store, &bus, &layout.root)?.1),
                controls: Some(traffic_cmd::unpaced(&store, &bus, &layout.root)),
                scope: Some(Arc::new(scope)),
                ..AutonomousRunOptions::default()
            };
            let ctx = AutonomousContext {
                logins: &agent::RunLogins::default(),
                policy: &policy,
                store: &store,
                blobs: Some(&blobs),
                bus: &bus,
                vault: &vault,
                proxy: None,
            };

            let summary = if let Some(replay_id) = replay_session {
                cfg.record_turns = false;
                let replay =
                    ReplayLlmBackend::from_store(&store, &replay_id).map_err(|e| e.to_string())?;
                run_autonomous_loop_with_options(&replay, &cfg, &objective, &ctx, &options)
                    .await
                    .map_err(|e| e.to_string())?
            } else {
                let kind = match provider.to_ascii_lowercase().as_str() {
                    "anthropic" => LlmProviderKind::Anthropic,
                    "ollama" => LlmProviderKind::Ollama,
                    _ => LlmProviderKind::OpenAiCompatible,
                };
                let api_key = api_key_env.and_then(|env_name| std::env::var(env_name).ok());
                let gate = agent::ModelGate::for_workspace(&store, "agent", cfg.session_id.clone());
                let backend = |model| {
                    HttpLlmBackend::new(
                        ModelProfile {
                            id: "cli".to_string(),
                            provider: kind,
                            base_url: base_url.clone(),
                            model,
                            limits_override: None,
                        },
                        api_key.clone(),
                        gate.clone(),
                    )
                };
                options.small_backend =
                    small_model.map(|model| Arc::new(backend(model)) as Arc<dyn agent::LlmBackend>);
                let backend = backend(model);
                run_autonomous_loop_with_options(&backend, &cfg, &objective, &ctx, &options)
                    .await
                    .map_err(|e| e.to_string())?
            };
            // A run cut short is not a finished one.
            if interrupted().is_some() || STARTED.is_stopped() {
                return Err(format!(
                    "The agent was interrupted after {} turn(s), {} tool call(s), {} verified finding(s).",
                    summary.turns_executed,
                    summary.tool_calls_executed,
                    summary.verified_findings.len()
                ));
            }
            // Only a run that ended by itself with an answer is a finished one.
            let cut_short = match summary.stop_reason {
                StopReason::Answered | StopReason::GoalAchieved => None,
                StopReason::GoalImpossible => Some("found its goal impossible"),
                StopReason::TurnLimit => Some("stopped at the turn limit before it finished"),
                StopReason::Cancelled => Some("was stopped before it finished"),
                StopReason::CutOff => {
                    Some("was cut off: the model's last reply hit its output limit")
                }
            };
            println!(
                "{} {} turn(s), {} tool call(s), {} verified finding(s).",
                if cut_short.is_none() {
                    "Agent finished in"
                } else {
                    "Agent ran"
                },
                summary.turns_executed,
                summary.tool_calls_executed,
                summary.verified_findings.len()
            );
            println!("{}", summary.final_answer);
            cut_short.map_or(Ok(()), |why| Err(format!("The agent {why}.")))
        }
        Commands::Trust {
            workspace,
            accept,
            all,
        } => trust_command(&workspace, &accept, all),
        Commands::Protect { action } => match action {
            ProtectCommands::Scan {
                path,
                json: as_json,
                fail_on_hit,
            } => {
                let scanner = SecretScanner::new();
                let PathScan { hits, skipped } = scanner
                    .scan_path(&path, None, None)
                    .map_err(|e| e.to_string())?;
                warn_not_read(&skipped);
                if as_json {
                    let text = serde_json::to_string_pretty(&hits).map_err(|e| e.to_string())?;
                    println!("{text}");
                } else if hits.is_empty() {
                    println!(
                        "No secrets or PII detected in {}{}",
                        if skipped.is_empty() {
                            ""
                        } else {
                            "what was read of "
                        },
                        path.display()
                    );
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
                if fail_on_hit && !skipped.is_empty() {
                    return Err(format!(
                        "secret/PII protection gate failed: {} file(s) or folder(s) were not read",
                        skipped.len()
                    ));
                }
                Ok(())
            }
            ProtectCommands::Redact { file, out } => {
                let raw = read_bounded_utf8_file(&file, MAX_REDACT_FILE_BYTES)?;
                let (redacted, count) = SecretScanner::new().redact_safe_file(&file, &raw);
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
                let PathScan { hits, skipped } = SecretScanner::new()
                    .scan_path(&path, None, None)
                    .map_err(|e| e.to_string())?;
                warn_not_read(&skipped);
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
                let store = open_store(&layout.db_file)?;
                let blobs = BlobStore::for_workspace(&layout).ok();
                let bus = EventBus::new();
                let vault =
                    AgentVaultBroker::ephemeral().with_mask_key(plugins::mask_key(&workspace));
                let policy = sending_scope(&layout, &manifest, &store)?;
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
                for step in state.node_records.values() {
                    // What the scan did not read is told here and nowhere else.
                    if step.kind == WorkflowNodeKind::ProtectScan
                        && step.status == NodeExecutionStatus::Completed
                    {
                        println!("  {}: {}", step.node_id, printable(&step.summary));
                    }
                }
                if matches!(
                    state.status,
                    WorkflowRunStatus::Failed | WorkflowRunStatus::Blocked
                ) {
                    let why = state
                        .node_records
                        .values()
                        .find(|step| {
                            matches!(
                                step.status,
                                NodeExecutionStatus::Failed | NodeExecutionStatus::Blocked
                            )
                        })
                        .map_or_else(
                            || "no step says why".to_string(),
                            |step| format!("step '{}': {}", step.node_id, step.summary),
                        );
                    return Err(format!("the workflow did not finish: {}", printable(&why)));
                }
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
                let store = open_store(&layout.db_file)?;
                let blobs = BlobStore::for_workspace(&layout).ok();
                let bus = EventBus::new();
                let policy = sending_scope(&layout, &manifest, &store)?;
                let hdr_map = parse_cli_headers(&headers)?;
                let req = ReplayRequest {
                    method,
                    url,
                    headers: hdr_map,
                    body: body.unwrap_or_default().into_bytes(),
                };
                let config = RaceConfig {
                    foreign_host: ForeignHost::Typed,
                    ..RaceConfig::default()
                };
                let report = run_race_burst_with_config(
                    &req,
                    count,
                    &config,
                    &policy,
                    &store,
                    blobs.as_ref(),
                    Some(&bus),
                )
                .await
                .map_err(|e| e.to_string())?;
                let text = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?;
                println!("{text}");
                if report.attempts.iter().all(|a| a.status_code == 0) {
                    return Err("no request was answered".to_string());
                }
                // An error beside a status: the request was answered but not recorded, unless
                // the error is that the answer was cut.
                let unrecorded = report
                    .attempts
                    .iter()
                    .filter(|a| a.error.is_some() && a.status_code != 0 && !a.cut)
                    .count();
                if unrecorded > 0 {
                    return Err(format!(
                        "{unrecorded} request(s) were sent but History could not record them in full"
                    ));
                }
                Ok(())
            }
            WorkflowCommands::CbomTls {
                workspace,
                host,
                port,
            } => {
                let layout = WorkspaceLayout::from_root(&workspace);
                let manifest = load_manifest(&layout).map_err(|e| e.to_string())?;
                let store = open_reader(&layout)?;
                let policy = sending_scope(&layout, &manifest, &store)?;
                let upstream = Upstream::load(&store)?;
                let inspection = probe_tls_endpoint_cbom(&host, port, &policy, &upstream)
                    .await
                    .map_err(|e| e.to_string())?;
                let text = serde_json::to_string_pretty(&inspection).map_err(|e| e.to_string())?;
                println!("{text}");
                Ok(())
            }
        },
        Commands::Suite { action } => match action {
            SuiteCommands::List { registry } => {
                let reg = open_plugin_registry(registry)?;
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
            json: as_json,
        } => execute_ingest_cmd(&workspace, format, &input, as_json),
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
        Commands::Gate(args) => return run_gate(args),
        Commands::Describe { json } => describe_cmd::run_describe(json),
        Commands::Re { command } => re_cmd::run(&command),
        Commands::ReQuery {
            binary,
            kind,
            offset,
            limit,
            min_len,
            json,
        } => describe_cmd::run_re_query(&binary, &kind, offset, limit, min_len, json),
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
                if found.bodies_left_out {
                    println!("Recorded bodies are not searched here: use `penta-cli search`.");
                }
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
        Commands::Stop { workspace } => stop_everything(workspace.as_deref()).await,
        Commands::Docs { query } => {
            let topics: &[(&str, &str)] = &[
                (
                    "policy",
                    "All network, filesystem, SSH, and shell paths flow through `penta-policy` (fail-closed scope + passive-only lock).",
                ),
                (
                    "plugins",
                    "Run `penta-cli plugin list|search|types` for declarative Tier 0-3 tools and sandboxed Luau workers gated by the capabilities they declare.",
                ),
                (
                    "lenses",
                    "Run `penta-cli ctl lenses` to view built-in Security Command Lenses (nmap, httpx, nuclei, ffuf, dig, curl, openssl, git, jq, ss/lsof).",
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
                    "search-files",
                    "Run `penta-cli search-files --workspace <dir> --query <q>` for workspace-confined search & dry-run/apply replace.",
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

/// The lines of `reader`, read on a thread of its own: a wait for input must not hold up a
/// stop, and a thread left in that wait does not hold up the process's exit.
fn input_lines<R: BufRead + Send + 'static>(
    mut reader: R,
) -> Result<tokio::sync::mpsc::Receiver<io::Result<BoundedLine>>, String> {
    let (send, lines) = tokio::sync::mpsc::channel(1);
    std::thread::Builder::new()
        .name("penta-mcp-input".to_string())
        .spawn(move || {
            loop {
                let line = read_bounded_line(&mut reader, MCP_MAX_LINE_BYTES);
                let done = matches!(line, Ok(BoundedLine::Eof) | Err(_));
                if send.blocking_send(line).is_err() || done {
                    break;
                }
            }
        })
        .map_err(|e| e.to_string())?;
    Ok(lines)
}

async fn serve_mcp_stream<R: BufRead + Send + 'static, W: Write>(
    reader: R,
    mut writer: W,
    ctx: &McpWriteContext<'_>,
    mut re: Option<&mut ReSession>,
) -> Result<(), String> {
    let mut lines = input_lines(reader)?;
    while let Some(line) = lines.recv().await {
        let resp = match line.map_err(|e| e.to_string())? {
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
                        Ok(req) => match agent::ModelGate::outside_agent_refused(ctx.store) {
                            // The switch may have been turned on since this server started.
                            Some(why) if !matches!(req.method.as_str(), "initialize" | "ping") => {
                                json_rpc_error_response(req.id.clone(), -32000, why)
                            }
                            _ => {
                                handle_mcp_server_request_with_ctx(&req, re.as_deref_mut(), ctx)
                                    .await
                            }
                        },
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

/// Say on stderr which stored permissions do nothing here, and how to allow them. A command
/// with nobody to ask refuses what they would have covered.
fn warn_inactive_grants(store: &WorkspaceStore, workspace: &Path) {
    if let Some(problem) = domain::trust_problem() {
        eprintln!("warning: {problem}");
    }
    match store.inactive_grants() {
        Ok(grants) if grants.is_empty() => {}
        Ok(grants) => eprintln!(
            "warning: {} stored permission(s) in this workspace were not given on this machine \
             and are off. Nothing is sent to a host name whose override is among them. Review \
             them with: penta-cli trust --workspace {}",
            grants.len(),
            workspace.display()
        ),
        Err(err) => eprintln!("warning: could not check this workspace's permissions: {err}"),
    }
}

/// How `--accept` names a permission: the start of the digest of what was shown. Nothing from
/// the workspace is in it, so it is safe to paste into a shell.
fn grant_token(grant: &domain::InactiveGrant) -> &str {
    grant.digest.get(..16).unwrap_or(&grant.digest)
}

fn print_grants(grants: &[domain::InactiveGrant]) {
    for grant in grants {
        println!("{}\t{} {}", grant_token(grant), grant.id, grant.what);
        for line in &grant.content {
            println!("    | {line}");
        }
    }
}

fn trust_command(workspace: &Path, accept: &[String], all: bool) -> Result<(), String> {
    if let Some(problem) = domain::trust_problem() {
        return Err(problem);
    }
    let layout = WorkspaceLayout::from_root(workspace);
    let store = open_reader(&layout)?;
    let inactive = store.inactive_grants().map_err(|e| e.to_string())?;
    if !all && accept.is_empty() {
        if inactive.is_empty() {
            println!("Every stored permission of this workspace is allowed on this machine.");
        }
        print_grants(&inactive);
        // Scope is not switched off for a workspace from elsewhere, so whom it names is shown.
        let manifest = match load_manifest(&layout) {
            Ok(manifest) => manifest,
            // No scope, so nothing in it to show.
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(err) => return Err(format!("cannot read this workspace's scope: {err}")),
        };
        let hosts = scope_policy(&layout, &manifest, &store)?
            .allow_hosts()
            .join(", ");
        if !hosts.is_empty() {
            println!(
                "This workspace's scope lets Penta send to: {}",
                hosts.escape_debug()
            );
        }
        return Ok(());
    }
    let tokens: Vec<String> = if all {
        if inactive.is_empty() {
            return Ok(());
        }
        print_grants(&inactive);
        let stdin = io::stdin();
        if !stdin.is_terminal() {
            return Err(
                "--all asks before it allows anything and there is no terminal to ask \
                        on: name each one with --accept, as listed"
                    .to_string(),
            );
        }
        eprint!("Allow all {} of these? Type yes: ", inactive.len());
        let mut answer = String::new();
        stdin
            .read_line(&mut answer)
            .map_err(|e| format!("could not read the answer: {e}"))?;
        if answer.trim() != "yes" {
            return Err("nothing was allowed".to_string());
        }
        inactive
            .iter()
            .map(|g| grant_token(g).to_string())
            .collect()
    } else {
        accept.to_vec()
    };
    for token in &tokens {
        if !store.accept_grant(token).map_err(|e| e.to_string())? {
            return Err(format!(
                "no stored permission is '{token}': give the code that starts its line in the \
                 list, and list again if it has changed"
            ));
        }
        println!("Allowed {token}");
    }
    // A client certificate waits for its setting to be allowed before it can move. The headers of
    // a list of MCP servers do too, until the next command that opens the database to write.
    move_secrets_out(&store);
    proxy::seal_stored_logins(&store)?;
    Ok(())
}

async fn serve_mcp_stdio(
    workspace: &Path,
    proxy_url: Option<String>,
    source: Option<&Path>,
    allowed: &AllowFlags,
) -> Result<(), String> {
    let layout = WorkspaceLayout::from_root(workspace);
    let store = open_guest_store(&layout.db_file)?;
    warn_inactive_grants(&store, workspace);
    agent::ModelGate::admit_outside_agent(&store, "mcp serve", "").map_err(|e| e.to_string())?;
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
            Some(BlobStore::for_workspace(&layout).map_err(|e| e.to_string())?)
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => None,
        Err(err) => return Err(format!("failed to inspect blobs directory: {err}")),
    };
    let repo = source
        .map(ConfinedRepo::open)
        .transpose()
        .map_err(|e| format!("cannot open source folder: {e}"))?;
    let verifier = proof_verifier::ProofGateVerifier;
    let scope = live_scope(&layout, &store);
    let grants = allowed.grants(&scope()?)?;
    let ctx = McpWriteContext {
        scope: Box::new(scope),
        store: &store,
        blobs: blobs.as_ref(),
        repo,
        workspace: layout.root.clone(),
        proxy_url: proxy_url.or_else(|| std::env::var("PENTA_PROXY_URL").ok()),
        verifier: Some(&verifier),
        grants,
        docker: None,
        view: plugins::workspace_view(&layout.root),
        sessions: Arc::default(),
        // A server has no run to end, so its sign-ins are counted by the hour.
        budget: Arc::new(LoginBudget::hourly()),
        traffic: McpTraffic {
            pacer: Some(Arc::new(plugins::workspace_pacer(&store, &layout.root)?)),
            leases: Arc::new(StatefulLeaseRegistry::shared(&layout.root)),
        },
    };
    let stdin = io::BufReader::new(io::stdin());
    let stdout = io::stdout();
    let mut re = ReSession::new(workspace);
    serve_mcp_stream(stdin, stdout.lock(), &ctx, Some(&mut re)).await
}

/// How a command answers a Global Stop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stoppable {
    /// It does nothing that goes on, so it takes no part.
    No,
    /// Its work watches for the stop and ends by itself, recording what it did.
    Itself,
    /// It is dropped where it stands.
    Dropped,
}

fn stoppable(command: &Commands) -> Stoppable {
    match command {
        Commands::Agent(_)
        | Commands::Proxy { .. }
        // Its run is work of its own, which ends at a stop and says what it had done.
        | Commands::Script { .. }
        | Commands::AiTest(_)
        | Commands::Lab {
            action: LabCommands::Start { .. },
        } => Stoppable::Itself,
        Commands::Bench {
            action: BenchCommands::RunSuite(_),
        } => Stoppable::Itself,
        Commands::Replay { .. }
        | Commands::Retest { .. }
        | Commands::Workflow { .. }
        | Commands::Mcp { .. }
        | Commands::Bench { .. } => Stoppable::Dropped,
        _ => Stoppable::No,
    }
}

/// Taken before anything can ask this command to stop, so no request to stop is missed.
static STARTED: std::sync::LazyLock<policy::stop::Ticket> =
    std::sync::LazyLock::new(policy::stop::Ticket::now);

/// Serve until `penta-cli stop` or a signal asks for the end. The work returned says the server is
/// still up; drop it once it is down.
async fn until_stopped() -> policy::stop::Work {
    let serving = policy::stop::begin(policy::stop::WorkKind::CliCommand);
    STARTED.stopped().await;
    serving
}

/// The signal that asked this command to end, or 0.
static SIGNAL: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);

/// The signal that asked this command to end, if one did.
fn interrupted() -> Option<i32> {
    Some(SIGNAL.load(std::sync::atomic::Ordering::SeqCst)).filter(|signal| *signal != 0)
}

/// End the children and leave, as a process a signal ended.
fn end_now(signal: i32) -> ! {
    policy::stop::end_children();
    std::process::exit(128 + signal);
}

/// Answer Ctrl+C, `SIGTERM` and `SIGHUP`. Children run in groups of their own, so they are
/// ended here. A command that takes part in a stop is asked to stop and ends by itself; any
/// other, and any asked a second time, exits.
fn heed_termination(how: Stoppable) -> std::io::Result<()> {
    std::sync::LazyLock::force(&STARTED);
    let mut asked = false;
    policy::stop::on_termination(move |signal| {
        // Before anything ends: the command, returning because its work did, reads it.
        SIGNAL.store(signal, std::sync::atomic::Ordering::SeqCst);
        if asked || how == Stoppable::No {
            end_now(signal);
        }
        asked = true;
        std::thread::spawn(move || {
            let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            else {
                end_now(signal)
            };
            let report = runtime.block_on(policy::stop::stop_all(policy::stop::STOP_WAIT));
            if !report.running.is_empty() {
                end_now(signal);
            }
        });
    })
}

/// Run the command so that `penta-cli stop` and signals end what it is doing.
async fn execute_stoppable(cli: Cli) -> Result<ExitCode, String> {
    let how = stoppable(&cli.command);
    // Ending a server is how it is meant to end; anything else that a signal ends failed.
    let server = matches!(
        cli.command,
        Commands::Proxy { .. }
            | Commands::Lab {
                action: LabCommands::Start { .. }
            }
    );
    heed_termination(how).map_err(|e| format!("cannot watch for signals: {e}"))?;
    if how == Stoppable::No {
        return execute_with_exit(cli).await;
    }
    let endpoint = match host::stop::runtime_dir() {
        Some(dir) => host::stop::serve(&dir, "penta command line", |_| {}).await,
        None => Err(std::io::Error::other("there is no home folder")),
    };
    let endpoint = endpoint
        .inspect_err(|err| eprintln!("warning: `penta-cli stop` cannot reach this command: {err}"))
        .ok();
    let command = Box::pin(async {
        // A signal that arrived before the work was registered is not lost.
        if STARTED.is_stopped() {
            return Err(policy::stop::Stopped.to_string());
        }
        execute_with_exit(cli).await
    });
    let result = if how == Stoppable::Dropped {
        policy::stop::run(policy::stop::WorkKind::CliCommand, command)
            .await
            .unwrap_or_else(|stopped| Err(stopped.to_string()))
    } else {
        command.await
    };
    if let Some(endpoint) = endpoint {
        endpoint.finish().await;
    }
    match interrupted() {
        Some(signal) if !server => {
            if let Err(message) = result {
                eprintln!("error: {message}");
            }
            Ok(ExitCode::from(
                128_u8.saturating_add(signal.unsigned_abs() as u8),
            ))
        }
        _ => result,
    }
}

/// `penta-cli stop`.
async fn stop_everything(workspace: Option<&Path>) -> Result<(), String> {
    let dir = host::stop::runtime_dir().ok_or("there is no home folder")?;
    let processes = host::stop::stop_processes(&dir).await;
    if processes.is_empty() {
        println!("No running Penta process was found.");
    }
    for process in &processes {
        println!("{} (pid {}):", process.program, process.pid);
        if process.answered && process.stopped.is_empty() && process.running.is_empty() {
            println!("  nothing was running");
        }
        for what in &process.stopped {
            println!("  stopped: {what}");
        }
        for what in &process.running {
            println!("  still running: {what}");
        }
        for note in &process.notes {
            println!("  {note}");
        }
    }
    if let Some(workspace) = workspace {
        pause_saved_live_authz(workspace)?;
    }
    if processes
        .iter()
        .any(|p| !p.answered || !p.running.is_empty())
    {
        return Err("not everything stopped".to_string());
    }
    Ok(())
}

/// Turn off the saved live authorization checks of a workspace nothing holds; a process that
/// holds it has done so itself.
fn pause_saved_live_authz(workspace: &Path) -> Result<(), String> {
    let data = workspace.join(".penta").join("workspace");
    let root = if data.is_dir() { &data } else { workspace };
    let layout = WorkspaceLayout::from_root(root);
    if !layout.db_file.is_file() {
        return Err(format!("{} is not a Penta workspace", workspace.display()));
    }
    // A command that was just stopped may still be on its way out.
    let mut tries = 0;
    let lock = loop {
        match enter(root, Entry::Main) {
            Err(_) if tries < 20 => {
                tries += 1;
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            lock => break lock,
        }
    };
    let _writer = match lock {
        Ok(lock) => lock,
        Err(err) => {
            println!("Live authorization checks of this workspace were left to its holder: {err}");
            return Ok(());
        }
    };
    let store = open_store(&layout.db_file)?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX));
    if store.pause_live_authz(now).map_err(|e| e.to_string())? {
        println!("Turned off the saved live authorization checks of this workspace.");
    }
    Ok(())
}

/// Run `work` where commands run: on a thread and a runtime whose stacks hold the command tree.
/// Windows gives the main thread 1 MiB and a test thread has 2 MiB, which overflow in debug
/// builds when the full CLI is parsed and the top-level dispatch future is polled.
fn on_cli_stack<F>(work: impl FnOnce() -> F + Send + 'static) -> Result<F::Output, String>
where
    F: Future + 'static,
    F::Output: Send + 'static,
{
    const CLI_STACK_BYTES: usize = 8 * 1024 * 1024;
    std::thread::Builder::new()
        .name("penta-main".to_string())
        .stack_size(CLI_STACK_BYTES)
        .spawn(move || {
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .thread_stack_size(CLI_STACK_BYTES)
                .build()
                .map_err(|err| format!("failed to initialize async runtime: {err}"))?;
            Ok(runtime.block_on(Box::pin(work())))
        })
        .map_err(|err| format!("failed to spawn runtime thread: {err}"))?
        .join()
        .map_err(|_| "penta runtime thread panicked".to_string())?
}

fn main() -> ExitCode {
    host::diag::init("cli");
    let ran = on_cli_stack(|| async {
        let cli = Cli::parse();
        match Box::pin(execute_stoppable(cli)).await {
            Ok(code) => code,
            Err(msg) => {
                eprintln!("error: {msg}");
                host::diag::log(host::diag::AppLogLevel::Error, "cli", &msg);
                ExitCode::FAILURE
            }
        }
    });
    match ran {
        Ok(_) if out::lost() => {
            eprintln!("error: not all of the output could be written");
            ExitCode::FAILURE
        }
        Ok(code) => code,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use domain::init_workspace;

    /// Every test that parses or runs a [`Cli`] goes through here, for the stack it needs.
    fn as_a_command<F>(test: fn() -> F) -> Result<(), Box<dyn std::error::Error>>
    where
        F: Future<Output = Result<(), Box<dyn std::error::Error>>> + 'static,
    {
        on_cli_stack(move || async move { test().await.map_err(|err| err.to_string()) })??;
        Ok(())
    }

    #[test]
    fn gate_lane_exploited_counts_only_proven_findings_and_default_keeps_every_finding()
    -> Result<(), Box<dyn std::error::Error>> {
        as_a_command(gate_lanes)
    }

    async fn gate_lanes() -> Result<(), Box<dyn std::error::Error>> {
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
        store.upsert_finding(&finding("F-cand", "critical"), domain::VerdictSource::Scan)?;
        store.upsert_finding(&finding("F-proven", "low"), domain::VerdictSource::Scan)?;
        store.set_findings_lane(&["F-proven".to_string()], domain::FindingLane::Exploited)?;
        drop(store);
        let ws = dir.to_string_lossy().into_owned();
        let gate = |extra: &[&str]| -> Result<Cli, clap::Error> {
            let mut args = vec!["penta-cli", "gate", "--workspace", &ws];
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
        assert!(Cli::try_parse_from(["penta-cli", "gate", "--lane", "proven"]).is_err());
        let mixed = gate(&["--lane", "exploited", "--max-asr", "0.1"])?;
        assert!(
            execute_with_exit(mixed).await.is_err(),
            "--lane is a workspace gate flag"
        );

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn cli_retest_and_multi_format_redacted_export_work_end_to_end()
    -> Result<(), Box<dyn std::error::Error>> {
        as_a_command(retest_and_export)
    }

    async fn retest_and_export() -> Result<(), Box<dyn std::error::Error>> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("penta-cli-e2e-{nanos}"));
        let layout = init_workspace(&dir, "cli-e2e", &["127.0.0.1:3000".to_string()])?;
        let store = WorkspaceStore::open(&layout.db_file)?;
        let blobs = BlobStore::for_workspace(&layout)?;

        let vault_secret = "vlt_cli_secret/abc+def=123";
        let aws_key = format!("AKIA{}", "Z9Q2M8K7P4W1X6R3");
        let pan = format!("4111{}", "111111111111");
        let ssn = format!("{}-{}-{}", "123", "45", "6789");
        let iban = format!("DE89{}", "370400440532013000");

        // Seed two duplicate findings (different vuln_class aliases + URL normalization) with secrets/PII
        store.upsert_finding(
            &FindingRecord {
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
            },
            domain::VerdictSource::Scan,
        )?;
        store.upsert_finding(
            &FindingRecord {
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
            },
            domain::VerdictSource::Scan,
        )?;

        let dir_str = dir.to_string_lossy().into_owned();
        // 1. CLI `penta-cli retest` transitions status verified -> fixed -> verified and rejects invalid verdicts
        let cli_fixed = Cli::try_parse_from([
            "penta-cli",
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
            "penta-cli",
            "retest",
            "--workspace",
            &dir_str,
            "--finding",
            "F-DUP-2",
            "--verdict",
            "unknown-verdict",
        ])?;
        assert!(execute(cli_bad).await.is_err());

        // A verdict recorded by hand moves the finding as the desktop's retest does.
        for (verdict, status, reopened) in [
            ("fixed", "fixed", false),
            ("auth_failed", "fixed", false),
            ("still_vulnerable", "verified", true),
        ] {
            let manual = Cli::try_parse_from([
                "penta-cli",
                "retest",
                "--workspace",
                &dir_str,
                "--finding",
                "F-DUP-1",
                "--verdict",
                verdict,
            ])?;
            execute(manual).await.map_err(io::Error::other)?;
            assert_eq!(
                store.get_finding("F-DUP-1")?.map(|f| f.status),
                Some(status.to_string()),
                "{verdict}"
            );
            assert_eq!(
                store.finding_reopened_at("F-DUP-1")?.is_some(),
                reopened,
                "{verdict}"
            );
        }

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
            let (report, count) = render_workspace_export(
                &layout,
                "cli-e2e",
                &[],
                &store,
                fmt,
                false,
                vec![vault_secret.to_string()],
            )
            .map_err(io::Error::other)?;
            let out = report.text();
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
                let val: Value = serde_json::from_str(out)?;
                assert_eq!(
                    val["count"], 2,
                    "a person judged both: neither is merged away"
                );
            }
            if matches!(fmt, ExportFormat::Csv) {
                assert_eq!(
                    out.lines().count(),
                    3,
                    "a person judged both: neither is merged away"
                );
            }
        }

        // 4. Verify `penta-cli workflow race` parses repeatable `--header` flags
        let parsed_race = Cli::try_parse_from([
            "penta-cli",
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
        // What was typed after a header's name is not said back: errors reach the log.
        for raw in [
            "X-Auth-Token 9f2c81aa",
            "X-Session: 9f2c81aa\r\n",
            "X 9f2c81aa:v",
        ] {
            let said = parse_cli_headers(&[raw.to_string()])
                .err()
                .ok_or("accepted")?;
            assert!(!said.contains("9f2c81aa"), "{said}");
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_server_already_running_shows_nothing_once_the_data_is_to_stay_local()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let store = WorkspaceStore::open(dir.path().join("workspace.sqlite"))?;
        store.set_local_only(true)?;
        let ctx = McpWriteContext {
            scope: Box::new(|| Ok(ScopePolicy::default())),
            store: &store,
            blobs: None,
            repo: None,
            workspace: PathBuf::new(),
            proxy_url: None,
            verifier: None,
            grants: Default::default(),
            docker: None,
            view: plugins::workspace_view(Path::new("")),
            sessions: Default::default(),
            budget: Default::default(),
            traffic: Default::default(),
        };
        let input = concat!(
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}"#,
            "\n"
        );
        let mut output = Vec::new();
        serve_mcp_stream(
            io::BufReader::new(io::Cursor::new(input)),
            &mut output,
            &ctx,
            None,
        )
        .await
        .map_err(io::Error::other)?;
        let answer: Value = serde_json::from_slice(&output)?;
        assert!(answer["result"].is_null(), "{answer}");
        assert!(
            answer["error"]["message"]
                .as_str()
                .is_some_and(|m| m.contains("data stays local")),
            "{answer}"
        );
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
            verifier: None,
            grants: Default::default(),
            docker: None,
            view: plugins::workspace_view(Path::new("")),
            sessions: Default::default(),
            budget: Default::default(),
            traffic: Default::default(),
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

    #[test]
    #[allow(clippy::unwrap_used)]
    fn exports_mask_an_opaque_credential_and_stay_readable() {
        let dir = std::env::temp_dir().join(format!("penta-cli-export-{}", std::process::id()));
        let layout = init_workspace(&dir, "lab", &[]).unwrap();
        let store = WorkspaceStore::open(&layout.db_file).unwrap();
        store
            .upsert_finding(
                &FindingRecord {
                    id: "F-1".to_string(),
                    title: "Login takes an empty password=".to_string(),
                    severity: "high".to_string(),
                    vuln_class: "CWE-287".to_string(),
                    status: "verified".to_string(),
                    asset_id: None,
                    traffic_id: None,
                    summary: "Sent refresh_token=opaquecredentialvalue".to_string(),
                    poc_script: Some("POST /login with user=admin&password=".to_string()),
                    created_at_ms: 1,
                },
                domain::VerdictSource::Scan,
            )
            .unwrap();
        let export = |format| {
            render_workspace_export(&layout, "lab", &[], &store, format, false, Vec::new())
                .unwrap()
                .0
                .text()
                .to_string()
        };
        for format in [ExportFormat::Json, ExportFormat::Sarif] {
            let out = export(format);
            assert!(!out.contains("opaquecredential"), "{out}");
            serde_json::from_str::<Value>(&out).unwrap_or_else(|e| panic!("{e}: {out}"));
        }
        let csv = export(ExportFormat::Csv);
        assert!(!csv.contains("opaquecredential"), "{csv}");
        let mut lines = csv.lines();
        let columns = lines.next().unwrap().matches(',').count();
        let row = lines.next().unwrap();
        assert_eq!(row.matches(',').count(), columns, "{csv}");
    }

    #[test]
    #[allow(clippy::unwrap_used)]
    fn no_export_format_shows_a_credential_a_record_quotes() {
        let dir = std::env::temp_dir().join(format!("penta-cli-quoted-{}", std::process::id()));
        let layout = init_workspace(&dir, "quoted", &["127.0.0.1:3000".to_string()]).unwrap();
        let store = WorkspaceStore::open(&layout.db_file).unwrap();
        let blobs = BlobStore::for_workspace(&layout).unwrap();
        let shapes = [
            r#"{"api_key": "$"}"#,
            r#"{"password": "$"}"#,
            r#"{"Set-Cookie": "sid=$"}"#,
            r#"[["Cookie","sid=$"]]"#,
            r#"{"name":"Cookie","value":"sid=$"}"#,
            "{'password': '$'}",
            r#"ne of the message","client_secret":"=$","x":1"#,
        ];
        let mut canaries = Vec::new();
        let mut quote = |shape: &str| {
            let canary = format!("Zq{:02}Lm7Xa4Kp9", canaries.len());
            canaries.push(canary.clone());
            shape.replace('$', &canary)
        };
        for (i, shape) in shapes.iter().enumerate() {
            let id = format!("F-{i}");
            store
                .upsert_finding(
                    &FindingRecord {
                        id: id.clone(),
                        title: format!("Leak {i}"),
                        severity: "high".into(),
                        vuln_class: "CWE-532".into(),
                        status: "verified".into(),
                        asset_id: Some(format!("origin:h{i}.lab.local")),
                        traffic_id: None,
                        summary: quote(shape),
                        poc_script: Some(quote(shape)),
                        created_at_ms: 1,
                    },
                    domain::VerdictSource::Scan,
                )
                .unwrap();
            store
                .record_finding_retest(&id, 2, "still_vulnerable", Some(200), &quote(shape), None)
                .unwrap();
            store
                .upsert_coverage_entry(&domain::CoverageEntryRecord {
                    id: format!("C-{i}"),
                    surface: quote(shape),
                    risk_area: "Secrets".into(),
                    outcome: "reported".into(),
                    evidence: quote(shape),
                    reason: quote(shape),
                    updated_at_ms: 1,
                })
                .unwrap();
            store
                .record_passive_alert(&domain::PassiveAlertRecord {
                    id: 0,
                    traffic_id: None,
                    rule_id: format!("R-{i}"),
                    severity: "high".into(),
                    title: quote(shape),
                    host: "h.lab.local".into(),
                    path: "/".into(),
                    evidence: quote(shape),
                    promoted_finding_id: None,
                    created_at_ms: 1,
                })
                .unwrap();
            let request = blobs
                .put(quote(shape).as_bytes(), &domain::blobs::pin())
                .unwrap();
            store
                .record_traffic(&domain::TrafficRecord {
                    method: "POST".into(),
                    host: "h.lab.local".into(),
                    path: format!("/{i}"),
                    status_code: 200,
                    request_blob_hash: Some(request),
                    request_headers_json: "{}".into(),
                    response_headers_json: "{}".into(),
                    ..domain::TrafficRecord::default()
                })
                .unwrap();
        }
        for format in ExportFormat::value_variants() {
            let (out, _) =
                render_workspace_export(&layout, "quoted", &[], &store, *format, false, Vec::new())
                    .unwrap();
            let out = out.text().to_string();
            // A PDF draws glyph codes: its text is read back.
            let out = if *format == ExportFormat::Pdf {
                pdf_extract::extract_text_from_mem(out.as_bytes())
                    .unwrap()
                    .split_whitespace()
                    .collect()
            } else {
                out
            };
            let shown: Vec<&String> = canaries.iter().filter(|c| out.contains(*c)).collect();
            assert!(shown.is_empty(), "{format:?} shows {shown:?}\n{out}");
            if matches!(
                format,
                ExportFormat::Json | ExportFormat::Sarif | ExportFormat::Har
            ) {
                serde_json::from_str::<Value>(&out).unwrap();
            }
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// The report's own title is drawn unmasked: a vault secret found there stops the PDF.
    #[test]
    #[allow(clippy::unwrap_used)]
    fn no_pdf_is_exported_while_the_text_drawn_holds_a_vault_secret() {
        let store = WorkspaceStore::open_in_memory().unwrap();
        let layout = WorkspaceLayout::from_root(std::env::temp_dir());
        let export = |secret: &str| {
            let known = vec![secret.to_string()];
            render_workspace_export(&layout, "lab", &[], &store, ExportFormat::Pdf, false, known)
        };
        assert!(export("not-in-the-report").is_ok());
        let refused = export("findings report").unwrap_err();
        assert!(
            refused.contains("still holds secret-like text"),
            "{refused}"
        );
    }

    /// What captions of security evidence are made of, and what breaks Markdown and HTML.
    const CAPTION_WORDS: &[&str] = &[
        "password",
        "password:",
        "Password=",
        "Cookie:",
        "Session Cookie: sid=",
        "x-api-key:",
        "Authorization: Bearer ",
        "token=",
        "api_key=",
        "-----BEGIN PRIVATE KEY-----",
        "abc123def456ghi789",
        "[",
        "]",
        "(",
        ")",
        "![",
        "](",
        "`",
        "```",
        "\n",
        "\r\n",
        "\"",
        "'",
        "<",
        ">",
        "*",
        "|",
        " ",
        "Sign-in form, ",
    ];

    /// Writes both reports of one screenshot with these texts and reads them back.
    fn written_with_texts(caption: &str, alt: &str) -> Result<(), Box<dyn std::error::Error>> {
        const CANARY: &str = "Zq7Lm2Xa4Kp9";
        let dir = std::env::temp_dir().join(format!("penta-cli-captions-{}", std::process::id()));
        let layout = WorkspaceLayout::from_root(&dir);
        std::fs::create_dir_all(dir.join("out"))?;
        let store = WorkspaceStore::open_in_memory()?;
        store.upsert_finding(
            &FindingRecord {
                id: "F-1".into(),
                title: "IDOR".into(),
                severity: "high".into(),
                vuln_class: "CWE-639".into(),
                status: "verified".into(),
                asset_id: None,
                traffic_id: None,
                summary: String::new(),
                poc_script: None,
                created_at_ms: 1,
            },
            domain::VerdictSource::Scan,
        )?;
        let shot = store.add_finding_attachment(
            domain::NewAttachment {
                finding_id: "F-1",
                file_name: "s.png",
                bytes: include_bytes!("../../desktop/tests/fixtures/screenshot.png"),
            },
            &BlobStore::for_workspace(&layout)?,
            &ScreenshotSanitizer,
            1,
        )?;
        store.set_attachment_text(&shot.id, &format!("{caption} password: {CANARY}"), alt)?;
        for (format, name, link) in [
            (ExportFormat::Md, "r.md", format!("](r.assets/{}", shot.id)),
            (
                ExportFormat::Html,
                "r.html",
                "<img src=\"data:image/png;base64,".to_string(),
            ),
        ] {
            let out = dir.join("out").join(name);
            let (report, _) =
                render_workspace_export(&layout, "lab", &[], &store, format, false, Vec::new())?;
            write_export(&report, Some(&out))?;
            let saved = std::fs::read_to_string(&out)?;
            if saved.matches(&link).count() != 1 || saved.contains(CANARY) {
                return Err(format!("{name}: {saved}").into());
            }
        }
        Ok(())
    }

    proptest::proptest! {
        #![proptest_config(proptest::test_runner::Config::with_cases(250))]

        #[test]
        fn a_screenshot_is_in_the_written_report_whatever_its_texts_say(
            caption in proptest::collection::vec(proptest::sample::select(CAPTION_WORDS), 0..8),
            alt in proptest::collection::vec(proptest::sample::select(CAPTION_WORDS), 0..8),
        ) {
            written_with_texts(&caption.concat(), &alt.concat())
                .map_err(|e| proptest::test_runner::TestCaseError::fail(e.to_string()))?;
        }
    }
}

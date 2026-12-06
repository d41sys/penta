//! Native cross-OS `penta` CLI entry point.

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use std::time::{SystemTime, UNIX_EPOCH};

use clap::{Parser, Subcommand, ValueEnum};
use penta_agent::{
    AuthRole, AutonomousConfig, CredentialVault, HttpLlmBackend, LlmProviderKind, ModelProfile,
    ReplayLlmBackend, run_autonomous_loop, run_two_phase_assessment,
};
use penta_core::{
    AssetGraph, BlobStore, EventBus, ExportRedactionGate, ExportRedactor, FindingRecord,
    FindingRetestInput, WorkspaceLayout, WorkspaceManifest, WorkspaceStore,
    enrich_findings_with_retests, export_executive_report_html, export_finding_markdown_redacted,
    export_findings_csv, export_findings_json, export_findings_markdown, export_findings_sarif,
    export_traffic_har, export_traffic_har_redacted, import_traffic_har, init_workspace,
    load_manifest, redact_enriched_findings,
};
use penta_lab::{STARTER_LABS, start_practice_lab};
use penta_plugins::{JsonRpcRequest, PluginRegistry, handle_mcp_server_request};
use penta_policy::ScopePolicy;
use penta_protect::keychain::EncryptedFileKeySealer;
use penta_protect::{
    AccessBundle, CertTemplate, HoneytokenKind, HoneytokenRegistry, PrivatePkiCa,
    ProtectionAuditEntry, SecretScanner, SecretVault, map_secret_blast_radius,
    verify_audit_entries,
};
use penta_proxy::{ProxyConfig, ReplayRequest, replay_request, run_race_burst, start_proxy};
use penta_workflow::{
    WorkflowRunContext, WorkflowSpec, analyze_cbom_path, builtin_workflows, find_builtin_workflow,
    load_workflow_checkpoint, probe_tls_endpoint_cbom, run_regression_benchmark, run_workflow,
};
use serde_json::Value;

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
    /// Run a scoped 2-phase assessment (or self-contained --lab demo run).
    Run {
        #[arg(long)]
        workspace: PathBuf,
        #[arg(long)]
        target: Option<String>,
        /// Boot an ephemeral bundled local Practice Lab and assess it end-to-end.
        #[arg(long)]
        lab: bool,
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
        /// Emit machine-readable JSON output.
        #[arg(long, default_value_t = false)]
        json: bool,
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
        /// Deterministically replay a previously recorded LLM session ID offline.
        #[arg(long)]
        replay_session: Option<String>,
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
    /// Print CLI version.
    Version,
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
}

#[derive(Debug, Subcommand)]
enum McpCommands {
    /// Serve workspace tools (`list_assets`, `query_traffic`, `list_findings`) over stdio JSON-RPC 2.0.
    Serve {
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
    /// List all 12 canonical standards-grounded workflows across Penta's 6 Domain Suites.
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

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ExportFormat {
    Md,
    Sarif,
    Html,
    Json,
    Csv,
    Har,
}

/// Unified CLI export redactor combining `penta_core::ExportRedactionGate` (known vault secrets
/// in raw/URL-encoded/Base64 forms + built-in patterns + binary byte-run scrubbing) with
/// `penta_protect::SecretScanner`'s full detector suite.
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

fn parse_cli_headers(raw_headers: &[String]) -> Result<BTreeMap<String, String>, String> {
    let mut map = BTreeMap::new();
    for raw in raw_headers {
        let Some((name, value)) = raw.split_once(':') else {
            return Err(format!(
                "invalid --header '{raw}': expected 'Name: Value' format"
            ));
        };
        let key = name.trim();
        if key.is_empty() {
            return Err(format!("invalid --header '{raw}': header name is empty"));
        }
        map.insert(key.to_string(), value.trim().to_string());
    }
    Ok(map)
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
        SecretVault::load_or_create_with_sealer(&workspace_id, &sealer, store)
            .map_err(|e| e.to_string())
    } else {
        SecretVault::load_or_create_with_os_keychain(&workspace_id, store)
            .map_err(|e| e.to_string())
    }
}

fn resolve_cli_secret_value(
    value_env: Option<&str>,
    value: Option<String>,
) -> Result<String, String> {
    match (value_env, value) {
        (Some(_), Some(_)) => Err("specify either --value-env or --value, not both".to_string()),
        (Some(env_var), None) => {
            let val = std::env::var(env_var).map_err(|_| {
                format!("secret environment variable '{env_var}' is not set or not valid UTF-8")
            })?;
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
            let plaintext = resolve_cli_secret_value(value_env.as_deref(), value)?;
            let mut bundle = AccessBundle::for_http(allow_hosts, allow_methods, allow_paths);
            bundle.max_uses = max_uses;
            let summary = vault
                .put_secret(&env, &folder, &name, &plaintext, bundle)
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
            let plaintext = resolve_cli_secret_value(value_env.as_deref(), value)?;
            let summary = vault
                .put_secret(&env, &folder, &name, &plaintext, existing_bundle)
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
            let raw = fs::read_to_string(&file)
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
            let enriched = enrich_findings_with_retests(&findings, &triages, &evidence, &retests);

            let (items, pre_count) = if no_redact {
                (enriched, 0)
            } else {
                redact_enriched_findings(&enriched, &redactor)
            };

            let raw_rendered = match format {
                ExportFormat::Md => export_findings_markdown(&items),
                ExportFormat::Sarif => export_findings_sarif(&items),
                ExportFormat::Html => {
                    let coverage = store.list_coverage_entries().map_err(|e| e.to_string())?;
                    let passive = store.list_passive_alerts(1000).map_err(|e| e.to_string())?;
                    export_executive_report_html(manifest_name, &items, &coverage, &passive)
                }
                ExportFormat::Json => export_findings_json(&items),
                ExportFormat::Csv => export_findings_csv(&items),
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
    let enriched = penta_core::enrich_findings(findings, &[], &[]);
    penta_core::export_findings_sarif_value(&enriched)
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

async fn execute(cli: Cli) -> Result<(), String> {
    match cli.command {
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
            let layout = penta_core::workspace::init_workspace_with_passive_lock(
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
        Commands::Run {
            workspace,
            target,
            lab,
        } => run_assessment_cmd(&workspace, target.as_deref(), lab).await,
        Commands::Proxy { workspace, listen } => {
            let layout = WorkspaceLayout::from_root(&workspace);
            let manifest = load_manifest(&layout).map_err(|e| e.to_string())?;
            let store = WorkspaceStore::open(&layout.db_file).map_err(|e| e.to_string())?;
            let blobs = BlobStore::open(&layout.blobs_dir).map_err(|e| e.to_string())?;
            let bus = EventBus::new();
            let policy = scope_policy_from_manifest(&manifest);
            let running = start_proxy(
                ProxyConfig {
                    listen_addr: listen,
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
        },
        Commands::Mcp { action } => match action {
            McpCommands::Serve { workspace } => serve_mcp_stdio(&workspace),
        },
        Commands::Export {
            workspace,
            format,
            out,
            no_redact,
        } => {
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
                fs::write(&out_path, &rendered).map_err(|e| e.to_string())?;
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
            Ok(())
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
            let layout = WorkspaceLayout::from_root(&workspace);
            let manifest = load_manifest(&layout).map_err(|e| e.to_string())?;
            let store = WorkspaceStore::open(&layout.db_file).map_err(|e| e.to_string())?;
            let blobs = BlobStore::open(&layout.blobs_dir).map_err(|e| e.to_string())?;
            let bus = EventBus::new();
            let policy = scope_policy_from_manifest(&manifest);
            let mut hdr_map = BTreeMap::new();
            for h in headers {
                if let Some((k, v)) = h.split_once(':') {
                    hdr_map.insert(k.trim().to_string(), v.trim().to_string());
                }
            }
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
            let raw = fs::read_to_string(&file).map_err(|e| e.to_string())?;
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
            replay_session,
        } => {
            let layout = WorkspaceLayout::from_root(&workspace);
            let manifest = load_manifest(&layout).map_err(|e| e.to_string())?;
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
                )
                .await
                .map_err(|e| e.to_string())?
            } else {
                let kind = match provider.to_ascii_lowercase().as_str() {
                    "anthropic" => LlmProviderKind::Anthropic,
                    "ollama" => LlmProviderKind::Ollama,
                    _ => LlmProviderKind::OpenAiCompatible,
                };
                let api_key = api_key_env.and_then(|env_name| std::env::var(env_name).ok());
                let backend = HttpLlmBackend::new(
                    ModelProfile {
                        id: "cli".to_string(),
                        provider: kind,
                        base_url,
                        model,
                    },
                    api_key,
                );
                run_autonomous_loop(
                    &backend,
                    &cfg,
                    &objective,
                    &policy,
                    &store,
                    Some(&blobs),
                    &bus,
                    &vault,
                    None,
                )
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
            Ok(())
        }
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
                let raw = fs::read_to_string(&file).map_err(|e| e.to_string())?;
                let (redacted, count) = SecretScanner::new().redact_text_for_export(&raw);
                if let Some(out_path) = out {
                    fs::write(&out_path, &redacted).map_err(|e| e.to_string())?;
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
                println!("Penta Canonical Workflows (12 across 6 Domain Suites):");
                for wf in builtin_workflows() {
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
                    let raw = fs::read_to_string(&workflow).map_err(|e| {
                        format!("workflow '{workflow}' not found in built-ins or disk: {e}")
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
                let report = run_regression_benchmark().await;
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
    }
}

async fn run_assessment_cmd(
    workspace: &Path,
    target: Option<&str>,
    lab_mode: bool,
) -> Result<(), String> {
    let layout = if workspace.join("penta.yaml").exists() {
        WorkspaceLayout::from_root(workspace)
    } else {
        let name = workspace
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("workspace");
        let seed = target.map_or_else(Vec::new, |t| vec![t.to_string()]);
        init_workspace(workspace, name, &seed).map_err(|e| e.to_string())?
    };

    let store = WorkspaceStore::open(&layout.db_file).map_err(|e| e.to_string())?;
    let bus = EventBus::new();
    let mut vault = CredentialVault::generate_ephemeral();

    let (base_url, policy, running_lab) = if lab_mode {
        let lab = start_practice_lab(0).await.map_err(|e| e.to_string())?;
        let url = lab.base_url();
        let passive_locked = load_manifest(&layout)
            .map(|m| m.scope.passive_only_lock)
            .unwrap_or(false);
        let pol = ScopePolicy::new(vec![lab.addr.to_string()], vec![], true)
            .with_passive_only_lock(passive_locked);
        vault
            .store_role_secret(
                "alice",
                AuthRole::UserA,
                "Authorization",
                "Bearer demo-token-alice",
            )
            .map_err(|e| e.to_string())?;
        (url, pol, Some(lab))
    } else {
        let url = target
            .ok_or_else(|| "either --target <url> or --lab must be specified".to_string())?
            .to_string();
        let manifest = load_manifest(&layout).map_err(|e| e.to_string())?;
        let pol = scope_policy_from_manifest(&manifest);
        (url, pol, None)
    };

    let report =
        run_two_phase_assessment(&base_url, &policy, &store, &bus, &vault, None, None).await?;
    let export_redactor = CliExportRedactor::new(Vec::new());
    for finding in &report.verified_findings {
        let _ = export_finding_markdown_redacted(&layout, finding, &export_redactor);
    }

    println!("Assessment complete against {}", report.target_url);
    println!("  Discovered assets:  {}", report.discovered_assets);
    println!("  Verified findings:  {}", report.verified_findings.len());
    for f in &report.verified_findings {
        println!(
            "    - [{}] {} ({})",
            f.severity.to_uppercase(),
            f.title,
            f.vuln_class
        );
    }

    if let Some(lab) = running_lab {
        lab.shutdown();
    }
    Ok(())
}

fn serve_mcp_stdio(workspace: &Path) -> Result<(), String> {
    let layout = WorkspaceLayout::from_root(workspace);
    let store = WorkspaceStore::open(&layout.db_file).map_err(|e| e.to_string())?;
    let stdin = io::stdin();
    let mut stdout = io::stdout();
    for line in stdin.lock().lines() {
        let line = line.map_err(|e| e.to_string())?;
        if line.trim().is_empty() {
            continue;
        }
        let req: JsonRpcRequest = serde_json::from_str(&line).map_err(|e| e.to_string())?;
        let resp = handle_mcp_server_request(&req, &store);
        let serialized = serde_json::to_string(&resp).map_err(|e| e.to_string())?;
        writeln!(stdout, "{serialized}").map_err(|e| e.to_string())?;
        stdout.flush().map_err(|e| e.to_string())?;
    }
    Ok(())
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    match execute(cli).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("error: {msg}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
        let resp_hash = blobs.put(&bin_resp)?;
        store.record_traffic(&penta_core::TrafficRecord {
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
                assert_eq!(
                    map.get("Authorization").map(String::as_str),
                    Some("Bearer tok")
                );
                assert_eq!(map.get("X-Test").map(String::as_str), Some("1"));
            }
            other => panic!("unexpected parsed command: {other:?}"),
        }
        assert!(parse_cli_headers(&["MalformedHeader".to_string()]).is_err());

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}

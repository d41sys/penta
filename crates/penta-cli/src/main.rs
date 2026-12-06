//! Native cross-OS `penta` CLI entry point.

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};
use penta_agent::{
    AuthRole, AutonomousConfig, CredentialVault, HttpLlmBackend, LlmProviderKind, ModelProfile,
    ReplayLlmBackend, run_autonomous_loop, run_two_phase_assessment,
};
use penta_core::{
    AssetGraph, BlobStore, EventBus, FindingRecord, WorkspaceLayout, WorkspaceStore,
    export_finding_markdown, export_traffic_har, import_traffic_har, init_workspace, load_manifest,
};
use penta_lab::{STARTER_LABS, start_practice_lab};
use penta_plugins::{JsonRpcRequest, PluginRegistry, handle_mcp_server_request};
use penta_policy::ScopePolicy;
use penta_protect::{
    CertTemplate, HoneytokenKind, HoneytokenRegistry, PrivatePkiCa, SecretScanner,
    map_secret_blast_radius,
};
use penta_proxy::{ProxyConfig, ReplayRequest, replay_request, run_race_burst, start_proxy};
use penta_workflow::{
    WorkflowRunContext, WorkflowSpec, analyze_cbom_path, builtin_workflows, find_builtin_workflow,
    probe_tls_endpoint_cbom, run_regression_benchmark, run_workflow,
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
    /// Export verified workspace findings (md, sarif) or captured traffic (har).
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
    Har,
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
        Commands::Init { dir, scopes } => {
            let name = dir
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("workspace");
            let layout = init_workspace(&dir, name, &scopes).map_err(|e| e.to_string())?;
            let _store = WorkspaceStore::open(&layout.db_file).map_err(|e| e.to_string())?;
            println!("Initialized Penta workspace at {}", layout.root.display());
            println!("  config: {}", layout.config_file.display());
            println!("  db:     {}", layout.db_file.display());
            println!("  notes:  {}", layout.notes_file.display());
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
            let policy = ScopePolicy::new(
                manifest.scope.allow,
                manifest.scope.deny,
                manifest.scope.allow_loopback_lab,
            );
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
            let raw_rendered = match format {
                ExportFormat::Md => {
                    let findings = store.list_findings().map_err(|e| e.to_string())?;
                    render_markdown_report(&manifest.name, &findings)
                }
                ExportFormat::Sarif => {
                    let findings = store.list_findings().map_err(|e| e.to_string())?;
                    serde_json::to_string_pretty(&render_sarif(&findings))
                        .map_err(|e| e.to_string())?
                }
                ExportFormat::Har => {
                    let blobs = BlobStore::open(&layout.blobs_dir).ok();
                    let traffic = store.list_traffic(5000).map_err(|e| e.to_string())?;
                    let har = export_traffic_har(&traffic, blobs.as_ref());
                    serde_json::to_string_pretty(&har).map_err(|e| e.to_string())?
                }
            };
            let (rendered, redacted_count) = if no_redact {
                (raw_rendered, 0)
            } else {
                SecretScanner::new().redact_text_for_export(&raw_rendered)
            };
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
            let policy = ScopePolicy::new(
                manifest.scope.allow,
                manifest.scope.deny,
                manifest.scope.allow_loopback_lab,
            );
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
            let policy = ScopePolicy::new(
                manifest.scope.allow,
                manifest.scope.deny,
                manifest.scope.allow_loopback_lab,
            );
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
                let policy = ScopePolicy::new(
                    manifest.scope.allow,
                    manifest.scope.deny,
                    manifest.scope.allow_loopback_lab,
                );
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
                    None,
                )
                .await
                .map_err(|e| e.to_string())?;
                println!(
                    "Workflow '{}' finished with status {:?} (routes={}, secrets={}, verified_findings={}, cleanup={})",
                    state.workflow_id,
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
                body,
            } => {
                let layout = WorkspaceLayout::from_root(&workspace);
                let manifest = load_manifest(&layout).map_err(|e| e.to_string())?;
                let store = WorkspaceStore::open(&layout.db_file).map_err(|e| e.to_string())?;
                let blobs = BlobStore::open(&layout.blobs_dir).ok();
                let bus = EventBus::new();
                let policy = ScopePolicy::new(
                    manifest.scope.allow,
                    manifest.scope.deny,
                    manifest.scope.allow_loopback_lab,
                );
                let req = ReplayRequest {
                    method,
                    url,
                    headers: BTreeMap::new(),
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
                let policy = ScopePolicy::new(
                    manifest.scope.allow,
                    manifest.scope.deny,
                    manifest.scope.allow_loopback_lab,
                );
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
        let pol = ScopePolicy::new(vec![lab.addr.to_string()], vec![], true);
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
        let pol = ScopePolicy::new(
            manifest.scope.allow,
            manifest.scope.deny,
            manifest.scope.allow_loopback_lab,
        );
        (url, pol, None)
    };

    let report =
        run_two_phase_assessment(&base_url, &policy, &store, &bus, &vault, None, None).await?;
    for finding in &report.verified_findings {
        let _ = export_finding_markdown(&layout, finding);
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
}

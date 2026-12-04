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
    BlobStore, EventBus, FindingRecord, WorkspaceLayout, WorkspaceStore, export_finding_markdown,
    export_traffic_har, import_traffic_har, init_workspace, load_manifest,
};
use penta_lab::{STARTER_LABS, start_practice_lab};
use penta_plugins::{JsonRpcRequest, PluginRegistry, handle_mcp_server_request};
use penta_policy::ScopePolicy;
use penta_proxy::{ProxyConfig, ReplayRequest, replay_request, start_proxy};
use serde_json::{Value, json};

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

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ExportFormat {
    Md,
    Sarif,
    Har,
}

/// Render verified findings into SARIF 2.1.0 JSON for CI/CD code scanning.
#[must_use]
pub fn render_sarif(findings: &[FindingRecord]) -> Value {
    let results: Vec<Value> = findings
        .iter()
        .map(|f| {
            let level = match f.severity.to_ascii_lowercase().as_str() {
                "critical" | "high" => "error",
                "medium" => "warning",
                _ => "note",
            };
            json!({
                "ruleId": f.vuln_class,
                "level": level,
                "message": { "text": format!("{}: {}", f.title, f.summary) },
                "properties": {
                    "pentaFindingId": f.id,
                    "status": f.status,
                    "assetId": f.asset_id,
                    "poc": f.poc_script,
                }
            })
        })
        .collect();

    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "Penta",
                    "version": env!("CARGO_PKG_VERSION"),
                    "informationUri": "https://github.com/d41sys/penta"
                }
            },
            "results": results
        }]
    })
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
        } => {
            let layout = WorkspaceLayout::from_root(&workspace);
            let manifest = load_manifest(&layout).map_err(|e| e.to_string())?;
            let store = WorkspaceStore::open(&layout.db_file).map_err(|e| e.to_string())?;
            let rendered = match format {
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
            if let Some(out_path) = out {
                fs::write(&out_path, &rendered).map_err(|e| e.to_string())?;
                println!("Exported report to {}", out_path.display());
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
        assert_eq!(sarif["runs"][0]["results"][0]["ruleId"], "CWE-639");
        assert_eq!(sarif["runs"][0]["results"][0]["level"], "error");
    }
}

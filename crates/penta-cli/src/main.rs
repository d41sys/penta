//! Native cross-OS `penta` CLI entry point.

use std::fs;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};
use penta_agent::{AuthRole, CredentialVault, run_two_phase_assessment};
use penta_core::{
    BlobStore, EventBus, FindingRecord, WorkspaceLayout, WorkspaceStore, export_finding_markdown,
    init_workspace, load_manifest,
};
use penta_lab::{STARTER_LABS, start_practice_lab};
use penta_plugins::{JsonRpcRequest, PluginRegistry, handle_mcp_server_request};
use penta_policy::ScopePolicy;
use penta_proxy::{ProxyConfig, start_proxy};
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
    /// Export verified workspace findings as Markdown or SARIF 2.1.0.
    Export {
        #[arg(long)]
        workspace: PathBuf,
        #[arg(long, value_enum, default_value = "md")]
        format: ExportFormat,
        #[arg(long)]
        out: Option<PathBuf>,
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
            let findings = store.list_findings().map_err(|e| e.to_string())?;
            let rendered = match format {
                ExportFormat::Md => render_markdown_report(&manifest.name, &findings),
                ExportFormat::Sarif => serde_json::to_string_pretty(&render_sarif(&findings))
                    .map_err(|e| e.to_string())?,
            };
            if let Some(out_path) = out {
                fs::write(&out_path, &rendered).map_err(|e| e.to_string())?;
                println!("Exported report to {}", out_path.display());
            } else {
                println!("{rendered}");
            }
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

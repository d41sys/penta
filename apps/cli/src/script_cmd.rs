//! `penta-cli script run`: run a Luau script that sends requests and records findings.

use std::path::{Path, PathBuf};
use std::time::Duration;

use clap::{Args, Subcommand};
use domain::{BlobStore, EventBus, WorkspaceLayout, load_manifest};
use plugins::{
    ScriptCancel, ScriptEnd, ScriptHost, ScriptLimits, ScriptReport, run_script, script_message,
    workspace_view,
};

use crate::printable;

#[derive(Debug, Subcommand)]
pub enum ScriptAction {
    /// Run a script's `run(msg)`. It may send requests (`penta.send`) and record findings
    /// (`penta.finding`), under the workspace's scope and traffic settings.
    Run(RunArgs),
}

#[derive(Debug, Args)]
pub struct RunArgs {
    /// The Luau script.
    pub file: PathBuf,
    #[arg(long)]
    pub workspace: PathBuf,
    /// The History item `run` gets as `msg`; without it `msg` is nil.
    #[arg(long)]
    pub exchange: Option<i64>,
    /// End the run after this many requests.
    #[arg(long, default_value_t = ScriptLimits::default().requests)]
    pub max_requests: u32,
    /// End the run after this many seconds.
    #[arg(long, default_value_t = ScriptLimits::default().wall.as_secs(),
          value_parser = clap::value_parser!(u64).range(1..=86_400))]
    pub max_seconds: u64,
    /// End the run after this many MiB of responses.
    #[arg(long, default_value_t = ScriptLimits::default().response_bytes >> 20,
          value_parser = clap::value_parser!(u64).range(1..=4_096))]
    pub max_response_mb: u64,
}

impl ScriptAction {
    /// The workspace the action writes.
    pub fn workspace(&self) -> &Path {
        let ScriptAction::Run(args) = self;
        &args.workspace
    }
}

/// Print `text` safely for a terminal, keeping its lines and tabs.
fn show(text: &str) {
    for line in text.split('\n') {
        let parts: Vec<String> = line.split('\t').map(printable).collect();
        println!("{}", parts.join("\t"));
    }
}

fn counted(n: usize, what: &str) -> String {
    format!("{n} {what}{}", if n == 1 { "" } else { "s" })
}

fn done_so_far(report: &ScriptReport) -> String {
    format!(
        "{} sent, {} recorded",
        counted(report.sent as usize, "request"),
        counted(report.findings.len(), "finding")
    )
}

pub async fn run(action: ScriptAction) -> Result<(), String> {
    let ScriptAction::Run(args) = action;
    let source = std::fs::read_to_string(&args.file)
        .map_err(|e| format!("cannot read {}: {e}", args.file.display()))?;
    let layout = WorkspaceLayout::from_root(&args.workspace);
    let manifest = load_manifest(&layout).map_err(|e| e.to_string())?;
    let store = crate::open_guest_store(&layout.db_file)?;
    let blobs = BlobStore::for_workspace(&layout).map_err(|e| e.to_string())?;
    let bus = EventBus::new();
    let message = match args.exchange {
        Some(id) => {
            let record = store
                .get_traffic_by_id(id)
                .map_err(|e| e.to_string())?
                .ok_or_else(|| format!("exchange {id} is not in the workspace"))?;
            Some(script_message(&record, &blobs))
        }
        None => None,
    };
    let policy = crate::sending_scope(&layout, &manifest, &store)?;
    let (pipeline, _) = crate::traffic_cmd::controls(&store, &bus, &layout.root)?;
    let host = ScriptHost {
        store,
        blobs,
        bus,
        policy,
        pipeline,
        view: workspace_view(&layout.root),
    };
    let limits = ScriptLimits {
        requests: args.max_requests,
        wall: Duration::from_secs(args.max_seconds),
        response_bytes: args.max_response_mb << 20,
        ..ScriptLimits::default()
    };
    // `penta-cli stop` and Ctrl+C reach the run through Stop all.
    let report = run_script(
        host,
        source,
        "run".to_string(),
        message,
        limits,
        ScriptCancel::default(),
        show,
    )
    .await;

    if let Some(value) = &report.value {
        let text = match value {
            serde_json::Value::String(s) => s.clone(),
            other => serde_json::to_string_pretty(other).map_err(|e| e.to_string())?,
        };
        show(&text);
    }
    if report.dropped_lines > 0 {
        println!("{} more log lines were not kept.", report.dropped_lines);
    }
    for finding in &report.findings {
        let at = finding
            .traffic_id
            .map(|id| format!(" (History #{id})"))
            .unwrap_or_default();
        println!(
            "finding {} [{}] {}{at}",
            printable(&finding.id),
            printable(&finding.severity),
            printable(&finding.title)
        );
        if let Some(said) = &finding.person_verdict {
            println!("  {}", printable(said));
        }
    }
    let done = done_so_far(&report);
    match report.end {
        ScriptEnd::Done => {
            println!("Done: {done}.");
            Ok(())
        }
        ScriptEnd::Failed(why) => Err(format!(
            "the script failed: {} ({done} before that)",
            printable(&why)
        )),
        ScriptEnd::Stopped => Err(format!("stopped: {done} before that")),
        ScriptEnd::Limit(limit) => Err(format!("{limit}: {done} before that")),
    }
}

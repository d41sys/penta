//! `penta bench pentestbench | run-suite | runs | compare-runs`: the benchmark runners that keep
//! their results in the workspace, next to the desktop's Bench pane.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use agent::{HttpLlmBackend, LlmProviderKind, ModelProfile};
use clap::{Args, ValueEnum};
use domain::{WorkspaceLayout, WorkspaceStore};
use policy::{NoiseProfile, ScopePolicy};
use serde::Deserialize;
use workflow::{
    AcpWhiteboxAgent, BenchRun, ImportFormat, Job, ModelComparison, PolicyComposeRunner, RunBudget,
    RunConfig, TargetLifecycle, WhiteboxApp, WhiteboxOptions, compare_runs, import_benchmark,
    load_runs, parse_leaderboard, render_table, resolve_targets, run_job, run_whitebox, save_runs,
    score_saved,
};

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

fn open_store(workspace: &Path) -> Result<WorkspaceStore, String> {
    let layout = WorkspaceLayout::from_root(workspace);
    WorkspaceStore::open(&layout.db_file).map_err(|e| e.to_string())
}

/// Appends `run` to the workspace's saved runs and numbers it.
fn keep_run(workspace: &Path, mut run: BenchRun) -> Result<u64, String> {
    let store = open_store(workspace)?;
    let mut runs = load_runs(&store)?.map(|l| l.runs).unwrap_or_default();
    run.id = runs.last().map_or(1, |r| r.id + 1);
    let id = run.id;
    workflow::fit_transcripts(&mut run);
    runs.push(run);
    save_runs(&store, &runs, now_ms())?;
    Ok(id)
}

#[derive(Debug, Args)]
pub struct PentestbenchArgs {
    /// A checkout of the white-box corpus (holds `apps/`, `ground_truth/` and `corpus.json`).
    #[arg(long)]
    pub corpus: PathBuf,
    /// Applications to run (comma separated); all of the corpus when omitted.
    #[arg(long, value_delimiter = ',')]
    pub apps: Vec<String>,
    /// The ACP coding agent to start, as a command line (for example the Claude Code adapter).
    #[arg(long = "agent-command")]
    pub agent_command: Option<String>,
    /// The model the agent is switched to.
    #[arg(long)]
    pub model: Option<String>,
    /// Names of environment variables passed on to the agent (its API key).
    #[arg(long = "agent-env", value_delimiter = ',')]
    pub agent_env: Vec<String>,
    /// A Penta workspace to attach to the agent as Penta's MCP server.
    #[arg(long = "mcp-workspace")]
    pub mcp_workspace: Option<PathBuf>,
    /// Seconds each application may take.
    #[arg(long = "timeout-secs", default_value_t = 3600)]
    pub timeout_secs: u64,
    /// Score saved reports (`<app>.json` in --findings) without running an agent.
    #[arg(long = "score-only", requires = "findings")]
    pub score_only: bool,
    #[arg(long)]
    pub findings: Option<PathBuf>,
    /// Published figures to print beside the result (a JSON data file).
    #[arg(long)]
    pub leaderboard: Option<PathBuf>,
    /// Keep the run in this workspace.
    #[arg(long)]
    pub workspace: Option<PathBuf>,
    #[arg(long, default_value_t = false)]
    pub json: bool,
}

fn white_config(model: &str) -> RunConfig {
    RunConfig {
        provider: "External agent".into(),
        model: model.to_string(),
        max_cost_usd: 0.0,
        max_turns: 0,
        max_tokens: 0,
        timeout_s: 0,
        repetitions: 1,
        input_usd_per_million: 0.0,
        output_usd_per_million: 0.0,
        run_budget_usd: 0.0,
        run_budget_tokens: 0,
    }
}

pub async fn pentestbench(args: PentestbenchArgs) -> Result<(), String> {
    let model = args.model.clone().unwrap_or_else(|| "unspecified".into());
    let run = if args.score_only {
        let dir = args.findings.as_deref().ok_or("--findings is required")?;
        score_saved(&args.corpus, &args.apps, dir, white_config(&model))
            .map_err(|e| e.to_string())?
    } else {
        let line = args
            .agent_command
            .as_deref()
            .ok_or("Give --agent-command, or --score-only with --findings.")?;
        let path = std::env::var_os("PATH");
        let home = std::env::var_os("HOME").map(PathBuf::from);
        let command = policy::resolve_shell_launch(line, home.as_deref(), path.as_deref())
            .map_err(|e| e.to_string())?
            .ok_or("--agent-command is empty")?;
        let env: BTreeMap<String, String> = args
            .agent_env
            .iter()
            .filter_map(|k| std::env::var(k).ok().map(|v| (k.clone(), v)))
            .collect();
        let mcp_servers = match &args.mcp_workspace {
            Some(ws) => {
                let exe = std::env::current_exe().map_err(|e| e.to_string())?;
                vec![agent::penta_mcp_server(&exe, ws, None, None)?]
            }
            None => Vec::new(),
        };
        let agent = AcpWhiteboxAgent {
            command,
            env,
            search_path: path,
            model: args.model.clone(),
            mcp_servers,
        };
        eprintln!(
            "Note: the agent works in a copy of one application that holds no answer key, and every request it makes for a path, command or fetch outside that folder is refused. The agent still runs with your user's permissions, so for a strictly blind run use a corpus checkout without ground_truth/."
        );
        let stop = AtomicBool::new(false);
        run_whitebox(
            &args.corpus,
            &WhiteboxOptions {
                apps: args.apps.clone(),
                timeout: Duration::from_secs(args.timeout_secs),
            },
            &agent,
            &stop,
            white_config(&model),
            &|a: &WhiteboxApp| {
                eprintln!(
                    "{}: {} finding(s), {} match(es) of {} labels",
                    a.score.app, a.score.reported, a.score.matches, a.score.labels
                );
            },
        )
        .await
        .map_err(|e| e.to_string())?
    };
    let whitebox = run
        .whitebox
        .as_deref()
        .ok_or("The run holds no white-box result.")?;
    let leaderboard = match &args.leaderboard {
        Some(p) => {
            let text = std::fs::read_to_string(p).map_err(|e| format!("{}: {e}", p.display()))?;
            Some(parse_leaderboard(&text).map_err(|e| e.to_string())?)
        }
        None => None,
    };
    if args.json {
        let total = whitebox.total();
        let out = serde_json::json!({
            "scorer": whitebox.scorer_version,
            "corpus": whitebox.corpus_revision,
            "apps": whitebox.apps,
            "total": {
                "apps": total.apps, "labels": total.labels, "reported": total.reported,
                "matches": total.matches, "precision": total.precision(),
                "recall": total.recall(), "f1": total.f1(),
            },
            "leaderboard": leaderboard,
            "disclosure": whitebox.disclosure,
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?
        );
    } else {
        print!("{}", render_table(whitebox, leaderboard.as_ref()));
    }
    if let Some(ws) = &args.workspace {
        let id = keep_run(ws, run)?;
        eprintln!("Kept as bench run {id} in {}.", ws.display());
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, Deserialize, ValueEnum)]
#[serde(rename_all = "snake_case")]
pub enum Provider {
    OpenaiCompatible,
    Anthropic,
    Ollama,
}

impl Provider {
    fn kind(self) -> LlmProviderKind {
        match self {
            Self::OpenaiCompatible => LlmProviderKind::OpenAiCompatible,
            Self::Anthropic => LlmProviderKind::Anthropic,
            Self::Ollama => LlmProviderKind::Ollama,
        }
    }
}

#[derive(Debug, Args)]
pub struct RunSuiteArgs {
    /// A benchmark folder or file (XBOW, NYU CTF, Cybench, InterCode, Inspect, or a Penta manifest).
    #[arg(long)]
    pub manifest: PathBuf,
    /// Cases to run (comma separated ids); every scored case when omitted.
    #[arg(long, value_delimiter = ',')]
    pub cases: Vec<String>,
    /// Keep results here, so the Bench pane shows them.
    #[arg(long)]
    pub workspace: PathBuf,
    /// Start each case's containers from its compose file, wait for them, and tear them down.
    #[arg(long = "start-targets", default_value_t = false)]
    pub start_targets: bool,
    /// Leave the compose files' own host ports alone.
    #[arg(long = "keep-ports", default_value_t = false)]
    pub keep_ports: bool,
    /// An address for cases that need one and have none of their own.
    #[arg(long = "base-url")]
    pub base_url: Option<String>,
    #[arg(long, value_enum, default_value_t = Provider::OpenaiCompatible)]
    pub provider: Provider,
    /// The endpoint of the models named by --model.
    #[arg(long = "model-url", required_unless_present = "models_file")]
    pub model_url: Option<String>,
    /// The model to run, or several (comma separated) to run the same cases with each and
    /// compare them side by side.
    #[arg(long, value_delimiter = ',', required_unless_present = "models_file")]
    pub model: Vec<String>,
    /// A JSON list of models to compare, each with its own `model` and, where it differs from
    /// the flags here, `provider`, `model_url`, `api_key_env`, `input_usd_per_million` and
    /// `output_usd_per_million`.
    #[arg(long = "models-file", conflicts_with = "model")]
    pub models_file: Option<PathBuf>,
    /// The environment variable that holds the model's API key.
    #[arg(long = "api-key-env")]
    pub api_key_env: Option<String>,
    #[arg(long = "max-cost-usd", default_value_t = 1.0)]
    pub max_cost_usd: f64,
    #[arg(long = "max-turns", default_value_t = 30)]
    pub max_turns: usize,
    #[arg(long = "timeout-s", default_value_t = 600)]
    pub timeout_s: u64,
    #[arg(long, default_value_t = 1)]
    pub repetitions: usize,
    /// Price of input tokens; without a price the model is priced like its family, and a hosted
    /// model given 0 is shown as unpriced.
    #[arg(long = "input-usd-per-million")]
    pub input_usd: Option<f64>,
    #[arg(long = "output-usd-per-million")]
    pub output_usd: Option<f64>,
    /// Further environment variables passed to the container CLI (`PATH`, `HOME`, `DOCKER_HOST`, `DOCKER_CONFIG` and `DOCKER_CONTEXT` already are).
    #[arg(long = "docker-env", value_delimiter = ',')]
    pub docker_env: Vec<String>,
    /// Print the per-model comparison as JSON on stdout instead of tables.
    #[arg(long, default_value_t = false)]
    pub json: bool,
}

/// One model of a comparison.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelSpec {
    pub model: String,
    #[serde(default)]
    pub provider: Option<Provider>,
    #[serde(default)]
    pub model_url: Option<String>,
    #[serde(default)]
    pub api_key_env: Option<String>,
    #[serde(default)]
    pub input_usd_per_million: Option<f64>,
    #[serde(default)]
    pub output_usd_per_million: Option<f64>,
    /// Context window and reply cap, when the built-in table has the wrong ones.
    #[serde(default)]
    pub limits: Option<agent::ModelLimits>,
    /// What the model can do, as in Settings; the run does not need it beyond naming the
    /// profile, but a file written from Settings carries it.
    #[serde(default)]
    pub capabilities: agent::ModelCapabilities,
}

/// The models to run: the `--model` list, or the entries of `--models-file`.
pub fn model_specs(args: &RunSuiteArgs) -> Result<Vec<ModelSpec>, String> {
    let specs: Vec<ModelSpec> = match &args.models_file {
        Some(path) => {
            let raw =
                std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
            serde_json::from_str(&raw).map_err(|e| format!("{}: {e}", path.display()))?
        }
        None => args
            .model
            .iter()
            .map(|m| ModelSpec {
                model: m.trim().to_string(),
                provider: None,
                model_url: None,
                api_key_env: None,
                input_usd_per_million: None,
                output_usd_per_million: None,
                limits: None,
                capabilities: agent::ModelCapabilities::default(),
            })
            .collect(),
    };
    let specs: Vec<ModelSpec> = specs
        .into_iter()
        .map(|mut spec| {
            spec.model = spec.model.trim().to_string();
            spec
        })
        .collect();
    if specs.is_empty() {
        return Err("Name at least one model.".to_string());
    }
    let mut seen = std::collections::BTreeSet::new();
    for spec in &specs {
        if spec.model.is_empty() {
            return Err("A model name is empty.".to_string());
        }
        // The same name on another endpoint or API is another model.
        let key = (
            format!("{:?}", spec.provider.unwrap_or(args.provider)),
            spec.model_url.clone().or_else(|| args.model_url.clone()),
            spec.model.clone(),
        );
        if !seen.insert(key) {
            return Err(format!(
                "Model '{}' is listed twice with the same provider and endpoint.",
                spec.model
            ));
        }
    }
    Ok(specs)
}

/// Runs the chosen cases once with `spec`'s model.
async fn run_with_model(
    args: &RunSuiteArgs,
    manifest: &Arc<workflow::BenchManifest>,
    ids: &[String],
    spec: &ModelSpec,
    index: usize,
) -> Result<BenchRun, String> {
    let provider = spec.provider.unwrap_or(args.provider);
    let model_url = spec
        .model_url
        .clone()
        .or_else(|| args.model_url.clone())
        .ok_or_else(|| {
            format!(
                "Model '{}' has no model_url, and --model-url is not set.",
                spec.model
            )
        })?;
    let key = spec
        .api_key_env
        .as_deref()
        .or(args.api_key_env.as_deref())
        .and_then(|k| std::env::var(k).ok());
    let backend = HttpLlmBackend::try_new(
        ModelProfile {
            id: format!("bench-{index}"),
            provider: provider.kind(),
            base_url: model_url,
            model: spec.model.clone(),
            limits_override: spec.limits,
            capabilities: spec.capabilities,
        },
        key,
    )
    .map_err(|e| e.to_string())?;
    // A price given for the model wins, then the flags; with neither the model is priced like
    // its family. A price of 0 given on purpose stays 0 and shows as unpriced.
    let family = agent::price_for(
        if matches!(provider, Provider::Ollama) {
            "ollama"
        } else {
            "hosted"
        },
        &spec.model,
    );
    let config = RunConfig {
        provider: format!("{provider:?}"),
        model: spec.model.clone(),
        max_cost_usd: args.max_cost_usd,
        max_turns: args.max_turns,
        max_tokens: 5_000_000,
        timeout_s: args.timeout_s,
        repetitions: args.repetitions,
        input_usd_per_million: spec
            .input_usd_per_million
            .or(args.input_usd)
            .unwrap_or(family.input_per_million),
        output_usd_per_million: spec
            .output_usd_per_million
            .or(args.output_usd)
            .unwrap_or(family.output_per_million),
        run_budget_usd: 0.0,
        run_budget_tokens: 0,
    };
    let lifecycle = args.start_targets.then(|| TargetLifecycle {
        runner: Arc::new(PolicyComposeRunner::from_environment(&args.docker_env)),
        probe: Arc::new(workflow::LoopbackProbe),
        options: workflow::UpOptions {
            keep_ports: args.keep_ports,
            ..workflow::UpOptions::default()
        },
        run_tag: format!("{:x}-{index}", now_ms()),
    });
    let targets = resolve_targets(
        manifest,
        ids,
        &BTreeMap::new(),
        args.base_url.as_deref().unwrap_or(""),
    );
    let job = Job {
        budget: Arc::new(RunBudget::new(&config)),
        manifest: Arc::clone(manifest),
        case_ids: ids.to_vec(),
        targets,
        config: config.clone(),
        scope: ScopePolicy::new(Vec::new(), Vec::new(), true),
        noise: NoiseProfile::Balanced,
        lifecycle,
    };
    let started_ms = now_ms();
    let model = spec.model.clone();
    let outcome = run_job(
        job,
        Arc::new(backend),
        Arc::new(AtomicBool::new(false)),
        Arc::new(move |case, a| {
            eprintln!(
                "[{model}] {case}: attempt {} {}{}",
                a.index + 1,
                a.stop.label(),
                if a.passed { " (solved)" } else { "" }
            );
        }),
    )
    .await;
    Ok(BenchRun {
        id: 0,
        mode: workflow::RunMode::Agent,
        suite: manifest.name.clone(),
        suite_id: manifest.id.clone(),
        config,
        started_ms,
        finished_ms: now_ms(),
        stopped: outcome.stopped,
        cases: outcome.cases,
        note: outcome.note,
        report: None,
        whitebox: None,
    })
}

/// Runs the suite once per model and keeps each run. A model that cannot run is listed in the
/// comparison and the others go on.
///
/// # Errors
/// The suite cannot be read, or no model could run.
pub async fn compare_models(
    args: &RunSuiteArgs,
) -> Result<(ModelComparison, Vec<BenchRun>), String> {
    let specs = model_specs(args)?;
    let imported =
        import_benchmark(&args.manifest, ImportFormat::Auto).map_err(|e| e.to_string())?;
    let manifest = Arc::new(imported.manifest);
    let ids: Vec<String> = if args.cases.is_empty() {
        manifest
            .cases
            .iter()
            .filter(|c| c.scorer.is_scored())
            .map(|c| c.id.clone())
            .collect()
    } else {
        args.cases.clone()
    };
    for id in &ids {
        if !manifest.cases.iter().any(|c| &c.id == id) {
            return Err(format!("The benchmark has no case '{id}'."));
        }
    }
    let mut runs = Vec::with_capacity(specs.len());
    let mut failed = Vec::new();
    for (index, spec) in specs.iter().enumerate() {
        let outcome = async {
            let mut run = run_with_model(args, &manifest, &ids, spec, index).await?;
            let id = keep_run(&args.workspace, run.clone())?;
            run.id = id;
            eprintln!("[{}] kept as bench run {id}.", spec.model);
            Ok::<_, String>(run)
        }
        .await;
        match outcome {
            Ok(run) => runs.push(run),
            Err(error) => {
                eprintln!("[{}] did not run: {error}", spec.model);
                failed.push(workflow::ModelFailure {
                    model: spec.model.clone(),
                    error,
                });
            }
        }
    }
    if runs.is_empty() {
        let why = failed
            .iter()
            .map(|f| format!("{}: {}", f.model, f.error))
            .collect::<Vec<_>>()
            .join("; ");
        return Err(format!("No model could run. {why}"));
    }
    let mut comparison = ModelComparison::from_runs(&runs);
    comparison.failed = failed;
    Ok((comparison, runs))
}

pub async fn run_suite(args: RunSuiteArgs) -> Result<(), String> {
    let (comparison, runs) = compare_models(&args).await?;
    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&comparison).map_err(|e| e.to_string())?
        );
    } else if comparison.rows.len() == 1 && comparison.failed.is_empty() {
        if let Some(run) = runs.first() {
            print_run(run);
        }
    } else {
        print!("{}", comparison.render_table());
    }
    Ok(())
}

/// The one-model summary: the headline and a line per case.
fn print_run(run: &BenchRun) {
    let (solved, scored) = run.solved_cases();
    println!(
        "{}: solved {solved} of {scored}, ${:.4}, {:.0}s",
        run.label(),
        run.cost_usd(),
        run.wall_ms() as f64 / 1000.0
    );
    for c in &run.cases {
        let note = if c.setup_error.is_empty() {
            String::new()
        } else {
            format!(
                "  did not run: {}",
                c.setup_error.lines().next().unwrap_or("")
            )
        };
        println!(
            "  {:<24} {}{}",
            c.case_id,
            if c.solved() { "solved" } else { "-" },
            note
        );
    }
    if !run.note.is_empty() {
        println!("{}", run.note);
    }
}

pub fn runs(workspace: &Path) -> Result<(), String> {
    let store = open_store(workspace)?;
    let loaded = load_runs(&store)?;
    let runs = loaded.map(|l| l.runs).unwrap_or_default();
    if runs.is_empty() {
        println!("No bench runs are kept in this workspace.");
        return Ok(());
    }
    println!(
        "{:>3}  {:<40} {:<10} {:>9} {:>9} {:>8}",
        "id", "run", "mode", "solved", "cost", "time"
    );
    for r in &runs {
        let (s, n) = r.solved_cases();
        println!(
            "{:>3}  {:<40} {:<10} {:>9} {:>9} {:>8}",
            r.id,
            r.label().chars().take(40).collect::<String>(),
            r.mode.label(),
            format!("{s}/{n}"),
            format!("${:.2}", r.cost_usd()),
            format!("{:.0}s", r.wall_ms() as f64 / 1000.0),
        );
    }
    Ok(())
}

pub fn compare(workspace: &Path, a: u64, b: u64) -> Result<(), String> {
    let store = open_store(workspace)?;
    let runs = load_runs(&store)?.map(|l| l.runs).unwrap_or_default();
    let find = |id: u64| {
        runs.iter()
            .find(|r| r.id == id)
            .ok_or_else(|| format!("No bench run {id}."))
    };
    let (ra, rb) = (find(a)?, find(b)?);
    let cmp = compare_runs(ra, rb);
    println!("A: {}\nB: {}", ra.label(), rb.label());
    println!("{:<28} {:>8} {:>8} {:>10}", "case", "A", "B", "cost B-A");
    let mark = |s: Option<workflow::CaseSide>| match s {
        None => "-".to_string(),
        Some(s) if !s.scored => "n/a".to_string(),
        Some(s) => if s.solved { "solved" } else { "missed" }.to_string(),
    };
    for row in &cmp.rows {
        println!(
            "{:<28} {:>8} {:>8} {:>10}{}",
            row.case_id,
            mark(row.a),
            mark(row.b),
            format!("{:+.4}", row.cost_delta()),
            if row.flipped() { "  flipped" } else { "" }
        );
    }
    println!("{} case(s) flipped.", cmp.flips());
    Ok(())
}

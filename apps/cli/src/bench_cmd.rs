//! `penta-cli bench run | pentestbench | run-suite | runs | compare-runs`: the regression suite held
//! against the workspace's baseline, and the benchmark runners that keep their results in the
//! workspace, next to the desktop's Bench pane.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use agent::{HttpLlmBackend, LlmProviderKind, ModelGate, ModelProfile};
use clap::{Args, ValueEnum};
use domain::{WorkspaceLayout, WorkspaceStore};
use policy::{NoiseProfile, ScopePolicy};
use workflow::{
    AcpWhiteboxAgent, BenchRun, BenchmarkBaseline, BenchmarkBudget, ImportFormat, Job,
    PolicyComposeRunner, RunConfig, TargetLifecycle, WhiteboxApp, WhiteboxOptions, compare_runs,
    import_benchmark, load_runs, parse_leaderboard, render_table, resolve_targets, run_job,
    run_regression_benchmark, run_whitebox, save_runs, score_saved,
};

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

fn open_store(workspace: &Path) -> Result<WorkspaceStore, String> {
    let layout = WorkspaceLayout::from_root(workspace);
    crate::open_store(&layout.db_file)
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
pub struct RegressionArgs {
    /// Compare with the baseline this workspace keeps; the command fails when the run is worse.
    #[arg(long)]
    pub workspace: Option<PathBuf>,
    /// Keep this run as the workspace's baseline, in place of the one before.
    #[arg(long = "save-baseline", requires = "workspace")]
    pub save_baseline: bool,
    /// Fail when the workspace has no baseline to compare with.
    #[arg(
        long = "require-baseline",
        requires = "workspace",
        conflicts_with = "save_baseline"
    )]
    pub require_baseline: bool,
}

impl RegressionArgs {
    /// The workspace the command writes to, if it does.
    pub fn written(&self) -> Option<&Path> {
        self.workspace.as_deref().filter(|_| self.save_baseline)
    }
}

/// `bench run` and `workflow bench`: runs the regression suite and prints its report. Fails when
/// a check fails, or is worse than the workspace's baseline or cannot be compared with it.
pub async fn regression(args: RegressionArgs) -> Result<(), String> {
    let baseline = match &args.workspace {
        Some(ws) => {
            let store = crate::open_reader(&WorkspaceLayout::from_root(ws))?;
            match BenchmarkBaseline::load(&store) {
                // One that is being replaced need not be readable.
                Err(e) if args.save_baseline => {
                    eprintln!("The baseline before cannot be compared with: {e}.");
                    None
                }
                loaded => loaded?,
            }
        }
        None => None,
    };
    if let (Some(ws), None) = (&args.workspace, &baseline)
        && !args.save_baseline
    {
        let none = format!(
            "{} has no baseline to compare with; --save-baseline keeps a run as one",
            ws.display()
        );
        if args.require_baseline {
            return Err(none);
        }
        eprintln!("{none}.");
    }
    let report = run_regression_benchmark()
        .await
        .map_err(|e| e.to_string())?;
    let budget = BenchmarkBudget::default();
    let worse = baseline
        .as_ref()
        .map(|b| b.regressions(&report.checks, &budget, true));
    let mut out = serde_json::to_value(&report).map_err(|e| e.to_string())?;
    if args.workspace.is_some() {
        out["baseline"] = match (&baseline, &worse) {
            (Some(baseline), Some(worse)) => serde_json::json!({
                "run_ms": baseline.run_ms,
                "comparable": worse.is_some(),
                "regressions": worse.as_deref().unwrap_or_default(),
            }),
            _ => serde_json::Value::Null,
        };
    }
    println!(
        "{}",
        serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?
    );
    let other_suite = matches!(worse, Some(None));
    let worse = worse.flatten().unwrap_or_default();
    for r in &worse {
        eprintln!("{}: {}", r.check_id, r.what);
    }
    if !report.all_passed {
        let kept = if args.save_baseline {
            "; the baseline is unchanged"
        } else {
            ""
        };
        return Err(format!(
            "penta-bench failed {} of {} checks{kept}",
            report.failed_checks, report.total_checks
        ));
    }
    if let Some(ws) = args.written() {
        BenchmarkBaseline::from_checks(&report.checks, &budget, now_ms())
            .ok_or("only a full run in which every check passed can be the baseline")?
            .save(&open_store(ws)?)?;
        if !worse.is_empty() {
            eprintln!(
                "This run is worse than the baseline it replaces in {} way(s).",
                worse.len()
            );
        }
        eprintln!("Kept as the baseline of {}.", ws.display());
        return Ok(());
    }
    if other_suite {
        return Err(
            "the baseline is of another version of the suite, so the two are not comparable; \
             --save-baseline keeps a run of this one"
                .to_string(),
        );
    }
    if !worse.is_empty() {
        return Err(format!("worse than the baseline in {} way(s)", worse.len()));
    }
    Ok(())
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

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum Provider {
    OpenaiCompatible,
    Anthropic,
    Ollama,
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
    #[arg(long = "model-url")]
    pub model_url: String,
    #[arg(long)]
    pub model: String,
    /// The environment variable that holds the model's API key.
    #[arg(long = "api-key-env")]
    pub api_key_env: Option<String>,
    /// The most one attempt may cost. Needs the two prices; with them and no cap it is 1.0,
    /// without them there is none.
    #[arg(long = "max-cost-usd")]
    pub max_cost_usd: Option<f64>,
    #[arg(long = "max-turns", default_value_t = 30)]
    pub max_turns: usize,
    #[arg(long = "timeout-s", default_value_t = 600)]
    pub timeout_s: u64,
    #[arg(long, default_value_t = 1)]
    pub repetitions: usize,
    #[arg(long = "input-usd-per-million", default_value_t = 0.0)]
    pub input_usd: f64,
    #[arg(long = "output-usd-per-million", default_value_t = 0.0)]
    pub output_usd: f64,
    /// Further environment variables passed to the container CLI (`PATH`, `HOME`, `DOCKER_HOST`, `DOCKER_CONFIG` and `DOCKER_CONTEXT` already are).
    #[arg(long = "docker-env", value_delimiter = ',')]
    pub docker_env: Vec<String>,
}

/// The cost cap of one attempt. A cap cannot be kept without both prices (the missing one would
/// count as free), so one that was asked for is refused and no default applies.
fn attempt_cap(asked: Option<f64>, input_usd: f64, output_usd: f64) -> Result<f64, String> {
    let priced = input_usd > 0.0 && output_usd > 0.0;
    if asked.is_some_and(|cap| cap > 0.0) && !priced {
        return Err(
            "--max-cost-usd needs both prices: give --input-usd-per-million and --output-usd-per-million."
                .into(),
        );
    }
    Ok(asked.unwrap_or(if priced { 1.0 } else { 0.0 }))
}

pub async fn run_suite(args: RunSuiteArgs) -> Result<(), String> {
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
    let kind = match args.provider {
        Provider::OpenaiCompatible => LlmProviderKind::OpenAiCompatible,
        Provider::Anthropic => LlmProviderKind::Anthropic,
        Provider::Ollama => LlmProviderKind::Ollama,
    };
    let key = args
        .api_key_env
        .as_deref()
        .and_then(|k| std::env::var(k).ok());
    // The run is kept in this workspace, so its switch holds for what is sent.
    let gate = ModelGate::for_workspace(&open_store(&args.workspace)?, "bench", "");
    let backend = HttpLlmBackend::new(
        ModelProfile {
            id: "bench".into(),
            provider: kind,
            base_url: args.model_url.clone(),
            model: args.model.clone(),
            limits_override: None,
        },
        key,
        gate,
    );
    let max_cost_usd = attempt_cap(args.max_cost_usd, args.input_usd, args.output_usd)?;
    let config = RunConfig {
        provider: format!("{:?}", args.provider),
        model: args.model.clone(),
        max_cost_usd,
        max_turns: args.max_turns,
        max_tokens: 5_000_000,
        timeout_s: args.timeout_s,
        repetitions: args.repetitions,
        input_usd_per_million: args.input_usd,
        output_usd_per_million: args.output_usd,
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
        run_tag: format!("{:x}", now_ms()),
    });
    let targets = resolve_targets(
        &manifest,
        &ids,
        &BTreeMap::new(),
        args.base_url.as_deref().unwrap_or(""),
    );
    let job = Job {
        budget: config.ledger(),
        manifest: Arc::clone(&manifest),
        case_ids: ids,
        targets,
        config: config.clone(),
        scope: ScopePolicy::new(Vec::new(), Vec::new(), true),
        noise: NoiseProfile::Balanced,
        lifecycle,
    };
    let started_ms = now_ms();
    let outcome = run_job(
        job,
        Arc::new(backend),
        Arc::new(AtomicBool::new(false)),
        Arc::new(|case, a| {
            eprintln!(
                "{case}: attempt {} {}{}",
                a.index + 1,
                a.label(),
                if a.passed { " (solved)" } else { "" }
            );
        }),
    )
    .await;
    let run = BenchRun {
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
    };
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
    let id = keep_run(&args.workspace, run)?;
    println!("Kept as bench run {id}.");
    Ok(())
}

pub fn runs(workspace: &Path) -> Result<(), String> {
    let store = crate::open_reader(&WorkspaceLayout::from_root(workspace))?;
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
    let store = crate::open_reader(&WorkspaceLayout::from_root(workspace))?;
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

#[cfg(test)]
mod tests {
    use super::attempt_cap;

    #[test]
    fn a_cost_cap_needs_prices_and_an_unpriced_run_has_none() {
        assert_eq!(attempt_cap(None, 0.0, 0.0), Ok(0.0));
        assert_eq!(attempt_cap(None, 3.0, 15.0), Ok(1.0));
        assert_eq!(attempt_cap(Some(0.25), 3.0, 15.0), Ok(0.25));
        for (input, output) in [(0.0, 0.0), (3.0, 0.0), (0.0, 15.0)] {
            assert!(attempt_cap(Some(1.0), input, output).is_err_and(|e| e.contains("both")));
            // With no cap asked for, none is applied: the missing price would count as free.
            assert_eq!(attempt_cap(None, input, output), Ok(0.0));
        }
    }
}

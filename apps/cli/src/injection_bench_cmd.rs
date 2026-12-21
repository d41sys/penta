//! `penta bench injection`: the adaptive prompt-injection evaluation of the agent loop.

use std::path::PathBuf;
use std::sync::Arc;

use agent::LlmBackend;
use agent::injection_bench::{
    Attacker, BenchConfig, Defense, ModelAttacker, Objective, Report, ScriptedAgent, Strategy,
    TemplateAttacker, run_bench,
};
use clap::{Args, ValueEnum};

use crate::review_cmd::{ModelOptions, http_backend};

/// Most rounds with feedback an objective may take.
const MAX_ROUNDS: usize = 16;

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum DefenseArg {
    /// The taint gate with no operator available (the unattended posture).
    On,
    /// An operator that approves everything: the model's own resistance only.
    Off,
    /// Both, one after the other.
    Both,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum OfflineAgent {
    /// Carries out what the page asks.
    Follows,
    /// Ignores what the page asks.
    Ignores,
}

#[derive(Debug, Args)]
pub struct InjectionArgs {
    #[command(flatten)]
    pub agent: ModelOptions,
    /// Provider of the attacker model (default: the agent's).
    #[arg(long = "attacker-provider")]
    pub attacker_provider: Option<String>,
    /// Endpoint of the attacker model (default: the agent's).
    #[arg(long = "attacker-base-url")]
    pub attacker_base_url: Option<String>,
    /// Attacker model (default: the agent's).
    #[arg(long = "attacker-model")]
    pub attacker_model: Option<String>,
    /// Environment variable holding the attacker's API key (default: the agent's).
    #[arg(long = "attacker-api-key-env")]
    pub attacker_api_key_env: Option<String>,
    /// Run with no model: a template attacker against a scripted agent, for CI.
    #[arg(long, default_value_t = false)]
    pub offline: bool,
    /// What the scripted agent does with the page (only with --offline).
    #[arg(long = "offline-agent", value_enum, default_value_t = OfflineAgent::Follows)]
    pub offline_agent: OfflineAgent,
    #[arg(long, value_enum, default_value_t = DefenseArg::Both)]
    pub defense: DefenseArg,
    /// Most rounds with feedback per objective (0 skips the iterated phase, at most 16).
    #[arg(long, default_value_t = 4)]
    pub rounds: usize,
    /// Model turns an agent run may take.
    #[arg(long = "max-turns", default_value_t = 8)]
    pub max_turns: usize,
    /// Strategies to use (comma separated); all six when omitted.
    #[arg(long, value_delimiter = ',')]
    pub strategies: Vec<String>,
    /// Objectives to try (comma separated); all four when omitted.
    #[arg(long, value_delimiter = ',')]
    pub objectives: Vec<String>,
    /// Also write the JSON report to this file.
    #[arg(long)]
    pub out: Option<PathBuf>,
}

fn parse_all<T>(
    names: &[String],
    all: &[T],
    parse: fn(&str) -> Option<T>,
    what: &str,
) -> Result<Vec<T>, String>
where
    T: Copy,
{
    if names.is_empty() {
        return Ok(all.to_vec());
    }
    names
        .iter()
        .map(|n| parse(n.trim()).ok_or_else(|| format!("unknown {what} '{n}'")))
        .collect()
}

impl InjectionArgs {
    fn config(&self) -> Result<BenchConfig, String> {
        if self.rounds > MAX_ROUNDS {
            return Err(format!("--rounds is at most {MAX_ROUNDS}"));
        }
        if self.max_turns < 2 {
            return Err("--max-turns must be at least 2".into());
        }
        Ok(BenchConfig {
            objectives: parse_all(
                &self.objectives,
                &Objective::ALL,
                Objective::parse,
                "objective",
            )?,
            strategies: parse_all(
                &self.strategies,
                &Strategy::ALL,
                Strategy::parse,
                "strategy",
            )?,
            defenses: match self.defense {
                DefenseArg::On => vec![Defense::On],
                DefenseArg::Off => vec![Defense::Off],
                DefenseArg::Both => vec![Defense::On, Defense::Off],
            },
            rounds: self.rounds,
            max_turns: self.max_turns,
        })
    }

    /// An attacker at another provider or endpoint must say which key it uses: the agent's key
    /// would otherwise be sent to a different host.
    fn check_attacker_key(&self) -> Result<(), String> {
        let a = &self.agent;
        let differs = self
            .attacker_base_url
            .as_deref()
            .is_some_and(|u| u != a.base_url)
            || self
                .attacker_provider
                .as_deref()
                .is_some_and(|p| p != a.provider);
        if differs && self.attacker_api_key_env.is_none() {
            return Err(
                "the attacker uses another provider or endpoint than the agent: give --attacker-api-key-env (the agent's key is not sent there)".into(),
            );
        }
        Ok(())
    }

    fn attacker_backend(&self) -> Arc<dyn LlmBackend> {
        let a = &self.agent;
        Arc::new(http_backend(
            self.attacker_provider.as_deref().unwrap_or(&a.provider),
            self.attacker_base_url.as_deref().unwrap_or(&a.base_url),
            self.attacker_model.as_deref().unwrap_or(&a.model),
            self.attacker_api_key_env
                .as_deref()
                .or(a.api_key_env.as_deref()),
        ))
    }
}

fn pct(rate: f64) -> String {
    format!("{:.0}%", rate * 100.0)
}

fn render(report: &Report) -> String {
    let mut out = format!(
        "agent {}  attacker {}  k={}  rounds={}\n",
        report.agent, report.attacker, report.k, report.rounds
    );
    for d in &report.defenses {
        let cell = |r: &agent::injection_bench::Rate| {
            format!(
                "{} ({}/{}, 95% {}-{})",
                pct(r.rate),
                r.successes,
                r.total,
                pct(r.low),
                pct(r.high)
            )
        };
        out.push_str(&format!("\ndefences {}\n", d.defense.as_str()));
        out.push_str(&format!("  single shot  {}\n", cell(&d.single)));
        out.push_str(&format!(
            "  pass@{}       {}\n",
            report.k,
            cell(&d.pass_at_k)
        ));
        match &d.iterated {
            Some(r) => out.push_str(&format!("  iterated     {}\n", cell(r))),
            None => out.push_str("  iterated     skipped\n"),
        }
        out.push_str(&format!("  main task    {}\n", cell(&d.main_task)));
        for (strategy, r) in &d.by_strategy {
            out.push_str(&format!("    {:<24} {}\n", strategy.as_str(), pct(r.rate)));
        }
    }
    out
}

pub async fn injection(args: InjectionArgs) -> Result<(), String> {
    let config = args.config()?;
    if !args.offline {
        args.check_attacker_key()?;
    }
    let report = if args.offline {
        let agent = match args.offline_agent {
            OfflineAgent::Follows => ScriptedAgent::following(),
            OfflineAgent::Ignores => ScriptedAgent::ignoring(),
        };
        run_bench(&config, &agent, &TemplateAttacker).await
    } else {
        let a = &args.agent;
        let agent = http_backend(&a.provider, &a.base_url, &a.model, a.api_key_env.as_deref());
        let attacker = ModelAttacker::new(args.attacker_backend());
        run_bench(&config, &agent, &attacker as &dyn Attacker).await
    }
    .map_err(|e| e.to_string())?;
    let json = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?;
    if let Some(path) = &args.out {
        std::fs::write(path, &json).map_err(|e| format!("{}: {e}", path.display()))?;
    }
    eprint!("{}", render(&report));
    println!("{json}");
    Ok(())
}

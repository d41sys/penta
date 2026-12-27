//! Starting, stopping and finishing a run: what the New run dialog asks is checked here, a
//! run is started on the host's runtime, its progress comes back one attempt at a time, and
//! its result is kept in the workspace.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use agent::{HttpLlmBackend, ModelGate, ModelProfile};
use policy::NoiseProfile;
use weft::kit::Tone;
use workflow::{
    BenchRun, EvalReplayConfig, Job, JobOutcome, OnAttempt, RunConfig, RunMode, TokenPricing,
    resolve_targets, run_eval_suite_replay, run_job,
};

use super::runs::{Mode, RunDialog};
use super::templates::builtin_suite_template;
use super::{Running, store};
use crate::App;
use crate::host::{Host, now_ms};
use crate::panes::agent::settings;

/// What a run asks of each attempt, as typed and checked.
struct Limits {
    max_cost_usd: f64,
    max_turns: usize,
    max_tokens: u64,
    timeout_s: u64,
    repetitions: usize,
    input_usd: f64,
    output_usd: f64,
    run_budget_usd: f64,
    run_budget_tokens: u64,
}

/// What a run could spend at the most, against what the run may spend.
pub(super) struct Estimate {
    pub attempts: usize,
    pub worst_usd: f64,
    pub worst_tokens: u64,
    pub budget_usd: f64,
    pub budget_tokens: u64,
}

impl Estimate {
    pub(super) fn over(&self) -> bool {
        (self.budget_usd > 0.0 && self.worst_usd > self.budget_usd)
            || (self.budget_tokens > 0 && self.worst_tokens > self.budget_tokens)
    }

    /// What a confirmation is for: a changed number asks again.
    fn signature(&self) -> String {
        format!(
            "{} {} {} {} {}",
            self.attempts, self.worst_usd, self.worst_tokens, self.budget_usd, self.budget_tokens
        )
    }
}

fn estimate_of(l: &Limits, cases: usize) -> Estimate {
    let attempts = cases * l.repetitions;
    let per_attempt_usd = if l.max_cost_usd > 0.0 {
        l.max_cost_usd
    } else {
        l.max_tokens as f64 * l.input_usd.max(l.output_usd) / 1_000_000.0
    };
    Estimate {
        attempts,
        worst_usd: per_attempt_usd * attempts as f64,
        worst_tokens: l.max_tokens.saturating_mul(attempts as u64),
        budget_usd: l.run_budget_usd,
        budget_tokens: l.run_budget_tokens,
    }
}

/// The worst case of the run the dialog describes, when its numbers parse and a benchmark is
/// there to run.
pub(super) fn estimate(app: &App, d: &RunDialog) -> Option<Estimate> {
    let limits = parse_limits(d).ok()?;
    let (ids, _) = plan(app, d.only_chosen)?;
    Some(estimate_of(&limits, ids.len()))
}

/// Whether `d` confirmed the worst case it shows now.
pub(super) fn confirmed(d: &RunDialog, e: &Estimate) -> bool {
    d.confirmed.as_deref() == Some(e.signature().as_str())
}

fn number<T>(label: &str, raw: &str, min: T, max: T) -> Result<T, String>
where
    T: std::str::FromStr + PartialOrd + std::fmt::Display + Copy,
{
    let v = raw.trim().parse::<T>().map_err(|_| {
        crate::i18n::format(
            "bench.limit.number",
            &[("label", &label), ("example", &min)],
        )
    })?;
    if v < min || v > max {
        return Err(crate::i18n::format(
            "bench.limit.range",
            &[("label", &label), ("min", &min), ("max", &max)],
        ));
    }
    Ok(v)
}

fn money(label: &str, raw: &str, max: f64) -> Result<f64, String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Ok(0.0);
    }
    let v = raw.parse::<f64>().map_err(|_| {
        crate::i18n::format(
            "bench.limit.number",
            &[("label", &label), ("example", &"0.50")],
        )
    })?;
    if !v.is_finite() || !(0.0..=max).contains(&v) {
        return Err(crate::i18n::format(
            "bench.limit.range",
            &[("label", &label), ("min", &0), ("max", &max)],
        ));
    }
    Ok(v)
}

fn parse_limits(d: &RunDialog) -> Result<Limits, String> {
    let said = crate::i18n::text;
    let l = Limits {
        max_cost_usd: money(&said("bench.field.cost_cap"), &d.max_cost, 1000.0)?,
        max_turns: number(&said("bench.field.steps"), &d.max_turns, 1, 500)?,
        max_tokens: number(&said("bench.field.tokens"), &d.max_tokens, 1000, 10_000_000)?,
        timeout_s: number(&said("bench.field.time_limit"), &d.timeout, 5, 7200)?,
        repetitions: number(&said("bench.field.repetitions"), &d.repetitions, 1, 10)?,
        input_usd: money(&said("bench.field.input_price"), &d.price_in, 10_000.0)?,
        output_usd: money(&said("bench.field.output_price"), &d.price_out, 10_000.0)?,
        run_budget_usd: money(
            &said("bench.field.run_budget"),
            &d.run_budget_usd,
            100_000.0,
        )?,
        run_budget_tokens: number(
            &said("bench.field.run_tokens"),
            &d.run_budget_tokens,
            1000,
            10_000_000_000,
        )?,
    };
    // A missing price would count as free.
    if (l.max_cost_usd > 0.0 || l.run_budget_usd > 0.0)
        && (l.input_usd <= 0.0 || l.output_usd <= 0.0)
    {
        return Err(said("bench.limit.prices"));
    }
    Ok(l)
}

/// The scored cases a run would run, and how many of them need an address and have none.
pub(super) fn plan(app: &App, only_chosen: bool) -> Option<(Vec<String>, usize)> {
    let st = &app.bench;
    let import = st.chosen_import()?;
    let manifest = &import.manifest;
    let chosen = st
        .chosen_manifest_case
        .and_then(|i| manifest.cases.get(i))
        .map(|c| c.id.clone());
    let ids: Vec<String> = manifest
        .cases
        .iter()
        .filter(|c| c.scorer.is_scored())
        .filter(|c| !only_chosen || chosen.as_deref() == Some(c.id.as_str()))
        .map(|c| c.id.clone())
        .collect();
    let targets = resolve_targets(manifest, &ids, &st.case_urls, &st.base_url);
    let missing = manifest
        .cases
        .iter()
        .filter(|c| ids.contains(&c.id) && c.target.kind == workflow::TargetKind::Url)
        .filter(|c| !targets.contains_key(&c.id))
        .count();
    Some((ids, missing))
}

pub(super) fn start(app: &mut App) {
    if app.bench.running.is_some() {
        return;
    }
    let Some(host) = app.host.clone() else {
        fail(app, app.text("bench.run.no_workspace"));
        return;
    };
    let mode = match app.bench.dialog.as_ref() {
        Some(d) => d.mode,
        None => return,
    };
    match mode {
        Mode::Agent => start_agent(app, host),
        Mode::Replay => start_replay(app, host),
    }
}

fn fail(app: &mut App, why: impl Into<String>) {
    if let Some(d) = app.bench.dialog.as_mut() {
        d.error = Some(why.into());
    }
}

fn d_confirmed(app: &App, e: &Estimate) -> bool {
    app.bench.dialog.as_ref().is_some_and(|d| confirmed(d, e))
}

fn start_agent(app: &mut App, host: Arc<Host>) {
    let Some(d) = app.bench.dialog.as_ref() else {
        return;
    };
    let limits = match parse_limits(d) {
        Ok(l) => l,
        Err(e) => return fail(app, e),
    };
    let Some(provider) = app.agent.linked.providers.get(d.provider).cloned() else {
        return fail(app, app.text("bench.run.no_model"));
    };
    let Some((ids, _)) = plan(app, d.only_chosen) else {
        return fail(app, app.text("bench.run.import_first"));
    };
    if ids.is_empty() {
        return fail(app, app.text("bench.run.no_case"));
    }
    let Some(import) = app.bench.chosen_import() else {
        return;
    };
    let manifest = Arc::clone(&import.manifest);
    let targets: BTreeMap<String, String> =
        resolve_targets(&manifest, &ids, &app.bench.case_urls, &app.bench.base_url);
    let est = estimate_of(&limits, ids.len());
    if est.over() && !d_confirmed(app, &est) {
        if let Some(d) = app.bench.dialog.as_mut() {
            d.confirmed = Some(est.signature());
            d.error = None;
        }
        return;
    }
    let start_targets = app.bench.dialog.as_ref().is_some_and(|d| d.start_targets);
    let total = ids.len() * limits.repetitions;
    let stop = Arc::new(AtomicBool::new(false));
    let started = now_ms();
    app.bench.dialog = None;
    app.bench.run_error = None;
    app.bench.running = Some(Running {
        stop: Arc::clone(&stop),
        done: 0,
        total,
        spent_usd: 0.0,
        current: String::new(),
    });

    let unlinked = app.text("bench.run.unlinked");
    let ui = app.ui.clone();
    let on_attempt: OnAttempt = Arc::new(move |case_id, attempt| {
        let Some(ui) = &ui else {
            return;
        };
        let (case_id, cost) = (case_id.to_string(), attempt.cost_usd);
        ui.send(move |app: &mut App, _| {
            if let Some(r) = app.bench.running.as_mut() {
                r.done += 1;
                r.spent_usd += cost;
                r.current = case_id;
            }
        });
    });
    let fut = async move {
        let cfg = {
            let host = Arc::clone(&host);
            let id = provider.id.clone();
            tokio::task::spawn_blocking(move || settings::llm_config(&host, Some(&id)))
                .await
                .map_err(|e| e.to_string())??
        }
        .ok_or(unlinked)?;
        // One model only: a failover to another would make the scores a mixture. The backend is
        // not the pool, because each attempt sets how many tokens a reply may ask for.
        let gate = ModelGate::for_workspace(&host.store, "bench", "");
        let backend = HttpLlmBackend::new(
            ModelProfile {
                id: cfg.id.clone(),
                provider: cfg.provider.into(),
                base_url: cfg.base_url.clone(),
                model: cfg.model.clone(),
                limits_override: None,
            },
            (!cfg.api_key.trim().is_empty()).then_some(cfg.api_key.clone()),
            gate,
        );
        let noise = host
            .store
            .get_kv("noise_profile")
            .ok()
            .flatten()
            .map_or(NoiseProfile::Balanced, |raw| {
                NoiseProfile::from_str_lossy(&raw)
            });
        let scope = host.scope.lock().await.clone();
        let config = RunConfig {
            provider: cfg.name,
            model: cfg.model,
            max_cost_usd: limits.max_cost_usd,
            max_turns: limits.max_turns,
            max_tokens: limits.max_tokens,
            timeout_s: limits.timeout_s,
            repetitions: limits.repetitions,
            input_usd_per_million: limits.input_usd,
            output_usd_per_million: limits.output_usd,
            run_budget_usd: limits.run_budget_usd,
            run_budget_tokens: limits.run_budget_tokens,
        };
        let job = Job {
            budget: config.ledger(),
            manifest: Arc::clone(&manifest),
            case_ids: ids,
            targets,
            config: config.clone(),
            scope,
            noise,
            lifecycle: start_targets.then(|| workflow::TargetLifecycle {
                runner: Arc::new(workflow::PolicyComposeRunner::from_environment(&[])),
                probe: Arc::new(workflow::LoopbackProbe),
                options: workflow::UpOptions::default(),
                run_tag: format!("{started:x}"),
            }),
        };
        let outcome = run_job(job, Arc::new(backend), stop, on_attempt).await;
        Ok::<_, String>((manifest, config, outcome))
    };
    app.spawn(fut, move |app, _, result| match result {
        Ok((manifest, config, outcome)) => finished(
            app,
            RunMode::Agent,
            manifest.name.clone(),
            manifest.id.clone(),
            config,
            started,
            outcome,
        ),
        Err(e) => ended_in_error(app, e),
    });
}

fn start_replay(app: &mut App, host: Arc<Host>) {
    let Some(d) = app.bench.dialog.as_ref() else {
        return;
    };
    let reps = match number(&app.text("bench.field.repetitions"), &d.repetitions, 1, 10) {
        Ok(n) => n,
        Err(e) => return fail(app, e),
    };
    let (input_usd, output_usd) = match (
        money(&app.text("bench.field.input_price"), &d.price_in, 10_000.0),
        money(
            &app.text("bench.field.output_price"),
            &d.price_out,
            10_000.0,
        ),
    ) {
        (Ok(a), Ok(b)) => (a, b),
        (Err(e), _) | (_, Err(e)) => return fail(app, e),
    };
    let Some(session) = d.sessions.as_ref().and_then(|s| s.get(d.session)).cloned() else {
        return fail(app, app.text("bench.run.no_recording"));
    };
    let mut spec = builtin_suite_template(d.suite);
    let needed = spec.samples.len() * reps;
    if session.turns < needed {
        let turns = app.plural(
            "bench.count.turns",
            session.turns as f64,
            &[("count", &session.turns)],
        );
        return fail(
            app,
            app.format(
                "bench.run.too_short",
                &[("turns", &turns), ("needed", &needed)],
            ),
        );
    }
    spec.pricing = TokenPricing {
        input_usd_per_million: input_usd,
        output_usd_per_million: output_usd,
    };
    let stop = Arc::new(AtomicBool::new(false));
    let started = now_ms();
    app.bench.dialog = None;
    app.bench.run_error = None;
    app.bench.running = Some(Running {
        stop,
        done: 0,
        total: spec.samples.len() * reps,
        spent_usd: 0.0,
        current: session.id.clone(),
    });
    let config = EvalReplayConfig {
        attempts_per_sample: reps,
        system_prompt: None,
        fixed_latency_ms: Some(0),
    };
    let store = host.store.clone();
    let id = session.id;
    app.spawn(
        async move {
            run_eval_suite_replay(&spec, &store, &id, &config)
                .await
                .map_err(|e| e.to_string())
        },
        move |app, _, result| match result {
            Ok(report) => {
                let run = BenchRun::from_eval_report(
                    report,
                    RunMode::Replay,
                    0,
                    now_ms(),
                    input_usd,
                    output_usd,
                );
                let mut run = run;
                run.started_ms = started;
                app.bench.running = None;
                add(app, run);
            }
            Err(e) => ended_in_error(app, e),
        },
    );
}

pub(super) fn stop(app: &mut App) {
    if let Some(r) = &app.bench.running {
        r.stop.store(true, Ordering::Relaxed);
    }
}

fn ended_in_error(app: &mut App, why: String) {
    app.bench.running = None;
    app.bench.run_error = Some(why.clone());
    app.toast(
        Tone::Danger,
        app.format("bench.run.did_not_start", &[("error", &why)]),
    );
}

fn finished(
    app: &mut App,
    mode: RunMode,
    suite: String,
    suite_id: String,
    config: RunConfig,
    started_ms: i64,
    outcome: JobOutcome,
) {
    app.bench.running = None;
    if outcome.cases.iter().all(|c| c.attempts.is_empty()) && outcome.stopped {
        app.toast(Tone::Warning, app.text("bench.run.stopped_early"));
        return;
    }
    let run = BenchRun {
        id: 0,
        mode,
        suite,
        suite_id,
        config,
        started_ms,
        finished_ms: now_ms(),
        stopped: outcome.stopped,
        cases: outcome.cases,
        note: outcome.note,
        report: None,
        whitebox: None,
    };
    add(app, run);
}

/// Keeps a finished run, chooses it, saves the runs and says what it scored.
fn add(app: &mut App, run: BenchRun) {
    let id = app.bench.push_run(run);
    store::save(app);
    let Some(run) = app.bench.run(id) else {
        return;
    };
    let (solved, scored) = run.solved_cases();
    let tone = if run.stopped {
        Tone::Warning
    } else {
        Tone::Success
    };
    let words = if run.stopped {
        app.format(
            "bench.run.stopped",
            &[("solved", &solved), ("scored", &scored)],
        )
    } else {
        app.format(
            "bench.run.finished",
            &[
                ("solved", &solved),
                ("scored", &scored),
                ("cost", &super::usd(run.cost_usd())),
                ("time", &super::duration(run.wall_ms())),
            ],
        )
    };
    app.toast(tone, words);
}

#[cfg(test)]
mod tests {
    use super::super::runs::Mode;
    use super::{RunDialog, parse_limits};

    #[test]
    fn a_dollar_limit_needs_both_prices() {
        let limits = |cost: &str, budget: &str, input: &str, output: &str| {
            let mut d = RunDialog::new(Mode::Agent);
            d.max_cost = cost.into();
            d.run_budget_usd = budget.into();
            d.price_in = input.into();
            d.price_out = output.into();
            parse_limits(&d).map(|_| ())
        };
        for (input, output) in [("", ""), ("3", ""), ("", "15")] {
            for (cost, budget) in [("1", "0"), ("0", "10")] {
                assert!(
                    limits(cost, budget, input, output)
                        .is_err_and(|e| e.contains("needs both prices")),
                    "{cost} {budget} {input:?} {output:?}"
                );
            }
            assert!(limits("0", "0", input, output).is_ok());
        }
        assert!(limits("1", "10", "3", "15").is_ok());
    }
}

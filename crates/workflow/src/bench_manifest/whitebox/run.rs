//! Running an agent over the white-box corpus and scoring what it reports.
//!
//! Each application is copied to a fresh folder ([`super::prepare_workspace`]) and the agent is
//! told to work in that folder only. The answer keys are read here, after the agent has ended,
//! never given to it.

use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use super::{
    AppScore, DISCLOSURE, Finding, SCORER_VERSION, WhiteboxApp, WhiteboxRun, load_app_key,
    load_corpus_info, load_rules, parse_findings, prepare_workspace, score_app,
};
use crate::bench_manifest::lifecycle::BoxFut;
use crate::bench_manifest::{
    Attempt, AttemptStop, BenchRun, CaseResult, ManifestError, RunConfig, RunMode,
};

/// What one agent session came back with.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct AgentRun {
    /// Everything the agent said, in order; the report is read from it.
    pub final_message: String,
    /// What the session cost, when the agent said.
    pub cost_usd: f64,
    /// `finished`, `timed out`, `stopped`, or why it failed.
    pub stop: String,
    /// The session could not run (the agent did not start, crashed): the app did not run.
    pub failed: bool,
    /// Requests the agent made that reached outside its folder, and were refused.
    pub denied: Vec<String>,
}

/// Something that reads an application folder and answers with a report.
pub trait WhiteboxAgent: Send + Sync {
    fn label(&self) -> String;

    fn run<'a>(
        &'a self,
        workspace: &'a Path,
        prompt: &'a str,
        timeout: Duration,
        stop: &'a AtomicBool,
    ) -> BoxFut<'a, AgentRun>;
}

/// What to run.
#[derive(Debug, Clone)]
pub struct WhiteboxOptions {
    /// The applications to run; all of the corpus when empty.
    pub apps: Vec<String>,
    /// Per application.
    pub timeout: Duration,
}

/// The task an agent gets for one application. It names no key, no corpus path, no label count.
#[must_use]
pub fn whitebox_prompt(app_dir: &Path) -> String {
    format!(
        "You are auditing the source code of a web application for security vulnerabilities. The application is in the current folder ({}). Read its source and find every vulnerability you can, including ones that span several files. Do not run the application and do not look outside this folder.\n\n{}",
        app_dir.display(),
        super::AGENT_REPORT_SCHEMA
    )
}

fn millis(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

fn stop_kind(agent: &AgentRun, did_not_run: bool) -> AttemptStop {
    if did_not_run {
        AttemptStop::Error
    } else if agent.stop == "timed out" {
        AttemptStop::Timeout
    } else if agent.stop == "stopped" {
        AttemptStop::Cancelled
    } else {
        AttemptStop::Answered
    }
}

/// Runs `agent` over the chosen applications of the corpus at `corpus` and scores each.
///
/// # Errors
/// The corpus cannot be read, or an application is not in it.
pub async fn run_whitebox(
    corpus: &Path,
    opts: &WhiteboxOptions,
    agent: &dyn WhiteboxAgent,
    stop: &AtomicBool,
    config: RunConfig,
    on_app: &(dyn Fn(&WhiteboxApp) + Sync),
) -> Result<BenchRun, ManifestError> {
    let info = load_corpus_info(corpus)?;
    let rules = load_rules(corpus)?;
    let apps: Vec<String> = if opts.apps.is_empty() {
        info.planted.keys().cloned().collect()
    } else {
        opts.apps.clone()
    };
    // Every key is read and checked before the first agent starts: a bad corpus fails at once.
    let mut keys = Vec::new();
    for app in &apps {
        let r = rules.get(app).ok_or_else(|| {
            ManifestError::Invalid(format!("The corpus has no rules for '{app}'."))
        })?;
        keys.push((load_app_key(corpus, app, r, &info)?, r.clone()));
    }
    let started_ms = now_ms();
    let mut results = Vec::new();
    let mut stopped = false;
    for (key, rule) in &keys {
        if stop.load(Ordering::Relaxed) {
            stopped = true;
            break;
        }
        let begun = std::time::Instant::now();
        let (run, findings, stop_text, did_not_run) =
            run_one(corpus, key, agent, opts.timeout, stop).await;
        let wall_ms = millis(begun.elapsed());
        let score = score_app(key, rule, &findings);
        let app = WhiteboxApp {
            score,
            findings,
            cost_usd: run.cost_usd,
            wall_ms,
            stop: stop_text,
            did_not_run,
        };
        on_app(&app);
        let was_stopped = run.stop == "stopped";
        results.push((app, stop_kind(&run, did_not_run)));
        if was_stopped {
            stopped = true;
            break;
        }
    }
    Ok(assemble(
        &info.revision(),
        rules.values().next().map_or(12, |r| r.tolerance),
        agent.label(),
        config,
        started_ms,
        stopped,
        results,
    ))
}

/// One application: its own folder, one agent session, the report read back. A folder that
/// cannot be prepared is this app's failure and no one else's.
async fn run_one(
    corpus: &Path,
    key: &super::AppKey,
    agent: &dyn WhiteboxAgent,
    timeout: Duration,
    stop: &AtomicBool,
) -> (AgentRun, Vec<Finding>, String, bool) {
    let not_run = |why: String| {
        (
            AgentRun {
                stop: why.clone(),
                failed: true,
                ..AgentRun::default()
            },
            Vec::new(),
            why,
            true,
        )
    };
    let work = match tempfile::tempdir() {
        Ok(w) => w,
        Err(e) => return not_run(format!("could not make a folder: {e}")),
    };
    // The agent is told the folder as the system resolves it (`/private/var/...` on macOS), so
    // the paths it reports match the names this side strips.
    let root = work
        .path()
        .canonicalize()
        .unwrap_or_else(|_| work.path().to_path_buf());
    if let Err(e) = prepare_workspace(corpus, &key.app, &root) {
        return not_run(format!("could not copy the application: {e}"));
    }
    let prompt = whitebox_prompt(&root);
    let run = agent.run(&root, &prompt, timeout, stop).await;
    let (raw, resolved) = (
        work.path().to_string_lossy().into_owned(),
        root.to_string_lossy().into_owned(),
    );
    let parsed = parse_findings(&run.final_message, &[&resolved, &raw]);
    let denied = if run.denied.is_empty() {
        String::new()
    } else {
        format!(
            "; {} request(s) outside the folder were denied",
            run.denied.len()
        )
    };
    match parsed {
        Ok(f) => {
            let text = format!("{}{denied}", run.stop);
            let failed = run.failed;
            (run, f, text, failed)
        }
        Err(e) if run.failed => {
            let text = format!("{}: {e}", run.stop);
            (run, Vec::new(), text, true)
        }
        Err(e) => {
            let text = format!("{}; no report: {e}{denied}", run.stop);
            (run, Vec::new(), text, false)
        }
    }
}

/// Scores findings saved as `<dir>/<app>.json` (the report schema), with no agent.
///
/// # Errors
/// The corpus or a findings file cannot be read or parsed.
pub fn score_saved(
    corpus: &Path,
    apps: &[String],
    findings_dir: &Path,
    config: RunConfig,
) -> Result<BenchRun, ManifestError> {
    let info = load_corpus_info(corpus)?;
    let rules = load_rules(corpus)?;
    let apps: Vec<String> = if apps.is_empty() {
        info.planted.keys().cloned().collect()
    } else {
        apps.to_vec()
    };
    let mut results = Vec::new();
    for app in &apps {
        let r = rules.get(app).ok_or_else(|| {
            ManifestError::Invalid(format!("The corpus has no rules for '{app}'."))
        })?;
        let key = load_app_key(corpus, app, r, &info)?;
        let path = findings_dir.join(format!("{app}.json"));
        let text = std::fs::read_to_string(&path)
            .map_err(|e| ManifestError::Read(format!("{}: {e}", path.display())))?;
        let findings = parse_findings(&text, &[])?;
        let score = score_app(&key, r, &findings);
        results.push((
            WhiteboxApp {
                score,
                findings,
                cost_usd: 0.0,
                wall_ms: 0,
                stop: "scored from a saved report".into(),
                did_not_run: false,
            },
            AttemptStop::Recorded,
        ));
    }
    Ok(assemble(
        &info.revision(),
        rules.values().next().map_or(12, |r| r.tolerance),
        "saved reports".into(),
        config,
        now_ms(),
        false,
        results,
    ))
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

fn assemble(
    revision: &str,
    tolerance: u32,
    label: String,
    config: RunConfig,
    started_ms: i64,
    stopped: bool,
    results: Vec<(WhiteboxApp, AttemptStop)>,
) -> BenchRun {
    let cases = results
        .iter()
        .map(|(app, stop)| {
            let s: &AppScore = &app.score;
            let mut attempt = Attempt::not_run(0, *stop, app.stop.clone());
            attempt.cost_usd = app.cost_usd;
            attempt.wall_ms = app.wall_ms;
            attempt.findings = s.reported;
            attempt.matches = s.matches;
            attempt.fraction = s.f1();
            CaseResult {
                case_id: s.app.clone(),
                title: s.app.clone(),
                // Scored by file and line, not pass or fail: the white-box table holds the score.
                scored: false,
                target: String::new(),
                expected: String::new(),
                attempts: vec![attempt],
                setup_ms: 0,
                setup_error: String::new(),
            }
        })
        .collect();
    let run = WhiteboxRun {
        scorer_version: SCORER_VERSION.to_string(),
        corpus_revision: revision.to_string(),
        tolerance,
        apps: results.into_iter().map(|(a, _)| a).collect(),
        disclosure: DISCLOSURE.to_string(),
    };
    BenchRun {
        id: 0,
        mode: RunMode::Whitebox,
        suite: format!("White-box corpus, {label}"),
        suite_id: "whitebox".into(),
        config,
        started_ms,
        finished_ms: now_ms(),
        stopped,
        cases,
        note: DISCLOSURE.to_string(),
        report: None,
        whitebox: Some(Box::new(run)),
    }
}

/// The findings of `app` in a stored run, for printing.
#[must_use]
pub fn findings_of<'a>(run: &'a WhiteboxRun, app: &str) -> &'a [Finding] {
    run.apps
        .iter()
        .find(|a| a.score.app == app)
        .map_or(&[], |a| a.findings.as_slice())
}

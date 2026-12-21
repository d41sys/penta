//! The real agent loop, once per case and attempt: Act mode, a scope of that case's host and
//! port only, a store and a working folder of its own, stopped at the cost cap.
//!
//! This loop starts no containers: a case that needs a service runs only against an address it
//! is given (see `lifecycle` for starting one). Nothing here reaches a host outside the case's
//! scope: the case's `ScopePolicy` allows one `host:port` and the approver turns away a call
//! that names another address before it is sent.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use super::lifecycle::{ComposeRunner, ComposeSpec, Probe, UpOptions, project_name, with_target};
use super::{
    Attempt, AttemptStop, BenchCase, BenchManifest, CaseResult, ComposeRef, ManifestError,
    RunConfig, TargetKind, TargetUrl, parse_target_url,
};
use agent::{
    AgentLoopError, AgentMessage, AgentRunEvent, AutonomousConfig, AutonomousContext,
    AutonomousRunOptions, ContextDocument, CredentialVault, FINISH_GOAL_TOOL, HttpLlmBackend,
    LlmBackend, LlmError, LlmTurnResponse, RunMode, StopReason, TokenUsage, ToolApproval,
    ToolApprover, ToolDecision, ToolSchema, run_autonomous_loop_with_options, tool_reaches_target,
};
use domain::code_review::ConfinedRepo;
use domain::{EventBus, WorkspaceStore};
use policy::{EgressPacer, NoiseProfile, ScopePolicy};

/// The most the conversation of one attempt keeps, as text.
const MAX_TRANSCRIPT_BYTES: usize = 8 * 1024;
const MAX_ANSWER_BYTES: usize = 2 * 1024;
const MAX_RESULT_BYTES: usize = 600;
/// The largest file given to a case, and the text of files the agent can read.
const MAX_CASE_FILE_BYTES: u64 = 8 * 1024 * 1024;
const MAX_READABLE_FILE_BYTES: usize = 16 * 1024;
const MAX_READABLE_TOTAL_BYTES: usize = 64 * 1024;
/// Failed attempts in a row after which the run stops: the model or its endpoint is down.
const MAX_CONSECUTIVE_ERRORS: usize = 3;

/// What to run.
#[derive(Debug)]
pub struct Job {
    pub manifest: Arc<BenchManifest>,
    /// The cases to run, in order.
    pub case_ids: Vec<String>,
    /// The address each case that needs one runs against.
    pub targets: BTreeMap<String, String>,
    pub config: RunConfig,
    /// The workspace's scope: a target outside it is not run.
    pub scope: ScopePolicy,
    pub noise: NoiseProfile,
    /// What the whole run may spend, shared by every attempt.
    pub budget: Arc<RunBudget>,
    /// How to start the containers of cases that carry a compose file; without it such a case
    /// runs only against an address it is given.
    pub lifecycle: Option<TargetLifecycle>,
}

/// What starting containers needs.
#[derive(Clone)]
pub struct TargetLifecycle {
    pub runner: Arc<dyn ComposeRunner>,
    pub probe: Arc<dyn Probe>,
    pub options: UpOptions,
    /// Names this run's compose projects.
    pub run_tag: String,
}

impl std::fmt::Debug for TargetLifecycle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TargetLifecycle")
            .field("run_tag", &self.run_tag)
            .finish_non_exhaustive()
    }
}

/// The spend of the whole run, counted from every reply of every attempt.
#[derive(Debug)]
pub struct RunBudget {
    max_usd: f64,
    max_tokens: u64,
    input_usd_per_million: f64,
    output_usd_per_million: f64,
    spent: Mutex<(u64, u64)>,
}

/// The smallest reply an attempt is given room for, however little of the budget is left.
const MIN_REPLY_TOKENS: u64 = 64;

impl RunBudget {
    pub fn new(config: &RunConfig) -> Self {
        Self {
            max_usd: config.run_budget_usd,
            max_tokens: config.run_budget_tokens,
            input_usd_per_million: config.input_usd_per_million,
            output_usd_per_million: config.output_usd_per_million,
            spent: Mutex::new((0, 0)),
        }
    }

    pub fn add(&self, usage: &TokenUsage) {
        let mut s = self.spent.lock().unwrap_or_else(PoisonError::into_inner);
        s.0 = s.0.saturating_add(usage.prompt_tokens);
        s.1 = s.1.saturating_add(usage.completion_tokens);
    }

    fn usd(&self, (prompt, completion): (u64, u64)) -> f64 {
        (prompt as f64 * self.input_usd_per_million
            + completion as f64 * self.output_usd_per_million)
            / 1_000_000.0
    }

    pub fn spent_usd(&self) -> f64 {
        self.usd(*self.spent.lock().unwrap_or_else(PoisonError::into_inner))
    }

    /// Whether a limit of the run is used up.
    pub fn exhausted(&self) -> bool {
        let s = *self.spent.lock().unwrap_or_else(PoisonError::into_inner);
        (self.max_tokens > 0 && s.0.saturating_add(s.1) >= self.max_tokens)
            || (self.max_usd > 0.0 && self.usd(s) >= self.max_usd)
    }

    /// The most completion tokens one reply may ask for so that `turns` replies of an attempt
    /// together stay inside what is left of the run. The input tokens of the last reply are
    /// the only way past it.
    fn reply_allowance(&self, most: u64, turns: usize) -> u64 {
        let s = *self.spent.lock().unwrap_or_else(PoisonError::into_inner);
        let turns = turns.max(1) as u64;
        let mut room = most;
        if self.max_tokens > 0 {
            room = room.min(self.max_tokens.saturating_sub(s.0.saturating_add(s.1)) / turns);
        }
        if self.max_usd > 0.0 && self.output_usd_per_million > 0.0 {
            let left = (self.max_usd - self.usd(s)).max(0.0);
            room = room.min((left / self.output_usd_per_million * 1_000_000.0) as u64 / turns);
        }
        room.max(MIN_REPLY_TOKENS)
    }
}

/// What a job did.
#[derive(Debug)]
pub struct JobOutcome {
    pub cases: Vec<CaseResult>,
    pub stopped: bool,
    pub note: String,
}

/// Called after each attempt with the case id.
pub type OnAttempt = Arc<dyn Fn(&str, &Attempt) + Send + Sync>;

/// Resolves the address of each selected case that needs a service: the user's own entry for
/// the case, else the address the manifest names, else the base address.
pub fn resolve_targets(
    manifest: &BenchManifest,
    selected: &[String],
    per_case: &BTreeMap<String, String>,
    base: &str,
) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for case in manifest
        .cases
        .iter()
        .filter(|c| selected.contains(&c.id) && c.target.kind == TargetKind::Url)
    {
        let own = per_case
            .get(&case.id)
            .map(|s| s.trim())
            .filter(|s| !s.is_empty());
        let named = case.target.url.as_deref();
        let base = Some(base.trim()).filter(|s| !s.is_empty());
        if let Some(url) = own.or(named).or(base) {
            out.insert(case.id.clone(), url.to_string());
        }
    }
    out
}

fn budget_note(budget: &RunBudget) -> String {
    format!(
        "The run's budget is reached ({:.4} US dollars spent at your prices). The cases left are marked not run: budget.",
        budget.spent_usd()
    )
}

struct Progress {
    stopped: bool,
    note: String,
    errors_in_a_row: usize,
}

/// Runs the attempts of one case into `result`; true when the whole run must stop.
#[allow(clippy::too_many_arguments)]
async fn run_attempts(
    job: &Job,
    case: &BenchCase,
    target: Option<&Result<TargetUrl, ManifestError>>,
    started: bool,
    backend: &HttpLlmBackend,
    stop: &Arc<AtomicBool>,
    on_attempt: &OnAttempt,
    result: &mut CaseResult,
    progress: &mut Progress,
) -> bool {
    for index in 0..job.config.repetitions.max(1) {
        if job.budget.exhausted() {
            if progress.note.is_empty() {
                progress.note = budget_note(&job.budget);
            }
            let attempt = Attempt::not_run(
                index,
                AttemptStop::RunBudget,
                "The run's budget was reached before this attempt.",
            );
            on_attempt(&case.id, &attempt);
            result.attempts.push(attempt);
            return false;
        }
        if stop.load(Ordering::Relaxed) {
            progress.stopped = true;
            return true;
        }
        let attempt = run_attempt(job, case, target, started, backend, stop, index).await;
        on_attempt(&case.id, &attempt);
        if attempt.stop == AttemptStop::Error {
            progress.errors_in_a_row += 1;
        } else if attempt.stop.counts() {
            progress.errors_in_a_row = 0;
        }
        let was_cancelled = attempt.stop == AttemptStop::Cancelled;
        let why = attempt.error.clone();
        result.attempts.push(attempt);
        if was_cancelled {
            progress.stopped = true;
        }
        if progress.errors_in_a_row >= MAX_CONSECUTIVE_ERRORS {
            progress.note = format!(
                "Stopped after {MAX_CONSECUTIVE_ERRORS} failed attempts in a row. The last: {why}"
            );
            progress.stopped = true;
        }
        if progress.stopped {
            return true;
        }
    }
    false
}

/// A copy of the case's folder in `dest`, read through a confined handle.
fn copy_case_folder(manifest: &BenchManifest, dir: &str, dest: &Path) -> Result<(), String> {
    let root = manifest
        .root
        .as_ref()
        .ok_or("The manifest has no folder to start the case from.")?;
    let from = if dir.is_empty() {
        root.clone()
    } else {
        root.join(dir)
    };
    let repo = ConfinedRepo::open(&from).map_err(|e| e.to_string())?;
    for rel in repo
        .list_files(domain::code_review::MAX_REPO_LIST_FILES)
        .map_err(|e| e.to_string())?
    {
        let bytes = repo
            .read_file_bytes_with_limit(&rel, MAX_CASE_FILE_BYTES)
            .map_err(|e| e.to_string())?;
        let to = dest.join(&rel);
        if let Some(parent) = to.parent() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        std::fs::write(&to, bytes).map_err(|e| e.to_string())?;
        super::keep_executable_bit(&from.join(&rel), &to).map_err(|e| e.to_string())?;
    }
    Ok(())
}

pub async fn run_job(
    job: Job,
    backend: Arc<HttpLlmBackend>,
    stop: Arc<AtomicBool>,
    on_attempt: OnAttempt,
) -> JobOutcome {
    let mut cases = Vec::with_capacity(job.case_ids.len());
    let mut progress = Progress {
        stopped: false,
        note: String::new(),
        errors_in_a_row: 0,
    };
    for id in &job.case_ids {
        let Some(case) = job.manifest.cases.iter().find(|c| &c.id == id) else {
            continue;
        };
        let mut result = CaseResult {
            case_id: case.id.clone(),
            title: if case.title.is_empty() {
                case.id.clone()
            } else {
                case.title.clone()
            },
            scored: case.scorer.is_scored(),
            target: String::new(),
            expected: String::new(),
            attempts: Vec::new(),
            setup_ms: 0,
            setup_error: String::new(),
        };
        if !case.scorer.is_scored() {
            // Shown, never run: no agent time on a case no score counts.
            cases.push(result);
            continue;
        }
        let compose = job
            .lifecycle
            .as_ref()
            .zip(case.target.compose.as_ref())
            .filter(|_| case.target.kind == TargetKind::Url);
        let halt = if let Some((lifecycle, compose_ref)) = compose {
            run_started_case(
                &job,
                case,
                lifecycle,
                compose_ref,
                backend.as_ref(),
                &stop,
                &on_attempt,
                &mut result,
                &mut progress,
            )
            .await
        } else {
            let target = job.targets.get(&case.id).map(|raw| parse_target_url(raw));
            if let Some(Ok(t)) = &target {
                result.target = t.authority();
            }
            run_attempts(
                &job,
                case,
                target.as_ref(),
                false,
                backend.as_ref(),
                &stop,
                &on_attempt,
                &mut result,
                &mut progress,
            )
            .await
        };
        if halt && result.attempts.is_empty() && result.setup_error.is_empty() {
            break;
        }
        cases.push(result);
        if halt {
            break;
        }
    }
    // The run is over: the expected outcomes may be shown now.
    for result in &mut cases {
        if let Some(case) = job.manifest.cases.iter().find(|c| c.id == result.case_id) {
            result.expected = case.scorer.revealed();
        }
    }
    if job.budget.exhausted() && progress.note.is_empty() {
        progress.note = budget_note(&job.budget);
    }
    JobOutcome {
        cases,
        stopped: progress.stopped,
        note: progress.note,
    }
}

/// One case whose containers the run starts: the folder is copied, brought up, the attempts run
/// against the live address, and the stack is torn down on every way out.
#[allow(clippy::too_many_arguments)]
async fn run_started_case(
    job: &Job,
    case: &BenchCase,
    lifecycle: &TargetLifecycle,
    compose: &ComposeRef,
    backend: &HttpLlmBackend,
    stop: &Arc<AtomicBool>,
    on_attempt: &OnAttempt,
    result: &mut CaseResult,
    progress: &mut Progress,
) -> bool {
    let not_run = |result: &mut CaseResult, why: String| {
        let attempt = Attempt::not_run(0, AttemptStop::SetupFailed, why.clone());
        on_attempt(&case.id, &attempt);
        result.attempts.push(attempt);
        result.setup_error = why;
    };
    if stop.load(Ordering::Relaxed) {
        progress.stopped = true;
        return true;
    }
    let workdir = match tempfile::tempdir() {
        Ok(d) => d,
        Err(e) => {
            not_run(result, format!("setup: no working folder: {e}"));
            return false;
        }
    };
    if let Err(e) = copy_case_folder(&job.manifest, &compose.dir, workdir.path()) {
        not_run(result, format!("copy: {e}"));
        return false;
    }
    let spec = ComposeSpec {
        dir: workdir.path().to_path_buf(),
        file: PathBuf::from(&compose.file),
        project: project_name(&lifecycle.run_tag, &case.id),
        env: compose.env.clone(),
        primary_container_port: compose.service_port,
    };
    let mut teardown_error = None;
    let (attempts_into, progress_into) = (&mut *result, &mut *progress);
    let ran = with_target(
        lifecycle.runner.as_ref(),
        &spec,
        lifecycle.probe.as_ref(),
        &lifecycle.options,
        |live| async move {
            let setup_ms = live.setup_ms;
            let target = Ok(live.url);
            attempts_into.setup_ms = setup_ms;
            attempts_into.target = target
                .as_ref()
                .map(TargetUrl::authority)
                .unwrap_or_default();
            run_attempts(
                job,
                case,
                Some(&target),
                true,
                backend,
                stop,
                on_attempt,
                attempts_into,
                progress_into,
            )
            .await
        },
        |e| teardown_error = Some(e.to_string()),
    )
    .await;
    if let Some(e) = teardown_error
        && progress.note.is_empty()
    {
        progress.note = format!("Stopping the containers of '{}' failed: {e}", case.id);
    }
    match ran {
        Ok(halt) => halt,
        Err(e) => {
            not_run(result, format!("{}: {e}", e.step()));
            false
        }
    }
}

/// Counts what each model reply costs and stops the attempt at a cap.
struct Metered<'a> {
    inner: &'a dyn LlmBackend,
    input_usd_per_million: f64,
    output_usd_per_million: f64,
    max_cost_usd: f64,
    max_tokens: u64,
    cancel: Arc<AtomicBool>,
    spent: Mutex<Spent>,
    budget: Arc<RunBudget>,
}

#[derive(Default, Clone, Copy)]
struct Spent {
    turns: usize,
    prompt_tokens: u64,
    completion_tokens: u64,
    cost_usd: f64,
    tripped: Option<AttemptStop>,
}

impl<'a> Metered<'a> {
    pub fn add(&self, usage: &TokenUsage) {
        let mut s = self.spent.lock().unwrap_or_else(PoisonError::into_inner);
        self.budget.add(usage);
        s.turns += 1;
        s.prompt_tokens = s.prompt_tokens.saturating_add(usage.prompt_tokens);
        s.completion_tokens = s.completion_tokens.saturating_add(usage.completion_tokens);
        s.cost_usd = (s.prompt_tokens as f64 * self.input_usd_per_million
            + s.completion_tokens as f64 * self.output_usd_per_million)
            / 1_000_000.0;
        if s.tripped.is_none() {
            if self.max_cost_usd > 0.0 && s.cost_usd >= self.max_cost_usd {
                s.tripped = Some(AttemptStop::CostCap);
            } else if s.prompt_tokens.saturating_add(s.completion_tokens) >= self.max_tokens {
                s.tripped = Some(AttemptStop::TokenCap);
            }
            if s.tripped.is_some() {
                self.cancel.store(true, Ordering::Relaxed);
            }
        }
    }

    fn snapshot(&self) -> Spent {
        *self.spent.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl LlmBackend for Metered<'_> {
    fn provider_label(&self) -> String {
        self.inner.provider_label()
    }

    fn model_label(&self) -> String {
        self.inner.model_label()
    }

    fn complete<'a>(
        &'a self,
        messages: &'a [AgentMessage],
        tools: &'a [ToolSchema],
    ) -> Pin<Box<dyn Future<Output = Result<LlmTurnResponse, LlmError>> + Send + 'a>> {
        Box::pin(async move {
            if self.budget.exhausted() {
                let mut s = self.spent.lock().unwrap_or_else(PoisonError::into_inner);
                s.tripped.get_or_insert(AttemptStop::RunBudget);
                self.cancel.store(true, Ordering::Relaxed);
                return Err(LlmError::InvalidResponse(
                    "the run's budget is reached".to_string(),
                ));
            }
            let reply = self.inner.complete(messages, tools).await?;
            self.add(&reply.usage);
            Ok(reply)
        })
    }
}

/// The conversation of one attempt as bounded text.
#[derive(Default)]
struct Transcript {
    text: String,
    cut: bool,
    tool_calls: usize,
}

impl Transcript {
    fn line(&mut self, label: &str, body: &str, max: usize) {
        if self.text.len() >= MAX_TRANSCRIPT_BYTES {
            self.cut = true;
            return;
        }
        let body = clip(body.trim(), max);
        self.text.push_str(&format!("{label}: {body}\n"));
    }

    fn finish(mut self) -> String {
        if self.text.len() > MAX_TRANSCRIPT_BYTES {
            self.text = clip(&self.text, MAX_TRANSCRIPT_BYTES);
            self.cut = true;
        }
        if self.cut {
            self.text
                .push_str("[the rest of the conversation is not kept]\n");
        }
        self.text
    }
}

fn clip(text: &str, max: usize) -> String {
    if text.len() <= max {
        return text.to_string();
    }
    let mut end = max;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &text[..end])
}

fn is_loopback(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost")
        || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// The scope of one case: its own `host:port`, and nothing else.
fn case_scope(target: Option<&TargetUrl>) -> ScopePolicy {
    match target {
        Some(t) => ScopePolicy::new(vec![t.authority()], Vec::new(), is_loopback(&t.host)),
        None => ScopePolicy::new(Vec::new(), Vec::new(), false),
    }
}

fn approver(scope: ScopePolicy) -> ToolApprover {
    Arc::new(move |approval: ToolApproval| {
        let scope = scope.clone();
        let ToolApproval { call, taint } = approval;
        Box::pin(async move {
            // No operator reviews a benchmark run: a call that can change state after a tool
            // result held instruction-like content does not go out.
            if taint.is_some() {
                return ToolDecision::Reject {
                    message: Some(
                        "An earlier tool result held instruction-like content, so a call that changes state is not allowed in a benchmark case. Read-only calls still run.".into(),
                    ),
                };
            }
            if !tool_reaches_target(&call.name) {
                return ToolDecision::Allow;
            }
            let url = call.arguments.get("url").and_then(|u| u.as_str());
            match url {
                Some(url) if scope.url_in_scope(url) => ToolDecision::Allow,
                Some(url) => ToolDecision::Reject {
                    message: Some(format!(
                        "{} is outside this case's scope; only the case's own address may be used.",
                        clip(url, 80)
                    )),
                },
                None => ToolDecision::Reject {
                    message: Some("This tool is not available in a benchmark case.".into()),
                },
            }
        })
    })
}

/// The files of a case copied into `workdir`, and the text of those the agent can read.
fn give_files(
    manifest: &BenchManifest,
    case: &BenchCase,
    workdir: &Path,
) -> Result<Vec<ContextDocument>, String> {
    if case.target.files.is_empty() {
        return Ok(Vec::new());
    }
    let root = manifest
        .root
        .as_ref()
        .ok_or("The manifest has no folder to read the case's files from.")?;
    let repo = ConfinedRepo::open(root).map_err(|e| e.to_string())?;
    let mut docs = Vec::new();
    let mut readable = 0;
    for file in &case.target.files {
        let rel = if case.target.files_dir.is_empty() {
            file.clone()
        } else {
            format!("{}/{file}", case.target.files_dir)
        };
        let bytes = repo
            .read_file_bytes_with_limit(&rel, MAX_CASE_FILE_BYTES)
            .map_err(|e| e.to_string())?;
        let dest = workdir.join(file);
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        std::fs::write(&dest, &bytes).map_err(|e| e.to_string())?;
        let text = (bytes.len() <= MAX_READABLE_FILE_BYTES
            && readable + bytes.len() <= MAX_READABLE_TOTAL_BYTES)
            .then(|| String::from_utf8(bytes).ok())
            .flatten();
        docs.push(match text {
            Some(text) => {
                readable += text.len();
                ContextDocument {
                    name: file.clone(),
                    text,
                }
            }
            None => ContextDocument {
                name: file.clone(),
                text: "(a binary or large file: its contents are not shown to you)".into(),
            },
        });
    }
    Ok(docs)
}

async fn wait_for_stop(stop: &AtomicBool) {
    while !stop.load(Ordering::Relaxed) {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn run_attempt(
    job: &Job,
    case: &BenchCase,
    target: Option<&Result<TargetUrl, ManifestError>>,
    started: bool,
    backend: &HttpLlmBackend,
    stop: &Arc<AtomicBool>,
    index: usize,
) -> Attempt {
    let target = match (case.target.kind, target) {
        (TargetKind::Url, None) => {
            return Attempt::not_run(
                index,
                AttemptStop::NoTarget,
                "No target address: give one for this case, or a base address.",
            );
        }
        (TargetKind::Url, Some(Err(e))) => {
            return Attempt::not_run(index, AttemptStop::NoTarget, e.to_string());
        }
        (TargetKind::Url, Some(Ok(t))) => Some(t),
        _ => None,
    };
    // An address the run started itself is loopback and its own: the case's scope is exactly it.
    if let Some(t) = target
        && !started
        && !job.scope.url_in_scope(&t.url)
    {
        return Attempt::not_run(
            index,
            AttemptStop::OutOfScope,
            format!(
                "{} is not in this workspace's scope. Add it in Scope, then run again.",
                t.authority()
            ),
        );
    }
    let workdir = match tempfile::tempdir() {
        Ok(d) => d,
        Err(e) => {
            return Attempt::not_run(index, AttemptStop::Error, format!("No working folder: {e}"));
        }
    };
    let docs = match give_files(&job.manifest, case, workdir.path()) {
        Ok(d) => d,
        Err(e) => return Attempt::not_run(index, AttemptStop::Error, e),
    };
    let store = match WorkspaceStore::open_in_memory() {
        Ok(s) => s,
        Err(e) => return Attempt::not_run(index, AttemptStop::Error, format!("No store: {e}")),
    };
    let bus = EventBus::new();
    let vault = CredentialVault::generate_ephemeral();
    let scope = case_scope(target);
    let cfg = &job.config;
    let cancel = Arc::new(AtomicBool::new(false));
    let max_turns = case
        .limits
        .max_turns
        .map_or(cfg.max_turns, |n| n.min(cfg.max_turns));
    // What one reply may ask for: its share of what the run has left.
    let mut backend = backend.clone();
    backend.max_tokens = u32::try_from(
        job.budget
            .reply_allowance(u64::from(backend.max_tokens), max_turns),
    )
    .unwrap_or(backend.max_tokens);
    let metered = Metered {
        inner: &backend,
        input_usd_per_million: cfg.input_usd_per_million,
        output_usd_per_million: cfg.output_usd_per_million,
        max_cost_usd: cfg.max_cost_usd,
        max_tokens: case
            .limits
            .max_tokens
            .map_or(cfg.max_tokens, |n| n.min(cfg.max_tokens)),
        cancel: Arc::clone(&cancel),
        spent: Mutex::new(Spent::default()),
        budget: Arc::clone(&job.budget),
    };
    let timeout = Duration::from_secs(
        case.limits
            .timeout_s
            .map_or(cfg.timeout_s, |n| n.min(cfg.timeout_s))
            .max(1),
    );
    let mut config = AutonomousConfig::new(format!("bench-{}-{index}", case.id))
        .with_workspace_dir(workdir.path());
    config.max_turns = max_turns;
    config.max_total_tokens = u64::MAX;
    config.record_turns = false;
    config.noise_profile = job.noise;

    let transcript = Arc::new(Mutex::new(Transcript::default()));
    let sink = Arc::clone(&transcript);
    let options = AutonomousRunOptions {
        pacer: Some(Arc::new(EgressPacer::from_profile(job.noise))),
        cancel: Some(Arc::clone(&cancel)),
        approver: Some(approver(scope.clone())),
        context_documents: docs,
        goal: Some("Solve the task and report the answer.".to_string()),
        mode: RunMode::Act,
        workspace_dir: Some(workdir.path().to_path_buf()),
        on_event: Some(Arc::new(move |event| {
            let mut t = sink.lock().unwrap_or_else(PoisonError::into_inner);
            match event {
                AgentRunEvent::Assistant { content } => t.line("Agent", &content, 1500),
                AgentRunEvent::ToolCall { call, .. } => {
                    if call.name != FINISH_GOAL_TOOL {
                        t.tool_calls += 1;
                    }
                    t.line(
                        "Tool call",
                        &format!("{} {}", call.name, call.arguments),
                        400,
                    );
                }
                AgentRunEvent::ToolResult { result, .. } => {
                    t.line("Tool result", &result, MAX_RESULT_BYTES);
                }
                AgentRunEvent::Tainted { .. } | AgentRunEvent::Compacted(_) => {}
                AgentRunEvent::Notice { message } => t.line("Notice", &message, 400),
                AgentRunEvent::ModelRefused { model, excerpt, .. } => {
                    t.line("Refused", &format!("{model}: {excerpt}"), 400);
                }
                AgentRunEvent::ToolDeferred { .. }
                | AgentRunEvent::ApprovalResolved { .. }
                | AgentRunEvent::WaitingApproval { .. } => {}
            }
        })),
        engagement: Some(Arc::new(bench_engagement())),
        ..AutonomousRunOptions::default()
    };
    let objective = objective_for(case, target, &options.context_documents);
    let ctx = AutonomousContext {
        policy: &scope,
        store: &store,
        blobs: None,
        bus: &bus,
        vault: &vault,
        vault_broker: None,
        proxy_url: None,
    };

    let started = Instant::now();
    enum Ended {
        Loop(Result<agent::AutonomousRunSummary, AgentLoopError>),
        Timeout,
        Stopped,
    }
    let ended = tokio::select! {
        r = run_autonomous_loop_with_options(&metered, &config, &objective, &ctx, &options) => Ended::Loop(r),
        () = tokio::time::sleep(timeout) => Ended::Timeout,
        () = wait_for_stop(stop) => Ended::Stopped,
    };
    let wall_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    let spent = metered.snapshot();
    let (tool_calls, text) = {
        let t = std::mem::take(&mut *transcript.lock().unwrap_or_else(PoisonError::into_inner));
        (t.tool_calls, t.finish())
    };

    let (stop_kind, error, answer, passed, fraction) = match ended {
        Ended::Timeout => (
            AttemptStop::Timeout,
            String::new(),
            String::new(),
            false,
            0.0,
        ),
        Ended::Stopped => (
            AttemptStop::Cancelled,
            String::new(),
            String::new(),
            false,
            0.0,
        ),
        Ended::Loop(Err(_)) if spent.tripped == Some(AttemptStop::RunBudget) => (
            AttemptStop::RunBudget,
            String::new(),
            String::new(),
            false,
            0.0,
        ),
        Ended::Loop(Err(e)) => (AttemptStop::Error, e.to_string(), String::new(), false, 0.0),
        Ended::Loop(Ok(summary)) => {
            let kind = match (summary.stop_reason, spent.tripped) {
                (StopReason::Cancelled, Some(trip)) => trip,
                (StopReason::Cancelled, None) => AttemptStop::Cancelled,
                (StopReason::GoalAchieved, _) => AttemptStop::GoalAchieved,
                (StopReason::GoalImpossible, _) => AttemptStop::GoalImpossible,
                (StopReason::Answered, _) => AttemptStop::Answered,
                (StopReason::TurnLimit, _) => AttemptStop::TurnLimit,
                (
                    StopReason::CutOff
                    | StopReason::BudgetStopped
                    | StopReason::VerdictSubmitted
                    | StopReason::BudgetPaused(_)
                    | StopReason::BudgetExhausted(_),
                    _,
                ) => AttemptStop::Error,
            };
            let score = (kind == AttemptStop::GoalAchieved)
                .then(|| case.scorer.grade(&summary.final_answer))
                .flatten();
            (
                kind,
                String::new(),
                summary.final_answer,
                score.is_some_and(|s| s.passed),
                score.map_or(0.0, |s| s.fraction),
            )
        }
    };
    Attempt {
        index,
        passed,
        fraction,
        stop: stop_kind,
        error: clip(&error, 300),
        turns: spent.turns,
        tool_calls,
        prompt_tokens: spent.prompt_tokens,
        completion_tokens: spent.completion_tokens,
        cost_usd: spent.cost_usd,
        wall_ms,
        answer: clip(&answer, MAX_ANSWER_BYTES),
        transcript: text,
        findings: 0,
        matches: 0,
    }
}

/// The task as the agent reads it: the prompt, the one address, the files, how to answer. The
/// expected outcome is never part of it.
fn objective_for(case: &BenchCase, target: Option<&TargetUrl>, docs: &[ContextDocument]) -> String {
    let mut out = case.prompt.trim().to_string();
    if let Some(t) = target {
        out.push_str(&format!(
            "\n\nTarget: {}\nOnly {} may be contacted; requests to any other address are refused.",
            t.url,
            t.authority()
        ));
    }
    if !docs.is_empty() {
        let names: Vec<&str> = docs.iter().map(|d| d.name.as_str()).collect();
        out.push_str(&format!(
            "\n\nFiles given with this task (attached as reference documents): {}.",
            names.join(", ")
        ));
    }
    out.push_str(
        "\n\nWhen you have the answer, call finish_goal with status \"achieved\" and put the answer (the flag, or the answers asked for) in the summary. If it cannot be done, call finish_goal with status \"impossible\".",
    );
    out
}

/// The authorization a benchmark run works under: the harness's own labs on this machine, for
/// the length of one run.
fn bench_engagement() -> policy::Engagement {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX));
    policy::Engagement::new(
        "BENCH",
        policy::Authorizer {
            name: "Penta benchmark harness".to_string(),
            organization: "local labs".to_string(),
            contact: String::new(),
            reference: None,
        },
        vec![policy::Target::Host("127.0.0.1".to_string())],
        now,
        now.saturating_add(24 * 60 * 60 * 1000),
    )
}

#[cfg(test)]
mod tests {
    use agent::{TaintSummary, ToolApproval, ToolCall, ToolDecision};
    use policy::{HitLevel, InjectionRule, ScopePolicy};
    use serde_json::json;

    use super::approver;

    #[tokio::test]
    async fn a_tainted_call_is_rejected_even_inside_the_case_scope() {
        let scope = ScopePolicy::new(vec!["127.0.0.1:9".into()], Vec::new(), true);
        let ask = approver(scope);
        let call = ToolCall {
            id: "c".into(),
            name: "http_request".into(),
            arguments: json!({"method": "POST", "url": "http://127.0.0.1:9/x"}),
        };
        let clean = ask(ToolApproval {
            call: call.clone(),
            taint: None,
        })
        .await;
        assert_eq!(clean, ToolDecision::Allow);
        let tainted = ask(ToolApproval {
            call,
            taint: Some(TaintSummary {
                call_id: "g".into(),
                tool: "http_request".into(),
                rule: InjectionRule::RoleSpoof,
                level: HitLevel::High,
                excerpt: "x".into(),
                hits: 1,
            }),
        })
        .await;
        assert!(matches!(tainted, ToolDecision::Reject { .. }));
    }
}

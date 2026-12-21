//! Runs one plugin action without a window: plan it under the scope and engagement rules,
//! start it in its sandbox (tier 1), container (tier 2) or host sandbox (tier 3), then route
//! its output files to Findings, the asset graph or the run's artifacts.
//!
//! The desktop's Plugins pane ingests a finished run with the same [`ingest_outputs`].

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use domain::WorkspaceStore;
use plugins::{
    CollectedOutput, DockerClient, IngestTarget, JobEgress, OutputFormat, ParamValue,
    PluginManifest, RunDirs, RunLimits, RunnerError, ToolError, asset_kind_for,
    build_tier2_run_argv, collect_outputs, container_name_for, finding_candidates_to_sarif,
    parse_asset_records, plan_host_action, quote_command, read_output_file,
    render_and_gate_action_args, resolve_plugin_env, run_host_plan, run_tier2_job,
    sandbox_read_rules,
};
use policy::{
    EffectRules, OutputCallback, SandboxProfile, ScopePolicy, StreamedOutcome,
    detect_sandbox_backend, proxy_only_enforced, run_sandboxed_command_streaming,
};
use tokio::sync::watch;

use crate::ingest::{ScanFormat, ingest_scan_output};

/// Time limit of an action that finishes within one call.
pub(super) const SHORT_RUN_SECS: u64 = 120;
/// Time limit of a `long_running` action, which runs as a job.
pub(super) const JOB_RUN_SECS: u64 = 30 * 60;
const MAX_OUTPUT_BYTES: usize = 1024 * 1024;
/// Most bytes of each stream a result carries back.
const MAX_STREAM_BYTES: usize = 6 * 1024;

static RUN_SEQ: AtomicU64 = AtomicU64::new(0);

/// What an action's output files added.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IngestCounts {
    pub findings: usize,
    pub deduplicated: usize,
    pub assets: usize,
    pub artifacts: usize,
    pub errors: Vec<String>,
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}

/// Route a finished run's output files: SARIF and `finding_candidate` records to Findings
/// (through the SARIF ingest, so they are deduplicated and cleaned like any scanner's),
/// `asset_<kind>` records to the asset graph, `scan:<format>` output through the native parser
/// of that format, and everything else stays a run artifact.
pub fn ingest_outputs(
    store: &WorkspaceStore,
    plugin_id: &str,
    run_dir: &Path,
    files: &[CollectedOutput],
) -> IngestCounts {
    let mut counts = IngestCounts::default();
    for file in files {
        let target = plugins::ActionOutputFile {
            path_glob: file.rel_path.clone(),
            format: file.format,
            ingest_as: file.ingest_as.clone(),
        }
        .target();
        if target == IngestTarget::Artifact {
            counts.artifacts += 1;
            continue;
        }
        // One no-follow, regular-file-only, size-capped read: a process still alive cannot
        // swap the file for a symlink to a host file or make it grow without bound.
        let text = match read_output_file(run_dir, &file.rel_path) {
            Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
            Err(e) => {
                counts.errors.push(format!("{}: {e}", file.rel_path));
                continue;
            }
        };
        let jsonl = file.format == OutputFormat::Jsonl;
        let res = match target {
            IngestTarget::Findings => {
                let sarif = if file.format == OutputFormat::Sarif {
                    Ok(text)
                } else {
                    finding_candidates_to_sarif(&text, jsonl, plugin_id)
                };
                sarif
                    .and_then(|s| ingest_scan_output(ScanFormat::Sarif, &s, store))
                    .map(|r| {
                        counts.findings += r.findings_added;
                        counts.deduplicated += r.findings_deduplicated;
                    })
            }
            IngestTarget::Assets(kind) => asset_kind_for(&kind)
                .ok_or_else(|| format!("unknown asset kind {kind}"))
                .and_then(|k| parse_asset_records(&text, jsonl, k, plugin_id))
                .and_then(|nodes| {
                    let ts = now_ms();
                    for node in &nodes {
                        store.upsert_asset(node, ts).map_err(|e| e.to_string())?;
                    }
                    counts.assets += nodes.len();
                    Ok(())
                }),
            IngestTarget::Scan(name) => ScanFormat::parse(&name)
                .ok_or_else(|| format!("unknown scan format '{name}'"))
                .and_then(|format| ingest_scan_output(format, &text, store))
                .map(|r| {
                    counts.findings += r.findings_added;
                    counts.deduplicated += r.findings_deduplicated;
                    counts.assets += r.assets_added;
                }),
            IngestTarget::Artifact => Ok(()),
        };
        if let Err(e) = res {
            counts.errors.push(format!("{}: {e}", file.rel_path));
        }
    }
    counts
}

/// What a run needs, owned, so a `long_running` action can outlive the call that started it.
pub(super) struct RunEnv {
    pub policy: ScopePolicy,
    pub store: WorkspaceStore,
    pub effects: EffectRules,
    pub workspace: PathBuf,
    pub proxy_url: Option<String>,
    pub job_egress: Option<Arc<dyn JobEgress>>,
    pub approved: bool,
}

/// How a finished run ended, for the text a tool returns.
pub(super) struct RunReport {
    pub command: String,
    pub outcome: StreamedOutcome,
    pub ingest: IngestCounts,
    pub skipped: Vec<String>,
    pub run_rel: String,
}

fn runner_error(e: RunnerError) -> ToolError {
    match e {
        RunnerError::PolicyDenied(reason) => ToolError::PolicyDenied(reason),
        RunnerError::ApprovalRequired(reason) => ToolError::ApprovalRequired(reason),
        RunnerError::MissingParam(name) => {
            ToolError::InvalidArguments(format!("missing required parameter '{name}'"))
        }
        other => ToolError::Failed(other.to_string()),
    }
}

/// The first file named `bin` in an absolute folder of `PATH`.
fn find_on_path(bin: &str) -> Option<PathBuf> {
    if bin.is_empty() || bin.contains('/') || bin.contains('\\') {
        return None;
    }
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .filter(|dir| dir.is_absolute())
        .map(|dir| dir.join(bin))
        .find(|candidate| candidate.is_file())
}

/// The values of a call, as the runner takes them: strings stay text, numbers become their
/// text, booleans stay booleans and arrays become lists of text.
pub(super) fn param_values(
    args: &serde_json::Value,
) -> Result<BTreeMap<String, ParamValue>, ToolError> {
    use serde_json::Value;
    let Some(map) = args.as_object() else {
        return Err(ToolError::InvalidArguments(
            "arguments must be an object".to_string(),
        ));
    };
    map.iter()
        .filter(|(_, v)| !v.is_null())
        .map(|(k, v)| {
            let value = match v {
                Value::Bool(b) => ParamValue::Bool(*b),
                Value::String(s) => ParamValue::Text(s.clone()),
                Value::Number(n) => ParamValue::Text(n.to_string()),
                Value::Array(items) => ParamValue::List(
                    items
                        .iter()
                        .map(|i| {
                            i.as_str().map(str::to_string).ok_or_else(|| {
                                ToolError::InvalidArguments(format!("'{k}' must be a list of text"))
                            })
                        })
                        .collect::<Result<_, _>>()?,
                ),
                Value::Object(_) | Value::Null => {
                    return Err(ToolError::InvalidArguments(format!(
                        "argument '{k}' has an unsupported type"
                    )));
                }
            };
            Ok((k.clone(), value))
        })
        .collect()
}

fn text_values(values: &BTreeMap<String, ParamValue>) -> BTreeMap<String, String> {
    values
        .iter()
        .filter_map(|(k, v)| match v {
            ParamValue::Text(t) => Some((k.clone(), t.clone())),
            ParamValue::Bool(b) => Some((k.clone(), b.to_string())),
            ParamValue::List(items) => items.first().map(|i| (k.clone(), i.clone())),
        })
        .collect()
}

/// Run `action` of `manifest` to its end and ingest what it wrote.
pub(super) async fn run_action(
    env: &RunEnv,
    manifest: &PluginManifest,
    action: &str,
    values: &BTreeMap<String, ParamValue>,
    timeout_secs: u64,
    cancel: watch::Receiver<bool>,
) -> Result<RunReport, ToolError> {
    let started = std::time::SystemTime::now();
    let run_name = format!(
        "agent-{}-{}",
        now_ms(),
        RUN_SEQ.fetch_add(1, Ordering::Relaxed)
    );
    let dirs = RunDirs::prepare(&env.workspace, manifest, &run_name).map_err(runner_error)?;
    let secrets = BTreeMap::new();
    let plugin_env =
        resolve_plugin_env(manifest, action, values, &secrets).map_err(runner_error)?;
    let limits = RunLimits {
        timeout_secs,
        max_output_bytes: MAX_OUTPUT_BYTES,
    };
    let quiet: OutputCallback = Arc::new(|_, _| {});
    let job_id = format!("agent-{}-{run_name}", manifest.id);
    let (command, outcome, search_dir) = match manifest.runtime.tier {
        3 => {
            let plan = plan_host_action(
                manifest,
                action,
                values,
                &dirs,
                &env.policy,
                &env.effects,
                env.approved,
            )
            .map_err(runner_error)?;
            let route = match (&env.job_egress, plan.network.as_str()) {
                (Some(egress), "proxy_required") => egress.route(&job_id).await,
                _ => None,
            };
            let proxy = route.as_ref().map(|r| r.proxy_url.clone()).or_else(|| {
                (plan.network == "proxy_required")
                    .then(|| env.proxy_url.clone())
                    .flatten()
            });
            let confinement = route.as_ref().and_then(|r| r.confinement.clone());
            let command = plan.command_line();
            let outcome = run_host_plan(
                &plan,
                plugin_env,
                proxy.as_deref(),
                confinement,
                limits,
                quiet,
                cancel,
            )
            .await
            .map_err(runner_error)?;
            drop(route);
            (command, outcome, plan.cwd.clone())
        }
        2 => {
            let args = render_and_gate_action_args(
                manifest,
                action,
                &text_values(values),
                &env.policy,
                env.approved,
            )
            .map_err(runner_error)?;
            let name = container_name_for(&manifest.id, &run_name);
            let argv = build_tier2_run_argv(manifest, &args, &env.workspace, &dirs.run_dir, &name)
                .map_err(runner_error)?;
            let client = DockerClient::prepare().await.map_err(runner_error)?;
            let outcome = run_tier2_job(
                &argv,
                &name,
                &client,
                &BTreeMap::new(),
                &dirs.run_dir,
                limits,
                quiet,
                cancel,
            )
            .await
            .map_err(runner_error)?;
            (
                quote_command("docker", &argv),
                outcome,
                dirs.run_dir.clone(),
            )
        }
        1 => {
            let args = render_and_gate_action_args(
                manifest,
                action,
                &text_values(values),
                &env.policy,
                env.approved,
            )
            .map_err(runner_error)?;
            let entry = manifest
                .runtime
                .binary
                .as_ref()
                .map(|b| b.entrypoint.clone())
                .unwrap_or_default();
            let exe = find_on_path(&entry).ok_or_else(|| {
                ToolError::Failed(format!("{entry} is not on PATH; install it first"))
            })?;
            let backend = detect_sandbox_backend(true);
            let proxy_required = manifest.runtime.network == "proxy_required";
            let route = match (&env.job_egress, proxy_required) {
                (Some(egress), true) => egress.route(&job_id).await,
                _ => None,
            };
            let proxy = if proxy_required {
                if !proxy_only_enforced(backend) {
                    return Err(ToolError::PolicyDenied(
                        policy::proxy_only_unavailable_reason().to_string(),
                    ));
                }
                Some(
                    route
                        .as_ref()
                        .map(|r| r.proxy_url.clone())
                        .or_else(|| env.proxy_url.clone())
                        .ok_or_else(|| {
                            ToolError::PolicyDenied(
                                "this plugin sends its traffic through the Penta proxy; start the proxy first"
                                    .to_string(),
                            )
                        })?,
                )
            } else {
                None
            };
            let (deny_read, allow_read) = sandbox_read_rules(manifest, &dirs);
            let mut allowlist = plugin_env;
            allowlist.insert("PYTHONDONTWRITEBYTECODE".to_string(), "1".to_string());
            let profile = SandboxProfile {
                working_dir: dirs.run_dir.clone(),
                allow_network: manifest.runtime.network != "none",
                use_os_sandbox: true,
                proxy_only: proxy.is_some(),
                deny_read,
                allow_read,
                proxy_url: proxy,
                timeout_secs: limits.timeout_secs,
                max_output_bytes: limits.max_output_bytes,
                env_allowlist: allowlist,
                egress: route.as_ref().and_then(|r| r.confinement.clone()),
                local_ports: Vec::new(),
            };
            let program = exe.display().to_string();
            let outcome = run_sandboxed_command_streaming(&program, &args, &profile, quiet, cancel)
                .await
                .map_err(|e| match e {
                    policy::SandboxError::TimedOut(secs) => {
                        ToolError::Failed(RunnerError::TimedOut(secs).to_string())
                    }
                    other => ToolError::Failed(format!("the plugin could not run: {other}")),
                })?;
            drop(route);
            (
                quote_command(&program, &args),
                outcome,
                dirs.run_dir.clone(),
            )
        }
        tier => {
            return Err(ToolError::Failed(format!(
                "tier {tier} plugins have no process to run"
            )));
        }
    };
    let (manifest_owned, action_owned, store, run_dir) = (
        manifest.clone(),
        action.to_string(),
        env.store.clone(),
        dirs.run_dir.clone(),
    );
    let run_rel = dirs
        .run_dir
        .strip_prefix(&dirs.workspace)
        .map(|r| r.display().to_string())
        .unwrap_or_default();
    let (ingest, skipped) = tokio::task::spawn_blocking(move || {
        match collect_outputs(&manifest_owned, &action_owned, &search_dir, &dirs, started) {
            Ok(collected) => (
                ingest_outputs(&store, &manifest_owned.id, &run_dir, &collected.files),
                collected.skipped,
            ),
            Err(e) => (
                IngestCounts {
                    errors: vec![e.to_string()],
                    ..IngestCounts::default()
                },
                Vec::new(),
            ),
        }
    })
    .await
    .map_err(|e| ToolError::Failed(e.to_string()))?;
    Ok(RunReport {
        command,
        outcome,
        ingest,
        skipped,
        run_rel,
    })
}

fn cut(text: &str) -> &str {
    let mut end = text.len().min(MAX_STREAM_BYTES);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

impl RunReport {
    /// The text a tool call returns: how the run ended, the tail of its output and what it
    /// added to the workspace.
    pub(super) fn summary(&self) -> String {
        let mut out = String::new();
        match &self.outcome {
            StreamedOutcome::Exited(o) => {
                out.push_str(&format!(
                    "exit code {} after {} ms{}\ncommand: {}\n",
                    o.exit_code,
                    o.duration_ms,
                    if o.truncated { " (output cut)" } else { "" },
                    self.command
                ));
                if !o.stdout.trim().is_empty() {
                    out.push_str("stdout:\n");
                    out.push_str(cut(&o.stdout));
                    out.push('\n');
                }
                if !o.stderr.trim().is_empty() {
                    out.push_str("stderr:\n");
                    out.push_str(cut(&o.stderr));
                    out.push('\n');
                }
            }
            StreamedOutcome::Cancelled { duration_ms } => {
                out.push_str(&format!(
                    "cancelled after {duration_ms} ms\ncommand: {}\n",
                    self.command
                ));
            }
        }
        let i = &self.ingest;
        out.push_str(&format!(
            "added to the workspace: {} finding(s) ({} already known), {} asset(s), {} artifact file(s) in {}",
            i.findings, i.deduplicated, i.assets, i.artifacts, self.run_rel
        ));
        for e in i.errors.iter().chain(self.skipped.iter()).take(10) {
            out.push_str(&format!("\nnot ingested: {e}"));
        }
        out
    }

    /// Whether the process ended with exit code 0.
    pub(super) fn succeeded(&self) -> bool {
        matches!(&self.outcome, StreamedOutcome::Exited(o) if o.exit_code == 0)
    }
}

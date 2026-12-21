//! One tool per action of every plugin installed in the workspace.
//!
//! The descriptors come from the manifests ([`plugins::plugin_tool_descriptors`]); a call is
//! checked by [`plugins::preflight`] and run by [`super::plugin_exec`]. An action marked
//! `long_running` starts as a job: the call returns a job id at once, `plugin_job_status`
//! reads its progress and result, and `plugin_job_cancel` stops it.
//!
//! One host serves one session. Its jobs are its own: ids are random, at most
//! [`MAX_RUNNING_JOBS`] run at once, a finished job is forgotten after [`FINISHED_TTL`], and
//! dropping the host stops every job still running. The plugin list is re-read when a
//! manifest is added, removed or changed.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use plugins::installer::list_installed_plugins;
use plugins::{
    PluginManifest, ToolCx, ToolDescriptor, ToolEffect, ToolError, ToolFuture, ToolHost,
    ToolOrigin, ToolOutput, ToolRegError, plugin_tool_descriptors, preflight,
};
use policy::{ActionRisk, EffectClass, generate_run_nonce};
use serde_json::{Value, json};
use tokio::sync::watch;

use super::plugin_exec::{JOB_RUN_SECS, RunEnv, SHORT_RUN_SECS, param_values, run_action};

/// Name of the tool that reads a job.
pub const PLUGIN_JOB_STATUS_TOOL: &str = "plugin_job_status";
/// Name of the tool that stops a job.
pub const PLUGIN_JOB_CANCEL_TOOL: &str = "plugin_job_cancel";
/// Jobs that may run at once in one session.
pub const MAX_RUNNING_JOBS: usize = 4;
/// How long a finished job's result stays readable.
pub const FINISHED_TTL: Duration = Duration::from_secs(60 * 60);

enum JobState {
    Running,
    Finished {
        ok: bool,
        summary: String,
        at: Instant,
    },
}

struct Job {
    plugin: String,
    action: String,
    cancel: watch::Sender<bool>,
    state: JobState,
}

type Jobs = Arc<Mutex<HashMap<String, Job>>>;

fn lock(jobs: &Jobs) -> std::sync::MutexGuard<'_, HashMap<String, Job>> {
    jobs.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// What the plugin folder looked like when it was read: each manifest's folder, size and
/// modification time.
type Fingerprint = Vec<(String, u64, Option<SystemTime>)>;

fn fingerprint(workspace: &Path) -> Fingerprint {
    let Ok(entries) = std::fs::read_dir(workspace.join("plugins")) else {
        return Vec::new();
    };
    let mut out: Fingerprint = entries
        .filter_map(Result::ok)
        .filter_map(|e| {
            let meta = std::fs::metadata(e.path().join("plugin.yaml")).ok()?;
            Some((
                e.file_name().to_string_lossy().into_owned(),
                meta.len(),
                meta.modified().ok(),
            ))
        })
        .collect();
    out.sort();
    out
}

struct Snapshot {
    fingerprint: Fingerprint,
    manifests: Vec<PluginManifest>,
    descriptors: Vec<ToolDescriptor>,
}

fn read_snapshot(workspace: &Path) -> Result<Snapshot, ToolRegError> {
    let fingerprint = fingerprint(workspace);
    let manifests: Vec<PluginManifest> = list_installed_plugins(workspace)
        .into_iter()
        .filter_map(Result::ok)
        .map(|(manifest, _guide)| manifest)
        .collect();
    let mut descriptors = plugin_tool_descriptors(&manifests)?;
    descriptors.push(job_status_descriptor());
    descriptors.push(job_cancel_descriptor());
    descriptors.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(Snapshot {
        fingerprint,
        manifests,
        descriptors,
    })
}

/// The tools of a workspace's installed plugins, for one session.
pub struct PluginTools {
    workspace: PathBuf,
    snapshot: Mutex<Arc<Snapshot>>,
    jobs: Jobs,
    finished_ttl: Duration,
}

impl std::fmt::Debug for PluginTools {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PluginTools")
            .field("workspace", &self.workspace)
            .finish_non_exhaustive()
    }
}

impl Drop for PluginTools {
    fn drop(&mut self) {
        for job in lock(&self.jobs).values() {
            if matches!(job.state, JobState::Running) {
                let _ = job.cancel.send(true);
            }
        }
    }
}

fn job_tool(name: &str, description: &str, class: EffectClass) -> ToolDescriptor {
    ToolDescriptor {
        name: name.to_string(),
        description: description.to_string(),
        input_schema: json!({
            "type": "object",
            "properties": { "job_id": { "type": "string" } },
            "required": ["job_id"],
            "additionalProperties": false
        }),
        effect: ToolEffect {
            risk: ActionRisk::Passive,
            class,
            reaches_target: false,
            writes_workspace: false,
        },
        origin: ToolOrigin::Native,
        tags: plugins::tags(["core"]),
        targets: Vec::new(),
    }
}

fn job_status_descriptor() -> ToolDescriptor {
    job_tool(
        PLUGIN_JOB_STATUS_TOOL,
        "Read a plugin job started by a long-running plugin action: whether it still runs, and its result when it ended.",
        EffectClass::Read,
    )
}

fn job_cancel_descriptor() -> ToolDescriptor {
    job_tool(
        PLUGIN_JOB_CANCEL_TOOL,
        "Stop a running plugin job. Read it again with plugin_job_status for how it ended.",
        EffectClass::Mutate,
    )
}

impl PluginTools {
    /// The plugins installed in `workspace`. A folder whose manifest does not load is left
    /// out; two actions that end in the same tool name are an error.
    pub fn load(workspace: &Path) -> Result<Self, ToolRegError> {
        Ok(Self {
            workspace: workspace.to_path_buf(),
            snapshot: Mutex::new(Arc::new(read_snapshot(workspace)?)),
            jobs: Jobs::default(),
            finished_ttl: FINISHED_TTL,
        })
    }

    /// How long a finished job's result stays readable (default [`FINISHED_TTL`]).
    #[must_use]
    pub const fn with_finished_ttl(mut self, ttl: Duration) -> Self {
        self.finished_ttl = ttl;
        self
    }

    /// The current plugin list; re-read when a manifest changed since the last call. A change
    /// that cannot be loaded (a name clash) leaves the last good list in place.
    fn snapshot(&self) -> Arc<Snapshot> {
        let mut current = self
            .snapshot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if current.fingerprint != fingerprint(&self.workspace)
            && let Ok(fresh) = read_snapshot(&self.workspace)
        {
            *current = Arc::new(fresh);
        }
        Arc::clone(&current)
    }

    fn env(cx: &ToolCx<'_>, workspace: &Path) -> RunEnv {
        RunEnv {
            policy: cx.policy.clone(),
            store: cx.store.clone(),
            effects: cx.effects.clone(),
            workspace: cx.workspace.unwrap_or(workspace).to_path_buf(),
            proxy_url: cx.proxy_url.map(str::to_string),
            job_egress: cx.job_egress.clone(),
            approved: cx.approved,
        }
    }

    fn forget_expired(&self, jobs: &mut HashMap<String, Job>) {
        jobs.retain(|_, job| match &job.state {
            JobState::Running => true,
            JobState::Finished { at, .. } => at.elapsed() < self.finished_ttl,
        });
    }

    fn job_id_arg(args: &Value) -> Result<&str, ToolError> {
        args.get("job_id")
            .and_then(Value::as_str)
            .ok_or_else(|| ToolError::InvalidArguments("'job_id' is required".to_string()))
    }

    fn job_status(&self, args: &Value) -> Result<ToolOutput, ToolError> {
        let id = Self::job_id_arg(args)?;
        let mut jobs = lock(&self.jobs);
        self.forget_expired(&mut jobs);
        let job = jobs
            .get(id)
            .ok_or_else(|| ToolError::InvalidArguments(format!("no job '{id}'")))?;
        Ok(match &job.state {
            JobState::Running => ToolOutput::text(format!(
                "job {id} ({}::{}): still running.",
                job.plugin, job.action
            )),
            JobState::Finished { ok, summary, .. } => ToolOutput {
                text: format!(
                    "job {id} ({}::{}): finished.\n{summary}",
                    job.plugin, job.action
                ),
                finding: None,
                is_error: !ok,
            },
        })
    }

    fn job_cancel(&self, args: &Value) -> Result<ToolOutput, ToolError> {
        let id = Self::job_id_arg(args)?;
        let mut jobs = lock(&self.jobs);
        self.forget_expired(&mut jobs);
        let job = jobs
            .get(id)
            .ok_or_else(|| ToolError::InvalidArguments(format!("no job '{id}'")))?;
        if matches!(job.state, JobState::Running) {
            let _ = job.cancel.send(true);
            Ok(ToolOutput::text(format!(
                "job {id} ({}::{}): cancel requested; read it with {PLUGIN_JOB_STATUS_TOOL} for the result.",
                job.plugin, job.action
            )))
        } else {
            Ok(ToolOutput::text(format!("job {id} already finished.")))
        }
    }

    fn start_job(
        &self,
        env: RunEnv,
        manifest: &PluginManifest,
        action: &str,
        values: std::collections::BTreeMap<String, plugins::ParamValue>,
    ) -> Result<ToolOutput, ToolError> {
        let id = format!("job-{}", &generate_run_nonce()[..16]);
        let (cancel_tx, cancel_rx) = watch::channel(false);
        {
            let mut jobs = lock(&self.jobs);
            self.forget_expired(&mut jobs);
            let running = jobs
                .values()
                .filter(|j| matches!(j.state, JobState::Running))
                .count();
            if running >= MAX_RUNNING_JOBS {
                return Err(ToolError::Failed(format!(
                    "{running} plugin jobs are already running (the limit is {MAX_RUNNING_JOBS}); wait for one or stop it with {PLUGIN_JOB_CANCEL_TOOL}"
                )));
            }
            jobs.insert(
                id.clone(),
                Job {
                    plugin: manifest.id.clone(),
                    action: action.to_string(),
                    cancel: cancel_tx,
                    state: JobState::Running,
                },
            );
        }
        let (jobs, job_manifest, job_action, job_id) = (
            Arc::clone(&self.jobs),
            manifest.clone(),
            action.to_string(),
            id.clone(),
        );
        tokio::spawn(async move {
            let result = run_action(
                &env,
                &job_manifest,
                &job_action,
                &values,
                JOB_RUN_SECS,
                cancel_rx,
            )
            .await;
            let (ok, summary) = match result {
                Ok(report) => (report.succeeded(), report.summary()),
                Err(e) => (false, e.to_string()),
            };
            if let Some(job) = lock(&jobs).get_mut(&job_id) {
                job.state = JobState::Finished {
                    ok,
                    summary,
                    at: Instant::now(),
                };
            }
        });
        Ok(ToolOutput::text(format!(
            "started job {id} for {}::{action}; read it with {PLUGIN_JOB_STATUS_TOOL}.",
            manifest.id
        )))
    }
}

impl ToolHost for PluginTools {
    fn descriptors(&self) -> Vec<ToolDescriptor> {
        self.snapshot().descriptors.clone()
    }

    fn call<'a>(&'a self, name: &'a str, args: &'a Value, cx: &'a ToolCx<'a>) -> ToolFuture<'a> {
        Box::pin(async move {
            let snapshot = self.snapshot();
            let descriptor = snapshot
                .descriptors
                .iter()
                .find(|d| d.name == name)
                .ok_or_else(|| ToolError::Unknown(name.to_string()))?;
            preflight(descriptor, args, cx.policy, cx.approved)?;
            match name {
                PLUGIN_JOB_STATUS_TOOL => return self.job_status(args),
                PLUGIN_JOB_CANCEL_TOOL => return self.job_cancel(args),
                _ => {}
            }
            let ToolOrigin::Plugin { plugin, action } = &descriptor.origin else {
                return Err(ToolError::Unknown(name.to_string()));
            };
            let manifest = snapshot
                .manifests
                .iter()
                .find(|m| &m.id == plugin)
                .ok_or_else(|| ToolError::Unknown(name.to_string()))?;
            let long_running = manifest
                .actions
                .iter()
                .find(|a| &a.name == action)
                .is_some_and(|a| a.long_running);
            let values = param_values(args)?;
            let env = Self::env(cx, &self.workspace);
            if long_running {
                return self.start_job(env, manifest, action, values);
            }
            // The call's own cancel flag stops the run through the same channel a job uses.
            let (cancel_tx, cancel_rx) = watch::channel(false);
            let run = run_action(&env, manifest, action, &values, SHORT_RUN_SECS, cancel_rx);
            tokio::pin!(run);
            let report = tokio::select! {
                report = &mut run => report?,
                () = crate::autonomous::cancellation(cx.cancel) => {
                    let _ = cancel_tx.send(true);
                    run.await?
                }
            };
            Ok(ToolOutput {
                text: report.summary(),
                finding: None,
                is_error: !report.succeeded(),
            })
        })
    }
}

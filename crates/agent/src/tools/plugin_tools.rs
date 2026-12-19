//! One tool per action of every plugin installed in the workspace.
//!
//! The descriptors come from the manifests ([`plugins::plugin_tool_descriptors`]); a call is
//! checked by [`plugins::preflight`] and run by [`super::plugin_exec`]. An action marked
//! `long_running` starts as a job: the call returns a job id at once and `plugin_job_status`
//! reads its progress, its result, and cancels it.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use plugins::installer::list_installed_plugins;
use plugins::{
    PluginManifest, ToolCx, ToolDescriptor, ToolEffect, ToolError, ToolFuture, ToolHost,
    ToolOrigin, ToolOutput, ToolRegError, plugin_tool_descriptors, preflight,
};
use policy::{ActionRisk, EffectClass};
use serde_json::{Value, json};
use tokio::sync::watch;

use super::plugin_exec::{JOB_RUN_SECS, RunEnv, SHORT_RUN_SECS, param_values, run_action};

/// Name of the companion tool that reads and cancels jobs.
pub const PLUGIN_JOB_STATUS_TOOL: &str = "plugin_job_status";
static JOB_SEQ: AtomicU64 = AtomicU64::new(0);

enum JobState {
    Running,
    Finished { ok: bool, summary: String },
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

/// The tools of a workspace's installed plugins.
pub struct PluginTools {
    workspace: PathBuf,
    manifests: Vec<PluginManifest>,
    descriptors: Vec<ToolDescriptor>,
    jobs: Jobs,
}

impl std::fmt::Debug for PluginTools {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PluginTools")
            .field("workspace", &self.workspace)
            .field("tools", &self.descriptors.len())
            .finish_non_exhaustive()
    }
}

fn job_status_descriptor() -> ToolDescriptor {
    ToolDescriptor {
        name: PLUGIN_JOB_STATUS_TOOL.to_string(),
        description: "Read a plugin job started by a long-running plugin action: whether it still runs, and its result \
                      when it ended. With `cancel` true the job is stopped."
            .to_string(),
        input_schema: json!({
            "type": "object",
            "properties": {
                "job_id": { "type": "string" },
                "cancel": { "type": "boolean" }
            },
            "required": ["job_id"],
            "additionalProperties": false
        }),
        effect: ToolEffect {
            risk: ActionRisk::Passive,
            class: EffectClass::Read,
            reaches_target: false,
            writes_workspace: false,
        },
        origin: ToolOrigin::Native,
        targets: Vec::new(),
    }
}

impl PluginTools {
    /// The plugins installed in `workspace`. A folder whose manifest does not load is left
    /// out; two actions that end in the same tool name are an error.
    pub fn load(workspace: &Path) -> Result<Self, ToolRegError> {
        let manifests = list_installed_plugins(workspace)
            .into_iter()
            .filter_map(Result::ok)
            .map(|(manifest, _guide)| manifest)
            .collect();
        Self::from_manifests(workspace, manifests)
    }

    pub fn from_manifests(
        workspace: &Path,
        manifests: Vec<PluginManifest>,
    ) -> Result<Self, ToolRegError> {
        let mut descriptors = plugin_tool_descriptors(&manifests)?;
        descriptors.push(job_status_descriptor());
        descriptors.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(Self {
            workspace: workspace.to_path_buf(),
            manifests,
            descriptors,
            jobs: Jobs::default(),
        })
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

    fn job_status(&self, args: &Value) -> Result<ToolOutput, ToolError> {
        let id = args
            .get("job_id")
            .and_then(Value::as_str)
            .ok_or_else(|| ToolError::InvalidArguments("'job_id' is required".to_string()))?;
        let cancel = args.get("cancel").and_then(Value::as_bool).unwrap_or(false);
        let jobs = lock(&self.jobs);
        let job = jobs
            .get(id)
            .ok_or_else(|| ToolError::InvalidArguments(format!("no job '{id}'")))?;
        if cancel && matches!(job.state, JobState::Running) {
            let _ = job.cancel.send(true);
            return Ok(ToolOutput::text(format!(
                "job {id} ({}::{}): cancel requested; read it again for the result.",
                job.plugin, job.action
            )));
        }
        Ok(match &job.state {
            JobState::Running => ToolOutput::text(format!(
                "job {id} ({}::{}): still running.",
                job.plugin, job.action
            )),
            JobState::Finished { ok, summary } => ToolOutput {
                text: format!(
                    "job {id} ({}::{}): finished.\n{summary}",
                    job.plugin, job.action
                ),
                finding: None,
                is_error: !ok,
            },
        })
    }
}

impl ToolHost for PluginTools {
    fn descriptors(&self) -> Vec<ToolDescriptor> {
        self.descriptors.clone()
    }

    fn call<'a>(&'a self, name: &'a str, args: &'a Value, cx: &'a ToolCx<'a>) -> ToolFuture<'a> {
        Box::pin(async move {
            let descriptor = self
                .descriptors
                .iter()
                .find(|d| d.name == name)
                .ok_or_else(|| ToolError::Unknown(name.to_string()))?;
            preflight(descriptor, args, cx.policy, cx.approved)?;
            if name == PLUGIN_JOB_STATUS_TOOL {
                return self.job_status(args);
            }
            let ToolOrigin::Plugin { plugin, action } = &descriptor.origin else {
                return Err(ToolError::Unknown(name.to_string()));
            };
            let manifest = self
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
                let id = format!(
                    "job-{plugin}-{}",
                    JOB_SEQ.fetch_add(1, Ordering::Relaxed) + 1
                );
                let (cancel_tx, cancel_rx) = watch::channel(false);
                lock(&self.jobs).insert(
                    id.clone(),
                    Job {
                        plugin: plugin.clone(),
                        action: action.clone(),
                        cancel: cancel_tx,
                        state: JobState::Running,
                    },
                );
                let (jobs, job_manifest, job_action, job_id) = (
                    Arc::clone(&self.jobs),
                    manifest.clone(),
                    action.clone(),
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
                        job.state = JobState::Finished { ok, summary };
                    }
                });
                return Ok(ToolOutput::text(format!(
                    "started job {id} for {plugin}::{action}; read it with {PLUGIN_JOB_STATUS_TOOL}."
                )));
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

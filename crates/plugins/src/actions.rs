//! One action of a plugin installed in a workspace, run for a caller without a run dialog:
//! `penta mcp serve` and the agent loop. Tier 2 (container) and tier 3 (host) plugins run here;
//! tier 0 and tier 1 run from the desktop app.
//!
//! The caller decides first whether the action may run at all (scope, passive lock, approval);
//! [`start_action`] then checks the action's targets against scope and starts it. The run lives
//! in its own task, so a caller that stops waiting (a cancelled agent run) cannot leave it
//! running: dropping the [`ActionRun`] cancels it, which stops the process or kills the
//! container.

use std::collections::BTreeMap;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use policy::{ActionRisk, ScopePolicy, StreamedOutcome};
use serde_json::{Value, json};
use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::manifest::PluginManifest;
use crate::runner::{
    DockerClient, ParamValue, RunDirs, RunLimits, RunnerError, build_tier2_run_argv,
    container_name_for, plan_host_action, render_and_gate_action_args, resolve_plugin_env,
    run_host_plan, run_tier2_job,
};

const RUN_TIMEOUT_SECS: u64 = 120;
const RUN_OUTPUT_BYTES: usize = 256 * 1024;

/// The input schema of a `run_plugin_action` call.
#[must_use]
pub fn run_action_schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["plugin", "action"],
        "properties": {
            "plugin": { "type": "string", "description": "Plugin id, as installed in the workspace." },
            "action": { "type": "string" },
            "args": {
                "type": "object",
                "description": "Parameter values of the action: text, number, boolean or list of text.",
                "additionalProperties": true
            }
        }
    })
}

/// The manifest and guide of the plugin installed as `plugins/<plugin>` in `workspace`.
pub fn load_installed(workspace: &Path, plugin: &str) -> Result<(PluginManifest, String), String> {
    let valid = !plugin.is_empty()
        && plugin.len() <= 96
        && plugin
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !plugin.starts_with('-');
    if !valid {
        return Err(format!("'{plugin}' is not a plugin id"));
    }
    let dir = workspace.join("plugins").join(plugin);
    let (manifest, guide) = PluginManifest::load_from_dir(&dir)
        .map_err(|e| format!("plugin '{plugin}' is not installed in this workspace ({e})"))?;
    if manifest.id != plugin {
        return Err(format!(
            "plugin folder '{plugin}' holds the manifest of '{}'",
            manifest.id
        ));
    }
    Ok((manifest, guide))
}

/// Whether [`start_action`] runs this plugin's actions.
#[must_use]
pub fn runs_headless(manifest: &PluginManifest) -> bool {
    matches!(manifest.runtime.tier, 2 | 3)
}

/// The risk of running `action`. A plugin starts a process or a container, so it is never
/// passive.
pub fn action_risk(manifest: &PluginManifest, action: &str) -> Result<ActionRisk, String> {
    manifest
        .actions
        .iter()
        .find(|a| a.name == action)
        .map(|a| a.risk.max(ActionRisk::Active))
        .ok_or_else(|| format!("plugin '{}' has no action '{action}'", manifest.id))
}

/// What to run, and where.
#[derive(Debug, Clone, Copy)]
pub struct ActionRequest<'a> {
    /// Starts the run folder's name (`mcp`, `agent`), so a run shows who started it.
    pub caller: &'a str,
    pub workspace: &'a Path,
    pub manifest: &'a PluginManifest,
    pub action: &'a str,
    /// The call's `args` object, when it has one.
    pub args: Option<&'a Value>,
    pub policy: &'a ScopePolicy,
    /// The recording proxy, for plugins that must send their traffic through it.
    pub proxy_url: Option<&'a str>,
    /// The docker client for tier 2; `None` prepares the user's `docker` when needed.
    pub docker: Option<&'a DockerClient>,
}

type RunResult = Result<(String, StreamedOutcome), String>;

/// A started run. [`ActionRun::finish`] waits for it; dropping it first cancels the run.
#[derive(Debug)]
pub struct ActionRun {
    cancel: watch::Sender<bool>,
    handle: JoinHandle<RunResult>,
    done: bool,
}

impl ActionRun {
    /// The command line (or container name) that ran, and how it ended.
    pub async fn finish(mut self) -> RunResult {
        let joined = (&mut self.handle).await;
        self.done = true;
        joined.map_err(|e| format!("the plugin run stopped unexpectedly: {e}"))?
    }
}

impl Drop for ActionRun {
    fn drop(&mut self) {
        if !self.done {
            // Dropping the sender alone never cancels; the runner waits for `true`.
            let _ = self.cancel.send(true);
        }
    }
}

/// Check `request` against its plugin and scope, then start it. Must be called inside a tokio
/// runtime. Approval is the caller's: the plan is built as not approved, so an action whose
/// targets need approval is refused here.
pub fn start_action(request: ActionRequest<'_>) -> Result<ActionRun, String> {
    let ActionRequest {
        caller,
        workspace,
        manifest,
        action,
        args,
        policy,
        proxy_url,
        docker,
    } = request;
    if !runs_headless(manifest) {
        return Err(format!(
            "tier {} plugins run from the desktop app only; tier 2 and 3 plugins run here",
            manifest.runtime.tier
        ));
    }
    let values = param_values(args)?;
    let refuse = |e: RunnerError| e.to_string();
    let run_name = format!("{caller}-{}", now_ms());
    let dirs = RunDirs::prepare(workspace, manifest, &run_name).map_err(refuse)?;
    let limits = RunLimits {
        timeout_secs: RUN_TIMEOUT_SECS,
        max_output_bytes: RUN_OUTPUT_BYTES,
    };
    let noop: policy::OutputCallback = std::sync::Arc::new(|_, _| {});
    let (cancel, cancelled) = watch::channel(false);
    let handle = if manifest.runtime.tier == 3 {
        let plan =
            plan_host_action(manifest, action, &values, &dirs, policy, false).map_err(refuse)?;
        let env = resolve_plugin_env(manifest, &BTreeMap::new()).map_err(refuse)?;
        let proxy = (plan.network == "proxy_required")
            .then(|| proxy_url.map(str::to_string))
            .flatten();
        tokio::spawn(async move {
            let outcome = run_host_plan(&plan, env, proxy.as_deref(), limits, noop, cancelled)
                .await
                .map_err(refuse)?;
            Ok((plan.command_line(), outcome))
        })
    } else {
        let text_values = values
            .iter()
            .map(|(k, v)| {
                let text = match v {
                    ParamValue::Text(t) => t.clone(),
                    ParamValue::Bool(b) => b.to_string(),
                    ParamValue::List(items) => items.first().cloned().unwrap_or_default(),
                };
                (k.clone(), text)
            })
            .collect();
        let rendered = render_and_gate_action_args(manifest, action, &text_values, policy, false)
            .map_err(refuse)?;
        let name = container_name_for(&manifest.id, &run_name);
        let argv = build_tier2_run_argv(manifest, &rendered, workspace, &dirs.run_dir, &name)
            .map_err(refuse)?;
        let docker = docker.cloned();
        let run_dir = dirs.run_dir.clone();
        tokio::spawn(async move {
            let client = match docker {
                Some(client) => client,
                None => DockerClient::prepare().await.map_err(refuse)?,
            };
            let outcome = run_tier2_job(
                &argv,
                &name,
                &client,
                &BTreeMap::new(),
                &run_dir,
                limits,
                noop,
                cancelled,
            )
            .await
            .map_err(refuse)?;
            Ok((format!("container {name}"), outcome))
        })
    };
    Ok(ActionRun {
        cancel,
        handle,
        done: false,
    })
}

fn param_values(args: Option<&Value>) -> Result<BTreeMap<String, ParamValue>, String> {
    let Some(raw) = args.filter(|v| !v.is_null()) else {
        return Ok(BTreeMap::new());
    };
    let map = raw.as_object().ok_or("'args' must be an object")?;
    map.iter()
        .map(|(k, v)| {
            let value = match v {
                Value::Bool(b) => ParamValue::Bool(*b),
                Value::String(s) => ParamValue::Text(s.clone()),
                Value::Number(n) => ParamValue::Text(n.to_string()),
                Value::Array(items) => ParamValue::List(
                    items
                        .iter()
                        .map(|i| {
                            i.as_str()
                                .map(str::to_string)
                                .ok_or_else(|| format!("'{k}' must be a list of text"))
                        })
                        .collect::<Result<_, _>>()?,
                ),
                _ => return Err(format!("argument '{k}' has an unsupported type")),
            };
            Ok((k.clone(), value))
        })
        .collect()
}

fn now_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis())
}

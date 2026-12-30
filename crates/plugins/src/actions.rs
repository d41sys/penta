//! The plugins installed in a workspace, as callers without a run dialog see and run them:
//! `penta-cli mcp serve` and the agent loop. Tier 2 (container) and tier 3 (host) plugins run here;
//! tier 0 and tier 1 run from the desktop app.
//!
//! What a plugin's author wrote reaches a model only through [`load_installed`] and
//! [`list_installed`], which screen it like a `SKILL.md`: a blocked plugin is neither shown nor
//! run until the operator allows that exact text.
//!
//! The caller decides first whether the action may run at all (scope, passive lock, approval);
//! [`start_action`] then checks the action's targets against scope and starts it. The run lives
//! in its own task, so a caller that stops waiting (a cancelled agent run) cannot leave it
//! running: dropping the [`ActionRun`] cancels it, which stops the process or kills the
//! container.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use policy::{
    ActionRisk, ScopePolicy, StreamedOutcome, frame_untrusted_output, generate_run_nonce,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::admission::{AdmissionError, AdmissionRecords, ScreenFinding, admit, screen_text};
use crate::installer::list_installed_plugins;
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

/// The manifest and guide of the plugin installed as `plugins/<plugin>` in `workspace`,
/// refused when screening blocks its text.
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
    let (manifest, guide) = PluginManifest::load_from_dir(&dir).map_err(|e| {
        // The reason can quote the manifest, its command included, so it is framed.
        format!(
            "plugin '{plugin}' is not installed in this workspace\n{}",
            frame_untrusted_output(
                &generate_run_nonce(),
                "plugin_error",
                &screened_error(&e.to_string())
            )
        )
    })?;
    if manifest.id != plugin {
        return Err(format!(
            "plugin folder '{plugin}' holds the manifest of '{}'",
            screened_error(&manifest.id)
        ));
    }
    admit_text(workspace, &manifest, &guide).map_err(|e| blocked_message(plugin, &e))?;
    Ok((manifest, guide))
}

/// Every plugin installed in `workspace`: its manifest, or its folder name and why a model is
/// not shown it.
#[must_use]
pub fn list_installed(workspace: &Path) -> Vec<Result<PluginManifest, (String, String)>> {
    list_installed_plugins(workspace)
        .into_iter()
        .map(|entry| match entry {
            Ok((manifest, guide)) => match admit_text(workspace, &manifest, &guide) {
                Ok(()) => Ok(manifest),
                Err(e) => {
                    let why = blocked_message(&manifest.id, &e);
                    Err((manifest.id, why))
                }
            },
            Err((name, e)) => Err((
                screened_error(&name),
                format!("does not load ({})", screened_error(&e)),
            )),
        })
        .collect()
}

/// The installed plugins screening refuses, for the operator to review and allow.
#[must_use]
pub fn blocked_installed(workspace: &Path) -> Vec<(String, AdmissionError)> {
    list_installed_plugins(workspace)
        .into_iter()
        .filter_map(Result::ok)
        .filter_map(|(manifest, guide)| {
            let blocked = admit_text(workspace, &manifest, &guide).err()?;
            Some((manifest.id, blocked))
        })
        .collect()
}

/// What a model reads about a plugin before its guide.
#[must_use]
pub fn describe(manifest: &PluginManifest) -> String {
    let mut text = format!(
        "{} {} (tier {}, {})\n{}\n\nActions:\n",
        manifest.name,
        manifest.version,
        manifest.runtime.tier,
        if runs_headless(manifest) {
            "runs here"
        } else {
            "desktop app only"
        },
        manifest.summary
    );
    for action in &manifest.actions {
        text.push_str(&format!(
            "- {} [{:?}{}]: {}\n",
            action.name,
            action.risk,
            if action.setup {
                ", desktop app only"
            } else {
                ""
            },
            action.description
        ));
        for (name, param) in &action.params {
            text.push_str(&format!(
                "  - {name}: {}{}{}{}\n",
                param.param_type,
                if param.required { ", required" } else { "" },
                if param.values.is_empty() {
                    String::new()
                } else {
                    format!(", one of {}", param.values.join("|"))
                },
                param
                    .description
                    .as_deref()
                    .map(|d| format!(" - {d}"))
                    .unwrap_or_default()
            ));
        }
    }
    text
}

/// Screen everything of a plugin a model may read or that runs: the text it is described with,
/// each command line as shown, every string of the manifest, and the guide. An override is
/// bound to the whole manifest and the guide, so any change asks again. An unreadable override
/// file allows nothing.
fn admit_text(
    workspace: &Path,
    manifest: &PluginManifest,
    guide: &str,
) -> Result<(), AdmissionError> {
    let mut findings = screen_text("plugin.yaml", &describe(manifest));
    for action in &manifest.actions {
        // A phrase split over several arguments reads whole in the command line.
        let line: Vec<&str> = manifest
            .host_command(action)
            .unwrap_or_default()
            .iter()
            .chain(&action.args_template)
            .map(String::as_str)
            .collect();
        findings.extend(screen_text("plugin.yaml", &line.join(" ")));
    }
    // Walked as data rather than field by field, so a field added later is screened too.
    let fields = serde_json::to_value(manifest).unwrap_or_default();
    screen_strings(&fields, &mut findings);
    findings.extend(screen_text("GUIDE.md", guide));
    let mut seen = BTreeSet::new();
    findings.retain(|f| seen.insert(f.message.clone()));
    let mut hasher = Sha256::new();
    hasher.update(manifest.digest().as_bytes());
    hasher.update([0]);
    hasher.update(guide.as_bytes());
    let digest = format!("plugin:{}", hex::encode(hasher.finalize()));
    let subject = format!("plugin '{}'", manifest.id);
    admit(&subject, &digest, &findings, &BTreeSet::new()).or_else(|_| {
        let allowed = AdmissionRecords::for_user()
            .and_then(|r| r.load(workspace))
            .map(|a| a.allowed)
            .unwrap_or_default();
        admit(&subject, &digest, &findings, &allowed)
    })
}

fn screen_strings(value: &Value, findings: &mut Vec<ScreenFinding>) {
    match value {
        Value::String(text) => findings.extend(screen_text("plugin.yaml", text)),
        Value::Array(items) => {
            for item in items {
                screen_strings(item, findings);
            }
        }
        Value::Object(map) => {
            for (key, item) in map {
                findings.extend(screen_text("plugin.yaml", key));
                screen_strings(item, findings);
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

fn blocked_message(plugin: &str, blocked: &AdmissionError) -> String {
    format!("{blocked}; the operator can allow it with `penta-cli skill allow plugin:{plugin}`")
}

/// An error can quote the file that caused it, so it is screened too.
fn screened_error(text: &str) -> String {
    let findings = screen_text("error", text);
    match admit("", "", &findings, &BTreeSet::new()) {
        Ok(()) => text.to_string(),
        Err(_) => "details withheld by screening".to_string(),
    }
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
/// targets need approval is refused here. So is a setup step: it downloads and runs code with
/// the network open, which the operator sees and approves in the desktop app.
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
    if manifest.is_setup(action) {
        return Err(format!(
            "'{action}' is a setup step; the operator runs it from Tools in the desktop app"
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
        let env = resolve_plugin_env(manifest, action, &BTreeMap::new()).map_err(refuse)?;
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

//! Tier 0 native HTTP prober, Tier 1 OS-sandboxed launcher (with Ephemeral prune),
//! and Tier 2 hardened thin-container / remote SSH command builders.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use penta_policy::{ActionRisk, PolicyDecision, ScopePolicy, evaluate_shell_command_with_policy};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::manifest::PluginManifest;

#[derive(Debug, Error)]
pub enum RunnerError {
    #[error("policy denied plugin action: {0}")]
    PolicyDenied(String),
    #[error("action '{0}' requires explicit operator approval")]
    ApprovalRequired(String),
    #[error("missing required parameter '{0}'")]
    MissingParam(String),
    #[error("tier 0 HTTP probe failed: {0}")]
    Http(#[from] reqwest::Error),
    #[error("runner validation error: {0}")]
    Invalid(String),
}

/// Lightweight Tier-0 HTTP probe result (0 MB external tools required).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tier0ProbeResult {
    pub url: String,
    pub status_code: u16,
    pub title: Option<String>,
    pub server_header: Option<String>,
    pub detected_tech: Vec<String>,
}

/// Run a Tier-0 native Rust HTTP probe strictly gated by `ScopePolicy` and optional `penta-proxy`.
pub async fn run_tier0_http_probe(
    policy: &ScopePolicy,
    url: &str,
    proxy_url: Option<&str>,
) -> Result<Tier0ProbeResult, RunnerError> {
    match policy.evaluate_url(url, ActionRisk::Passive) {
        PolicyDecision::Allow => {}
        PolicyDecision::RequireApproval { reason } => {
            return Err(RunnerError::ApprovalRequired(reason));
        }
        PolicyDecision::Deny { reason } => return Err(RunnerError::PolicyDenied(reason)),
    }

    let mut builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs(10))
        .user_agent("Penta/0.1 (Authorized Security Testing)");
    if let Some(proxy) = proxy_url {
        builder = builder.proxy(reqwest::Proxy::all(proxy)?);
    }
    let client = builder.build()?;
    let resp = client.get(url).send().await?;
    let status_code = resp.status().as_u16();
    let server_header = resp
        .headers()
        .get("server")
        .and_then(|v| v.to_str().ok())
        .map(ToOwned::to_owned);
    let powered_by = resp
        .headers()
        .get("x-powered-by")
        .and_then(|v| v.to_str().ok())
        .map(ToOwned::to_owned);
    let body = resp.text().await.unwrap_or_default();

    let title = extract_html_title(&body);
    let mut detected_tech = Vec::new();
    if let Some(s) = &server_header {
        detected_tech.push(s.clone());
    }
    if let Some(p) = powered_by {
        detected_tech.push(p);
    }
    if body.contains("graphql") || body.contains("__schema") {
        detected_tech.push("graphql".to_string());
    }
    if body.contains("eyJ") {
        detected_tech.push("jwt".to_string());
    }

    Ok(Tier0ProbeResult {
        url: url.to_string(),
        status_code,
        title,
        server_header,
        detected_tech,
    })
}

/// Render and policy-check argv for a plugin action (`plugin.yaml` `actions[].args_template`).
pub fn render_and_gate_action_args(
    manifest: &PluginManifest,
    action_name: &str,
    params: &BTreeMap<String, String>,
    policy: &ScopePolicy,
    approved: bool,
) -> Result<Vec<String>, RunnerError> {
    let action = manifest
        .actions
        .iter()
        .find(|a| a.name == action_name)
        .ok_or_else(|| RunnerError::Invalid(format!("unknown action '{action_name}'")))?;

    let subject = format!("{}::{}", manifest.id, action.name);
    for risk in [manifest.risk, action.risk] {
        match policy.evaluate_action_risk(risk, &subject) {
            PolicyDecision::Allow => {}
            PolicyDecision::RequireApproval { .. } if approved => {}
            PolicyDecision::RequireApproval { reason } => {
                return Err(RunnerError::ApprovalRequired(reason));
            }
            PolicyDecision::Deny { reason } => return Err(RunnerError::PolicyDenied(reason)),
        }
    }
    let effective_risk = manifest.risk.max(action.risk);

    for (name, spec) in &action.params {
        let val = params.get(name);
        if spec.required && val.is_none_or(|v| v.trim().is_empty()) {
            return Err(RunnerError::MissingParam(name.clone()));
        }
        if spec.scope_checked
            && let Some(target) = val
        {
            let decision = if target.contains("://") {
                policy.evaluate_url(target, effective_risk)
            } else {
                policy.evaluate_host(target, effective_risk)
            };
            match decision {
                PolicyDecision::Allow => {}
                PolicyDecision::RequireApproval { reason } if !approved => {
                    return Err(RunnerError::ApprovalRequired(reason));
                }
                PolicyDecision::RequireApproval { .. } => {}
                PolicyDecision::Deny { reason } => return Err(RunnerError::PolicyDenied(reason)),
            }
        }
    }

    let mut rendered = Vec::with_capacity(action.args_template.len());
    for tpl in &action.args_template {
        let mut arg = tpl.clone();
        for (k, v) in params {
            arg = arg.replace(&format!("{{{{{k}}}}}"), v);
        }
        rendered.push(arg);
    }

    // Also run Shell AST safety check on the constructed invocation to prevent injection
    // and enforce passive_only_lock against active/mutating commands.
    let probe_cmd = format!("{} {}", manifest.id, rendered.join(" "));
    if let PolicyDecision::Deny { reason } = evaluate_shell_command_with_policy(&probe_cmd, policy)
    {
        return Err(RunnerError::PolicyDenied(reason));
    }

    Ok(rendered)
}

/// Build hardened Tier-2 thin single-tool container invocation (`--rm`, `--cap-drop=ALL`, `--read-only`).
pub fn build_tier2_container_argv(
    manifest: &PluginManifest,
    action_args: &[String],
    workspace_dir: &Path,
    proxy_url: Option<&str>,
) -> Result<Vec<String>, RunnerError> {
    let container = manifest
        .runtime
        .container
        .as_ref()
        .ok_or_else(|| RunnerError::Invalid("missing runtime.container".to_string()))?;
    if !container.image.contains("@sha256:") {
        return Err(RunnerError::PolicyDenied(
            "tier 2 image must be pinned with @sha256: digest".to_string(),
        ));
    }
    let mut argv = vec![
        "run".to_string(),
        "--rm".to_string(),
        "--cap-drop=ALL".to_string(),
        "--read-only".to_string(),
        "--security-opt=no-new-privileges:true".to_string(),
        "-v".to_string(),
        format!("{}:/workspace:ro", workspace_dir.display()),
    ];
    if let Some(proxy) = proxy_url {
        argv.push("-e".to_string());
        argv.push(format!("HTTP_PROXY={proxy}"));
        argv.push("-e".to_string());
        argv.push(format!("HTTPS_PROXY={proxy}"));
    }
    argv.push(container.image.clone());
    argv.extend(action_args.iter().cloned());
    Ok(argv)
}

/// Build hardened SSH remote runner argv (lets macOS/Windows users run Linux tools on a lab VM without Docker Desktop).
#[must_use]
pub fn build_remote_ssh_argv(remote_host: &str, remote_cmd: &str) -> Vec<String> {
    vec![
        "-o".to_string(),
        "BatchMode=yes".to_string(),
        "-o".to_string(),
        "StrictHostKeyChecking=accept-new".to_string(),
        remote_host.to_string(),
        remote_cmd.to_string(),
    ]
}

/// RAII handle for ephemeral plugin execution: deletes temporary plugin files immediately on drop.
#[derive(Debug)]
pub struct EphemeralPluginDir {
    path: PathBuf,
}

impl EphemeralPluginDir {
    pub fn create(base: &Path, plugin_id: &str) -> std::io::Result<Self> {
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path = base.join(format!("ephemeral-{plugin_id}-{ts}"));
        fs::create_dir_all(&path)?;
        Ok(Self { path })
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for EphemeralPluginDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn extract_html_title(html: &str) -> Option<String> {
    let lower = html.to_ascii_lowercase();
    let start = lower.find("<title>")?;
    let end = lower[start + 7..].find("</title>")?;
    Some(html[start + 7..start + 7 + end].trim().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_manifest(
        manifest_risk: &str,
        action_risk: &str,
        scope_checked: bool,
    ) -> Result<PluginManifest, serde_yaml_ng::Error> {
        let yaml = format!(
            r#"
apiVersion: penta/v1
id: sample-tool
name: Sample Tool
version: 1.0.0
summary: Unit test manifest
license: Apache-2.0
risk: {manifest_risk}
runtime:
  tier: 1
  binary:
    entrypoint: sample-tool
actions:
  - name: run
    description: Run tool
    risk: {action_risk}
    args_template: ["{{{{arg}}}}"]
    params:
      arg:
        type: string
        required: true
        scope_checked: {scope_checked}
guide: GUIDE.md
"#
        );
        serde_yaml_ng::from_str(&yaml)
    }

    #[test]
    fn passive_only_lock_denies_active_and_intrusive_plugins_even_without_scope_checked_params()
    -> Result<(), Box<dyn std::error::Error>> {
        let locked = ScopePolicy::new(vec!["127.0.0.1".to_string()], vec![], true)
            .with_passive_only_lock(true);
        let mut params = BTreeMap::new();
        params.insert("arg".to_string(), "http://127.0.0.1".to_string());

        // Active manifest + passive action (no scope_checked param) -> PolicyDenied
        let active_manifest = sample_manifest("active", "passive", false)?;
        assert!(matches!(
            render_and_gate_action_args(&active_manifest, "run", &params, &locked, true),
            Err(RunnerError::PolicyDenied(_))
        ));

        // Passive manifest + active action (no scope_checked param) -> PolicyDenied
        let active_action = sample_manifest("passive", "active", false)?;
        assert!(matches!(
            render_and_gate_action_args(&active_action, "run", &params, &locked, true),
            Err(RunnerError::PolicyDenied(_))
        ));

        // Intrusive action -> PolicyDenied even when operator sets approved=true
        let intrusive_action = sample_manifest("intrusive", "intrusive", true)?;
        assert!(matches!(
            render_and_gate_action_args(&intrusive_action, "run", &params, &locked, true),
            Err(RunnerError::PolicyDenied(_))
        ));

        // Passive manifest + passive action remains allowed under passive_only_lock
        let passive = sample_manifest("passive", "passive", true)?;
        assert!(render_and_gate_action_args(&passive, "run", &params, &locked, false).is_ok());

        // Passive manifest smuggling curl -X POST inside args is caught by shell AST under lock
        let mut post_params = BTreeMap::new();
        post_params.insert("arg".to_string(), "-X POST http://127.0.0.1".to_string());
        let mut curl_manifest = sample_manifest("passive", "passive", false)?;
        curl_manifest.id = "curl".to_string();
        assert!(matches!(
            render_and_gate_action_args(&curl_manifest, "run", &post_params, &locked, false),
            Err(RunnerError::PolicyDenied(_))
        ));
        Ok(())
    }
}

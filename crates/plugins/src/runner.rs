//! Tier 0 native HTTP prober, Tier 1 OS-sandboxed launcher (with Ephemeral prune),
//! and Tier 2 hardened thin-container / remote SSH command builders.

use std::collections::BTreeMap;
use std::fs;
use std::net::Ipv6Addr;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use policy::dns_pin::PinnedResolver;
use policy::{
    ActionRisk, EffectAction, EffectClass, EffectRules, EgressConfinement, OutputCallback,
    PolicyDecision, SandboxBackend, SandboxError, SandboxProfile, ScopePolicy, StreamedOutcome,
    ToolAction, WorkspaceRoot, classify_shell, detect_sandbox_backend, evaluate_argv_with_policy,
    evaluate_effect, evaluate_shell_command_with_policy, proxy_only_enforced,
    run_sandboxed_command, run_sandboxed_command_streaming, validate_upstream_proxy_url,
    verify_confinement,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::watch;
use url::Url;

use crate::manifest::{
    ActionParam, EnvSource, OutputFormat, ParamKind, PluginAction, PluginManifest, RequiredTool,
    Requirement,
};

/// Hard upper bound on response body bytes read by Tier-0 HTTP probes (256 KiB).
pub const MAX_TIER0_BODY_BYTES: usize = 256 * 1024;

static EPHEMERAL_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Error)]
pub enum RunnerError {
    #[error("policy denied plugin action: {0}")]
    PolicyDenied(String),
    #[error("action '{0}' requires explicit operator approval")]
    ApprovalRequired(String),
    #[error("missing required parameter '{0}'")]
    MissingParam(String),
    #[error("the vault holds no value for {0}; add it before running")]
    MissingSecret(String),
    #[error("the run passed its {0} s time limit and was stopped")]
    TimedOut(u64),
    #[error("tier 0 HTTP probe failed: {0}")]
    Http(#[from] reqwest::Error),
    #[error("runner validation error: {0}")]
    Invalid(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub(crate) enum TemplateRenderError {
    #[error("unresolved template placeholder '{{{{{0}}}}}'")]
    UnresolvedPlaceholder(String),
    #[error("unclosed template placeholder '{{{{'")]
    UnclosedPlaceholder,
    #[error("invalid template placeholder '{{{{{0}}}}}'")]
    InvalidPlaceholder(String),
    #[error("{0}")]
    ControlByte(String),
}

pub(crate) fn has_forbidden_control_bytes(value: &str) -> bool {
    value.bytes().any(|b| matches!(b, b'\0' | b'\r' | b'\n'))
}

/// Single-pass `{{param}}` template renderer that prevents second-order expansion,
/// rejects unresolved or malformed placeholders, and rejects NUL/CR/LF control bytes.
pub(crate) fn render_template_single_pass<F>(
    template: &str,
    mut resolve: F,
) -> Result<String, TemplateRenderError>
where
    F: FnMut(&str) -> Option<String>,
{
    if has_forbidden_control_bytes(template) {
        return Err(TemplateRenderError::ControlByte(
            "template contains forbidden control byte (NUL/CR/LF)".to_string(),
        ));
    }

    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    while let Some(open) = rest.find("{{") {
        out.push_str(&rest[..open]);
        let after_open = &rest[open + 2..];
        let Some(close) = after_open.find("}}") else {
            return Err(TemplateRenderError::UnclosedPlaceholder);
        };
        let key = &after_open[..close];
        if key.is_empty()
            || key.contains("{{")
            || key.chars().any(|c| c.is_whitespace() || c.is_control())
        {
            return Err(TemplateRenderError::InvalidPlaceholder(key.to_string()));
        }
        let value = resolve(key)
            .ok_or_else(|| TemplateRenderError::UnresolvedPlaceholder(key.to_string()))?;
        if has_forbidden_control_bytes(&value) {
            return Err(TemplateRenderError::ControlByte(format!(
                "parameter '{key}' contains forbidden control byte (NUL/CR/LF)"
            )));
        }
        out.push_str(&value);
        rest = &after_open[close + 2..];
    }
    out.push_str(rest);
    Ok(out)
}

fn validate_proxy_url(proxy: &str) -> Result<&str, RunnerError> {
    if proxy.is_empty() || proxy.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(RunnerError::Invalid(
            "proxy URL must not be empty or contain whitespace/control characters".to_string(),
        ));
    }
    validate_upstream_proxy_url(proxy).map_err(RunnerError::Invalid)?;
    Ok(proxy)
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

    let parsed = Url::parse(url).map_err(|e| RunnerError::Invalid(format!("invalid URL: {e}")))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(RunnerError::PolicyDenied(format!(
            "tier 0 HTTP probe only permits http/https schemes, got '{}'",
            parsed.scheme()
        )));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| RunnerError::Invalid("probe URL missing host".to_string()))?;
    let port = parsed
        .port_or_known_default()
        .ok_or_else(|| RunnerError::Invalid("probe URL missing port".to_string()))?;

    let mut builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs(10))
        .user_agent("Penta/0.1 (Authorized Security Testing)");
    if let Some(proxy) = proxy_url {
        let validated_proxy = validate_proxy_url(proxy)?;
        builder = builder.proxy(reqwest::Proxy::all(validated_proxy)?);
    } else {
        let resolver =
            PinnedResolver::from_system().map_err(|e| RunnerError::PolicyDenied(e.to_string()))?;
        let pinned = resolver
            .resolve_and_pin(policy, host, port, ActionRisk::Passive)
            .await
            .map_err(|e| RunnerError::PolicyDenied(e.to_string()))?;
        builder = builder.no_proxy().resolve_to_addrs(host, &pinned);
    }
    let client = builder.build()?;
    let mut resp = client.get(url).send().await?;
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

    let mut body_bytes = Vec::new();
    while let Some(chunk) = resp.chunk().await? {
        let remaining = MAX_TIER0_BODY_BYTES.saturating_sub(body_bytes.len());
        if remaining == 0 {
            break;
        }
        let take = chunk.len().min(remaining);
        body_bytes.extend_from_slice(&chunk[..take]);
        if body_bytes.len() >= MAX_TIER0_BODY_BYTES {
            break;
        }
    }
    let body = String::from_utf8_lossy(&body_bytes);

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

/// A value the operator gave an action parameter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ParamValue {
    Bool(bool),
    List(Vec<String>),
    Text(String),
}

/// A parameter after its type was checked: what the template expands it to.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Normalized {
    Scalar(String),
    Switch(bool),
    Items(Vec<String>),
}

/// Most items a `list` parameter takes, and the longest item or value.
pub const MAX_LIST_ITEMS: usize = 256;
pub const MAX_PARAM_VALUE_BYTES: usize = 4096;

fn invalid_param(name: &str, why: impl std::fmt::Display) -> RunnerError {
    RunnerError::Invalid(format!("parameter '{name}' {why}"))
}

fn check_text(name: &str, value: &str, dash_guard: bool) -> Result<(), RunnerError> {
    if value.len() > MAX_PARAM_VALUE_BYTES {
        return Err(invalid_param(
            name,
            format!("is longer than {MAX_PARAM_VALUE_BYTES} bytes"),
        ));
    }
    if value.chars().any(|c| c.is_control() && c != '\t') {
        return Err(invalid_param(
            name,
            "contains forbidden control byte (NUL/CR/LF or other control character)",
        ));
    }
    if dash_guard && value.starts_with('-') {
        return Err(invalid_param(
            name,
            "starts with '-' and would be read as an option",
        ));
    }
    Ok(())
}

/// Check `value` against the parameter's declared type.
fn normalize_param(
    name: &str,
    spec: &ActionParam,
    value: Option<&ParamValue>,
    dash_guard: bool,
) -> Result<Option<Normalized>, RunnerError> {
    let kind = spec.kind();
    if kind == ParamKind::Bool {
        let on = match value {
            None => false,
            Some(ParamValue::Bool(b)) => *b,
            Some(ParamValue::Text(t)) => match t.trim() {
                "" | "false" => false,
                "true" => true,
                _ => return Err(invalid_param(name, "must be true or false")),
            },
            Some(ParamValue::List(_)) => return Err(invalid_param(name, "must be true or false")),
        };
        return Ok(Some(Normalized::Switch(on)));
    }
    if kind == ParamKind::List {
        let items: Vec<String> = match value {
            None => Vec::new(),
            Some(ParamValue::List(items)) => items
                .iter()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect(),
            Some(ParamValue::Text(t)) if t.trim().is_empty() => Vec::new(),
            Some(ParamValue::Text(t)) => vec![t.trim().to_string()],
            Some(ParamValue::Bool(_)) => return Err(invalid_param(name, "must be a list")),
        };
        if items.len() > MAX_LIST_ITEMS {
            return Err(invalid_param(
                name,
                format!("has more than {MAX_LIST_ITEMS} items"),
            ));
        }
        for item in &items {
            check_text(name, item, dash_guard)?;
        }
        if items.is_empty() {
            if spec.required {
                return Err(RunnerError::MissingParam(name.to_string()));
            }
            return Ok(None);
        }
        return Ok(Some(Normalized::Items(items)));
    }
    let text = match value {
        None => None,
        Some(ParamValue::Text(t)) => Some(t.as_str()),
        Some(ParamValue::Bool(_) | ParamValue::List(_)) => {
            return Err(invalid_param(name, "must be a single value"));
        }
    };
    let Some(text) = text.filter(|t| !t.trim().is_empty()) else {
        if spec.required {
            return Err(RunnerError::MissingParam(name.to_string()));
        }
        return Ok(None);
    };
    check_text(name, text, dash_guard)?;
    match kind {
        ParamKind::Integer => {
            text.trim()
                .parse::<i64>()
                .map_err(|_| invalid_param(name, "must be a whole number"))?;
        }
        ParamKind::Enum => {
            if !spec.values.iter().any(|v| v == text) {
                return Err(invalid_param(
                    name,
                    format!("must be one of: {}", spec.values.join(", ")),
                ));
            }
        }
        ParamKind::Url => {
            let parsed =
                Url::parse(text).map_err(|e| invalid_param(name, format!("is not a URL: {e}")))?;
            if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
                return Err(invalid_param(name, "must be an http(s) URL with a host"));
            }
        }
        ParamKind::Host => {
            if text.len() > 255
                || text
                    .chars()
                    .any(|c| c.is_whitespace() || matches!(c, '/' | '\\' | '@'))
            {
                return Err(invalid_param(
                    name,
                    "must be a host name or address without '/', '@' or spaces",
                ));
            }
        }
        ParamKind::String | ParamKind::Path | ParamKind::Bool | ParamKind::List => {}
    }
    Ok(Some(Normalized::Scalar(text.to_string())))
}

fn gate_target(
    policy: &ScopePolicy,
    target: &str,
    risk: ActionRisk,
    approved: bool,
) -> Result<(), RunnerError> {
    let decision = if target.contains("://") {
        policy.evaluate_url(target, risk)
    } else {
        policy.evaluate_host(target, risk)
    };
    match decision {
        PolicyDecision::Allow => Ok(()),
        PolicyDecision::RequireApproval { reason } if !approved => {
            Err(RunnerError::ApprovalRequired(reason))
        }
        PolicyDecision::RequireApproval { .. } => Ok(()),
        PolicyDecision::Deny { reason } => Err(RunnerError::PolicyDenied(reason)),
    }
}

/// Render and policy-check argv for a plugin action (`plugin.yaml` `actions[].args_template`),
/// with every value given as text (a `bool` as `true`/`false`, a `list` as one item).
pub fn render_and_gate_action_args(
    manifest: &PluginManifest,
    action_name: &str,
    params: &BTreeMap<String, String>,
    policy: &ScopePolicy,
    approved: bool,
) -> Result<Vec<String>, RunnerError> {
    let values: BTreeMap<String, ParamValue> = params
        .iter()
        .map(|(k, v)| (k.clone(), ParamValue::Text(v.clone())))
        .collect();
    render_action_argv(
        manifest,
        action_name,
        &values,
        &BTreeMap::new(),
        policy,
        approved,
    )
}

/// Render and policy-check an action's argv from typed values.
///
/// - Each value is checked against its parameter's type (`integer`, `url`, `host`, `enum`, …).
/// - An argument that is exactly `{{name}}` expands to nothing, the flag (a true `bool`), the
///   flag and the value, or the flag and every item of a `list`. A false `bool` or an empty
///   optional parameter is left out.
/// - An argument with an optional parameter inside other text is left out when it is empty.
/// - `builtins` fills `{{run_dir}}`-style placeholders (tier 3).
/// - Tier 3 rejects values starting with `-`, so a value can never become an option.
/// - The shell policy checks the whole argv as it will run, argument by argument: the plugin
///   id and the rendered arguments for tiers 0–2, and for tier 3 the host command (its fixed
///   arguments included) followed by the rendered arguments.
pub fn render_action_argv(
    manifest: &PluginManifest,
    action_name: &str,
    values: &BTreeMap<String, ParamValue>,
    builtins: &BTreeMap<&'static str, String>,
    policy: &ScopePolicy,
    approved: bool,
) -> Result<Vec<String>, RunnerError> {
    let rendered = render_action_args(manifest, action_name, values, builtins, policy, approved)?;
    let (program, mut full) = if manifest.runtime.tier == 3 {
        let action = manifest
            .actions
            .iter()
            .find(|a| a.name == action_name)
            .ok_or_else(|| RunnerError::Invalid(format!("unknown action '{action_name}'")))?;
        let command = manifest.host_command(action).ok_or_else(|| {
            RunnerError::Invalid(format!("action '{action_name}' has no host command"))
        })?;
        let (first, rest) = command
            .split_first()
            .ok_or_else(|| RunnerError::Invalid("host command is empty".to_string()))?;
        (first.clone(), rest.to_vec())
    } else {
        (manifest.id.clone(), Vec::new())
    };
    full.extend(rendered.iter().cloned());
    gate_argv(&program, &full, policy, approved)?;
    if manifest.runtime.tier != 3 {
        // Tiers 0–2 also keep their earlier check of the line as shell text, which refuses
        // values that read as shell syntax (`; curl … | sh`) in case the tool hands an
        // argument to a shell itself. Tier 3 values are checked as plain arguments only, so a
        // name like `o'brien` is not refused as unparseable.
        let line = quote_command(&program, &rendered);
        match evaluate_shell_command_with_policy(
            &format!("{program} {}", rendered.join(" ")),
            policy,
        ) {
            PolicyDecision::Allow => {}
            PolicyDecision::RequireApproval { .. } if approved => {}
            PolicyDecision::RequireApproval { reason } => {
                return Err(RunnerError::ApprovalRequired(reason));
            }
            PolicyDecision::Deny { reason } => {
                return Err(RunnerError::PolicyDenied(format!("{reason} (in: {line})")));
            }
        }
    }
    Ok(rendered)
}

/// The shell policy over one argv, each argument as passed (no shell re-parse).
fn gate_argv(
    program: &str,
    args: &[String],
    policy: &ScopePolicy,
    approved: bool,
) -> Result<(), RunnerError> {
    match evaluate_argv_with_policy(program, args, policy) {
        PolicyDecision::Allow => Ok(()),
        PolicyDecision::RequireApproval { .. } if approved => Ok(()),
        PolicyDecision::RequireApproval { reason } => Err(RunnerError::ApprovalRequired(reason)),
        PolicyDecision::Deny { reason } => Err(RunnerError::PolicyDenied(reason)),
    }
}

/// The effect gate for a plugin action: the passive-only lock admits reads only, destructive
/// actions are refused, and mutating or noisy ones ask unless already approved. An action
/// that declares no effect counts as `read` when its risk is passive and as `mutate` otherwise.
///
/// The engagement's `rules` decide what each class gets. What a manifest says about itself can
/// only raise the class unless the run is `confined`: a host process counts as `read` only
/// when the command line is also one of the known read-only programs.
fn gate_effect(
    action: &PluginAction,
    program: &str,
    args: &[String],
    rules: &EffectRules,
    confined: bool,
    policy: &ScopePolicy,
    approved: bool,
) -> Result<(), RunnerError> {
    let declared = action.effect.unwrap_or(match action.risk {
        ActionRisk::Passive => EffectClass::Read,
        ActionRisk::Active | ActionRisk::Intrusive => EffectClass::Mutate,
    });
    // Inside an OS sandbox that holds the tool off the network (or to the proxy) and writes
    // only to its own run folder, what the manifest says about itself is believed.
    let declared = if confined {
        declared
    } else {
        declared.max(classify_shell(&quote_command(program, args)).0)
    };
    let verdict = evaluate_effect(
        &ToolAction::Plugin {
            manifest_effect: Some(declared),
            action: &action.name,
            argv: args,
        },
        rules,
        policy,
    );
    match verdict.action {
        EffectAction::Allow | EffectAction::Warn => Ok(()),
        EffectAction::Ask if approved => Ok(()),
        EffectAction::Ask => Err(RunnerError::ApprovalRequired(verdict.reason)),
        EffectAction::Block => Err(RunnerError::PolicyDenied(verdict.reason)),
    }
}

/// [`render_action_argv`] without the final argv policy check (the caller runs it on the
/// complete command line).
fn render_action_args(
    manifest: &PluginManifest,
    action_name: &str,
    values: &BTreeMap<String, ParamValue>,
    builtins: &BTreeMap<&'static str, String>,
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
    let dash_guard = manifest.runtime.tier == 3;

    for (k, v) in values {
        let bad = match v {
            ParamValue::Text(t) => has_forbidden_control_bytes(t),
            ParamValue::List(items) => items.iter().any(|t| has_forbidden_control_bytes(t)),
            ParamValue::Bool(_) => false,
        };
        if bad {
            return Err(RunnerError::Invalid(format!(
                "parameter '{k}' contains forbidden control byte (NUL/CR/LF)"
            )));
        }
    }

    let mut normalized: BTreeMap<&str, Normalized> = BTreeMap::new();
    for (name, spec) in &action.params {
        let Some(value) = normalize_param(name, spec, values.get(name), dash_guard)? else {
            continue;
        };
        if spec.scope_checked {
            match &value {
                Normalized::Scalar(target) => {
                    gate_target(policy, target, effective_risk, approved)?;
                }
                Normalized::Items(items) => {
                    for target in items {
                        gate_target(policy, target, effective_risk, approved)?;
                    }
                }
                Normalized::Switch(_) => {}
            }
        }
        normalized.insert(name.as_str(), value);
    }

    let mut rendered = Vec::with_capacity(action.args_template.len());
    for tpl in &action.args_template {
        let whole = tpl
            .strip_prefix("{{")
            .and_then(|s| s.strip_suffix("}}"))
            .filter(|k| action.params.contains_key(*k) && !k.contains("{{"));
        if let Some(key) = whole {
            let flag = action.params.get(key).and_then(|p| p.flag.clone());
            match normalized.get(key) {
                None | Some(Normalized::Switch(false)) => {}
                Some(Normalized::Switch(true)) => rendered.extend(flag),
                Some(Normalized::Scalar(v)) => {
                    rendered.extend(flag);
                    rendered.push(v.clone());
                }
                Some(Normalized::Items(items)) => {
                    rendered.extend(flag);
                    rendered.extend(items.iter().cloned());
                }
            }
            continue;
        }
        let mut dropped = false;
        // A template with a quote anywhere (`'{"uri": "{{url}}"}'`, `--cfg={"a":"{{x}}"}`)
        // takes its values as string contents: a quote or backslash would end the string and
        // let a value add keys of its own.
        let json_template = tpl.contains('"');
        let mut breaks_json = None;
        let arg = render_template_single_pass(tpl, |key| {
            if let Some(Normalized::Scalar(v)) = normalized.get(key) {
                if json_template && v.contains(['"', '\\']) {
                    breaks_json = Some(key.to_string());
                }
                return Some(v.clone());
            }
            if let Some(spec) = action.params.get(key) {
                if !spec.required {
                    dropped = true;
                    return Some(String::new());
                }
                return None;
            }
            builtins.get(key).cloned()
        })
        .map_err(|err| match err {
            TemplateRenderError::UnresolvedPlaceholder(k) => RunnerError::MissingParam(k),
            other => RunnerError::Invalid(other.to_string()),
        })?;
        if let Some(key) = breaks_json {
            return Err(RunnerError::Invalid(format!(
                "parameter '{key}' cannot contain a quote or backslash: it is written into a JSON option"
            )));
        }
        if !dropped {
            rendered.push(arg);
        }
    }

    Ok(rendered)
}

/// The hardened `docker run` argv of a tier 2 (thin single-tool container) run, as
/// Extensions starts it: `--rm`, `--cap-drop=ALL`, `--read-only`, no new privileges, a pids
/// limit, no IPC, a small noexec `/tmp`, and:
/// - The run directory is mounted writable at `/out`, where the action writes its output files.
///   It must be inside the workspace.
/// - The workspace data is mounted read-only at `/workspace` only when the manifest says
///   `filesystem: workspace_ro`; otherwise the container sees nothing but its run folder.
/// - `network: proxy_required` runs with `--network=none`: the Penta proxy listens on the
///   host's loopback, which a container cannot reach, so no network is the honest setting.
/// - The container gets `--name <container_name>` so [`run_tier2_job`] can stop it.
/// - Each declared env variable is passed by name (`-e NAME`) when it comes from the vault, so
///   the value is read from the docker client's environment and never appears in the argv;
///   a literal value from the manifest is passed as `-e NAME=value`.
pub fn build_tier2_run_argv(
    manifest: &PluginManifest,
    action_args: &[String],
    workspace_dir: &Path,
    run_dir: &Path,
    container_name: &str,
) -> Result<Vec<String>, RunnerError> {
    confine_dir(workspace_dir, run_dir)?;
    if !is_valid_container_name(container_name) {
        return Err(RunnerError::Invalid(format!(
            "invalid container name '{container_name}'"
        )));
    }
    let mut argv = container_argv(manifest, action_args, workspace_dir, run_dir)?;
    let mut head = vec![
        "--name".to_string(),
        container_name.to_string(),
        "--label".to_string(),
        format!("{CONTAINER_OWNER_LABEL}={}", container_owner()),
    ];
    for (name, var) in &manifest.env {
        head.push("-e".to_string());
        match (var.from, &var.value) {
            (EnvSource::Literal, Some(value)) => head.push(format!("{name}={value}")),
            _ => head.push(name.clone()),
        }
    }
    argv.splice(1..1, head);
    Ok(argv)
}

/// Whether a run's container sees the workspace data (read-only): only when the manifest
/// asks for it with `filesystem: workspace_ro`.
#[must_use]
pub fn container_mounts_workspace(manifest: &PluginManifest) -> bool {
    manifest.runtime.filesystem == "workspace_ro"
}

/// A docker container name for a run of `plugin_id`: `penta-<id>-<run>`, with every character
/// docker does not allow replaced by `-` and each part shortened so the whole name stays well
/// under docker's limit. Valid for any plugin id and run name.
#[must_use]
pub fn container_name_for(plugin_id: &str, run_name: &str) -> String {
    let clean = |s: &str, max: usize| -> String {
        s.chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '_' || c == '.' || c == '-' {
                    c.to_ascii_lowercase()
                } else {
                    '-'
                }
            })
            .take(max)
            .collect()
    };
    use sha2::{Digest, Sha256};
    // A short hash of the full id and run name keeps names apart that the cleaning or the
    // shortening made equal (ids differing in case, long run names cut before the time).
    let hash = Sha256::digest(format!("{plugin_id}\0{run_name}").as_bytes());
    let suffix = hex::encode(&hash[..5]);
    format!(
        "penta-{}-{}-{suffix}",
        clean(plugin_id, 40),
        clean(run_name, 40)
    )
}

/// The docker label on every container Penta starts, holding [`container_owner`], so a
/// container left behind by a Penta that has since exited can be found and removed.
pub const CONTAINER_OWNER_LABEL: &str = "penta.owner";

/// Who started a container: `<machine>/<pid>/<start time>`. The machine is a short hash of
/// this machine's id (a shared or remote docker daemon serves several machines); the start
/// time tells a reused process id from the Penta that started the container.
#[must_use]
pub fn container_owner() -> &'static str {
    static OWNER: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    OWNER.get_or_init(|| {
        let pid = std::process::id();
        let start = process_start_time(pid).unwrap_or_default();
        format!("{}/{pid}/{start}", machine_id())
    })
}

/// A short hash of this machine's id: `/etc/machine-id` on Linux, the platform UUID on macOS,
/// the host name otherwise.
fn machine_id() -> String {
    use sha2::{Digest, Sha256};
    let platform_uuid = || {
        let out = std::process::Command::new("/usr/sbin/ioreg")
            .args(["-rd1", "-c", "IOPlatformExpertDevice"])
            .stderr(std::process::Stdio::null())
            .output()
            .ok()?;
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .find(|l| l.contains("IOPlatformUUID"))
            .and_then(|l| l.split('"').nth(3).map(str::to_string))
    };
    let host_name = || {
        let out = std::process::Command::new("uname")
            .arg("-n")
            .stderr(std::process::Stdio::null())
            .output()
            .ok()?;
        Some(String::from_utf8_lossy(&out.stdout).trim().to_string())
    };
    let id = fs::read_to_string("/etc/machine-id")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(platform_uuid)
        .or_else(host_name)
        .unwrap_or_default();
    hex::encode(&Sha256::digest(id.as_bytes())[..6])
}

/// When the process `pid` started, as `ps` prints it in the C locale and UTC (so every Penta
/// prints the same text for the same process, whatever its `LANG` or `TZ`), spaces as `_`;
/// `None` when no such process runs.
fn process_start_time(pid: u32) -> Option<String> {
    let out = std::process::Command::new("ps")
        .args(["-o", "lstart=", "-p", &pid.to_string()])
        .env("LC_ALL", "C")
        .env("TZ", "UTC")
        .stderr(std::process::Stdio::null())
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    let words: Vec<&str> = text.split_whitespace().collect();
    (!words.is_empty()).then(|| words.join("_"))
}

/// A start time as [`process_start_time`] prints it: `Sun_Dec_13_19:00:10_2026`.
fn is_start_time(text: &str) -> bool {
    let parts: Vec<&str> = text.split('_').collect();
    parts.len() == 5
        && parts[0].len() == 3
        && parts[1].len() == 3
        && parts[2].parse::<u8>().is_ok_and(|d| (1..=31).contains(&d))
        && parts[3].split(':').count() == 3
        && parts[3]
            .split(':')
            .all(|n| n.len() == 2 && n.parse::<u8>().is_ok())
        && parts[4].len() == 4
        && parts[4].parse::<u16>().is_ok()
}

/// `penta-` and then lowercase letters, digits, `_`, `.` and `-`, at most 128 characters.
fn is_valid_container_name(name: &str) -> bool {
    name.starts_with("penta-")
        && name.len() <= 128
        && name.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.')
        })
}

fn container_argv(
    manifest: &PluginManifest,
    action_args: &[String],
    workspace_dir: &Path,
    out_dir: &Path,
) -> Result<Vec<String>, RunnerError> {
    let container = manifest
        .runtime
        .container
        .as_ref()
        .ok_or_else(|| RunnerError::Invalid("missing runtime.container".to_string()))?;
    validate_oci_image_ref(&container.image)?;
    let mount_path = normalize_container_mount_path(workspace_dir)?;

    for arg in action_args {
        if arg.contains('\0') {
            return Err(RunnerError::Invalid(
                "container action argument must not contain NUL byte".to_string(),
            ));
        }
    }

    let mut argv = vec![
        "run".to_string(),
        "--rm".to_string(),
        "--cap-drop=ALL".to_string(),
        "--read-only".to_string(),
        "--security-opt=no-new-privileges:true".to_string(),
        "--pids-limit=256".to_string(),
        "--ipc=none".to_string(),
        "--tmpfs".to_string(),
        "/tmp:rw,noexec,nosuid,nodev,size=64m".to_string(),
    ];
    // The workspace is mounted only when the manifest asks for it.
    if container_mounts_workspace(manifest) {
        argv.push("-v".to_string());
        argv.push(format!("{mount_path}:/workspace:ro"));
    }
    let out_path = normalize_container_mount_path(out_dir)?;
    argv.push("-v".to_string());
    argv.push(format!("{out_path}:/out:rw"));

    match manifest.runtime.network.as_str() {
        // `proxy_required`: the host-loopback proxy cannot be reached from a container, so
        // no network at all.
        "none" | "proxy_required" => {
            argv.push("--network=none".to_string());
        }
        other => {
            return Err(RunnerError::PolicyDenied(format!(
                "unsupported tier 2 container network policy '{other}' (expected 'none' or 'proxy_required')"
            )));
        }
    }

    if let Some(user) = &container.user {
        argv.push("--user".to_string());
        argv.push(user.clone());
    }
    if let Some(workdir) = &container.workdir {
        argv.push("--workdir".to_string());
        argv.push(workdir.clone());
    }
    // The manifest's entrypoint replaces the image's own: an image that ships no entrypoint
    // (a shell image) or a different one (a wrapper script) would otherwise take the first
    // action argument as the program to start.
    if let Some((program, fixed_args)) = container.entrypoint.split_first() {
        argv.push("--entrypoint".to_string());
        argv.push(program.clone());
        argv.push(container.image.clone());
        argv.extend(fixed_args.iter().cloned());
    } else {
        argv.push(container.image.clone());
    }
    argv.extend(action_args.iter().cloned());
    Ok(argv)
}

/// Build hardened SSH remote runner argv (lets macOS/Windows users run Linux tools on a lab VM without Docker Desktop).
pub fn build_remote_ssh_argv(
    remote_host: &str,
    remote_cmd: &str,
) -> Result<Vec<String>, RunnerError> {
    validate_ssh_remote_host(remote_host)?;
    validate_ssh_remote_cmd(remote_cmd)?;

    Ok(vec![
        "-o".to_string(),
        "BatchMode=yes".to_string(),
        "-o".to_string(),
        "StrictHostKeyChecking=yes".to_string(),
        "-o".to_string(),
        "ClearAllForwardings=yes".to_string(),
        "-o".to_string(),
        "ForwardAgent=no".to_string(),
        "-o".to_string(),
        "ForwardX11=no".to_string(),
        "-o".to_string(),
        "PermitLocalCommand=no".to_string(),
        "-o".to_string(),
        "RequestTTY=no".to_string(),
        "-o".to_string(),
        "ConnectTimeout=10".to_string(),
        "--".to_string(),
        remote_host.to_string(),
        remote_cmd.to_string(),
    ])
}

/// RAII handle for ephemeral plugin execution: deletes temporary plugin files immediately on drop.
#[derive(Debug)]
pub struct EphemeralPluginDir {
    path: PathBuf,
}

impl EphemeralPluginDir {
    pub fn create(base: &Path, plugin_id: &str) -> std::io::Result<Self> {
        validate_ephemeral_plugin_id(plugin_id)?;
        let pid = std::process::id();
        let seq = EPHEMERAL_COUNTER.fetch_add(1, Ordering::Relaxed);
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path = base.join(format!("ephemeral-{plugin_id}-{pid}-{seq}-{ts}"));
        create_exclusive_dir(&path)?;
        Ok(Self { path })
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for EphemeralPluginDir {
    fn drop(&mut self) {
        if fs::symlink_metadata(&self.path).is_ok_and(|m| m.is_dir()) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}

fn validate_ephemeral_plugin_id(plugin_id: &str) -> std::io::Result<()> {
    if plugin_id.is_empty()
        || plugin_id.len() > 128
        || plugin_id.starts_with('.')
        || plugin_id.contains("..")
        || !plugin_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("invalid ephemeral plugin_id '{plugin_id}'"),
        ));
    }
    Ok(())
}

fn create_exclusive_dir(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        let mut builder = fs::DirBuilder::new();
        builder.mode(0o700);
        builder.create(path)
    }
    #[cfg(not(unix))]
    {
        fs::DirBuilder::new().create(path)
    }
}

fn validate_ssh_remote_host(remote_host: &str) -> Result<(), RunnerError> {
    if remote_host.is_empty()
        || remote_host.len() > 255
        || remote_host.starts_with('-')
        || remote_host
            .chars()
            .any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(RunnerError::Invalid(
            "invalid SSH remote_host: empty, leading '-', whitespace, or control chars rejected"
                .to_string(),
        ));
    }

    let (user_opt, host) = match remote_host.split_once('@') {
        Some((user, host)) => (Some(user), host),
        None => (None, remote_host),
    };

    if let Some(user) = user_opt
        && (user.is_empty()
            || user.starts_with('-')
            || !user
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')))
    {
        return Err(RunnerError::Invalid(format!(
            "invalid SSH username in remote_host '{remote_host}'"
        )));
    }

    if host.is_empty() || host.starts_with('-') || host.contains('@') {
        return Err(RunnerError::Invalid(format!(
            "invalid SSH host in remote_host '{remote_host}'"
        )));
    }

    if let Some(bracketed) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        if bracketed.parse::<Ipv6Addr>().is_ok() {
            return Ok(());
        }
        return Err(RunnerError::Invalid(format!(
            "invalid bracketed IPv6 SSH host '{host}'"
        )));
    }
    if host.parse::<Ipv6Addr>().is_ok() {
        return Ok(());
    }

    if host == "."
        || host == ".."
        || host.contains("..")
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(RunnerError::Invalid(format!(
            "SSH remote_host '{remote_host}' contains disallowed characters"
        )));
    }
    Ok(())
}

fn validate_ssh_remote_cmd(remote_cmd: &str) -> Result<(), RunnerError> {
    if remote_cmd.trim().is_empty() {
        return Err(RunnerError::Invalid(
            "SSH remote_cmd must not be empty".to_string(),
        ));
    }
    if remote_cmd
        .chars()
        .any(|c| matches!(c, '\0' | '\r' | '\n') || (c.is_control() && c != '\t'))
    {
        return Err(RunnerError::Invalid(
            "SSH remote_cmd must not contain NUL, CR, LF, or control characters".to_string(),
        ));
    }
    Ok(())
}

pub fn validate_oci_image_ref(image: &str) -> Result<(), RunnerError> {
    if image.is_empty()
        || image.starts_with('-')
        || image.chars().any(|c| c.is_whitespace() || c.is_control())
        || !image.is_ascii()
    {
        return Err(RunnerError::PolicyDenied(
            "invalid tier 2 OCI image reference".to_string(),
        ));
    }

    let Some((name_ref, digest)) = image.split_once('@') else {
        return Err(RunnerError::PolicyDenied(
            "tier 2 image must be pinned with @sha256: digest".to_string(),
        ));
    };

    let Some(hex) = digest.strip_prefix("sha256:") else {
        return Err(RunnerError::PolicyDenied(
            "tier 2 image digest must use @sha256:<64 lowercase hex>".to_string(),
        ));
    };
    if hex.len() != 64 || !hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(RunnerError::PolicyDenied(
            "tier 2 image digest must be exactly 64 lowercase hex characters".to_string(),
        ));
    }

    if name_ref.is_empty()
        || name_ref.starts_with(['-', '.', '/', ':'])
        || name_ref.contains('@')
        || name_ref.contains("..")
        || name_ref.contains("//")
    {
        return Err(RunnerError::PolicyDenied(format!(
            "invalid OCI image name prefix '{name_ref}'"
        )));
    }

    let last_slash = name_ref.rfind('/');
    let tag_colon = match last_slash {
        Some(idx) => name_ref[idx + 1..].find(':').map(|pos| idx + 1 + pos),
        None => name_ref.find(':'),
    };
    let repo_part = if let Some(colon_idx) = tag_colon {
        let tag = &name_ref[colon_idx + 1..];
        if tag.is_empty()
            || tag.len() > 128
            || tag.starts_with(['.', '-'])
            || !tag
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
        {
            return Err(RunnerError::PolicyDenied(format!(
                "invalid OCI image tag '{tag}'"
            )));
        }
        &name_ref[..colon_idx]
    } else {
        name_ref
    };

    let segments: Vec<&str> = repo_part.split('/').collect();
    if segments.is_empty() || segments.iter().any(|s| s.is_empty()) {
        return Err(RunnerError::PolicyDenied(format!(
            "invalid OCI repository path '{repo_part}'"
        )));
    }

    let path_segments = if segments.len() > 1
        && (segments[0].contains('.') || segments[0].contains(':') || segments[0] == "localhost")
    {
        validate_oci_registry(segments[0])?;
        &segments[1..]
    } else {
        &segments[..]
    };

    if path_segments.is_empty() {
        return Err(RunnerError::PolicyDenied(format!(
            "OCI image reference '{name_ref}' missing repository name"
        )));
    }
    for seg in path_segments {
        let bytes = seg.as_bytes();
        let valid_edges = bytes
            .first()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
            && bytes
                .last()
                .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
        let valid_body = bytes.iter().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        });
        if !valid_edges || !valid_body || seg.contains("..") {
            return Err(RunnerError::PolicyDenied(format!(
                "invalid OCI repository segment '{seg}'"
            )));
        }
    }
    Ok(())
}

fn validate_oci_registry(registry: &str) -> Result<(), RunnerError> {
    let (host, port_opt) = match registry.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (registry, None),
    };
    let bytes = host.as_bytes();
    let valid_edges = bytes.first().is_some_and(u8::is_ascii_alphanumeric)
        && bytes.last().is_some_and(u8::is_ascii_alphanumeric);
    let valid_chars = bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'));
    if !valid_edges || !valid_chars || host.contains("..") {
        return Err(RunnerError::PolicyDenied(format!(
            "invalid OCI registry host '{registry}'"
        )));
    }
    if let Some(port) = port_opt {
        let parsed: u16 = port.parse().map_err(|_| {
            RunnerError::PolicyDenied(format!("invalid OCI registry port '{registry}'"))
        })?;
        if parsed == 0 {
            return Err(RunnerError::PolicyDenied(format!(
                "invalid OCI registry port '{registry}'"
            )));
        }
    }
    Ok(())
}

fn has_disallowed_mount_chars(path_str: &str) -> bool {
    if path_str
        .bytes()
        .any(|b| matches!(b, b'\0' | b'\r' | b'\n' | b','))
    {
        return true;
    }
    #[cfg(windows)]
    {
        let bytes = path_str.as_bytes();
        let rest = if bytes.len() >= 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && matches!(bytes[2], b'\\' | b'/')
        {
            &path_str[2..]
        } else {
            path_str
        };
        rest.contains(':')
    }
    #[cfg(not(windows))]
    {
        path_str.contains(':')
    }
}

fn normalize_container_mount_path(workspace_dir: &Path) -> Result<String, RunnerError> {
    if workspace_dir.as_os_str().is_empty() {
        return Err(RunnerError::Invalid(
            "workspace mount path must not be empty".to_string(),
        ));
    }
    let raw_str = workspace_dir.to_str().ok_or_else(|| {
        RunnerError::Invalid("workspace mount path must be valid UTF-8".to_string())
    })?;
    if has_disallowed_mount_chars(raw_str) {
        return Err(RunnerError::Invalid(
            "workspace mount path contains forbidden delimiter or control byte (':', ',', NUL, CR, LF)"
                .to_string(),
        ));
    }

    let resolved = if workspace_dir.exists() {
        let canon = fs::canonicalize(workspace_dir).map_err(|e| {
            RunnerError::Invalid(format!("failed to canonicalize workspace mount path: {e}"))
        })?;
        let canon_str = canon.to_str().ok_or_else(|| {
            RunnerError::Invalid("canonical workspace mount path must be valid UTF-8".to_string())
        })?;
        #[cfg(windows)]
        let normalized = {
            let bytes = canon_str.as_bytes();
            if canon_str.starts_with(r"\\?\")
                && bytes.len() >= 7
                && bytes[4].is_ascii_alphabetic()
                && bytes[5] == b':'
                && bytes[6] == b'\\'
            {
                canon_str[4..].to_string()
            } else {
                canon_str.to_string()
            }
        };
        #[cfg(not(windows))]
        let normalized = canon_str.to_string();
        normalized
    } else {
        if workspace_dir
            .components()
            .any(|c| matches!(c, Component::ParentDir))
        {
            return Err(RunnerError::Invalid(
                "non-existent workspace mount path must not contain '..' traversal".to_string(),
            ));
        }
        raw_str.to_string()
    };

    if resolved.is_empty() || resolved.starts_with('-') || has_disallowed_mount_chars(&resolved) {
        return Err(RunnerError::Invalid(
            "normalized workspace mount path is invalid or contains forbidden delimiters"
                .to_string(),
        ));
    }
    Ok(resolved)
}

// ---- Tier 3 host runs, run directories, outputs ---------------------------------------------

/// Longest output file collected after a run (32 MiB).
pub const MAX_OUTPUT_FILE_BYTES: u64 = 32 * 1024 * 1024;
/// Most files one output glob collects.
pub const MAX_OUTPUT_MATCHES: usize = 64;
const MAX_GLOB_DIR_ENTRIES: usize = 4096;

/// Canonical `dir`, refused unless it lies inside `workspace` and no component between the two
/// is a symlink.
pub fn confine_dir(workspace: &Path, dir: &Path) -> Result<PathBuf, RunnerError> {
    let escape = || {
        RunnerError::PolicyDenied(format!(
            "'{}' is not a directory inside the workspace",
            dir.display()
        ))
    };
    let ws = fs::canonicalize(workspace)
        .map_err(|e| RunnerError::Invalid(format!("workspace is not readable: {e}")))?;
    let rel = dir
        .strip_prefix(workspace)
        .or_else(|_| dir.strip_prefix(&ws))
        .map_err(|_| escape())?;
    let mut cur = ws.clone();
    for comp in rel.components() {
        let Component::Normal(part) = comp else {
            return Err(escape());
        };
        cur.push(part);
        let meta = fs::symlink_metadata(&cur).map_err(|_| escape())?;
        if meta.file_type().is_symlink() {
            return Err(escape());
        }
    }
    let canon = fs::canonicalize(&cur).map_err(|_| escape())?;
    if !canon.starts_with(&ws) || !canon.is_dir() {
        return Err(escape());
    }
    Ok(canon)
}

/// The directories one run uses. Every one of them is inside the workspace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunDirs {
    pub workspace: PathBuf,
    /// `<workspace>/plugins/<id>`.
    pub plugin_dir: PathBuf,
    /// `<workspace>/plugins/<id>/src`, for a plugin with a `source`.
    pub source_dir: Option<PathBuf>,
    /// `<workspace>/skills/<id>`, for a plugin with `runtime.skill`.
    pub skill_dir: Option<PathBuf>,
    /// `<workspace>/runs/<id>/<run>`.
    pub run_dir: PathBuf,
}

/// A run directory name: lowercase letters, digits and `-`.
fn is_valid_run_name(name: &str) -> bool {
    (1..=96).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !name.starts_with('-')
}

impl RunDirs {
    /// Creates `runs/<id>/<run_name>` through [`WorkspaceRoot`] and resolves the plugin's
    /// installed directories. Fails when the plugin is not installed in this workspace.
    pub fn prepare(
        workspace: &Path,
        manifest: &PluginManifest,
        run_name: &str,
    ) -> Result<Self, RunnerError> {
        if !is_valid_run_name(run_name) {
            return Err(RunnerError::Invalid(format!(
                "invalid run directory name '{run_name}'"
            )));
        }
        let root = WorkspaceRoot::open(workspace)
            .map_err(|e| RunnerError::Invalid(format!("workspace is not readable: {e}")))?;
        let run_rel = format!("runs/{}/{run_name}", manifest.id);
        root.write_bytes(format!("{run_rel}/.penta-run"), b"")
            .map_err(|e| RunnerError::PolicyDenied(e.to_string()))?;
        let run_dir = confine_dir(workspace, &workspace.join(&run_rel))?;
        let plugin_dir = confine_dir(workspace, &workspace.join("plugins").join(&manifest.id))
            .map_err(|_| {
                RunnerError::Invalid(format!(
                    "{} is not installed in this workspace (plugins/{} is missing)",
                    manifest.name, manifest.id
                ))
            })?;
        let source_dir = match &manifest.source {
            Some(_) => Some(
                confine_dir(workspace, &plugin_dir.join("src")).map_err(|_| {
                    RunnerError::Invalid(format!(
                        "{}'s source is not checked out (plugins/{}/src is missing)",
                        manifest.name, manifest.id
                    ))
                })?,
            ),
            None => None,
        };
        let skill_dir = match &manifest.runtime.skill {
            Some(_) => Some(
                confine_dir(workspace, &workspace.join("skills").join(&manifest.id)).map_err(
                    |_| {
                        RunnerError::Invalid(format!(
                            "{}'s skill is not installed (skills/{} is missing)",
                            manifest.name, manifest.id
                        ))
                    },
                )?,
            ),
            None => None,
        };
        Ok(Self {
            workspace: fs::canonicalize(workspace)
                .map_err(|e| RunnerError::Invalid(e.to_string()))?,
            plugin_dir,
            source_dir,
            skill_dir,
            run_dir,
        })
    }

    fn builtins(&self) -> BTreeMap<&'static str, String> {
        let mut out = BTreeMap::new();
        out.insert("run_dir", self.run_dir.display().to_string());
        out.insert("plugin_dir", self.plugin_dir.display().to_string());
        if let Some(src) = &self.source_dir {
            out.insert("source_dir", src.display().to_string());
        }
        if let Some(skill) = &self.skill_dir {
            out.insert("skill_dir", skill.display().to_string());
        }
        out
    }
}

/// Exactly what a tier 3 action will start, for the approval dialog and the runner.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostPlan {
    pub plugin_id: String,
    pub action: String,
    /// A bare program name (looked up on `PATH`) or an absolute path inside the workspace.
    pub program: String,
    pub args: Vec<String>,
    pub cwd: PathBuf,
    /// `proxy_required`, `none` or `direct`.
    pub network: String,
    /// The sandbox the process will really get on this machine.
    pub sandbox: SandboxBackend,
    /// Whether an OS sandbox confines writes to `cwd` and enforces the network setting. False
    /// when the tool needs Docker or when this machine has no OS sandbox.
    pub os_sandbox: bool,
    /// Names of the environment variables the process gets; never their values.
    pub env_names: Vec<String>,
    /// When `program` is a symlink inside the workspace (a virtualenv's `bin/python`), the
    /// program it really runs; that one is policy-checked too and shown in the dialog.
    pub program_target: Option<PathBuf>,
    /// Folders the sandboxed process may not read, and those inside them it may
    /// ([`sandbox_read_rules`]).
    pub read_denied: Vec<PathBuf>,
    pub read_allowed: Vec<PathBuf>,
    /// Loopback ports the process may bind and connect to besides the proxy (the manifest's
    /// `runtime.host.local_ports`).
    pub local_ports: Vec<u16>,
}

/// What an OS-sandboxed tool may not read besides the credential stores: `~/.penta` (Penta's
/// own settings, the recent-workspace list, the docker client folder) always, and this
/// workspace's data unless the manifest says `filesystem: workspace_ro` or `workspace_rw`.
/// The plugin's own folder and skill folder stay readable, as does the working folder.
#[must_use]
pub fn sandbox_read_rules(
    manifest: &PluginManifest,
    dirs: &RunDirs,
) -> (Vec<PathBuf>, Vec<PathBuf>) {
    let mut deny = Vec::new();
    let mut allow = vec![dirs.plugin_dir.clone()];
    allow.extend(dirs.skill_dir.clone());
    if let Some(home) = std::env::var_os("HOME").filter(|h| !h.is_empty()) {
        deny.push(PathBuf::from(home).join(".penta"));
    }
    if workspace_readable(manifest) {
        allow.push(dirs.workspace.clone());
    } else {
        deny.push(dirs.workspace.clone());
    }
    (deny, allow)
}

/// Whether the manifest lets a sandboxed tool read the workspace data.
#[must_use]
pub fn workspace_readable(manifest: &PluginManifest) -> bool {
    matches!(
        manifest.runtime.filesystem.as_str(),
        "workspace_ro" | "workspace_rw"
    )
}

impl HostPlan {
    /// The command as one line, quoted the way a POSIX shell would read it (for display only:
    /// the process is started from `program` and `args`, never through a shell).
    #[must_use]
    pub fn command_line(&self) -> String {
        quote_command(&self.program, &self.args)
    }
}

/// `program` and `args` as one line for display, each argument quoted the way a POSIX shell
/// reads it, so argument boundaries are visible. Control, bidi and zero-width characters are
/// shown as `\u{…}` so they cannot reorder or hide text.
#[must_use]
pub fn quote_command(program: &str, args: &[String]) -> String {
    std::iter::once(program)
        .chain(args.iter().map(String::as_str))
        .map(display_quote)
        .collect::<Vec<_>>()
        .join(" ")
}

fn display_quote(arg: &str) -> String {
    // A word that zsh expands is quoted too: a leading `=` (`=ls` is the path of `ls`), `~`,
    // and the glob and history characters are not in the plain set, so the line means the
    // same in zsh and bash.
    let plain = !arg.is_empty()
        && !arg.starts_with('=')
        && arg.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'-' | b'_' | b'.' | b'/' | b':' | b'=' | b'@' | b'+' | b','
                )
        });
    if plain {
        return arg.to_string();
    }
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('\'');
    for c in arg.chars() {
        match c {
            '\'' => out.push_str(r"'\''"),
            c if c.is_control() || policy::is_invisible_format_char(c) => {
                out.push_str(&format!("\\u{{{:04x}}}", u32::from(c)));
            }
            c => out.push(c),
        }
    }
    out.push('\'');
    out
}

/// Build the [`HostPlan`] of a tier 3 action: the command and its rendered, type-checked and
/// scope-checked arguments, the working directory and the sandbox and network settings.
pub fn plan_host_action(
    manifest: &PluginManifest,
    action_name: &str,
    values: &BTreeMap<String, ParamValue>,
    dirs: &RunDirs,
    policy: &ScopePolicy,
    effects: &EffectRules,
    approved: bool,
) -> Result<HostPlan, RunnerError> {
    if manifest.runtime.tier != 3 {
        return Err(RunnerError::Invalid(format!(
            "{} is a tier {} plugin, not a host process",
            manifest.id, manifest.runtime.tier
        )));
    }
    let action = manifest
        .actions
        .iter()
        .find(|a| a.name == action_name)
        .ok_or_else(|| RunnerError::Invalid(format!("unknown action '{action_name}'")))?;
    let command = manifest.host_command(action).ok_or_else(|| {
        RunnerError::Invalid(format!("action '{action_name}' has no host command"))
    })?;
    let builtins = dirs.builtins();
    let mut rendered_cmd = Vec::with_capacity(command.len());
    for part in command {
        let arg = render_template_single_pass(part, |k| builtins.get(k).cloned())
            .map_err(|e| RunnerError::Invalid(format!("host command cannot be rendered: {e}")))?;
        rendered_cmd.push(arg);
    }
    let mut parts = rendered_cmd.into_iter();
    let program = parts
        .next()
        .ok_or_else(|| RunnerError::Invalid("host command is empty".to_string()))?;
    let program_target = if program.contains('/') {
        check_workspace_program(&program, &dirs.workspace)?
    } else {
        None
    };
    let mut args: Vec<String> = parts.collect();
    args.extend(render_action_args(
        manifest,
        action_name,
        values,
        &builtins,
        policy,
        approved,
    )?);
    gate_argv(&program, &args, policy, approved)?;
    if let Some(target) = &program_target {
        gate_argv(&target.display().to_string(), &args, policy, approved)?;
    }
    let host = manifest.runtime.host.as_ref();
    let cwd_kind = host.map(|h| h.cwd).unwrap_or_default();
    let cwd = match cwd_kind {
        crate::manifest::HostCwd::Run => dirs.run_dir.clone(),
        crate::manifest::HostCwd::Source => dirs
            .source_dir
            .clone()
            .ok_or_else(|| RunnerError::Invalid("the plugin's source is missing".to_string()))?,
    };
    let cwd = confine_dir(&dirs.workspace, &cwd)?;
    let needs_docker = manifest
        .requirements()
        .map_err(RunnerError::Invalid)?
        .iter()
        .any(|r| r.tool == crate::manifest::RequiredTool::Docker);
    let sandbox = detect_sandbox_backend(!needs_docker);
    let confined = match manifest.runtime.network.as_str() {
        "none" => sandbox != SandboxBackend::RestrictedSubprocess,
        "proxy_required" => proxy_only_enforced(sandbox),
        _ => false,
    } && cwd_kind == crate::manifest::HostCwd::Run;
    gate_effect(action, &program, &args, effects, confined, policy, approved)?;
    let mut plan = finish_host_plan(
        manifest,
        action_name,
        program,
        args,
        cwd,
        sandbox,
        needs_docker,
    )?;
    plan.program_target = program_target;
    (plan.read_denied, plan.read_allowed) = sandbox_read_rules(manifest, dirs);
    Ok(plan)
}

/// The sandbox-dependent half of [`plan_host_action`]: `network: none` is refused when no OS
/// sandbox can enforce it, instead of being promised.
fn finish_host_plan(
    manifest: &PluginManifest,
    action_name: &str,
    program: String,
    args: Vec<String>,
    cwd: PathBuf,
    sandbox: SandboxBackend,
    needs_docker: bool,
) -> Result<HostPlan, RunnerError> {
    let os_sandbox = sandbox != SandboxBackend::RestrictedSubprocess;
    if manifest.runtime.network == "none" && !os_sandbox {
        return Err(RunnerError::PolicyDenied(if needs_docker {
            "network 'none' cannot be enforced for a tool that needs Docker (no OS sandbox)"
                .to_string()
        } else {
            "network 'none' cannot be enforced: this machine has no OS sandbox (sandbox-exec or bwrap)"
                .to_string()
        }));
    }
    // A tool that must use the proxy runs only where the sandbox holds it to the proxy: setting
    // `HTTP(S)_PROXY` alone leaves it free to connect anywhere.
    if manifest.runtime.network == "proxy_required" && !proxy_only_enforced(sandbox) {
        return Err(RunnerError::PolicyDenied(format!(
            "this plugin must send its traffic through the Penta proxy, and it cannot be held to it: {}",
            policy::proxy_only_unavailable_reason()
        )));
    }
    Ok(HostPlan {
        plugin_id: manifest.id.clone(),
        action: action_name.to_string(),
        program,
        args,
        cwd,
        network: manifest.runtime.network.clone(),
        sandbox,
        os_sandbox,
        env_names: manifest.env.keys().cloned().collect(),
        program_target: None,
        read_denied: Vec::new(),
        read_allowed: Vec::new(),
        local_ports: manifest
            .runtime
            .host
            .as_ref()
            .map(|h| h.local_ports.clone())
            .unwrap_or_default(),
    })
}

/// A program path inside the workspace: every folder on the way is a real folder inside the
/// workspace (no symlink), so the plugin cannot point outside it. The file itself may be a
/// symlink, as a virtualenv's `bin/python` is; the program it points to is returned so the
/// caller checks and shows that one as well.
fn check_workspace_program(
    program: &str,
    workspace: &Path,
) -> Result<Option<PathBuf>, RunnerError> {
    let path = Path::new(program);
    let outside =
        || RunnerError::PolicyDenied(format!("'{program}' is not a file inside the workspace"));
    if !path.is_absolute()
        || path
            .components()
            .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
    {
        return Err(outside());
    }
    let parent = path.parent().ok_or_else(outside)?;
    let missing = || {
        RunnerError::Invalid(format!(
            "'{program}' does not exist; run the plugin's setup action first"
        ))
    };
    let canon_parent = fs::canonicalize(parent).map_err(|_| missing())?;
    if canon_parent != parent || !canon_parent.starts_with(workspace) {
        return Err(outside());
    }
    let meta = fs::metadata(path).map_err(|_| missing())?;
    if !meta.is_file() {
        return Err(outside());
    }
    let is_link = fs::symlink_metadata(path)
        .map_err(|_| missing())?
        .file_type()
        .is_symlink();
    if !is_link {
        return Ok(None);
    }
    fs::canonicalize(path).map(Some).map_err(|_| missing())
}

/// For `proxy_required` under the macOS sandbox, which holds the tool to one loopback port: the
/// proxy must listen on a loopback address, the only one that rule can name. Anything else is
/// refused up front rather than leaving the tool silently without network. (On Linux the tool
/// reaches the proxy through its job socket, so the proxy's own address does not matter.)
pub fn check_proxy_enforceable(
    proxy_url: &str,
    sandbox: SandboxBackend,
) -> Result<(), RunnerError> {
    if sandbox == SandboxBackend::MacOsSeatbelt && policy::loopback_proxy_port(proxy_url).is_none()
    {
        return Err(RunnerError::PolicyDenied(format!(
            "the Penta proxy listens on {proxy_url}; a sandboxed tool can only be held to a proxy on 127.0.0.1 or localhost with a port"
        )));
    }
    Ok(())
}

/// The environment a plugin gets: its literal values and the vault secrets it declares. A
/// secret it does not declare is never passed; a required one that is missing stops the run.
pub fn resolve_plugin_env(
    manifest: &PluginManifest,
    action_name: &str,
    values: &BTreeMap<String, ParamValue>,
    secrets: &BTreeMap<String, String>,
) -> Result<BTreeMap<String, String>, RunnerError> {
    let action = manifest.actions.iter().find(|a| a.name == action_name);
    let mut env = BTreeMap::new();
    for (name, var) in &manifest.env {
        // A variable that names an endpoint is only handed to an action that scope-checks
        // that endpoint, and only when both say the same.
        if let Some(param) = &var.must_match_param {
            if !action.is_some_and(|a| a.params.contains_key(param)) {
                continue;
            }
            let wanted = match values.get(param) {
                Some(ParamValue::Text(t)) => Some(t.as_str()),
                Some(ParamValue::List(items)) => items.first().map(String::as_str),
                _ => None,
            };
            let have = secrets.get(name).map(String::as_str);
            if have.is_some() && have != wanted {
                return Err(RunnerError::PolicyDenied(format!(
                    "{name} must equal the scope-checked parameter '{param}' of this run"
                )));
            }
        }
        let value = match var.from {
            crate::manifest::EnvSource::Literal => var.value.clone(),
            crate::manifest::EnvSource::Vault => {
                secrets.get(name).filter(|v| !v.is_empty()).cloned()
            }
        };
        match value {
            Some(v) => {
                if v.chars().any(|c| matches!(c, '\0' | '\r' | '\n')) {
                    return Err(RunnerError::Invalid(format!(
                        "environment variable {name} contains a control character"
                    )));
                }
                env.insert(name.clone(), v);
            }
            None if var.required => return Err(RunnerError::MissingSecret(name.clone())),
            None => {}
        }
    }
    Ok(env)
}

/// Time and output limits of one run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RunLimits {
    pub timeout_secs: u64,
    pub max_output_bytes: usize,
}

/// Start a [`HostPlan`] through the policy sandbox runner: env cleared except `env` (and the
/// proxy for `proxy_required`), live output to `on_output`, cancel through `cancel`.
///
/// For `proxy_required`, `egress` is the job's route to the proxy (Linux), and before the tool
/// starts the sandbox is probed from inside: the run is refused unless a direct connection
/// fails and the proxy port works.
/// Refuses a run whose declared local port already has a listener on the host. Seatbelt names
/// the port, not its owner, so a tool allowed to connect to it could reach that other service.
async fn refuse_busy_local_ports(ports: &[u16]) -> Result<(), RunnerError> {
    let probe = |addr: std::net::SocketAddr| async move {
        matches!(
            tokio::time::timeout(
                std::time::Duration::from_millis(500),
                tokio::net::TcpStream::connect(addr)
            )
            .await,
            Ok(Ok(_))
        )
    };
    for port in ports {
        let v4 = std::net::SocketAddr::from(([127, 0, 0, 1], *port));
        let v6 = std::net::SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, *port));
        if probe(v4).await || probe(v6).await {
            return Err(RunnerError::PolicyDenied(format!(
                "local port {port} already has a listener on this host; the plugin declares it for its own server, and the sandbox cannot tell the two apart. Stop the other service or run the plugin later"
            )));
        }
    }
    Ok(())
}

pub async fn run_host_plan(
    plan: &HostPlan,
    env: BTreeMap<String, String>,
    proxy_url: Option<&str>,
    egress: Option<EgressConfinement>,
    limits: RunLimits,
    on_output: OutputCallback,
    cancel: watch::Receiver<bool>,
) -> Result<StreamedOutcome, RunnerError> {
    refuse_busy_local_ports(&plan.local_ports).await?;
    let proxy = match plan.network.as_str() {
        "proxy_required" => Some(
            validate_proxy_url(proxy_url.ok_or_else(|| {
                RunnerError::PolicyDenied(
                    "this plugin sends its traffic through the Penta proxy; start the proxy first"
                        .to_string(),
                )
            })?)?
            .to_string(),
        ),
        _ => None,
    };
    if let Some(proxy) = &proxy {
        check_proxy_enforceable(proxy, plan.sandbox)?;
    }
    let mut env = env;
    // The home folder is the working folder; keep wget and git from reading config files a
    // repository could plant there (curl's `.curlrc` cannot be switched off this way; the
    // dialog says so for tools that run in their source folder).
    env.insert("WGETRC".to_string(), "/dev/null".to_string());
    env.insert("GIT_CONFIG_GLOBAL".to_string(), "/dev/null".to_string());
    env.insert("GIT_CONFIG_NOSYSTEM".to_string(), "1".to_string());
    // Python would write `__pycache__` into the plugin's source folder, which changes its
    // fingerprint and asks for approval again on every run.
    env.insert("PYTHONDONTWRITEBYTECODE".to_string(), "1".to_string());
    let profile = SandboxProfile {
        working_dir: plan.cwd.clone(),
        allow_network: plan.network != "none",
        use_os_sandbox: plan.os_sandbox,
        proxy_url: proxy,
        timeout_secs: limits.timeout_secs,
        max_output_bytes: limits.max_output_bytes,
        env_allowlist: env,
        proxy_only: plan.network == "proxy_required",
        deny_read: plan.read_denied.clone(),
        allow_read: plan.read_allowed.clone(),
        egress,
        local_ports: plan.local_ports.clone(),
    };
    if profile.proxy_only {
        let report = verify_confinement(&profile).await.map_err(|e| {
            RunnerError::PolicyDenied(format!("the sandbox could not be checked: {e}"))
        })?;
        if !report.holds() {
            return Err(RunnerError::PolicyDenied(
                "the sandbox does not hold this tool to the Penta proxy (a direct connection was possible or the proxy was unreachable); it did not run".to_string(),
            ));
        }
    }
    run_sandboxed_command_streaming(&plan.program, &plan.args, &profile, on_output, cancel)
        .await
        .map_err(|e| match e {
            SandboxError::TimedOut(secs) => RunnerError::TimedOut(secs),
            other => RunnerError::Invalid(format!("the process could not run: {other}")),
        })
}

/// The docker client Penta runs for a container tool (`docker run`, `docker kill`).
///
/// The client itself runs without a sandbox, so nothing a container can write may steer it:
/// - Its `HOME` and `DOCKER_CONFIG` are a Penta-owned folder that no container mounts, so a
///   `config.json` with hooks or a CLI plugin written into a run folder is never read.
/// - Its environment is `PATH` plus the plugin's declared vault values (the manifest cannot
///   declare `DOCKER_*`, `BUILDKIT_*` or `COMPOSE_*` names), and `DOCKER_HOST`.
/// - `DOCKER_HOST` is the daemon the user's own docker setup points at, resolved once from the
///   user's config (which no container can write) before the run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DockerClient {
    /// The program to run, `docker` on `PATH`.
    pub program: String,
    /// The client's `HOME`; its config folder is `config` inside it.
    pub client_dir: PathBuf,
    /// The daemon address, when one was found.
    pub host: Option<String>,
}

impl DockerClient {
    /// The client for `docker` on `PATH`, with its folder at `~/.penta/docker-client`
    /// (created owner-only) and the daemon address taken from the user's docker setup.
    pub async fn prepare() -> Result<Self, RunnerError> {
        let home = std::env::var_os("HOME")
            .filter(|h| !h.is_empty())
            .ok_or_else(|| RunnerError::Invalid("HOME is not set".to_string()))?;
        let client_dir = PathBuf::from(home).join(".penta").join("docker-client");
        let io = |e: std::io::Error| {
            RunnerError::Invalid(format!("cannot prepare the docker client folder: {e}"))
        };
        fs::create_dir_all(client_dir.join("config")).map_err(io)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&client_dir, fs::Permissions::from_mode(0o700)).map_err(io)?;
        }
        write_plugin_dirs(&client_dir.join("config")).map_err(io)?;
        let program = "docker".to_string();
        let host = user_docker_host(&program, &client_dir).await;
        Ok(Self {
            program,
            client_dir,
            host,
        })
    }

    /// The client's whole environment besides `PATH`, `LANG` and `LC_ALL`: its own `HOME`,
    /// `DOCKER_CONFIG` and `TMPDIR`, `DOCKER_HOST` when known, and the vault values.
    #[must_use]
    pub fn env(&self, vault: &BTreeMap<String, String>) -> BTreeMap<String, String> {
        let mut env = vault.clone();
        let dir = self.client_dir.display().to_string();
        env.insert("HOME".to_string(), dir.clone());
        env.insert("TMPDIR".to_string(), dir);
        env.insert(
            "DOCKER_CONFIG".to_string(),
            self.client_dir.join("config").display().to_string(),
        );
        if let Some(host) = &self.host {
            env.insert("DOCKER_HOST".to_string(), host.clone());
        }
        env
    }

    /// The sandbox profile a docker client command runs under: the client's own folder and
    /// environment, `vault` values passed on by name, direct network to the daemon.
    #[must_use]
    pub fn profile(&self, vault: &BTreeMap<String, String>, limits: RunLimits) -> SandboxProfile {
        SandboxProfile {
            working_dir: self.client_dir.clone(),
            allow_network: true,
            use_os_sandbox: false,
            proxy_url: None,
            timeout_secs: limits.timeout_secs,
            max_output_bytes: limits.max_output_bytes,
            env_allowlist: self.env(vault),
            proxy_only: false,
            deny_read: Vec::new(),
            allow_read: Vec::new(),
            egress: None,
            local_ports: Vec::new(),
        }
    }
}

/// The absolute folders the user's docker config names in `cliPluginsExtraDirs`, where their
/// install keeps `docker compose` and `docker buildx`.
fn extra_plugin_dirs(user_config: &str) -> Vec<String> {
    let Ok(doc) = serde_json::from_str::<serde_json::Value>(user_config) else {
        return Vec::new();
    };
    doc["cliPluginsExtraDirs"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|d| d.as_str())
        .filter(|d| Path::new(d).is_absolute() && Path::new(d).is_dir())
        .map(str::to_string)
        .collect()
}

/// Write the client's own `config.json`: the plugin folders of the user's docker install and
/// nothing else, so hooks, credential helpers and aliases from their config stay out while
/// `docker compose` is still found. Those folders are the user's, not a run's.
fn write_plugin_dirs(config_dir: &Path) -> std::io::Result<()> {
    let user_config = std::env::var_os("DOCKER_CONFIG")
        .filter(|d| !d.is_empty())
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".docker")))
        .map(|d| d.join("config.json"));
    let dirs = user_config
        .and_then(|p| fs::read_to_string(p).ok())
        .map(|t| extra_plugin_dirs(&t))
        .unwrap_or_default();
    let body = serde_json::json!({ "cliPluginsExtraDirs": dirs }).to_string();
    fs::write(config_dir.join("config.json"), body)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(
            config_dir.join("config.json"),
            fs::Permissions::from_mode(0o600),
        )?;
    }
    Ok(())
}

/// The daemon address the user's own docker setup uses: Penta's own `DOCKER_HOST` when set,
/// else the current context's endpoint read with the user's real `HOME` and config.
async fn user_docker_host(program: &str, client_dir: &Path) -> Option<String> {
    if let Some(host) = std::env::var("DOCKER_HOST").ok().filter(|h| !h.is_empty()) {
        return Some(host);
    }
    let mut env = BTreeMap::new();
    env.insert("HOME".to_string(), std::env::var("HOME").ok()?);
    for key in ["DOCKER_CONFIG", "DOCKER_CONTEXT"] {
        if let Ok(value) = std::env::var(key) {
            env.insert(key.to_string(), value);
        }
    }
    let profile = SandboxProfile {
        working_dir: client_dir.to_path_buf(),
        allow_network: true,
        use_os_sandbox: false,
        proxy_url: None,
        timeout_secs: 10,
        max_output_bytes: 4096,
        env_allowlist: env,
        proxy_only: false,
        deny_read: Vec::new(),
        allow_read: Vec::new(),
        egress: None,
        local_ports: Vec::new(),
    };
    let args = [
        "context".to_string(),
        "inspect".to_string(),
        "--format".to_string(),
        "{{.Endpoints.docker.Host}}".to_string(),
    ];
    let out = run_sandboxed_command(program, &args, &profile).await.ok()?;
    let host = out.stdout.lines().next()?.trim().to_string();
    let known = ["unix://", "tcp://", "ssh://", "npipe://"];
    (out.exit_code == 0 && known.iter().any(|p| host.starts_with(p))).then_some(host)
}

/// Run a tier-2 container job built by [`build_tier2_run_argv`] through `client`, streaming
/// its output. `vault` holds the declared vault values; the client passes them on by name.
/// On cancel or timeout the container itself is stopped with `docker kill <name>` (the same
/// client), since stopping the `docker run` client alone leaves it running.
#[allow(clippy::too_many_arguments)]
pub async fn run_tier2_job(
    argv: &[String],
    container_name: &str,
    client: &DockerClient,
    vault: &BTreeMap<String, String>,
    run_dir: &Path,
    limits: RunLimits,
    on_output: OutputCallback,
    cancel: watch::Receiver<bool>,
) -> Result<StreamedOutcome, RunnerError> {
    if !is_valid_container_name(container_name) {
        return Err(RunnerError::Invalid(format!(
            "invalid container name '{container_name}'"
        )));
    }
    if client.client_dir.starts_with(run_dir) {
        return Err(RunnerError::Invalid(
            "the docker client folder must not be inside the run folder".to_string(),
        ));
    }
    let profile = client.profile(vault, limits);
    let res =
        run_sandboxed_command_streaming(&client.program, argv, &profile, on_output, cancel).await;
    if matches!(
        res,
        Ok(StreamedOutcome::Cancelled { .. }) | Err(SandboxError::TimedOut(_))
    ) {
        kill_container(client, container_name).await;
    }
    res.map_err(|e| match e {
        SandboxError::TimedOut(secs) => RunnerError::TimedOut(secs),
        other => RunnerError::Invalid(format!("docker could not run: {other}")),
    })
}

/// The `docker kill` argv that stops a run's container.
#[must_use]
pub fn docker_kill_argv(container_name: &str) -> Vec<String> {
    vec!["kill".to_string(), container_name.to_string()]
}

/// Remove containers a Penta that is no longer running left behind; the names removed. Only a
/// container whose [`CONTAINER_OWNER_LABEL`] names this machine and a process that is gone
/// (no process with that id, or one that started at another time) is removed: containers of
/// another machine on a shared daemon, of a Penta still running, or with a label in another
/// form are left alone. Nothing happens when docker is not there.
pub async fn remove_leftover_containers(client: &DockerClient) -> Vec<String> {
    let limits = RunLimits {
        timeout_secs: 20,
        max_output_bytes: 256 * 1024,
    };
    let profile = client.profile(&BTreeMap::new(), limits);
    let args = [
        "ps".to_string(),
        "-a".to_string(),
        "--filter".to_string(),
        format!("label={CONTAINER_OWNER_LABEL}"),
        "--format".to_string(),
        format!("{{{{.Names}}}}\t{{{{.Label \"{CONTAINER_OWNER_LABEL}\"}}}}"),
    ];
    let Ok(out) = run_sandboxed_command(&client.program, &args, &profile).await else {
        return Vec::new();
    };
    if out.exit_code != 0 {
        return Vec::new();
    }
    let mut removed = Vec::new();
    for line in out.stdout.lines() {
        let Some((name, owner)) = line.split_once('\t') else {
            continue;
        };
        let mut parts = owner.trim().splitn(3, '/');
        let (Some(machine), Some(pid), Some(start)) = (parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        let Ok(pid) = pid.parse::<u32>() else {
            continue;
        };
        let ours = container_owner().split('/').next() == Some(machine);
        // A label without a readable start time (`ps` failed for its Penta) is never taken as
        // dead.
        let running = !is_start_time(start) || process_start_time(pid).as_deref() == Some(start);
        if !ours || running || !is_valid_container_name(name.trim()) {
            continue;
        }
        let rm = ["rm".to_string(), "-f".to_string(), name.trim().to_string()];
        if run_sandboxed_command(&client.program, &rm, &profile)
            .await
            .is_ok_and(|o| o.exit_code == 0)
        {
            removed.push(name.trim().to_string());
        }
    }
    removed
}

async fn kill_container(client: &DockerClient, container_name: &str) {
    let limits = RunLimits {
        timeout_secs: 30,
        max_output_bytes: 16 * 1024,
    };
    let profile = client.profile(&BTreeMap::new(), limits);
    let _ =
        run_sandboxed_command(&client.program, &docker_kill_argv(container_name), &profile).await;
}

/// What a requirement probe found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequirementCheck {
    pub requirement: Requirement,
    /// The version the tool reported, when it ran.
    pub found: Option<String>,
    /// Why the requirement is not met; `None` when it is.
    pub problem: Option<String>,
}

/// The first `major.minor` in a tool's `--version` output.
#[must_use]
pub fn parse_tool_version(out: &str) -> Option<(u32, u32)> {
    let start = out.find(|c: char| c.is_ascii_digit())?;
    let token: String = out[start..]
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '.')
        .collect();
    let mut parts = token.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next().and_then(|m| m.parse().ok()).unwrap_or(0);
    Some((major, minor))
}

/// Run each requirement's version probe (`node --version`, `docker info`, …) without a shell.
pub async fn probe_requirements(reqs: &[Requirement], cwd: &Path) -> Vec<RequirementCheck> {
    let mut out = Vec::with_capacity(reqs.len());
    for req in reqs {
        let (program, args): (&str, &[&str]) = match req.tool {
            RequiredTool::Docker => ("docker", &["info", "--format", "{{.ServerVersion}}"]),
            RequiredTool::Git => ("git", &["--version"]),
            RequiredTool::Node => ("node", &["--version"]),
            RequiredTool::Python => ("python3", &["--version"]),
        };
        let profile = SandboxProfile {
            working_dir: cwd.to_path_buf(),
            allow_network: false,
            use_os_sandbox: false,
            proxy_url: None,
            timeout_secs: 20,
            max_output_bytes: 16 * 1024,
            env_allowlist: BTreeMap::new(),
            proxy_only: false,
            deny_read: Vec::new(),
            allow_read: Vec::new(),
            egress: None,
            local_ports: Vec::new(),
        };
        let args: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
        let check = match run_sandboxed_command(program, &args, &profile).await {
            Err(_) => RequirementCheck {
                requirement: req.clone(),
                found: None,
                problem: Some(format!("{} was not found on PATH", req.tool.name())),
            },
            Ok(o) if o.exit_code != 0 => RequirementCheck {
                requirement: req.clone(),
                found: None,
                problem: Some(if req.tool == RequiredTool::Docker {
                    "Docker is installed but its engine is not running".to_string()
                } else {
                    format!("{} did not report a version", req.tool.name())
                }),
            },
            Ok(o) => {
                let text = format!("{}{}", o.stdout, o.stderr);
                let version = parse_tool_version(&text);
                let found = version.map(|(a, b)| format!("{a}.{b}"));
                let problem = match (req.min, version) {
                    (Some((ma, mi)), Some(v)) if v < (ma, mi) => Some(format!(
                        "{} {} is too old; {} is needed",
                        req.tool.name(),
                        found.clone().unwrap_or_default(),
                        req.label()
                    )),
                    (Some(_), None) => {
                        Some(format!("{} did not report a version", req.tool.name()))
                    }
                    _ => None,
                };
                RequirementCheck {
                    requirement: req.clone(),
                    found,
                    problem,
                }
            }
        };
        out.push(check);
    }
    out
}

/// One output file of a finished run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CollectedOutput {
    /// Relative to the run directory.
    pub rel_path: String,
    pub format: OutputFormat,
    pub ingest_as: String,
    pub bytes: u64,
}

/// The files an action's `outputs` matched, and the ones left out (too large).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CollectedOutputs {
    pub files: Vec<CollectedOutput>,
    pub skipped: Vec<String>,
}

/// `*` (any run of characters) and `?` (one character) against one path segment.
#[must_use]
pub fn glob_match_segment(pattern: &str, name: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let n: Vec<char> = name.chars().collect();
    let (mut pi, mut ni) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while ni < n.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == n[ni]) {
            pi += 1;
            ni += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some((pi, ni));
            pi += 1;
        } else if let Some((sp, sn)) = star {
            pi = sp + 1;
            ni = sn + 1;
            star = Some((sp, sn + 1));
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// Files under `base` matching a relative glob, without following symlinks.
fn match_glob(base: &Path, glob: &str) -> Vec<(PathBuf, String)> {
    let segments: Vec<&str> = glob.split('/').collect();
    let mut frontier = vec![(base.to_path_buf(), String::new())];
    for (i, seg) in segments.iter().enumerate() {
        let last = i + 1 == segments.len();
        let mut next = Vec::new();
        for (dir, rel) in &frontier {
            let mut names = Vec::new();
            if seg.contains(['*', '?']) {
                let Ok(entries) = fs::read_dir(dir) else {
                    continue;
                };
                for entry in entries.flatten().take(MAX_GLOB_DIR_ENTRIES) {
                    if let Ok(name) = entry.file_name().into_string()
                        && glob_match_segment(seg, &name)
                    {
                        names.push(name);
                    }
                }
                names.sort();
            } else {
                names.push((*seg).to_string());
            }
            for name in names {
                let path = dir.join(&name);
                let Ok(meta) = fs::symlink_metadata(&path) else {
                    continue;
                };
                let ft = meta.file_type();
                if ft.is_symlink() || (last && !ft.is_file()) || (!last && !ft.is_dir()) {
                    continue;
                }
                let rel = if rel.is_empty() {
                    name
                } else {
                    format!("{rel}/{name}")
                };
                next.push((path, rel));
                if next.len() >= MAX_OUTPUT_MATCHES * 4 {
                    break;
                }
            }
        }
        frontier = next;
    }
    frontier.truncate(MAX_OUTPUT_MATCHES);
    frontier
}

/// Collect the files an action wrote. `search_dir` is the directory its globs are relative to
/// (the process's working directory). Files older than `since` belong to an earlier run and
/// are left out. Files found outside the run directory are copied into `<run_dir>/outputs/`
/// through [`WorkspaceRoot`], so every collected path is inside the run directory.
pub fn collect_outputs(
    manifest: &PluginManifest,
    action_name: &str,
    search_dir: &Path,
    dirs: &RunDirs,
    since: std::time::SystemTime,
) -> Result<CollectedOutputs, RunnerError> {
    let action = manifest
        .actions
        .iter()
        .find(|a| a.name == action_name)
        .ok_or_else(|| RunnerError::Invalid(format!("unknown action '{action_name}'")))?;
    let base = confine_dir(&dirs.workspace, search_dir)?;
    let in_run_dir = base == dirs.run_dir;
    let root = WorkspaceRoot::open(&dirs.workspace)
        .map_err(|e| RunnerError::Invalid(format!("workspace is not readable: {e}")))?;
    let run_rel = dirs
        .run_dir
        .strip_prefix(&dirs.workspace)
        .map_err(|_| RunnerError::PolicyDenied("run directory escapes the workspace".to_string()))?
        .to_path_buf();
    let cutoff = since
        .checked_sub(std::time::Duration::from_secs(2))
        .unwrap_or(since);
    let mut out = CollectedOutputs::default();
    let mut seen = std::collections::BTreeSet::new();
    for spec in &action.outputs {
        for (path, rel) in match_glob(&base, &spec.path_glob) {
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() || !meta.is_file() {
                out.skipped.push(format!("{rel} is not a regular file"));
                continue;
            }
            if meta.modified().is_ok_and(|m| m < cutoff) {
                continue;
            }
            if meta.len() > MAX_OUTPUT_FILE_BYTES {
                out.skipped.push(format!(
                    "{rel} is larger than {} MiB",
                    MAX_OUTPUT_FILE_BYTES / (1024 * 1024)
                ));
                continue;
            }
            let rel_path = if in_run_dir {
                rel
            } else {
                let dest = format!("outputs/{rel}");
                let bytes = read_output_file(&base, &rel)
                    .map_err(|e| RunnerError::Invalid(format!("cannot read {rel}: {e}")))?;
                root.write_bytes(run_rel.join(&dest), &bytes)
                    .map_err(|e| RunnerError::PolicyDenied(e.to_string()))?;
                dest
            };
            if seen.insert(rel_path.clone()) {
                out.files.push(CollectedOutput {
                    rel_path,
                    format: spec.format,
                    ingest_as: spec.ingest_as.clone(),
                    bytes: meta.len(),
                });
            }
        }
    }
    Ok(out)
}

/// Read the output file `rel` under `dir` once, safely against a process that is still
/// changing it ([`WorkspaceRoot::read_bytes_no_links`]): each folder on the way is opened one
/// component at a time and none may be a symlink, the file is opened without following a
/// symlink and without blocking (a FIFO is refused), it must be a regular file with a single
/// hard link, and at most [`MAX_OUTPUT_FILE_BYTES`] are read.
pub fn read_output_file(dir: &Path, rel: &str) -> Result<Vec<u8>, String> {
    let root = WorkspaceRoot::open(dir).map_err(|e| e.to_string())?;
    root.read_bytes_no_links(rel, MAX_OUTPUT_FILE_BYTES)
        .map_err(|e| match e {
            policy::FsConfinementError::TooLarge { .. } => {
                format!("larger than {} MiB", MAX_OUTPUT_FILE_BYTES / (1024 * 1024))
            }
            policy::FsConfinementError::EscapeBlocked { .. } => {
                "a symlink or a hard link on the way; links are never followed".to_string()
            }
            other => other.to_string(),
        })
}

/// The records of a JSON or JSON Lines output: the array at the root, or under `findings`,
/// `results`, `issues`, `vulnerabilities`, `assets` or `items`, or the root object itself.
fn output_records(text: &str, jsonl: bool) -> Result<Vec<serde_json::Value>, String> {
    use serde_json::Value;
    if jsonl {
        return text
            .lines()
            .filter(|l| !l.trim().is_empty())
            .take(MAX_INGEST_RECORDS)
            .map(|l| serde_json::from_str(l).map_err(|e| format!("invalid JSON line: {e}")))
            .collect();
    }
    let root: Value = serde_json::from_str(text).map_err(|e| format!("invalid JSON: {e}"))?;
    let list = match &root {
        Value::Array(items) => items.clone(),
        Value::Object(map) => [
            "findings",
            "results",
            "issues",
            "vulnerabilities",
            "assets",
            "items",
        ]
        .iter()
        .find_map(|k| map.get(*k).and_then(Value::as_array).cloned())
        .unwrap_or_else(|| vec![root.clone()]),
        _ => return Err("the JSON holds no records".to_string()),
    };
    Ok(list.into_iter().take(MAX_INGEST_RECORDS).collect())
}

/// Most records one output file contributes.
pub const MAX_INGEST_RECORDS: usize = 2000;

fn first_text<'a>(item: &'a serde_json::Value, keys: &[&str]) -> Option<&'a str> {
    keys.iter()
        .find_map(|k| item.get(*k).and_then(serde_json::Value::as_str))
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

/// Turn `finding_candidate` JSON (records with `title`, `severity`, `description`,
/// `location`/`file`/`url` and `line`, under any of the usual names) into SARIF 2.1.0, so the
/// SARIF ingest dedups and stores them like any scanner's findings.
pub fn finding_candidates_to_sarif(text: &str, jsonl: bool, tool: &str) -> Result<String, String> {
    use serde_json::{Value, json};
    let mut results = Vec::new();
    for item in output_records(text, jsonl)? {
        if !item.is_object() {
            continue;
        }
        let Some(title) = first_text(&item, &["title", "name", "rule", "rule_id", "check", "id"])
        else {
            continue;
        };
        let severity = first_text(&item, &["severity", "level", "risk"])
            .unwrap_or("info")
            .to_ascii_lowercase();
        let (level, score) = match severity.as_str() {
            "critical" => ("error", "9.5"),
            "high" | "error" => ("error", "8.0"),
            "medium" | "moderate" | "warning" => ("warning", "5.5"),
            "low" | "note" => ("note", "2.0"),
            _ => ("note", "0.0"),
        };
        let message = first_text(
            &item,
            &["description", "message", "summary", "detail", "details"],
        )
        .unwrap_or(title);
        let location = first_text(
            &item,
            &["location", "file", "path", "uri", "url", "endpoint"],
        );
        let line = ["line", "start_line", "startLine"]
            .iter()
            .find_map(|k| item.get(*k).and_then(Value::as_u64))
            .filter(|l| *l > 0);
        // The SARIF ingest titles a finding from its rule id, so the id carries the title.
        let rule_id: String = title
            .chars()
            .filter(|c| !c.is_control())
            .take(120)
            .collect();
        let mut result = json!({
            "ruleId": rule_id,
            "level": level,
            "message": { "text": format!("{title}: {message}") },
            "properties": { "security-severity": score },
        });
        if let Some(uri) = location {
            let mut physical = json!({ "artifactLocation": { "uri": uri } });
            if let Some(l) = line {
                physical["region"] = json!({ "startLine": l });
            }
            result["locations"] = json!([{ "physicalLocation": physical }]);
        }
        results.push(result);
    }
    if results.is_empty() {
        return Err("no finding records with a title".to_string());
    }
    Ok(json!({
        "version": "2.1.0",
        "runs": [{ "tool": { "driver": { "name": tool } }, "results": results }],
    })
    .to_string())
}

/// Turn `asset_<kind>` JSON records into asset graph nodes. The label is the first of `url`,
/// `name`, `username`, `host`, `email`, `value`, `label`, `id`; scalar fields go to metadata.
pub fn parse_asset_records(
    text: &str,
    jsonl: bool,
    kind: domain::AssetKind,
    plugin_id: &str,
) -> Result<Vec<domain::AssetNode>, String> {
    use serde_json::{Map, Value};
    let kind_name = serde_json::to_value(kind)
        .ok()
        .and_then(|v| v.as_str().map(ToString::to_string))
        .unwrap_or_else(|| "asset".to_string());
    let mut nodes = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for item in output_records(text, jsonl)? {
        let label = match &item {
            Value::String(s) => Some(s.trim()),
            Value::Object(_) => first_text(
                &item,
                &[
                    "url", "name", "username", "host", "email", "value", "label", "id",
                ],
            ),
            _ => None,
        };
        let Some(label) = label.filter(|l| !l.is_empty() && l.len() <= 2048) else {
            continue;
        };
        let label: String = label.chars().filter(|c| !c.is_control()).collect();
        let id = format!("{kind_name}:{plugin_id}:{}", label.to_ascii_lowercase());
        if !seen.insert(id.clone()) {
            continue;
        }
        let mut meta = Map::new();
        meta.insert(
            "source".to_string(),
            Value::String(format!("plugin:{plugin_id}")),
        );
        if let Value::Object(map) = &item {
            for (k, v) in map.iter().take(16) {
                let kept = match v {
                    Value::String(s) => {
                        Value::String(s.chars().filter(|c| !c.is_control()).take(240).collect())
                    }
                    Value::Number(_) | Value::Bool(_) => v.clone(),
                    _ => continue,
                };
                meta.insert(k.chars().take(64).collect(), kept);
            }
        }
        nodes.push(domain::AssetNode {
            id,
            kind,
            label,
            metadata: Value::Object(meta),
        });
    }
    Ok(nodes)
}

fn extract_html_title(html: &str) -> Option<String> {
    let lower = html.to_ascii_lowercase();
    let start = lower.find("<title>")?;
    let end = lower.get(start + 7..)?.find("</title>")?;
    Some(html.get(start + 7..start + 7 + end)?.trim().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_plugin_folders_of_the_users_docker_config_are_carried_over() {
        let dir = std::env::temp_dir();
        let config = format!(
            r#"{{"auths":{{"x":{{}}}},"credsStore":"helper","plugins":{{"compose":{{"hooks":"up"}}}},
               "cliPluginsExtraDirs":["{}","relative/dir","/definitely/not/a/folder"]}}"#,
            dir.display()
        );
        assert_eq!(extra_plugin_dirs(&config), vec![dir.display().to_string()]);
        assert!(extra_plugin_dirs("not json").is_empty());
        assert!(extra_plugin_dirs("{}").is_empty());
    }

    /// SecExec4 H: the start time is read in the C locale and UTC, so it does not depend on
    /// the caller's `TZ` (which does change what `ps` prints), and it parses as one.
    #[cfg(unix)]
    #[test]
    fn start_times_are_read_in_one_locale_and_zone() -> Result<(), Box<dyn std::error::Error>> {
        let pid = std::process::id();
        let ours = process_start_time(pid).ok_or("no start time for this process")?;
        assert!(is_start_time(&ours), "{ours}");
        let ps = |tz: &str| -> std::io::Result<String> {
            let out = std::process::Command::new("ps")
                .args(["-o", "lstart=", "-p", &pid.to_string()])
                .env("LC_ALL", "C")
                .env("TZ", tz)
                .output()?;
            Ok(String::from_utf8_lossy(&out.stdout)
                .split_whitespace()
                .collect::<Vec<_>>()
                .join("_"))
        };
        assert_eq!(ours, ps("UTC")?);
        assert_ne!(
            ps("UTC")?,
            ps("Asia/Tokyo")?,
            "TZ must matter for this test to mean anything"
        );
        for bad in ["", "Sun_Dec_13", "x_y_z_w_v", "Sun_Dec_13_19:00:10_26"] {
            assert!(!is_start_time(bad), "{bad}");
        }
        Ok(())
    }

    /// M1: without an OS sandbox, `network: none` is refused and the plan says the sandbox is
    /// off, whatever the tool needs.
    #[test]
    fn no_os_sandbox_refuses_network_none_and_says_so() -> Result<(), Box<dyn std::error::Error>> {
        let yaml = r#"
apiVersion: penta/v1
id: fake
name: Fake
version: 1.0.0
summary: Unit test manifest
license: MIT
risk: passive
guide: GUIDE.md
runtime:
  tier: 3
  network: none
  host:
    command: ["tool"]
actions:
  - name: run
    description: Run.
    risk: passive
    args_template: []
"#;
        let m: PluginManifest = serde_yaml_ng::from_str(yaml)?;
        let plan = |m: &PluginManifest, backend| {
            finish_host_plan(
                m,
                "run",
                "tool".to_string(),
                Vec::new(),
                PathBuf::from("/w"),
                backend,
                false,
            )
        };
        let res = plan(&m, SandboxBackend::RestrictedSubprocess);
        assert!(
            matches!(&res, Err(RunnerError::PolicyDenied(r)) if r.contains("no OS sandbox")),
            "{res:?}"
        );
        let mut direct = m.clone();
        direct.runtime.network = "proxy_required".to_string();
        let open = plan(&direct, SandboxBackend::RestrictedSubprocess);
        assert!(
            matches!(&open, Err(RunnerError::PolicyDenied(r)) if r.contains("Penta proxy")),
            "a proxy-only tool does not run where it cannot be confined: {open:?}"
        );
        let bwrap = plan(&direct, SandboxBackend::LinuxBubblewrap)?;
        assert!(bwrap.os_sandbox);
        let seatbelt = plan(&direct, SandboxBackend::MacOsSeatbelt)?;
        assert!(seatbelt.os_sandbox);
        assert!(plan(&m, SandboxBackend::LinuxBubblewrap).is_ok());
        Ok(())
    }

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

    #[cfg(unix)]
    #[test]
    fn create_exclusive_dir_fails_closed_on_preexisting_symlinks()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::symlink;

        let sandbox = EphemeralPluginDir::create(&std::env::temp_dir(), "symlink-race-test")?;
        let target_dir = sandbox.path().join("victim-dir");
        fs::create_dir(&target_dir)?;

        // Symlink pointing to an existing directory must fail closed (unlike create_dir_all!)
        let link_to_dir = sandbox.path().join("leaf-existing-link");
        symlink(&target_dir, &link_to_dir)?;
        let err = create_exclusive_dir(&link_to_dir)
            .err()
            .ok_or("expected AlreadyExists on symlink to existing dir")?;
        assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);

        // Dangling symlink must also fail closed
        let dangling_link = sandbox.path().join("leaf-dangling-link");
        symlink(sandbox.path().join("nonexistent-target"), &dangling_link)?;
        let err = create_exclusive_dir(&dangling_link)
            .err()
            .ok_or("expected AlreadyExists on dangling symlink")?;
        assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);

        Ok(())
    }
}

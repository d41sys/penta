//! Tier 0 native HTTP prober, Tier 1 OS-sandboxed launcher (with Ephemeral prune),
//! and Tier 2 hardened thin-container / remote SSH command builders.

use std::collections::BTreeMap;
use std::fs;
use std::net::Ipv6Addr;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use penta_policy::dns_pin::PinnedResolver;
use penta_policy::{
    ActionRisk, PolicyDecision, ScopePolicy, evaluate_shell_command_with_policy,
    validate_upstream_proxy_url,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use url::Url;

use crate::manifest::PluginManifest;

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

    for (k, v) in params {
        if has_forbidden_control_bytes(v) {
            return Err(RunnerError::Invalid(format!(
                "parameter '{k}' contains forbidden control byte (NUL/CR/LF)"
            )));
        }
    }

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
        let arg =
            render_template_single_pass(tpl, |key| params.get(key).cloned()).map_err(|err| {
                match err {
                    TemplateRenderError::UnresolvedPlaceholder(k) => RunnerError::MissingParam(k),
                    other => RunnerError::Invalid(other.to_string()),
                }
            })?;
        rendered.push(arg);
    }

    // Also run Shell AST safety check on the constructed invocation to prevent injection
    // and enforce passive_only_lock and operator approval gating.
    let probe_cmd = format!("{} {}", manifest.id, rendered.join(" "));
    match evaluate_shell_command_with_policy(&probe_cmd, policy) {
        PolicyDecision::Allow => {}
        PolicyDecision::RequireApproval { .. } if approved => {}
        PolicyDecision::RequireApproval { reason } => {
            return Err(RunnerError::ApprovalRequired(reason));
        }
        PolicyDecision::Deny { reason } => return Err(RunnerError::PolicyDenied(reason)),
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
        "-v".to_string(),
        format!("{mount_path}:/workspace:ro"),
    ];

    match manifest.runtime.network.as_str() {
        "none" => {
            argv.push("--network=none".to_string());
        }
        "proxy_required" => {
            let proxy = proxy_url.ok_or_else(|| {
                RunnerError::PolicyDenied(
                    "tier 2 container with network=proxy_required requires a valid proxy URL"
                        .to_string(),
                )
            })?;
            let validated_proxy = validate_proxy_url(proxy)?;
            argv.push("-e".to_string());
            argv.push(format!("HTTP_PROXY={validated_proxy}"));
            argv.push("-e".to_string());
            argv.push(format!("HTTPS_PROXY={validated_proxy}"));
        }
        other => {
            return Err(RunnerError::PolicyDenied(format!(
                "unsupported tier 2 container network policy '{other}' (expected 'none' or 'proxy_required')"
            )));
        }
    }

    argv.push(container.image.clone());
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

fn validate_oci_image_ref(image: &str) -> Result<(), RunnerError> {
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

fn extract_html_title(html: &str) -> Option<String> {
    let lower = html.to_ascii_lowercase();
    let start = lower.find("<title>")?;
    let end = lower.get(start + 7..)?.find("</title>")?;
    Some(html.get(start + 7..start + 7 + end)?.trim().to_string())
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

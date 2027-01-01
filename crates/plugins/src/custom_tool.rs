//! Workspace Custom Tool Builder (`command` and `http` tools with JSON Schema parameter
//! rendering, Shell AST policy gate, ScopePolicy gate, and dry-run preview)
//! inspired by ARTEX (`server/customtool.go`).

use std::collections::BTreeMap;
use std::path::Path;
use std::process::Stdio;
use std::time::{Duration, Instant};

use domain::CustomToolRecord;
use policy::{
    ActionRisk, PinnedResolver, PolicyDecision, ScopePolicy, evaluate_shell_command_with_policy,
    parse_shell_commands,
};
use proxy::Upstream;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::io::AsyncReadExt;
use tokio::process::Command;

use crate::runner::render_template_single_pass;

/// Hard upper bound on JSON Schema validation nesting depth.
pub const MAX_SCHEMA_DEPTH: usize = 16;

/// Hard upper bound on captured HTTP body, command stdout, and command stderr (256 KiB each).
pub const MAX_CUSTOM_TOOL_OUTPUT_BYTES: usize = 256 * 1024;

/// Default execution timeout (ms) when callers pass `0`.
pub const DEFAULT_CUSTOM_TOOL_TIMEOUT_MS: u64 = 15_000;

/// Hard upper bound on custom tool execution timeout (ms).
pub const MAX_CUSTOM_TOOL_TIMEOUT_MS: u64 = 120_000;

const BLOCKED_SHELL_EXECUTABLES: &[&str] = &[
    "sh",
    "bash",
    "zsh",
    "dash",
    "ksh",
    "ash",
    "fish",
    "csh",
    "tcsh",
    "cmd",
    "cmd.exe",
    "powershell",
    "powershell.exe",
    "pwsh",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomToolTemplate {
    /// For `http`: HTTP method (`GET`/`POST`). Ignored for `command`.
    #[serde(default = "default_get")]
    pub method: String,
    /// For `http`: URL template (`http://127.0.0.1:3000/api/{{id}}`).
    /// For `command`: shell template (`curl -sI {{url}}`).
    pub target: String,
    #[serde(default)]
    pub body: String,
}

fn default_get() -> String {
    "GET".to_string()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomToolDryRunResult {
    pub kind: String,
    pub rendered_target: String,
    pub rendered_body: String,
    pub policy_decision: String,
    pub policy_reason: String,
}

fn deny_result(
    kind: &str,
    rendered_target: String,
    rendered_body: String,
    reason: String,
) -> CustomToolDryRunResult {
    CustomToolDryRunResult {
        kind: kind.to_string(),
        rendered_target,
        rendered_body,
        policy_decision: "deny".to_string(),
        policy_reason: reason,
    }
}

/// Render `{{param}}` placeholders in a custom tool template and check policy before execution.
pub fn dry_run_custom_tool(
    kind: &str,
    template: &CustomToolTemplate,
    params: &BTreeMap<String, Value>,
    scope: &ScopePolicy,
) -> CustomToolDryRunResult {
    let normalized_kind = kind.to_ascii_lowercase();
    if !matches!(normalized_kind.as_str(), "command" | "http") {
        return deny_result(
            kind,
            String::new(),
            String::new(),
            format!("Unsupported custom tool kind '{kind}' (expected 'command' or 'http')."),
        );
    }

    let lookup = |key: &str| {
        params.get(key).map(|v| match v {
            Value::String(s) => s.clone(),
            other => other.to_string(),
        })
    };

    let rendered_target = match render_template_single_pass(&template.target, lookup) {
        Ok(rendered) => rendered,
        Err(err) => {
            return deny_result(
                kind,
                String::new(),
                String::new(),
                format!("Target template rendering failed: {err}."),
            );
        }
    };
    let rendered_body = match render_template_single_pass(&template.body, lookup) {
        Ok(rendered) => rendered,
        Err(err) => {
            return deny_result(
                kind,
                rendered_target,
                String::new(),
                format!("Body template rendering failed: {err}."),
            );
        }
    };

    let (decision, reason) = if normalized_kind == "command" {
        match evaluate_shell_command_with_policy(&rendered_target, scope) {
            PolicyDecision::Allow => (
                "allow".to_string(),
                "Allowed by shell AST policy.".to_string(),
            ),
            PolicyDecision::RequireApproval { reason } => ("ask".to_string(), reason),
            PolicyDecision::Deny { reason } => ("deny".to_string(), reason),
        }
    } else if !is_valid_http_method_token(&template.method) {
        (
            "deny".to_string(),
            "Invalid HTTP method token (must be non-empty RFC 9110 tchar token).".to_string(),
        )
    } else if authority_has_userinfo_or_backslash(&rendered_target) {
        (
            "deny".to_string(),
            "URL authority must not contain userinfo ('@') or backslash characters.".to_string(),
        )
    } else {
        match url::Url::parse(&rendered_target) {
            Ok(parsed) if matches!(parsed.scheme(), "http" | "https" | "ws" | "wss") => {
                if !parsed.username().is_empty() || parsed.password().is_some() {
                    (
                        "deny".to_string(),
                        "URL userinfo ('@') is not permitted in custom HTTP tools.".to_string(),
                    )
                } else {
                    let host = match (parsed.host_str(), parsed.port()) {
                        (Some(h), Some(p)) => format!("{h}:{p}"),
                        (Some(h), None) => h.to_string(),
                        _ => String::new(),
                    };
                    if host.is_empty() {
                        (
                            "deny".to_string(),
                            "Rendered URL is missing a valid host.".to_string(),
                        )
                    } else {
                        let risk = ActionRisk::from_http_method(&template.method);
                        match scope.evaluate_url(&rendered_target, risk) {
                            PolicyDecision::Allow => {
                                ("allow".to_string(), format!("In-scope target '{host}'."))
                            }
                            PolicyDecision::RequireApproval { reason } => {
                                ("ask".to_string(), reason)
                            }
                            PolicyDecision::Deny { reason } => ("deny".to_string(), reason),
                        }
                    }
                }
            }
            Ok(parsed) => (
                "deny".to_string(),
                format!("Disallowed URL scheme '{}'.", parsed.scheme()),
            ),
            Err(_) => (
                "deny".to_string(),
                "Rendered URL is missing a valid host.".to_string(),
            ),
        }
    };

    CustomToolDryRunResult {
        kind: kind.to_string(),
        rendered_target,
        rendered_body,
        policy_decision: decision,
        policy_reason: reason,
    }
}

/// Result of executing a validated, policy-gated workspace custom tool (`http` or `command`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomToolExecResult {
    pub tool_id: String,
    pub kind: String,
    pub rendered_target: String,
    pub policy_decision: String,
    pub policy_reason: String,
    pub status_code: Option<u16>,
    pub exit_code: Option<i32>,
    pub headers: BTreeMap<String, String>,
    pub stdout: String,
    pub stderr: String,
    pub truncated: bool,
    pub duration_ms: u64,
}

/// Validate parameter values against a JSON Schema document.
///
/// Supports `type` (`object`, `string`, `integer`, `number`, `boolean`, `array`, `null`),
/// `required`, `properties`, `enum`, `minLength`/`maxLength`, `minimum`/`maximum`,
/// `exclusiveMinimum`/`exclusiveMaximum`, `additionalProperties`, and `items` with bounded
/// recursion (`MAX_SCHEMA_DEPTH = 16`). Fails closed on malformed schema JSON with zero panics.
pub fn validate_params_against_schema(schema_json: &str, params: &Value) -> Result<(), String> {
    if schema_json.trim().is_empty() {
        return Ok(());
    }
    let schema: Value =
        serde_json::from_str(schema_json).map_err(|e| format!("invalid JSON schema: {e}"))?;
    validate_value_against_schema(&schema, params, "$", 0)
}

fn validate_value_against_schema(
    schema: &Value,
    value: &Value,
    path: &str,
    depth: usize,
) -> Result<(), String> {
    if depth > MAX_SCHEMA_DEPTH {
        return Err(format!(
            "JSON schema recursion depth exceeded maximum ({MAX_SCHEMA_DEPTH}) at '{path}'"
        ));
    }

    match schema {
        Value::Bool(true) => return Ok(()),
        Value::Bool(false) => {
            return Err(format!("value at '{path}' is disallowed by boolean schema"));
        }
        Value::Object(_) => {}
        _ => {
            return Err(format!(
                "invalid schema at '{path}': expected JSON object or boolean"
            ));
        }
    }

    let Some(obj) = schema.as_object() else {
        return Err(format!("invalid schema at '{path}': expected JSON object"));
    };

    // 1. `type`
    if let Some(type_spec) = obj.get("type") {
        validate_type_constraint(type_spec, value, path)?;
    }

    // 2. `enum`
    if let Some(enum_spec) = obj.get("enum") {
        let Some(allowed) = enum_spec.as_array() else {
            return Err(format!("invalid 'enum' schema at '{path}': expected array"));
        };
        if !allowed.iter().any(|candidate| candidate == value) {
            return Err(format!(
                "value at '{path}' does not match any allowed enum variant"
            ));
        }
    }

    // 3. String constraints (`minLength` / `maxLength`)
    if let Some(s) = value.as_str() {
        let char_len = u64::try_from(s.chars().count()).unwrap_or(u64::MAX);
        if let Some(min_val) = obj.get("minLength") {
            let Some(min_len) = min_val.as_u64() else {
                return Err(format!(
                    "invalid 'minLength' schema at '{path}': expected non-negative integer"
                ));
            };
            if char_len < min_len {
                return Err(format!(
                    "string at '{path}' has length {char_len}, below minLength {min_len}"
                ));
            }
        }
        if let Some(max_val) = obj.get("maxLength") {
            let Some(max_len) = max_val.as_u64() else {
                return Err(format!(
                    "invalid 'maxLength' schema at '{path}': expected non-negative integer"
                ));
            };
            if char_len > max_len {
                return Err(format!(
                    "string at '{path}' has length {char_len}, exceeding maxLength {max_len}"
                ));
            }
        }
    }

    // 4. Numeric constraints (`minimum` / `maximum` / exclusive variants)
    if let Some(num) = value.as_f64() {
        if let Some(min_val) = obj.get("minimum") {
            let Some(min_num) = min_val.as_f64() else {
                return Err(format!(
                    "invalid 'minimum' schema at '{path}': expected number"
                ));
            };
            if num < min_num {
                return Err(format!(
                    "number at '{path}' ({num}) is less than minimum {min_num}"
                ));
            }
        }
        if let Some(max_val) = obj.get("maximum") {
            let Some(max_num) = max_val.as_f64() else {
                return Err(format!(
                    "invalid 'maximum' schema at '{path}': expected number"
                ));
            };
            if num > max_num {
                return Err(format!(
                    "number at '{path}' ({num}) exceeds maximum {max_num}"
                ));
            }
        }
        if let Some(ex_min_val) = obj.get("exclusiveMinimum") {
            let Some(ex_min) = ex_min_val.as_f64() else {
                return Err(format!(
                    "invalid 'exclusiveMinimum' schema at '{path}': expected number"
                ));
            };
            if num <= ex_min {
                return Err(format!(
                    "number at '{path}' ({num}) must be strictly greater than {ex_min}"
                ));
            }
        }
        if let Some(ex_max_val) = obj.get("exclusiveMaximum") {
            let Some(ex_max) = ex_max_val.as_f64() else {
                return Err(format!(
                    "invalid 'exclusiveMaximum' schema at '{path}': expected number"
                ));
            };
            if num >= ex_max {
                return Err(format!(
                    "number at '{path}' ({num}) must be strictly less than {ex_max}"
                ));
            }
        }
    }

    // 5. Object constraints (`required`, `properties`, `additionalProperties`)
    if let Some(map) = value.as_object() {
        if let Some(req_val) = obj.get("required") {
            let Some(req_list) = req_val.as_array() else {
                return Err(format!(
                    "invalid 'required' schema at '{path}': expected array of strings"
                ));
            };
            for req_item in req_list {
                let Some(req_key) = req_item.as_str() else {
                    return Err(format!(
                        "invalid 'required' entry at '{path}': expected string"
                    ));
                };
                if !map.contains_key(req_key) {
                    return Err(format!("missing required property '{req_key}' at '{path}'"));
                }
            }
        }

        let props = match obj.get("properties") {
            Some(Value::Object(p)) => Some(p),
            Some(_) => {
                return Err(format!(
                    "invalid 'properties' schema at '{path}': expected object"
                ));
            }
            None => None,
        };

        for (key, prop_val) in map {
            let child_path = format!("{path}.{key}");
            if let Some(prop_schema) = props.and_then(|p| p.get(key)) {
                validate_value_against_schema(prop_schema, prop_val, &child_path, depth + 1)?;
            } else if let Some(addl) = obj.get("additionalProperties") {
                match addl {
                    Value::Bool(true) => {}
                    Value::Bool(false) => {
                        return Err(format!(
                            "additional property '{key}' is not allowed at '{path}'"
                        ));
                    }
                    Value::Object(_) => {
                        validate_value_against_schema(addl, prop_val, &child_path, depth + 1)?;
                    }
                    _ => {
                        return Err(format!(
                            "invalid 'additionalProperties' schema at '{path}': expected boolean or object"
                        ));
                    }
                }
            }
        }
    }

    // 6. Array constraints (`items`, `minItems`, `maxItems`)
    if let Some(arr) = value.as_array() {
        let arr_len = u64::try_from(arr.len()).unwrap_or(u64::MAX);
        if let Some(min_val) = obj.get("minItems") {
            let Some(min_items) = min_val.as_u64() else {
                return Err(format!(
                    "invalid 'minItems' schema at '{path}': expected non-negative integer"
                ));
            };
            if arr_len < min_items {
                return Err(format!(
                    "array at '{path}' has {arr_len} items, below minItems {min_items}"
                ));
            }
        }
        if let Some(max_val) = obj.get("maxItems") {
            let Some(max_items) = max_val.as_u64() else {
                return Err(format!(
                    "invalid 'maxItems' schema at '{path}': expected non-negative integer"
                ));
            };
            if arr_len > max_items {
                return Err(format!(
                    "array at '{path}' has {arr_len} items, exceeding maxItems {max_items}"
                ));
            }
        }
        if let Some(items_schema) = obj.get("items") {
            for (idx, elem) in arr.iter().enumerate() {
                let elem_path = format!("{path}[{idx}]");
                validate_value_against_schema(items_schema, elem, &elem_path, depth + 1)?;
            }
        }
    }

    Ok(())
}

fn validate_type_constraint(type_spec: &Value, value: &Value, path: &str) -> Result<(), String> {
    match type_spec {
        Value::String(t) => {
            if matches_schema_type(t, value)? {
                Ok(())
            } else {
                Err(format!(
                    "type mismatch at '{path}': expected '{t}', got '{}'",
                    json_value_type_name(value)
                ))
            }
        }
        Value::Array(types) => {
            if types.is_empty() {
                return Err(format!(
                    "invalid 'type' array at '{path}': must not be empty"
                ));
            }
            for item in types {
                let Some(t) = item.as_str() else {
                    return Err(format!(
                        "invalid 'type' array entry at '{path}': expected string"
                    ));
                };
                if matches_schema_type(t, value)? {
                    return Ok(());
                }
            }
            Err(format!(
                "type mismatch at '{path}': got '{}'",
                json_value_type_name(value)
            ))
        }
        _ => Err(format!(
            "invalid 'type' schema at '{path}': expected string or array of strings"
        )),
    }
}

fn matches_schema_type(expected: &str, value: &Value) -> Result<bool, String> {
    match expected {
        "object" => Ok(value.is_object()),
        "string" => Ok(value.is_string()),
        "integer" => Ok(value.is_i64()
            || value.is_u64()
            || value
                .as_f64()
                .is_some_and(|f| f.is_finite() && f.fract() == 0.0)),
        "number" => Ok(value.is_number()),
        "boolean" => Ok(value.is_boolean()),
        "array" => Ok(value.is_array()),
        "null" => Ok(value.is_null()),
        other => Err(format!("unsupported JSON schema type '{other}'")),
    }
}

fn json_value_type_name(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

/// Execute a persisted workspace custom tool (`http` or `command`) with JSON Schema parameter
/// validation, Wave-5 `dry_run_custom_tool` hardening, `ScopePolicy` + `passive_only_lock`,
/// dial-time `PinnedResolver` and the workspace's `upstream` (for HTTP), direct argv execution without `sh -c` (for commands),
/// clean minimal environment, bounded timeout, and 256 KiB output caps.
pub async fn execute_custom_tool(
    tool: &CustomToolRecord,
    params: &BTreeMap<String, Value>,
    policy: &ScopePolicy,
    upstream: &Upstream,
    workspace_dir: &Path,
    timeout_ms: u64,
) -> Result<CustomToolExecResult, String> {
    if !tool.enabled {
        return Err(format!("custom tool '{}' is disabled", tool.id));
    }

    let template: CustomToolTemplate = serde_json::from_str(&tool.template_json)
        .map_err(|e| format!("invalid custom tool template_json: {e}"))?;

    if !tool.schema_json.trim().is_empty() {
        let params_obj =
            Value::Object(params.iter().map(|(k, v)| (k.clone(), v.clone())).collect());
        validate_params_against_schema(&tool.schema_json, &params_obj)?;
    }

    let dry = dry_run_custom_tool(&tool.kind, &template, params, policy);
    if dry.policy_decision != "allow" {
        return Err(format!(
            "custom tool execution blocked ({}): {}",
            dry.policy_decision, dry.policy_reason
        ));
    }

    let effective_timeout_ms = match timeout_ms {
        0 if tool.kind.eq_ignore_ascii_case("http") => {
            let built_in = Duration::from_millis(DEFAULT_CUSTOM_TOOL_TIMEOUT_MS);
            let total = upstream.timeouts().total(built_in);
            u64::try_from(total.as_millis()).unwrap_or(DEFAULT_CUSTOM_TOOL_TIMEOUT_MS)
        }
        0 => DEFAULT_CUSTOM_TOOL_TIMEOUT_MS,
        _ => timeout_ms.min(MAX_CUSTOM_TOOL_TIMEOUT_MS),
    };
    let timeout = Duration::from_millis(effective_timeout_ms);

    match tool.kind.to_ascii_lowercase().as_str() {
        "http" => {
            execute_http_custom_tool(
                tool,
                &template,
                &dry,
                policy,
                upstream,
                timeout,
                effective_timeout_ms,
            )
            .await
        }
        "command" => {
            execute_command_custom_tool(
                tool,
                &dry,
                policy,
                workspace_dir,
                timeout,
                effective_timeout_ms,
            )
            .await
        }
        other => Err(format!(
            "unsupported custom tool kind '{other}' (expected 'http' or 'command')"
        )),
    }
}

async fn execute_http_custom_tool(
    tool: &CustomToolRecord,
    template: &CustomToolTemplate,
    dry: &CustomToolDryRunResult,
    policy: &ScopePolicy,
    upstream: &Upstream,
    timeout: Duration,
    timeout_ms: u64,
) -> Result<CustomToolExecResult, String> {
    let parsed =
        url::Url::parse(&dry.rendered_target).map_err(|e| format!("invalid rendered URL: {e}"))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(format!(
            "live HTTP custom tool only permits http/https schemes, got '{}'",
            parsed.scheme()
        ));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| "rendered URL missing host".to_string())?;
    let port = parsed
        .port_or_known_default()
        .ok_or_else(|| "rendered URL missing port".to_string())?;

    let risk = ActionRisk::from_http_method(&template.method);
    match policy.evaluate_url(&dry.rendered_target, risk) {
        PolicyDecision::Allow => {}
        PolicyDecision::Deny { reason } | PolicyDecision::RequireApproval { reason } => {
            return Err(format!("HTTP custom tool blocked by policy: {reason}"));
        }
    }

    policy.check_agent_send(
        &template.method,
        &dry.rendered_target,
        [],
        dry.rendered_body.as_bytes(),
    )?;

    let method = reqwest::Method::from_bytes(template.method.as_bytes())
        .map_err(|e| format!("invalid HTTP method '{}': {e}", template.method))?;

    let resolver = PinnedResolver::from_system()
        .map_err(|e| format!("DNS resolver initialization failed: {e}"))?;
    let route = proxy::route(policy, &resolver, None, upstream, host, port, risk)
        .await
        .map_err(|e| format!("DNS pinning/scope check denied target: {e}"))?;
    let limits = route.timeouts();
    let client = route
        .http_client()?
        .timeout(timeout)
        .user_agent("Penta/0.1 (Authorized Custom Tool)")
        .build()
        .map_err(|e| format!("HTTP client build failed: {e}"))?;

    let started = Instant::now();
    let mut req_builder = client.request(method, &dry.rendered_target);
    if !dry.rendered_body.is_empty() {
        req_builder = req_builder.body(dry.rendered_body.clone());
    }

    let io_future = async {
        let mut resp = limits
            .answer(req_builder.send())
            .await
            .map_err(|e| format!("HTTP request failed: {e}"))?
            .map_err(|e| format!("HTTP request failed: {e}"))?;
        let status_code = resp.status().as_u16();
        let mut headers = BTreeMap::new();
        for (k, v) in resp.headers() {
            if let Ok(val) = v.to_str() {
                headers.insert(k.as_str().to_string(), val.to_string());
            }
        }

        let mut body_bytes = Vec::new();
        let mut truncated = false;
        while let Some(chunk) = limits
            .more(resp.chunk())
            .await
            .map_err(|e| format!("HTTP response read failed: {e}"))?
            .map_err(|e| format!("HTTP response read failed: {e}"))?
        {
            let remaining = MAX_CUSTOM_TOOL_OUTPUT_BYTES.saturating_sub(body_bytes.len());
            if remaining == 0 {
                truncated = true;
                break;
            }
            if chunk.len() > remaining {
                body_bytes.extend_from_slice(&chunk[..remaining]);
                truncated = true;
                break;
            }
            body_bytes.extend_from_slice(&chunk);
        }
        Ok::<_, String>((status_code, headers, body_bytes, truncated))
    };

    let (status_code, headers, body_bytes, truncated) = tokio::time::timeout(timeout, io_future)
        .await
        .map_err(|_| format!("HTTP custom tool timed out after {timeout_ms}ms"))??;

    let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(0);
    Ok(CustomToolExecResult {
        tool_id: tool.id.clone(),
        kind: tool.kind.clone(),
        rendered_target: dry.rendered_target.clone(),
        policy_decision: dry.policy_decision.clone(),
        policy_reason: dry.policy_reason.clone(),
        status_code: Some(status_code),
        exit_code: None,
        headers,
        stdout: String::from_utf8_lossy(&body_bytes).into_owned(),
        stderr: String::new(),
        truncated,
        duration_ms,
    })
}

async fn execute_command_custom_tool(
    tool: &CustomToolRecord,
    dry: &CustomToolDryRunResult,
    policy: &ScopePolicy,
    workspace_dir: &Path,
    timeout: Duration,
    timeout_ms: u64,
) -> Result<CustomToolExecResult, String> {
    if !workspace_dir.is_dir() {
        return Err(format!(
            "workspace_dir '{}' does not exist or is not a directory",
            workspace_dir.display()
        ));
    }

    // Defense-in-depth re-check of shell AST policy under ScopePolicy / passive_only_lock.
    match evaluate_shell_command_with_policy(&dry.rendered_target, policy) {
        PolicyDecision::Allow => {}
        PolicyDecision::Deny { reason } | PolicyDecision::RequireApproval { reason } => {
            return Err(format!("command custom tool blocked by policy: {reason}"));
        }
    }

    let (program, args) = parse_direct_command_argv(&dry.rendered_target)?;

    // Check any URL operands in argv against ScopePolicy as defense-in-depth.
    for arg in &args {
        let candidate = arg.split_once('=').map_or(arg.as_str(), |(_, rhs)| rhs);
        let lower = candidate.to_ascii_lowercase();
        if lower.starts_with("http://")
            || lower.starts_with("https://")
            || lower.starts_with("ws://")
            || lower.starts_with("wss://")
        {
            let risk = if policy.passive_only_lock() {
                ActionRisk::Passive
            } else {
                ActionRisk::Active
            };
            match policy.evaluate_url(candidate, risk) {
                PolicyDecision::Allow => {}
                PolicyDecision::Deny { reason } | PolicyDecision::RequireApproval { reason } => {
                    return Err(format!(
                        "command custom tool URL argument blocked by scope policy: {reason}"
                    ));
                }
            }
        }
    }

    let canonical_wd =
        std::fs::canonicalize(workspace_dir).unwrap_or_else(|_| workspace_dir.to_path_buf());

    let mut cmd = Command::new(&program);
    cmd.args(&args)
        .current_dir(&canonical_wd)
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    policy::stop::own_group(&mut cmd);

    for safe_key in minimal_safe_env_keys() {
        if let Ok(val) = std::env::var(safe_key) {
            cmd.env(safe_key, val);
        }
    }
    cmd.env("HOME", &canonical_wd);
    cmd.env("TMPDIR", &canonical_wd);

    let started = Instant::now();
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("failed to spawn custom tool binary '{program}': {e}"))?;
    let mut watch = policy::stop::watch_group(child.id(), policy::stop::WorkKind::Command);
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let waited = tokio::time::timeout(timeout, async {
        let (out_res, err_res, status_res) = tokio::join!(
            read_bounded_stream(stdout_pipe, MAX_CUSTOM_TOOL_OUTPUT_BYTES),
            read_bounded_stream(stderr_pipe, MAX_CUSTOM_TOOL_OUTPUT_BYTES),
            child.wait()
        );
        Ok::<_, std::io::Error>((out_res?, err_res?, status_res?))
    })
    .await;

    let ((stdout_bytes, out_trunc), (stderr_bytes, err_trunc), status) = match waited {
        Ok(Ok(tuple)) => tuple,
        Ok(Err(e)) => return Err(format!("custom tool command I/O error: {e}")),
        Err(_) => {
            watch.end();
            let _ = child.kill().await;
            let _ = child.wait().await;
            return Err(format!(
                "custom tool command timed out after {timeout_ms}ms"
            ));
        }
    };

    watch.end();
    if watch.is_stopped() {
        return Err(policy::stop::Stopped.to_string());
    }
    let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(0);
    Ok(CustomToolExecResult {
        tool_id: tool.id.clone(),
        kind: tool.kind.clone(),
        rendered_target: dry.rendered_target.clone(),
        policy_decision: dry.policy_decision.clone(),
        policy_reason: dry.policy_reason.clone(),
        status_code: None,
        exit_code: Some(status.code().unwrap_or(-1)),
        headers: BTreeMap::new(),
        stdout: String::from_utf8_lossy(&stdout_bytes).into_owned(),
        stderr: String::from_utf8_lossy(&stderr_bytes).into_owned(),
        truncated: out_trunc || err_trunc,
        duration_ms,
    })
}

/// Parse a rendered single command string directly into `(program, args)` without invoking a shell.
///
/// Rejects shell metacharacters, pipelines, redirections, command substitutions, compound commands,
/// and shell interpreter binaries (`sh`, `bash`, `cmd.exe`, etc.).
fn parse_direct_command_argv(command_line: &str) -> Result<(String, Vec<String>), String> {
    if command_line.trim().is_empty() {
        return Err("custom tool command must not be empty".to_string());
    }
    if command_line
        .bytes()
        .any(|b| matches!(b, b'\0' | b'\r' | b'\n'))
    {
        return Err("custom tool command contains forbidden control byte (NUL/CR/LF)".to_string());
    }

    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut has_token = false;
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut chars = command_line.chars().peekable();

    while let Some(c) = chars.next() {
        if in_single {
            if c == '\'' {
                in_single = false;
            } else {
                current.push(c);
            }
            continue;
        }
        if in_double {
            if escaped {
                current.push(c);
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                in_double = false;
            } else if c == '`' || (c == '$' && chars.peek() == Some(&'(')) {
                return Err(
                    "command substitution inside quotes is not permitted in direct custom tool command"
                        .to_string(),
                );
            } else {
                current.push(c);
            }
            continue;
        }
        if escaped {
            current.push(c);
            escaped = false;
            continue;
        }

        match c {
            '|' | '&' | ';' | '<' | '>' | '`' | '(' | ')' => {
                return Err(format!(
                    "shell metacharacter '{c}' is not permitted in direct custom tool command"
                ));
            }
            '$' => {
                if chars.peek().is_some_and(|next| {
                    matches!(next, '(' | '{') || next.is_ascii_alphanumeric() || *next == '_'
                }) {
                    return Err(
                        "shell expansion '$' is not permitted in direct custom tool command"
                            .to_string(),
                    );
                }
                current.push(c);
                has_token = true;
            }
            ch if ch.is_whitespace() => {
                if has_token {
                    tokens.push(std::mem::take(&mut current));
                    has_token = false;
                }
            }
            '\'' => {
                in_single = true;
                has_token = true;
            }
            '"' => {
                in_double = true;
                has_token = true;
            }
            '\\' => {
                escaped = true;
                has_token = true;
            }
            other => {
                current.push(other);
                has_token = true;
            }
        }
    }

    if in_single || in_double || escaped {
        return Err("unterminated quote or trailing escape in custom tool command".to_string());
    }
    if has_token {
        tokens.push(current);
    }
    let Some((program, rest)) = tokens.split_first() else {
        return Err("custom tool command parsed to empty argv".to_string());
    };

    let base_name = Path::new(program)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(program)
        .to_ascii_lowercase();
    if BLOCKED_SHELL_EXECUTABLES.contains(&base_name.as_str()) {
        return Err(format!(
            "direct invocation of shell interpreter '{base_name}' is forbidden in custom tools"
        ));
    }

    // Cross-check with Bash AST parser so compound / wrapped commands can never slip through.
    let parsed_cmds = parse_shell_commands(command_line)
        .map_err(|e| format!("command AST validation failed: {e}"))?;
    if parsed_cmds.len() != 1 {
        return Err(format!(
            "custom tool command must be a single direct invocation (parsed {} commands)",
            parsed_cmds.len()
        ));
    }

    Ok((program.clone(), rest.to_vec()))
}

async fn read_bounded_stream<R>(
    mut reader: Option<R>,
    max_bytes: usize,
) -> std::io::Result<(Vec<u8>, bool)>
where
    R: tokio::io::AsyncRead + Unpin,
{
    let Some(r) = reader.as_mut() else {
        return Ok((Vec::new(), false));
    };
    let mut out = Vec::new();
    let mut buf = [0_u8; 4096];
    let mut truncated = false;
    loop {
        let n = r.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        if out.len() < max_bytes {
            let take = n.min(max_bytes - out.len());
            out.extend_from_slice(&buf[..take]);
            if take < n {
                truncated = true;
            }
        } else {
            truncated = true;
        }
    }
    Ok((out, truncated))
}

fn minimal_safe_env_keys() -> &'static [&'static str] {
    #[cfg(windows)]
    {
        &[
            "PATH",
            "Path",
            "SYSTEMROOT",
            "SystemRoot",
            "COMSPEC",
            "TEMP",
            "TMP",
        ]
    }
    #[cfg(not(windows))]
    {
        &["PATH", "LANG", "LC_ALL"]
    }
}

/// RFC 9110 Section 5.6.2 `token = 1*tchar`.
fn is_valid_http_method_token(method: &str) -> bool {
    !method.is_empty()
        && method.len() <= 32
        && method.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

fn authority_has_userinfo_or_backslash(raw_url: &str) -> bool {
    let Some((_, after_scheme)) = raw_url.split_once("://") else {
        return false;
    };
    let authority = after_scheme.split(['/', '?', '#']).next().unwrap_or("");
    authority.contains('@') || authority.contains('\\')
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn custom_tool_dry_run_renders_and_enforces_shell_and_scope_policy() {
        let scope = ScopePolicy::new(vec!["127.0.0.1:3000".to_string()], vec![], true);
        let mut params = BTreeMap::new();
        params.insert("id".to_string(), json!("101"));

        let http_tpl = CustomToolTemplate {
            method: "GET".to_string(),
            target: "http://127.0.0.1:3000/api/invoices/{{id}}".to_string(),
            body: String::new(),
        };
        let res = dry_run_custom_tool("http", &http_tpl, &params, &scope);
        assert_eq!(res.policy_decision, "allow");
        assert_eq!(
            res.rendered_target,
            "http://127.0.0.1:3000/api/invoices/101"
        );

        let bad_cmd = CustomToolTemplate {
            method: String::new(),
            target: "rm -rf /".to_string(),
            body: String::new(),
        };
        let denied = dry_run_custom_tool("command", &bad_cmd, &params, &scope);
        assert_eq!(denied.policy_decision, "deny");
    }

    #[test]
    fn custom_tool_dry_run_enforces_passive_only_lock_for_commands_and_http() {
        let locked = ScopePolicy::new(vec!["127.0.0.1:3000".to_string()], vec![], true)
            .with_passive_only_lock(true);
        let params = BTreeMap::new();

        // Passive HTTP GET allowed; mutating methods denied
        let get_tpl = CustomToolTemplate {
            method: "GET".to_string(),
            target: "http://127.0.0.1:3000/api/health".to_string(),
            body: String::new(),
        };
        assert_eq!(
            dry_run_custom_tool("http", &get_tpl, &params, &locked).policy_decision,
            "allow"
        );
        for method in ["POST", "PUT", "PATCH", "DELETE"] {
            let mut_tpl = CustomToolTemplate {
                method: method.to_string(),
                target: "http://127.0.0.1:3000/api/items".to_string(),
                body: "{}".to_string(),
            };
            assert_eq!(
                dry_run_custom_tool("http", &mut_tpl, &params, &locked).policy_decision,
                "deny",
                "expected deny for HTTP {method} under passive_only_lock"
            );
        }

        // Command templates: sqlmap and curl -X POST denied (never ask/allow); curl -sI allowed
        let sqlmap_tpl = CustomToolTemplate {
            method: String::new(),
            target: "sqlmap -u http://127.0.0.1:3000/search?q=1".to_string(),
            body: String::new(),
        };
        assert_eq!(
            dry_run_custom_tool("command", &sqlmap_tpl, &params, &locked).policy_decision,
            "deny"
        );
        let curl_post = CustomToolTemplate {
            method: String::new(),
            target: "curl -X POST -d 'x=1' http://127.0.0.1:3000/api".to_string(),
            body: String::new(),
        };
        assert_eq!(
            dry_run_custom_tool("command", &curl_post, &params, &locked).policy_decision,
            "deny"
        );
        let curl_head = CustomToolTemplate {
            method: String::new(),
            target: "curl -sI http://127.0.0.1:3000/health".to_string(),
            body: String::new(),
        };
        assert_eq!(
            dry_run_custom_tool("command", &curl_head, &params, &locked).policy_decision,
            "allow"
        );
    }

    #[test]
    fn json_schema_validation_enforces_types_constraints_enum_required_and_depth() {
        let schema = r#"{
            "type": "object",
            "required": ["env", "id", "retries"],
            "additionalProperties": false,
            "properties": {
                "env": { "type": "string", "enum": ["dev", "staging", "lab"] },
                "id": { "type": "string", "minLength": 2, "maxLength": 8 },
                "retries": { "type": "integer", "minimum": 0, "maximum": 5 },
                "ratio": { "type": "number", "minimum": 0.0, "maximum": 1.0 },
                "verbose": { "type": "boolean" },
                "tags": { "type": "array", "items": { "type": "string", "minLength": 1 } }
            }
        }"#;

        let valid = json!({
            "env": "lab",
            "id": "inv1",
            "retries": 3,
            "ratio": 0.5,
            "verbose": true,
            "tags": ["smoke", "api"]
        });
        assert!(validate_params_against_schema(schema, &valid).is_ok());

        // Missing required field
        let missing_req = json!({ "env": "lab", "id": "inv1" });
        assert!(validate_params_against_schema(schema, &missing_req).is_err());

        // Enum violation
        let bad_enum = json!({ "env": "prod", "id": "inv1", "retries": 1 });
        assert!(validate_params_against_schema(schema, &bad_enum).is_err());

        // minLength / maxLength violations
        let too_short = json!({ "env": "lab", "id": "a", "retries": 1 });
        assert!(validate_params_against_schema(schema, &too_short).is_err());
        let too_long = json!({ "env": "lab", "id": "123456789", "retries": 1 });
        assert!(validate_params_against_schema(schema, &too_long).is_err());

        // Type & integer vs float checks
        let float_as_int = json!({ "env": "lab", "id": "inv1", "retries": 1.5 });
        assert!(validate_params_against_schema(schema, &float_as_int).is_err());
        let str_as_bool = json!({ "env": "lab", "id": "inv1", "retries": 1, "verbose": "yes" });
        assert!(validate_params_against_schema(schema, &str_as_bool).is_err());

        // minimum / maximum checks
        let below_min = json!({ "env": "lab", "id": "inv1", "retries": -1 });
        assert!(validate_params_against_schema(schema, &below_min).is_err());
        let above_max = json!({ "env": "lab", "id": "inv1", "retries": 6 });
        assert!(validate_params_against_schema(schema, &above_max).is_err());
        let ratio_high = json!({ "env": "lab", "id": "inv1", "retries": 1, "ratio": 1.2 });
        assert!(validate_params_against_schema(schema, &ratio_high).is_err());

        // additionalProperties: false
        let extra_prop = json!({ "env": "lab", "id": "inv1", "retries": 1, "extra": "nope" });
        assert!(validate_params_against_schema(schema, &extra_prop).is_err());

        // Array item validation
        let bad_array_item = json!({ "env": "lab", "id": "inv1", "retries": 1, "tags": [""] });
        assert!(validate_params_against_schema(schema, &bad_array_item).is_err());

        // Malformed schema JSON never panics and fails closed
        assert!(validate_params_against_schema("{not-valid-json", &valid).is_err());

        // Deeply nested schema (> MAX_SCHEMA_DEPTH) fails closed cleanly
        let mut deep_schema = json!({ "type": "string" });
        let mut deep_val = json!("leaf");
        for _ in 0..=MAX_SCHEMA_DEPTH + 2 {
            deep_schema = json!({
                "type": "object",
                "properties": { "n": deep_schema }
            });
            deep_val = json!({ "n": deep_val });
        }
        let deep_schema_str = serde_json::to_string(&deep_schema).unwrap_or_default();
        let depth_err = validate_params_against_schema(&deep_schema_str, &deep_val);
        assert!(depth_err.is_err());
    }

    #[tokio::test]
    async fn execute_http_custom_tool_enforces_scope_ssrf_passive_lock_and_body_cap()
    -> Result<(), Box<dyn std::error::Error>> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let server = tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0_u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let first_line = req.lines().next().unwrap_or("");
                    if first_line.contains("/big") {
                        let body = "A".repeat(MAX_CUSTOM_TOOL_OUTPUT_BYTES + 4096);
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                    } else if first_line.contains("/redirect") {
                        let resp = "HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254/latest/meta-data/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                        let _ = sock.write_all(resp.as_bytes()).await;
                    } else {
                        let body = format!("ok:{first_line}");
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nX-Custom-Test: yes\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                    }
                });
            }
        });

        let ws = crate::runner::EphemeralPluginDir::create(&std::env::temp_dir(), "ct-http")?;
        let tool = CustomToolRecord {
            id: "ct-http-1".to_string(),
            name: "Loopback Probe".to_string(),
            description: "GET loopback endpoint".to_string(),
            kind: "http".to_string(),
            schema_json: r#"{"type":"object","required":["item"],"additionalProperties":false,"properties":{"item":{"type":"string","minLength":1,"maxLength":16}}}"#.to_string(),
            template_json: serde_json::to_string(&CustomToolTemplate {
                method: "GET".to_string(),
                target: format!("http://{addr}/api/{{{{item}}}}"),
                body: String::new(),
            })?,
            enabled: true,
            updated_at_ms: 1,
        };

        let allowed_policy = ScopePolicy::new(vec![addr.to_string()], vec![], true);
        let mut params = BTreeMap::new();
        params.insert("item".to_string(), json!("alpha"));

        // 1. Allowed loopback succeeds
        let res = execute_custom_tool(
            &tool,
            &params,
            &allowed_policy,
            &Upstream::direct(),
            ws.path(),
            5_000,
        )
        .await
        .map_err(std::io::Error::other)?;
        assert_eq!(res.status_code, Some(200));
        assert!(res.stdout.contains("GET /api/alpha"));
        assert_eq!(
            res.headers.get("x-custom-test").map(String::as_str),
            Some("yes")
        );
        assert!(!res.truncated);

        // 2. Schema mismatch fails closed before request
        let mut bad_params = BTreeMap::new();
        bad_params.insert("item".to_string(), json!(""));
        assert!(
            execute_custom_tool(
                &tool,
                &bad_params,
                &allowed_policy,
                &Upstream::direct(),
                ws.path(),
                5_000
            )
            .await
            .is_err()
        );

        // 3. Disallowed / private IP (allow_loopback_lab = false) fails closed via PinnedResolver
        let no_lab_policy = ScopePolicy::new(vec![addr.to_string()], vec![], false);
        assert!(
            execute_custom_tool(
                &tool,
                &params,
                &no_lab_policy,
                &Upstream::direct(),
                ws.path(),
                5_000
            )
            .await
            .is_err()
        );

        // 4. Out-of-scope metadata IP fails closed
        let meta_tool = CustomToolRecord {
            template_json: serde_json::to_string(&CustomToolTemplate {
                method: "GET".to_string(),
                target: "http://169.254.169.254/latest/meta-data/".to_string(),
                body: String::new(),
            })?,
            schema_json: String::new(),
            ..tool.clone()
        };
        assert!(
            execute_custom_tool(
                &meta_tool,
                &BTreeMap::new(),
                &allowed_policy,
                &Upstream::direct(),
                ws.path(),
                5_000
            )
            .await
            .is_err()
        );

        // 5. Redirects are NOT followed (Policy::none)
        let mut redir_params = BTreeMap::new();
        redir_params.insert("item".to_string(), json!("redirect"));
        let redir_res = execute_custom_tool(
            &tool,
            &redir_params,
            &allowed_policy,
            &Upstream::direct(),
            ws.path(),
            5_000,
        )
        .await
        .map_err(std::io::Error::other)?;
        assert_eq!(redir_res.status_code, Some(302));

        // 6. Response body capped at 256 KiB
        let mut big_params = BTreeMap::new();
        big_params.insert("item".to_string(), json!("big"));
        let big_res = execute_custom_tool(
            &tool,
            &big_params,
            &allowed_policy,
            &Upstream::direct(),
            ws.path(),
            5_000,
        )
        .await
        .map_err(std::io::Error::other)?;
        assert_eq!(big_res.stdout.len(), MAX_CUSTOM_TOOL_OUTPUT_BYTES);
        assert!(big_res.truncated);

        // 7. POST blocked under passive_only_lock
        let post_tool = CustomToolRecord {
            template_json: serde_json::to_string(&CustomToolTemplate {
                method: "POST".to_string(),
                target: format!("http://{addr}/api/{{{{item}}}}"),
                body: r#"{"ok":true}"#.to_string(),
            })?,
            ..tool
        };
        let locked_policy = allowed_policy.with_passive_only_lock(true);
        let locked_err = execute_custom_tool(
            &post_tool,
            &params,
            &locked_policy,
            &Upstream::direct(),
            ws.path(),
            5_000,
        )
        .await;
        assert!(locked_err.is_err());

        server.abort();
        Ok(())
    }

    #[tokio::test]
    async fn execute_command_custom_tool_runs_direct_argv_and_blocks_unsafe_or_passive_locked()
    -> Result<(), Box<dyn std::error::Error>> {
        let ws = crate::runner::EphemeralPluginDir::create(&std::env::temp_dir(), "ct-cmd")?;
        let policy = ScopePolicy::new(vec!["127.0.0.1:3000".to_string()], vec![], true);
        let locked_policy = policy.clone().with_passive_only_lock(true);

        // 1. Safe direct argv command succeeds
        let echo_tool = CustomToolRecord {
            id: "ct-cmd-echo".to_string(),
            name: "Safe Echo".to_string(),
            description: "Echo validated label".to_string(),
            kind: "command".to_string(),
            schema_json: r#"{"type":"object","required":["msg"],"additionalProperties":false,"properties":{"msg":{"type":"string","minLength":1,"maxLength":32}}}"#.to_string(),
            template_json: serde_json::to_string(&CustomToolTemplate {
                method: String::new(),
                target: "echo {{msg}}".to_string(),
                body: String::new(),
            })?,
            enabled: true,
            updated_at_ms: 1,
        };
        let mut params = BTreeMap::new();
        params.insert("msg".to_string(), json!("hello-penta"));
        let res = execute_custom_tool(
            &echo_tool,
            &params,
            &policy,
            &Upstream::direct(),
            ws.path(),
            5_000,
        )
        .await
        .map_err(std::io::Error::other)?;
        assert_eq!(res.exit_code, Some(0));
        assert_eq!(res.stdout.trim(), "hello-penta");
        assert!(!res.truncated);

        // 2. Destructive command blocked
        let rm_tool = CustomToolRecord {
            id: "ct-cmd-rm".to_string(),
            schema_json: String::new(),
            template_json: serde_json::to_string(&CustomToolTemplate {
                method: String::new(),
                target: "rm -rf /".to_string(),
                body: String::new(),
            })?,
            ..echo_tool.clone()
        };
        assert!(
            execute_custom_tool(
                &rm_tool,
                &BTreeMap::new(),
                &policy,
                &Upstream::direct(),
                ws.path(),
                5_000
            )
            .await
            .is_err()
        );

        // 3. Shell wrapper (`sh -c`) explicitly forbidden (direct argv only)
        let sh_tool = CustomToolRecord {
            id: "ct-cmd-sh".to_string(),
            schema_json: String::new(),
            template_json: serde_json::to_string(&CustomToolTemplate {
                method: String::new(),
                target: "sh -c 'echo pwn'".to_string(),
                body: String::new(),
            })?,
            ..echo_tool.clone()
        };
        assert!(
            execute_custom_tool(
                &sh_tool,
                &BTreeMap::new(),
                &policy,
                &Upstream::direct(),
                ws.path(),
                5_000
            )
            .await
            .is_err()
        );

        // 4. Compound shell metacharacters rejected
        let compound_tool = CustomToolRecord {
            id: "ct-cmd-pipe".to_string(),
            schema_json: String::new(),
            template_json: serde_json::to_string(&CustomToolTemplate {
                method: String::new(),
                target: "echo a; echo b".to_string(),
                body: String::new(),
            })?,
            ..echo_tool.clone()
        };
        assert!(
            execute_custom_tool(
                &compound_tool,
                &BTreeMap::new(),
                &policy,
                &Upstream::direct(),
                ws.path(),
                5_000
            )
            .await
            .is_err()
        );

        // 5. Active/mutating command blocked under passive_only_lock
        let active_curl_tool = CustomToolRecord {
            id: "ct-cmd-curl-post".to_string(),
            schema_json: String::new(),
            template_json: serde_json::to_string(&CustomToolTemplate {
                method: String::new(),
                target: "curl -X POST -d 'x=1' http://127.0.0.1:3000/api".to_string(),
                body: String::new(),
            })?,
            ..echo_tool.clone()
        };
        assert!(
            execute_custom_tool(
                &active_curl_tool,
                &BTreeMap::new(),
                &locked_policy,
                &Upstream::direct(),
                ws.path(),
                5_000
            )
            .await
            .is_err()
        );

        let sqlmap_tool = CustomToolRecord {
            id: "ct-cmd-sqlmap".to_string(),
            schema_json: String::new(),
            template_json: serde_json::to_string(&CustomToolTemplate {
                method: String::new(),
                target: "sqlmap -u http://127.0.0.1:3000/search?q=1".to_string(),
                body: String::new(),
            })?,
            ..echo_tool
        };
        assert!(
            execute_custom_tool(
                &sqlmap_tool,
                &BTreeMap::new(),
                &locked_policy,
                &Upstream::direct(),
                ws.path(),
                5_000
            )
            .await
            .is_err()
        );

        Ok(())
    }
}

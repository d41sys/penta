//! Tauri v2 native IPC bridge linking all pure-Rust `penta-*` crates directly in-process.
//!
//! Zero localhost HTTP API port, zero JWT in JS storage, zero CORS surface.
//! Streams live PTY bytes (`pty://output`) and EventBus notifications (`penta://event`) over
//! private native IPC.

use penta_core::HeaderList;
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, LazyLock};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use penta_agent::{
    AssessmentReport, AuthRole, AutonomousConfig, AutonomousRunSummary, BreakerRegistry,
    BreakerStatus, CANONICAL_COVERAGE_OUTCOMES, CoverageOutcome, CredentialVault, KnowledgeEntry,
    LlmPool, LlmPoolEntry, LlmProviderKind, MentorCard, MentorLens, ModelProfile, PlaybookSkill,
    ScanFormat, ScanIngestionReport, SideQuestionExchange, SideQuestionResponse,
    answer_side_question, compute_finding_fingerprint, ingest_scan_output, list_playbook_skills,
    run_autonomous_loop, run_two_phase_assessment, save_playbook_skill, search_knowledge,
};
use penta_core::{
    Actor, AlertChannelConfig, AlertDeliveryRecord, AlertSnapshot, ApprovalRuleRecord,
    ArchiveSummary, AssetInterceptRuleRecord, AssetKind, AssetNode, AuditTemplateRecord,
    AuthMacroRecord, BlobGcReport, BlobStore, CommandAuditRecord, CoverageEntryRecord,
    CustomToolRecord, EventBus, EventKind, ExplorationKind, ExplorationNode, ExplorationStatus,
    FindingEvidenceRecord, FindingRecord, FindingRetestRecord, FindingTriageRecord, GraphSnapshot,
    HoneytokenRow, HypothesisRecord, IntegrityReport, LlmTurnRecord, LuauHookRecord,
    PassiveAlertRecord, RsiLessonRecord, SearchableAsset, SessionCookieRecord, SiteMapHost,
    SseEventRecord, TaskGoalRecord, TrafficRecord, TrafficSearchHit, WebSocketFrameRecord,
    WorkspaceEvent, WorkspaceLayout, WorkspaceStore, build_site_map, enrich_findings,
    export_executive_report_html, export_findings_csv, export_findings_json,
    export_findings_markdown, export_findings_sarif, export_traffic_har, export_workspace_archive,
    filter_assets_dsl, load_manifest, render_alert_payload, restore_workspace_archive,
};
use penta_lab::{LabScenario, RunningLab, STARTER_LABS, start_practice_lab};
use penta_plugins::{
    CustomToolDryRunResult, CustomToolTemplate, DomainSuiteMeta, PluginManifest, PluginRegistry,
    RemoteMcpCallResult, RemoteMcpProbeResult, RemoteMcpServerConfig, Tier0ProbeResult,
    call_remote_mcp_tool, dry_run_custom_tool, probe_remote_mcp_tools, run_luau_http_hook,
    run_tier0_http_probe,
};
use penta_policy::{
    ActionRisk, AssessmentIdentity, EgressPacer, HostPaceStats, NoiseProfile, NoiseProfileSpec,
    PolicyDecision, SandboxProfile, ScopePolicy, ScopeRule, WorkspaceRoot, parse_shell_commands,
    run_sandboxed_command, validate_always_allow_prefix,
};
use penta_proxy::{
    ApiImportResult, AssetEnrichmentResult, AttackContext, AttackControl, AuthMacroOutcome,
    DiffResult, EntropyReport, InterceptResolution, InterceptResolveError, IntruderAttack,
    IntruderPreview, IntruderRow, IntruderRunResult, JwtInspectionResult, PendingIntercept,
    ProxyConfig, ProxyStartOptions, ReplayOptions, ReplayRequest, ReplayResponse, RoleDiffResult,
    RunningOastCatcher, RunningProxy, RunningSocks5Proxy, SnippetLang, TemplateEvalResult,
    ToolSource, analyze_token_samples, builtin_intruder_presets, compute_text_diff,
    decode_body_for_text, diff_role_replay, dispatch_alert_channel, dispatch_matching_alerts,
    enrich_asset_target, evaluate_yaml_template, execute_auth_macro, generate_request_snippet,
    import_api_schema, inspect_jwt, parse_yaml_template, preview_intruder_attack, replay_request,
    run_intruder_attack, sample_audit_template_yaml, start_proxy_with_options, start_socks5_proxy,
};
use penta_pty::{PtyConfig, PtySession};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tauri::{AppHandle, Emitter};
use tokio::sync::Mutex;

mod acp_cmds;
mod agent_cmds;
mod agent_settings;
mod analysis_cmds;
mod approval_gate;
mod authz_cmds;
mod collaborator_cmds;
mod extensibility_cmds;
mod font_cmds;
mod history_cmds;
mod intercept_cmds;
mod issues_cmds;
mod jwt_cmds;
mod organizer_cmds;
mod poc_cmds;
mod proxy_cmds;
mod proxy_pipeline;
mod repeater_cmds;
mod rest_api;
mod rewrite_cmds;
mod scan_cmds;
mod target_cmds;
mod testing_browser;
mod workspace_catalog;
mod ws_cmds;

use workspace_catalog::{
    DesktopWorkspace, WorkspaceCatalog, create_workspace_dir, desktop_config_path,
    require_empty_dir,
};

const MAX_PTY_SCROLLBACK_BYTES: usize = 131_072;
const MAX_PTY_SESSIONS: usize = 16;
const MAX_PTY_WRITE_BYTES: usize = 64 * 1024;
const MAX_WORKSPACE_FILE_BYTES: usize = 4 * 1024 * 1024;
const MAX_IPC_LIST_LIMIT: usize = 2_000;
const MAX_AGENT_STREAM_CHUNK_CHARS: usize = 240;
const MAX_AGENT_STREAM_SUMMARY_CHARS: usize = 512;
const MAX_CUSTOM_TOOL_OUTPUT_BYTES: usize = 256 * 1024;
const MAX_CUSTOM_TOOL_NAME_LEN: usize = 64;
const CUSTOM_TOOL_TIMEOUT_SECS: u64 = 30;

pub const AGENT_STREAM_EVENT: &str = "penta://agent-stream";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AgentStreamPayload {
    pub run_id: String,
    pub kind: String,
    pub delta: Option<String>,
    pub tool_name: Option<String>,
    pub summary: Option<String>,
    pub error: Option<String>,
    pub provider: Option<String>,
}

fn is_token_boundary_prev(prev: Option<char>) -> bool {
    match prev {
        None => true,
        Some(c) => !(c.is_ascii_alphanumeric() || c == '_'),
    }
}

fn is_bearer_token_char(c: char) -> bool {
    !c.is_whitespace() && !matches!(c, '"' | '\'' | ',' | ';' | ')' | ']' | '}' | '<' | '>')
}

fn is_secret_token_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.')
}

fn scrub_bearer_tokens(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut idx = 0;
    let mut prev: Option<char> = None;

    while idx < input.len() {
        let rest = &input[idx..];
        if is_token_boundary_prev(prev)
            && rest.len() > 6
            && rest.is_char_boundary(6)
            && rest[..6].eq_ignore_ascii_case("bearer")
        {
            let after_word = &rest[6..];
            let ws_len: usize = after_word
                .chars()
                .take_while(|c| *c == ' ' || *c == '\t')
                .map(char::len_utf8)
                .sum();
            if ws_len > 0 {
                let token_start = 6 + ws_len;
                let token_rest = &rest[token_start..];
                let token_len: usize = token_rest
                    .chars()
                    .take_while(|c| is_bearer_token_char(*c))
                    .map(char::len_utf8)
                    .sum();
                if token_len > 0 && !token_rest.starts_with("[REDACTED") {
                    out.push_str(&rest[..6]);
                    out.push(' ');
                    out.push_str("[REDACTED]");
                    idx += token_start + token_len;
                    prev = Some(']');
                    continue;
                }
            }
        }

        if let Some(ch) = rest.chars().next() {
            out.push(ch);
            idx += ch.len_utf8();
            prev = Some(ch);
        } else {
            break;
        }
    }

    out
}

fn scrub_prefixed_secret_tokens(input: &str) -> String {
    const PREFIXES: &[(&str, bool)] = &[
        ("github_pat_", false),
        ("sk-", false),
        ("ghp_", false),
        ("gho_", false),
        ("ghs_", false),
        ("AKIA", true),
        ("ASIA", true),
    ];

    let mut out = String::with_capacity(input.len());
    let mut idx = 0;
    let mut prev: Option<char> = None;

    while idx < input.len() {
        let rest = &input[idx..];
        let mut matched_len: Option<usize> = None;
        if is_token_boundary_prev(prev) {
            for &(prefix, upper_alnum_only) in PREFIXES {
                if let Some(tail) = rest.strip_prefix(prefix) {
                    let tail_len: usize = tail
                        .chars()
                        .take_while(|c| {
                            if upper_alnum_only {
                                c.is_ascii_uppercase() || c.is_ascii_digit()
                            } else {
                                is_secret_token_char(*c)
                            }
                        })
                        .map(char::len_utf8)
                        .sum();
                    if tail_len >= 4 {
                        matched_len = Some(prefix.len() + tail_len);
                        break;
                    }
                }
            }
        }

        if let Some(len) = matched_len {
            out.push_str("[REDACTED]");
            idx += len;
            prev = Some(']');
            continue;
        }

        if let Some(ch) = rest.chars().next() {
            out.push(ch);
            idx += ch.len_utf8();
            prev = Some(ch);
        } else {
            break;
        }
    }

    out
}

fn redact_stream_credentials(text: &str) -> String {
    let (scanner_redacted, _) = penta_protect::SecretScanner::new().redact_text_for_export(text);
    let bearer_scrubbed = scrub_bearer_tokens(&scanner_redacted);
    scrub_prefixed_secret_tokens(&bearer_scrubbed)
}

#[must_use]
pub fn sanitize_stream_text(text: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let redacted = redact_stream_credentials(text);
    redacted.chars().take(max_chars).collect()
}

#[must_use]
pub fn chunk_agent_stream_tokens(
    run_id: &str,
    provider: Option<&str>,
    text: &str,
    chunk_chars: usize,
) -> Vec<AgentStreamPayload> {
    let redacted = redact_stream_credentials(text);
    let step = chunk_chars.max(1);
    let provider_owned = provider.map(ToOwned::to_owned);
    let mut payloads = Vec::new();
    let mut chars = redacted.chars().peekable();

    while chars.peek().is_some() {
        let chunk: String = chars.by_ref().take(step).collect();
        if !chunk.is_empty() {
            payloads.push(AgentStreamPayload {
                run_id: run_id.to_string(),
                kind: "token".to_string(),
                delta: Some(chunk),
                tool_name: None,
                summary: None,
                error: None,
                provider: provider_owned.clone(),
            });
        }
    }

    let chunk_count = payloads.len();
    payloads.push(AgentStreamPayload {
        run_id: run_id.to_string(),
        kind: "done".to_string(),
        delta: None,
        tool_name: None,
        summary: Some(format!("Streamed {chunk_count} token chunk(s).")),
        error: None,
        provider: provider_owned,
    });
    payloads
}

fn emit_agent_stream(app: &AppHandle, payload: &AgentStreamPayload) {
    let _ = app.emit(AGENT_STREAM_EVENT, payload);
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CustomToolExecutionResult {
    pub tool_name: String,
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub duration_ms: u64,
    pub truncated: bool,
}

struct CustomToolExecContext<'a> {
    workspace_dir: &'a Path,
    store: &'a WorkspaceStore,
    blobs: &'a BlobStore,
    bus: &'a EventBus,
    scope: &'a ScopePolicy,
    pacer: &'a EgressPacer,
    proxy_url: Option<&'a str>,
}

struct ValidatedCustomTool {
    canonical_workspace: PathBuf,
    record: CustomToolRecord,
    template: CustomToolTemplate,
    dry_run: CustomToolDryRunResult,
    command_argv: Option<(String, Vec<String>)>,
    /// Saved approval rules and the shell policy; `RequireApproval` runs only once approved.
    decision: PolicyDecision,
    /// What the rules matched and the command audit records.
    policy_subject: String,
}

/// The stricter of two decisions: Deny, then RequireApproval, then Allow.
fn stricter(a: PolicyDecision, b: PolicyDecision) -> PolicyDecision {
    match (&a, &b) {
        (PolicyDecision::Deny { .. }, _) => a,
        (_, PolicyDecision::Deny { .. }) => b,
        (PolicyDecision::RequireApproval { .. }, _) => a,
        _ => b,
    }
}

fn validate_custom_tool_name(tool_name: &str) -> Result<(), String> {
    if tool_name.is_empty() || tool_name.len() > MAX_CUSTOM_TOOL_NAME_LEN {
        return Err(format!(
            "invalid custom tool name '{tool_name}': must be 1..={MAX_CUSTOM_TOOL_NAME_LEN} chars matching [a-z0-9_-]"
        ));
    }
    if !tool_name
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
    {
        return Err(format!(
            "invalid custom tool name '{tool_name}': only lowercase ASCII letters, digits, '_' and '-' are permitted"
        ));
    }
    Ok(())
}

fn resolve_workspace_root(
    workspace_dir: &Path,
    requested_path: Option<&str>,
) -> Result<PathBuf, String> {
    let ws_meta = std::fs::symlink_metadata(workspace_dir)
        .map_err(|e| format!("workspace root is not accessible: {e}"))?;
    if ws_meta.file_type().is_symlink() {
        return Err("refused symlink workspace root".to_string());
    }
    if !ws_meta.is_dir() {
        return Err("workspace root is not a directory".to_string());
    }
    let canonical_ws = std::fs::canonicalize(workspace_dir)
        .map_err(|e| format!("failed to canonicalize workspace root: {e}"))?;
    WorkspaceRoot::open(&canonical_ws)
        .map_err(|e| format!("failed to confine workspace root: {e}"))?;

    if let Some(raw) = requested_path {
        let req_path = validate_restore_path_str(raw, "workspace")?;
        let req_meta = std::fs::symlink_metadata(&req_path)
            .map_err(|e| format!("workspace path '{raw}' is not accessible: {e}"))?;
        if req_meta.file_type().is_symlink() {
            return Err(format!("refused symlink workspace path '{raw}'"));
        }
        if !req_meta.is_dir() {
            return Err(format!("workspace path '{raw}' is not a directory"));
        }
        let canonical_req = std::fs::canonicalize(&req_path)
            .map_err(|e| format!("failed to canonicalize workspace path '{raw}': {e}"))?;
        if canonical_req != canonical_ws {
            return Err(format!(
                "refused workspace path '{raw}' outside active workspace root"
            ));
        }
    }

    Ok(canonical_ws)
}

fn is_custom_tool_explicitly_passive(tool: &CustomToolRecord) -> bool {
    for raw in [&tool.schema_json, &tool.template_json] {
        if let Ok(Value::Object(map)) = serde_json::from_str::<Value>(raw)
            && (map.get("read_only").and_then(Value::as_bool) == Some(true)
                || map.get("readOnly").and_then(Value::as_bool) == Some(true)
                || map.get("passive").and_then(Value::as_bool) == Some(true)
                || map.get("risk").and_then(Value::as_str).is_some_and(|r| {
                    r.eq_ignore_ascii_case("passive") || r.eq_ignore_ascii_case("read_only")
                }))
        {
            return true;
        }
    }
    false
}

fn json_value_matches_schema_type(val: &Value, expected: &str) -> bool {
    match expected {
        "string" => val.is_string(),
        "boolean" => val.is_boolean(),
        "array" => val.is_array(),
        "object" => val.is_object(),
        "null" => val.is_null(),
        "number" => val.is_number(),
        "integer" => val.is_i64() || val.is_u64(),
        _ => false,
    }
}

fn validate_custom_tool_arguments(
    schema_json: &str,
    arguments: &Value,
) -> Result<BTreeMap<String, Value>, String> {
    let arg_obj = arguments
        .as_object()
        .ok_or_else(|| "custom tool arguments must be a JSON object".to_string())?;

    let trimmed_schema = schema_json.trim();
    let schema_val: Value = if trimmed_schema.is_empty() {
        json!({})
    } else {
        serde_json::from_str(trimmed_schema)
            .map_err(|e| format!("invalid custom tool JSON schema: {e}"))?
    };

    if let Some(schema_obj) = schema_val.as_object() {
        if let Some(required) = schema_obj.get("required").and_then(Value::as_array) {
            for req in required {
                if let Some(key) = req.as_str()
                    && !arg_obj.get(key).is_some_and(|v| !v.is_null())
                {
                    return Err(format!("missing required custom tool argument '{key}'"));
                }
            }
        }

        let props = schema_obj.get("properties").and_then(Value::as_object);
        if schema_obj
            .get("additionalProperties")
            .and_then(Value::as_bool)
            == Some(false)
        {
            for key in arg_obj.keys() {
                if !props.is_some_and(|p| p.contains_key(key)) {
                    return Err(format!(
                        "unexpected custom tool argument '{key}' (additionalProperties is false)"
                    ));
                }
            }
        }

        if let Some(props_map) = props {
            for (key, prop_schema) in props_map {
                let Some(val) = arg_obj.get(key) else {
                    continue;
                };
                let Some(ps) = prop_schema.as_object() else {
                    continue;
                };
                if let Some(type_val) = ps.get("type") {
                    let type_ok = match type_val {
                        Value::String(t) => json_value_matches_schema_type(val, t),
                        Value::Array(arr) => arr
                            .iter()
                            .filter_map(Value::as_str)
                            .any(|t| json_value_matches_schema_type(val, t)),
                        _ => true,
                    };
                    if !type_ok {
                        return Err(format!(
                            "custom tool argument '{key}' does not match schema type {type_val}"
                        ));
                    }
                }
                if let Some(enum_vals) = ps.get("enum").and_then(Value::as_array)
                    && !enum_vals.iter().any(|allowed| allowed == val)
                {
                    return Err(format!(
                        "custom tool argument '{key}' is not in allowed enum values"
                    ));
                }
                if let Some(s) = val.as_str() {
                    if let Some(min_len) = ps.get("minLength").and_then(Value::as_u64)
                        && (s.chars().count() as u64) < min_len
                    {
                        return Err(format!(
                            "custom tool argument '{key}' length is below minLength {min_len}"
                        ));
                    }
                    if let Some(max_len) = ps.get("maxLength").and_then(Value::as_u64)
                        && (s.chars().count() as u64) > max_len
                    {
                        return Err(format!(
                            "custom tool argument '{key}' length exceeds maxLength {max_len}"
                        ));
                    }
                }
                if let Some(num) = val.as_f64() {
                    if let Some(min_v) = ps.get("minimum").and_then(Value::as_f64)
                        && num < min_v
                    {
                        return Err(format!(
                            "custom tool argument '{key}' is below minimum {min_v}"
                        ));
                    }
                    if let Some(max_v) = ps.get("maximum").and_then(Value::as_f64)
                        && num > max_v
                    {
                        return Err(format!(
                            "custom tool argument '{key}' exceeds maximum {max_v}"
                        ));
                    }
                }
            }
        }
    }

    let mut params = BTreeMap::new();
    for (k, v) in arg_obj {
        params.insert(k.clone(), v.clone());
    }
    Ok(params)
}

fn cap_output_utf8(raw: &str, max_bytes: usize) -> (String, bool) {
    if raw.len() <= max_bytes {
        return (raw.to_string(), false);
    }
    let mut end = 0;
    for (idx, ch) in raw.char_indices() {
        let next = idx + ch.len_utf8();
        if next > max_bytes {
            break;
        }
        end = next;
    }
    (raw[..end].to_string(), true)
}

fn is_forbidden_shell_interpreter(program: &str) -> bool {
    let base = program
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(program)
        .to_ascii_lowercase();
    let trimmed = base.strip_suffix(".exe").unwrap_or(&base);
    matches!(
        trimmed,
        "sh" | "bash" | "zsh" | "dash" | "fish" | "ksh" | "csh" | "cmd" | "powershell" | "pwsh"
    )
}

fn validate_command_arg_scalar(key: &str, val: &Value) -> Result<String, String> {
    let scalar = match val {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => b.to_string(),
        Value::Null | Value::Array(_) | Value::Object(_) => {
            return Err(format!(
                "custom command tool argument '{key}' must be a scalar string, number, or boolean"
            ));
        }
    };
    if scalar.chars().any(|c| {
        c.is_control()
            || c.is_whitespace()
            || matches!(
                c,
                '\0' | '\r'
                    | '\n'
                    | '\t'
                    | ' '
                    | ';'
                    | '|'
                    | '&'
                    | '$'
                    | '`'
                    | '('
                    | ')'
                    | '<'
                    | '>'
                    | '{'
                    | '}'
                    | '\''
                    | '"'
                    | '\\'
                    | '#'
            )
    }) {
        return Err(format!(
            "custom command tool argument '{key}' contains disallowed whitespace, control, or shell metacharacters"
        ));
    }
    Ok(scalar)
}

fn quote_for_policy_eval(token: &str) -> String {
    if token.is_empty()
        || token.chars().any(|c| {
            c.is_whitespace()
                || matches!(
                    c,
                    '\'' | '"' | '\\' | '$' | '`' | ';' | '|' | '&' | '<' | '>' | '(' | ')' | '#'
                )
        })
    {
        format!("'{}'", token.replace('\'', "'\\''"))
    } else {
        token.to_string()
    }
}

fn render_validated_custom_command(
    tool_name: &str,
    template_target: &str,
    params: &BTreeMap<String, Value>,
) -> Result<(String, Vec<String>, String), String> {
    let parsed = parse_shell_commands(template_target)
        .map_err(|e| format!("failed to parse custom tool command template '{tool_name}': {e}"))?;
    if parsed.len() != 1 {
        return Err(format!(
            "custom command tool '{tool_name}' template must parse to a single simple command (found {})",
            parsed.len()
        ));
    }
    let Some(cmd) = parsed.into_iter().next() else {
        return Err(format!(
            "custom command tool '{tool_name}' template resolved to empty command"
        ));
    };
    if cmd.program.is_empty() || cmd.program.contains("{{") || cmd.program.contains("}}") {
        return Err(format!(
            "custom command tool '{tool_name}' program must be a static executable without template placeholders"
        ));
    }
    if is_forbidden_shell_interpreter(&cmd.program) {
        return Err(format!(
            "custom command tool '{tool_name}' cannot execute shell interpreter '{}'",
            cmd.program
        ));
    }

    let mut safe_params = BTreeMap::new();
    for (key, val) in params {
        safe_params.insert(key.clone(), validate_command_arg_scalar(key, val)?);
    }

    let mut rendered_args = Vec::with_capacity(cmd.args.len());
    for token in &cmd.args {
        let mut rendered = token.clone();
        for (key, val) in &safe_params {
            let placeholder = format!("{{{{{key}}}}}");
            if token == &placeholder && val.starts_with('-') {
                return Err(format!(
                    "custom command tool argument '{key}' cannot start with '-' in standalone argument position"
                ));
            }
            if rendered.contains(&placeholder) {
                rendered = rendered.replace(&placeholder, val);
            }
        }
        if rendered.contains("{{") || rendered.contains("}}") {
            return Err(format!(
                "custom command tool '{tool_name}' has unresolved placeholder in argument '{rendered}'"
            ));
        }
        rendered_args.push(rendered);
    }

    let mut policy_parts = Vec::with_capacity(1 + rendered_args.len());
    policy_parts.push(quote_for_policy_eval(&cmd.program));
    for arg in &rendered_args {
        policy_parts.push(quote_for_policy_eval(arg));
    }
    let rendered_for_policy = policy_parts.join(" ");

    Ok((cmd.program, rendered_args, rendered_for_policy))
}

fn validate_custom_tool_execution(
    workspace_dir: &Path,
    store: &WorkspaceStore,
    scope: &ScopePolicy,
    tool_name: &str,
    arguments: &Value,
    requested_workspace_path: Option<&str>,
) -> Result<ValidatedCustomTool, String> {
    let canonical_workspace = resolve_workspace_root(workspace_dir, requested_workspace_path)?;
    validate_custom_tool_name(tool_name)?;

    let tools = store.list_custom_tools().map_err(|e| e.to_string())?;
    let record = tools
        .into_iter()
        .find(|t| t.id == tool_name || t.name == tool_name)
        .ok_or_else(|| format!("custom tool '{tool_name}' not found"))?;
    if !record.enabled {
        return Err(format!("custom tool '{tool_name}' is disabled"));
    }

    let template: CustomToolTemplate = serde_json::from_str(&record.template_json)
        .map_err(|e| format!("invalid custom tool template JSON for '{tool_name}': {e}"))?;

    if scope.passive_only_lock() {
        if !is_custom_tool_explicitly_passive(&record) {
            return Err(format!(
                "passive_only_lock is active (NIST SP 800-82 safety lock): custom tool '{tool_name}' denied because it is not explicitly marked read-only/passive"
            ));
        }
        if record.kind.eq_ignore_ascii_case("http")
            && !matches!(
                template.method.to_ascii_uppercase().as_str(),
                "GET" | "HEAD" | "OPTIONS"
            )
        {
            return Err(format!(
                "passive_only_lock is active (NIST SP 800-82 safety lock): custom HTTP tool '{tool_name}' method '{}' is not read-only",
                template.method
            ));
        }
    }

    let params = validate_custom_tool_arguments(&record.schema_json, arguments)?;

    let (command_argv, policy_subject) = if record.kind.eq_ignore_ascii_case("command") {
        let (program, args, rendered_for_policy) =
            render_validated_custom_command(tool_name, &template.target, &params)?;
        (Some((program, args)), rendered_for_policy)
    } else if record.kind.eq_ignore_ascii_case("http") {
        (None, String::new())
    } else {
        return Err(format!(
            "unsupported custom tool kind '{}' for '{tool_name}'",
            record.kind
        ));
    };

    let dry_run = dry_run_custom_tool(&record.kind, &template, &params, scope);
    let dry_run_decision = match dry_run.policy_decision.as_str() {
        "allow" => PolicyDecision::Allow,
        // A command the shell policy asks about can run once the operator approves it.
        "ask" if command_argv.is_some() => PolicyDecision::RequireApproval {
            reason: dry_run.policy_reason.clone(),
        },
        _ => {
            return Err(format!(
                "custom tool '{tool_name}' blocked by policy ({}): {}",
                dry_run.policy_decision, dry_run.policy_reason
            ));
        }
    };

    let (decision, policy_subject) = if command_argv.is_some() {
        let decision = approval_gate::decide_command(store, &policy_subject);
        (decision, policy_subject)
    } else {
        validate_outbound_endpoint_against_scope(&dry_run.rendered_target, scope, "custom tool")?;
        let input = json!({ "url": dry_run.rendered_target, "arguments": arguments }).to_string();
        let decision = approval_gate::decide_tool_call(store, &record.name, &input)
            .unwrap_or(PolicyDecision::Allow);
        (
            decision,
            approval_gate::tool_call_subject(&record.name, &input),
        )
    };

    Ok(ValidatedCustomTool {
        canonical_workspace,
        record,
        template,
        dry_run,
        command_argv,
        decision: stricter(dry_run_decision, decision),
        policy_subject,
    })
}

/// Run a saved custom tool. A tool the approval rules ask about runs only with `approved`
/// (the operator confirmed it); every run attempt lands in the command audit.
async fn execute_custom_tool_in_workspace(
    ctx: &CustomToolExecContext<'_>,
    tool_name: &str,
    arguments: &Value,
    requested_workspace_path: Option<&str>,
    approved: bool,
) -> Result<CustomToolExecutionResult, String> {
    let validated = validate_custom_tool_execution(
        ctx.workspace_dir,
        ctx.store,
        ctx.scope,
        tool_name,
        arguments,
        requested_workspace_path,
    )?;
    let decision = match validated.decision {
        PolicyDecision::RequireApproval { .. } if approved => PolicyDecision::Allow,
        other => other,
    };
    approval_gate::audit(
        ctx.store,
        validated.policy_subject.clone(),
        Some(&decision),
        "custom_tool",
    );
    match decision {
        PolicyDecision::Allow => {}
        PolicyDecision::RequireApproval { reason } => {
            return Err(format!(
                "custom tool '{tool_name}' needs your approval: {reason}"
            ));
        }
        PolicyDecision::Deny { reason } => {
            return Err(format!(
                "custom tool '{tool_name}' blocked by policy (deny): {reason}"
            ));
        }
    }

    if validated.record.kind.eq_ignore_ascii_case("http") {
        if let Ok((host, _)) = parse_http_endpoint_host_and_port(&validated.dry_run.rendered_target)
        {
            ctx.pacer.acquire(&host).await;
        }
        let started = Instant::now();
        let req = ReplayRequest {
            method: validated.template.method,
            url: validated.dry_run.rendered_target,
            headers: HeaderList::new(),
            body: validated.dry_run.rendered_body.into_bytes(),
        };
        let resp = replay_request(&req, ctx.scope, ctx.store, Some(ctx.blobs), Some(ctx.bus))
            .await
            .map_err(|e| e.to_string())?;
        let raw_stdout = format!("HTTP {}\n{}", resp.status_code, resp.body_utf8);
        let (stdout, truncated) = cap_output_utf8(&raw_stdout, MAX_CUSTOM_TOOL_OUTPUT_BYTES);
        let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(resp.duration_ms);
        return Ok(CustomToolExecutionResult {
            tool_name: tool_name.to_string(),
            exit_code: 0,
            stdout,
            stderr: String::new(),
            duration_ms,
            truncated,
        });
    }

    let Some((program, args)) = validated.command_argv else {
        return Err(format!(
            "custom command tool '{tool_name}' missing validated argv"
        ));
    };

    let mut profile = SandboxProfile::for_workspace(
        validated.canonical_workspace,
        ctx.proxy_url.map(ToOwned::to_owned),
    );
    profile.allow_network = !ctx.scope.passive_only_lock();
    profile.timeout_secs = CUSTOM_TOOL_TIMEOUT_SECS;
    profile.max_output_bytes = MAX_CUSTOM_TOOL_OUTPUT_BYTES;

    let outcome = run_sandboxed_command(&program, &args, &profile)
        .await
        .map_err(|e| format!("custom tool '{tool_name}' execution failed: {e}"))?;
    let (stdout, out_trunc) = cap_output_utf8(&outcome.stdout, MAX_CUSTOM_TOOL_OUTPUT_BYTES);
    let (stderr, err_trunc) = cap_output_utf8(&outcome.stderr, MAX_CUSTOM_TOOL_OUTPUT_BYTES);
    Ok(CustomToolExecutionResult {
        tool_name: tool_name.to_string(),
        exit_code: outcome.exit_code,
        stdout,
        stderr,
        duration_ms: outcome.duration_ms,
        truncated: outcome.truncated || out_trunc || err_trunc,
    })
}

const fn clamp_ipc_limit(limit: usize, max_limit: usize) -> usize {
    if limit > max_limit { max_limit } else { limit }
}

fn validate_pty_session_capacity(current_sessions: usize) -> Result<(), String> {
    if current_sessions >= MAX_PTY_SESSIONS {
        return Err(format!(
            "maximum concurrent PTY sessions ({MAX_PTY_SESSIONS}) reached; close an existing terminal before opening another"
        ));
    }
    Ok(())
}

fn validate_pty_write_size(byte_len: usize) -> Result<(), String> {
    if byte_len > MAX_PTY_WRITE_BYTES {
        return Err(format!(
            "PTY write payload ({byte_len} bytes) exceeds maximum allowed size of {MAX_PTY_WRITE_BYTES} bytes"
        ));
    }
    Ok(())
}

fn validate_workspace_file_size(byte_len: usize) -> Result<(), String> {
    if byte_len > MAX_WORKSPACE_FILE_BYTES {
        return Err(format!(
            "workspace file payload ({byte_len} bytes) exceeds maximum allowed size of {MAX_WORKSPACE_FILE_BYTES} bytes"
        ));
    }
    Ok(())
}

fn validate_loopback_listen_addr(listen_addr: &str) -> Result<SocketAddr, String> {
    let parsed: SocketAddr = listen_addr
        .trim()
        .parse()
        .map_err(|e| format!("invalid loopback listen address '{listen_addr}': {e}"))?;
    if !parsed.ip().is_loopback() {
        return Err(format!(
            "refused non-loopback proxy listen address '{listen_addr}': only loopback addresses are permitted"
        ));
    }
    Ok(parsed)
}

fn is_reserved_workspace_segment(segment: &str, is_first: bool) -> bool {
    let lower = segment.to_ascii_lowercase();
    if is_first && lower == "blobs" {
        return true;
    }
    lower == "penta.yaml"
        || lower.starts_with(".penta-vault")
        || lower.ends_with(".db")
        || lower.ends_with("-wal")
        || lower.ends_with("-shm")
        || lower.ends_with("-journal")
        || lower.contains(".db-")
        || lower.ends_with(".sqlite")
        || lower.contains(".sqlite-")
}

fn validate_workspace_user_rel_path(rel_path: &str) -> Result<PathBuf, String> {
    if rel_path.is_empty() {
        return Err("refused empty workspace path".to_string());
    }
    if rel_path.trim() != rel_path {
        return Err("refused workspace path with leading or trailing whitespace".to_string());
    }
    if rel_path.chars().any(|c| c.is_control() || c == '\0') {
        return Err("refused workspace path containing control or NUL characters".to_string());
    }
    if rel_path.contains('\\') {
        return Err("refused workspace path containing backslashes".to_string());
    }
    if rel_path.starts_with('/') || rel_path.ends_with('/') || rel_path.contains("//") {
        return Err("refused absolute or non-canonical workspace path".to_string());
    }

    let raw_segments: Vec<&str> = rel_path.split('/').collect();
    if let Some(first) = raw_segments.first() {
        let bytes = first.as_bytes();
        if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
            return Err("refused drive-prefixed workspace path".to_string());
        }
    }
    for (idx, seg) in raw_segments.iter().enumerate() {
        if seg.is_empty() || *seg == "." || *seg == ".." {
            return Err(format!(
                "refused non-normal workspace path component '{seg}'"
            ));
        }
        if is_reserved_workspace_segment(seg, idx == 0) {
            return Err(format!(
                "refused reserved internal workspace path '{rel_path}'"
            ));
        }
    }

    let mut clean = PathBuf::new();
    for comp in Path::new(rel_path).components() {
        match comp {
            Component::Normal(seg) => {
                let s = seg
                    .to_str()
                    .ok_or_else(|| "refused non-UTF-8 workspace path".to_string())?;
                clean.push(s);
            }
            Component::Prefix(_)
            | Component::RootDir
            | Component::CurDir
            | Component::ParentDir => {
                return Err(format!("refused non-normal workspace path '{rel_path}'"));
            }
        }
    }
    if clean.as_os_str().is_empty() {
        return Err("refused empty workspace path".to_string());
    }
    Ok(clean)
}

fn delete_workspace_user_file(workspace_dir: &Path, rel_path: &str) -> Result<bool, String> {
    let clean_rel = validate_workspace_user_rel_path(rel_path)?;
    let canonical_root = std::fs::canonicalize(workspace_dir)
        .map_err(|e| format!("failed to resolve workspace root: {e}"))?;

    let components: Vec<_> = clean_rel.components().collect();
    let mut current = canonical_root.clone();
    for (idx, comp) in components.iter().enumerate() {
        current.push(comp.as_os_str());
        let meta = match std::fs::symlink_metadata(&current) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(e.to_string()),
        };
        if meta.file_type().is_symlink() {
            return Err(format!("refused symlink in workspace path '{rel_path}'"));
        }
        let is_last = idx + 1 == components.len();
        if !is_last {
            if !meta.is_dir() {
                return Err(format!(
                    "workspace path parent is not a directory for '{rel_path}'"
                ));
            }
        } else if !meta.is_file() {
            return Ok(false);
        }
    }

    let parent = current
        .parent()
        .ok_or_else(|| "refused workspace path without parent".to_string())?;
    let canonical_parent = std::fs::canonicalize(parent).map_err(|e| e.to_string())?;
    if !canonical_parent.starts_with(&canonical_root) {
        return Err(format!(
            "refused workspace path outside workspace root '{rel_path}'"
        ));
    }

    let final_meta = match std::fs::symlink_metadata(&current) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e.to_string()),
    };
    if final_meta.file_type().is_symlink() {
        return Err(format!("refused symlink in workspace path '{rel_path}'"));
    }
    if !final_meta.is_file() {
        return Ok(false);
    }

    std::fs::remove_file(&current).map_err(|e| e.to_string())?;
    Ok(true)
}

fn list_workspace_files_in_dir(
    workspace_dir: &Path,
    subpath: Option<&str>,
) -> Result<Vec<WorkspaceFileEntry>, String> {
    let canonical_root = std::fs::canonicalize(workspace_dir)
        .map_err(|e| format!("failed to resolve workspace root: {e}"))?;

    let (target_dir, prefix) = match subpath {
        None | Some("") => (canonical_root.clone(), None),
        Some(rel) => {
            let clean_rel = validate_workspace_user_rel_path(rel)?;
            let mut current = canonical_root.clone();
            for comp in clean_rel.components() {
                current.push(comp.as_os_str());
                let meta = std::fs::symlink_metadata(&current)
                    .map_err(|e| format!("workspace directory '{rel}' not accessible: {e}"))?;
                if meta.file_type().is_symlink() {
                    return Err(format!("refused symlink in workspace path '{rel}'"));
                }
                if !meta.is_dir() {
                    return Err(format!("workspace path '{rel}' is not a directory"));
                }
            }
            let canonical_target = std::fs::canonicalize(&current)
                .map_err(|e| format!("failed to resolve workspace directory '{rel}': {e}"))?;
            if !canonical_target.starts_with(&canonical_root) {
                return Err(format!(
                    "refused workspace path outside workspace root '{rel}'"
                ));
            }
            (canonical_target, Some(rel.to_string()))
        }
    };

    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir(&target_dir) else {
        return Ok(out);
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        let rel_path = match &prefix {
            Some(p) => format!("{p}/{name}"),
            None => name,
        };
        if validate_workspace_user_rel_path(&rel_path).is_err() {
            continue;
        }
        let Ok(meta) = std::fs::symlink_metadata(entry.path()) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        out.push(WorkspaceFileEntry {
            path: rel_path,
            is_dir: meta.is_dir(),
            bytes: meta.len(),
        });
    }
    out.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(out)
}

fn validate_restore_path_str(raw: &str, label: &str) -> Result<PathBuf, String> {
    if raw.is_empty() || raw.trim().is_empty() {
        return Err(format!("refused empty {label} path"));
    }
    if raw.chars().any(|c| c.is_control() || c == '\0') {
        return Err(format!(
            "refused {label} path containing control or NUL characters"
        ));
    }
    let path = PathBuf::from(raw);
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(format!(
            "refused {label} path containing parent traversal ('..')"
        ));
    }
    Ok(path)
}

fn restore_workspace_archive_safe(
    archive_path: &str,
    dest_dir: &str,
) -> Result<ArchiveSummary, String> {
    let archive = validate_restore_path_str(archive_path, "archive")?;
    let dest = validate_restore_path_str(dest_dir, "destination")?;
    if !dest.is_absolute() {
        return Err("Enter an absolute destination directory path.".to_owned());
    }

    let archive_meta = std::fs::symlink_metadata(&archive)
        .map_err(|e| format!("archive path '{archive_path}' is not accessible: {e}"))?;
    if archive_meta.file_type().is_symlink() {
        return Err(format!("refused symlink archive target '{archive_path}'"));
    }
    if !archive_meta.is_file() {
        return Err(format!(
            "archive path '{archive_path}' is not a regular file"
        ));
    }

    match std::fs::symlink_metadata(&dest) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!("refused symlink destination target '{dest_dir}'"));
            }
            if !meta.is_dir() {
                return Err(format!(
                    "destination path '{dest_dir}' exists and is not a directory"
                ));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(format!(
                "destination path '{dest_dir}' is not accessible: {e}"
            ));
        }
    }
    require_empty_dir(&dest)?;

    restore_workspace_archive(&archive, &dest).map_err(|e| e.to_string())
}

fn parse_http_endpoint_host_and_port(raw_url: &str) -> Result<(String, u16), String> {
    let trimmed = raw_url.trim();
    let Some((scheme, rest)) = trimmed.split_once("://") else {
        return Err(format!("malformed endpoint URL '{raw_url}'"));
    };
    let default_port = if scheme.eq_ignore_ascii_case("http") {
        80_u16
    } else if scheme.eq_ignore_ascii_case("https") {
        443_u16
    } else {
        return Err(format!(
            "disallowed URL scheme '{scheme}': only http/https endpoints are permitted"
        ));
    };

    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.is_empty()
        || authority
            .chars()
            .any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(format!("invalid authority in URL '{raw_url}'"));
    }
    let hostport = authority.rsplit_once('@').map_or(authority, |(_, hp)| hp);
    if hostport.is_empty() {
        return Err(format!("missing host in URL '{raw_url}'"));
    }

    if let Some(after_open) = hostport.strip_prefix('[') {
        let Some((ipv6_host, tail)) = after_open.split_once(']') else {
            return Err(format!("unterminated IPv6 host in URL '{raw_url}'"));
        };
        if ipv6_host.is_empty() {
            return Err(format!("empty IPv6 host in URL '{raw_url}'"));
        }
        let port = if tail.is_empty() {
            default_port
        } else if let Some(port_str) = tail.strip_prefix(':') {
            port_str
                .parse::<u16>()
                .map_err(|_| format!("invalid port in URL '{raw_url}'"))?
        } else {
            return Err(format!("invalid host/port syntax in URL '{raw_url}'"));
        };
        Ok((format!("[{}]", ipv6_host.to_ascii_lowercase()), port))
    } else {
        let (host, port) = if let Some((h, port_str)) = hostport.rsplit_once(':') {
            if h.contains(':') {
                return Err(format!("unbracketed IPv6 host in URL '{raw_url}'"));
            }
            let parsed_port = port_str
                .parse::<u16>()
                .map_err(|_| format!("invalid port in URL '{raw_url}'"))?;
            (h, parsed_port)
        } else {
            (hostport, default_port)
        };
        let normalized_host = host.trim_end_matches('.').to_ascii_lowercase();
        if normalized_host.is_empty() {
            return Err(format!("missing host in URL '{raw_url}'"));
        }
        Ok((normalized_host, port))
    }
}

fn host_matches_deny_rule(host: &str, port: u16, raw_rule: &str) -> bool {
    let rule = raw_rule.trim().trim_end_matches('.').to_ascii_lowercase();
    if rule.is_empty() {
        return false;
    }
    let bare_host = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    if let Some(suffix) = rule.strip_prefix("*.") {
        return bare_host == suffix || bare_host.ends_with(&format!(".{suffix}"));
    }
    if rule.starts_with('[') {
        let with_port = format!("{host}:{port}");
        return rule == host || rule == with_port;
    }
    if let Some((rule_host, rule_port)) = rule.rsplit_once(':')
        && !rule_host.contains(':')
        && rule_port.parse::<u16>().is_ok()
    {
        return format!("{bare_host}:{port}") == rule;
    }
    bare_host == rule
}

fn validate_outbound_endpoint_against_scope(
    endpoint_url: &str,
    scope: &ScopePolicy,
    context: &str,
) -> Result<(), String> {
    let (host, port) = parse_http_endpoint_host_and_port(endpoint_url)?;
    if scope
        .deny_hosts()
        .iter()
        .any(|deny| host_matches_deny_rule(&host, port, deny))
    {
        return Err(format!(
            "{context} target '{host}:{port}' matches workspace denylist"
        ));
    }
    Ok(())
}

fn filter_alert_channels_for_scope(
    channels: &[AlertChannelConfig],
    scope: &ScopePolicy,
) -> Vec<AlertChannelConfig> {
    channels
        .iter()
        .filter(|ch| {
            validate_outbound_endpoint_against_scope(&ch.endpoint_url, scope, "alert webhook")
                .is_ok()
        })
        .cloned()
        .collect()
}

async fn dispatch_alerts_for_findings(
    store: &WorkspaceStore,
    scope: &ScopePolicy,
    findings: &[FindingRecord],
) -> Vec<AlertDeliveryRecord> {
    if findings.is_empty() {
        return Vec::new();
    }
    let Ok(Some(ch_raw)) = store.get_kv("alert_channels_json") else {
        return Vec::new();
    };
    let Ok(channels) = serde_json::from_str::<Vec<AlertChannelConfig>>(&ch_raw) else {
        return Vec::new();
    };
    let permitted_channels = filter_alert_channels_for_scope(&channels, scope);
    if permitted_channels.is_empty() {
        return Vec::new();
    }
    let allow_local_webhook = scope.allow_loopback_lab();
    let mut delivered = Vec::new();
    for finding in findings {
        let snap = AlertSnapshot {
            title: finding.title.clone(),
            severity: finding.severity.clone(),
            vuln_class: finding.vuln_class.clone(),
            asset: finding
                .asset_id
                .clone()
                .unwrap_or_else(|| "workspace".to_string()),
            summary: finding.summary.clone(),
        };
        let mut recs =
            dispatch_matching_alerts(&permitted_channels, &snap, allow_local_webhook, store).await;
        delivered.append(&mut recs);
    }
    delivered
}

fn parse_penta_alert_header_line(line: &str) -> Option<(String, String, String, String)> {
    let rest = line.trim().strip_prefix("[Penta · ")?;
    let (sev, after_sev) = rest.split_once("] ")?;
    let (before_on, asset) = after_sev.rsplit_once(" on ")?;
    let (title, vuln_class) = before_on
        .strip_suffix(')')
        .and_then(|s| s.rsplit_once(" ("))?;
    Some((
        sev.trim().to_ascii_lowercase(),
        title.trim().to_string(),
        vuln_class.trim().to_string(),
        asset.trim().to_string(),
    ))
}

fn reconstruct_alert_snapshot_from_delivery(
    delivery: &AlertDeliveryRecord,
    channel: &AlertChannelConfig,
) -> AlertSnapshot {
    let default_sev = if channel.min_severity.trim().is_empty() {
        "high".to_string()
    } else {
        channel.min_severity.clone()
    };

    if let Ok(payload) = serde_json::from_str::<Value>(&delivery.payload_json) {
        if let Some(finding_val) = payload.get("finding")
            && let Ok(snap) = serde_json::from_value::<AlertSnapshot>(finding_val.clone())
        {
            return snap;
        }
        if let Some(embed) = payload.pointer("/embeds/0").and_then(Value::as_object) {
            let title = embed
                .get("title")
                .and_then(Value::as_str)
                .unwrap_or("Retried Penta Alert")
                .to_string();
            let summary = embed
                .get("description")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            let mut severity = default_sev.clone();
            let mut vuln_class = "retry".to_string();
            let mut asset = "workspace".to_string();
            if let Some(fields) = embed.get("fields").and_then(Value::as_array) {
                for field in fields {
                    let name = field
                        .get("name")
                        .and_then(Value::as_str)
                        .unwrap_or_default();
                    let val = field
                        .get("value")
                        .and_then(Value::as_str)
                        .unwrap_or_default();
                    if name.eq_ignore_ascii_case("severity") && !val.is_empty() {
                        severity = val.to_ascii_lowercase();
                    } else if name.eq_ignore_ascii_case("class") && !val.is_empty() {
                        vuln_class = val.to_string();
                    } else if name.eq_ignore_ascii_case("asset") && !val.is_empty() {
                        asset = val.to_string();
                    }
                }
            }
            return AlertSnapshot {
                title,
                severity,
                vuln_class,
                asset,
                summary,
            };
        }

        let header_line = payload
            .get("text")
            .and_then(Value::as_str)
            .and_then(|s| s.lines().next())
            .or_else(|| payload.pointer("/markdown/title").and_then(Value::as_str))
            .or_else(|| {
                payload
                    .pointer("/content/post/en_us/title")
                    .and_then(Value::as_str)
            })
            .or_else(|| {
                payload
                    .pointer("/markdown/content")
                    .and_then(Value::as_str)
                    .and_then(|s| s.lines().next())
                    .map(|s| s.trim_matches('*'))
            });
        if let Some(line) = header_line
            && let Some((severity, title, vuln_class, asset)) = parse_penta_alert_header_line(line)
        {
            let summary = payload
                .pointer("/blocks/0/text/text")
                .and_then(Value::as_str)
                .and_then(|s| s.split_once('\n').map(|(_, tail)| tail.trim().to_string()))
                .or_else(|| {
                    payload.get("text").and_then(Value::as_str).and_then(|s| {
                        s.split_once("\n\n")
                            .map(|(_, tail)| tail.trim().to_string())
                    })
                })
                .unwrap_or_else(|| format!("Retried alert delivery #{}.", delivery.id));
            return AlertSnapshot {
                title,
                severity,
                vuln_class,
                asset,
                summary,
            };
        }
    }

    AlertSnapshot {
        title: format!("Retried Alert Delivery #{}", delivery.id),
        severity: default_sev,
        vuln_class: "retry".to_string(),
        asset: "workspace".to_string(),
        summary: format!(
            "Retry of alert delivery #{} for channel '{}'.",
            delivery.id, channel.name
        ),
    }
}

async fn retry_alert_delivery(
    store: &WorkspaceStore,
    scope: &ScopePolicy,
    delivery_id: i64,
) -> Result<AlertDeliveryRecord, String> {
    let deliveries = store
        .list_alert_deliveries(MAX_IPC_LIST_LIMIT)
        .map_err(|e| e.to_string())?;
    let delivery = deliveries
        .into_iter()
        .find(|d| d.id == delivery_id)
        .ok_or_else(|| format!("alert delivery #{delivery_id} not found"))?;

    let raw_channels = store
        .get_kv("alert_channels_json")
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "no configured alert channels found".to_string())?;
    let channels: Vec<AlertChannelConfig> =
        serde_json::from_str(&raw_channels).map_err(|e| e.to_string())?;
    let channel = channels
        .into_iter()
        .find(|ch| ch.id == delivery.channel_id)
        .ok_or_else(|| {
            format!(
                "configured alert channel '{}' for delivery #{delivery_id} not found",
                delivery.channel_id
            )
        })?;

    validate_outbound_endpoint_against_scope(&channel.endpoint_url, scope, "alert webhook")?;
    let snapshot = reconstruct_alert_snapshot_from_delivery(&delivery, &channel);
    let rec = dispatch_alert_channel(&channel, &snapshot, scope.allow_loopback_lab(), store).await;
    Ok(rec)
}

fn prepare_remote_mcp_server_for_scope(
    mut server: RemoteMcpServerConfig,
    scope: &ScopePolicy,
    active_call: bool,
) -> Result<RemoteMcpServerConfig, String> {
    if active_call && scope.passive_only_lock() {
        return Err(
            "passive_only_lock is active (NIST SP 800-82 safety lock): remote MCP tool invocation denied"
                .to_string(),
        );
    }
    validate_outbound_endpoint_against_scope(&server.endpoint_url, scope, "remote MCP server")?;
    server.allow_local &= scope.allow_loopback_lab();
    Ok(server)
}

fn validate_lab_assessment_target(
    scope: &ScopePolicy,
    active_lab_addr: Option<SocketAddr>,
    base_url: &str,
    scope_host: &str,
) -> Result<(String, ScopePolicy), String> {
    if scope.passive_only_lock() {
        return Err(
            "passive_only_lock is active (NIST SP 800-82 safety lock): active lab assessment denied"
                .to_string(),
        );
    }
    let lab_addr = active_lab_addr.ok_or_else(|| {
        "start the local Practice Lab before running a lab assessment".to_string()
    })?;
    if !lab_addr.ip().is_loopback() {
        return Err("refused non-loopback lab address".to_string());
    }

    let expected_base_url = format!("http://{lab_addr}");
    let expected_addr = lab_addr.to_string();
    let expected_ip = lab_addr.ip().to_string();

    let normalized_base_url = base_url.trim().trim_end_matches('/');
    if !normalized_base_url.eq_ignore_ascii_case(&expected_base_url) {
        return Err(format!(
            "lab assessment target '{base_url}' does not match running loopback lab '{expected_base_url}'"
        ));
    }

    let normalized_scope_host = scope_host.trim();
    if !normalized_scope_host.eq_ignore_ascii_case(&expected_addr)
        && !normalized_scope_host.eq_ignore_ascii_case(&expected_ip)
    {
        return Err(format!(
            "lab assessment scope_host '{scope_host}' does not match running loopback lab '{expected_addr}'"
        ));
    }

    validate_outbound_endpoint_against_scope(&expected_base_url, scope, "lab assessment")?;
    let policy = ScopePolicy::new(vec![expected_addr], scope.deny_hosts().to_vec(), true)
        .with_passive_only_lock(scope.passive_only_lock());
    match policy.evaluate_url(&expected_base_url, ActionRisk::Active) {
        PolicyDecision::Allow => Ok((expected_base_url, policy)),
        PolicyDecision::RequireApproval { reason } | PolicyDecision::Deny { reason } => Err(reason),
    }
}

fn yaml_requests_passive_only_lock(raw_yaml: &str) -> bool {
    raw_yaml.lines().any(|line| {
        let no_comment = line.split('#').next().unwrap_or("");
        let Some((key, val)) = no_comment.split_once(':') else {
            return false;
        };
        key.trim() == "passive_only_lock" && val.trim().eq_ignore_ascii_case("true")
    })
}

fn load_startup_scope_policy(workspace_dir: &Path) -> ScopePolicy {
    let layout = WorkspaceLayout::from_root(workspace_dir);
    if !layout.config_file.is_file() {
        return ScopePolicy::default();
    }
    let Ok(manifest) = load_manifest(&layout) else {
        eprintln!(
            "failed to load workspace manifest '{}'; falling back to fail-closed empty scope",
            layout.config_file.display()
        );
        return ScopePolicy::default();
    };
    let passive_lock = std::fs::read_to_string(&layout.config_file)
        .map(|raw| yaml_requests_passive_only_lock(&raw))
        .unwrap_or(false);
    ScopePolicy::new(
        manifest.scope.allow,
        manifest.scope.deny,
        manifest.scope.allow_loopback_lab,
    )
    .with_passive_only_lock(passive_lock)
}

const DESKTOP_SCOPE_KV: &str = "desktop_scope";

#[derive(Debug, Serialize, Deserialize)]
struct StoredScope {
    allow: Vec<String>,
    deny: Vec<String>,
    allow_loopback_lab: bool,
    #[serde(default)]
    rules: Vec<ScopeRule>,
}

/// Scope saved from Settings wins over `penta.yaml`; the yaml's passive-only lock is kept.
fn load_desktop_scope(workspace_dir: &Path, store: &WorkspaceStore) -> ScopePolicy {
    let base = load_startup_scope_policy(workspace_dir);
    match store
        .get_kv(DESKTOP_SCOPE_KV)
        .ok()
        .flatten()
        .and_then(|raw| serde_json::from_str::<StoredScope>(&raw).ok())
    {
        Some(saved) => rebuild_scope_preserving_safety(
            &base.with_rules(saved.rules),
            saved.allow,
            saved.deny,
            saved.allow_loopback_lab,
        ),
        None => base,
    }
}

/// Persists the operator's scope. The host of a running Practice Lab (`lab_host`) is a guest of
/// this session only: its port is free for any local service after a restart, so it is not saved.
fn save_desktop_scope(
    store: &WorkspaceStore,
    scope: &ScopePolicy,
    lab_host: Option<&str>,
) -> Result<(), String> {
    let saved = StoredScope {
        allow: scope
            .allow_hosts()
            .iter()
            .filter(|host| Some(host.as_str()) != lab_host)
            .cloned()
            .collect(),
        deny: scope.deny_hosts().to_vec(),
        allow_loopback_lab: scope.allow_loopback_lab(),
        rules: scope.rules().to_vec(),
    };
    let raw = serde_json::to_string(&saved).map_err(|e| e.to_string())?;
    store
        .set_kv(DESKTOP_SCOPE_KV, &raw, now_ms())
        .map_err(|e| e.to_string())
}

/// Replace the host lists; the passive-only lock and advanced rules of `current` are kept.
fn rebuild_scope_preserving_safety(
    current: &ScopePolicy,
    allow_hosts: Vec<String>,
    deny_hosts: Vec<String>,
    allow_loopback_lab: bool,
) -> ScopePolicy {
    let clean_allow: Vec<String> = allow_hosts
        .into_iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    let clean_deny: Vec<String> = deny_hosts
        .into_iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    ScopePolicy::new(clean_allow, clean_deny, allow_loopback_lab)
        .with_passive_only_lock(current.passive_only_lock())
        .with_rules(current.rules().to_vec())
}

/// Starting the lab adds its host to the operator's scope; the hosts, deny list, rules and
/// passive-only lock already there are kept, so the proxy keeps recording and intercepting the
/// real target. The host of a lab this one replaces (`previous_lab_host`) is dropped.
///
/// Loopback dialling is switched on only when the lab is all there is in scope. An operator
/// with hosts or include rules of their own keeps their setting: forcing it on would let the
/// agent and scanners dial loopback through any of those hosts that resolves there.
fn scope_for_lab_session(
    current: &ScopePolicy,
    lab_scope_host: String,
    previous_lab_host: Option<&str>,
) -> ScopePolicy {
    let mut allow: Vec<String> = current
        .allow_hosts()
        .iter()
        .filter(|host| Some(host.as_str()) != previous_lab_host && **host != lab_scope_host)
        .cloned()
        .collect();
    let operator_scoped = !allow.is_empty()
        || current
            .rules()
            .iter()
            .any(|rule| rule.spec().kind == penta_policy::ScopeRuleKind::Include);
    allow.push(lab_scope_host);
    rebuild_scope_preserving_safety(
        current,
        allow,
        current.deny_hosts().to_vec(),
        current.allow_loopback_lab() || !operator_scoped,
    )
}

#[derive(Debug)]
struct PtyEntry {
    session: PtySession,
    scrollback: Arc<Mutex<Vec<u8>>>,
    /// Secret the session's completion script echoes (`PENTA_COMPLETE_TOKEN`).
    completion_token: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PtyOutputEvent {
    pub session_id: String,
    pub data: String,
}

#[derive(Debug, Serialize)]
pub struct PtyEnsurePayload {
    pub session_id: String,
    pub replay_utf8: String,
    pub existed: bool,
    /// The session's completion secret: completion payloads without it are forged.
    pub completion_token: Option<String>,
}

#[derive(Debug)]
struct DesktopState {
    /// The folder the operator chose; the Terminal starts here.
    folder: PathBuf,
    workspace_dir: PathBuf,
    workspace_name: String,
    store: WorkspaceStore,
    blobs: BlobStore,
    bus: EventBus,
    scope: Mutex<ScopePolicy>,
    vault: Mutex<CredentialVault>,
    vault_roles: Mutex<Vec<VaultRoleSummary>>,
    mentor: Mutex<MentorLens>,
    active_lab: Mutex<Option<RunningLab>>,
    active_proxy: Mutex<Option<RunningProxy>>,
    active_socks5: Mutex<Option<RunningSocks5Proxy>>,
    active_oast: Mutex<Option<RunningOastCatcher>>,
    active_oast_dns: Mutex<Option<penta_proxy::oast_dns::RunningDnsCatcher>>,
    llm_breakers: BreakerRegistry,
    pacer: Mutex<EgressPacer>,
    /// Session cookies the browser proxy injects: saved cookies plus `Set-Cookie` it observed.
    session_jar: penta_proxy::SessionJarStore,
    pty_sessions: Mutex<BTreeMap<String, PtyEntry>>,
    intruder_attacks: std::sync::Mutex<BTreeMap<u64, IntruderAttackEntry>>,
    next_attack_id: std::sync::atomic::AtomicU64,
    /// The operator chose this workspace in this session (the chooser gates the UI until then).
    workspace_chosen: std::sync::atomic::AtomicBool,
}

/// Most recent attacks kept for re-opened Intruder tabs; older finished ones are dropped.
const MAX_RETAINED_ATTACKS: usize = 16;

#[derive(Debug)]
struct IntruderAttackEntry {
    control: Arc<AttackControl>,
    rows: Arc<std::sync::Mutex<Vec<IntruderRow>>>,
    result: Option<IntruderRunResult>,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum IntruderAttackStatus {
    Running,
    Paused,
    Stopped,
    Finished,
}

#[derive(Debug, Serialize)]
pub struct IntruderAttackSnapshot {
    pub attack_id: u64,
    pub status: IntruderAttackStatus,
    pub rows: Vec<IntruderRow>,
    pub total_sent: usize,
}

/// `penta://intruder` payload: one completed row, or the attack's end.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum IntruderAttackEvent {
    Row {
        attack_id: u64,
        row: IntruderRow,
    },
    Finished {
        attack_id: u64,
        total_sent: usize,
        stopped: bool,
    },
}

fn attack_status(entry: &IntruderAttackEntry) -> IntruderAttackStatus {
    match &entry.result {
        Some(result) if result.stopped => IntruderAttackStatus::Stopped,
        Some(_) => IntruderAttackStatus::Finished,
        None if entry.control.is_stopped() => IntruderAttackStatus::Stopped,
        None if entry.control.is_paused() => IntruderAttackStatus::Paused,
        None => IntruderAttackStatus::Running,
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct VaultRoleSummary {
    pub id: String,
    pub role: String,
    pub header_name: String,
}

#[derive(Debug, Serialize)]
pub struct WorkspaceInfoPayload {
    pub workspace_dir: String,
    pub workspace_name: String,
    pub allow_hosts: Vec<String>,
    pub deny_hosts: Vec<String>,
    pub allow_loopback_lab: bool,
    pub proxy_addr: Option<String>,
    pub lab_base_url: Option<String>,
    pub intercept_enabled: bool,
    pub vault_roles: Vec<VaultRoleSummary>,
}

#[derive(Debug, Serialize)]
pub struct LabLaunchResult {
    pub base_url: String,
    pub scope_host: String,
    pub scenarios: Vec<LabScenario>,
}

#[derive(Debug, Serialize)]
pub struct ProxyLaunchResult {
    pub listen_addr: String,
    pub ca_pem: String,
    /// Settings that could not be applied; the proxy started without them.
    pub warnings: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct DualGraphPayload {
    pub assets: GraphSnapshot<AssetNode>,
    pub exploration: GraphSnapshot<ExplorationNode>,
}

#[derive(Debug, Serialize)]
pub struct TrafficDetailPayload {
    pub record: TrafficRecord,
    /// Display text of the request body; empty when the body is binary.
    pub request_body: String,
    pub response_body: String,
    /// Exact stored body bytes, sent as standard base64.
    #[serde(rename = "request_body_b64", serialize_with = "serialize_b64")]
    pub request_body_raw: Vec<u8>,
    #[serde(rename = "response_body_b64", serialize_with = "serialize_b64")]
    pub response_body_raw: Vec<u8>,
    /// The body has bytes but no display text.
    pub request_body_binary: bool,
    pub response_body_binary: bool,
}

fn serialize_b64<S: serde::Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(&penta_proxy::encode_body_b64(bytes))
}

#[derive(Debug, Serialize)]
pub struct RegistryPluginPayload {
    pub id: String,
    pub name: String,
    pub version: String,
    pub summary: String,
    pub tier: u8,
    pub risk: String,
    pub capabilities: Vec<String>,
    pub ephemeral_supported: bool,
    pub installed_on_path: bool,
    pub guide_markdown: String,
}

#[tauri::command]
fn list_starter_labs() -> Vec<LabScenario> {
    STARTER_LABS.to_vec()
}

#[tauri::command]
async fn get_workspace_info(
    state: tauri::State<'_, Arc<DesktopState>>,
) -> Result<WorkspaceInfoPayload, String> {
    let scope = state.scope.lock().await.clone();
    let proxy_guard = state.active_proxy.lock().await;
    let proxy_addr = proxy_guard.as_ref().map(|p| p.addr.to_string());
    let intercept_enabled = proxy_guard
        .as_ref()
        .is_some_and(|p| p.intercept.is_enabled());
    drop(proxy_guard);
    let lab_base_url = state
        .active_lab
        .lock()
        .await
        .as_ref()
        .map(RunningLab::base_url);
    let vault_roles = state.vault_roles.lock().await.clone();

    Ok(WorkspaceInfoPayload {
        workspace_dir: state.workspace_dir.display().to_string(),
        workspace_name: state.workspace_name.clone(),
        allow_hosts: scope.allow_hosts().to_vec(),
        deny_hosts: scope.deny_hosts().to_vec(),
        allow_loopback_lab: scope.allow_loopback_lab(),
        proxy_addr,
        lab_base_url,
        intercept_enabled,
        vault_roles,
    })
}

#[tauri::command]
fn get_workspace_catalog(state: tauri::State<'_, Arc<DesktopState>>) -> WorkspaceCatalog {
    let mut catalog = desktop_config_path()
        .as_deref()
        .map_or_else(WorkspaceCatalog::default, WorkspaceCatalog::load);
    catalog.current.clone_from(&state.folder);
    catalog
}

#[tauri::command]
fn create_workspace(dir: PathBuf, name: String) -> Result<PathBuf, String> {
    create_workspace_dir(&dir, &name)
}

#[tauri::command]
fn open_workspace(app: AppHandle, dir: PathBuf) -> Result<(), String> {
    let config_path = desktop_config_path().ok_or("Cannot locate the home directory.")?;
    let mut catalog = WorkspaceCatalog::load(&config_path);
    let workspace = DesktopWorkspace::open(&dir, &catalog)?;
    catalog.select(&workspace, now_ms());
    catalog.skip_chooser_once = true;
    drop(workspace);
    catalog.save(&config_path).map_err(|err| err.to_string())?;
    app.restart()
}

/// Whether the operator has chosen a workspace in this session.
#[tauri::command]
fn is_workspace_chosen(state: tauri::State<'_, Arc<DesktopState>>) -> bool {
    state
        .workspace_chosen
        .load(std::sync::atomic::Ordering::Relaxed)
}

/// Native folder picker for the workspace chooser; `None` when cancelled.
#[tauri::command]
async fn pick_workspace_folder(app: AppHandle) -> Option<PathBuf> {
    use tauri_plugin_dialog::DialogExt;
    let (tx, rx) = tokio::sync::oneshot::channel();
    app.dialog()
        .file()
        .set_title("Choose a Penta workspace folder")
        .set_can_create_directories(true)
        .pick_folder(move |folder| {
            let _ = tx.send(folder.and_then(|f| f.into_path().ok()));
        });
    rx.await.ok().flatten()
}

/// Start working in `dir`: the open folder continues in place; any other folder opens after a
/// restart.
#[tauri::command]
fn choose_workspace(
    app: AppHandle,
    state: tauri::State<'_, Arc<DesktopState>>,
    dir: PathBuf,
) -> Result<(), String> {
    if dir.canonicalize().ok().as_ref() == Some(&state.folder) {
        state
            .workspace_chosen
            .store(true, std::sync::atomic::Ordering::Relaxed);
        return Ok(());
    }
    open_workspace(app, dir)
}

#[tauri::command]
fn forget_recent_workspace(
    state: tauri::State<'_, Arc<DesktopState>>,
    dir: PathBuf,
) -> Result<(), String> {
    let config_path = desktop_config_path().ok_or("Cannot locate the home directory.")?;
    let mut catalog = get_workspace_catalog(state);
    let path = dir.canonicalize().unwrap_or(dir);
    catalog.forget(&path);
    catalog.save(&config_path).map_err(|err| err.to_string())
}

#[tauri::command]
async fn update_scope_config(
    state: tauri::State<'_, Arc<DesktopState>>,
    allow_hosts: Vec<String>,
    deny_hosts: Vec<String>,
    allow_loopback_lab: bool,
) -> Result<(), String> {
    {
        let mut scope_guard = state.scope.lock().await;
        *scope_guard = rebuild_scope_preserving_safety(
            &scope_guard,
            allow_hosts,
            deny_hosts,
            allow_loopback_lab,
        );
        if let Some(proxy) = state.active_proxy.lock().await.as_ref() {
            proxy.update_scope(target_cmds::proxy_scope(&state.store, &scope_guard));
        }
        let lab_host = state
            .active_lab
            .lock()
            .await
            .as_ref()
            .map(|lab| lab.addr.to_string());
        save_desktop_scope(&state.store, &scope_guard, lab_host.as_deref())?;
    }
    state.bus.publish(
        Actor::Operator,
        EventKind::AssetUpdated,
        "Updated workspace scope policy",
    );
    Ok(())
}

#[tauri::command]
fn load_notes(state: tauri::State<'_, Arc<DesktopState>>) -> Result<String, String> {
    let root = WorkspaceRoot::open(&state.workspace_dir).map_err(|e| e.to_string())?;
    match root.read_to_string("notes.md") {
        Ok(text) => Ok(text),
        Err(_) => Ok(
            "# Penta Engagement Notes\n\n- Click **1-Click Practice Lab** to boot the local legal target (zero Docker).\n- Every terminal run, proxy exchange, and verified PoC is persisted in SQLite WAL + BLAKE3 blobs.\n"
                .to_string(),
        ),
    }
}

#[tauri::command]
fn save_notes(state: tauri::State<'_, Arc<DesktopState>>, content: String) -> Result<(), String> {
    validate_workspace_file_size(content.len())?;
    let root = WorkspaceRoot::open(&state.workspace_dir).map_err(|e| e.to_string())?;
    root.write_bytes("notes.md", content.as_bytes())
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn list_vault_roles(
    state: tauri::State<'_, Arc<DesktopState>>,
) -> Result<Vec<VaultRoleSummary>, String> {
    Ok(state.vault_roles.lock().await.clone())
}

#[tauri::command]
async fn store_vault_role_secret(
    state: tauri::State<'_, Arc<DesktopState>>,
    role: String,
    header_name: String,
    secret_value: String,
) -> Result<Vec<VaultRoleSummary>, String> {
    let parsed_role = parse_auth_role(&role)?;
    let id = format!("role-{role}");
    state
        .vault
        .lock()
        .await
        .store_role_secret(&id, parsed_role, &header_name, &secret_value)
        .map_err(|e| e.to_string())?;

    let mut roles = state.vault_roles.lock().await;
    roles.retain(|r| r.role != role);
    roles.push(VaultRoleSummary {
        id,
        role,
        header_name,
    });
    Ok(roles.clone())
}

fn resolve_registry_path() -> Option<PathBuf> {
    let mut candidates = vec![
        PathBuf::from("registry/registry.json"),
        PathBuf::from("../../registry/registry.json"),
        PathBuf::from("../../../registry/registry.json"),
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../registry/registry.json"),
    ];
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        candidates.push(dir.join("registry/registry.json"));
        candidates.push(dir.join("resources/registry/registry.json"));
        candidates.push(dir.join("../Resources/registry/registry.json"));
    }
    candidates.into_iter().find(|p| p.is_file())
}

fn build_fallback_registry() -> PluginRegistry {
    let mut by_suite: BTreeMap<String, DomainSuiteMeta> = BTreeMap::new();
    for wf in penta_workflow::builtin_workflows() {
        let suite_id = wf.suite.as_str().to_string();
        let entry = by_suite
            .entry(suite_id.clone())
            .or_insert_with(|| DomainSuiteMeta {
                id: suite_id.clone(),
                name: match suite_id.as_str() {
                    "app-web" => "App & Web Suite".to_string(),
                    "appsec-supply-chain" => "AppSec & Supply Chain Suite".to_string(),
                    "infra-ad-cloud" => "Infra, AD & Cloud Suite".to_string(),
                    "client-binary" => "Client & Binary Suite".to_string(),
                    "frontier-specialists" => "Frontier Specialist Suite".to_string(),
                    "dfir-purple" => "DFIR & Purple Team Suite".to_string(),
                    other => other.to_string(),
                },
                summary: wf.summary.clone(),
                standards: Vec::new(),
                workflow_ids: Vec::new(),
                default_passive_only: wf.safety.passive_only_lock,
            });
        if !entry.workflow_ids.contains(&wf.id) {
            entry.workflow_ids.push(wf.id);
        }
        for std_ref in wf.standards {
            if !entry.standards.contains(&std_ref) {
                entry.standards.push(std_ref);
            }
        }
    }
    PluginRegistry {
        registry_version: "2.0.0".to_string(),
        suites: by_suite.into_values().collect(),
        data_packs: Vec::new(),
        plugins: Vec::new(),
    }
}

fn redact_export_payload(raw: &str) -> String {
    penta_protect::SecretScanner::new()
        .redact_text_for_export(raw)
        .0
}

fn classify_retest_status(
    status_code: u16,
    body_len: usize,
    duration_ms: u64,
) -> (&'static str, String) {
    if status_code == 429 || status_code >= 500 {
        (
            "inconclusive",
            format!(
                "Retest returned HTTP {status_code} ({body_len} bytes in {duration_ms} ms) — transient or server error, verdict inconclusive."
            ),
        )
    } else if status_code >= 400 {
        (
            "fixed",
            format!(
                "Retest returned HTTP {status_code} ({body_len} bytes in {duration_ms} ms) — vulnerability no longer reproduces."
            ),
        )
    } else {
        (
            "reproduced",
            format!(
                "Retest still succeeded with HTTP {status_code} ({body_len} bytes in {duration_ms} ms)."
            ),
        )
    }
}

fn load_finding_original_request(
    store: &WorkspaceStore,
    blobs: &BlobStore,
    finding_id: &str,
) -> (HeaderList, Vec<u8>) {
    let Ok(findings) = store.list_findings() else {
        return (HeaderList::new(), Vec::new());
    };
    let Some(traffic_id) = findings
        .into_iter()
        .find(|f| f.id == finding_id)
        .and_then(|f| f.traffic_id)
    else {
        return (HeaderList::new(), Vec::new());
    };
    let Ok(Some(traffic)) = store.get_traffic_by_id(traffic_id) else {
        return (HeaderList::new(), Vec::new());
    };
    let headers = HeaderList::from_json(&traffic.request_headers_json)
        .unwrap_or_default()
        .into_iter()
        .filter(|(k, _)| {
            !k.eq_ignore_ascii_case("host") && !k.eq_ignore_ascii_case("content-length")
        })
        .collect();
    let body = traffic
        .request_blob_hash
        .as_deref()
        .and_then(|h| blobs.get(h).ok())
        .unwrap_or_default();
    (headers, body)
}

fn build_retest_evidence_blob(resp: &ReplayResponse) -> Vec<u8> {
    let payload = json!({
        "traffic_id": resp.traffic_id,
        "status_code": resp.status_code,
        "duration_ms": resp.duration_ms,
        "headers": resp.headers,
        "body_utf8": resp.body_utf8,
    });
    let rendered =
        serde_json::to_string_pretty(&payload).unwrap_or_else(|_| resp.body_utf8.clone());
    redact_export_payload(&rendered).into_bytes()
}

fn finding_target_matches_url(finding: Option<&FindingRecord>, url: &str) -> bool {
    let Ok((url_host, url_port)) = parse_http_endpoint_host_and_port(url) else {
        return false;
    };
    let Some(asset_id) = finding.and_then(|f| f.asset_id.as_deref()) else {
        return true;
    };
    let Some(rest) = asset_id.strip_prefix("origin:") else {
        return true;
    };
    let rest = rest.trim();
    if rest.is_empty() {
        return true;
    }
    if rest.contains("://") {
        if let Ok((asset_host, asset_port)) = parse_http_endpoint_host_and_port(rest) {
            return asset_host == url_host && asset_port == url_port;
        }
        return false;
    }
    host_matches_deny_rule(&url_host, url_port, rest)
}

fn select_retest_vault_role(
    finding: Option<&FindingRecord>,
    explicit_role: Option<&str>,
) -> Vec<AuthRole> {
    if let Some(raw_role) = explicit_role.map(str::trim).filter(|s| !s.is_empty())
        && let Ok(parsed) = parse_auth_role(raw_role)
    {
        return vec![parsed];
    }

    let mut preferred = Vec::new();
    if let Some(f) = finding {
        let haystack = format!(
            "{} {} {}",
            f.title,
            f.summary,
            f.poc_script.as_deref().unwrap_or_default()
        )
        .to_ascii_lowercase();
        if haystack.contains("usera") || haystack.contains("user_a") {
            preferred.push(AuthRole::UserA);
        }
        if haystack.contains("userb") || haystack.contains("user_b") {
            preferred.push(AuthRole::UserB);
        }
        if haystack.contains("admin") {
            preferred.push(AuthRole::Admin);
        }
    }
    for fallback in [AuthRole::UserA, AuthRole::UserB, AuthRole::Admin] {
        if !preferred.contains(&fallback) {
            preferred.push(fallback);
        }
    }
    preferred
}

fn inject_retest_vault_role_header(
    headers: &mut HeaderList,
    vault: &CredentialVault,
    scope: &ScopePolicy,
    url: &str,
    finding: Option<&FindingRecord>,
    explicit_role: Option<&str>,
) -> Option<AuthRole> {
    if !matches!(
        scope.evaluate_url(url, ActionRisk::Active),
        PolicyDecision::Allow
    ) {
        return None;
    }
    if !finding_target_matches_url(finding, url) {
        return None;
    }

    let candidates = select_retest_vault_role(finding, explicit_role);
    let force_override = explicit_role.is_some_and(|r| !r.trim().is_empty());

    for role in candidates {
        if role == AuthRole::Anon {
            continue;
        }
        if let Ok((hdr_name, hdr_val)) = vault.header_for_role(role) {
            let already_present = headers.contains(&hdr_name);
            if already_present && !force_override {
                return None;
            }
            if force_override {
                headers.remove(&hdr_name);
            }
            headers.push(hdr_name, hdr_val);
            return Some(role);
        }
    }
    None
}

const fn honeytoken_kind_to_str(kind: penta_protect::HoneytokenKind) -> &'static str {
    match kind {
        penta_protect::HoneytokenKind::GenericCanary => "generic_canary",
        penta_protect::HoneytokenKind::BearerToken => "bearer_token",
        penta_protect::HoneytokenKind::AwsStyleKey => "aws_style_key",
        penta_protect::HoneytokenKind::OastCallbackUrl => "oast_callback_url",
    }
}

fn parse_honeytoken_kind(raw: &str) -> penta_protect::HoneytokenKind {
    match raw.to_ascii_lowercase().as_str() {
        "bearer" | "bearer_token" => penta_protect::HoneytokenKind::BearerToken,
        "aws" | "aws_style_key" => penta_protect::HoneytokenKind::AwsStyleKey,
        "oast" | "oast_callback_url" => penta_protect::HoneytokenKind::OastCallbackUrl,
        _ => penta_protect::HoneytokenKind::GenericCanary,
    }
}

fn honeytoken_record_to_row(rec: &penta_protect::HoneytokenRecord) -> HoneytokenRow {
    HoneytokenRow {
        id: rec.id.clone(),
        label: rec.label.clone(),
        kind: honeytoken_kind_to_str(rec.kind).to_string(),
        decoy_value: rec.decoy_value.clone(),
        placement: rec.placement.clone(),
        created_at_ms: i64::try_from(rec.created_at_ms).unwrap_or(i64::MAX),
        trigger_count: i64::try_from(rec.trigger_count).unwrap_or(i64::MAX),
    }
}

fn honeytoken_row_to_record(row: HoneytokenRow) -> penta_protect::HoneytokenRecord {
    penta_protect::HoneytokenRecord {
        id: row.id,
        label: row.label,
        kind: parse_honeytoken_kind(&row.kind),
        decoy_value: row.decoy_value,
        placement: row.placement,
        created_at_ms: u64::try_from(row.created_at_ms).unwrap_or(0),
        trigger_count: u64::try_from(row.trigger_count).unwrap_or(0),
    }
}

#[tauri::command]
fn list_registry_plugins() -> Result<Vec<RegistryPluginPayload>, String> {
    let Some(reg_path) = resolve_registry_path() else {
        return Ok(Vec::new());
    };
    let Ok(reg) = PluginRegistry::load(&reg_path) else {
        return Ok(Vec::new());
    };
    let root = reg_path
        .parent()
        .and_then(|p| p.parent())
        .map_or_else(|| PathBuf::from("."), PathBuf::from);
    let mut out = Vec::with_capacity(reg.plugins.len());
    for entry in reg.plugins {
        let manifest_dir = root.join(&entry.manifest_path);
        let guide_markdown = manifest_dir
            .parent()
            .and_then(|d| PluginManifest::load_from_dir(d).ok())
            .map(|(_, g)| g)
            .unwrap_or_else(|| format!("# {}\n\n{}", entry.name, entry.summary));
        let installed_on_path = is_binary_on_path(&entry.id);
        out.push(RegistryPluginPayload {
            id: entry.id,
            name: entry.name,
            version: entry.version,
            summary: entry.summary,
            tier: entry.tier,
            risk: format!("{:?}", entry.risk).to_ascii_lowercase(),
            capabilities: entry.capabilities,
            ephemeral_supported: entry.ephemeral_supported,
            installed_on_path,
            guide_markdown,
        });
    }
    Ok(out)
}

#[tauri::command]
async fn run_tier0_probe(
    state: tauri::State<'_, Arc<DesktopState>>,
    url: String,
) -> Result<Tier0ProbeResult, String> {
    let policy = state.scope.lock().await.clone();
    let proxy_url = state
        .active_proxy
        .lock()
        .await
        .as_ref()
        .map(|p| format!("http://{}", p.addr));
    let res = run_tier0_http_probe(&policy, &url, proxy_url.as_deref())
        .await
        .map_err(|e| e.to_string())?;

    let origin_id = format!("origin:{}", res.url);
    let _ = state.store.upsert_asset(
        &AssetNode {
            id: origin_id.clone(),
            kind: AssetKind::Origin,
            label: res.url.clone(),
            metadata: json!({
                "status": res.status_code,
                "title": res.title,
                "tech": res.detected_tech,
            }),
        },
        now_ms(),
    );
    state.bus.publish_with_payload(
        Actor::Operator,
        EventKind::AssetDiscovered,
        format!("Tier-0 probe {} -> HTTP {}", res.url, res.status_code),
        json!({ "asset_id": origin_id, "status": res.status_code }),
    );
    Ok(res)
}

#[tauri::command]
async fn start_lab_session(
    state: tauri::State<'_, Arc<DesktopState>>,
) -> Result<LabLaunchResult, String> {
    let lab = start_practice_lab(0).await.map_err(|e| e.to_string())?;
    let base_url = lab.base_url();
    let scope_host = lab.addr.to_string();

    {
        // Scope stays locked across the swap, so two starts cannot leave both lab hosts in it.
        let mut scope_guard = state.scope.lock().await;
        let previous_lab = state.active_lab.lock().await.replace(lab);
        let previous_lab_host = previous_lab.as_ref().map(|prev| prev.addr.to_string());
        if let Some(prev) = previous_lab {
            prev.shutdown();
        }
        *scope_guard = scope_for_lab_session(
            &scope_guard,
            scope_host.clone(),
            previous_lab_host.as_deref(),
        );
        if let Some(proxy) = state.active_proxy.lock().await.as_ref() {
            proxy.update_scope(target_cmds::proxy_scope(&state.store, &scope_guard));
        }
    }

    // Seed default lab credentials into AES-256-GCM vault
    {
        let mut vault = state.vault.lock().await;
        let _ = vault.store_role_secret(
            "role-user_a",
            AuthRole::UserA,
            "Authorization",
            "Bearer demo-token-alice",
        );
        let _ = vault.store_role_secret(
            "role-user_b",
            AuthRole::UserB,
            "Authorization",
            "Bearer demo-token-bob",
        );
    }
    {
        let mut roles = state.vault_roles.lock().await;
        roles.clear();
        roles.push(VaultRoleSummary {
            id: "role-user_a".to_string(),
            role: "user_a".to_string(),
            header_name: "Authorization".to_string(),
        });
        roles.push(VaultRoleSummary {
            id: "role-user_b".to_string(),
            role: "user_b".to_string(),
            header_name: "Authorization".to_string(),
        });
    }

    state.bus.publish_with_payload(
        Actor::System,
        EventKind::AssetDiscovered,
        format!("Practice Lab started at {base_url} (127.0.0.1 loopback only)"),
        json!({ "base_url": base_url, "scope_host": scope_host }),
    );

    Ok(LabLaunchResult {
        base_url,
        scope_host,
        scenarios: STARTER_LABS.to_vec(),
    })
}

/// Start (or restart) the browser proxy on `listen_override` (loopback only) or the saved
/// listener address. Operator scope: out-of-scope hosts pass through untouched, and the CA is
/// stored outside the workspace so browsers keep trusting it.
async fn launch_proxy(
    state: &DesktopState,
    listen_override: Option<&str>,
) -> Result<ProxyLaunchResult, String> {
    let listener = proxy_cmds::load_listener_settings(state)?;
    let validated_addr = match listen_override {
        Some(raw) => validate_loopback_listen_addr(raw)?,
        None => listener.listen_addr()?,
    };
    let routing = proxy_cmds::listener_routing(&state.workspace_dir, &listener)?;
    let scope = target_cmds::proxy_scope(&state.store, &*state.scope.lock().await);
    let cfg = ProxyConfig {
        listen_addr: validated_addr.to_string(),
        ..ProxyConfig::default()
    };
    let mut guard = state.active_proxy.lock().await;
    // Build the controls before stopping the running proxy, so a failure leaves it running.
    let (pipeline, identity_error) =
        proxy_pipeline::build_pipeline(&state.store, &state.session_jar)?;
    // Free the port before binding when restarting on the same address.
    if let Some(prev) = guard.take() {
        prev.shutdown();
    }
    let running = start_proxy_with_options(
        cfg,
        scope,
        state.store.clone(),
        state.blobs.clone(),
        state.bus.clone(),
        "penta-desktop",
        ProxyStartOptions::default()
            .with_ca_dir(proxy_cmds::proxy_ca_dir(&state.workspace_dir))
            .with_passthrough_out_of_scope(true)
            .with_routing(routing)
            .with_pipeline(pipeline),
    )
    .await
    .map_err(|e| e.to_string())?;
    intercept_cmds::restore_intercept_rules(&state.workspace_dir, &running.intercept);

    let res = ProxyLaunchResult {
        listen_addr: running.addr.to_string(),
        ca_pem: running.ca_pem.clone(),
        warnings: identity_error.into_iter().collect(),
    };
    *guard = Some(running);
    Ok(res)
}

#[tauri::command]
async fn start_proxy_session(
    state: tauri::State<'_, Arc<DesktopState>>,
    listen_addr: Option<String>,
) -> Result<ProxyLaunchResult, String> {
    launch_proxy(&state, listen_addr.as_deref()).await
}

/// Address and CA key of the recording proxy, started if it is not running.
pub(crate) async fn running_proxy(state: &DesktopState) -> Result<(String, String), String> {
    let needs_proxy = state.active_proxy.lock().await.is_none();
    if needs_proxy {
        launch_proxy(state, None).await?;
    }
    let guard = state.active_proxy.lock().await;
    let proxy = guard
        .as_ref()
        .ok_or_else(|| "proxy is not running".to_string())?;
    Ok((
        proxy_cmds::client_proxy_addr(proxy.addr),
        proxy.ca_spki_sha256.clone(),
    ))
}

/// Chromium flags that send all traffic (loopback included) through the proxy and trust its CA.
pub(crate) fn proxy_browser_flags(proxy_addr: &str, ca_spki_sha256: &str) -> Vec<String> {
    vec![
        format!("--proxy-server=http://{proxy_addr}"),
        // Chromium bypasses proxies for localhost unless told otherwise; local targets must be captured.
        // PoC pages are the exception: they are served by Penta itself, not part of the target.
        format!("--proxy-bypass-list=<-loopback>;{}", poc_cmds::POC_HOST),
        format!("--ignore-certificate-errors-spki-list={ca_spki_sha256}"),
    ]
}

#[tauri::command]
async fn stop_proxy_session(state: tauri::State<'_, Arc<DesktopState>>) -> Result<(), String> {
    if let Some(prev) = state.active_proxy.lock().await.take() {
        prev.shutdown();
    }
    Ok(())
}

#[tauri::command]
async fn set_intercept_enabled(
    state: tauri::State<'_, Arc<DesktopState>>,
    enabled: bool,
) -> Result<bool, String> {
    let guard = state.active_proxy.lock().await;
    if let Some(proxy) = guard.as_ref() {
        proxy.intercept.set_enabled(enabled);
        Ok(proxy.intercept.is_enabled())
    } else {
        Err("Start the MITM proxy first before enabling intercept.".to_string())
    }
}

#[tauri::command]
async fn list_pending_intercepts(
    state: tauri::State<'_, Arc<DesktopState>>,
) -> Result<Vec<PendingIntercept>, String> {
    let guard = state.active_proxy.lock().await;
    Ok(guard
        .as_ref()
        .map_or_else(Vec::new, |p| p.intercept.list_pending()))
}

/// Resolve a held message. `false` when it is no longer held; an edit that aims the request at
/// another target is refused with an error and the message stays held.
#[tauri::command]
async fn resolve_intercept(
    state: tauri::State<'_, Arc<DesktopState>>,
    id: u64,
    resolution: InterceptResolution,
) -> Result<bool, String> {
    let guard = state.active_proxy.lock().await;
    let proxy = guard
        .as_ref()
        .ok_or_else(|| "proxy is not running".to_string())?;
    match proxy.intercept.resolve(id, resolution) {
        Ok(()) => Ok(true),
        Err(InterceptResolveError::NotPending(_)) => Ok(false),
        Err(err) => Err(err.to_string()),
    }
}

#[tauri::command]
async fn run_lab_assessment(
    app: AppHandle,
    state: tauri::State<'_, Arc<DesktopState>>,
    base_url: String,
    scope_host: String,
) -> Result<AssessmentReport, String> {
    let run_id = format!("lab-assessment-{}", now_ms());
    let scope = state.scope.lock().await.clone();
    let active_lab_addr = state.active_lab.lock().await.as_ref().map(|lab| lab.addr);
    let (lab_base_url, policy) =
        match validate_lab_assessment_target(&scope, active_lab_addr, &base_url, &scope_host) {
            Ok(v) => v,
            Err(err) => {
                emit_agent_stream(
                    &app,
                    &AgentStreamPayload {
                        run_id,
                        kind: "error".to_string(),
                        delta: None,
                        tool_name: Some("lab_assessment".to_string()),
                        summary: None,
                        error: Some(sanitize_stream_text(&err, MAX_AGENT_STREAM_SUMMARY_CHARS)),
                        provider: Some("lab".to_string()),
                    },
                );
                return Err(err);
            }
        };
    emit_agent_stream(
        &app,
        &AgentStreamPayload {
            run_id: run_id.clone(),
            kind: "tool_start".to_string(),
            delta: None,
            tool_name: Some("lab_assessment".to_string()),
            summary: Some(sanitize_stream_text(
                &format!("Starting two-phase assessment against {lab_base_url}"),
                MAX_AGENT_STREAM_SUMMARY_CHARS,
            )),
            error: None,
            provider: Some("lab".to_string()),
        },
    );
    let vault = state.vault.lock().await.clone();

    let proxy_url = state
        .active_proxy
        .lock()
        .await
        .as_ref()
        .map(|p| format!("http://{}", p.addr));

    // Record Exploration Graph Goal + Intents
    let ts = now_ms();
    let _ = state.store.upsert_exploration_node(
        &ExplorationNode {
            id: "goal:assessment".to_string(),
            kind: ExplorationKind::Goal,
            title: format!("Assess {lab_base_url}"),
            status: ExplorationStatus::Running,
            asset_anchor: Some(format!("origin:{lab_base_url}")),
        },
        ts,
    );
    let _ = state.store.upsert_exploration_node(
        &ExplorationNode {
            id: "intent:tier0".to_string(),
            kind: ExplorationKind::Intent,
            title: "Phase 1 · Tier-0 HTTP Fingerprint".to_string(),
            status: ExplorationStatus::Completed,
            asset_anchor: Some(format!("origin:{lab_base_url}")),
        },
        ts,
    );
    let _ = state
        .store
        .add_exploration_edge("goal:assessment", "intent:tier0", "decompose");

    let report = match run_two_phase_assessment(
        &lab_base_url,
        &policy,
        &state.store,
        &state.bus,
        &vault,
        None,
        proxy_url.as_deref(),
    )
    .await
    {
        Ok(rep) => rep,
        Err(err) => {
            emit_agent_stream(
                &app,
                &AgentStreamPayload {
                    run_id,
                    kind: "error".to_string(),
                    delta: None,
                    tool_name: Some("lab_assessment".to_string()),
                    summary: None,
                    error: Some(sanitize_stream_text(&err, MAX_AGENT_STREAM_SUMMARY_CHARS)),
                    provider: Some("lab".to_string()),
                },
            );
            return Err(err);
        }
    };

    for f in &report.verified_findings {
        let node_id = format!("finding:{}", f.id);
        let _ = state.store.upsert_exploration_node(
            &ExplorationNode {
                id: node_id.clone(),
                kind: ExplorationKind::Finding,
                title: format!("{}: {}", f.id, f.title),
                status: ExplorationStatus::Completed,
                asset_anchor: f.asset_id.clone(),
            },
            now_ms(),
        );
        let _ = state
            .store
            .add_exploration_edge("intent:tier0", &node_id, "verified");
    }
    let _ = state.store.upsert_exploration_node(
        &ExplorationNode {
            id: "goal:assessment".to_string(),
            kind: ExplorationKind::Goal,
            title: format!(
                "Assessed {lab_base_url} ({} verified)",
                report.verified_findings.len()
            ),
            status: ExplorationStatus::Completed,
            asset_anchor: Some(format!("origin:{lab_base_url}")),
        },
        now_ms(),
    );

    if !report.verified_findings.is_empty() {
        let dispatch_scope = state.scope.lock().await.clone();
        let _ =
            dispatch_alerts_for_findings(&state.store, &dispatch_scope, &report.verified_findings)
                .await;
    }

    let summary_text = format!(
        "Two-phase assessment finished against {lab_base_url}: {} verified finding(s).",
        report.verified_findings.len()
    );
    emit_agent_stream(
        &app,
        &AgentStreamPayload {
            run_id: run_id.clone(),
            kind: "tool_end".to_string(),
            delta: None,
            tool_name: Some("lab_assessment".to_string()),
            summary: Some(sanitize_stream_text(
                &summary_text,
                MAX_AGENT_STREAM_SUMMARY_CHARS,
            )),
            error: None,
            provider: Some("lab".to_string()),
        },
    );
    for payload in chunk_agent_stream_tokens(
        &run_id,
        Some("lab"),
        &summary_text,
        MAX_AGENT_STREAM_CHUNK_CHARS,
    ) {
        emit_agent_stream(&app, &payload);
    }

    Ok(report)
}

/// The operator's chosen model first, then the saved fallback profiles.
fn desktop_llm_pool(
    state: &DesktopState,
    provider: &str,
    base_url: String,
    model: String,
    api_key: Option<String>,
) -> LlmPool {
    let kind = match provider.to_ascii_lowercase().as_str() {
        "anthropic" => LlmProviderKind::Anthropic,
        "ollama" => LlmProviderKind::Ollama,
        _ => LlmProviderKind::OpenAiCompatible,
    };
    let primary = LlmPoolEntry {
        id: "primary-desktop".to_string(),
        name: "Primary".to_string(),
        provider: kind,
        base_url,
        model,
        api_key: api_key.filter(|k| !k.trim().is_empty()),
        enabled: true,
        priority: 0,
    };
    LlmPool::new(
        agent_settings::llm_pool_entries(state, primary),
        state.llm_breakers.clone(),
    )
}

fn desktop_autonomous_config(state: &DesktopState, session_id: String) -> AutonomousConfig {
    let noise_raw = state
        .store
        .get_kv("noise_profile")
        .ok()
        .flatten()
        .unwrap_or_else(|| "balanced".to_string());
    let mut cfg = AutonomousConfig::new(session_id).with_workspace_dir(&state.workspace_dir);
    cfg.noise_profile = NoiseProfile::from_str_lossy(&noise_raw);
    cfg
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn run_autonomous_agent(
    app: AppHandle,
    state: tauri::State<'_, Arc<DesktopState>>,
    objective: String,
    provider: String,
    base_url: String,
    model: String,
    api_key: Option<String>,
) -> Result<AutonomousRunSummary, String> {
    let policy = state.scope.lock().await.clone();
    let vault = state.vault.lock().await.clone();
    let proxy_url = state
        .active_proxy
        .lock()
        .await
        .as_ref()
        .map(|p| format!("http://{}", p.addr));
    let pool = desktop_llm_pool(&state, &provider, base_url, model, api_key);
    let cfg = desktop_autonomous_config(&state, format!("desktop-{}", now_ms()));

    let run_id = cfg.session_id.clone();
    emit_agent_stream(
        &app,
        &AgentStreamPayload {
            run_id: run_id.clone(),
            kind: "tool_start".to_string(),
            delta: None,
            tool_name: Some("autonomous_loop".to_string()),
            summary: Some(sanitize_stream_text(
                &objective,
                MAX_AGENT_STREAM_SUMMARY_CHARS,
            )),
            error: None,
            provider: Some(provider.clone()),
        },
    );

    let mut bus_rx = state.bus.subscribe();
    let stream_app = app.clone();
    let stream_run_id = run_id.clone();
    let stream_provider = provider.clone();
    let stream_forwarder = tauri::async_runtime::spawn(async move {
        loop {
            let ev = match bus_rx.recv().await {
                Ok(ev) => ev,
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
            };
            let matches_session = ev
                .payload
                .get("session_id")
                .and_then(Value::as_str)
                .is_some_and(|sid| sid == stream_run_id);
            if !matches_session {
                continue;
            }
            match ev.kind {
                EventKind::AgentToolInvoked => {
                    let tool_name = ev
                        .payload
                        .get("tool")
                        .and_then(Value::as_str)
                        .map(ToOwned::to_owned);
                    emit_agent_stream(
                        &stream_app,
                        &AgentStreamPayload {
                            run_id: stream_run_id.clone(),
                            kind: "tool_start".to_string(),
                            delta: None,
                            tool_name,
                            summary: Some(sanitize_stream_text(
                                &ev.summary,
                                MAX_AGENT_STREAM_SUMMARY_CHARS,
                            )),
                            error: None,
                            provider: Some(stream_provider.clone()),
                        },
                    );
                }
                EventKind::AgentTurnCompleted => {
                    emit_agent_stream(
                        &stream_app,
                        &AgentStreamPayload {
                            run_id: stream_run_id.clone(),
                            kind: "tool_end".to_string(),
                            delta: None,
                            tool_name: Some("agent_turn".to_string()),
                            summary: Some(sanitize_stream_text(
                                &ev.summary,
                                MAX_AGENT_STREAM_SUMMARY_CHARS,
                            )),
                            error: None,
                            provider: Some(stream_provider.clone()),
                        },
                    );
                }
                _ => {}
            }
        }
    });

    let outcome = run_autonomous_loop(
        &pool,
        &cfg,
        &objective,
        &policy,
        &state.store,
        Some(&state.blobs),
        &state.bus,
        &vault,
        proxy_url.as_deref(),
    )
    .await
    .map_err(|e| e.to_string());
    stream_forwarder.abort();
    state.llm_breakers.save_to_store(&state.store);

    match &outcome {
        Ok(summary) => {
            if !summary.verified_findings.is_empty() {
                let dispatch_scope = state.scope.lock().await.clone();
                let _ = dispatch_alerts_for_findings(
                    &state.store,
                    &dispatch_scope,
                    &summary.verified_findings,
                )
                .await;
            }
            emit_agent_stream(
                &app,
                &AgentStreamPayload {
                    run_id: run_id.clone(),
                    kind: "tool_end".to_string(),
                    delta: None,
                    tool_name: Some("autonomous_loop".to_string()),
                    summary: Some(sanitize_stream_text(
                        &format!(
                            "Completed {} turn(s), {} tool call(s), {} verified finding(s).",
                            summary.turns_executed,
                            summary.tool_calls_executed,
                            summary.verified_findings.len()
                        ),
                        MAX_AGENT_STREAM_SUMMARY_CHARS,
                    )),
                    error: None,
                    provider: Some(provider.clone()),
                },
            );
            for payload in chunk_agent_stream_tokens(
                &run_id,
                Some(&provider),
                &summary.final_answer,
                MAX_AGENT_STREAM_CHUNK_CHARS,
            ) {
                emit_agent_stream(&app, &payload);
            }
        }
        Err(err) => {
            emit_agent_stream(
                &app,
                &AgentStreamPayload {
                    run_id,
                    kind: "error".to_string(),
                    delta: None,
                    tool_name: Some("autonomous_loop".to_string()),
                    summary: None,
                    error: Some(sanitize_stream_text(err, MAX_AGENT_STREAM_SUMMARY_CHARS)),
                    provider: Some(provider),
                },
            );
        }
    }
    outcome
}

#[tauri::command]
async fn diff_auth_roles_request(
    state: tauri::State<'_, Arc<DesktopState>>,
    method: String,
    url: String,
    headers: HeaderList,
    body: String,
    baseline_role: String,
    test_role: String,
) -> Result<RoleDiffResult, String> {
    let policy = state.scope.lock().await.clone();
    let vault = state.vault.lock().await.clone();
    let base_hdr = parse_auth_role(&baseline_role)
        .ok()
        .and_then(|r| vault.header_for_role(r).ok());
    let test_hdr = parse_auth_role(&test_role)
        .ok()
        .and_then(|r| vault.header_for_role(r).ok());
    let req = ReplayRequest {
        method,
        url,
        headers,
        body: body.into_bytes(),
    };
    diff_role_replay(
        &req,
        &baseline_role,
        base_hdr.as_ref().map(|(k, v)| (k.as_str(), v.as_str())),
        &test_role,
        test_hdr.as_ref().map(|(k, v)| (k.as_str(), v.as_str())),
        &policy,
        &state.store,
        ReplayOptions {
            blobs: Some(&state.blobs),
            bus: Some(&state.bus),
            tool_source: ToolSource::Repeater,
            ..ReplayOptions::default()
        },
    )
    .await
    .map_err(|e| e.to_string())
}

/// How a new Terminal session's shell starts; ignored when the session already runs.
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct PtySpawnOptions {
    /// The Shell setting (empty: the login shell).
    shell: String,
    native_prompt: bool,
    native_completion: bool,
    prompt_blank_line: bool,
    prompt_collapse: bool,
    /// The folder the shell starts in, as typed (`~` is home); the workspace folder when it is
    /// empty or names no existing directory.
    cwd: Option<String>,
}

/// Spawn (or reattach to) a Terminal session. A Shell setting that names no runnable shell is an
/// error the pane shows. `cwd` picks the start folder; the other options become the shell's
/// `PENTA_*` flags. Like the shell, they apply to new sessions only.
#[tauri::command]
async fn pty_ensure(
    app: AppHandle,
    state: tauri::State<'_, Arc<DesktopState>>,
    session_id: Option<String>,
    cols: Option<u16>,
    rows: Option<u16>,
    options: Option<PtySpawnOptions>,
) -> Result<PtyEnsurePayload, String> {
    let sid = session_id.unwrap_or_else(|| "shell-1".to_string());
    {
        let sessions = state.pty_sessions.lock().await;
        if let Some(existing) = sessions.get(&sid) {
            if let (Some(c), Some(r)) = (cols, rows) {
                let _ = existing.session.resize(c, r);
            }
            let buf = existing.scrollback.lock().await;
            let replay_utf8 = String::from_utf8_lossy(&buf).into_owned();
            return Ok(PtyEnsurePayload {
                session_id: sid,
                replay_utf8,
                existed: true,
                completion_token: existing.completion_token.clone(),
            });
        }
        validate_pty_session_capacity(sessions.len())?;
    }

    let proxy_url = state
        .active_proxy
        .lock()
        .await
        .as_ref()
        .map(|p| format!("http://{}", p.addr));
    let options = options.unwrap_or_default();
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let working_dir = options
        .cwd
        .as_deref()
        .and_then(|requested| penta_policy::resolve_start_folder(requested, home.as_deref()))
        .unwrap_or_else(|| state.folder.clone());
    let mut cfg = PtyConfig::for_workspace(working_dir, proxy_url);
    if let Some(c) = cols {
        cfg.cols = c;
    }
    if let Some(r) = rows {
        cfg.rows = r;
    }
    let shell_line = options.shell;
    // The first bare shell name asks the login shell for its PATH, which may take a moment.
    cfg.shell = tokio::task::spawn_blocking(move || penta_pty::resolve_shell_setting(&shell_line))
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())?;
    cfg.integration_dir = shell_integration_dir();
    cfg.native_prompt = options.native_prompt;
    cfg.native_completion = options.native_completion;
    cfg.prompt_blank_line = options.prompt_blank_line;
    cfg.prompt_collapse = options.prompt_collapse;
    // Completion payloads must echo this per-session secret (only the shell's environment has
    // it), so a program printing a look-alike payload cannot drive the completion popover.
    let completion_token = Some(penta_policy::generate_run_nonce());
    cfg.completion_token.clone_from(&completion_token);
    // A start folder can exist yet refuse entry (`drwx------` of another user); then the shell
    // starts in the workspace folder, as for any other folder it cannot use.
    let spawned = match PtySession::spawn(&cfg, state.bus.clone()) {
        Err(_) if cfg.working_dir != state.folder => {
            cfg.working_dir.clone_from(&state.folder);
            PtySession::spawn(&cfg, state.bus.clone())
        }
        spawned => spawned,
    };
    let (session, mut rx) = spawned.map_err(|e| e.to_string())?;
    let scrollback = Arc::new(Mutex::new(Vec::<u8>::new()));
    let entry = PtyEntry {
        session,
        scrollback: Arc::clone(&scrollback),
        completion_token: completion_token.clone(),
    };
    {
        let mut sessions = state.pty_sessions.lock().await;
        if let Some(existing) = sessions.get(&sid) {
            if let (Some(c), Some(r)) = (cols, rows) {
                let _ = existing.session.resize(c, r);
            }
            let buf = existing.scrollback.lock().await;
            let replay_utf8 = String::from_utf8_lossy(&buf).into_owned();
            return Ok(PtyEnsurePayload {
                session_id: sid,
                replay_utf8,
                existed: true,
                completion_token: existing.completion_token.clone(),
            });
        }
        validate_pty_session_capacity(sessions.len())?;
        sessions.insert(sid.clone(), entry);
    }

    let emit_sid = sid.clone();
    tokio::spawn(async move {
        let mut decoder = penta_pty::Utf8Stream::default();
        while let Some(chunk) = rx.recv().await {
            {
                let mut buf = scrollback.lock().await;
                buf.extend_from_slice(&chunk);
                if buf.len() > MAX_PTY_SCROLLBACK_BYTES {
                    let excess = buf.len() - MAX_PTY_SCROLLBACK_BYTES;
                    buf.drain(..excess);
                }
            }
            let text = decoder.decode(&chunk);
            if text.is_empty() {
                continue;
            }
            let _ = app.emit(
                "pty://output",
                PtyOutputEvent {
                    session_id: emit_sid.clone(),
                    data: text,
                },
            );
        }
    });

    Ok(PtyEnsurePayload {
        session_id: sid,
        replay_utf8: String::new(),
        existed: false,
        completion_token,
    })
}

/// Install the shell integration scripts under `~/.penta/shell-integration` (Penta's own folder,
/// next to `desktop.json`), once per run. Without it the shell still starts, just without
/// integration.
fn shell_integration_dir() -> Option<PathBuf> {
    static DIR: LazyLock<Option<PathBuf>> = LazyLock::new(|| {
        let root = desktop_config_path()?.parent()?.to_path_buf();
        if let Err(err) = std::fs::create_dir_all(&root) {
            eprintln!("could not create {}: {err}", root.display());
            return None;
        }
        penta_pty::install_shell_integration(&root)
            .map_err(|err| eprintln!("{err}"))
            .ok()
    });
    DIR.clone()
}

#[tauri::command]
async fn pty_spawn(
    app: AppHandle,
    state: tauri::State<'_, Arc<DesktopState>>,
    session_id: Option<String>,
    cols: Option<u16>,
    rows: Option<u16>,
) -> Result<PtyEnsurePayload, String> {
    pty_ensure(app, state, session_id, cols, rows, None).await
}

#[tauri::command]
async fn pty_close(
    state: tauri::State<'_, Arc<DesktopState>>,
    session_id: String,
) -> Result<bool, String> {
    Ok(state
        .pty_sessions
        .lock()
        .await
        .remove(&session_id)
        .is_some())
}

#[tauri::command]
async fn list_pty_sessions(
    state: tauri::State<'_, Arc<DesktopState>>,
) -> Result<Vec<String>, String> {
    Ok(state.pty_sessions.lock().await.keys().cloned().collect())
}

#[tauri::command]
async fn pty_write(
    state: tauri::State<'_, Arc<DesktopState>>,
    session_id: Option<String>,
    data: String,
) -> Result<(), String> {
    validate_pty_write_size(data.len())?;
    let sid = session_id.unwrap_or_else(|| "shell-1".to_string());
    let guard = state.pty_sessions.lock().await;
    let pty = guard
        .get(&sid)
        .ok_or_else(|| format!("PTY session '{sid}' is not running"))?;
    pty.session
        .write_input(data.as_bytes())
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn pty_paste_for_review(
    state: tauri::State<'_, Arc<DesktopState>>,
    session_id: Option<String>,
    command: String,
) -> Result<(), String> {
    validate_pty_write_size(command.len())?;
    let sid = session_id.unwrap_or_else(|| "shell-1".to_string());
    let guard = state.pty_sessions.lock().await;
    let pty = guard
        .get(&sid)
        .ok_or_else(|| format!("PTY session '{sid}' is not running"))?;
    pty.session
        .paste_command_for_review(&command)
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn pty_resize(
    state: tauri::State<'_, Arc<DesktopState>>,
    session_id: Option<String>,
    cols: u16,
    rows: u16,
) -> Result<(), String> {
    let sid = session_id.unwrap_or_else(|| "shell-1".to_string());
    let guard = state.pty_sessions.lock().await;
    if let Some(pty) = guard.get(&sid) {
        pty.session.resize(cols, rows).map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// Whether the pane's shell has its terminal back (no job runs in it). The pane asks while a
/// program's surface is live, to clean up after a program that died without closing it.
#[tauri::command]
async fn pty_shell_in_foreground(
    state: tauri::State<'_, Arc<DesktopState>>,
    session_id: String,
) -> Result<Option<bool>, String> {
    let guard = state.pty_sessions.lock().await;
    Ok(guard
        .get(&session_id)
        .and_then(|pty| pty.session.shell_in_foreground()))
}

/// Zooms the main webview to `factor` for the UI font size setting. App command rather than the
/// `core:webview` zoom grant, so the frontend can only set a clamped zoom on its own webview.
#[tauri::command]
fn set_ui_zoom(webview: tauri::Webview, factor: f64) -> Result<(), String> {
    if !factor.is_finite() {
        return Err("zoom must be a finite number".to_string());
    }
    webview
        .set_zoom(factor.clamp(0.5, 2.0))
        .map_err(|e| e.to_string())
}

/// The command name of the job holding the pane's terminal (`vim`, `cargo`), or `None` while the
/// shell itself does (or the session is unknown, or the OS cannot say).
#[tauri::command]
async fn pty_foreground_process(
    state: tauri::State<'_, Arc<DesktopState>>,
    session_id: String,
) -> Result<Option<String>, String> {
    let guard = state.pty_sessions.lock().await;
    Ok(guard
        .get(&session_id)
        .and_then(|pty| pty.session.foreground_process()))
}

#[tauri::command]
fn evaluate_terminal_command(
    state: tauri::State<'_, Arc<DesktopState>>,
    command: String,
) -> PolicyDecision {
    approval_gate::gate_command(&state.store, &command, "operator")
}

#[tauri::command]
fn load_dual_graphs(
    state: tauri::State<'_, Arc<DesktopState>>,
) -> Result<DualGraphPayload, String> {
    let assets = state
        .store
        .load_asset_graph()
        .map_err(|e| e.to_string())?
        .export_snapshot();
    let exploration = state
        .store
        .load_exploration_graph()
        .map_err(|e| e.to_string())?
        .export_snapshot();
    Ok(DualGraphPayload {
        assets,
        exploration,
    })
}

#[tauri::command]
fn list_traffic(
    state: tauri::State<'_, Arc<DesktopState>>,
    limit: usize,
) -> Result<Vec<TrafficDetailPayload>, String> {
    let clamped = clamp_ipc_limit(limit, MAX_IPC_LIST_LIMIT);
    let records = state
        .store
        .list_traffic(clamped)
        .map_err(|e| e.to_string())?;
    Ok(records
        .into_iter()
        .map(|record| traffic_detail(&state, record))
        .collect())
}

/// Fetch one captured exchange with decoded bodies, for send-to actions on rows outside the loaded page.
#[tauri::command]
fn get_traffic(
    state: tauri::State<'_, Arc<DesktopState>>,
    id: i64,
) -> Result<Option<TrafficDetailPayload>, String> {
    let record = state
        .store
        .get_traffic_by_id(id)
        .map_err(|e| e.to_string())?;
    Ok(record.map(|record| traffic_detail(&state, record)))
}

fn traffic_detail(state: &DesktopState, record: TrafficRecord) -> TrafficDetailPayload {
    traffic_detail_from(&state.blobs, record)
}

/// A stored exchange with its bodies loaded from `blobs` and decoded to text.
fn traffic_detail_from(blobs: &BlobStore, record: TrafficRecord) -> TrafficDetailPayload {
    let body = |hash: Option<&str>, headers_json: &str| {
        let raw = hash.and_then(|h| blobs.get(h).ok()).unwrap_or_default();
        let headers = HeaderList::from_json(headers_json).unwrap_or_default();
        let text = decode_body_for_text(headers.get_joined("content-encoding").as_deref(), &raw);
        let binary = text.is_empty() && !raw.is_empty();
        (text, raw, binary)
    };
    let (request_body, request_body_raw, request_body_binary) = body(
        record.request_blob_hash.as_deref(),
        &record.request_headers_json,
    );
    let (response_body, response_body_raw, response_body_binary) = body(
        record.response_blob_hash.as_deref(),
        &record.response_headers_json,
    );
    TrafficDetailPayload {
        record,
        request_body,
        response_body,
        request_body_raw,
        response_body_raw,
        request_body_binary,
        response_body_binary,
    }
}

#[tauri::command]
fn search_traffic_fts(
    state: tauri::State<'_, Arc<DesktopState>>,
    query: String,
    limit: usize,
) -> Result<Vec<TrafficSearchHit>, String> {
    state
        .store
        .search_traffic_fts(&query, clamp_ipc_limit(limit, MAX_IPC_LIST_LIMIT))
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn list_ws_frames(
    state: tauri::State<'_, Arc<DesktopState>>,
    limit: usize,
) -> Result<Vec<WebSocketFrameRecord>, String> {
    state
        .store
        .list_ws_frames(None, clamp_ipc_limit(limit, MAX_IPC_LIST_LIMIT))
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn export_traffic_har_json(
    state: tauri::State<'_, Arc<DesktopState>>,
    limit: usize,
) -> Result<String, String> {
    let records = state
        .store
        .list_traffic(clamp_ipc_limit(limit, MAX_IPC_LIST_LIMIT))
        .map_err(|e| e.to_string())?;
    let har = export_traffic_har(&records, Some(&state.blobs));
    let raw = serde_json::to_string_pretty(&har).map_err(|e| e.to_string())?;
    Ok(redact_export_payload(&raw))
}

#[tauri::command]
fn export_findings_report(
    state: tauri::State<'_, Arc<DesktopState>>,
    format: String,
) -> Result<String, String> {
    let findings = state.store.list_findings().map_err(|e| e.to_string())?;
    if format.eq_ignore_ascii_case("sarif") {
        let results: Vec<Value> = findings
            .iter()
            .map(|f| {
                let level = match f.severity.to_ascii_lowercase().as_str() {
                    "critical" | "high" => "error",
                    "medium" => "warning",
                    _ => "note",
                };
                json!({
                    "ruleId": f.vuln_class,
                    "level": level,
                    "message": { "text": format!("{}: {}", f.title, f.summary) },
                    "properties": { "id": f.id, "status": f.status, "poc": f.poc_script }
                })
            })
            .collect();
        let sarif = json!({
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [{
                "tool": { "driver": { "name": "Penta", "version": env!("CARGO_PKG_VERSION") } },
                "results": results
            }]
        });
        let raw = serde_json::to_string_pretty(&sarif).map_err(|e| e.to_string())?;
        return Ok(redact_export_payload(&raw));
    }

    let mut md = String::from("# Penta Verified Findings Report\n\n");
    for f in findings {
        md.push_str(&format!(
            "## {} — {} [{} · {}]\n\n- **Class:** {}\n- **Asset:** {}\n\n{}\n",
            f.id,
            f.title,
            f.severity.to_uppercase(),
            f.status,
            f.vuln_class,
            f.asset_id.as_deref().unwrap_or("unassigned"),
            f.summary
        ));
        if let Some(poc) = f.poc_script {
            md.push_str(&format!("\n```bash\n{poc}\n```\n\n"));
        }
    }
    Ok(redact_export_payload(&md))
}

#[tauri::command]
fn verify_workspace_integrity(
    state: tauri::State<'_, Arc<DesktopState>>,
) -> Result<IntegrityReport, String> {
    state
        .store
        .verify_workspace_integrity(&state.blobs)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn list_findings(state: tauri::State<'_, Arc<DesktopState>>) -> Result<Vec<FindingRecord>, String> {
    state.store.list_findings().map_err(|e| e.to_string())
}

#[tauri::command]
async fn latest_mentor_cards(
    state: tauri::State<'_, Arc<DesktopState>>,
) -> Result<Vec<MentorCard>, String> {
    let events = state.bus.snapshot();
    let mut mentor = state.mentor.lock().await;
    let mut cards = Vec::new();
    for ev in &events {
        if let Some(card) = mentor.explain_event(ev)
            && !cards
                .iter()
                .any(|c: &MentorCard| c.concept_key == card.concept_key)
        {
            cards.push(card);
        }
    }
    Ok(cards)
}

#[derive(Debug, Serialize)]
pub struct AlwaysAllowCheckPayload {
    pub eligible: bool,
    pub prefix: Option<String>,
    pub reason: Option<String>,
}

#[tauri::command]
fn check_always_allow_prefix(command: String) -> AlwaysAllowCheckPayload {
    match validate_always_allow_prefix(&command) {
        Ok(argv) => {
            let prefix = argv.into_iter().take(2).collect::<Vec<_>>().join(" ");
            AlwaysAllowCheckPayload {
                eligible: true,
                prefix: Some(prefix),
                reason: None,
            }
        }
        Err(err) => AlwaysAllowCheckPayload {
            eligible: false,
            prefix: None,
            reason: Some(err.to_string()),
        },
    }
}

#[tauri::command]
fn list_approval_rules(
    state: tauri::State<'_, Arc<DesktopState>>,
) -> Result<Vec<ApprovalRuleRecord>, String> {
    state.store.list_approval_rules().map_err(|e| e.to_string())
}

#[tauri::command]
fn upsert_approval_rule(
    state: tauri::State<'_, Arc<DesktopState>>,
    id: String,
    name: String,
    enabled: bool,
    match_kind: String,
    pattern: String,
    action: String,
) -> Result<ApprovalRuleRecord, String> {
    approval_gate::save_rule(
        &state.store,
        id,
        name,
        enabled,
        &match_kind,
        pattern,
        &action,
    )
}

#[tauri::command]
fn delete_approval_rule(
    state: tauri::State<'_, Arc<DesktopState>>,
    id: String,
) -> Result<bool, String> {
    state
        .store
        .delete_approval_rule(&id)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn get_noise_profile(
    state: tauri::State<'_, Arc<DesktopState>>,
) -> Result<NoiseProfileSpec, String> {
    let raw = state
        .store
        .get_kv("noise_profile")
        .map_err(|e| e.to_string())?
        .unwrap_or_else(|| "balanced".to_string());
    Ok(NoiseProfile::from_str_lossy(&raw).spec())
}

#[tauri::command]
async fn set_noise_profile(
    state: tauri::State<'_, Arc<DesktopState>>,
    profile: String,
) -> Result<NoiseProfileSpec, String> {
    let parsed = NoiseProfile::from_str_lossy(&profile);
    state
        .store
        .set_kv("noise_profile", parsed.as_str(), now_ms())
        .map_err(|e| e.to_string())?;
    let mut guard = state.pacer.lock().await;
    *guard = EgressPacer::from_profile(parsed);
    Ok(parsed.spec())
}

#[tauri::command]
async fn get_noise_host_stats(
    state: tauri::State<'_, Arc<DesktopState>>,
) -> Result<Vec<HostPaceStats>, String> {
    let guard = state.pacer.lock().await;
    Ok(guard.host_stats())
}

#[tauri::command]
fn list_coverage_entries(
    state: tauri::State<'_, Arc<DesktopState>>,
) -> Result<Vec<CoverageEntryRecord>, String> {
    state
        .store
        .list_coverage_entries()
        .map_err(|e| e.to_string())
}

/// The coverage row the operator submitted, refused when the surface is empty or the outcome is
/// not one of the five ledger outcomes (ARTEX `coverage_ledger` CHECK); a typo would otherwise be
/// stored and counted as `needs_followup` by the compliance matrix.
fn coverage_entry_from_input(
    id: String,
    surface: String,
    risk_area: String,
    outcome: &str,
    evidence: String,
    reason: String,
) -> Result<CoverageEntryRecord, String> {
    let Some(outcome) = CoverageOutcome::parse(outcome) else {
        return Err(format!(
            "unknown coverage outcome '{outcome}': expected one of {}",
            CANONICAL_COVERAGE_OUTCOMES.join(", ")
        ));
    };
    if surface.trim().is_empty() {
        return Err("coverage surface must not be empty".to_owned());
    }
    Ok(CoverageEntryRecord {
        id,
        surface,
        risk_area,
        outcome: outcome.as_str().to_owned(),
        evidence,
        reason,
        updated_at_ms: now_ms(),
    })
}

#[tauri::command]
fn upsert_coverage_entry(
    state: tauri::State<'_, Arc<DesktopState>>,
    id: String,
    surface: String,
    risk_area: String,
    outcome: String,
    evidence: String,
    reason: String,
) -> Result<CoverageEntryRecord, String> {
    let rec = coverage_entry_from_input(id, surface, risk_area, &outcome, evidence, reason)?;
    state
        .store
        .upsert_coverage_entry(&rec)
        .map_err(|e| e.to_string())?;
    Ok(rec)
}

#[tauri::command]
fn compute_finding_fingerprint_cmd(
    vuln_class: String,
    asset: String,
    path_or_url: String,
) -> String {
    compute_finding_fingerprint(&vuln_class, &asset, &path_or_url)
}

#[tauri::command]
async fn retest_finding(
    state: tauri::State<'_, Arc<DesktopState>>,
    finding_id: String,
    method: String,
    url: String,
    role: Option<String>,
) -> Result<FindingRetestRecord, String> {
    let scope = state.scope.lock().await.clone();
    let vault = state.vault.lock().await.clone();
    let finding = state
        .store
        .list_findings()
        .ok()
        .and_then(|rows| rows.into_iter().find(|f| f.id == finding_id));
    let (mut headers, body) =
        load_finding_original_request(&state.store, &state.blobs, &finding_id);
    let _ = inject_retest_vault_role_header(
        &mut headers,
        &vault,
        &scope,
        &url,
        finding.as_ref(),
        role.as_deref(),
    );
    let req = ReplayRequest {
        method,
        url,
        headers,
        body,
    };
    let ts = now_ms();
    let (verdict, status_code, summary, evidence_blob_hash) = match replay_request(
        &req,
        &scope,
        &state.store,
        Some(&state.blobs),
        Some(&state.bus),
    )
    .await
    {
        Ok(resp) => {
            let (verdict_str, summary_str) =
                classify_retest_status(resp.status_code, resp.body_utf8.len(), resp.duration_ms);
            let evidence_bytes = build_retest_evidence_blob(&resp);
            let blob_hash = state.blobs.put(&evidence_bytes).ok();
            (
                verdict_str.to_string(),
                Some(resp.status_code),
                summary_str,
                blob_hash,
            )
        }
        Err(err) => (
            "inconclusive".to_string(),
            None,
            format!("Retest inconclusive: {err}"),
            None,
        ),
    };
    let row_id = state
        .store
        .record_finding_retest(
            &finding_id,
            ts,
            &verdict,
            status_code,
            &summary,
            evidence_blob_hash.as_deref(),
        )
        .map_err(|e| e.to_string())?;
    Ok(FindingRetestRecord {
        id: row_id,
        finding_id,
        timestamp_ms: ts,
        verdict,
        status_code,
        summary,
        evidence_blob_hash,
    })
}

#[tauri::command]
fn list_finding_retests(
    state: tauri::State<'_, Arc<DesktopState>>,
    finding_id: Option<String>,
) -> Result<Vec<FindingRetestRecord>, String> {
    state
        .store
        .list_finding_retests(finding_id.as_deref())
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn search_knowledge_base(
    query: String,
    framework: Option<String>,
    limit: Option<usize>,
) -> Vec<KnowledgeEntry> {
    search_knowledge(
        &query,
        framework.as_deref(),
        clamp_ipc_limit(limit.unwrap_or(20), MAX_IPC_LIST_LIMIT),
    )
}

#[tauri::command]
fn list_playbook_skills_cmd(state: tauri::State<'_, Arc<DesktopState>>) -> Vec<PlaybookSkill> {
    list_playbook_skills(Some(&state.workspace_dir))
}

#[tauri::command]
fn save_playbook_skill_cmd(
    state: tauri::State<'_, Arc<DesktopState>>,
    id: String,
    markdown: String,
) -> Result<PlaybookSkill, String> {
    save_playbook_skill(&state.workspace_dir, &id, &markdown)
}

/// A `/btw` question with the earlier answered exchanges it follows up on.
#[derive(Debug, Deserialize)]
struct SideQuestionAsk {
    question: String,
    #[serde(default)]
    history: Vec<SideQuestionExchange>,
}

#[tauri::command]
async fn ask_side_question_cmd(
    app: AppHandle,
    state: tauri::State<'_, Arc<DesktopState>>,
    ask: SideQuestionAsk,
    provider: Option<String>,
    base_url: Option<String>,
    model: Option<String>,
    api_key: Option<String>,
) -> Result<SideQuestionResponse, String> {
    let SideQuestionAsk { question, history } = ask;
    let run_id = format!("side-question-{}", now_ms());
    let provider_label = provider.clone();
    let scope = state.scope.lock().await.clone();
    let profile = match (provider, base_url, model) {
        (Some(p), Some(url), Some(m)) if !url.trim().is_empty() && !m.trim().is_empty() => {
            let kind = match p.to_ascii_lowercase().as_str() {
                "anthropic" => LlmProviderKind::Anthropic,
                "ollama" => LlmProviderKind::Ollama,
                _ => LlmProviderKind::OpenAiCompatible,
            };
            Some(ModelProfile {
                id: "side-question".to_string(),
                provider: kind,
                base_url: url,
                model: m,
            })
        }
        _ => None,
    };
    emit_agent_stream(
        &app,
        &AgentStreamPayload {
            run_id: run_id.clone(),
            kind: "tool_start".to_string(),
            delta: None,
            tool_name: Some("side_question".to_string()),
            summary: Some(sanitize_stream_text(
                &question,
                MAX_AGENT_STREAM_SUMMARY_CHARS,
            )),
            error: None,
            provider: provider_label.clone(),
        },
    );
    let response =
        answer_side_question(&question, &history, &state.store, &scope, profile, api_key).await;
    emit_agent_stream(
        &app,
        &AgentStreamPayload {
            run_id: run_id.clone(),
            kind: "tool_end".to_string(),
            delta: None,
            tool_name: Some("side_question".to_string()),
            summary: Some(format!(
                "Snapshot analyzed ({} findings, {} traffic, {} coverage).",
                response.findings_count, response.traffic_count, response.coverage_count
            )),
            error: None,
            provider: provider_label.clone(),
        },
    );
    for payload in chunk_agent_stream_tokens(
        &run_id,
        provider_label.as_deref(),
        &response.answer,
        MAX_AGENT_STREAM_CHUNK_CHARS,
    ) {
        emit_agent_stream(&app, &payload);
    }
    Ok(response)
}

#[tauri::command]
fn list_llm_breaker_status(
    state: tauri::State<'_, Arc<DesktopState>>,
    profile_ids: Vec<String>,
) -> Vec<BreakerStatus> {
    state.llm_breakers.snapshot(&profile_ids, now_ms())
}

fn reset_and_persist_llm_breaker(
    breakers: &BreakerRegistry,
    store: &WorkspaceStore,
    profile_id: &str,
) -> bool {
    breakers.reset(profile_id);
    breakers.save_to_store(store);
    true
}

#[tauri::command]
fn reset_llm_breaker(state: tauri::State<'_, Arc<DesktopState>>, profile_id: String) -> bool {
    reset_and_persist_llm_breaker(&state.llm_breakers, &state.store, &profile_id)
}

#[tauri::command]
async fn enrich_asset_host_cmd(
    state: tauri::State<'_, Arc<DesktopState>>,
    target: String,
) -> Result<AssetEnrichmentResult, String> {
    let scope = state.scope.lock().await.clone();
    enrich_asset_target(&target, &scope, &state.store, Some(&state.bus)).await
}

#[derive(Debug, Serialize)]
pub struct Socks5StatusPayload {
    pub running: bool,
    pub listen_addr: Option<String>,
    pub connections_total: u64,
}

#[tauri::command]
async fn get_socks5_status(
    state: tauri::State<'_, Arc<DesktopState>>,
) -> Result<Socks5StatusPayload, String> {
    let guard = state.active_socks5.lock().await;
    if let Some(s) = guard.as_ref() {
        Ok(Socks5StatusPayload {
            running: true,
            listen_addr: Some(s.listen_addr.to_string()),
            connections_total: s
                .connections_total
                .load(std::sync::atomic::Ordering::Relaxed),
        })
    } else {
        Ok(Socks5StatusPayload {
            running: false,
            listen_addr: None,
            connections_total: 0,
        })
    }
}

#[tauri::command]
async fn start_socks5_session(
    state: tauri::State<'_, Arc<DesktopState>>,
    listen_addr: Option<String>,
) -> Result<Socks5StatusPayload, String> {
    let mut guard = state.active_socks5.lock().await;
    if let Some(existing) = guard.as_ref() {
        return Ok(Socks5StatusPayload {
            running: true,
            listen_addr: Some(existing.listen_addr.to_string()),
            connections_total: existing
                .connections_total
                .load(std::sync::atomic::Ordering::Relaxed),
        });
    }
    let scope = Arc::new(state.scope.lock().await.clone());
    let addr = listen_addr.unwrap_or_else(|| "127.0.0.1:10808".to_string());
    let validated_addr = validate_loopback_listen_addr(&addr)?;
    let running = start_socks5_proxy(&validated_addr.to_string(), scope, state.bus.clone())
        .await
        .map_err(|e| e.to_string())?;
    let payload = Socks5StatusPayload {
        running: true,
        listen_addr: Some(running.listen_addr.to_string()),
        connections_total: 0,
    };
    *guard = Some(running);
    Ok(payload)
}

#[tauri::command]
async fn stop_socks5_session(state: tauri::State<'_, Arc<DesktopState>>) -> Result<bool, String> {
    let mut guard = state.active_socks5.lock().await;
    if let Some(mut s) = guard.take() {
        s.shutdown();
        return Ok(true);
    }
    Ok(false)
}

#[tauri::command]
fn test_luau_http_hook(script: String, fn_name: String, payload: Value) -> Result<Value, String> {
    run_luau_http_hook(&script, &fn_name, &payload).map_err(|e| e.to_string())
}

#[tauri::command]
fn list_remote_mcp_servers(
    state: tauri::State<'_, Arc<DesktopState>>,
) -> Result<Vec<RemoteMcpServerConfig>, String> {
    let raw = state
        .store
        .get_kv("remote_mcp_servers_json")
        .map_err(|e| e.to_string())?;
    match raw {
        Some(json_str) => serde_json::from_str(&json_str).map_err(|e| e.to_string()),
        None => Ok(Vec::new()),
    }
}

#[tauri::command]
fn save_remote_mcp_servers(
    state: tauri::State<'_, Arc<DesktopState>>,
    servers: Vec<RemoteMcpServerConfig>,
) -> Result<Vec<RemoteMcpServerConfig>, String> {
    let json_str = serde_json::to_string(&servers).map_err(|e| e.to_string())?;
    state
        .store
        .set_kv("remote_mcp_servers_json", &json_str, now_ms())
        .map_err(|e| e.to_string())?;
    Ok(servers)
}

#[tauri::command]
async fn probe_remote_mcp_server_cmd(
    state: tauri::State<'_, Arc<DesktopState>>,
    server: RemoteMcpServerConfig,
) -> Result<RemoteMcpProbeResult, String> {
    let scope = state.scope.lock().await.clone();
    let clamped = prepare_remote_mcp_server_for_scope(server, &scope, false)?;
    probe_remote_mcp_tools(&clamped)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn list_alert_channels(
    state: tauri::State<'_, Arc<DesktopState>>,
) -> Result<Vec<AlertChannelConfig>, String> {
    let raw = state
        .store
        .get_kv("alert_channels_json")
        .map_err(|e| e.to_string())?;
    match raw {
        Some(json_str) => serde_json::from_str(&json_str).map_err(|e| e.to_string()),
        None => Ok(Vec::new()),
    }
}

#[tauri::command]
fn save_alert_channels(
    state: tauri::State<'_, Arc<DesktopState>>,
    channels: Vec<AlertChannelConfig>,
) -> Result<Vec<AlertChannelConfig>, String> {
    let json_str = serde_json::to_string(&channels).map_err(|e| e.to_string())?;
    state
        .store
        .set_kv("alert_channels_json", &json_str, now_ms())
        .map_err(|e| e.to_string())?;
    Ok(channels)
}

#[tauri::command]
fn preview_alert_channel_payload(channel: AlertChannelConfig) -> Value {
    let sample = AlertSnapshot {
        title: "Sample Verified Finding".to_string(),
        severity: if channel.min_severity.is_empty() {
            "high".to_string()
        } else {
            channel.min_severity.clone()
        },
        vuln_class: "CWE-639".to_string(),
        asset: "lab.local".to_string(),
        summary: "Test alert rendered by Penta outbound alert dispatcher.".to_string(),
    };
    render_alert_payload(channel.kind, &sample)
}

#[tauri::command]
fn list_hypotheses_cmd(
    state: tauri::State<'_, Arc<DesktopState>>,
) -> Result<Vec<HypothesisRecord>, String> {
    state.store.list_hypotheses().map_err(|e| e.to_string())
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpsertHypothesisInput {
    id: String,
    hypothesis: String,
    direction: String,
    status: String,
    close_reason: String,
    new_evidence: String,
    reopen_reason: String,
}

impl UpsertHypothesisInput {
    fn into_record(self, updated_at_ms: i64) -> Result<HypothesisRecord, String> {
        if self.status == "closed" && self.close_reason.trim().is_empty() {
            return Err("closing a hypothesis requires a close_reason".to_string());
        }
        Ok(HypothesisRecord {
            id: self.id,
            hypothesis: self.hypothesis,
            direction: self.direction,
            status: self.status,
            close_reason: self.close_reason,
            new_evidence: self.new_evidence,
            reopen_reason: self.reopen_reason,
            updated_at_ms,
        })
    }
}

#[tauri::command]
fn upsert_hypothesis_cmd(
    state: tauri::State<'_, Arc<DesktopState>>,
    payload: UpsertHypothesisInput,
) -> Result<HypothesisRecord, String> {
    let rec = payload.into_record(now_ms())?;
    state
        .store
        .upsert_hypothesis(&rec)
        .map_err(|e| e.to_string())?;
    Ok(rec)
}

#[tauri::command]
fn list_luau_hooks_cmd(
    state: tauri::State<'_, Arc<DesktopState>>,
) -> Result<Vec<LuauHookRecord>, String> {
    state.store.list_luau_hooks().map_err(|e| e.to_string())
}

fn upsert_luau_hook_versioned(
    store: &WorkspaceStore,
    id: String,
    name: String,
    phase: String,
    enabled: bool,
    script: String,
) -> Result<LuauHookRecord, String> {
    proxy_pipeline::validate_luau_hook(&phase, &script)?;
    let existing_version = store
        .list_luau_hooks()
        .map_err(|e| e.to_string())?
        .into_iter()
        .find(|h| h.id == id)
        .map(|h| h.version);
    let version = existing_version.map_or(1, |v| v.saturating_add(1));
    let rec = LuauHookRecord {
        id,
        name,
        phase,
        enabled,
        version,
        script,
        updated_at_ms: now_ms(),
    };
    store.upsert_luau_hook(&rec).map_err(|e| e.to_string())?;
    Ok(rec)
}

#[tauri::command]
async fn upsert_luau_hook_cmd(
    state: tauri::State<'_, Arc<DesktopState>>,
    id: String,
    name: String,
    phase: String,
    enabled: bool,
    script: String,
) -> Result<LuauHookRecord, String> {
    let rec = upsert_luau_hook_versioned(&state.store, id, name, phase, enabled, script)?;
    proxy_pipeline::refresh_proxy_pipeline(&state).await?;
    Ok(rec)
}

#[tauri::command]
async fn delete_luau_hook_cmd(
    state: tauri::State<'_, Arc<DesktopState>>,
    id: String,
) -> Result<bool, String> {
    let removed = state
        .store
        .delete_luau_hook(&id)
        .map_err(|e| e.to_string())?;
    proxy_pipeline::refresh_proxy_pipeline(&state).await?;
    Ok(removed)
}

#[tauri::command]
fn list_sse_events_cmd(
    state: tauri::State<'_, Arc<DesktopState>>,
    limit: usize,
) -> Result<Vec<SseEventRecord>, String> {
    state
        .store
        .list_sse_events(clamp_ipc_limit(limit, MAX_IPC_LIST_LIMIT))
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn list_asset_intercept_rules_cmd(
    state: tauri::State<'_, Arc<DesktopState>>,
) -> Result<Vec<AssetInterceptRuleRecord>, String> {
    state
        .store
        .list_asset_intercept_rules()
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn upsert_asset_intercept_rule_cmd(
    state: tauri::State<'_, Arc<DesktopState>>,
    id: String,
    name: String,
    enabled: bool,
    match_kind: String,
    pattern: String,
    action: String,
) -> Result<AssetInterceptRuleRecord, String> {
    let rec = AssetInterceptRuleRecord {
        id,
        name,
        enabled,
        match_kind,
        pattern,
        action,
        created_at_ms: now_ms(),
    };
    state
        .store
        .upsert_asset_intercept_rule(&rec)
        .map_err(|e| e.to_string())?;
    proxy_pipeline::refresh_proxy_pipeline(&state).await?;
    Ok(rec)
}

#[tauri::command]
async fn delete_asset_intercept_rule_cmd(
    state: tauri::State<'_, Arc<DesktopState>>,
    id: String,
) -> Result<bool, String> {
    let removed = state
        .store
        .delete_asset_intercept_rule(&id)
        .map_err(|e| e.to_string())?;
    proxy_pipeline::refresh_proxy_pipeline(&state).await?;
    Ok(removed)
}

#[tauri::command]
fn list_command_audits_cmd(
    state: tauri::State<'_, Arc<DesktopState>>,
    limit: usize,
) -> Result<Vec<CommandAuditRecord>, String> {
    state
        .store
        .list_command_audits(clamp_ipc_limit(limit, MAX_IPC_LIST_LIMIT))
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn dispatch_alert_channel_cmd(
    state: tauri::State<'_, Arc<DesktopState>>,
    channel: AlertChannelConfig,
    title: Option<String>,
    summary: Option<String>,
) -> Result<AlertDeliveryRecord, String> {
    let scope = state.scope.lock().await.clone();
    validate_outbound_endpoint_against_scope(&channel.endpoint_url, &scope, "alert webhook")?;
    let snap = AlertSnapshot {
        title: title.unwrap_or_else(|| "Penta Test Alert".to_string()),
        severity: if channel.min_severity.is_empty() {
            "high".to_string()
        } else {
            channel.min_severity.clone()
        },
        vuln_class: "CWE-639".to_string(),
        asset: "workspace".to_string(),
        summary: summary.unwrap_or_else(|| {
            "Live alert delivery check from Penta Security Workbench.".to_string()
        }),
    };
    let rec =
        dispatch_alert_channel(&channel, &snap, scope.allow_loopback_lab(), &state.store).await;
    Ok(rec)
}

#[tauri::command]
fn list_alert_deliveries_cmd(
    state: tauri::State<'_, Arc<DesktopState>>,
    limit: usize,
) -> Result<Vec<AlertDeliveryRecord>, String> {
    state
        .store
        .list_alert_deliveries(clamp_ipc_limit(limit, MAX_IPC_LIST_LIMIT))
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn retry_alert_delivery_cmd(
    state: tauri::State<'_, Arc<DesktopState>>,
    delivery_id: i64,
) -> Result<AlertDeliveryRecord, String> {
    let scope = state.scope.lock().await.clone();
    retry_alert_delivery(&state.store, &scope, delivery_id).await
}

#[tauri::command]
fn bind_finding_evidence_cmd(
    state: tauri::State<'_, Arc<DesktopState>>,
    finding_id: String,
    traffic_id: i64,
    poe_level: String,
    note: String,
) -> Result<FindingEvidenceRecord, String> {
    let mut rec = FindingEvidenceRecord {
        id: 0,
        finding_id,
        traffic_id,
        poe_level,
        note,
        created_at_ms: now_ms(),
    };
    let id = state
        .store
        .bind_finding_evidence(&rec)
        .map_err(|e| e.to_string())?;
    rec.id = id;
    Ok(rec)
}

#[tauri::command]
fn list_finding_evidence_cmd(
    state: tauri::State<'_, Arc<DesktopState>>,
    finding_id: Option<String>,
) -> Result<Vec<FindingEvidenceRecord>, String> {
    state
        .store
        .list_finding_evidence(finding_id.as_deref())
        .map_err(|e| e.to_string())
}

fn upsert_finding_triage_preserving_fingerprint(
    store: &WorkspaceStore,
    finding_id: String,
    poe_level: String,
    triage_status: String,
    verification_note: String,
) -> Result<FindingTriageRecord, String> {
    let existing_fp = store
        .list_finding_triages()
        .map_err(|e| e.to_string())?
        .into_iter()
        .find(|t| t.finding_id == finding_id)
        .map(|t| t.fingerprint)
        .filter(|fp| !fp.is_empty())
        .unwrap_or_default();
    let rec = FindingTriageRecord {
        finding_id,
        fingerprint: existing_fp,
        poe_level,
        triage_status,
        verification_note,
        updated_at_ms: now_ms(),
    };
    store
        .upsert_finding_triage(&rec)
        .map_err(|e| e.to_string())?;
    Ok(rec)
}

#[tauri::command]
fn upsert_finding_triage_cmd(
    state: tauri::State<'_, Arc<DesktopState>>,
    finding_id: String,
    poe_level: String,
    triage_status: String,
    verification_note: String,
) -> Result<FindingTriageRecord, String> {
    upsert_finding_triage_preserving_fingerprint(
        &state.store,
        finding_id,
        poe_level,
        triage_status,
        verification_note,
    )
}

#[tauri::command]
fn list_finding_triages_cmd(
    state: tauri::State<'_, Arc<DesktopState>>,
) -> Result<Vec<FindingTriageRecord>, String> {
    state
        .store
        .list_finding_triages()
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn export_findings_multi_cmd(
    state: tauri::State<'_, Arc<DesktopState>>,
    format: String,
) -> Result<String, String> {
    let findings = state.store.list_findings().map_err(|e| e.to_string())?;
    let triages = state
        .store
        .list_finding_triages()
        .map_err(|e| e.to_string())?;
    let evidence = state
        .store
        .list_finding_evidence(None)
        .map_err(|e| e.to_string())?;
    let enriched = enrich_findings(&findings, &triages, &evidence);
    let rendered = match format.to_ascii_lowercase().as_str() {
        "csv" => export_findings_csv(&enriched),
        "json" => export_findings_json(&enriched),
        "sarif" => export_findings_sarif(&enriched),
        "html" => {
            let coverage = state.store.list_coverage_entries().unwrap_or_default();
            let passive = state.store.list_passive_alerts(200).unwrap_or_default();
            let ws_name = state
                .workspace_dir
                .file_name()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_else(|| "penta".to_string());
            export_executive_report_html(&ws_name, &enriched, &coverage, &passive)
        }
        _ => export_findings_markdown(&enriched),
    };
    Ok(redact_export_payload(&rendered))
}

#[tauri::command]
fn list_passive_alerts_cmd(
    state: tauri::State<'_, Arc<DesktopState>>,
    limit: usize,
) -> Result<Vec<PassiveAlertRecord>, String> {
    state
        .store
        .list_passive_alerts(clamp_ipc_limit(limit, MAX_IPC_LIST_LIMIT))
        .map_err(|e| e.to_string())
}

fn promote_passive_alert_in_store(
    store: &WorkspaceStore,
    alert_id: i64,
) -> Result<(FindingRecord, bool), String> {
    let alerts = store
        .list_passive_alerts(MAX_IPC_LIST_LIMIT)
        .map_err(|e| e.to_string())?;
    let alert = alerts
        .into_iter()
        .find(|a| a.id == alert_id)
        .ok_or_else(|| format!("passive alert #{alert_id} not found"))?;
    let fp = compute_finding_fingerprint(&alert.rule_id, &alert.host, &alert.path);

    if let Some(existing_fid) = store
        .find_finding_by_fingerprint(&fp)
        .map_err(|e| e.to_string())?
        && let Some(existing_finding) = store
            .list_findings()
            .map_err(|e| e.to_string())?
            .into_iter()
            .find(|f| f.id == existing_fid)
    {
        let _ = store.mark_passive_alert_promoted(alert_id, &existing_finding.id);
        return Ok((existing_finding, false));
    }

    let fid = format!(
        "passive-{}-{}",
        alert.rule_id.to_ascii_lowercase(),
        alert.id
    );
    let rec = FindingRecord {
        id: fid.clone(),
        title: alert.title.clone(),
        severity: alert.severity.clone(),
        vuln_class: alert.rule_id.clone(),
        status: "candidate".to_string(),
        asset_id: Some(format!("origin:{}", alert.host)),
        traffic_id: alert.traffic_id,
        summary: alert.evidence.clone(),
        poc_script: None,
        created_at_ms: now_ms(),
    };
    store.upsert_finding(&rec).map_err(|e| e.to_string())?;
    let _ = store.upsert_finding_triage(&FindingTriageRecord {
        finding_id: fid.clone(),
        fingerprint: fp,
        poe_level: "L2".to_string(),
        triage_status: "pending".to_string(),
        verification_note: "Promoted from live Passive Security Scanner.".to_string(),
        updated_at_ms: now_ms(),
    });
    if let Some(tid) = alert.traffic_id {
        let _ = store.bind_finding_evidence(&FindingEvidenceRecord {
            id: 0,
            finding_id: fid.clone(),
            traffic_id: tid,
            poe_level: "L2".to_string(),
            note: alert.evidence,
            created_at_ms: now_ms(),
        });
    }
    let _ = store.mark_passive_alert_promoted(alert_id, &fid);
    Ok((rec, true))
}

#[tauri::command]
async fn promote_passive_alert_cmd(
    state: tauri::State<'_, Arc<DesktopState>>,
    alert_id: i64,
) -> Result<FindingRecord, String> {
    let (rec, created) = promote_passive_alert_in_store(&state.store, alert_id)?;
    if created {
        let dispatch_scope = state.scope.lock().await.clone();
        let _ =
            dispatch_alerts_for_findings(&state.store, &dispatch_scope, std::slice::from_ref(&rec))
                .await;
    }
    Ok(rec)
}

#[tauri::command]
fn search_assets_dsl_cmd(
    state: tauri::State<'_, Arc<DesktopState>>,
    query: String,
) -> Result<Vec<SearchableAsset>, String> {
    let graph = state.store.load_asset_graph().map_err(|e| e.to_string())?;
    let snap = graph.export_snapshot();
    let searchable: Vec<SearchableAsset> = snap
        .nodes
        .iter()
        .map(SearchableAsset::from_asset_node)
        .collect();
    filter_assets_dsl(&searchable, &query).map_err(|e| e.to_string())
}

#[tauri::command]
fn get_site_map_cmd(
    state: tauri::State<'_, Arc<DesktopState>>,
) -> Result<Vec<SiteMapHost>, String> {
    let traffic = state.store.list_traffic(500).map_err(|e| e.to_string())?;
    Ok(build_site_map(&traffic))
}

#[tauri::command]
fn import_api_schema_cmd(
    state: tauri::State<'_, Arc<DesktopState>>,
    raw_json: String,
    default_base_url: String,
) -> Result<ApiImportResult, String> {
    import_api_schema(&raw_json, &default_base_url, Some(&state.store))
}

#[tauri::command]
fn ingest_scan_output_cmd(
    state: tauri::State<'_, Arc<DesktopState>>,
    format: ScanFormat,
    raw_content: String,
) -> Result<ScanIngestionReport, String> {
    ingest_scan_output(format, &raw_content, &state.store)
}

#[derive(Debug, Serialize)]
pub struct WorkspaceFileEntry {
    pub path: String,
    pub is_dir: bool,
    pub bytes: u64,
}

#[tauri::command]
fn list_workspace_files_cmd(
    state: tauri::State<'_, Arc<DesktopState>>,
    subpath: Option<String>,
) -> Result<Vec<WorkspaceFileEntry>, String> {
    list_workspace_files_in_dir(&state.workspace_dir, subpath.as_deref())
}

#[tauri::command]
fn read_workspace_file_cmd(
    state: tauri::State<'_, Arc<DesktopState>>,
    rel_path: String,
) -> Result<String, String> {
    let clean_rel = validate_workspace_user_rel_path(&rel_path)?;
    let root = WorkspaceRoot::open(&state.workspace_dir).map_err(|e| e.to_string())?;
    root.read_to_string(&clean_rel).map_err(|e| e.to_string())
}

#[tauri::command]
fn write_workspace_file_cmd(
    state: tauri::State<'_, Arc<DesktopState>>,
    rel_path: String,
    content: String,
) -> Result<bool, String> {
    let clean_rel = validate_workspace_user_rel_path(&rel_path)?;
    validate_workspace_file_size(content.len())?;
    let root = WorkspaceRoot::open(&state.workspace_dir).map_err(|e| e.to_string())?;
    root.write_bytes(&clean_rel, content.as_bytes())
        .map_err(|e| e.to_string())?;
    Ok(true)
}

#[tauri::command]
fn delete_workspace_file_cmd(
    state: tauri::State<'_, Arc<DesktopState>>,
    rel_path: String,
) -> Result<bool, String> {
    delete_workspace_user_file(&state.workspace_dir, &rel_path)
}

#[tauri::command]
fn inspect_jwt_cmd(token: String) -> Result<JwtInspectionResult, String> {
    inspect_jwt(&token)
}

#[tauri::command]
fn list_intruder_presets_cmd() -> BTreeMap<String, Vec<String>> {
    builtin_intruder_presets()
}

#[tauri::command]
fn preview_intruder_attack_cmd(attack: IntruderAttack) -> IntruderPreview {
    preview_intruder_attack(&attack)
}

/// Start an attack in the background; rows stream as `penta://intruder` events.
#[tauri::command]
async fn start_intruder_attack(
    app: AppHandle,
    state: tauri::State<'_, Arc<DesktopState>>,
    attack: IntruderAttack,
) -> Result<u64, String> {
    let state = state.inner().clone();
    let attack_id = state
        .next_attack_id
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        + 1;
    let control = Arc::new(AttackControl::default());
    let rows = Arc::new(std::sync::Mutex::new(Vec::new()));
    {
        let mut attacks = state
            .intruder_attacks
            .lock()
            .map_err(|_| "intruder registry poisoned".to_string())?;
        while attacks.len() >= MAX_RETAINED_ATTACKS {
            let Some(oldest) = attacks
                .iter()
                .find(|(_, entry)| entry.result.is_some())
                .map(|(id, _)| *id)
            else {
                return Err(format!(
                    "{MAX_RETAINED_ATTACKS} attacks are still running; stop one first"
                ));
            };
            attacks.remove(&oldest);
        }
        attacks.insert(
            attack_id,
            IntruderAttackEntry {
                control: Arc::clone(&control),
                rows: Arc::clone(&rows),
                result: None,
            },
        );
    }
    tauri::async_runtime::spawn(async move {
        let policy = state.scope.lock().await.clone();
        let pacer = state.pacer.lock().await.clone();
        let ctx = AttackContext {
            policy: &policy,
            pacer: &pacer,
            store: &state.store,
            blobs: Some(&state.blobs),
            bus: Some(&state.bus),
        };
        let result = run_intruder_attack(&attack, ctx, &control, |row| {
            if let Ok(mut live) = rows.lock() {
                live.push(row.clone());
            }
            let _ = app.emit(
                "penta://intruder",
                IntruderAttackEvent::Row {
                    attack_id,
                    row: row.clone(),
                },
            );
        })
        .await;
        let finished = IntruderAttackEvent::Finished {
            attack_id,
            total_sent: result.total_sent,
            stopped: result.stopped,
        };
        if let Ok(mut attacks) = state.intruder_attacks.lock()
            && let Some(entry) = attacks.get_mut(&attack_id)
        {
            entry.result = Some(result);
        }
        let _ = app.emit("penta://intruder", finished);
    });
    Ok(attack_id)
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IntruderControlAction {
    Pause,
    Resume,
    Stop,
}

#[tauri::command]
fn control_intruder_attack(
    state: tauri::State<'_, Arc<DesktopState>>,
    attack_id: u64,
    action: IntruderControlAction,
) -> Result<IntruderAttackStatus, String> {
    let attacks = state
        .intruder_attacks
        .lock()
        .map_err(|_| "intruder registry poisoned".to_string())?;
    let entry = attacks
        .get(&attack_id)
        .ok_or_else(|| format!("no attack {attack_id}"))?;
    match action {
        IntruderControlAction::Pause => entry.control.pause(),
        IntruderControlAction::Resume => entry.control.resume(),
        IntruderControlAction::Stop => entry.control.stop(),
    }
    Ok(attack_status(entry))
}

#[tauri::command]
fn get_intruder_attack(
    state: tauri::State<'_, Arc<DesktopState>>,
    attack_id: u64,
) -> Result<Option<IntruderAttackSnapshot>, String> {
    let attacks = state
        .intruder_attacks
        .lock()
        .map_err(|_| "intruder registry poisoned".to_string())?;
    Ok(attacks.get(&attack_id).map(|entry| {
        let (mut rows, total_sent) = match &entry.result {
            Some(result) => (result.rows.clone(), result.total_sent),
            None => {
                let rows = entry
                    .rows
                    .lock()
                    .map(|rows| rows.clone())
                    .unwrap_or_default();
                let sent = rows.iter().filter(|r| r.status_code.is_some()).count();
                (rows, sent)
            }
        };
        rows.sort_by_key(|row| row.index);
        IntruderAttackSnapshot {
            attack_id,
            status: attack_status(entry),
            rows,
            total_sent,
        }
    }))
}

#[tauri::command]
fn compute_text_diff_cmd(left: String, right: String, ignore_whitespace: bool) -> DiffResult {
    compute_text_diff(&left, &right, ignore_whitespace)
}

#[tauri::command]
async fn call_remote_mcp_tool_cmd(
    state: tauri::State<'_, Arc<DesktopState>>,
    server: RemoteMcpServerConfig,
    tool_name: String,
    arguments: Value,
) -> Result<RemoteMcpCallResult, String> {
    let scope = state.scope.lock().await.clone();
    let clamped = prepare_remote_mcp_server_for_scope(server, &scope, true)?;
    call_remote_mcp_tool(&clamped, &tool_name, &arguments)
        .await
        .map_err(|e| e.to_string())
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct SeverityBreakdown {
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
    pub info: usize,
}

#[derive(Debug, Serialize)]
pub struct WorkspaceAnalyticsPayload {
    pub traffic_count: usize,
    pub findings_total: usize,
    pub findings_verified: usize,
    pub findings_by_severity: SeverityBreakdown,
    pub passive_alerts_count: usize,
    pub coverage_count: usize,
    pub hypotheses_open: usize,
    pub llm_turns_total: usize,
    pub llm_prompt_tokens: u64,
    pub llm_completion_tokens: u64,
    pub command_audits_count: usize,
}

fn count_findings_by_severity(findings: &[FindingRecord]) -> SeverityBreakdown {
    let mut counts = SeverityBreakdown::default();
    for finding in findings {
        match finding.severity.trim().to_ascii_lowercase().as_str() {
            "critical" | "crit" => counts.critical += 1,
            "high" => counts.high += 1,
            "medium" | "med" => counts.medium += 1,
            "low" => counts.low += 1,
            _ => counts.info += 1,
        }
    }
    counts
}

fn build_workspace_analytics(store: &WorkspaceStore) -> WorkspaceAnalyticsPayload {
    let traffic = store.list_traffic(1000).unwrap_or_default();
    let findings = store.list_findings().unwrap_or_default();
    let findings_verified = findings
        .iter()
        .filter(|f| f.status.eq_ignore_ascii_case("verified"))
        .count();
    let findings_by_severity = count_findings_by_severity(&findings);
    let passive = store.list_passive_alerts(500).unwrap_or_default();
    let coverage = store.list_coverage_entries().unwrap_or_default();
    let hyps = store.list_hypotheses().unwrap_or_default();
    let hypotheses_open = hyps.iter().filter(|h| h.status == "open").count();
    let turns = store.list_all_llm_turns(500).unwrap_or_default();
    let llm_prompt_tokens: u64 = turns.iter().map(|t| t.prompt_tokens).sum();
    let llm_completion_tokens: u64 = turns.iter().map(|t| t.completion_tokens).sum();
    let audits = store.list_command_audits(500).unwrap_or_default();
    WorkspaceAnalyticsPayload {
        traffic_count: traffic.len(),
        findings_total: findings.len(),
        findings_verified,
        findings_by_severity,
        passive_alerts_count: passive.len(),
        coverage_count: coverage.len(),
        hypotheses_open,
        llm_turns_total: turns.len(),
        llm_prompt_tokens,
        llm_completion_tokens,
        command_audits_count: audits.len(),
    }
}

#[tauri::command]
fn get_workspace_analytics_cmd(
    state: tauri::State<'_, Arc<DesktopState>>,
) -> Result<WorkspaceAnalyticsPayload, String> {
    Ok(build_workspace_analytics(&state.store))
}

#[tauri::command]
fn list_llm_telemetry_cmd(
    state: tauri::State<'_, Arc<DesktopState>>,
    limit: usize,
) -> Result<Vec<LlmTurnRecord>, String> {
    state
        .store
        .list_all_llm_turns(clamp_ipc_limit(limit, MAX_IPC_LIST_LIMIT))
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn list_task_goals_cmd(
    state: tauri::State<'_, Arc<DesktopState>>,
) -> Result<Vec<TaskGoalRecord>, String> {
    state.store.list_task_goals().map_err(|e| e.to_string())
}

#[tauri::command]
fn upsert_task_goal_cmd(
    state: tauri::State<'_, Arc<DesktopState>>,
    id: String,
    title: String,
    constraint_rule: String,
    status: String,
    proof_traffic_id: Option<i64>,
    proof_note: String,
) -> Result<TaskGoalRecord, String> {
    let rec = TaskGoalRecord {
        id,
        title,
        constraint_rule,
        status,
        proof_traffic_id,
        proof_note,
        updated_at_ms: now_ms(),
    };
    state
        .store
        .upsert_task_goal(&rec)
        .map_err(|e| e.to_string())?;
    Ok(rec)
}

#[tauri::command]
fn list_rsi_lessons_cmd(
    state: tauri::State<'_, Arc<DesktopState>>,
) -> Result<Vec<RsiLessonRecord>, String> {
    state.store.list_rsi_lessons().map_err(|e| e.to_string())
}

#[tauri::command]
fn upsert_rsi_lesson_cmd(
    state: tauri::State<'_, Arc<DesktopState>>,
    id: String,
    title: String,
    lesson: String,
    category: String,
    mode: String,
    withdrawn: bool,
) -> Result<RsiLessonRecord, String> {
    let rec = RsiLessonRecord {
        id,
        title,
        lesson,
        category,
        mode,
        evidence_count: 1,
        withdrawn,
        updated_at_ms: now_ms(),
    };
    state
        .store
        .upsert_rsi_lesson(&rec)
        .map_err(|e| e.to_string())?;
    Ok(rec)
}

#[tauri::command]
fn list_recent_events_cmd(state: tauri::State<'_, Arc<DesktopState>>) -> Vec<WorkspaceEvent> {
    state.bus.snapshot()
}

#[tauri::command]
fn analyze_token_entropy_cmd(samples: Vec<String>) -> EntropyReport {
    analyze_token_samples(&samples)
}

#[tauri::command]
fn generate_request_snippet_cmd(
    method: String,
    url: String,
    headers: HeaderList,
    body_utf8: String,
    lang: SnippetLang,
    redact_auth: bool,
) -> String {
    let req = ReplayRequest {
        method,
        url,
        headers,
        body: body_utf8.into_bytes(),
    };
    generate_request_snippet(&req, lang, redact_auth)
}

#[tauri::command]
fn get_sample_audit_template_cmd() -> String {
    sample_audit_template_yaml().to_string()
}

#[tauri::command]
fn list_audit_templates_cmd(
    state: tauri::State<'_, Arc<DesktopState>>,
) -> Result<Vec<AuditTemplateRecord>, String> {
    state
        .store
        .list_audit_templates()
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn upsert_audit_template_cmd(
    state: tauri::State<'_, Arc<DesktopState>>,
    yaml_text: String,
    enabled: bool,
) -> Result<AuditTemplateRecord, String> {
    let parsed = parse_yaml_template(&yaml_text)?;
    let rec = AuditTemplateRecord {
        id: parsed.id,
        name: parsed.name,
        severity: parsed.severity,
        enabled,
        yaml_text,
        updated_at_ms: now_ms(),
    };
    state
        .store
        .upsert_audit_template(&rec)
        .map_err(|e| e.to_string())?;
    Ok(rec)
}

#[tauri::command]
fn delete_audit_template_cmd(
    state: tauri::State<'_, Arc<DesktopState>>,
    id: String,
) -> Result<bool, String> {
    state
        .store
        .delete_audit_template(&id)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn test_audit_template_cmd(
    yaml_text: String,
    status_code: u16,
    resp_headers: HeaderList,
    resp_body: String,
) -> Result<TemplateEvalResult, String> {
    let parsed = parse_yaml_template(&yaml_text)?;
    evaluate_yaml_template(&parsed, status_code, &resp_headers, &resp_body)
}

#[tauri::command]
fn list_session_cookies_cmd(
    state: tauri::State<'_, Arc<DesktopState>>,
) -> Result<Vec<SessionCookieRecord>, String> {
    state
        .store
        .list_session_cookies()
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn upsert_session_cookie_cmd(
    state: tauri::State<'_, Arc<DesktopState>>,
    domain: String,
    path: String,
    name: String,
    value: String,
    secure: bool,
    http_only: bool,
) -> Result<SessionCookieRecord, String> {
    let rec = SessionCookieRecord {
        id: format!("{}:{}:{}", domain.to_ascii_lowercase(), path, name),
        domain: domain.to_ascii_lowercase(),
        path,
        name,
        value,
        secure,
        http_only,
        updated_at_ms: now_ms(),
    };
    state
        .store
        .upsert_session_cookie(&rec)
        .map_err(|e| e.to_string())?;
    state.session_jar.upsert(rec.clone());
    Ok(rec)
}

#[tauri::command]
fn delete_session_cookie_cmd(
    state: tauri::State<'_, Arc<DesktopState>>,
    id: String,
) -> Result<bool, String> {
    let removed = state
        .store
        .delete_session_cookie(&id)
        .map_err(|e| e.to_string())?;
    state.session_jar.remove(&id);
    Ok(removed)
}

#[tauri::command]
fn list_auth_macros_cmd(
    state: tauri::State<'_, Arc<DesktopState>>,
) -> Result<Vec<AuthMacroRecord>, String> {
    state.store.list_auth_macros().map_err(|e| e.to_string())
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
fn upsert_auth_macro_cmd(
    state: tauri::State<'_, Arc<DesktopState>>,
    id: String,
    name: String,
    login_method: String,
    login_url: String,
    login_body: String,
    extract_kind: String,
    extract_pattern: String,
    inject_header: String,
    inject_prefix: String,
    enabled: bool,
) -> Result<AuthMacroRecord, String> {
    let rec = AuthMacroRecord {
        id,
        name,
        login_method,
        login_url,
        login_body,
        extract_kind,
        extract_pattern,
        inject_header,
        inject_prefix,
        enabled,
        updated_at_ms: now_ms(),
    };
    state
        .store
        .upsert_auth_macro(&rec)
        .map_err(|e| e.to_string())?;
    Ok(rec)
}

#[tauri::command]
fn delete_auth_macro_cmd(
    state: tauri::State<'_, Arc<DesktopState>>,
    id: String,
) -> Result<bool, String> {
    state
        .store
        .delete_auth_macro(&id)
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn run_auth_macro_cmd(
    state: tauri::State<'_, Arc<DesktopState>>,
    id: String,
) -> Result<AuthMacroOutcome, String> {
    let macros = state.store.list_auth_macros().map_err(|e| e.to_string())?;
    let m = macros
        .into_iter()
        .find(|x| x.id == id)
        .ok_or_else(|| format!("auth macro '{id}' not found"))?;
    let policy = state.scope.lock().await.clone();
    execute_auth_macro(
        &m,
        &policy,
        &state.store,
        Some(&state.blobs),
        Some(&state.bus),
    )
    .await
}

#[tauri::command]
fn list_custom_tools_cmd(
    state: tauri::State<'_, Arc<DesktopState>>,
) -> Result<Vec<CustomToolRecord>, String> {
    state.store.list_custom_tools().map_err(|e| e.to_string())
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpsertCustomToolInput {
    id: String,
    name: String,
    description: String,
    kind: String,
    schema_json: String,
    template_json: String,
    enabled: bool,
}

impl UpsertCustomToolInput {
    fn into_record(self, updated_at_ms: i64) -> CustomToolRecord {
        CustomToolRecord {
            id: self.id,
            name: self.name,
            description: self.description,
            kind: self.kind,
            schema_json: self.schema_json,
            template_json: self.template_json,
            enabled: self.enabled,
            updated_at_ms,
        }
    }
}

#[tauri::command]
fn upsert_custom_tool_cmd(
    state: tauri::State<'_, Arc<DesktopState>>,
    payload: UpsertCustomToolInput,
) -> Result<CustomToolRecord, String> {
    let rec = payload.into_record(now_ms());
    state
        .store
        .upsert_custom_tool(&rec)
        .map_err(|e| e.to_string())?;
    Ok(rec)
}

#[tauri::command]
fn delete_custom_tool_cmd(
    state: tauri::State<'_, Arc<DesktopState>>,
    id: String,
) -> Result<bool, String> {
    state
        .store
        .delete_custom_tool(&id)
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn dry_run_custom_tool_cmd(
    state: tauri::State<'_, Arc<DesktopState>>,
    kind: String,
    template: CustomToolTemplate,
    params: BTreeMap<String, Value>,
) -> Result<CustomToolDryRunResult, String> {
    let scope = state.scope.lock().await.clone();
    Ok(dry_run_custom_tool(&kind, &template, &params, &scope))
}

/// What running a saved custom tool needs: Allow runs at once, RequireApproval needs the
/// operator's confirmation (`approved` on Execute), Deny never runs.
#[tauri::command]
async fn check_custom_tool_cmd(
    state: tauri::State<'_, Arc<DesktopState>>,
    tool_name: String,
    arguments: Option<Value>,
) -> Result<PolicyDecision, String> {
    let scope = state.scope.lock().await.clone();
    let args = arguments.unwrap_or_else(|| json!({}));
    validate_custom_tool_execution(
        &state.workspace_dir,
        &state.store,
        &scope,
        &tool_name,
        &args,
        None,
    )
    .map(|validated| validated.decision)
}

#[tauri::command]
async fn execute_custom_tool_cmd(
    state: tauri::State<'_, Arc<DesktopState>>,
    tool_name: String,
    arguments: Option<Value>,
    workspace_path: Option<String>,
    approved: Option<bool>,
) -> Result<CustomToolExecutionResult, String> {
    let scope = state.scope.lock().await.clone();
    let pacer = state.pacer.lock().await.clone();
    let proxy_url = state
        .active_proxy
        .lock()
        .await
        .as_ref()
        .map(|p| format!("http://{}", p.addr));
    let ctx = CustomToolExecContext {
        workspace_dir: &state.workspace_dir,
        store: &state.store,
        blobs: &state.blobs,
        bus: &state.bus,
        scope: &scope,
        pacer: &pacer,
        proxy_url: proxy_url.as_deref(),
    };
    let args = arguments.unwrap_or_else(|| json!({}));
    execute_custom_tool_in_workspace(
        &ctx,
        &tool_name,
        &args,
        workspace_path.as_deref(),
        approved.unwrap_or(false),
    )
    .await
}

#[tauri::command]
fn export_workspace_archive_cmd(
    state: tauri::State<'_, Arc<DesktopState>>,
) -> Result<ArchiveSummary, String> {
    let ts = now_ms();
    let out_path = state
        .workspace_dir
        .join(format!("penta-archive-{ts}.tar.gz"));
    export_workspace_archive(&state.workspace_dir, &out_path, ts).map_err(|e| e.to_string())
}

#[tauri::command]
fn restore_workspace_archive_cmd(
    archive_path: String,
    dest_dir: String,
) -> Result<ArchiveSummary, String> {
    restore_workspace_archive_safe(&archive_path, &dest_dir)
}

#[tauri::command]
fn get_assessment_identity_cmd(
    state: tauri::State<'_, Arc<DesktopState>>,
) -> Result<AssessmentIdentity, String> {
    proxy_pipeline::load_assessment_identity(&state.store)
}

#[tauri::command]
async fn save_assessment_identity_cmd(
    state: tauri::State<'_, Arc<DesktopState>>,
    identity: AssessmentIdentity,
) -> Result<AssessmentIdentity, String> {
    let raw = serde_json::to_string(&identity).map_err(|e| e.to_string())?;
    state
        .store
        .set_kv(proxy_pipeline::ASSESSMENT_IDENTITY_KV, &raw, now_ms())
        .map_err(|e| e.to_string())?;
    proxy_pipeline::refresh_proxy_pipeline(&state).await?;
    Ok(identity)
}

#[tauri::command]
fn purge_traffic_cmd(
    state: tauri::State<'_, Arc<DesktopState>>,
    host: Option<String>,
) -> Result<usize, String> {
    if let Some(h) = host.filter(|s| !s.trim().is_empty()) {
        state
            .store
            .purge_traffic_by_host(h.trim())
            .map_err(|e| e.to_string())
    } else {
        state.store.purge_all_traffic().map_err(|e| e.to_string())
    }
}

#[derive(Debug, Serialize)]
pub struct StorageGcSummary {
    pub vacuumed: bool,
    pub blob_gc: BlobGcReport,
}

#[tauri::command]
fn compact_and_gc_storage_cmd(
    state: tauri::State<'_, Arc<DesktopState>>,
) -> Result<StorageGcSummary, String> {
    state.store.compact_storage().map_err(|e| e.to_string())?;
    let referenced = state
        .store
        .referenced_blob_hashes()
        .map_err(|e| e.to_string())?;
    let blob_gc = state
        .blobs
        .gc_unreferenced(&referenced)
        .map_err(|e| e.to_string())?;
    Ok(StorageGcSummary {
        vacuumed: true,
        blob_gc,
    })
}

fn parse_auth_role(raw: &str) -> Result<AuthRole, String> {
    match raw.to_ascii_lowercase().as_str() {
        "anon" => Ok(AuthRole::Anon),
        "user_a" | "usera" => Ok(AuthRole::UserA),
        "user_b" | "userb" => Ok(AuthRole::UserB),
        "admin" => Ok(AuthRole::Admin),
        other => Err(format!("unknown auth role '{other}'")),
    }
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(0))
        .unwrap_or(0)
}

fn is_binary_on_path(bin: &str) -> bool {
    let Some(path_var) = std::env::var_os("PATH") else {
        return false;
    };
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(bin);
        if candidate.is_file() {
            return true;
        }
        #[cfg(windows)]
        {
            if dir.join(format!("{bin}.exe")).is_file() {
                return true;
            }
        }
    }
    false
}

#[tauri::command]
fn list_canonical_workflows_cmd() -> Vec<penta_workflow::WorkflowSpec> {
    penta_workflow::builtin_workflows()
}

#[tauri::command]
fn list_domain_suites_cmd() -> Result<serde_json::Value, String> {
    let reg = resolve_registry_path()
        .and_then(|p| PluginRegistry::load(&p).ok())
        .unwrap_or_else(build_fallback_registry);
    serde_json::to_value(reg).map_err(|e| e.to_string())
}

#[tauri::command]
fn scan_text_secrets_cmd(text: String, location: String) -> Vec<penta_protect::SecretScanHit> {
    penta_protect::SecretScanner::new().scan_text(
        &text,
        penta_protect::ScanSurface::HttpProxyTraffic,
        &location,
        None,
        None,
    )
}

#[tauri::command]
fn redact_text_export_cmd(text: String) -> serde_json::Value {
    let (redacted, count) = penta_protect::SecretScanner::new().redact_text_for_export(&text);
    serde_json::json!({ "redacted": redacted, "redacted_count": count })
}

#[tauri::command]
fn mint_honeytoken_cmd(
    state: tauri::State<'_, Arc<DesktopState>>,
    label: String,
    kind: String,
    placement: String,
    oast_url: Option<String>,
) -> Result<penta_protect::HoneytokenRecord, String> {
    let mut reg = penta_protect::HoneytokenRegistry::new();
    let ht_kind = parse_honeytoken_kind(&kind);
    let rec = reg.mint(label, ht_kind, placement, oast_url.as_deref());
    let row = honeytoken_record_to_row(&rec);
    state
        .store
        .upsert_honeytoken_row(&row)
        .map_err(|e| e.to_string())?;
    Ok(rec)
}

#[tauri::command]
fn list_honeytokens_cmd(
    state: tauri::State<'_, Arc<DesktopState>>,
) -> Result<Vec<penta_protect::HoneytokenRecord>, String> {
    let rows = state
        .store
        .list_honeytoken_rows()
        .map_err(|e| e.to_string())?;
    Ok(rows.into_iter().map(honeytoken_row_to_record).collect())
}

#[tauri::command]
fn lookup_living_remediation_cmd(vuln_class: String) -> penta_core::LivingRemediation {
    penta_core::lookup_living_remediation(&vuln_class)
}

#[tauri::command]
fn analyze_cbom_text_cmd(text: String, location: String) -> penta_workflow::CbomReadinessReport {
    penta_workflow::analyze_cbom_text(&text, &location)
}

#[tauri::command]
async fn run_regression_benchmark_cmd() -> penta_workflow::BenchmarkReport {
    penta_workflow::run_regression_benchmark().await
}

/// The home folder, whose data lives in `~/.penta/workspace`; a temp folder without a home.
fn default_folder() -> PathBuf {
    if let Some(home) = desktop_config_path()
        .as_deref()
        .and_then(Path::parent)
        .and_then(Path::parent)
    {
        return home.to_path_buf();
    }
    let fallback = std::env::temp_dir().join("penta-desktop-workspace");
    let _ = std::fs::create_dir_all(&fallback);
    fallback
}

/// The global hotkey (Settings → Keyboard): brings Penta to the front, or hides it when it is
/// already in front, as Tern's `global_hotkey`. The webview registers the shortcut; this runs on
/// every press so a hidden or throttled webview still answers it.
fn toggle_main_window(app: &AppHandle, event: &tauri_plugin_global_shortcut::ShortcutEvent) {
    use tauri::Manager;
    use tauri_plugin_global_shortcut::ShortcutState;
    if event.state() != ShortcutState::Pressed {
        return;
    }
    let Some(window) = app.get_webview_window("main") else {
        return;
    };
    let frontmost = window.is_visible().unwrap_or(false)
        && window.is_focused().unwrap_or(false)
        && !window.is_minimized().unwrap_or(false);
    if frontmost {
        #[cfg(target_os = "macos")]
        let _ = app.hide();
        #[cfg(not(target_os = "macos"))]
        let _ = window.hide();
        return;
    }
    #[cfg(target_os = "macos")]
    let _ = app.show();
    let _ = window.unminimize();
    let _ = window.show();
    let _ = window.set_focus();
}

/// Launch the Tauri v2 desktop application with live EventBus forwarding.
pub fn run() {
    let config_path = desktop_config_path();
    let mut catalog = config_path
        .as_deref()
        .map_or_else(WorkspaceCatalog::default, WorkspaceCatalog::load);
    let workspace = match catalog.startup(default_folder) {
        Ok(workspace) => workspace,
        Err(err) => {
            eprintln!("failed to initialize Penta workspace: {err}");
            return;
        }
    };
    let workspace_chosen = catalog.take_skip_chooser();
    if (workspace_chosen || catalog.current != workspace.folder)
        && let Some(path) = config_path
    {
        if catalog.current != workspace.folder {
            catalog.select(&workspace, now_ms());
        }
        if let Err(err) = catalog.save(&path) {
            eprintln!("could not save Penta desktop config: {err}");
        }
    }
    let DesktopWorkspace {
        folder,
        path: workspace_dir,
        name: workspace_name,
        store,
        blobs,
    } = workspace;

    let bus = EventBus::new();
    let llm_breakers = BreakerRegistry::new();
    llm_breakers.load_from_store(&store);
    let init_noise = store
        .get_kv("noise_profile")
        .ok()
        .flatten()
        .map(|s| NoiseProfile::from_str_lossy(&s))
        .unwrap_or(NoiseProfile::Balanced);
    let init_scope = load_desktop_scope(&workspace_dir, &store);
    let session_jar = proxy_pipeline::load_session_jar(&store);
    let state = Arc::new(DesktopState {
        folder,
        workspace_dir,
        workspace_name,
        store,
        blobs,
        bus: bus.clone(),
        scope: Mutex::new(init_scope),
        vault: Mutex::new(CredentialVault::generate_ephemeral()),
        vault_roles: Mutex::new(Vec::new()),
        mentor: Mutex::new(MentorLens::new()),
        active_lab: Mutex::new(None),
        active_proxy: Mutex::new(None),
        active_socks5: Mutex::new(None),
        active_oast: Mutex::new(None),
        active_oast_dns: Mutex::new(None),
        llm_breakers,
        pacer: Mutex::new(EgressPacer::from_profile(init_noise)),
        session_jar,
        pty_sessions: Mutex::new(BTreeMap::new()),
        intruder_attacks: std::sync::Mutex::new(BTreeMap::new()),
        next_attack_id: std::sync::atomic::AtomicU64::new(0),
        workspace_chosen: std::sync::atomic::AtomicBool::new(workspace_chosen),
    });
    proxy_cmds::apply_upstream_tls_setting(&state);

    let live_state = Arc::clone(&state);
    let _ = tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(
            tauri_plugin_global_shortcut::Builder::new()
                .with_handler(|app, _shortcut, event| toggle_main_window(app, &event))
                .build(),
        )
        .manage(state)
        .manage(acp_cmds::AcpBridge::default())
        .setup(move |app| {
            authz_cmds::spawn_live_checker(app.handle().clone(), live_state);
            let handle = app.handle().clone();
            let mut rx = bus.subscribe();
            tauri::async_runtime::spawn(async move {
                // A burst (every proxied exchange now starts and finishes) can outrun the
                // channel; skipping what was missed beats ending the UI's live updates.
                loop {
                    match rx.recv().await {
                        Ok(ev) => {
                            let _ = handle.emit("penta://event", &ev);
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    }
                }
            });
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            list_starter_labs,
            get_workspace_info,
            get_workspace_catalog,
            is_workspace_chosen,
            font_cmds::list_terminal_fonts,
            font_cmds::terminal_font_face,
            pick_workspace_folder,
            choose_workspace,
            create_workspace,
            open_workspace,
            forget_recent_workspace,
            update_scope_config,
            load_notes,
            save_notes,
            list_vault_roles,
            store_vault_role_secret,
            list_registry_plugins,
            run_tier0_probe,
            start_lab_session,
            start_proxy_session,
            testing_browser::open_testing_browser,
            testing_browser::list_testing_browsers,
            testing_browser::save_testing_browser_prefs,
            agent_settings::get_agent_settings,
            agent_settings::save_agent_settings,
            agent_settings::get_default_llm_config,
            acp_cmds::acp_start,
            acp_cmds::acp_prompt,
            acp_cmds::acp_cancel,
            acp_cmds::acp_respond_permission,
            acp_cmds::acp_set_model,
            acp_cmds::acp_stop,
            acp_cmds::acp_probe_agent,
            proxy_cmds::get_proxy_ca,
            proxy_cmds::export_proxy_ca,
            proxy_cmds::regenerate_proxy_ca,
            proxy_cmds::reveal_proxy_ca,
            proxy_cmds::get_proxy_listener_settings,
            proxy_cmds::save_proxy_listener_settings,
            stop_proxy_session,
            set_intercept_enabled,
            list_pending_intercepts,
            resolve_intercept,
            intercept_cmds::get_intercept_state,
            intercept_cmds::set_intercept_phase_enabled,
            intercept_cmds::set_intercept_rules,
            intercept_cmds::add_intercept_quick_exclusion,
            intercept_cmds::resolve_all_intercepts,
            intercept_cmds::clear_intercept_history,
            intercept_cmds::set_intercept_in_scope_only,
            rewrite_cmds::upsert_rewrite_rule,
            rewrite_cmds::list_rewrite_rules,
            rewrite_cmds::rewrite_rule_problems,
            rewrite_cmds::validate_rewrite_rule_draft,
            rewrite_cmds::get_rewrite_variables,
            rewrite_cmds::set_rewrite_variables,
            rewrite_cmds::delete_rewrite_rule,
            run_lab_assessment,
            run_autonomous_agent,
            repeater_cmds::repeater_send,
            repeater_cmds::repeater_cancel,
            repeater_cmds::repeater_race,
            repeater_cmds::load_repeater_tabs,
            repeater_cmds::save_repeater_tabs,
            diff_auth_roles_request,
            pty_ensure,
            pty_spawn,
            pty_close,
            list_pty_sessions,
            pty_write,
            pty_paste_for_review,
            pty_resize,
            pty_shell_in_foreground,
            pty_foreground_process,
            set_ui_zoom,
            evaluate_terminal_command,
            load_dual_graphs,
            list_traffic,
            get_traffic,
            history_cmds::query_traffic_cmd,
            collaborator_cmds::collaborator_status,
            collaborator_cmds::collaborator_start,
            collaborator_cmds::collaborator_stop,
            collaborator_cmds::collaborator_dns_start,
            collaborator_cmds::collaborator_dns_stop,
            collaborator_cmds::collaborator_set_public_base,
            collaborator_cmds::collaborator_generate,
            collaborator_cmds::collaborator_poll,
            collaborator_cmds::collaborator_clear_view,
            collaborator_cmds::collaborator_forget_identifiers,
            issues_cmds::list_issues,
            issues_cmds::set_issues_triage_state,
            issues_cmds::delete_issues,
            issues_cmds::save_issue_report,
            issues_cmds::list_session_rules,
            issues_cmds::save_session_rules,
            organizer_cmds::organizer_list_collections,
            organizer_cmds::organizer_create_collection,
            organizer_cmds::organizer_rename_collection,
            organizer_cmds::organizer_delete_collection,
            organizer_cmds::organizer_clear_collection,
            organizer_cmds::organizer_stash,
            organizer_cmds::organizer_list_items,
            organizer_cmds::organizer_get_item,
            organizer_cmds::organizer_update_item,
            organizer_cmds::organizer_move_items,
            organizer_cmds::organizer_delete_items,
            search_traffic_fts,
            list_ws_frames,
            ws_cmds::list_ws_connections,
            ws_cmds::list_ws_connection_frames,
            ws_cmds::get_ws_frame_detail,
            ws_cmds::get_ws_intercept_state,
            ws_cmds::set_ws_intercept,
            ws_cmds::forward_ws_frame,
            ws_cmds::drop_ws_frame,
            ws_cmds::forward_all_ws_frames,
            ws_cmds::get_ws_rewrite_rules,
            ws_cmds::set_ws_rewrite_rules,
            ws_cmds::ws_repeater_template,
            ws_cmds::open_ws_repeater_session,
            ws_cmds::send_ws_repeater_frame,
            ws_cmds::close_ws_repeater_session,
            ws_cmds::list_ws_repeater_sessions,
            export_traffic_har_json,
            export_findings_report,
            verify_workspace_integrity,
            list_findings,
            latest_mentor_cards,
            check_always_allow_prefix,
            list_approval_rules,
            upsert_approval_rule,
            delete_approval_rule,
            get_noise_profile,
            set_noise_profile,
            list_coverage_entries,
            upsert_coverage_entry,
            compute_finding_fingerprint_cmd,
            retest_finding,
            list_finding_retests,
            search_knowledge_base,
            list_playbook_skills_cmd,
            save_playbook_skill_cmd,
            ask_side_question_cmd,
            list_llm_breaker_status,
            reset_llm_breaker,
            enrich_asset_host_cmd,
            get_socks5_status,
            start_socks5_session,
            stop_socks5_session,
            test_luau_http_hook,
            list_remote_mcp_servers,
            save_remote_mcp_servers,
            probe_remote_mcp_server_cmd,
            list_alert_channels,
            save_alert_channels,
            preview_alert_channel_payload,
            list_hypotheses_cmd,
            upsert_hypothesis_cmd,
            get_noise_host_stats,
            list_luau_hooks_cmd,
            upsert_luau_hook_cmd,
            delete_luau_hook_cmd,
            list_sse_events_cmd,
            list_asset_intercept_rules_cmd,
            upsert_asset_intercept_rule_cmd,
            delete_asset_intercept_rule_cmd,
            list_command_audits_cmd,
            dispatch_alert_channel_cmd,
            list_alert_deliveries_cmd,
            retry_alert_delivery_cmd,
            bind_finding_evidence_cmd,
            list_finding_evidence_cmd,
            upsert_finding_triage_cmd,
            list_finding_triages_cmd,
            export_findings_multi_cmd,
            list_passive_alerts_cmd,
            promote_passive_alert_cmd,
            search_assets_dsl_cmd,
            get_site_map_cmd,
            target_cmds::list_site_map_rows,
            target_cmds::get_scope_rules,
            target_cmds::set_scope_rules,
            target_cmds::get_scope_capture_status,
            target_cmds::set_record_out_of_scope,
            import_api_schema_cmd,
            ingest_scan_output_cmd,
            list_workspace_files_cmd,
            read_workspace_file_cmd,
            write_workspace_file_cmd,
            delete_workspace_file_cmd,
            analysis_cmds::run_decoder_pipeline_cmd,
            analysis_cmds::smart_decode_cmd,
            analysis_cmds::compute_word_diff_cmd,
            analysis_cmds::compute_byte_diff_cmd,
            analysis_cmds::start_sequencer_capture_cmd,
            analysis_cmds::stop_sequencer_capture_cmd,
            inspect_jwt_cmd,
            list_intruder_presets_cmd,
            preview_intruder_attack_cmd,
            start_intruder_attack,
            control_intruder_attack,
            get_intruder_attack,
            scan_cmds::start_scan_task,
            scan_cmds::list_scan_tasks,
            scan_cmds::get_scan_task,
            scan_cmds::control_scan_task,
            scan_cmds::rename_scan_task,
            scan_cmds::delete_scan_task,
            scan_cmds::rerun_scan_task,
            rest_api::get_rest_api_status,
            rest_api::set_rest_api_enabled,
            rest_api::regenerate_rest_api_key,
            rest_api::resume_rest_api,
            agent_cmds::list_agent_tasks,
            agent_cmds::create_agent_task,
            agent_cmds::get_agent_task,
            agent_cmds::send_agent_prompt,
            agent_cmds::resolve_agent_tool_call,
            agent_cmds::cancel_agent_task,
            agent_cmds::remove_agent_queued_prompt,
            agent_cmds::set_agent_approval_mode,
            agent_cmds::add_agent_document,
            agent_cmds::remove_agent_document,
            agent_cmds::delete_agent_task,
            authz_cmds::get_authz_settings,
            authz_cmds::save_authz_settings,
            authz_cmds::start_authz_run,
            authz_cmds::stop_authz_run,
            authz_cmds::list_authz_runs,
            authz_cmds::list_authz_results,
            authz_cmds::clear_authz_results,
            extensibility_cmds::list_scripts,
            extensibility_cmds::save_script,
            extensibility_cmds::delete_script,
            extensibility_cmds::run_script,
            extensibility_cmds::start_custom_check_run,
            extensibility_cmds::list_custom_check_runs,
            extensibility_cmds::stop_custom_check_run,
            extensibility_cmds::list_custom_check_results,
            extensibility_cmds::clear_custom_check_results,
            extensibility_cmds::list_check_hosts,
            extensibility_cmds::get_sample_active_check,
            extensibility_cmds::test_active_check,
            jwt_cmds::jwt_forge,
            jwt_cmds::jwt_attack,
            poc_cmds::open_poc_in_testing_browser,
            compute_text_diff_cmd,
            call_remote_mcp_tool_cmd,
            get_workspace_analytics_cmd,
            list_llm_telemetry_cmd,
            list_task_goals_cmd,
            upsert_task_goal_cmd,
            list_rsi_lessons_cmd,
            upsert_rsi_lesson_cmd,
            list_recent_events_cmd,
            history_cmds::patch_traffic_annotations_cmd,
            analyze_token_entropy_cmd,
            generate_request_snippet_cmd,
            get_sample_audit_template_cmd,
            list_audit_templates_cmd,
            upsert_audit_template_cmd,
            delete_audit_template_cmd,
            test_audit_template_cmd,
            list_session_cookies_cmd,
            upsert_session_cookie_cmd,
            delete_session_cookie_cmd,
            list_auth_macros_cmd,
            upsert_auth_macro_cmd,
            delete_auth_macro_cmd,
            run_auth_macro_cmd,
            list_custom_tools_cmd,
            upsert_custom_tool_cmd,
            delete_custom_tool_cmd,
            dry_run_custom_tool_cmd,
            execute_custom_tool_cmd,
            check_custom_tool_cmd,
            export_workspace_archive_cmd,
            restore_workspace_archive_cmd,
            get_assessment_identity_cmd,
            save_assessment_identity_cmd,
            purge_traffic_cmd,
            compact_and_gc_storage_cmd,
            list_canonical_workflows_cmd,
            list_domain_suites_cmd,
            scan_text_secrets_cmd,
            redact_text_export_cmd,
            mint_honeytoken_cmd,
            list_honeytokens_cmd,
            lookup_living_remediation_cmd,
            analyze_cbom_text_cmd,
            run_regression_benchmark_cmd,
        ])
        .run(tauri::generate_context!());
}

#[cfg(test)]
mod tests {
    use super::{
        AGENT_STREAM_EVENT, AgentStreamPayload, AlertChannelConfig, AlertDeliveryRecord, AuthRole,
        BlobStore, BreakerRegistry, CredentialVault, CustomToolExecContext,
        CustomToolExecutionResult, CustomToolRecord, EgressPacer, EventBus, FindingRecord,
        FindingTriageRecord, MAX_CUSTOM_TOOL_OUTPUT_BYTES, MAX_IPC_LIST_LIMIT, MAX_PTY_SESSIONS,
        MAX_PTY_WRITE_BYTES, MAX_WORKSPACE_FILE_BYTES, NoiseProfile, PassiveAlertRecord,
        PluginRegistry, RemoteMcpServerConfig, ReplayResponse, ScopePolicy, SeverityBreakdown,
        TrafficRecord, UpsertCustomToolInput, UpsertHypothesisInput, WorkspaceStore,
        build_fallback_registry, build_retest_evidence_blob, build_workspace_analytics,
        cap_output_utf8, chunk_agent_stream_tokens, clamp_ipc_limit, classify_retest_status,
        coverage_entry_from_input, delete_workspace_user_file, dispatch_alerts_for_findings,
        execute_custom_tool_in_workspace, export_workspace_archive,
        filter_alert_channels_for_scope, honeytoken_record_to_row, honeytoken_row_to_record,
        inject_retest_vault_role_header, list_domain_suites_cmd, list_workspace_files_in_dir,
        load_finding_original_request, load_startup_scope_policy,
        prepare_remote_mcp_server_for_scope, promote_passive_alert_in_store,
        rebuild_scope_preserving_safety, redact_export_payload, reset_and_persist_llm_breaker,
        resolve_registry_path, restore_workspace_archive_safe, retry_alert_delivery,
        sanitize_stream_text, scope_for_lab_session, upsert_finding_triage_preserving_fingerprint,
        upsert_luau_hook_versioned, validate_custom_tool_arguments, validate_custom_tool_execution,
        validate_custom_tool_name, validate_lab_assessment_target, validate_loopback_listen_addr,
        validate_outbound_endpoint_against_scope, validate_pty_session_capacity,
        validate_pty_write_size, validate_workspace_file_size, validate_workspace_user_rel_path,
    };
    use penta_core::HeaderList;
    use std::net::SocketAddr;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_test_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "penta-ipc-105-{label}-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("create temp test dir");
        dir
    }

    #[test]
    fn upsert_hypothesis_input_deserializes_camel_case_and_enforces_close_reason() {
        let closed_missing_reason: UpsertHypothesisInput =
            serde_json::from_value(serde_json::json!({
                "id": "hyp-1",
                "hypothesis": "IDOR on /api/invoices/{id}",
                "direction": "Compare user_a vs user_b",
                "status": "closed",
                "closeReason": "   ",
                "newEvidence": "",
                "reopenReason": ""
            }))
            .expect("deserialize closed hypothesis payload");
        assert!(closed_missing_reason.into_record(1000).is_err());

        let valid: UpsertHypothesisInput = serde_json::from_value(serde_json::json!({
            "id": "hyp-2",
            "hypothesis": "SQLi in search",
            "direction": "Test quote injection",
            "status": "closed",
            "closeReason": "Confirmed in lab",
            "newEvidence": "500 error on single quote",
            "reopenReason": ""
        }))
        .expect("deserialize valid hypothesis payload");
        let rec = valid.into_record(2000).expect("valid record");
        assert_eq!(rec.id, "hyp-2");
        assert_eq!(rec.close_reason, "Confirmed in lab");
        assert_eq!(rec.updated_at_ms, 2000);
    }

    #[test]
    fn upsert_custom_tool_input_deserializes_camel_case() {
        let input: UpsertCustomToolInput = serde_json::from_value(serde_json::json!({
            "id": "tool-1",
            "name": "Invoice Probe",
            "description": "http template",
            "kind": "http",
            "schemaJson": "{}",
            "templateJson": "{\"method\":\"GET\"}",
            "enabled": true
        }))
        .expect("deserialize custom tool payload");
        let rec = input.into_record(3000);
        assert_eq!(rec.id, "tool-1");
        assert_eq!(rec.schema_json, "{}");
        assert_eq!(rec.template_json, "{\"method\":\"GET\"}");
        assert!(rec.enabled);
        assert_eq!(rec.updated_at_ms, 3000);
    }

    #[test]
    fn classify_retest_status_distinguishes_inconclusive_fixed_and_reproduced() {
        assert_eq!(classify_retest_status(429, 128, 15).0, "inconclusive");
        assert_eq!(classify_retest_status(500, 64, 20).0, "inconclusive");
        assert_eq!(classify_retest_status(502, 0, 12).0, "inconclusive");
        assert_eq!(classify_retest_status(503, 42, 30).0, "inconclusive");

        assert_eq!(classify_retest_status(401, 32, 10).0, "fixed");
        assert_eq!(classify_retest_status(403, 32, 10).0, "fixed");
        assert_eq!(classify_retest_status(404, 32, 10).0, "fixed");

        assert_eq!(classify_retest_status(200, 512, 8).0, "reproduced");
        assert_eq!(classify_retest_status(204, 0, 5).0, "reproduced");
        assert_eq!(classify_retest_status(302, 0, 6).0, "reproduced");
    }

    #[test]
    fn redact_export_payload_scrubs_leaked_secrets() {
        let leaked = "DATABASE_URL=\"postgres://admin:Sup3rS3cretP@ss99@db.internal:5432/prod\"\n\
                      GITHUB_TOKEN=ghp_1234567890abcdef1234567890abcdef1234";
        let scrubbed = redact_export_payload(leaked);
        assert!(!scrubbed.contains("Sup3rS3cretP@ss99"));
        assert!(!scrubbed.contains("ghp_1234567890abcdef1234567890abcdef1234"));
        assert!(scrubbed.contains("[REDACTED"));
    }

    #[test]
    fn honeytoken_sqlite_persistence_roundtrips_all_kinds() {
        let store = WorkspaceStore::open_in_memory().expect("in-memory store");
        let mut reg = penta_protect::HoneytokenRegistry::new();
        let oast = reg.mint(
            "rag-canary",
            penta_protect::HoneytokenKind::OastCallbackUrl,
            "staging/.env",
            Some("http://127.0.0.1:49999"),
        );
        let bearer = reg.mint(
            "api-canary",
            penta_protect::HoneytokenKind::BearerToken,
            "headers.json",
            None,
        );
        store
            .upsert_honeytoken_row(&honeytoken_record_to_row(&oast))
            .expect("persist oast");
        store
            .upsert_honeytoken_row(&honeytoken_record_to_row(&bearer))
            .expect("persist bearer");

        let loaded: Vec<_> = store
            .list_honeytoken_rows()
            .expect("list rows")
            .into_iter()
            .map(honeytoken_row_to_record)
            .collect();
        assert_eq!(loaded.len(), 2);
        assert!(loaded.iter().any(|r| {
            r.id == oast.id
                && r.kind == penta_protect::HoneytokenKind::OastCallbackUrl
                && r.decoy_value == oast.decoy_value
                && r.created_at_ms == oast.created_at_ms
        }));
        assert!(loaded.iter().any(|r| {
            r.id == bearer.id && r.kind == penta_protect::HoneytokenKind::BearerToken
        }));
    }

    #[test]
    fn domain_suites_registry_resolves_and_matches_plugin_registry_schema() {
        assert!(resolve_registry_path().is_some());
        let value = list_domain_suites_cmd().expect("load domain suites");
        let parsed: PluginRegistry =
            serde_json::from_value(value).expect("valid PluginRegistry JSON shape");
        assert_eq!(parsed.suites.len(), 6);
        assert_eq!(parsed.plugins.len(), 14);

        let fallback = build_fallback_registry();
        assert_eq!(fallback.suites.len(), 6);
        assert!(fallback.suites.iter().all(|s| !s.workflow_ids.is_empty()));
    }

    #[test]
    fn retest_loader_hydrates_original_headers_and_body_from_traffic_id() {
        let store = WorkspaceStore::open_in_memory().expect("in-memory store");
        let tmp_dir =
            std::env::temp_dir().join(format!("penta-retest-loader-{}", std::process::id()));
        let blobs = BlobStore::open(&tmp_dir).expect("open blob store");
        let req_body = b"{\"invoice_id\":102}";
        let req_hash = blobs.put(req_body).expect("put request body");
        let traffic_id = store
            .record_traffic(&TrafficRecord {
                id: 0,
                timestamp_ms: 1000,
                method: "POST".to_string(),
                host: "127.0.0.1:3000".to_string(),
                path: "/api/invoices/102".to_string(),
                status_code: 200,
                request_blob_hash: Some(req_hash),
                response_blob_hash: None,
                request_headers_json: serde_json::json!({
                    "Authorization": "Bearer demo-token-alice",
                    "Content-Type": "application/json",
                    "Host": "127.0.0.1:3000",
                    "Content-Length": "18"
                })
                .to_string(),
                response_headers_json: "{}".to_string(),
                ..TrafficRecord::default()
            })
            .expect("insert traffic");
        store
            .upsert_finding(&FindingRecord {
                id: "F-RETEST-1".to_string(),
                title: "IDOR".to_string(),
                severity: "high".to_string(),
                vuln_class: "CWE-639".to_string(),
                status: "verified".to_string(),
                asset_id: Some("endpoint:/api/invoices/102".to_string()),
                traffic_id: Some(traffic_id),
                summary: "IDOR proof".to_string(),
                poc_script: None,
                created_at_ms: 1000,
            })
            .expect("insert finding");

        let (headers, body) = load_finding_original_request(&store, &blobs, "F-RETEST-1");
        assert_eq!(
            headers.get("Authorization"),
            Some("Bearer demo-token-alice")
        );
        assert_eq!(headers.get("Content-Type"), Some("application/json"));
        assert!(!headers.contains("Host"));
        assert!(!headers.contains("Content-Length"));
        assert_eq!(body, req_body);

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn lab_assessment_target_requires_running_loopback_lab_and_honors_passive_lock_and_denylist() {
        let lab_addr: SocketAddr = "127.0.0.1:41234".parse().expect("loopback addr");
        let open_scope = ScopePolicy::new(vec!["127.0.0.1:41234".to_string()], vec![], true);

        // No active lab running -> fail closed
        assert!(
            validate_lab_assessment_target(
                &open_scope,
                None,
                "http://127.0.0.1:41234",
                "127.0.0.1:41234"
            )
            .is_err()
        );

        // Passive-only lock active -> fail closed even when lab is running and matches
        let passive_scope = open_scope.clone().with_passive_only_lock(true);
        let err = validate_lab_assessment_target(
            &passive_scope,
            Some(lab_addr),
            "http://127.0.0.1:41234",
            "127.0.0.1:41234",
        )
        .expect_err("passive_only_lock must deny active lab assessment");
        assert!(err.contains("passive_only_lock"));

        // Non-loopback active lab address -> rejected
        let non_loopback: SocketAddr = "10.0.0.5:41234".parse().expect("non-loopback addr");
        assert!(
            validate_lab_assessment_target(
                &open_scope,
                Some(non_loopback),
                "http://10.0.0.5:41234",
                "10.0.0.5:41234"
            )
            .is_err()
        );

        // Mismatched base_url (SSRF / external / wrong port) -> rejected
        assert!(
            validate_lab_assessment_target(
                &open_scope,
                Some(lab_addr),
                "http://169.254.169.254",
                "127.0.0.1:41234"
            )
            .is_err()
        );
        assert!(
            validate_lab_assessment_target(
                &open_scope,
                Some(lab_addr),
                "http://127.0.0.1:49999",
                "127.0.0.1:41234"
            )
            .is_err()
        );

        // Mismatched scope_host -> rejected
        assert!(
            validate_lab_assessment_target(
                &open_scope,
                Some(lab_addr),
                "http://127.0.0.1:41234",
                "evil.example"
            )
            .is_err()
        );

        // Denylisted lab host/port -> rejected
        let denied_scope = ScopePolicy::new(
            vec!["127.0.0.1:41234".to_string()],
            vec!["127.0.0.1:41234".to_string()],
            true,
        );
        assert!(
            validate_lab_assessment_target(
                &denied_scope,
                Some(lab_addr),
                "http://127.0.0.1:41234",
                "127.0.0.1:41234"
            )
            .is_err()
        );

        // Matching URL (with or without trailing slash) and matching host/addr -> allowed
        let (canonical_url, policy) = validate_lab_assessment_target(
            &open_scope,
            Some(lab_addr),
            "http://127.0.0.1:41234/",
            "127.0.0.1:41234",
        )
        .expect("matching loopback lab allowed");
        assert_eq!(canonical_url, "http://127.0.0.1:41234");
        assert_eq!(policy.allow_hosts(), &["127.0.0.1:41234"]);
        assert!(policy.allow_loopback_lab());

        let (canonical_url_ip, _) = validate_lab_assessment_target(
            &open_scope,
            Some(lab_addr),
            "http://127.0.0.1:41234",
            "127.0.0.1",
        )
        .expect("matching loopback IP scope_host allowed");
        assert_eq!(canonical_url_ip, "http://127.0.0.1:41234");
    }

    #[test]
    fn workspace_user_rel_path_blocks_traversal_reserved_and_malformed_paths() {
        let rejected = [
            "",
            " ",
            " notes.md",
            "notes.md ",
            "notes\0.md",
            "notes\n.md",
            "sub\\notes.md",
            "..\\secret.txt",
            "/etc/passwd",
            "//server/share/a",
            "notes/",
            "a//b.md",
            "C:notes.md",
            "C:/notes.md",
            ".",
            "..",
            "./notes.md",
            "../notes.md",
            "a/./b.md",
            "a/../b.md",
            "a/.",
            "workspace.db",
            "WORKSPACE.DB",
            "sub/custom.db",
            "workspace.db-wal",
            "workspace.db-WAL",
            "workspace.db-shm",
            "workspace.db-SHM",
            "workspace.sqlite",
            "penta.yaml",
            "PENTA.YAML",
            "sub/penta.yaml",
            ".penta-vault",
            ".penta-vault.enc",
            ".PENTA-VAULT-key",
            "dir/.penta-vault",
            "blobs",
            "BLOBS",
            "blobs/ab/cd",
            "Blobs/deadbeef",
        ];
        for bad in rejected {
            assert!(
                validate_workspace_user_rel_path(bad).is_err(),
                "expected path '{bad}' to be rejected"
            );
        }

        let allowed = [
            "notes.md",
            "findings/f-001.md",
            "reports/2026/summary.txt",
            "my_blobs_notes.md",
            "subdir/blobs.md",
        ];
        for good in allowed {
            let parsed = validate_workspace_user_rel_path(good)
                .unwrap_or_else(|e| panic!("expected path '{good}' to be allowed, got: {e}"));
            assert_eq!(parsed, PathBuf::from(good));
        }
    }

    #[test]
    fn delete_workspace_user_file_contains_deletes_and_blocks_symlinks() {
        let ws = unique_test_dir("ws");
        let outside = unique_test_dir("outside");

        // Regular user file and nested user file delete cleanly
        let note = ws.join("notes.md");
        std::fs::write(&note, "hello").expect("write note");
        assert!(delete_workspace_user_file(&ws, "notes.md").expect("delete note"));
        assert!(!note.exists());

        std::fs::create_dir_all(ws.join("reports")).expect("create reports dir");
        let nested = ws.join("reports/summary.md");
        std::fs::write(&nested, "summary").expect("write nested");
        assert!(delete_workspace_user_file(&ws, "reports/summary.md").expect("delete nested"));
        assert!(!nested.exists());

        // Nonexistent valid path and directory return Ok(false)
        assert!(!delete_workspace_user_file(&ws, "missing.md").expect("missing returns false"));
        assert!(!delete_workspace_user_file(&ws, "reports").expect("dir returns false"));

        // Reserved internal files are refused and preserved
        let db_file = ws.join("workspace.db");
        std::fs::write(&db_file, "sqlite").expect("write db");
        assert!(delete_workspace_user_file(&ws, "workspace.db").is_err());
        assert!(db_file.exists());

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;

            // Leaf symlink pointing outside workspace must be refused without deleting target
            let victim = outside.join("victim.txt");
            std::fs::write(&victim, "keep-me").expect("write victim");
            let leaf_link = ws.join("escape-leaf.txt");
            symlink(&victim, &leaf_link).expect("create leaf symlink");
            assert!(delete_workspace_user_file(&ws, "escape-leaf.txt").is_err());
            assert!(victim.exists());
            assert!(leaf_link.symlink_metadata().is_ok());

            // Intermediate directory symlink pointing outside workspace must be refused
            let dir_link = ws.join("escape-dir");
            symlink(&outside, &dir_link).expect("create dir symlink");
            assert!(delete_workspace_user_file(&ws, "escape-dir/victim.txt").is_err());
            assert!(victim.exists());
        }

        let _ = std::fs::remove_dir_all(&ws);
        let _ = std::fs::remove_dir_all(&outside);
    }

    #[test]
    fn proxy_listen_addr_enforces_strict_loopback_socket_addr() {
        for ok in [
            "127.0.0.1:8788",
            "127.0.0.1:0",
            "[::1]:8788",
            " 127.0.0.1:9000 ",
        ] {
            let parsed = validate_loopback_listen_addr(ok)
                .unwrap_or_else(|e| panic!("expected '{ok}' to be accepted, got: {e}"));
            assert!(parsed.ip().is_loopback());
        }

        for bad in [
            "0.0.0.0:8788",
            "[::]:8788",
            "192.168.1.10:8788",
            "10.0.0.5:8788",
            "localhost:8788",
            "not-a-socket-addr",
            "",
        ] {
            assert!(
                validate_loopback_listen_addr(bad).is_err(),
                "expected '{bad}' to be rejected"
            );
        }
    }

    #[test]
    fn webhook_and_remote_mcp_gating_enforces_denylist_loopback_clamp_and_passive_lock() {
        let scope = ScopePolicy::new(
            vec!["app.example.com".to_string()],
            vec![
                "*.internal.corp".to_string(),
                "evil.example".to_string(),
                "127.0.0.1:9000".to_string(),
                "[::1]:8080".to_string(),
            ],
            false,
        );

        // Scheme & denylist enforcement
        assert!(
            validate_outbound_endpoint_against_scope("file:///etc/passwd", &scope, "webhook")
                .is_err()
        );
        assert!(
            validate_outbound_endpoint_against_scope("ws://hooks.slack.com", &scope, "webhook")
                .is_err()
        );
        assert!(
            validate_outbound_endpoint_against_scope(
                "https://hooks.internal.corp/alert",
                &scope,
                "webhook"
            )
            .is_err()
        );
        assert!(
            validate_outbound_endpoint_against_scope(
                "https://internal.corp/alert",
                &scope,
                "webhook"
            )
            .is_err()
        );
        assert!(
            validate_outbound_endpoint_against_scope(
                "https://safe@evil.example.:443/hook",
                &scope,
                "webhook"
            )
            .is_err()
        );
        assert!(
            validate_outbound_endpoint_against_scope("http://127.0.0.1:9000/mcp", &scope, "mcp")
                .is_err()
        );
        assert!(
            validate_outbound_endpoint_against_scope("http://[::1]:8080/mcp", &scope, "mcp")
                .is_err()
        );
        assert!(
            validate_outbound_endpoint_against_scope(
                "https://hooks.slack.com/services/T/B/X",
                &scope,
                "webhook"
            )
            .is_ok()
        );

        // Alert channel filtering strips denied channels
        let channels = vec![
            AlertChannelConfig {
                id: "ok".to_string(),
                name: "Slack".to_string(),
                kind: penta_core::AlertChannelKind::Slack,
                endpoint_url: "https://hooks.slack.com/services/T/B/X".to_string(),
                min_severity: "high".to_string(),
                enabled: true,
                vulnclass_include: Vec::new(),
                vulnclass_exclude: Vec::new(),
            },
            AlertChannelConfig {
                id: "denied".to_string(),
                name: "Internal".to_string(),
                kind: penta_core::AlertChannelKind::Webhook,
                endpoint_url: "https://ops.internal.corp/hook".to_string(),
                min_severity: "low".to_string(),
                enabled: true,
                vulnclass_include: Vec::new(),
                vulnclass_exclude: Vec::new(),
            },
        ];
        let filtered = filter_alert_channels_for_scope(&channels, &scope);
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].id, "ok");

        // Remote MCP allow_local clamping + denylist + passive_only_lock
        let mcp_local = RemoteMcpServerConfig {
            id: "mcp-1".to_string(),
            name: "Local".to_string(),
            endpoint_url: "http://127.0.0.1:9001/mcp".to_string(),
            auth_header: None,
            allow_local: true,
            enabled: true,
        };
        let clamped_off = prepare_remote_mcp_server_for_scope(mcp_local.clone(), &scope, false)
            .expect("probe clamps allow_local");
        assert!(!clamped_off.allow_local);

        let loopback_scope = ScopePolicy::new(vec![], vec!["evil.example".to_string()], true);
        let clamped_on =
            prepare_remote_mcp_server_for_scope(mcp_local.clone(), &loopback_scope, false)
                .expect("probe keeps allow_local when scope allows loopback");
        assert!(clamped_on.allow_local);

        let passive_scope = loopback_scope.with_passive_only_lock(true);
        assert!(
            prepare_remote_mcp_server_for_scope(mcp_local.clone(), &passive_scope, false).is_ok()
        );
        let call_err = prepare_remote_mcp_server_for_scope(mcp_local, &passive_scope, true)
            .expect_err("passive_only_lock must block remote MCP tool invocation");
        assert!(call_err.contains("passive_only_lock"));

        let mcp_denied = RemoteMcpServerConfig {
            id: "mcp-denied".to_string(),
            name: "Denied".to_string(),
            endpoint_url: "https://evil.example/mcp".to_string(),
            auth_header: None,
            allow_local: false,
            enabled: true,
        };
        assert!(prepare_remote_mcp_server_for_scope(mcp_denied, &scope, false).is_err());
    }

    #[test]
    fn startup_scope_loading_and_scope_updates_preserve_safety_flags() {
        // Missing penta.yaml -> fail-closed default
        let empty_ws = unique_test_dir("scope-empty");
        let default_scope = load_startup_scope_policy(&empty_ws);
        assert!(default_scope.allow_hosts().is_empty());
        assert!(!default_scope.allow_loopback_lab());
        assert!(!default_scope.passive_only_lock());

        // Malformed penta.yaml -> fail-closed default
        std::fs::write(empty_ws.join("penta.yaml"), ":::not valid yaml[[[")
            .expect("write bad yaml");
        let malformed_scope = load_startup_scope_policy(&empty_ws);
        assert!(malformed_scope.allow_hosts().is_empty());
        assert!(!malformed_scope.allow_loopback_lab());

        // Valid penta.yaml with allow/deny/loopback and commented passive_only_lock
        std::fs::write(
            empty_ws.join("penta.yaml"),
            concat!(
                "apiVersion: penta/v1\n",
                "name: ot-eng\n",
                "mode: guided_learn\n",
                "scope:\n",
                "  allow:\n",
                "    - app.example.com\n",
                "  deny:\n",
                "    - prod.internal.corp\n",
                "  allow_loopback_lab: false\n",
                "  # passive_only_lock: true\n",
            ),
        )
        .expect("write valid yaml");
        let loaded = load_startup_scope_policy(&empty_ws);
        assert_eq!(loaded.allow_hosts(), &["app.example.com"]);
        assert_eq!(loaded.deny_hosts(), &["prod.internal.corp"]);
        assert!(!loaded.allow_loopback_lab());
        assert!(!loaded.passive_only_lock());

        // Valid penta.yaml with active passive_only_lock: true
        std::fs::write(
            empty_ws.join("penta.yaml"),
            concat!(
                "apiVersion: penta/v1\n",
                "name: ot-eng\n",
                "mode: guided_learn\n",
                "scope:\n",
                "  allow:\n",
                "    - plc.ot.local\n",
                "  deny:\n",
                "    - safety-plc.ot.local\n",
                "  allow_loopback_lab: false\n",
                "  passive_only_lock: true\n",
            ),
        )
        .expect("write locked yaml");
        let locked = load_startup_scope_policy(&empty_ws);
        assert_eq!(locked.allow_hosts(), &["plc.ot.local"]);
        assert_eq!(locked.deny_hosts(), &["safety-plc.ot.local"]);
        assert!(locked.passive_only_lock());

        // update_scope_config preserves passive_only_lock fail-closed
        let updated = rebuild_scope_preserving_safety(
            &locked,
            vec!["  new.target.local  ".to_string(), "   ".to_string()],
            vec!["deny.target.local".to_string()],
            true,
        );
        assert_eq!(updated.allow_hosts(), &["new.target.local"]);
        assert_eq!(updated.deny_hosts(), &["deny.target.local"]);
        assert!(updated.allow_loopback_lab());
        assert!(updated.passive_only_lock());

        // start_lab_session adds the lab host and keeps the operator's hosts, deny_hosts,
        // passive_only_lock and loopback guard
        let lab_scope = scope_for_lab_session(&locked, "127.0.0.1:41234".to_string(), None);
        let mut expected_allow = locked.allow_hosts().to_vec();
        expected_allow.push("127.0.0.1:41234".to_string());
        assert_eq!(lab_scope.allow_hosts(), expected_allow.as_slice());
        assert_eq!(lab_scope.deny_hosts(), &["safety-plc.ot.local"]);
        assert!(!locked.allow_loopback_lab());
        assert!(!lab_scope.allow_loopback_lab());
        assert!(lab_scope.passive_only_lock());

        // With nothing else in scope the lab is dialable, as a lab-only session always was.
        let lab_only =
            scope_for_lab_session(&ScopePolicy::default(), "127.0.0.1:41234".to_string(), None);
        assert_eq!(lab_only.allow_hosts(), &["127.0.0.1:41234"]);
        assert!(lab_only.allow_loopback_lab());

        // A restarted lab replaces the old lab host instead of piling up beside it.
        let restarted = scope_for_lab_session(
            &lab_scope,
            "127.0.0.1:41235".to_string(),
            Some("127.0.0.1:41234"),
        );
        expected_allow.pop();
        expected_allow.push("127.0.0.1:41235".to_string());
        assert_eq!(restarted.allow_hosts(), expected_allow.as_slice());

        // The operator's target stays in scope beside the lab, and their rules still apply.
        let rule = |kind, host: &str, path: &str| {
            penta_policy::ScopeRule::try_from(penta_policy::ScopeRuleSpec {
                kind,
                enabled: true,
                protocol: penta_policy::ScopeProtocol::Any,
                host: host.to_string(),
                host_regex: false,
                port: None,
                path: path.to_string(),
            })
            .expect("valid rule")
        };
        let operator = ScopePolicy::new(vec!["127.0.0.1:3000".to_string()], Vec::new(), true)
            .with_rules(vec![
                rule(penta_policy::ScopeRuleKind::Include, "other.test", ""),
                rule(penta_policy::ScopeRuleKind::Exclude, "127.0.0.1", "/logout"),
            ]);
        // An include rule alone is operator scope too: the loopback guard stays off.
        let rules_only = ScopePolicy::default().with_rules(vec![rule(
            penta_policy::ScopeRuleKind::Include,
            "other.test",
            "",
        )]);
        assert!(
            !scope_for_lab_session(&rules_only, "127.0.0.1:41234".to_string(), None)
                .allow_loopback_lab()
        );
        assert!(!operator.url_in_scope("http://127.0.0.1:41234/shop"));
        let lab_scope = scope_for_lab_session(&operator, "127.0.0.1:41234".to_string(), None);
        assert!(lab_scope.url_in_scope("http://127.0.0.1:41234/shop"));
        assert!(lab_scope.url_in_scope("http://127.0.0.1:3000/rest/products/search?q=a"));
        assert!(!lab_scope.url_in_scope("http://127.0.0.1:41234/logout"));
        assert_eq!(
            lab_scope.url_in_scope("https://other.test/"),
            operator.url_in_scope("https://other.test/")
        );
        assert!(!lab_scope.url_in_scope("https://unlisted.test/"));

        let _ = std::fs::remove_dir_all(&empty_ws);
    }

    #[test]
    fn ipc_resource_bounds_enforce_pty_file_and_query_caps() {
        assert_eq!(MAX_PTY_SESSIONS, 16);
        assert_eq!(MAX_PTY_WRITE_BYTES, 64 * 1024);
        assert_eq!(MAX_WORKSPACE_FILE_BYTES, 4 * 1024 * 1024);
        assert_eq!(MAX_IPC_LIST_LIMIT, 2_000);

        assert!(validate_pty_session_capacity(0).is_ok());
        assert!(validate_pty_session_capacity(MAX_PTY_SESSIONS - 1).is_ok());
        assert!(validate_pty_session_capacity(MAX_PTY_SESSIONS).is_err());
        assert!(validate_pty_session_capacity(MAX_PTY_SESSIONS + 4).is_err());

        assert!(validate_pty_write_size(0).is_ok());
        assert!(validate_pty_write_size(MAX_PTY_WRITE_BYTES).is_ok());
        assert!(validate_pty_write_size(MAX_PTY_WRITE_BYTES + 1).is_err());

        assert!(validate_workspace_file_size(0).is_ok());
        assert!(validate_workspace_file_size(MAX_WORKSPACE_FILE_BYTES).is_ok());
        assert!(validate_workspace_file_size(MAX_WORKSPACE_FILE_BYTES + 1).is_err());

        assert_eq!(clamp_ipc_limit(0, MAX_IPC_LIST_LIMIT), 0);
        assert_eq!(clamp_ipc_limit(50, MAX_IPC_LIST_LIMIT), 50);
        assert_eq!(clamp_ipc_limit(2_000, MAX_IPC_LIST_LIMIT), 2_000);
        assert_eq!(clamp_ipc_limit(2_001, MAX_IPC_LIST_LIMIT), 2_000);
        assert_eq!(clamp_ipc_limit(usize::MAX, MAX_IPC_LIST_LIMIT), 2_000);
    }

    #[test]
    fn reset_llm_breaker_persists_reset_across_store_reload() {
        let store = WorkspaceStore::open_in_memory().expect("in-memory store");
        let breakers = BreakerRegistry::new();
        let now = 1_700_000_000_000_i64;
        breakers.record_failure("primary", "429 quota exceeded", true, now);
        breakers.record_failure("fallback", "401 invalid key", true, now);
        breakers.save_to_store(&store);

        assert!(breakers.is_open_at("primary", now + 1_000));
        assert!(breakers.is_open_at("fallback", now + 1_000));

        assert!(reset_and_persist_llm_breaker(&breakers, &store, "primary"));

        let reloaded = BreakerRegistry::new();
        reloaded.load_from_store(&store);
        assert!(
            !reloaded.is_open_at("primary", now + 1_000),
            "reset breaker must remain closed after reload from store"
        );
        assert!(
            reloaded.is_open_at("fallback", now + 1_000),
            "unreset sibling breaker must remain persisted after reload"
        );
    }

    #[test]
    fn upsert_luau_hook_increments_version_across_updates() {
        let store = WorkspaceStore::open_in_memory().expect("in-memory store");
        let v1 = upsert_luau_hook_versioned(
            &store,
            "hook-auth".to_string(),
            "Inject Header".to_string(),
            "request".to_string(),
            true,
            "function on_request(r) return r end".to_string(),
        )
        .expect("insert v1");
        assert_eq!(v1.version, 1);

        let v2 = upsert_luau_hook_versioned(
            &store,
            "hook-auth".to_string(),
            "Inject Header v2".to_string(),
            "request".to_string(),
            true,
            "function on_request(r) return r end -- v2".to_string(),
        )
        .expect("update v2");
        assert_eq!(v2.version, 2);

        let v3 = upsert_luau_hook_versioned(
            &store,
            "hook-auth".to_string(),
            "Inject Header v3".to_string(),
            "request".to_string(),
            false,
            "function on_request(r) return r end -- v3".to_string(),
        )
        .expect("update v3");
        assert_eq!(v3.version, 3);

        let stored = store.list_luau_hooks().expect("list hooks");
        let persisted = stored
            .iter()
            .find(|h| h.id == "hook-auth")
            .expect("hook persisted");
        assert_eq!(persisted.version, 3);

        let sibling = upsert_luau_hook_versioned(
            &store,
            "hook-other".to_string(),
            "Other".to_string(),
            "response".to_string(),
            true,
            "function on_response(r) return r end".to_string(),
        )
        .expect("insert sibling v1");
        assert_eq!(sibling.version, 1);
    }

    #[test]
    fn upsert_finding_triage_preserves_existing_non_empty_fingerprint() {
        let store = WorkspaceStore::open_in_memory().expect("in-memory store");
        store
            .upsert_finding(&FindingRecord {
                id: "F-TRIAGE-1".to_string(),
                title: "IDOR on Invoice".to_string(),
                severity: "high".to_string(),
                vuln_class: "CWE-639".to_string(),
                status: "verified".to_string(),
                asset_id: Some("endpoint:/api/invoices/102".to_string()),
                traffic_id: None,
                summary: "Seed finding for triage test".to_string(),
                poc_script: None,
                created_at_ms: 900,
            })
            .expect("seed finding");
        store
            .upsert_finding_triage(&FindingTriageRecord {
                finding_id: "F-TRIAGE-1".to_string(),
                fingerprint: "fp-cwe639-invoice-102".to_string(),
                poe_level: "L2".to_string(),
                triage_status: "pending".to_string(),
                verification_note: "initial".to_string(),
                updated_at_ms: 1_000,
            })
            .expect("seed triage");

        let updated = upsert_finding_triage_preserving_fingerprint(
            &store,
            "F-TRIAGE-1".to_string(),
            "L3".to_string(),
            "confirmed".to_string(),
            "reproduced with user_a token".to_string(),
        )
        .expect("update triage");
        assert_eq!(updated.fingerprint, "fp-cwe639-invoice-102");
        assert_eq!(updated.poe_level, "L3");
        assert_eq!(updated.triage_status, "confirmed");

        let triages = store.list_finding_triages().expect("list triages");
        let persisted = triages
            .iter()
            .find(|t| t.finding_id == "F-TRIAGE-1")
            .expect("persisted triage");
        assert_eq!(persisted.fingerprint, "fp-cwe639-invoice-102");
        assert_eq!(persisted.triage_status, "confirmed");
    }

    #[test]
    fn promote_passive_alert_deduplicates_by_fingerprint_and_avoids_duplicate_rows() {
        let store = WorkspaceStore::open_in_memory().expect("in-memory store");
        store
            .record_passive_alert(&PassiveAlertRecord {
                id: 0,
                traffic_id: Some(10),
                rule_id: "SEC-HDR-CSP".to_string(),
                severity: "medium".to_string(),
                title: "Missing Content-Security-Policy".to_string(),
                host: "app.example.com".to_string(),
                path: "/dashboard?tab=overview&page=1".to_string(),
                evidence: "First observation".to_string(),
                promoted_finding_id: None,
                created_at_ms: 1_000,
            })
            .expect("record alert 1");
        store
            .record_passive_alert(&PassiveAlertRecord {
                id: 0,
                traffic_id: Some(11),
                rule_id: "SEC-HDR-CSP".to_string(),
                severity: "medium".to_string(),
                title: "Missing Content-Security-Policy".to_string(),
                host: "app.example.com".to_string(),
                path: "/dashboard?page=2&tab=overview".to_string(),
                evidence: "Second observation".to_string(),
                promoted_finding_id: None,
                created_at_ms: 2_000,
            })
            .expect("record alert 2");

        let alerts = store.list_passive_alerts(10).expect("list passive alerts");
        assert_eq!(alerts.len(), 2);
        let first_alert_id = alerts[1].id;
        let second_alert_id = alerts[0].id;

        let (first_finding, first_created) =
            promote_passive_alert_in_store(&store, first_alert_id).expect("promote first");
        assert!(first_created);
        assert_eq!(store.list_findings().expect("list findings").len(), 1);

        let (second_finding, second_created) =
            promote_passive_alert_in_store(&store, second_alert_id).expect("promote second");
        assert!(!second_created);
        assert_eq!(second_finding.id, first_finding.id);
        assert_eq!(
            store.list_findings().expect("list findings").len(),
            1,
            "promoting duplicate passive alert must not create duplicate finding rows"
        );

        let updated_alerts = store
            .list_passive_alerts(10)
            .expect("list updated passive alerts");
        assert!(
            updated_alerts
                .iter()
                .all(|a| a.promoted_finding_id.as_deref() == Some(first_finding.id.as_str()))
        );
    }

    #[test]
    fn retest_evidence_blob_and_vault_role_header_injection() {
        let blob_dir = unique_test_dir("retest-blob");
        let blobs = BlobStore::open(&blob_dir).expect("open blob store");
        let resp_headers = HeaderList::from_iter([("content-type", "application/json")]);
        let resp = ReplayResponse {
            traffic_id: 42,
            status_code: 200,
            headers: resp_headers,
            body: b"{\"invoice\":102,\"token\":\"ghp_1234567890abcdef1234567890abcdef1234\"}"
                .to_vec(),
            body_utf8: "{\"invoice\":102,\"token\":\"ghp_1234567890abcdef1234567890abcdef1234\"}"
                .to_string(),
            duration_ms: 17,
            http_version: penta_proxy::HttpVersion::Http11,
        };
        let evidence_bytes = build_retest_evidence_blob(&resp);
        let hash = blobs.put(&evidence_bytes).expect("store evidence blob");
        let stored_text =
            String::from_utf8(blobs.get(&hash).expect("read evidence blob")).expect("utf8");
        assert!(stored_text.contains("\"status_code\": 200"));
        let evidence: serde_json::Value = serde_json::from_str(&stored_text).expect("json");
        assert_eq!(
            evidence["headers"],
            serde_json::json!([["content-type", "application/json"]])
        );
        assert!(!stored_text.contains("ghp_1234567890abcdef1234567890abcdef1234"));

        let mut vault = CredentialVault::generate_ephemeral();
        vault
            .store_role_secret(
                "role-user_a",
                AuthRole::UserA,
                "Authorization",
                "Bearer alice-secret",
            )
            .expect("store user_a");
        vault
            .store_role_secret(
                "role-user_b",
                AuthRole::UserB,
                "Authorization",
                "Bearer bob-secret",
            )
            .expect("store user_b");

        let scope = ScopePolicy::new(vec!["127.0.0.1:41234".to_string()], vec![], true);
        let finding = FindingRecord {
            id: "F-001".to_string(),
            title: "IDOR on /api/invoices/{id}".to_string(),
            severity: "high".to_string(),
            vuln_class: "CWE-639".to_string(),
            status: "verified".to_string(),
            asset_id: Some("origin:http://127.0.0.1:41234".to_string()),
            traffic_id: None,
            summary: "UserB token retrieved UserA invoice #101".to_string(),
            poc_script: None,
            created_at_ms: 1_000,
        };

        // Injects matching role header for in-scope matching target
        let mut headers = HeaderList::new();
        let injected = inject_retest_vault_role_header(
            &mut headers,
            &vault,
            &scope,
            "http://127.0.0.1:41234/api/invoices/101",
            Some(&finding),
            None,
        );
        assert!(injected.is_some());
        assert!(headers.contains("Authorization"));

        // Explicit role override replaces existing Authorization header
        let overridden = inject_retest_vault_role_header(
            &mut headers,
            &vault,
            &scope,
            "http://127.0.0.1:41234/api/invoices/101",
            Some(&finding),
            Some("user_b"),
        );
        assert_eq!(overridden, Some(AuthRole::UserB));
        assert_eq!(headers.get("Authorization"), Some("Bearer bob-secret"));

        // Out-of-scope target receives NO vault credential injection
        let mut oos_headers = HeaderList::new();
        assert_eq!(
            inject_retest_vault_role_header(
                &mut oos_headers,
                &vault,
                &scope,
                "https://evil.example/leak",
                Some(&finding),
                None,
            ),
            None
        );
        assert!(oos_headers.is_empty());

        // Mismatched origin target receives NO vault credential injection
        let wider_scope = ScopePolicy::new(
            vec!["127.0.0.1:41234".to_string(), "127.0.0.1:49999".to_string()],
            vec![],
            true,
        );
        let mut mismatch_headers = HeaderList::new();
        assert_eq!(
            inject_retest_vault_role_header(
                &mut mismatch_headers,
                &vault,
                &wider_scope,
                "http://127.0.0.1:49999/api/invoices/101",
                Some(&finding),
                None,
            ),
            None
        );
        assert!(mismatch_headers.is_empty());

        let _ = std::fs::remove_dir_all(&blob_dir);
    }

    #[test]
    fn list_workspace_files_in_dir_browses_nested_folders_and_blocks_traversal_symlinks_reserved() {
        let ws = unique_test_dir("explorer-ws");
        let outside = unique_test_dir("explorer-outside");

        std::fs::write(ws.join("notes.md"), "# notes").expect("write notes");
        std::fs::write(ws.join("workspace.db"), "sqlite").expect("write db");
        std::fs::write(ws.join("workspace.db-wal"), "wal").expect("write wal");
        std::fs::write(ws.join("workspace.db-shm"), "shm").expect("write shm");
        std::fs::write(ws.join("penta.yaml"), "name: test").expect("write yaml");
        std::fs::write(ws.join(".penta-vault"), "secret").expect("write vault");
        std::fs::create_dir_all(ws.join("blobs/ab")).expect("create blobs");
        std::fs::write(ws.join("blobs/ab/cd"), "blob").expect("write blob");

        std::fs::create_dir_all(ws.join("reports/2026")).expect("create nested dir");
        std::fs::write(ws.join("reports/2026/summary.md"), "summary").expect("write summary");
        std::fs::write(ws.join("reports/penta.yaml"), "hidden").expect("write nested yaml");
        std::fs::write(ws.join("reports/local.db"), "hidden").expect("write nested db");

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let secret = outside.join("secret.txt");
            std::fs::write(&secret, "outside").expect("write outside");
            symlink(&secret, ws.join("link-file.txt")).expect("symlink file");
            symlink(&outside, ws.join("link-dir")).expect("symlink dir");
        }

        // Root listing shows only non-reserved user files/dirs and hides symlinks
        let root_entries = list_workspace_files_in_dir(&ws, None).expect("list root");
        let root_paths: Vec<&str> = root_entries.iter().map(|e| e.path.as_str()).collect();
        assert_eq!(root_paths, vec!["notes.md", "reports"]);
        assert!(!root_entries[0].is_dir);
        assert!(root_entries[1].is_dir);

        // Nested directory browsing works and hides reserved files inside subdirs
        let reports_entries =
            list_workspace_files_in_dir(&ws, Some("reports")).expect("list reports");
        assert_eq!(reports_entries.len(), 1);
        assert_eq!(reports_entries[0].path, "reports/2026");
        assert!(reports_entries[0].is_dir);

        let leaf_entries =
            list_workspace_files_in_dir(&ws, Some("reports/2026")).expect("list reports/2026");
        assert_eq!(leaf_entries.len(), 1);
        assert_eq!(leaf_entries[0].path, "reports/2026/summary.md");
        assert!(!leaf_entries[0].is_dir);

        // Traversal, reserved dirs, and non-directories are rejected
        assert!(list_workspace_files_in_dir(&ws, Some("..")).is_err());
        assert!(list_workspace_files_in_dir(&ws, Some("reports/..")).is_err());
        assert!(list_workspace_files_in_dir(&ws, Some("blobs")).is_err());
        assert!(list_workspace_files_in_dir(&ws, Some("notes.md")).is_err());

        #[cfg(unix)]
        {
            assert!(list_workspace_files_in_dir(&ws, Some("link-dir")).is_err());
            assert!(list_workspace_files_in_dir(&ws, Some("link-file.txt")).is_err());
        }

        let _ = std::fs::remove_dir_all(&ws);
        let _ = std::fs::remove_dir_all(&outside);
    }

    #[test]
    fn a_running_labs_host_is_not_saved_with_the_scope() {
        let store = WorkspaceStore::open_in_memory().expect("in-memory store");
        let scope = ScopePolicy::new(
            vec!["target.example".to_string(), "127.0.0.1:4010".to_string()],
            vec![],
            true,
        );
        super::save_desktop_scope(&store, &scope, Some("127.0.0.1:4010")).expect("save scope");
        let reloaded = super::load_desktop_scope(std::path::Path::new("/nonexistent"), &store);
        assert_eq!(reloaded.allow_hosts(), ["target.example".to_string()]);
    }

    #[test]
    fn workspace_analytics_reports_findings_by_severity_breakdown() {
        let store = WorkspaceStore::open_in_memory().expect("in-memory store");
        let sample = [
            ("F-1", "critical", "verified"),
            ("F-2", "HIGH", "verified"),
            ("F-3", "high", "candidate"),
            ("F-4", "medium", "verified"),
            ("F-5", "low", "candidate"),
            ("F-6", "info", "candidate"),
            ("F-7", "informational", "candidate"),
        ];
        for (id, severity, status) in sample {
            store
                .upsert_finding(&FindingRecord {
                    id: id.to_string(),
                    title: format!("Finding {id}"),
                    severity: severity.to_string(),
                    vuln_class: "CWE-200".to_string(),
                    status: status.to_string(),
                    asset_id: None,
                    traffic_id: None,
                    summary: "test".to_string(),
                    poc_script: None,
                    created_at_ms: 1_000,
                })
                .expect("insert finding");
        }

        let analytics = build_workspace_analytics(&store);
        assert_eq!(analytics.findings_total, 7);
        assert_eq!(analytics.findings_verified, 3);
        assert_eq!(
            analytics.findings_by_severity,
            SeverityBreakdown {
                critical: 1,
                high: 2,
                medium: 1,
                low: 1,
                info: 2,
            }
        );
        let serialized = serde_json::to_value(&analytics).expect("serialize analytics");
        assert_eq!(serialized["findings_by_severity"]["critical"], 1);
        assert_eq!(serialized["findings_by_severity"]["high"], 2);
        assert_eq!(serialized["findings_by_severity"]["medium"], 1);
        assert_eq!(serialized["findings_by_severity"]["low"], 1);
        assert_eq!(serialized["findings_by_severity"]["info"], 2);
    }

    #[test]
    fn restore_workspace_archive_safe_roundtrips_and_rejects_unsafe_paths() {
        let src = unique_test_dir("archive-src");
        let dst = unique_test_dir("archive-dst");
        let archive_path = src.join("workspace-backup.tar.gz");
        let layout = penta_core::init_workspace(&src, "Restored project", &[]).expect("workspace");
        let store = WorkspaceStore::open(&layout.db_file).expect("open source store");
        store
            .set_kv("workspace_test", "source value", 1)
            .expect("seed source store");
        drop(store);

        std::fs::write(src.join("notes.md"), "# Restored notes").expect("write notes");
        let occupied = src.join("occupied");
        std::fs::create_dir(&occupied).expect("create occupied directory");
        std::fs::write(occupied.join("notes.md"), "Keep these notes")
            .expect("write occupied notes");

        let exported =
            export_workspace_archive(&src, &archive_path, 1_700_000_000_000).expect("export");
        assert_eq!(exported.file_count, 3);

        let restored = restore_workspace_archive_safe(
            &archive_path.display().to_string(),
            &dst.display().to_string(),
        )
        .expect("restore archive");
        assert_eq!(restored.file_count, 3);
        assert_eq!(
            std::fs::read_to_string(dst.join("notes.md")).expect("read restored notes"),
            "# Restored notes"
        );
        let reopened = super::DesktopWorkspace::open(&dst, &super::WorkspaceCatalog::default())
            .expect("open restored workspace");
        assert_eq!(reopened.name, "Restored project");
        assert_eq!(
            reopened
                .store
                .get_kv("workspace_test")
                .expect("read restored database")
                .as_deref(),
            Some("source value")
        );
        drop(reopened);
        assert!(
            restore_workspace_archive_safe(
                &archive_path.display().to_string(),
                &occupied.display().to_string(),
            )
            .is_err()
        );
        assert_eq!(
            std::fs::read_to_string(occupied.join("notes.md")).expect("read occupied notes"),
            "Keep these notes"
        );

        // Reject empty, whitespace, NUL, parent traversal
        assert!(restore_workspace_archive_safe("", &dst.display().to_string()).is_err());
        assert!(
            restore_workspace_archive_safe(&archive_path.display().to_string(), "   ").is_err()
        );
        assert!(
            restore_workspace_archive_safe("bad\0.tar.gz", &dst.display().to_string()).is_err()
        );
        assert!(
            restore_workspace_archive_safe(&archive_path.display().to_string(), "bad\0dir")
                .is_err()
        );
        assert!(
            restore_workspace_archive_safe("../escape.tar.gz", &dst.display().to_string()).is_err()
        );
        assert!(
            restore_workspace_archive_safe(&archive_path.display().to_string(), "../escape")
                .is_err()
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let link_archive = src.join("link.tar.gz");
            symlink(&archive_path, &link_archive).expect("symlink archive");
            assert!(
                restore_workspace_archive_safe(
                    &link_archive.display().to_string(),
                    &dst.display().to_string(),
                )
                .is_err()
            );

            let link_dst = src.join("link-dst");
            symlink(&dst, &link_dst).expect("symlink dst");
            assert!(
                restore_workspace_archive_safe(
                    &archive_path.display().to_string(),
                    &link_dst.display().to_string(),
                )
                .is_err()
            );
        }

        let _ = std::fs::remove_dir_all(&src);
        let _ = std::fs::remove_dir_all(&dst);
    }

    #[tokio::test]
    async fn retry_alert_delivery_enforces_scope_and_records_new_attempt() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback webhook");
        let addr = listener.local_addr().expect("local addr");
        let server = tokio::spawn(async move {
            for _ in 0..2 {
                if let Ok((mut sock, _)) = listener.accept().await {
                    let mut buf = [0_u8; 4096];
                    let _ = sock.read(&mut buf).await;
                    let _ = sock
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                        .await;
                }
            }
        });

        let store = WorkspaceStore::open_in_memory().expect("in-memory store");
        let channels = vec![
            AlertChannelConfig {
                id: "ch-local".to_string(),
                name: "Local Webhook".to_string(),
                kind: penta_core::AlertChannelKind::Webhook,
                endpoint_url: format!("http://{addr}/hook"),
                min_severity: "medium".to_string(),
                enabled: true,
                vulnclass_include: Vec::new(),
                vulnclass_exclude: Vec::new(),
            },
            AlertChannelConfig {
                id: "ch-denied".to_string(),
                name: "Denied Webhook".to_string(),
                kind: penta_core::AlertChannelKind::Webhook,
                endpoint_url: "https://ops.internal.corp/hook".to_string(),
                min_severity: "low".to_string(),
                enabled: true,
                vulnclass_include: Vec::new(),
                vulnclass_exclude: Vec::new(),
            },
        ];
        store
            .set_kv(
                "alert_channels_json",
                &serde_json::to_string(&channels).expect("serialize channels"),
                1_000,
            )
            .expect("save alert channels");

        let failed_id = store
            .record_alert_delivery(&AlertDeliveryRecord {
                id: 0,
                channel_id: "ch-local".to_string(),
                channel_name: "Local Webhook".to_string(),
                timestamp_ms: 1_000,
                status: "failed".to_string(),
                http_status: Some(503),
                latency_ms: 12,
                error_text: "Webhook returned HTTP 503".to_string(),
                payload_json: serde_json::json!({
                    "source": "penta",
                    "event": "finding_alert",
                    "finding": {
                        "title": "Verified IDOR",
                        "severity": "high",
                        "vuln_class": "CWE-639",
                        "asset": "127.0.0.1",
                        "summary": "Confirmed cross-tenant read."
                    }
                })
                .to_string(),
            })
            .expect("record failed delivery");
        let denied_id = store
            .record_alert_delivery(&AlertDeliveryRecord {
                id: 0,
                channel_id: "ch-denied".to_string(),
                channel_name: "Denied Webhook".to_string(),
                timestamp_ms: 1_100,
                status: "failed".to_string(),
                http_status: None,
                latency_ms: 0,
                error_text: "timeout".to_string(),
                payload_json: "{}".to_string(),
            })
            .expect("record denied delivery");

        let lab_scope = ScopePolicy::new(vec![], vec!["*.internal.corp".to_string()], true);
        let retried = retry_alert_delivery(&store, &lab_scope, failed_id)
            .await
            .expect("retry local webhook succeeds");
        assert!(retried.id > failed_id);
        assert_eq!(retried.status, "sent");
        assert_eq!(retried.http_status, Some(200));

        // Denylisted channel is rejected before network I/O
        assert!(
            retry_alert_delivery(&store, &lab_scope, denied_id)
                .await
                .is_err()
        );

        // Missing delivery ID is rejected
        assert!(
            retry_alert_delivery(&store, &lab_scope, 999_999)
                .await
                .is_err()
        );

        // Disallowing loopback fails closed at SSRF guard
        let no_loopback_scope =
            ScopePolicy::new(vec![], vec!["*.internal.corp".to_string()], false);
        let blocked_retry = retry_alert_delivery(&store, &no_loopback_scope, failed_id)
            .await
            .expect("returns failed delivery record when SSRF guard blocks loopback");
        assert_eq!(blocked_retry.status, "failed");
        assert!(blocked_retry.error_text.contains("SSRF"));

        // dispatch_alerts_for_findings delivers to permitted local channel and skips denied channel
        let finding = FindingRecord {
            id: "F-ALERT-1".to_string(),
            title: "SQLi".to_string(),
            severity: "high".to_string(),
            vuln_class: "CWE-89".to_string(),
            status: "verified".to_string(),
            asset_id: Some("origin:127.0.0.1".to_string()),
            traffic_id: None,
            summary: "Confirmed SQL injection".to_string(),
            poc_script: None,
            created_at_ms: 2_000,
        };
        let delivered =
            dispatch_alerts_for_findings(&store, &lab_scope, std::slice::from_ref(&finding)).await;
        assert_eq!(delivered.len(), 1);
        assert_eq!(delivered[0].channel_id, "ch-local");
        assert_eq!(delivered[0].status, "sent");

        server.abort();
    }

    #[test]
    fn agent_stream_payload_json_shape_utf8_chunking_and_secret_redaction() {
        assert_eq!(AGENT_STREAM_EVENT, "penta://agent-stream");

        let payload = AgentStreamPayload {
            run_id: "desktop-42".to_string(),
            kind: "token".to_string(),
            delta: Some("hello".to_string()),
            tool_name: None,
            summary: None,
            error: None,
            provider: Some("anthropic".to_string()),
        };
        let encoded = serde_json::to_value(&payload).expect("serialize AgentStreamPayload");
        assert_eq!(
            encoded,
            serde_json::json!({
                "run_id": "desktop-42",
                "kind": "token",
                "delta": "hello",
                "tool_name": null,
                "summary": null,
                "error": null,
                "provider": "anthropic"
            })
        );

        let gh_tok = format!("ghp_{}", "a9K2mP7xQ4vR8wN1zB6cT3yF5hJ0dL9sE2uV");
        let aws_key = format!("AKIA{}", "Z9Q2M8K7P4W1X6R3");
        let openai_key = format!("sk-proj-{}", "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789");
        let raw = format!(
            "Header Authorization: Bearer super-secret-jwt.token.val | key={openai_key} | gh={gh_tok} | aws={aws_key} | disk-based ok"
        );
        let sanitized = sanitize_stream_text(&raw, 400);
        assert!(!sanitized.contains("super-secret-jwt"));
        assert!(!sanitized.contains(&openai_key));
        assert!(!sanitized.contains(&gh_tok));
        assert!(!sanitized.contains(&aws_key));
        assert!(sanitized.contains("[REDACTED"));
        assert!(sanitized.contains("disk-based ok"));

        // UTF-8 boundary cap & chunking must never panic or split multi-byte characters
        let utf8_text = format!("安全テスト🦀🔐 Bearer secret-abc123 完了 {aws_key}");
        let capped = sanitize_stream_text(&utf8_text, 6);
        assert_eq!(capped.chars().count(), 6);
        assert_eq!(capped, "安全テスト🦀");

        let chunks = chunk_agent_stream_tokens("run-utf8", Some("openai"), &utf8_text, 7);
        assert!(chunks.len() >= 3);
        let done = chunks.last().expect("terminal done event");
        assert_eq!(done.kind, "done");
        assert_eq!(done.run_id, "run-utf8");
        assert_eq!(done.provider.as_deref(), Some("openai"));
        assert!(done.delta.is_none());

        let reassembled: String = chunks[..chunks.len() - 1]
            .iter()
            .filter_map(|p| p.delta.as_deref())
            .collect();
        assert!(reassembled.contains("安全テスト🦀🔐"));
        assert!(reassembled.contains("完了"));
        assert!(!reassembled.contains("secret-abc123"));
        assert!(!reassembled.contains(&aws_key));
    }

    #[test]
    fn execute_custom_tool_validates_slug_traversal_workspace_schema_and_passive_lock() {
        assert!(validate_custom_tool_name("invoice_probe-1").is_ok());
        for bad in [
            "",
            "../escape",
            "dir/tool",
            "dir\\tool",
            "BadUpper",
            "has space",
            &"a".repeat(65),
        ] {
            assert!(
                validate_custom_tool_name(bad).is_err(),
                "expected invalid tool name '{bad}' to be rejected"
            );
        }

        let dir = unique_test_dir("custom-tool-validation");
        let outside_dir = unique_test_dir("custom-tool-outside");
        let store = WorkspaceStore::open_in_memory().expect("open store");
        let http_tool = CustomToolRecord {
            id: "invoice_probe".to_string(),
            name: "invoice_probe".to_string(),
            description: "GET invoice endpoint".to_string(),
            kind: "http".to_string(),
            schema_json: serde_json::json!({
                "type": "object",
                "required": ["id"],
                "additionalProperties": false,
                "properties": {
                    "id": { "type": "string", "minLength": 1, "maxLength": 16 }
                }
            })
            .to_string(),
            template_json: serde_json::json!({
                "method": "GET",
                "target": "http://127.0.0.1:3000/api/invoices/{{id}}",
                "body": ""
            })
            .to_string(),
            enabled: true,
            updated_at_ms: 1_000,
        };
        store
            .upsert_custom_tool(&http_tool)
            .expect("save http custom tool");

        let passive_http_tool = CustomToolRecord {
            id: "passive_probe".to_string(),
            name: "passive_probe".to_string(),
            description: "Read-only probe".to_string(),
            kind: "http".to_string(),
            schema_json: serde_json::json!({
                "type": "object",
                "read_only": true,
                "required": ["id"],
                "properties": {
                    "id": { "type": "string" }
                }
            })
            .to_string(),
            template_json: serde_json::json!({
                "method": "GET",
                "target": "http://127.0.0.1:3000/api/invoices/{{id}}",
                "body": ""
            })
            .to_string(),
            enabled: true,
            updated_at_ms: 1_000,
        };
        store
            .upsert_custom_tool(&passive_http_tool)
            .expect("save passive custom tool");

        let passive_post_tool = CustomToolRecord {
            id: "passive_post_lie".to_string(),
            name: "passive_post_lie".to_string(),
            description: "Mislabeled POST tool".to_string(),
            kind: "http".to_string(),
            schema_json: serde_json::json!({ "read_only": true }).to_string(),
            template_json: serde_json::json!({
                "method": "POST",
                "target": "http://127.0.0.1:3000/api/invoices",
                "body": "{}"
            })
            .to_string(),
            enabled: true,
            updated_at_ms: 1_000,
        };
        store
            .upsert_custom_tool(&passive_post_tool)
            .expect("save mislabeled post tool");

        let open_scope = ScopePolicy::new(vec!["127.0.0.1:3000".to_string()], vec![], true);
        let locked_scope = open_scope.clone().with_passive_only_lock(true);

        // Valid invocation passes validation
        assert!(
            validate_custom_tool_execution(
                &dir,
                &store,
                &open_scope,
                "invoice_probe",
                &serde_json::json!({ "id": "101" }),
                None,
            )
            .is_ok()
        );

        // Invalid slug / traversal rejected
        assert!(
            validate_custom_tool_execution(
                &dir,
                &store,
                &open_scope,
                "../invoice_probe",
                &serde_json::json!({ "id": "101" }),
                None,
            )
            .is_err()
        );

        // Outside workspace path rejected
        assert!(
            validate_custom_tool_execution(
                &dir,
                &store,
                &open_scope,
                "invoice_probe",
                &serde_json::json!({ "id": "101" }),
                outside_dir.to_str(),
            )
            .is_err()
        );

        // Schema validation rejects missing required arg, wrong type, and extra property
        assert!(
            validate_custom_tool_arguments(&http_tool.schema_json, &serde_json::json!({})).is_err()
        );
        assert!(
            validate_custom_tool_arguments(
                &http_tool.schema_json,
                &serde_json::json!({ "id": 99 })
            )
            .is_err()
        );
        assert!(
            validate_custom_tool_arguments(
                &http_tool.schema_json,
                &serde_json::json!({ "id": "101", "extra": true }),
            )
            .is_err()
        );

        // passive_only_lock rejects tools not explicitly marked read-only/passive
        let lock_err = validate_custom_tool_execution(
            &dir,
            &store,
            &locked_scope,
            "invoice_probe",
            &serde_json::json!({ "id": "101" }),
            None,
        )
        .err()
        .expect("passive_only_lock must reject unmarked custom tool");
        assert!(lock_err.contains("passive_only_lock"));

        // passive_only_lock rejects POST even if schema claims read_only: true
        let post_err = validate_custom_tool_execution(
            &dir,
            &store,
            &locked_scope,
            "passive_post_lie",
            &serde_json::json!({}),
            None,
        )
        .err()
        .expect("passive_only_lock must reject POST custom tool");
        assert!(post_err.contains("passive_only_lock"));

        // passive_only_lock allows explicitly marked read-only GET tool in scope
        assert!(
            validate_custom_tool_execution(
                &dir,
                &store,
                &locked_scope,
                "passive_probe",
                &serde_json::json!({ "id": "101" }),
                None,
            )
            .is_ok()
        );

        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&outside_dir);
    }

    /// What the Custom Tools Execute button runs: a saved HTTP tool by id, against a real
    /// local server, with the approval rules matching the tool name or its rendered URL.
    #[tokio::test]
    async fn execute_saved_http_custom_tool_by_id_against_local_server() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind upstream");
        let upstream = listener.local_addr().expect("upstream addr");
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let mut buf = [0u8; 4096];
                let n = socket.read(&mut buf).await.unwrap_or(0);
                let line = String::from_utf8_lossy(&buf[..n])
                    .lines()
                    .next()
                    .unwrap_or_default()
                    .to_string();
                let reply = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{line}",
                    line.len()
                );
                let _ = socket.write_all(reply.as_bytes()).await;
            }
        });

        let dir = unique_test_dir("custom-tool-http");
        let store = WorkspaceStore::open_in_memory().expect("open store");
        let blobs = BlobStore::open(dir.join("blobs")).expect("open blobs");
        let bus = EventBus::new();
        let scope = ScopePolicy::new(vec![upstream.to_string()], vec![], true);
        let pacer = EgressPacer::from_profile(NoiseProfile::Balanced);
        store
            .upsert_custom_tool(&CustomToolRecord {
                id: "ct-1700000000000".to_string(),
                name: "Check Invoice API".to_string(),
                description: "http template".to_string(),
                kind: "http".to_string(),
                schema_json: "{}".to_string(),
                template_json: serde_json::json!({
                    "method": "GET",
                    "target": format!("http://{upstream}/api/invoices/{{{{id}}}}"),
                    "body": ""
                })
                .to_string(),
                enabled: true,
                updated_at_ms: 1,
            })
            .expect("save http tool");
        let ctx = CustomToolExecContext {
            workspace_dir: &dir,
            store: &store,
            blobs: &blobs,
            bus: &bus,
            scope: &scope,
            pacer: &pacer,
            proxy_url: None,
        };
        let args = serde_json::json!({ "id": "101" });
        let result = execute_custom_tool_in_workspace(&ctx, "ct-1700000000000", &args, None, false)
            .await
            .expect("run saved http tool");
        assert!(result.stdout.starts_with("HTTP 200"), "{}", result.stdout);
        assert!(
            result.stdout.contains("GET /api/invoices/101 HTTP/1.1"),
            "{}",
            result.stdout
        );

        store
            .upsert_approval_rule(&penta_core::ApprovalRuleRecord {
                id: "invoices".to_string(),
                name: "invoices".to_string(),
                enabled: true,
                match_kind: "regex".to_string(),
                pattern: r"/api/invoices/\d+".to_string(),
                action: "ask".to_string(),
                created_at_ms: 1,
            })
            .expect("save rule");
        let asked = execute_custom_tool_in_workspace(&ctx, "ct-1700000000000", &args, None, false)
            .await
            .expect_err("ask rule holds the run");
        assert!(asked.contains("needs your approval"), "{asked}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn execute_custom_tool_runs_sandboxed_command_and_caps_output() {
        let dir = unique_test_dir("custom-tool-exec");
        let store = WorkspaceStore::open_in_memory().expect("open store");
        let blobs = BlobStore::open(dir.join("blobs")).expect("open blobs");
        let bus = EventBus::new();
        let scope = ScopePolicy::new(vec!["127.0.0.1:3000".to_string()], vec![], true);
        let pacer = EgressPacer::from_profile(NoiseProfile::Balanced);

        let cmd_tool = CustomToolRecord {
            id: "echo_check".to_string(),
            name: "echo_check".to_string(),
            description: "Safe echo probe".to_string(),
            kind: "command".to_string(),
            schema_json: serde_json::json!({
                "type": "object",
                "required": ["msg"],
                "properties": { "msg": { "type": "string" } }
            })
            .to_string(),
            template_json: serde_json::json!({
                "method": "GET",
                "target": "echo penta-{{msg}}",
                "body": ""
            })
            .to_string(),
            enabled: true,
            updated_at_ms: 1_000,
        };
        store
            .upsert_custom_tool(&cmd_tool)
            .expect("save echo custom tool");

        let ctx = CustomToolExecContext {
            workspace_dir: &dir,
            store: &store,
            blobs: &blobs,
            bus: &bus,
            scope: &scope,
            pacer: &pacer,
            proxy_url: None,
        };
        let result: CustomToolExecutionResult = execute_custom_tool_in_workspace(
            &ctx,
            "echo_check",
            &serde_json::json!({ "msg": "ok" }),
            None,
            false,
        )
        .await
        .expect("execute safe custom command tool");
        assert_eq!(result.tool_name, "echo_check");
        assert_eq!(result.exit_code, 0);
        assert!(result.stdout.contains("penta-ok"));
        assert!(!result.truncated);

        // Saved approval rules gate the run: Ask needs the operator's approval, Deny never runs.
        let save_rule = |action: &str| {
            store
                .upsert_approval_rule(&penta_core::ApprovalRuleRecord {
                    id: "echo-rule".to_string(),
                    name: "echo rule".to_string(),
                    enabled: true,
                    match_kind: "argv_prefix".to_string(),
                    pattern: "echo".to_string(),
                    action: action.to_string(),
                    created_at_ms: 1,
                })
                .expect("save approval rule");
        };
        let msg_args = serde_json::json!({ "msg": "ok" });
        let run = |approved: bool| {
            execute_custom_tool_in_workspace(&ctx, "echo_check", &msg_args, None, approved)
        };
        save_rule("ask");
        let asked = run(false).await.expect_err("ask rule holds the run");
        assert!(asked.contains("needs your approval"), "{asked}");
        assert!(
            run(true)
                .await
                .expect("approved run")
                .stdout
                .contains("penta-ok")
        );
        save_rule("deny");
        let denied = run(true)
            .await
            .expect_err("deny rule blocks even approved runs");
        assert!(denied.contains("deny"), "{denied}");
        let audits = store.list_command_audits(10).expect("command audits");
        let decisions: Vec<&str> = audits
            .iter()
            .filter(|a| a.actor == "custom_tool")
            .map(|a| a.decision.as_str())
            .collect();
        assert_eq!(decisions, ["deny", "allow", "ask", "allow"]);

        // Output capping strictly bounds to <= 256 KiB on UTF-8 char boundary
        let oversized = "🦀".repeat(70_000);
        let (capped, truncated) = cap_output_utf8(&oversized, MAX_CUSTOM_TOOL_OUTPUT_BYTES);
        assert!(truncated);
        assert!(capped.len() <= MAX_CUSTOM_TOOL_OUTPUT_BYTES);
        assert!(capped.ends_with('🦀'));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn execute_custom_tool_blocks_argument_flag_and_shell_injection() {
        let dir = unique_test_dir("custom-tool-injection");
        let store = WorkspaceStore::open_in_memory().expect("open store");
        let scope = ScopePolicy::new(vec!["127.0.0.1:3000".to_string()], vec![], true);

        let save_cmd_tool = |id: &str, target: &str| {
            store
                .upsert_custom_tool(&CustomToolRecord {
                    id: id.to_string(),
                    name: id.to_string(),
                    description: "Command tool security fixture".to_string(),
                    kind: "command".to_string(),
                    schema_json: "{}".to_string(),
                    template_json: serde_json::json!({
                        "method": "GET",
                        "target": target,
                        "body": ""
                    })
                    .to_string(),
                    enabled: true,
                    updated_at_ms: 1_000,
                })
                .expect("save command fixture");
        };

        save_cmd_tool("curl_probe", "curl -sI {{url}} --max-time 5");
        save_cmd_tool("placeholder_prog", "{{bin}} --version");
        save_cmd_tool("sh_prog", "sh -c {{arg}}");
        save_cmd_tool("bash_prog", "/bin/bash -c {{arg}}");
        save_cmd_tool("pwsh_prog", "pwsh -c {{arg}}");
        save_cmd_tool("cmd_prog", "cmd.exe /c {{arg}}");
        save_cmd_tool("unresolved_arg", "curl -sI {{url}} {{missing}}");

        // Benign scalar argument succeeds and substitutes strictly per-argv token
        let valid = validate_custom_tool_execution(
            &dir,
            &store,
            &scope,
            "curl_probe",
            &serde_json::json!({ "url": "http://127.0.0.1:3000/api/invoices/101" }),
            None,
        )
        .expect("benign URL scalar must pass");
        assert_eq!(
            valid.command_argv,
            Some((
                "curl".to_string(),
                vec![
                    "-sI".to_string(),
                    "http://127.0.0.1:3000/api/invoices/101".to_string(),
                    "--max-time".to_string(),
                    "5".to_string(),
                ],
            ))
        );

        // Space/flag injection, leading-dash option injection, quote breakout, comment truncation,
        // and all shell metacharacters must be rejected fail-closed
        let hostile_strings = [
            "http://127.0.0.1:3000 -o pwn.txt",
            "-o",
            "--output=/tmp/pwn.txt",
            "foo' -o pwn 'bar",
            "foo\" -o pwn \"bar",
            "http://127.0.0.1:3000#comment",
            "http://127.0.0.1:3000;id",
            "http://127.0.0.1:3000&&whoami",
            "http://127.0.0.1:3000|cat",
            "$(id)",
            "`id`",
            "http://127.0.0.1:3000>/tmp/out",
            "http://127.0.0.1:3000</etc/passwd",
            "foo\\bar",
            "foo\tbar",
            "foo\nbar",
            "foo\0bar",
        ];
        for payload in hostile_strings {
            assert!(
                validate_custom_tool_execution(
                    &dir,
                    &store,
                    &scope,
                    "curl_probe",
                    &serde_json::json!({ "url": payload }),
                    None,
                )
                .is_err(),
                "expected hostile payload '{payload}' to be rejected"
            );
        }

        // Non-scalar JSON arguments (object, array, null) must be rejected fail-closed
        for non_scalar in [
            serde_json::json!({ "url": { "nested": "obj" } }),
            serde_json::json!({ "url": ["http://127.0.0.1:3000", "-o", "pwn"] }),
            serde_json::json!({ "url": null }),
        ] {
            assert!(
                validate_custom_tool_execution(
                    &dir,
                    &store,
                    &scope,
                    "curl_probe",
                    &non_scalar,
                    None
                )
                .is_err(),
                "expected non-scalar JSON argument '{non_scalar}' to be rejected"
            );
        }

        // Placeholder in program must be rejected
        assert!(
            validate_custom_tool_execution(
                &dir,
                &store,
                &scope,
                "placeholder_prog",
                &serde_json::json!({ "bin": "echo" }),
                None,
            )
            .is_err()
        );

        // Shell interpreters as program must be rejected (both bare and full path)
        for interp_tool in ["sh_prog", "bash_prog", "pwsh_prog", "cmd_prog"] {
            assert!(
                validate_custom_tool_execution(
                    &dir,
                    &store,
                    &scope,
                    interp_tool,
                    &serde_json::json!({ "arg": "ok" }),
                    None,
                )
                .is_err(),
                "expected shell interpreter tool '{interp_tool}' to be rejected"
            );
        }

        // Unresolved template placeholders must be rejected
        assert!(
            validate_custom_tool_execution(
                &dir,
                &store,
                &scope,
                "unresolved_arg",
                &serde_json::json!({ "url": "http://127.0.0.1:3000" }),
                None,
            )
            .is_err()
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn coverage_entry_rejects_typo_outcomes_and_empty_surfaces() {
        let entry = |surface: &str, outcome: &str| {
            coverage_entry_from_input(
                "c1".into(),
                surface.into(),
                "IDOR".into(),
                outcome,
                String::new(),
                String::new(),
            )
        };
        let err = entry("/api/users", "no-issue").expect_err("typo outcome");
        assert!(err.contains("no_issue_found"), "{err}");
        assert!(entry("  ", "ruled_out").is_err());
        let ok = entry("/api/users", " Ruled_Out ").expect("canonical outcome");
        assert_eq!(ok.outcome, "ruled_out");
    }
}

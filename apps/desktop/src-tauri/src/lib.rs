//! Tauri v2 native IPC bridge linking all pure-Rust `penta-*` crates directly in-process.
//!
//! Zero localhost HTTP API port, zero JWT in JS storage, zero CORS surface.
//! Streams live PTY bytes (`pty://output`) and EventBus notifications (`penta://event`) over
//! private native IPC.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use penta_agent::{
    AssessmentReport, AuthRole, AutonomousConfig, AutonomousRunSummary, BreakerRegistry,
    BreakerStatus, CredentialVault, KnowledgeEntry, LlmPool, LlmPoolEntry, LlmProviderKind,
    MentorCard, MentorLens, ModelProfile, PlaybookSkill, ScanFormat, ScanIngestionReport,
    SideQuestionResponse, answer_side_question, compute_finding_fingerprint, ingest_scan_output,
    list_playbook_skills, run_autonomous_loop, run_two_phase_assessment, save_playbook_skill,
    search_knowledge,
};
use penta_core::{
    Actor, AlertChannelConfig, AlertDeliveryRecord, AlertSnapshot, ApprovalRuleRecord,
    ArchiveSummary, AssetInterceptRuleRecord, AssetKind, AssetNode, AuditTemplateRecord,
    AuthMacroRecord, BlobGcReport, BlobStore, CommandAuditRecord, CoverageEntryRecord,
    CustomToolRecord, EventBus, EventKind, ExplorationKind, ExplorationNode, ExplorationStatus,
    FindingEvidenceRecord, FindingRecord, FindingRetestRecord, FindingTriageRecord, GraphSnapshot,
    HoneytokenRow, HypothesisRecord, IntegrityReport, LlmTurnRecord, LuauHookRecord,
    OastCallbackRecord, PassiveAlertRecord, PersistedRewriteRule, ProxyPoolRecord, RsiLessonRecord,
    SearchableAsset, SessionCookieRecord, SiteMapHost, SseEventRecord, TaskGoalRecord,
    TrafficAnnotationRecord, TrafficRecord, TrafficSearchHit, WebSocketFrameRecord, WorkspaceEvent,
    WorkspaceLayout, WorkspaceStore, build_site_map, enrich_findings, export_executive_report_html,
    export_findings_csv, export_findings_json, export_findings_markdown, export_findings_sarif,
    export_traffic_har, export_workspace_archive, filter_assets_dsl, filter_traffic_httpql,
    load_manifest, render_alert_payload,
};
use penta_lab::{LabScenario, RunningLab, STARTER_LABS, start_practice_lab};
use penta_plugins::{
    CustomToolDryRunResult, CustomToolTemplate, DomainSuiteMeta, PluginManifest, PluginRegistry,
    RemoteMcpCallResult, RemoteMcpProbeResult, RemoteMcpServerConfig, Tier0ProbeResult,
    call_remote_mcp_tool, dry_run_custom_tool, probe_remote_mcp_tools, run_luau_http_hook,
    run_tier0_http_probe,
};
use penta_policy::{
    ActionRisk, ApprovalMatchKind, ApprovalRule, ApprovalRuleAction, AssessmentIdentity,
    EgressPacer, HostPaceStats, NoiseProfile, NoiseProfileSpec, PolicyDecision, ScopePolicy,
    WorkspaceRoot, evaluate_approval_rules, evaluate_shell_command, score_command_risk,
    validate_always_allow_prefix, validate_upstream_proxy_url,
};
use penta_proxy::{
    ApiImportResult, AssetEnrichmentResult, AuthMacroOutcome, DecoderPipelineResult, DecoderStep,
    DiffResult, EntropyReport, InterceptResolution, IntruderConfig, IntruderRunResult,
    JwtInspectionResult, PendingIntercept, ProxyConfig, ReplayRequest, ReplayResponse, RewriteRule,
    RoleDiffResult, RunningOastCatcher, RunningProxy, RunningSocks5Proxy, SnippetLang,
    TemplateEvalResult, analyze_token_samples, builtin_intruder_presets, compute_text_diff,
    decode_body_for_text, diff_role_replay, dispatch_alert_channel, dispatch_matching_alerts,
    enrich_asset_target, evaluate_yaml_template, execute_auth_macro, generate_request_snippet,
    import_api_schema, inspect_jwt, parse_yaml_template, replay_request, run_decoder_pipeline,
    run_intruder_batch, sample_audit_template_yaml, start_loopback_oast_catcher, start_proxy,
    start_socks5_proxy,
};
use penta_pty::{PtyConfig, PtySession};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tauri::{AppHandle, Emitter};
use tokio::sync::Mutex;

const MAX_PTY_SCROLLBACK_BYTES: usize = 131_072;
const MAX_PTY_SESSIONS: usize = 16;
const MAX_PTY_WRITE_BYTES: usize = 64 * 1024;
const MAX_WORKSPACE_FILE_BYTES: usize = 4 * 1024 * 1024;
const MAX_IPC_LIST_LIMIT: usize = 2_000;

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
        || lower.ends_with(".sqlite")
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
}

fn scope_for_lab_session(current: &ScopePolicy, lab_scope_host: String) -> ScopePolicy {
    ScopePolicy::new(vec![lab_scope_host], current.deny_hosts().to_vec(), true)
        .with_passive_only_lock(current.passive_only_lock())
}

#[derive(Debug)]
struct PtyEntry {
    session: PtySession,
    scrollback: Arc<Mutex<Vec<u8>>>,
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
}

#[derive(Debug)]
struct DesktopState {
    workspace_dir: PathBuf,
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
    llm_breakers: BreakerRegistry,
    pacer: Mutex<EgressPacer>,
    pty_sessions: Mutex<BTreeMap<String, PtyEntry>>,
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
}

#[derive(Debug, Serialize)]
pub struct DualGraphPayload {
    pub assets: GraphSnapshot<AssetNode>,
    pub exploration: GraphSnapshot<ExplorationNode>,
}

#[derive(Debug, Serialize)]
pub struct TrafficDetailPayload {
    pub record: TrafficRecord,
    pub request_body: String,
    pub response_body: String,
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
) -> (BTreeMap<String, String>, Vec<u8>) {
    let Ok(findings) = store.list_findings() else {
        return (BTreeMap::new(), Vec::new());
    };
    let Some(traffic_id) = findings
        .into_iter()
        .find(|f| f.id == finding_id)
        .and_then(|f| f.traffic_id)
    else {
        return (BTreeMap::new(), Vec::new());
    };
    let Ok(Some(traffic)) = store.get_traffic_by_id(traffic_id) else {
        return (BTreeMap::new(), Vec::new());
    };
    let headers = serde_json::from_str::<BTreeMap<String, String>>(&traffic.request_headers_json)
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
        let mut scope_guard = state.scope.lock().await;
        *scope_guard = scope_for_lab_session(&scope_guard, scope_host.clone());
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

    let mut guard = state.active_lab.lock().await;
    if let Some(prev) = guard.take() {
        prev.shutdown();
    }
    *guard = Some(lab);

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

#[tauri::command]
async fn start_proxy_session(
    state: tauri::State<'_, Arc<DesktopState>>,
    listen_addr: Option<String>,
) -> Result<ProxyLaunchResult, String> {
    let raw_addr = listen_addr.unwrap_or_else(|| "127.0.0.1:8788".to_string());
    let validated_addr = validate_loopback_listen_addr(&raw_addr)?;
    let policy = state.scope.lock().await.clone();
    let cfg = ProxyConfig {
        listen_addr: validated_addr.to_string(),
        ..ProxyConfig::default()
    };
    let running = start_proxy(
        cfg,
        policy,
        state.store.clone(),
        state.blobs.clone(),
        state.bus.clone(),
        "penta-desktop",
    )
    .await
    .map_err(|e| e.to_string())?;

    let res = ProxyLaunchResult {
        listen_addr: running.addr.to_string(),
        ca_pem: running.ca_pem.clone(),
    };
    let mut guard = state.active_proxy.lock().await;
    if let Some(prev) = guard.take() {
        prev.shutdown();
    }
    *guard = Some(running);
    Ok(res)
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
    Ok(proxy.intercept.resolve(id, resolution))
}

#[tauri::command]
async fn upsert_rewrite_rule(
    state: tauri::State<'_, Arc<DesktopState>>,
    rule: RewriteRule,
) -> Result<(), String> {
    if let Some(proxy) = state.active_proxy.lock().await.as_ref() {
        proxy
            .rewrite
            .upsert_rule(rule.clone())
            .map_err(|e| e.to_string())?;
    }
    let rule_json = serde_json::to_string(&rule).map_err(|e| e.to_string())?;
    state
        .store
        .upsert_rewrite_rule(&PersistedRewriteRule {
            id: rule.id,
            name: rule.name,
            enabled: rule.enabled,
            priority: rule.priority,
            rule_json,
            updated_at_ms: now_ms(),
        })
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn list_rewrite_rules(
    state: tauri::State<'_, Arc<DesktopState>>,
) -> Result<Vec<RewriteRule>, String> {
    let rows = state
        .store
        .list_rewrite_rules()
        .map_err(|e| e.to_string())?;
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        if let Ok(rule) = serde_json::from_str::<RewriteRule>(&row.rule_json) {
            out.push(rule);
        }
    }
    Ok(out)
}

#[tauri::command]
async fn delete_rewrite_rule(
    state: tauri::State<'_, Arc<DesktopState>>,
    id: String,
) -> Result<bool, String> {
    if let Some(proxy) = state.active_proxy.lock().await.as_ref() {
        proxy.rewrite.remove_rule(&id);
    }
    state
        .store
        .delete_rewrite_rule(&id)
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn run_lab_assessment(
    state: tauri::State<'_, Arc<DesktopState>>,
    base_url: String,
    scope_host: String,
) -> Result<AssessmentReport, String> {
    let scope = state.scope.lock().await.clone();
    let active_lab_addr = state.active_lab.lock().await.as_ref().map(|lab| lab.addr);
    let (lab_base_url, policy) =
        validate_lab_assessment_target(&scope, active_lab_addr, &base_url, &scope_host)?;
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

    let report = run_two_phase_assessment(
        &lab_base_url,
        &policy,
        &state.store,
        &state.bus,
        &vault,
        None,
        proxy_url.as_deref(),
    )
    .await?;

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

    Ok(report)
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn run_autonomous_agent(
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
    let kind = match provider.to_ascii_lowercase().as_str() {
        "anthropic" => LlmProviderKind::Anthropic,
        "ollama" => LlmProviderKind::Ollama,
        _ => LlmProviderKind::OpenAiCompatible,
    };
    let mut pool_entries = vec![LlmPoolEntry {
        id: "primary-desktop".to_string(),
        name: "Primary".to_string(),
        provider: kind,
        base_url,
        model,
        api_key: api_key.filter(|k| !k.trim().is_empty()),
        enabled: true,
        priority: 0,
    }];
    if let Ok(Some(raw_pool)) = state.store.get_kv("llm_pool_profiles_json")
        && let Ok(saved) = serde_json::from_str::<Vec<LlmPoolEntry>>(&raw_pool)
    {
        for mut entry in saved {
            entry.priority = entry.priority.saturating_add(1);
            pool_entries.push(entry);
        }
    }
    let pool = LlmPool::new(pool_entries, state.llm_breakers.clone());
    let noise_raw = state
        .store
        .get_kv("noise_profile")
        .ok()
        .flatten()
        .unwrap_or_else(|| "balanced".to_string());
    let mut cfg = AutonomousConfig::new(format!("desktop-{}", now_ms()));
    cfg.noise_profile = NoiseProfile::from_str_lossy(&noise_raw);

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
    state.llm_breakers.save_to_store(&state.store);

    if let Ok(ref summary) = outcome
        && !summary.verified_findings.is_empty()
        && let Ok(Some(ch_raw)) = state.store.get_kv("alert_channels_json")
        && let Ok(channels) = serde_json::from_str::<Vec<AlertChannelConfig>>(&ch_raw)
    {
        let dispatch_scope = state.scope.lock().await.clone();
        let permitted_channels = filter_alert_channels_for_scope(&channels, &dispatch_scope);
        let allow_local_webhook = dispatch_scope.allow_loopback_lab();
        for finding in &summary.verified_findings {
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
            let _ = dispatch_matching_alerts(
                &permitted_channels,
                &snap,
                allow_local_webhook,
                &state.store,
            )
            .await;
        }
    }
    outcome
}

#[tauri::command]
async fn replay_http_request(
    state: tauri::State<'_, Arc<DesktopState>>,
    method: String,
    url: String,
    headers: BTreeMap<String, String>,
    body_utf8: String,
) -> Result<ReplayResponse, String> {
    let policy = state.scope.lock().await.clone();
    let pacer = state.pacer.lock().await.clone();
    let host_opt: Option<String> = url
        .split_once("://")
        .map(|(_, rest)| rest.split('/').next().unwrap_or(rest))
        .map(|hp| hp.split(':').next().unwrap_or(hp).to_string())
        .filter(|h| !h.is_empty());
    if let Some(ref host) = host_opt {
        pacer.acquire(host).await;
    }

    // Apply any enabled persisted Luau request tamper hooks before replay
    let mut final_method = method;
    let mut final_headers = headers;
    let mut final_body = body_utf8;
    if let Ok(hooks) = state.store.list_luau_hooks() {
        for hook in hooks
            .into_iter()
            .filter(|h| h.enabled && h.phase == "request")
        {
            let payload = json!({
                "method": final_method,
                "url": url,
                "headers": final_headers,
                "body": final_body,
            });
            if let Ok(mutated) = run_luau_http_hook(&hook.script, "on_request", &payload) {
                if let Some(m) = mutated["method"].as_str() {
                    final_method = m.to_string();
                }
                if let Some(b) = mutated["body"].as_str() {
                    final_body = b.to_string();
                }
                if let Some(hobj) = mutated["headers"].as_object() {
                    let mut next_h = BTreeMap::new();
                    for (k, v) in hobj {
                        if let Some(vs) = v.as_str() {
                            next_h.insert(k.clone(), vs.to_string());
                        }
                    }
                    final_headers = next_h;
                }
            }
        }
    }

    let req = ReplayRequest {
        method: final_method,
        url,
        headers: final_headers,
        body: final_body.into_bytes(),
    };
    let resp = replay_request(
        &req,
        &policy,
        &state.store,
        Some(&state.blobs),
        Some(&state.bus),
    )
    .await
    .map_err(|e| e.to_string())?;
    if let Some(ref host) = host_opt {
        pacer.record_status(host, resp.status_code);
    }
    Ok(resp)
}

#[tauri::command]
async fn diff_auth_roles_request(
    state: tauri::State<'_, Arc<DesktopState>>,
    method: String,
    url: String,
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
        headers: BTreeMap::new(),
        body: Vec::new(),
    };
    diff_role_replay(
        &req,
        &baseline_role,
        base_hdr.as_ref().map(|(k, v)| (k.as_str(), v.as_str())),
        &test_role,
        test_hdr.as_ref().map(|(k, v)| (k.as_str(), v.as_str())),
        &policy,
        &state.store,
        Some(&state.blobs),
        Some(&state.bus),
    )
    .await
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn pty_ensure(
    app: AppHandle,
    state: tauri::State<'_, Arc<DesktopState>>,
    session_id: Option<String>,
    cols: Option<u16>,
    rows: Option<u16>,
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
    let mut cfg = PtyConfig::for_workspace(state.workspace_dir.clone(), proxy_url);
    if let Some(c) = cols {
        cfg.cols = c;
    }
    if let Some(r) = rows {
        cfg.rows = r;
    }
    let (session, mut rx) =
        PtySession::spawn(&cfg, state.bus.clone()).map_err(|e| e.to_string())?;
    let scrollback = Arc::new(Mutex::new(Vec::<u8>::new()));
    let entry = PtyEntry {
        session,
        scrollback: Arc::clone(&scrollback),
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
            });
        }
        validate_pty_session_capacity(sessions.len())?;
        sessions.insert(sid.clone(), entry);
    }

    let emit_sid = sid.clone();
    tokio::spawn(async move {
        while let Some(chunk) = rx.recv().await {
            {
                let mut buf = scrollback.lock().await;
                buf.extend_from_slice(&chunk);
                if buf.len() > MAX_PTY_SCROLLBACK_BYTES {
                    let excess = buf.len() - MAX_PTY_SCROLLBACK_BYTES;
                    buf.drain(..excess);
                }
            }
            let text = String::from_utf8_lossy(&chunk).into_owned();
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
    })
}

#[tauri::command]
async fn pty_spawn(
    app: AppHandle,
    state: tauri::State<'_, Arc<DesktopState>>,
    session_id: Option<String>,
    cols: Option<u16>,
    rows: Option<u16>,
) -> Result<PtyEnsurePayload, String> {
    pty_ensure(app, state, session_id, cols, rows).await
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

#[tauri::command]
fn evaluate_terminal_command(
    state: tauri::State<'_, Arc<DesktopState>>,
    command: String,
) -> PolicyDecision {
    let risk = score_command_risk(&command);
    let base = evaluate_shell_command(&command);
    let final_decision = if matches!(base, PolicyDecision::Deny { .. }) {
        base
    } else {
        let persisted = state.store.list_approval_rules().unwrap_or_default();
        let rules: Vec<ApprovalRule> = persisted
            .into_iter()
            .map(|r| ApprovalRule {
                id: r.id,
                name: r.name,
                enabled: r.enabled,
                match_kind: match r.match_kind.as_str() {
                    "regex" => ApprovalMatchKind::Regex,
                    "argv_prefix" => ApprovalMatchKind::ArgvPrefix,
                    _ => ApprovalMatchKind::String,
                },
                pattern: r.pattern,
                action: match r.action.as_str() {
                    "allow" => ApprovalRuleAction::Allow,
                    "deny" => ApprovalRuleAction::Deny,
                    _ => ApprovalRuleAction::Ask,
                },
            })
            .collect();
        if let Some(m) = evaluate_approval_rules(&command, &rules) {
            match m.action {
                ApprovalRuleAction::Deny => PolicyDecision::Deny { reason: m.reason },
                ApprovalRuleAction::Ask => PolicyDecision::RequireApproval { reason: m.reason },
                ApprovalRuleAction::Allow => PolicyDecision::Allow,
            }
        } else {
            base
        }
    };

    let dec_label = match &final_decision {
        PolicyDecision::Allow => "allow",
        PolicyDecision::RequireApproval { .. } => "ask",
        PolicyDecision::Deny { .. } => "deny",
    };
    let _ = state.store.record_command_audit(&CommandAuditRecord {
        id: 0,
        timestamp_ms: now_ms(),
        command,
        risk_score: risk.score,
        risk_reasons: risk.reasons,
        decision: dec_label.to_string(),
        actor: "operator".to_string(),
    });
    final_decision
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
        .map(|record| {
            let req_enc =
                serde_json::from_str::<BTreeMap<String, String>>(&record.request_headers_json)
                    .ok()
                    .and_then(|m| {
                        m.into_iter()
                            .find(|(k, _)| k.eq_ignore_ascii_case("content-encoding"))
                            .map(|(_, v)| v)
                    });
            let resp_enc =
                serde_json::from_str::<BTreeMap<String, String>>(&record.response_headers_json)
                    .ok()
                    .and_then(|m| {
                        m.into_iter()
                            .find(|(k, _)| k.eq_ignore_ascii_case("content-encoding"))
                            .map(|(_, v)| v)
                    });
            let request_body = record
                .request_blob_hash
                .as_deref()
                .and_then(|h| state.blobs.get(h).ok())
                .map(|b| decode_body_for_text(req_enc.as_deref(), &b))
                .unwrap_or_default();
            let response_body = record
                .response_blob_hash
                .as_deref()
                .and_then(|h| state.blobs.get(h).ok())
                .map(|b| decode_body_for_text(resp_enc.as_deref(), &b))
                .unwrap_or_default();
            TrafficDetailPayload {
                record,
                request_body,
                response_body,
            }
        })
        .collect())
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
    if action == "allow" && match_kind == "argv_prefix" {
        validate_always_allow_prefix(&pattern).map_err(|e| e.to_string())?;
    }
    let rec = ApprovalRuleRecord {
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
        .upsert_approval_rule(&rec)
        .map_err(|e| e.to_string())?;
    Ok(rec)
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
    let rec = CoverageEntryRecord {
        id,
        surface,
        risk_area,
        outcome,
        evidence,
        reason,
        updated_at_ms: now_ms(),
    };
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
) -> Result<FindingRetestRecord, String> {
    let scope = state.scope.lock().await.clone();
    let (headers, body) = load_finding_original_request(&state.store, &state.blobs, &finding_id);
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
            let blob_hash = state.blobs.put(resp.body_utf8.as_bytes()).ok();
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

#[tauri::command]
async fn ask_side_question_cmd(
    state: tauri::State<'_, Arc<DesktopState>>,
    question: String,
    provider: Option<String>,
    base_url: Option<String>,
    model: Option<String>,
    api_key: Option<String>,
) -> Result<SideQuestionResponse, String> {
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
    Ok(answer_side_question(&question, &state.store, &scope, profile, api_key).await)
}

#[tauri::command]
fn list_llm_pool_profiles(
    state: tauri::State<'_, Arc<DesktopState>>,
) -> Result<Vec<LlmPoolEntry>, String> {
    let raw = state
        .store
        .get_kv("llm_pool_profiles_json")
        .map_err(|e| e.to_string())?;
    match raw {
        Some(json_str) => serde_json::from_str(&json_str).map_err(|e| e.to_string()),
        None => Ok(Vec::new()),
    }
}

#[tauri::command]
fn save_llm_pool_profiles(
    state: tauri::State<'_, Arc<DesktopState>>,
    profiles: Vec<LlmPoolEntry>,
) -> Result<Vec<LlmPoolEntry>, String> {
    let json_str = serde_json::to_string(&profiles).map_err(|e| e.to_string())?;
    state
        .store
        .set_kv("llm_pool_profiles_json", &json_str, now_ms())
        .map_err(|e| e.to_string())?;
    Ok(profiles)
}

#[tauri::command]
fn list_llm_breaker_status(
    state: tauri::State<'_, Arc<DesktopState>>,
    profile_ids: Vec<String>,
) -> Vec<BreakerStatus> {
    state.llm_breakers.snapshot(&profile_ids, now_ms())
}

#[tauri::command]
fn reset_llm_breaker(state: tauri::State<'_, Arc<DesktopState>>, profile_id: String) -> bool {
    state.llm_breakers.reset(&profile_id);
    true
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

#[tauri::command]
fn upsert_luau_hook_cmd(
    state: tauri::State<'_, Arc<DesktopState>>,
    id: String,
    name: String,
    phase: String,
    enabled: bool,
    script: String,
) -> Result<LuauHookRecord, String> {
    let rec = LuauHookRecord {
        id,
        name,
        phase,
        enabled,
        version: 1,
        script,
        updated_at_ms: now_ms(),
    };
    state
        .store
        .upsert_luau_hook(&rec)
        .map_err(|e| e.to_string())?;
    Ok(rec)
}

#[tauri::command]
fn delete_luau_hook_cmd(
    state: tauri::State<'_, Arc<DesktopState>>,
    id: String,
) -> Result<bool, String> {
    state.store.delete_luau_hook(&id).map_err(|e| e.to_string())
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
fn upsert_asset_intercept_rule_cmd(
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
    Ok(rec)
}

#[tauri::command]
fn delete_asset_intercept_rule_cmd(
    state: tauri::State<'_, Arc<DesktopState>>,
    id: String,
) -> Result<bool, String> {
    state
        .store
        .delete_asset_intercept_rule(&id)
        .map_err(|e| e.to_string())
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

#[tauri::command]
fn upsert_finding_triage_cmd(
    state: tauri::State<'_, Arc<DesktopState>>,
    finding_id: String,
    poe_level: String,
    triage_status: String,
    verification_note: String,
) -> Result<FindingTriageRecord, String> {
    let rec = FindingTriageRecord {
        finding_id,
        fingerprint: String::new(),
        poe_level,
        triage_status,
        verification_note,
        updated_at_ms: now_ms(),
    };
    state
        .store
        .upsert_finding_triage(&rec)
        .map_err(|e| e.to_string())?;
    Ok(rec)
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

#[tauri::command]
fn promote_passive_alert_cmd(
    state: tauri::State<'_, Arc<DesktopState>>,
    alert_id: i64,
) -> Result<FindingRecord, String> {
    let alerts = state
        .store
        .list_passive_alerts(500)
        .map_err(|e| e.to_string())?;
    let alert = alerts
        .into_iter()
        .find(|a| a.id == alert_id)
        .ok_or_else(|| format!("passive alert #{alert_id} not found"))?;
    let fid = format!(
        "passive-{}-{}",
        alert.rule_id.to_ascii_lowercase(),
        alert.id
    );
    let fp = compute_finding_fingerprint(&alert.rule_id, &alert.host, &alert.path);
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
    state
        .store
        .upsert_finding(&rec)
        .map_err(|e| e.to_string())?;
    let _ = state.store.upsert_finding_triage(&FindingTriageRecord {
        finding_id: fid.clone(),
        fingerprint: fp,
        poe_level: "L2".to_string(),
        triage_status: "pending".to_string(),
        verification_note: "Promoted from live Passive Security Scanner.".to_string(),
        updated_at_ms: now_ms(),
    });
    if let Some(tid) = alert.traffic_id {
        let _ = state.store.bind_finding_evidence(&FindingEvidenceRecord {
            id: 0,
            finding_id: fid.clone(),
            traffic_id: tid,
            poe_level: "L2".to_string(),
            note: alert.evidence,
            created_at_ms: now_ms(),
        });
    }
    let _ = state.store.mark_passive_alert_promoted(alert_id, &fid);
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
) -> Result<Vec<WorkspaceFileEntry>, String> {
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir(&state.workspace_dir) else {
        return Ok(out);
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if validate_workspace_user_rel_path(&name).is_err() {
            continue;
        }
        let meta = entry.metadata().ok();
        let is_dir = meta.as_ref().is_some_and(std::fs::Metadata::is_dir);
        let bytes = meta.as_ref().map_or(0, std::fs::Metadata::len);
        out.push(WorkspaceFileEntry {
            path: name,
            is_dir,
            bytes,
        });
    }
    out.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(out)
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
fn run_decoder_pipeline_cmd(input: String, steps: Vec<DecoderStep>) -> DecoderPipelineResult {
    run_decoder_pipeline(&input, &steps)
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
async fn run_intruder_cmd(
    state: tauri::State<'_, Arc<DesktopState>>,
    config: IntruderConfig,
) -> Result<IntruderRunResult, String> {
    let policy = state.scope.lock().await.clone();
    let pacer = state.pacer.lock().await.clone();
    Ok(run_intruder_batch(
        &config,
        &policy,
        &pacer,
        &state.store,
        Some(&state.blobs),
        Some(&state.bus),
    )
    .await)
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

#[derive(Debug, Serialize)]
pub struct WorkspaceAnalyticsPayload {
    pub traffic_count: usize,
    pub findings_total: usize,
    pub findings_verified: usize,
    pub passive_alerts_count: usize,
    pub coverage_count: usize,
    pub hypotheses_open: usize,
    pub llm_turns_total: usize,
    pub llm_prompt_tokens: u64,
    pub llm_completion_tokens: u64,
    pub command_audits_count: usize,
}

#[tauri::command]
fn get_workspace_analytics_cmd(
    state: tauri::State<'_, Arc<DesktopState>>,
) -> Result<WorkspaceAnalyticsPayload, String> {
    let traffic = state.store.list_traffic(1000).unwrap_or_default();
    let findings = state.store.list_findings().unwrap_or_default();
    let findings_verified = findings
        .iter()
        .filter(|f| f.status.eq_ignore_ascii_case("verified"))
        .count();
    let passive = state.store.list_passive_alerts(500).unwrap_or_default();
    let coverage = state.store.list_coverage_entries().unwrap_or_default();
    let hyps = state.store.list_hypotheses().unwrap_or_default();
    let hypotheses_open = hyps.iter().filter(|h| h.status == "open").count();
    let turns = state.store.list_all_llm_turns(500).unwrap_or_default();
    let llm_prompt_tokens: u64 = turns.iter().map(|t| t.prompt_tokens).sum();
    let llm_completion_tokens: u64 = turns.iter().map(|t| t.completion_tokens).sum();
    let audits = state.store.list_command_audits(500).unwrap_or_default();
    Ok(WorkspaceAnalyticsPayload {
        traffic_count: traffic.len(),
        findings_total: findings.len(),
        findings_verified,
        passive_alerts_count: passive.len(),
        coverage_count: coverage.len(),
        hypotheses_open,
        llm_turns_total: turns.len(),
        llm_prompt_tokens,
        llm_completion_tokens,
        command_audits_count: audits.len(),
    })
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
fn search_traffic_httpql_cmd(
    state: tauri::State<'_, Arc<DesktopState>>,
    query: String,
    limit: usize,
) -> Result<Vec<i64>, String> {
    let recs = state
        .store
        .list_traffic(clamp_ipc_limit(limit, MAX_IPC_LIST_LIMIT))
        .map_err(|e| e.to_string())?;
    let anns = state
        .store
        .list_traffic_annotations()
        .map_err(|e| e.to_string())?;
    filter_traffic_httpql(&recs, &anns, &query).map_err(|e| e.to_string())
}

#[tauri::command]
fn list_traffic_annotations_cmd(
    state: tauri::State<'_, Arc<DesktopState>>,
) -> Result<Vec<TrafficAnnotationRecord>, String> {
    let map = state
        .store
        .list_traffic_annotations()
        .map_err(|e| e.to_string())?;
    Ok(map.into_values().collect())
}

#[tauri::command]
fn upsert_traffic_annotation_cmd(
    state: tauri::State<'_, Arc<DesktopState>>,
    traffic_id: i64,
    color: String,
    bookmarked: bool,
    tags: Vec<String>,
    note: String,
) -> Result<TrafficAnnotationRecord, String> {
    let rec = TrafficAnnotationRecord {
        traffic_id,
        color,
        bookmarked,
        tags,
        note,
        updated_at_ms: now_ms(),
    };
    state
        .store
        .upsert_traffic_annotation(&rec)
        .map_err(|e| e.to_string())?;
    Ok(rec)
}

#[tauri::command]
fn analyze_token_entropy_cmd(samples: Vec<String>) -> EntropyReport {
    analyze_token_samples(&samples)
}

#[derive(Debug, Serialize)]
pub struct OastStatusPayload {
    pub running: bool,
    pub listen_addr: Option<String>,
    pub sample_url: Option<String>,
    pub hits_total: u64,
}

#[tauri::command]
async fn get_oast_status_cmd(
    state: tauri::State<'_, Arc<DesktopState>>,
) -> Result<OastStatusPayload, String> {
    let guard = state.active_oast.lock().await;
    if let Some(c) = guard.as_ref() {
        Ok(OastStatusPayload {
            running: true,
            listen_addr: Some(c.listen_addr.to_string()),
            sample_url: Some(c.callback_url(&format!("probe-{}", now_ms() % 10000))),
            hits_total: c.hits_total.load(std::sync::atomic::Ordering::Relaxed),
        })
    } else {
        Ok(OastStatusPayload {
            running: false,
            listen_addr: None,
            sample_url: None,
            hits_total: 0,
        })
    }
}

#[tauri::command]
async fn start_oast_catcher_cmd(
    state: tauri::State<'_, Arc<DesktopState>>,
    bind_addr: Option<String>,
) -> Result<OastStatusPayload, String> {
    let mut guard = state.active_oast.lock().await;
    if let Some(c) = guard.as_ref() {
        return Ok(OastStatusPayload {
            running: true,
            listen_addr: Some(c.listen_addr.to_string()),
            sample_url: Some(c.callback_url(&format!("probe-{}", now_ms() % 10000))),
            hits_total: c.hits_total.load(std::sync::atomic::Ordering::Relaxed),
        });
    }
    let addr = bind_addr.unwrap_or_else(|| "127.0.0.1:8799".to_string());
    let catcher =
        start_loopback_oast_catcher(&addr, state.store.clone(), state.bus.clone()).await?;
    let payload = OastStatusPayload {
        running: true,
        listen_addr: Some(catcher.listen_addr.to_string()),
        sample_url: Some(catcher.callback_url(&format!("probe-{}", now_ms() % 10000))),
        hits_total: 0,
    };
    *guard = Some(catcher);
    Ok(payload)
}

#[tauri::command]
async fn stop_oast_catcher_cmd(state: tauri::State<'_, Arc<DesktopState>>) -> Result<bool, String> {
    let mut guard = state.active_oast.lock().await;
    if let Some(mut c) = guard.take() {
        c.shutdown();
        return Ok(true);
    }
    Ok(false)
}

#[tauri::command]
fn list_oast_callbacks_cmd(
    state: tauri::State<'_, Arc<DesktopState>>,
    limit: usize,
) -> Result<Vec<OastCallbackRecord>, String> {
    state
        .store
        .list_oast_callbacks(clamp_ipc_limit(limit, MAX_IPC_LIST_LIMIT))
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn generate_request_snippet_cmd(
    method: String,
    url: String,
    headers: BTreeMap<String, String>,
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
    resp_headers: BTreeMap<String, String>,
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
    Ok(rec)
}

#[tauri::command]
fn delete_session_cookie_cmd(
    state: tauri::State<'_, Arc<DesktopState>>,
    id: String,
) -> Result<bool, String> {
    state
        .store
        .delete_session_cookie(&id)
        .map_err(|e| e.to_string())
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
fn list_proxy_pool_cmd(
    state: tauri::State<'_, Arc<DesktopState>>,
) -> Result<Vec<ProxyPoolRecord>, String> {
    state.store.list_proxy_pool().map_err(|e| e.to_string())
}

#[tauri::command]
fn upsert_proxy_pool_cmd(
    state: tauri::State<'_, Arc<DesktopState>>,
    id: String,
    label: String,
    address: String,
    active: bool,
) -> Result<ProxyPoolRecord, String> {
    let (scheme, masked) = validate_upstream_proxy_url(&address)?;
    let rec = ProxyPoolRecord {
        id,
        label,
        scheme,
        address: masked,
        enabled: true,
        active,
        last_check_ok: false,
        egress_ip: String::new(),
        updated_at_ms: now_ms(),
    };
    state
        .store
        .upsert_proxy_pool_entry(&rec)
        .map_err(|e| e.to_string())?;
    Ok(rec)
}

#[tauri::command]
fn delete_proxy_pool_cmd(
    state: tauri::State<'_, Arc<DesktopState>>,
    id: String,
) -> Result<bool, String> {
    state
        .store
        .delete_proxy_pool_entry(&id)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn get_assessment_identity_cmd(
    state: tauri::State<'_, Arc<DesktopState>>,
) -> Result<AssessmentIdentity, String> {
    match state
        .store
        .get_kv("assessment_identity_json")
        .map_err(|e| e.to_string())?
    {
        Some(raw) => serde_json::from_str(&raw).map_err(|e| e.to_string()),
        None => Ok(AssessmentIdentity::default()),
    }
}

#[tauri::command]
fn save_assessment_identity_cmd(
    state: tauri::State<'_, Arc<DesktopState>>,
    identity: AssessmentIdentity,
) -> Result<AssessmentIdentity, String> {
    let raw = serde_json::to_string(&identity).map_err(|e| e.to_string())?;
    state
        .store
        .set_kv("assessment_identity_json", &raw, now_ms())
        .map_err(|e| e.to_string())?;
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

fn default_workspace_dir() -> PathBuf {
    if let Some(home) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")) {
        let p = PathBuf::from(home).join(".penta").join("workspace");
        if std::fs::create_dir_all(&p).is_ok() {
            return p;
        }
    }
    let fallback = std::env::temp_dir().join("penta-desktop-workspace");
    let _ = std::fs::create_dir_all(&fallback);
    fallback
}

/// Launch the Tauri v2 desktop application with live EventBus forwarding.
pub fn run() {
    let workspace_dir = default_workspace_dir();
    let Ok(blobs) = BlobStore::open(workspace_dir.join("blobs")) else {
        eprintln!("failed to initialize Penta blob store");
        return;
    };
    let Ok(store) = WorkspaceStore::open(workspace_dir.join("workspace.db")) else {
        eprintln!("failed to initialize Penta workspace store");
        return;
    };

    let bus = EventBus::new();
    let llm_breakers = BreakerRegistry::new();
    llm_breakers.load_from_store(&store);
    let init_noise = store
        .get_kv("noise_profile")
        .ok()
        .flatten()
        .map(|s| NoiseProfile::from_str_lossy(&s))
        .unwrap_or(NoiseProfile::Balanced);
    let init_scope = load_startup_scope_policy(&workspace_dir);
    let state = Arc::new(DesktopState {
        workspace_dir,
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
        llm_breakers,
        pacer: Mutex::new(EgressPacer::from_profile(init_noise)),
        pty_sessions: Mutex::new(BTreeMap::new()),
    });

    let _ = tauri::Builder::default()
        .manage(state)
        .setup(move |app| {
            let handle = app.handle().clone();
            let mut rx = bus.subscribe();
            tauri::async_runtime::spawn(async move {
                while let Ok(ev) = rx.recv().await {
                    let _ = handle.emit("penta://event", &ev);
                }
            });
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            list_starter_labs,
            get_workspace_info,
            update_scope_config,
            load_notes,
            save_notes,
            list_vault_roles,
            store_vault_role_secret,
            list_registry_plugins,
            run_tier0_probe,
            start_lab_session,
            start_proxy_session,
            stop_proxy_session,
            set_intercept_enabled,
            list_pending_intercepts,
            resolve_intercept,
            upsert_rewrite_rule,
            list_rewrite_rules,
            delete_rewrite_rule,
            run_lab_assessment,
            run_autonomous_agent,
            replay_http_request,
            diff_auth_roles_request,
            pty_ensure,
            pty_spawn,
            pty_close,
            list_pty_sessions,
            pty_write,
            pty_paste_for_review,
            pty_resize,
            evaluate_terminal_command,
            load_dual_graphs,
            list_traffic,
            search_traffic_fts,
            list_ws_frames,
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
            list_llm_pool_profiles,
            save_llm_pool_profiles,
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
            bind_finding_evidence_cmd,
            list_finding_evidence_cmd,
            upsert_finding_triage_cmd,
            list_finding_triages_cmd,
            export_findings_multi_cmd,
            list_passive_alerts_cmd,
            promote_passive_alert_cmd,
            search_assets_dsl_cmd,
            get_site_map_cmd,
            import_api_schema_cmd,
            ingest_scan_output_cmd,
            list_workspace_files_cmd,
            read_workspace_file_cmd,
            write_workspace_file_cmd,
            delete_workspace_file_cmd,
            run_decoder_pipeline_cmd,
            inspect_jwt_cmd,
            list_intruder_presets_cmd,
            run_intruder_cmd,
            compute_text_diff_cmd,
            call_remote_mcp_tool_cmd,
            get_workspace_analytics_cmd,
            list_llm_telemetry_cmd,
            list_task_goals_cmd,
            upsert_task_goal_cmd,
            list_rsi_lessons_cmd,
            upsert_rsi_lesson_cmd,
            list_recent_events_cmd,
            search_traffic_httpql_cmd,
            list_traffic_annotations_cmd,
            upsert_traffic_annotation_cmd,
            analyze_token_entropy_cmd,
            get_oast_status_cmd,
            start_oast_catcher_cmd,
            stop_oast_catcher_cmd,
            list_oast_callbacks_cmd,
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
            export_workspace_archive_cmd,
            list_proxy_pool_cmd,
            upsert_proxy_pool_cmd,
            delete_proxy_pool_cmd,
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
        AlertChannelConfig, BlobStore, FindingRecord, MAX_IPC_LIST_LIMIT, MAX_PTY_SESSIONS,
        MAX_PTY_WRITE_BYTES, MAX_WORKSPACE_FILE_BYTES, PluginRegistry, RemoteMcpServerConfig,
        ScopePolicy, TrafficRecord, UpsertCustomToolInput, UpsertHypothesisInput, WorkspaceStore,
        build_fallback_registry, clamp_ipc_limit, classify_retest_status,
        delete_workspace_user_file, filter_alert_channels_for_scope, honeytoken_record_to_row,
        honeytoken_row_to_record, list_domain_suites_cmd, load_finding_original_request,
        load_startup_scope_policy, prepare_remote_mcp_server_for_scope,
        rebuild_scope_preserving_safety, redact_export_payload, resolve_registry_path,
        scope_for_lab_session, validate_lab_assessment_target, validate_loopback_listen_addr,
        validate_outbound_endpoint_against_scope, validate_pty_session_capacity,
        validate_pty_write_size, validate_workspace_file_size, validate_workspace_user_rel_path,
    };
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
        assert_eq!(parsed.plugins.len(), 11);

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
            headers.get("Authorization").map(String::as_str),
            Some("Bearer demo-token-alice")
        );
        assert_eq!(
            headers.get("Content-Type").map(String::as_str),
            Some("application/json")
        );
        assert!(!headers.contains_key("Host"));
        assert!(!headers.contains_key("Content-Length"));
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
            },
            AlertChannelConfig {
                id: "denied".to_string(),
                name: "Internal".to_string(),
                kind: penta_core::AlertChannelKind::Webhook,
                endpoint_url: "https://ops.internal.corp/hook".to_string(),
                min_severity: "low".to_string(),
                enabled: true,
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

        // start_lab_session preserves deny_hosts and passive_only_lock fail-closed
        let lab_scope = scope_for_lab_session(&locked, "127.0.0.1:41234".to_string());
        assert_eq!(lab_scope.allow_hosts(), &["127.0.0.1:41234"]);
        assert_eq!(lab_scope.deny_hosts(), &["safety-plc.ot.local"]);
        assert!(lab_scope.allow_loopback_lab());
        assert!(lab_scope.passive_only_lock());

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
}

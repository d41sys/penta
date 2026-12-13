//! Tools & Guides pane: Plugins & Guides registry viewer, Custom Tools builder/runner,
//! Remote MCP server management & tool invocation, and 1-click local Practice Labs.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use penta_agent::AuthRole;
use penta_core::{Actor, CustomToolRecord, EventKind, HeaderList, WorkspaceStore};
use penta_lab::{STARTER_LABS, start_practice_lab};
use penta_plugins::{
    CustomToolDryRunResult, CustomToolTemplate, DomainSuiteMeta, MAX_CUSTOM_TOOL_OUTPUT_BYTES,
    PluginManifest, PluginRegistry, RemoteMcpProbeResult, RemoteMcpServerConfig,
    call_remote_mcp_tool, dry_run_custom_tool, probe_remote_mcp_tools,
    validate_params_against_schema,
};
use penta_policy::{
    ActionRisk, PolicyDecision, SandboxProfile, ScopePolicy, parse_shell_commands,
    run_sandboxed_command,
};
use penta_proxy::{ReplayOptions, ReplayRequest, replay_with_options};
use serde_json::{Value, json};
use weft::kit::{Banner, Checkbox, CodeEditor, MenuOption, Tone};
use weft::md::Markdown;
use weft::{Act, Align, Builtin, Cx, El, Role, col, el, row, wrap_row};

use crate::App;
use crate::backend::approval_gate;
use crate::host::{Host, VaultRoleSummary, now_ms};
use crate::panes::{Pane, notes, terminal};
use crate::ui::{self, Item, Kind, Size, Tokens, space, text as role};

const REMOTE_MCP_KV: &str = "remote_mcp_servers_json";
const CUSTOM_TOOL_TIMEOUT_SECS: u64 = 15;
const MAX_DISPLAY_OUTPUT_CHARS: usize = 8 * 1024;

const HTTP_METHODS: [&str; 7] = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"];
const CUSTOM_KINDS: [&str; 2] = ["http", "command"];

const OFFLINE_REVERSING_IDS: &[&str] = &[
    "kraftwerk",
    "floss",
    "capa",
    "yara-x",
    "yara",
    "jadx",
    "ghidra",
    "radare2",
    "rizin",
    "binwalk",
    "apktool",
    "checksec",
];

const OFFLINE_STATIC_CAPABILITIES: &[&str] = &[
    "network:none",
    "offline-static",
    "binary-reversing",
    "reverse-engineering",
    "malware-triage",
    "yara-scan",
    "apk-decompile",
    "decompile",
    "elf-analysis",
    "pe-analysis",
];

const BLOCKED_CUSTOM_SHELLS: &[&str] = &[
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

// ---- Sub-tabs & open popovers ------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ToolsTab {
    #[default]
    Plugins,
    CustomTools,
    RemoteMcp,
    PracticeLabs,
}

impl ToolsTab {
    const LABELS: [&'static str; 4] = [
        "Plugins & Guides",
        "Custom Tools",
        "Remote MCP",
        "Practice Labs",
    ];

    fn index(self) -> usize {
        match self {
            Self::Plugins => 0,
            Self::CustomTools => 1,
            Self::RemoteMcp => 2,
            Self::PracticeLabs => 3,
        }
    }

    fn from_index(idx: usize) -> Self {
        match idx {
            1 => Self::CustomTools,
            2 => Self::RemoteMcp,
            3 => Self::PracticeLabs,
            _ => Self::Plugins,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum PluginFilter {
    #[default]
    All,
    OnPath,
    Tier1,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OpenMenu {
    SubTab,
    Suite,
    CustomKind,
    HttpMethod,
    McpTool,
}

// ---- Registry & plugin helpers -----------------------------------------------------------

#[derive(Debug, Clone)]
pub struct LoadedPlugin {
    pub id: String,
    pub name: String,
    pub version: String,
    pub summary: String,
    pub suite: String,
    pub tier: u8,
    pub risk: ActionRisk,
    pub capabilities: Vec<String>,
    pub ephemeral_supported: bool,
    pub installed_on_path: bool,
    pub guide_markdown: String,
    pub example_commands: Vec<String>,
}

impl LoadedPlugin {
    fn is_offline_static(&self) -> bool {
        let id_l = self.id.trim().to_ascii_lowercase();
        let name_l = self.name.trim().to_ascii_lowercase();
        if OFFLINE_REVERSING_IDS.contains(&id_l.as_str())
            || OFFLINE_REVERSING_IDS.contains(&name_l.as_str())
        {
            return true;
        }
        if self
            .capabilities
            .iter()
            .any(|c| OFFLINE_STATIC_CAPABILITIES.contains(&c.trim().to_ascii_lowercase().as_str()))
        {
            return true;
        }
        self.summary.to_ascii_lowercase().contains("network: none")
    }

    fn default_command(&self) -> String {
        self.example_commands
            .first()
            .cloned()
            .unwrap_or_else(|| format!("{} --help", self.id))
    }

    fn risk_label(&self) -> &'static str {
        match self.risk {
            ActionRisk::Passive => "passive",
            ActionRisk::Active => "active",
            ActionRisk::Intrusive => "intrusive",
        }
    }

    fn risk_tone(&self) -> Tone {
        match self.risk {
            ActionRisk::Passive => Tone::Neutral,
            ActionRisk::Active => Tone::Warning,
            ActionRisk::Intrusive => Tone::Danger,
        }
    }
}

/// Check whether `bin` exists as a file on `$PATH` (or the login shell's `PATH`).
pub fn is_binary_on_path(bin: &str) -> bool {
    let trimmed = bin.trim();
    if trimmed.is_empty() || trimmed.contains('/') || trimmed.contains('\\') {
        return false;
    }
    let check_path = |path_var: &std::ffi::OsStr| -> bool {
        for dir in std::env::split_paths(path_var) {
            if dir.join(trimmed).is_file() {
                return true;
            }
            #[cfg(windows)]
            {
                if dir.join(format!("{trimmed}.exe")).is_file() {
                    return true;
                }
            }
        }
        false
    };
    if let Some(env_path) = std::env::var_os("PATH")
        && check_path(&env_path)
    {
        return true;
    }
    if let Some(login) = penta_pty::login_path()
        && check_path(login)
    {
        return true;
    }
    false
}

/// Locate `registry/registry.json` from the current directory, executable directory, or workspace.
pub fn resolve_registry_path() -> Option<PathBuf> {
    let mut candidates = Vec::new();
    if let Ok(cwd) = std::env::current_dir() {
        candidates.push(cwd.join("registry/registry.json"));
        candidates.push(cwd.join("../registry/registry.json"));
        candidates.push(cwd.join("../../registry/registry.json"));
    }
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    candidates.push(manifest_dir.join("../../registry/registry.json"));
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        candidates.push(dir.join("registry/registry.json"));
        candidates.push(dir.join("resources/registry/registry.json"));
        candidates.push(dir.join("../Resources/registry/registry.json"));
    }
    candidates.into_iter().find(|p| p.is_file())
}

/// Build a fallback `PluginRegistry` populated from built-in workflows when `registry.json` is absent.
pub fn build_fallback_registry() -> PluginRegistry {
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

/// Extract runnable single-line shell commands from fenced code blocks in a plugin `GUIDE.md`.
pub fn extract_guide_commands(markdown: &str) -> Vec<String> {
    let mut commands = Vec::new();
    let mut in_fence = false;
    let mut fence_is_shell = false;
    for raw_line in markdown.lines() {
        let trimmed = raw_line.trim();
        if let Some(rest) = trimmed.strip_prefix("```") {
            if !in_fence {
                let lang = rest.trim().to_ascii_lowercase();
                fence_is_shell =
                    lang.is_empty() || matches!(lang.as_str(), "sh" | "bash" | "zsh" | "shell");
                in_fence = true;
            } else {
                in_fence = false;
                fence_is_shell = false;
            }
            continue;
        }
        if in_fence && fence_is_shell {
            let line = trimmed.strip_prefix("$ ").unwrap_or(trimmed).trim();
            if !line.is_empty()
                && !line.starts_with('#')
                && !line.ends_with('\\')
                && !commands.iter().any(|existing| existing == line)
            {
                commands.push(line.to_string());
                if commands.len() >= 8 {
                    break;
                }
            }
        }
    }
    commands
}

/// Load the plugin registry from `registry_path` (or fallback) along with each plugin's `GUIDE.md`.
pub fn load_registry_plugins(
    registry_path: Option<&Path>,
) -> (Vec<DomainSuiteMeta>, Vec<LoadedPlugin>) {
    let (reg, root) = match registry_path.and_then(|p| {
        PluginRegistry::load(p)
            .ok()
            .map(|r| (r, p.parent().and_then(Path::parent).map(Path::to_path_buf)))
    }) {
        Some((r, root)) => (r, root.unwrap_or_else(|| PathBuf::from("."))),
        None => (build_fallback_registry(), PathBuf::from(".")),
    };

    let mut plugins = Vec::with_capacity(reg.plugins.len());
    for entry in reg.plugins {
        let manifest_path = root.join(&entry.manifest_path);
        let guide_markdown = manifest_path
            .parent()
            .and_then(|dir| {
                PluginManifest::load_from_dir(dir)
                    .ok()
                    .map(|(_, g)| g)
                    .or_else(|| std::fs::read_to_string(dir.join("GUIDE.md")).ok())
            })
            .unwrap_or_else(|| format!("# {}\n\n{}", entry.name, entry.summary));
        let example_commands = extract_guide_commands(&guide_markdown);
        let installed_on_path = is_binary_on_path(&entry.id);
        plugins.push(LoadedPlugin {
            id: entry.id,
            name: entry.name,
            version: entry.version,
            summary: entry.summary,
            suite: entry.suite,
            tier: entry.tier,
            risk: entry.risk,
            capabilities: entry.capabilities,
            ephemeral_supported: entry.ephemeral_supported,
            installed_on_path,
            guide_markdown,
            example_commands,
        });
    }
    (reg.suites, plugins)
}

// ---- Custom tools validation & execution helpers -----------------------------------------

#[derive(Debug, Clone)]
pub struct CustomToolRunOutput {
    pub tool_name: String,
    pub exit_code: i32,
    pub status_code: Option<u16>,
    pub stdout: String,
    pub stderr: String,
    pub duration_ms: u64,
    pub truncated: bool,
}

#[derive(Debug, Clone)]
struct PendingCustomApproval {
    tool_name: String,
    reason: String,
}

/// Strictly parse a JSON parameters string into a JSON object (`{}` when blank).
pub fn parse_json_params_object(raw: &str) -> Result<(Value, BTreeMap<String, Value>), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok((json!({}), BTreeMap::new()));
    }
    let parsed: Value =
        serde_json::from_str(trimmed).map_err(|e| format!("Invalid JSON parameters: {e}"))?;
    let Some(map) = parsed.as_object() else {
        return Err(
            "Parameters must be a JSON object (for example, {\"id\":\"101\"}).".to_string(),
        );
    };
    let mut btree = BTreeMap::new();
    for (k, v) in map {
        btree.insert(k.clone(), v.clone());
    }
    Ok((parsed, btree))
}

fn cap_output_utf8(raw: &str, max_bytes: usize) -> (String, bool) {
    if raw.len() <= max_bytes {
        return (raw.to_string(), false);
    }
    let mut end = max_bytes;
    while end > 0 && !raw.is_char_boundary(end) {
        end -= 1;
    }
    (raw[..end].to_string(), true)
}

fn validate_command_param_value(key: &str, value: &str) -> Result<(), String> {
    if value.chars().any(|c| {
        c.is_control()
            || matches!(
                c,
                ';' | '|' | '&' | '`' | '$' | '(' | ')' | '<' | '>' | '\n' | '\r'
            )
    }) {
        return Err(format!(
            "Parameter '{key}' contains disallowed shell metacharacters or control bytes."
        ));
    }
    Ok(())
}

/// Render a command template into `(program, args, policy_subject)` with strict shell-injection guards.
pub fn render_validated_custom_command(
    template_target: &str,
    params: &BTreeMap<String, Value>,
) -> Result<(String, Vec<String>, String), String> {
    let cmds = parse_shell_commands(template_target)
        .map_err(|e| format!("Invalid command template: {e}"))?;
    if cmds.len() != 1 {
        return Err(
            "Custom command tool must contain a single command (chaining/pipelines are disallowed)."
                .to_string(),
        );
    }
    let cmd = &cmds[0];
    let prog_lower = Path::new(&cmd.program)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(&cmd.program)
        .to_ascii_lowercase();
    if BLOCKED_CUSTOM_SHELLS.contains(&prog_lower.as_str()) {
        return Err(format!(
            "Shell interpreter '{}' is not allowed as a custom command tool entrypoint.",
            cmd.program
        ));
    }
    if cmd.program.contains("{{") || cmd.program.contains("}}") {
        return Err("Command program name cannot contain template placeholders.".to_string());
    }

    let mut rendered_args = Vec::with_capacity(cmd.args.len());
    for raw_arg in &cmd.args {
        let mut out = raw_arg.clone();
        for (k, v) in params {
            let token = format!("{{{{{k}}}}}");
            if out.contains(&token) {
                let s = match v {
                    Value::String(text) => text.clone(),
                    other => other.to_string(),
                };
                validate_command_param_value(k, &s)?;
                out = out.replace(&token, &s);
            }
        }
        if out.contains("{{") || out.contains("}}") {
            return Err(format!(
                "Unresolved placeholder in command argument '{out}'."
            ));
        }
        rendered_args.push(out);
    }

    let mut subject_parts = Vec::with_capacity(1 + rendered_args.len());
    subject_parts.push(cmd.program.clone());
    subject_parts.extend(rendered_args.iter().cloned());
    Ok((cmd.program.clone(), rendered_args, subject_parts.join(" ")))
}

fn stricter_decision(a: PolicyDecision, b: PolicyDecision) -> PolicyDecision {
    match (&a, &b) {
        (PolicyDecision::Deny { .. }, _) => a,
        (_, PolicyDecision::Deny { .. }) => b,
        (PolicyDecision::RequireApproval { .. }, _) => a,
        (_, PolicyDecision::RequireApproval { .. }) => b,
        _ => PolicyDecision::Allow,
    }
}

fn bound_display_text(text: &str) -> String {
    if text.len() <= MAX_DISPLAY_OUTPUT_CHARS {
        return text.to_string();
    }
    let (head, _) = cap_output_utf8(text, MAX_DISPLAY_OUTPUT_CHARS);
    format!("{head}\n… (truncated {} bytes)", text.len() - head.len())
}

// ---- Remote MCP persistence & scope validation -------------------------------------------

/// Validate a Remote MCP endpoint URL (`http://` or `https://`, non-empty host, no control chars).
pub fn validate_mcp_server_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Enter a Remote MCP endpoint URL.".to_string());
    }
    if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(
            "Remote MCP URL must not contain whitespace or control characters.".to_string(),
        );
    }
    let rest = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .ok_or_else(|| "Remote MCP URL must start with http:// or https://.".to_string())?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err("Remote MCP URL must include a host without embedded credentials.".to_string());
    }
    Ok(trimmed.to_string())
}

pub fn load_remote_mcp_servers(
    store: &WorkspaceStore,
) -> Result<Vec<RemoteMcpServerConfig>, String> {
    match store.get_kv(REMOTE_MCP_KV).map_err(|e| e.to_string())? {
        Some(raw) => serde_json::from_str(&raw).map_err(|e| e.to_string()),
        None => Ok(Vec::new()),
    }
}

pub fn save_remote_mcp_servers(
    store: &WorkspaceStore,
    servers: &[RemoteMcpServerConfig],
) -> Result<(), String> {
    let raw = serde_json::to_string(servers).map_err(|e| e.to_string())?;
    store
        .set_kv(REMOTE_MCP_KV, &raw, now_ms())
        .map_err(|e| e.to_string())
}

/// Validate a Remote MCP server endpoint against workspace `ScopePolicy` and clamp `allow_local`.
pub fn prepare_remote_mcp_server_for_scope(
    mut server: RemoteMcpServerConfig,
    scope: &ScopePolicy,
    active_call: bool,
) -> Result<RemoteMcpServerConfig, String> {
    validate_mcp_server_url(&server.endpoint_url)?;
    if active_call && scope.passive_only_lock() {
        return Err("passive_only_lock is active: remote MCP tool invocation denied.".to_string());
    }
    let risk = if active_call {
        ActionRisk::Active
    } else {
        ActionRisk::Passive
    };
    match scope.evaluate_url(&server.endpoint_url, risk) {
        PolicyDecision::Allow => {}
        PolicyDecision::RequireApproval { reason } | PolicyDecision::Deny { reason } => {
            return Err(format!("Remote MCP endpoint blocked by scope: {reason}"));
        }
    }
    server.allow_local &= scope.allow_loopback_lab();
    Ok(server)
}

// ---- Practice Lab helpers ----------------------------------------------------------------

fn scope_for_lab_start(
    current: &ScopePolicy,
    new_lab_host: String,
    previous_lab_host: Option<&str>,
) -> (Vec<String>, Vec<String>, bool) {
    let mut allow: Vec<String> = current
        .allow_hosts()
        .iter()
        .filter(|h| previous_lab_host.is_none_or(|prev| !h.eq_ignore_ascii_case(prev)))
        .cloned()
        .collect();
    if !allow.iter().any(|h| h.eq_ignore_ascii_case(&new_lab_host)) {
        allow.push(new_lab_host);
    }
    (allow, current.deny_hosts().to_vec(), true)
}

// ---- Pane state --------------------------------------------------------------------------

pub struct State {
    tab: ToolsTab,
    open_menu: Option<OpenMenu>,
    loaded: bool,

    // Plugins & Guides
    suites: Vec<DomainSuiteMeta>,
    plugins: Vec<LoadedPlugin>,
    plugin_query: String,
    plugin_filter: PluginFilter,
    suite_filter_idx: usize, // 0 = All suites
    selected_plugin_id: Option<String>,
    guide_md: Markdown<App>,
    guide_md_id: Option<String>,
    cmd_preview: String,
    cmd_gate_preview: Option<PolicyDecision>,

    // Custom Tools
    custom_tools: Vec<CustomToolRecord>,
    ct_selected_id: Option<String>,
    ct_name: String,
    ct_description: String,
    ct_kind_idx: usize,
    ct_method_idx: usize,
    ct_target: String,
    ct_body: String,
    ct_schema: String,
    ct_enabled: bool,
    ct_params: String,
    ct_dry_run: Option<CustomToolDryRunResult>,
    ct_exec_busy: bool,
    ct_exec_result: Option<CustomToolRunOutput>,
    ct_pending_approval: Option<PendingCustomApproval>,

    // Remote MCP
    mcp_servers: Vec<RemoteMcpServerConfig>,
    /// Why the saved server list could not be read. While set, the list is not written back,
    /// so an add or remove cannot replace servers that are stored but unreadable.
    mcp_load_error: Option<String>,
    /// The operator pressed Discard once on the unreadable list; the next press erases it.
    mcp_discard_armed: bool,
    mcp_selected_id: Option<String>,
    mcp_name: String,
    mcp_url: String,
    mcp_auth_header: String,
    mcp_allow_local: bool,
    mcp_probes: HashMap<String, RemoteMcpProbeResult>,
    mcp_probe_busy: bool,
    mcp_call_tool_name: String,
    mcp_call_args: String,
    mcp_call_busy: bool,
    mcp_call_output: Option<String>,

    // Practice Labs
    lab_running_url: Option<String>,
    lab_scope_host: Option<String>,
    lab_busy: bool,
    lab_vault_seeded: bool,
}

impl Default for State {
    fn default() -> Self {
        Self {
            tab: ToolsTab::Plugins,
            open_menu: None,
            loaded: false,
            suites: Vec::new(),
            plugins: Vec::new(),
            plugin_query: String::new(),
            plugin_filter: PluginFilter::All,
            suite_filter_idx: 0,
            selected_plugin_id: None,
            guide_md: notes::new_markdown_doc("tools-guide-md", ""),
            guide_md_id: None,
            cmd_preview: String::new(),
            cmd_gate_preview: None,

            custom_tools: Vec::new(),
            ct_selected_id: None,
            ct_name: "Check Invoice API".to_string(),
            ct_description: "Read-only invoice lookup".to_string(),
            ct_kind_idx: 0,
            ct_method_idx: 0,
            ct_target: "http://127.0.0.1:3000/api/invoices/{{id}}".to_string(),
            ct_body: String::new(),
            ct_schema: String::new(),
            ct_enabled: true,
            ct_params: "{\"id\":\"101\"}".to_string(),
            ct_dry_run: None,
            ct_exec_busy: false,
            ct_exec_result: None,
            ct_pending_approval: None,

            mcp_servers: Vec::new(),
            mcp_load_error: None,
            mcp_discard_armed: false,
            mcp_selected_id: None,
            mcp_name: String::new(),
            mcp_url: String::new(),
            mcp_auth_header: String::new(),
            mcp_allow_local: false,
            mcp_probes: HashMap::new(),
            mcp_probe_busy: false,
            mcp_call_tool_name: String::new(),
            mcp_call_args: "{}".to_string(),
            mcp_call_busy: false,
            mcp_call_output: None,

            lab_running_url: None,
            lab_scope_host: None,
            lab_busy: false,
            lab_vault_seeded: false,
        }
    }
}

impl State {
    fn select_plugin(&mut self, plugin: &LoadedPlugin, store: Option<&WorkspaceStore>) {
        self.selected_plugin_id = Some(plugin.id.clone());
        if self.guide_md_id.as_deref() != Some(plugin.id.as_str()) {
            self.guide_md.set(&plugin.guide_markdown);
            self.guide_md_id = Some(plugin.id.clone());
        }
        self.cmd_preview = plugin.default_command();
        self.cmd_gate_preview = store.map(|s| approval_gate::decide_command(s, &self.cmd_preview));
    }

    fn custom_kind(&self) -> &'static str {
        CUSTOM_KINDS
            .get(self.ct_kind_idx)
            .copied()
            .unwrap_or("http")
    }

    fn http_method(&self) -> &'static str {
        HTTP_METHODS
            .get(self.ct_method_idx)
            .copied()
            .unwrap_or("GET")
    }

    fn load_custom_tool_into_editor(&mut self, rec: &CustomToolRecord) {
        self.ct_selected_id = Some(rec.id.clone());
        self.ct_name = rec.name.clone();
        self.ct_description = rec.description.clone();
        self.ct_kind_idx = if rec.kind.eq_ignore_ascii_case("command") {
            1
        } else {
            0
        };
        self.ct_enabled = rec.enabled;
        self.ct_schema = rec.schema_json.clone();
        self.ct_pending_approval = None;
        self.ct_dry_run = None;
        self.ct_exec_result = None;
        if let Ok(tpl) = serde_json::from_str::<CustomToolTemplate>(&rec.template_json) {
            self.ct_target = tpl.target;
            self.ct_body = tpl.body;
            self.ct_method_idx = HTTP_METHODS
                .iter()
                .position(|m| m.eq_ignore_ascii_case(&tpl.method))
                .unwrap_or(0);
        }
    }

    fn reset_custom_tool_editor(&mut self) {
        self.ct_selected_id = None;
        self.ct_name = "New Custom Tool".to_string();
        self.ct_description.clear();
        self.ct_kind_idx = 0;
        self.ct_method_idx = 0;
        self.ct_target = "http://127.0.0.1:3000/api/{{id}}".to_string();
        self.ct_body.clear();
        self.ct_schema.clear();
        self.ct_enabled = true;
        self.ct_dry_run = None;
        self.ct_exec_result = None;
        self.ct_pending_approval = None;
    }

    fn build_custom_template(&self) -> CustomToolTemplate {
        CustomToolTemplate {
            method: self.http_method().to_string(),
            target: self.ct_target.trim().to_string(),
            body: self.ct_body.clone(),
        }
    }

    fn filtered_plugins(&self) -> Vec<&LoadedPlugin> {
        let q = self.plugin_query.trim().to_ascii_lowercase();
        let wanted_suite = self
            .suite_filter_idx
            .checked_sub(1)
            .and_then(|i| self.suites.get(i))
            .map(|s| s.id.as_str());
        self.plugins
            .iter()
            .filter(|p| match self.plugin_filter {
                PluginFilter::All => true,
                PluginFilter::OnPath => p.installed_on_path,
                PluginFilter::Tier1 => p.tier == 1,
            })
            .filter(|p| wanted_suite.is_none_or(|s| p.suite == s))
            .filter(|p| {
                if q.is_empty() {
                    return true;
                }
                p.id.to_ascii_lowercase().contains(&q)
                    || p.name.to_ascii_lowercase().contains(&q)
                    || p.summary.to_ascii_lowercase().contains(&q)
                    || p.suite.to_ascii_lowercase().contains(&q)
                    || p.capabilities
                        .iter()
                        .any(|c| c.to_ascii_lowercase().contains(&q))
            })
            .collect()
    }
}

// ---- Lifecycle & async actions -----------------------------------------------------------

pub fn opened(app: &mut App, _act: &mut Act) {
    if !app.tools.loaded {
        app.tools.loaded = true;
        refresh_all(app);
    } else {
        refresh_lab_status(app);
    }
}

fn refresh_all(app: &mut App) {
    let Some(host) = app.host.clone() else {
        let (suites, plugins) = load_registry_plugins(resolve_registry_path().as_deref());
        app.tools.suites = suites;
        app.tools.plugins = plugins;
        if let Some(first) = app.tools.plugins.first().cloned() {
            app.tools.select_plugin(&first, None);
        }
        return;
    };

    app.spawn(
        async move {
            let lab_info = host
                .active_lab
                .lock()
                .await
                .as_ref()
                .map(|l| (l.base_url(), l.addr.to_string()));
            let roles_count = host.vault_roles.lock().await.len();
            let store = host.store.clone();
            tokio::task::spawn_blocking(move || {
                let (suites, plugins) = load_registry_plugins(resolve_registry_path().as_deref());
                let custom_tools = store.list_custom_tools().map_err(|e| e.to_string());
                let mcp_servers = load_remote_mcp_servers(&store);
                (
                    suites,
                    plugins,
                    custom_tools,
                    mcp_servers,
                    lab_info,
                    roles_count,
                )
            })
            .await
            .map_err(|e| e.to_string())
        },
        |app, _act, res| match res {
            Ok((suites, plugins, custom_tools, mcp_servers, lab_info, roles_count)) => {
                app.tools.suites = suites;
                app.tools.plugins = plugins;
                match custom_tools {
                    Ok(list) => app.tools.custom_tools = list,
                    Err(err) => {
                        app.toast(Tone::Danger, format!("Failed to load custom tools: {err}"));
                    }
                }
                match mcp_servers {
                    Ok(list) => {
                        app.tools.mcp_servers = list;
                        app.tools.mcp_load_error = None;
                        app.tools.mcp_discard_armed = false;
                    }
                    Err(err) => {
                        app.tools.mcp_servers.clear();
                        app.tools.mcp_load_error = Some(err);
                    }
                }
                if let Some((url, host_addr)) = lab_info {
                    app.tools.lab_running_url = Some(url);
                    app.tools.lab_scope_host = Some(host_addr);
                } else {
                    app.tools.lab_running_url = None;
                    app.tools.lab_scope_host = None;
                }
                app.tools.lab_vault_seeded = roles_count > 0;
                if app.tools.selected_plugin_id.is_none()
                    && let Some(first) = app.tools.plugins.first().cloned()
                {
                    let store = app.host.as_ref().map(|h| &h.store);
                    app.tools.select_plugin(&first, store);
                }
                if app.tools.mcp_selected_id.is_none()
                    && let Some(first_mcp) = app.tools.mcp_servers.first()
                {
                    app.tools.mcp_selected_id = Some(first_mcp.id.clone());
                }
            }
            Err(err) => {
                app.toast(Tone::Danger, format!("Failed to load Tools data: {err}"));
            }
        },
    );
}

fn refresh_lab_status(app: &mut App) {
    let Some(host) = app.host.clone() else {
        return;
    };
    app.spawn(
        async move {
            let lab_info = host
                .active_lab
                .lock()
                .await
                .as_ref()
                .map(|l| (l.base_url(), l.addr.to_string()));
            let roles_count = host.vault_roles.lock().await.len();
            (lab_info, roles_count)
        },
        |app, _, (lab_info, roles_count)| {
            if let Some((url, scope_host)) = lab_info {
                app.tools.lab_running_url = Some(url);
                app.tools.lab_scope_host = Some(scope_host);
            } else {
                app.tools.lab_running_url = None;
                app.tools.lab_scope_host = None;
            }
            app.tools.lab_vault_seeded = roles_count > 0;
        },
    );
}

// ---- Custom tool actions -----------------------------------------------------------------

fn save_custom_tool(app: &mut App) {
    let Some(host) = app.host.clone() else {
        app.toast(Tone::Danger, "Workspace is not open.");
        return;
    };
    let name = app.tools.ct_name.trim().to_string();
    if name.is_empty() {
        app.toast(Tone::Warning, "Enter a custom tool name.");
        return;
    }
    let target = app.tools.ct_target.trim().to_string();
    if target.is_empty() {
        app.toast(Tone::Warning, "Enter a URL or command template.");
        return;
    }
    if !app.tools.ct_schema.trim().is_empty()
        && let Err(err) = serde_json::from_str::<Value>(&app.tools.ct_schema)
    {
        app.toast(Tone::Danger, format!("Invalid JSON Schema: {err}"));
        return;
    }

    let id = app
        .tools
        .ct_selected_id
        .clone()
        .unwrap_or_else(|| format!("ct-{}", now_ms()));
    let template = app.tools.build_custom_template();
    let template_json = match serde_json::to_string(&template) {
        Ok(s) => s,
        Err(err) => {
            app.toast(Tone::Danger, format!("Cannot serialize template: {err}"));
            return;
        }
    };
    let record = CustomToolRecord {
        id: id.clone(),
        name: name.clone(),
        description: app.tools.ct_description.trim().to_string(),
        kind: app.tools.custom_kind().to_string(),
        schema_json: app.tools.ct_schema.trim().to_string(),
        template_json,
        enabled: app.tools.ct_enabled,
        updated_at_ms: now_ms(),
    };

    let store = host.store.clone();
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                store
                    .upsert_custom_tool(&record)
                    .map_err(|e| e.to_string())?;
                let list = store.list_custom_tools().map_err(|e| e.to_string())?;
                Ok::<(CustomToolRecord, Vec<CustomToolRecord>), String>((record, list))
            })
            .await
            .map_err(|e| e.to_string())?
        },
        |app, _, res| match res {
            Ok((saved, list)) => {
                app.tools.custom_tools = list;
                app.tools.ct_selected_id = Some(saved.id);
                app.toast(
                    Tone::Success,
                    format!("Saved custom tool \"{}\".", saved.name),
                );
            }
            Err(err) => {
                app.toast(Tone::Danger, format!("Failed to save custom tool: {err}"));
            }
        },
    );
}

fn delete_custom_tool(app: &mut App, id: String) {
    let Some(host) = app.host.clone() else {
        return;
    };
    let store = host.store.clone();
    let deleted_id = id.clone();
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                store.delete_custom_tool(&id).map_err(|e| e.to_string())?;
                store.list_custom_tools().map_err(|e| e.to_string())
            })
            .await
            .map_err(|e| e.to_string())?
        },
        move |app, _, res| match res {
            Ok(list) => {
                app.tools.custom_tools = list;
                if app.tools.ct_selected_id.as_deref() == Some(deleted_id.as_str()) {
                    app.tools.ct_selected_id = None;
                }
                app.toast(Tone::Neutral, "Deleted custom tool.");
            }
            Err(err) => {
                app.toast(Tone::Danger, format!("Failed to delete custom tool: {err}"));
            }
        },
    );
}

fn run_custom_tool_dry_run(app: &mut App) {
    let Some(host) = app.host.clone() else {
        app.toast(Tone::Danger, "Workspace is not open.");
        return;
    };
    let (params_val, params_map) = match parse_json_params_object(&app.tools.ct_params) {
        Ok(p) => p,
        Err(err) => {
            app.toast(Tone::Danger, err);
            return;
        }
    };
    if let Err(err) = validate_params_against_schema(&app.tools.ct_schema, &params_val) {
        app.toast(Tone::Danger, format!("Schema validation failed: {err}"));
        return;
    }
    let kind = app.tools.custom_kind().to_string();
    let template = app.tools.build_custom_template();
    app.spawn(
        async move {
            let scope = host.scope.lock().await.clone();
            dry_run_custom_tool(&kind, &template, &params_map, &scope)
        },
        |app, _, res| {
            app.tools.ct_dry_run = Some(res);
        },
    );
}

fn execute_custom_tool_action(app: &mut App, approved: bool) {
    let Some(host) = app.host.clone() else {
        app.toast(Tone::Danger, "Workspace is not open.");
        return;
    };
    if app.tools.ct_exec_busy {
        return;
    }
    let (params_val, params_map) = match parse_json_params_object(&app.tools.ct_params) {
        Ok(p) => p,
        Err(err) => {
            app.toast(Tone::Danger, err);
            return;
        }
    };
    if let Err(err) = validate_params_against_schema(&app.tools.ct_schema, &params_val) {
        app.toast(Tone::Danger, format!("Schema validation failed: {err}"));
        return;
    }

    let tool_name = app.tools.ct_name.trim().to_string();
    let kind = app.tools.custom_kind().to_string();
    let template = app.tools.build_custom_template();
    let description = app.tools.ct_description.clone();
    let enabled = app.tools.ct_enabled;

    if !enabled {
        app.toast(Tone::Warning, "Custom tool is disabled.");
        return;
    }

    app.tools.ct_exec_busy = true;
    app.tools.ct_pending_approval = None;

    app.spawn(
        async move {
            execute_custom_tool_on_host(
                host,
                CustomToolExecArgs {
                    tool_name,
                    description,
                    kind,
                    template,
                    params_val,
                    params_map,
                    approved,
                },
            )
            .await
        },
        |app, _, outcome| {
            app.tools.ct_exec_busy = false;
            match outcome {
                CustomExecOutcome::Finished { dry_run, output } => {
                    app.tools.ct_dry_run = Some(dry_run);
                    app.tools.ct_exec_result = Some(output);
                }
                CustomExecOutcome::NeedsApproval {
                    dry_run,
                    tool_name,
                    reason,
                } => {
                    app.tools.ct_dry_run = Some(dry_run);
                    app.tools.ct_pending_approval =
                        Some(PendingCustomApproval { tool_name, reason });
                }
                CustomExecOutcome::Failed(err) => {
                    app.toast(Tone::Danger, err);
                }
            }
        },
    );
}

struct CustomToolExecArgs {
    tool_name: String,
    description: String,
    kind: String,
    template: CustomToolTemplate,
    params_val: Value,
    params_map: BTreeMap<String, Value>,
    approved: bool,
}

enum CustomExecOutcome {
    Finished {
        dry_run: CustomToolDryRunResult,
        output: CustomToolRunOutput,
    },
    NeedsApproval {
        dry_run: CustomToolDryRunResult,
        tool_name: String,
        reason: String,
    },
    Failed(String),
}

async fn execute_custom_tool_on_host(
    host: Arc<Host>,
    args: CustomToolExecArgs,
) -> CustomExecOutcome {
    let CustomToolExecArgs {
        tool_name,
        description,
        kind,
        template,
        params_val,
        params_map,
        approved,
    } = args;
    let scope = host.scope.lock().await.clone();
    if scope.passive_only_lock() {
        let passive_hint = description.to_ascii_lowercase().contains("passive")
            || description.to_ascii_lowercase().contains("read-only");
        if !passive_hint {
            return CustomExecOutcome::Failed(
                "passive_only_lock is active: custom tool must be explicitly marked passive/read-only."
                    .to_string(),
            );
        }
        if kind == "http"
            && !matches!(
                template.method.to_ascii_uppercase().as_str(),
                "GET" | "HEAD" | "OPTIONS"
            )
        {
            return CustomExecOutcome::Failed(format!(
                "passive_only_lock is active: HTTP method '{}' is not read-only.",
                template.method
            ));
        }
    }

    let dry_run = dry_run_custom_tool(&kind, &template, &params_map, &scope);
    let dry_decision = match dry_run.policy_decision.as_str() {
        "allow" => PolicyDecision::Allow,
        "ask" => PolicyDecision::RequireApproval {
            reason: dry_run.policy_reason.clone(),
        },
        _ => {
            return CustomExecOutcome::Failed(format!(
                "Blocked by policy ({}): {}",
                dry_run.policy_decision, dry_run.policy_reason
            ));
        }
    };

    if kind == "http" {
        let gate_args = json!({
            "url": dry_run.rendered_target,
            "method": template.method,
            "arguments": params_val,
        });
        let rule_decision =
            approval_gate::gate_tool_call(&host.store, &tool_name, &gate_args, "operator")
                .unwrap_or(PolicyDecision::Allow);
        let combined = stricter_decision(dry_decision, rule_decision);
        match combined {
            PolicyDecision::Deny { reason } => {
                return CustomExecOutcome::Failed(format!("Blocked by policy: {reason}"));
            }
            PolicyDecision::RequireApproval { reason } if !approved => {
                return CustomExecOutcome::NeedsApproval {
                    dry_run,
                    tool_name,
                    reason,
                };
            }
            _ => {}
        }

        let pacer = host.pacer.lock().await.clone();
        if let Some(host_part) = extract_host_from_url(&dry_run.rendered_target) {
            pacer.acquire(host_part).await;
        }
        let started = Instant::now();
        let req = ReplayRequest {
            method: template.method,
            url: dry_run.rendered_target.clone(),
            headers: HeaderList::new(),
            body: dry_run.rendered_body.clone().into_bytes(),
        };
        let policy = scope.for_operator();
        match replay_with_options(
            &req,
            &policy,
            &host.store,
            ReplayOptions {
                blobs: Some(&host.blobs),
                bus: Some(&host.bus),
                ..ReplayOptions::default()
            },
        )
        .await
        {
            Ok(resp) => {
                let raw_stdout = format!("HTTP {}\n{}", resp.status_code, resp.body_utf8);
                let (stdout, truncated) =
                    cap_output_utf8(&raw_stdout, MAX_CUSTOM_TOOL_OUTPUT_BYTES);
                let duration_ms =
                    u64::try_from(started.elapsed().as_millis()).unwrap_or(resp.duration_ms);
                CustomExecOutcome::Finished {
                    dry_run,
                    output: CustomToolRunOutput {
                        tool_name,
                        exit_code: 0,
                        status_code: Some(resp.status_code),
                        stdout,
                        stderr: String::new(),
                        duration_ms,
                        truncated,
                    },
                }
            }
            Err(err) => CustomExecOutcome::Failed(format!("HTTP execution failed: {err}")),
        }
    } else {
        let (program, args, policy_subject) =
            match render_validated_custom_command(&template.target, &params_map) {
                Ok(v) => v,
                Err(err) => return CustomExecOutcome::Failed(err),
            };
        let gate_decision = approval_gate::gate_command(&host.store, &policy_subject, "operator");
        let combined = stricter_decision(dry_decision, gate_decision);
        match combined {
            PolicyDecision::Deny { reason } => {
                return CustomExecOutcome::Failed(format!("Blocked by policy: {reason}"));
            }
            PolicyDecision::RequireApproval { reason } if !approved => {
                return CustomExecOutcome::NeedsApproval {
                    dry_run,
                    tool_name,
                    reason,
                };
            }
            _ => {}
        }

        let proxy_url = host
            .proxy
            .lock()
            .await
            .as_ref()
            .map(|p| format!("http://{}", p.addr));
        let mut profile = SandboxProfile::for_workspace(host.folder.clone(), proxy_url);
        profile.allow_network = !scope.passive_only_lock();
        profile.timeout_secs = CUSTOM_TOOL_TIMEOUT_SECS;
        profile.max_output_bytes = MAX_CUSTOM_TOOL_OUTPUT_BYTES;

        match run_sandboxed_command(&program, &args, &profile).await {
            Ok(outcome) => {
                let (stdout, out_trunc) =
                    cap_output_utf8(&outcome.stdout, MAX_CUSTOM_TOOL_OUTPUT_BYTES);
                let (stderr, err_trunc) =
                    cap_output_utf8(&outcome.stderr, MAX_CUSTOM_TOOL_OUTPUT_BYTES);
                CustomExecOutcome::Finished {
                    dry_run,
                    output: CustomToolRunOutput {
                        tool_name,
                        exit_code: outcome.exit_code,
                        status_code: None,
                        stdout,
                        stderr,
                        duration_ms: outcome.duration_ms,
                        truncated: outcome.truncated || out_trunc || err_trunc,
                    },
                }
            }
            Err(err) => CustomExecOutcome::Failed(format!("Command execution failed: {err}")),
        }
    }
}

fn extract_host_from_url(url: &str) -> Option<&str> {
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))?;
    let authority = rest.split(['/', '?', '#']).next()?;
    (!authority.is_empty()).then_some(authority)
}

// ---- Remote MCP actions ------------------------------------------------------------------

/// A press of Discard on the unreadable saved list. The first press arms; the second returns
/// `true`: erase the stored list now.
fn press_discard_unreadable_mcp(st: &mut State) -> bool {
    if st.mcp_load_error.is_none() {
        return false;
    }
    let confirmed = st.mcp_discard_armed;
    st.mcp_discard_armed = !confirmed;
    confirmed
}

/// The unreadable stored list was replaced by an empty one: add and remove work again.
fn mcp_list_discarded(st: &mut State) {
    st.mcp_servers.clear();
    st.mcp_probes.clear();
    st.mcp_selected_id = None;
    st.mcp_load_error = None;
    st.mcp_discard_armed = false;
}

fn discard_unreadable_mcp_servers(app: &mut App) {
    let Some(host) = app.host.clone() else {
        return;
    };
    if !press_discard_unreadable_mcp(&mut app.tools) {
        return;
    }
    let store = host.store.clone();
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || save_remote_mcp_servers(&store, &[]))
                .await
                .map_err(|e| e.to_string())?
        },
        |app, _, res| match res {
            Ok(()) => {
                mcp_list_discarded(&mut app.tools);
                app.toast(
                    Tone::Neutral,
                    "Discarded the unreadable Remote MCP server list.",
                );
            }
            Err(err) => {
                app.toast(
                    Tone::Danger,
                    format!("Failed to discard the saved list: {err}"),
                );
            }
        },
    );
}

fn add_mcp_server(app: &mut App) {
    let Some(host) = app.host.clone() else {
        app.toast(Tone::Danger, "Workspace is not open.");
        return;
    };
    if let Some(err) = &app.tools.mcp_load_error {
        let msg =
            format!("Saved Remote MCP servers could not be read, so none were changed: {err}");
        app.toast(Tone::Danger, msg);
        return;
    }
    let endpoint = match validate_mcp_server_url(&app.tools.mcp_url) {
        Ok(u) => u,
        Err(err) => {
            app.toast(Tone::Danger, err);
            return;
        }
    };
    let name = if app.tools.mcp_name.trim().is_empty() {
        endpoint.clone()
    } else {
        app.tools.mcp_name.trim().to_string()
    };
    let auth_header = (!app.tools.mcp_auth_header.trim().is_empty())
        .then(|| app.tools.mcp_auth_header.trim().to_string());
    let server = RemoteMcpServerConfig {
        id: format!("mcp-{}", now_ms()),
        name: name.clone(),
        endpoint_url: endpoint,
        auth_header,
        allow_local: app.tools.mcp_allow_local,
        enabled: true,
    };

    let mut next_list = app.tools.mcp_servers.clone();
    next_list.insert(0, server.clone());
    let store = host.store.clone();
    let list_to_save = next_list.clone();
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || save_remote_mcp_servers(&store, &list_to_save))
                .await
                .map_err(|e| e.to_string())?
        },
        move |app, _, res| match res {
            Ok(()) => {
                app.tools.mcp_servers = next_list;
                app.tools.mcp_selected_id = Some(server.id);
                app.tools.mcp_name.clear();
                app.tools.mcp_url.clear();
                app.tools.mcp_auth_header.clear();
                app.toast(
                    Tone::Success,
                    format!("Saved Remote MCP server \"{name}\"."),
                );
            }
            Err(err) => {
                app.toast(Tone::Danger, format!("Failed to save MCP server: {err}"));
            }
        },
    );
}

fn remove_mcp_server(app: &mut App, id: String) {
    let Some(host) = app.host.clone() else {
        return;
    };
    if app.tools.mcp_load_error.is_some() {
        return;
    }
    let next_list: Vec<RemoteMcpServerConfig> = app
        .tools
        .mcp_servers
        .iter()
        .filter(|s| s.id != id)
        .cloned()
        .collect();
    let store = host.store.clone();
    let list_to_save = next_list.clone();
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || save_remote_mcp_servers(&store, &list_to_save))
                .await
                .map_err(|e| e.to_string())?
        },
        move |app, _, res| match res {
            Ok(()) => {
                app.tools.mcp_servers = next_list;
                app.tools.mcp_probes.remove(&id);
                if app.tools.mcp_selected_id.as_deref() == Some(id.as_str()) {
                    app.tools.mcp_selected_id = app.tools.mcp_servers.first().map(|s| s.id.clone());
                }
                app.toast(Tone::Neutral, "Removed Remote MCP server.");
            }
            Err(err) => {
                app.toast(Tone::Danger, format!("Failed to remove MCP server: {err}"));
            }
        },
    );
}

fn probe_mcp_server(app: &mut App, server: RemoteMcpServerConfig) {
    let Some(host) = app.host.clone() else {
        return;
    };
    if app.tools.mcp_probe_busy {
        return;
    }
    app.tools.mcp_probe_busy = true;
    app.tools.mcp_selected_id = Some(server.id.clone());
    let server_name = server.name.clone();
    let server_id = server.id.clone();

    app.spawn(
        async move {
            let scope = host.scope.lock().await.clone();
            let clamped = prepare_remote_mcp_server_for_scope(server, &scope, false)?;
            probe_remote_mcp_tools(&clamped)
                .await
                .map_err(|e| e.to_string())
        },
        move |app, _, res| {
            app.tools.mcp_probe_busy = false;
            match res {
                Ok(probe) => {
                    let count = probe.tools.len();
                    let proto = probe.protocol.clone();
                    if app.tools.mcp_call_tool_name.trim().is_empty()
                        && let Some(first_tool) = probe.tools.first()
                    {
                        app.tools.mcp_call_tool_name = first_tool.name.clone();
                    }
                    app.tools.mcp_probes.insert(server_id, probe);
                    app.toast(
                        Tone::Success,
                        format!("Probed {server_name} ({proto}, {count} tools)."),
                    );
                }
                Err(err) => {
                    app.toast(Tone::Danger, format!("Remote MCP probe failed: {err}"));
                }
            }
        },
    );
}

fn call_selected_mcp_tool(app: &mut App) {
    let Some(host) = app.host.clone() else {
        return;
    };
    if app.tools.mcp_call_busy {
        return;
    }
    let Some(server) = app
        .tools
        .mcp_servers
        .iter()
        .find(|s| Some(s.id.as_str()) == app.tools.mcp_selected_id.as_deref())
        .or_else(|| app.tools.mcp_servers.first())
        .cloned()
    else {
        app.toast(Tone::Warning, "Select or add a Remote MCP server first.");
        return;
    };
    let tool_name = app.tools.mcp_call_tool_name.trim().to_string();
    if tool_name.is_empty() {
        app.toast(Tone::Warning, "Enter or select an MCP tool name.");
        return;
    }
    let (args_val, _) = match parse_json_params_object(&app.tools.mcp_call_args) {
        Ok(v) => v,
        Err(err) => {
            app.toast(Tone::Danger, err);
            return;
        }
    };

    app.tools.mcp_call_busy = true;
    app.spawn(
        async move {
            let scope = host.scope.lock().await.clone();
            let clamped = prepare_remote_mcp_server_for_scope(server, &scope, true)?;
            call_remote_mcp_tool(&clamped, &tool_name, &args_val)
                .await
                .map_err(|e| e.to_string())
        },
        |app, _, res| {
            app.tools.mcp_call_busy = false;
            match res {
                Ok(call_res) => {
                    let pretty = serde_json::to_string_pretty(&call_res.result)
                        .unwrap_or_else(|_| call_res.result.to_string());
                    app.tools.mcp_call_output = Some(pretty);
                    app.toast(
                        Tone::Success,
                        format!(
                            "MCP tool '{}' returned via {}.",
                            call_res.tool_name, call_res.protocol
                        ),
                    );
                }
                Err(err) => {
                    app.tools.mcp_call_output = Some(format!("MCP call error: {err}"));
                    app.toast(Tone::Danger, format!("MCP call failed: {err}"));
                }
            }
        },
    );
}

// ---- Practice Lab actions ----------------------------------------------------------------

fn start_lab_action(app: &mut App) {
    let Some(host) = app.host.clone() else {
        app.toast(Tone::Danger, "Workspace is not open.");
        return;
    };
    if app.tools.lab_busy {
        return;
    }
    app.tools.lab_busy = true;
    app.spawn(
        async move {
            let lab = start_practice_lab(0).await.map_err(|e| e.to_string())?;
            let base_url = lab.base_url();
            let scope_host = lab.addr.to_string();

            let previous_lab_host = {
                let prev = host.active_lab.lock().await.replace(lab);
                let prev_host = prev.as_ref().map(|p| p.addr.to_string());
                if let Some(p) = prev {
                    p.shutdown();
                }
                prev_host
            };

            let current_scope = host.scope.lock().await.clone();
            let (allow, deny, allow_loopback) = scope_for_lab_start(
                &current_scope,
                scope_host.clone(),
                previous_lab_host.as_deref(),
            );
            host.update_scope(allow, deny, allow_loopback).await?;

            // Seed demo vault roles (user_a, user_b) in AES-256-GCM vault & vault_roles summary.
            {
                let mut vault = host.vault.lock().await;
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
                let mut roles = host.vault_roles.lock().await;
                roles.retain(|r| r.id != "role-user_a" && r.id != "role-user_b");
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

            host.bus.publish_with_payload(
                Actor::System,
                EventKind::AssetDiscovered,
                format!("Practice Lab started at {base_url} (127.0.0.1 loopback only)"),
                json!({ "base_url": base_url, "scope_host": scope_host }),
            );
            Ok::<(String, String), String>((base_url, scope_host))
        },
        |app, _, res| {
            app.tools.lab_busy = false;
            match res {
                Ok((base_url, scope_host)) => {
                    app.tools.lab_running_url = Some(base_url.clone());
                    app.tools.lab_scope_host = Some(scope_host);
                    app.tools.lab_vault_seeded = true;
                    app.toast(
                        Tone::Success,
                        format!("Practice Lab running at {base_url}. Scope & vault roles updated."),
                    );
                }
                Err(err) => {
                    app.toast(Tone::Danger, format!("Failed to start Practice Lab: {err}"));
                }
            }
        },
    );
}

fn stop_lab_action(app: &mut App) {
    let Some(host) = app.host.clone() else {
        return;
    };
    if app.tools.lab_busy {
        return;
    }
    app.tools.lab_busy = true;
    app.spawn(
        async move {
            let prev = host.active_lab.lock().await.take();
            if let Some(lab) = prev {
                let stopped_host = lab.addr.to_string();
                lab.shutdown();
                let current_scope = host.scope.lock().await.clone();
                let allow: Vec<String> = current_scope
                    .allow_hosts()
                    .iter()
                    .filter(|h| !h.eq_ignore_ascii_case(&stopped_host))
                    .cloned()
                    .collect();
                host.update_scope(
                    allow,
                    current_scope.deny_hosts().to_vec(),
                    current_scope.allow_loopback_lab(),
                )
                .await
                .map(|_| ())
                .map_err(|e| format!("{stopped_host} is still in Scope: {e}"))?;
            }
            Ok::<(), String>(())
        },
        |app, _, res| {
            app.tools.lab_busy = false;
            app.tools.lab_running_url = None;
            app.tools.lab_scope_host = None;
            match res {
                Ok(()) => app.toast(Tone::Neutral, "Practice Lab stopped."),
                Err(err) => app.toast(
                    Tone::Danger,
                    format!("Practice Lab stopped, but Scope was not updated: {err}"),
                ),
            }
        },
    );
}

// ---- View --------------------------------------------------------------------------------

pub fn view(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let width = app.pane_width(cx, Pane::Tools).max(320.0);
    let size = Size::of(width);

    let subtab = ui::segmented("tools-subtab", "Tools section", ToolsTab::LABELS)
        .selected(Some(app.tools.tab.index()))
        .on_select(|app, _, idx| {
            app.tools.tab = ToolsTab::from_index(idx);
            app.tools.open_menu = None;
        })
        .fold(
            size,
            app.tools.open_menu == Some(OpenMenu::SubTab),
            |app, open| {
                app.tools.open_menu = open.then_some(OpenMenu::SubTab);
            },
        )
        .build(cx);

    let subtab_w = if size == Size::Compact { 180.0 } else { 440.0 };
    let badge_text = match app.tools.tab {
        ToolsTab::Plugins => {
            let on_path = app
                .tools
                .plugins
                .iter()
                .filter(|p| p.installed_on_path)
                .count();
            format!("{on_path}/{} on PATH", app.tools.plugins.len())
        }
        ToolsTab::CustomTools => format!("{} saved", app.tools.custom_tools.len()),
        ToolsTab::RemoteMcp => format!("{} servers", app.tools.mcp_servers.len()),
        ToolsTab::PracticeLabs => {
            if app.tools.lab_running_url.is_some() {
                "Lab running".to_string()
            } else {
                format!("{} starter labs", STARTER_LABS.len())
            }
        }
    };
    let badge_tone =
        if app.tools.tab == ToolsTab::PracticeLabs && app.tools.lab_running_url.is_some() {
            Tone::Success
        } else {
            Tone::Neutral
        };
    let badge = ui::tag(cx, badge_text.clone(), badge_tone);
    let badge_w = ui::text_w(tk.text.label.size, &badge_text) + 20.0;

    let refresh_btn = ui::icon_button(cx, "tools-refresh", "Refresh", Builtin::Refresh)
        .on_press(|app, _| refresh_all(app))
        .build(cx);

    let top_tb = ui::toolbar("tools-toolbar", width)
        .start(Item::new(subtab, subtab_w))
        .end(Item::new(badge, badge_w).fold(
            1,
            MenuOption::new(badge_text).on_press(|app, _| refresh_all(app)),
        ))
        .end(Item::new(refresh_btn, tk.control_h))
        .build(app, cx);

    let body = match app.tools.tab {
        ToolsTab::Plugins => view_plugins(app, cx, width, size),
        ToolsTab::CustomTools => view_custom_tools(app, cx, size),
        ToolsTab::RemoteMcp => view_remote_mcp(app, cx, size),
        ToolsTab::PracticeLabs => view_practice_labs(app, cx, size),
    };

    col()
        .key("tools-root")
        .w_full()
        .h_full()
        .child(top_tb)
        .child(ui::divider(t))
        .child(body)
}

// ---- Sub-tab 1: Plugins & Guides ---------------------------------------------------------

fn view_plugins(app: &App, cx: &Cx, width: f32, size: Size) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let visible = app.tools.filtered_plugins();
    let selected = shown_plugin(&visible, app.tools.selected_plugin_id.as_deref());

    let detected_count = app
        .tools
        .plugins
        .iter()
        .filter(|p| p.installed_on_path)
        .count();

    let search = ui::field(
        cx,
        "tools-plugin-search",
        "Filter plugins",
        app.tools.plugin_query.as_str(),
    )
    .placeholder("Filter tools, suites, or capabilities…")
    .on_change(|app, _, v| app.tools.plugin_query = v)
    .build(cx)
    .w(if size == Size::Compact { 160.0 } else { 220.0 });

    let mut suite_opts = vec!["All suites".to_string()];
    suite_opts.extend(app.tools.suites.iter().map(|s| s.name.clone()));
    let suite_select = ui::select("tools-plugin-suite", "Suite")
        .options(suite_opts)
        .selected(Some(app.tools.suite_filter_idx))
        .open(app.tools.open_menu == Some(OpenMenu::Suite))
        .on_open(|app, open| {
            app.tools.open_menu = open.then_some(OpenMenu::Suite);
        })
        .on_choose(|app, idx| app.tools.suite_filter_idx = idx)
        .max_w(180.0)
        .build(cx);

    let chip_all = ui::chip_toggle(
        cx,
        "tools-filter-all",
        "All",
        app.tools.plugin_filter == PluginFilter::All,
    )
    .on_change(|app, _, _| app.tools.plugin_filter = PluginFilter::All)
    .build(cx);
    let on_path_label = format!("On PATH ({detected_count})");
    let chip_path = ui::chip_toggle(
        cx,
        "tools-filter-path",
        &on_path_label,
        app.tools.plugin_filter == PluginFilter::OnPath,
    )
    .on_change(|app, _, _| app.tools.plugin_filter = PluginFilter::OnPath)
    .build(cx);
    let chip_tier1 = ui::chip_toggle(
        cx,
        "tools-filter-tier1",
        "Tier 1",
        app.tools.plugin_filter == PluginFilter::Tier1,
    )
    .on_change(|app, _, _| app.tools.plugin_filter = PluginFilter::Tier1)
    .build(cx);

    let filter_bar = ui::toolbar("tools-plugins-filterbar", width)
        .start(Item::new(
            search,
            if size == Size::Compact { 160.0 } else { 220.0 },
        ))
        .start(
            Item::new(suite_select, 160.0).fold(
                2,
                MenuOption::new("Reset suite filter")
                    .on_press(|app: &mut App, _| app.tools.suite_filter_idx = 0),
            ),
        )
        .start(
            Item::new(chip_all, ui::text_w(tk.text.label.size, "All") + 24.0).fold(
                1,
                MenuOption::new("Show all plugins")
                    .checked(app.tools.plugin_filter == PluginFilter::All)
                    .on_press(|app: &mut App, _| app.tools.plugin_filter = PluginFilter::All),
            ),
        )
        .start(
            Item::new(
                chip_path,
                ui::text_w(tk.text.label.size, &on_path_label) + 24.0,
            )
            .fold(
                1,
                MenuOption::new(on_path_label.clone())
                    .checked(app.tools.plugin_filter == PluginFilter::OnPath)
                    .on_press(|app: &mut App, _| app.tools.plugin_filter = PluginFilter::OnPath),
            ),
        )
        .start(
            Item::new(chip_tier1, ui::text_w(tk.text.label.size, "Tier 1") + 24.0).fold(
                1,
                MenuOption::new("Tier 1 binaries only")
                    .checked(app.tools.plugin_filter == PluginFilter::Tier1)
                    .on_press(|app: &mut App, _| app.tools.plugin_filter = PluginFilter::Tier1),
            ),
        )
        .build(app, cx);

    // Left list of plugins
    let mut list_rows = col().key("tools-plugin-list").w_full();
    if visible.is_empty() {
        list_rows = list_rows.child(ui::empty_state(
            cx,
            "tools-plugins-empty",
            "No matching plugins",
            Some("Adjust the search filter or ensure registry/registry.json is present."),
            None,
        ));
    } else {
        for plugin in &visible {
            let is_selected = selected.is_some_and(|s| s.id == plugin.id);
            let plugin_clone = (*plugin).clone();
            let pid = plugin.id.clone();
            let summary = plugin.summary.clone();
            let path_tag = if plugin.installed_on_path {
                ui::tag(cx, "On PATH", Tone::Success)
            } else {
                ui::tag(cx, "Not found", Tone::Neutral)
            };
            let mut item = col()
                .key(format!("tools-plugin-row-{pid}"))
                .role(Role::ListItem)
                .w_full()
                .pad_xy(tk.inset, space::SM)
                .gap(space::XS)
                .selected(is_selected)
                .hover_fill(if is_selected {
                    ui::color::selection(t)
                } else {
                    ui::color::hover(t)
                })
                .on_press(move |app: &mut App| {
                    let store = app.host.as_ref().map(|h| &h.store);
                    app.tools.select_plugin(&plugin_clone, store);
                })
                .child(
                    row()
                        .w_full()
                        .gap(space::SM)
                        .align(Align::Center)
                        .child(
                            role::data(t, plugin.id.clone())
                                .weight(ui::tokens::SEMIBOLD)
                                .color(t.colors.text_strong)
                                .tooltip(plugin.name.clone())
                                .min_w(0.0),
                        )
                        .children(
                            plugin
                                .is_offline_static()
                                .then(|| ui::tag(cx, "Offline Static", Tone::Accent)),
                        )
                        .child(el().grow(1.0))
                        .child(ui::tag(cx, plugin.risk_label(), plugin.risk_tone()))
                        .child(path_tag),
                )
                .child(
                    role::caption(t, summary.clone())
                        .tooltip(summary)
                        .min_w(0.0)
                        .w_full(),
                );
            if is_selected {
                item = item.fill(ui::color::selection(t));
            }
            list_rows = list_rows.child(item).child(ui::divider(t));
        }
    }

    let mut list_pane = col().key("tools-plugins-left").scroll_y().child(list_rows);
    list_pane = if size == Size::Compact {
        list_pane.w_full().h(200.0).shrink(0.0)
    } else {
        list_pane.grow(0.44).w(0.0).min_w(0.0).h_full()
    };

    // Right guide + gated command preview pane
    let right_pane = if let Some(sel) = selected {
        let mut head_tags = Vec::new();
        if sel.is_offline_static() {
            head_tags.push(ui::tag(cx, "Offline Static", Tone::Accent));
        }
        if sel.ephemeral_supported {
            head_tags.push(ui::tag(cx, "Ephemeral", Tone::Neutral));
        }
        head_tags.push(ui::tag(cx, format!("Tier {}", sel.tier), Tone::Neutral));
        head_tags.push(ui::tag(cx, format!("v{}", sel.version), Tone::Neutral));

        let guide_head = ui::section_header(
            cx,
            "tools-guide-head",
            &format!("{} — Usage Guide", sel.name),
            head_tags,
        );

        let gate_tag = match &app.tools.cmd_gate_preview {
            Some(PolicyDecision::Allow) => Some(ui::tag(cx, "Gate: Allow", Tone::Success)),
            Some(PolicyDecision::RequireApproval { .. }) => {
                Some(ui::tag(cx, "Gate: Approval", Tone::Warning))
            }
            Some(PolicyDecision::Deny { .. }) => Some(ui::tag(cx, "Gate: Deny", Tone::Danger)),
            None => None,
        };

        let mut quick_examples = wrap_row()
            .key("tools-guide-examples")
            .w_full()
            .pad_xy(tk.inset, space::XS)
            .gap(space::XS);
        for (idx, ex) in sel.example_commands.iter().take(4).enumerate() {
            let ex_cmd = ex.clone();
            let cut = ex.chars().count() > 42;
            let short = if cut {
                format!("{}…", ex.chars().take(42).collect::<String>())
            } else {
                ex.clone()
            };
            let button = ui::button(cx, &format!("tools-guide-ex-{idx}"), &short, Kind::Ghost)
                .on_press(move |app, _| {
                    app.tools.cmd_preview = ex_cmd.clone();
                    app.tools.cmd_gate_preview = app
                        .host
                        .as_ref()
                        .map(|h| approval_gate::decide_command(&h.store, &ex_cmd));
                })
                .build(cx);
            quick_examples = quick_examples.child(if cut {
                button.tooltip(ex.clone())
            } else {
                button
            });
        }

        let cmd_text = app.tools.cmd_preview.clone();
        let install_cmd = format!(
            "which {} || echo \"Install {} v{} (Tier {})\"",
            sel.id, sel.name, sel.version, sel.tier
        );

        let cmd_bar = col()
            .key("tools-cmd-preview-box")
            .shrink(0.0)
            .w_full()
            .pad_xy(tk.inset, space::SM)
            .gap(space::SM)
            .child(
                row()
                    .w_full()
                    .gap(tk.gap)
                    .align(Align::Center)
                    .child(role::label(
                        t,
                        "Command preview (gated before terminal paste)",
                    ))
                    .child(el().grow(1.0))
                    .children(gate_tag),
            )
            .child(
                row()
                    .w_full()
                    .gap(tk.gap)
                    .align(Align::Center)
                    .child(
                        ui::field(
                            cx,
                            "tools-cmd-preview",
                            "Command preview",
                            cmd_text.as_str(),
                        )
                        .placeholder("Command to check and paste into Terminal…")
                        .on_change(|app, _, v| {
                            app.tools.cmd_gate_preview = app
                                .host
                                .as_ref()
                                .map(|h| approval_gate::decide_command(&h.store, &v));
                            app.tools.cmd_preview = v;
                        })
                        .build(cx)
                        .grow(1.0)
                        .min_w(0.0),
                    )
                    .child(
                        ui::button(cx, "tools-cmd-install", "Install Cmd", Kind::Quiet)
                            .on_press(move |app, act| {
                                app.tools.cmd_preview = install_cmd.clone();
                                terminal::paste_command(app, act, &install_cmd);
                            })
                            .build(cx),
                    )
                    .child(
                        ui::button(cx, "tools-cmd-paste", "Paste to Terminal", Kind::Primary)
                            .disabled(cmd_text.trim().is_empty())
                            .on_press(move |app, act| {
                                if let Some(host) = &app.host {
                                    let decision = approval_gate::gate_command(
                                        &host.store,
                                        &cmd_text,
                                        "operator",
                                    );
                                    app.tools.cmd_gate_preview = Some(decision.clone());
                                    if let PolicyDecision::Deny { reason } = decision {
                                        app.toast(
                                            Tone::Danger,
                                            format!("Command blocked by gate: {reason}"),
                                        );
                                        return;
                                    }
                                }
                                terminal::paste_command(app, act, &cmd_text);
                            })
                            .build(cx),
                    ),
            );

        let guide_scroll = col()
            .key("tools-guide-body")
            .grow(1.0)
            .h(0.0)
            .w_full()
            .scroll_y()
            .pad_xy(tk.inset, tk.block)
            .child(app.tools.guide_md.view(cx));

        let right = col()
            .key("tools-plugins-right")
            .child(guide_head)
            .child(guide_scroll)
            .children((!sel.example_commands.is_empty()).then(|| ui::divider(t)))
            .children((!sel.example_commands.is_empty()).then_some(quick_examples))
            .child(ui::divider(t))
            .child(cmd_bar);
        if size == Size::Compact {
            right.grow(1.0).h(0.0).w_full()
        } else {
            right.grow(0.56).w(0.0).min_w(0.0).h_full()
        }
    } else {
        let right = col()
            .key("tools-plugins-right")
            .child(ui::empty_state(
                cx,
                "tools-guide-empty",
                "Select a plugin",
                Some("Choose a tool from the registry to inspect its beginner guide and paste gated commands into Terminal."),
                None,
            ));
        if size == Size::Compact {
            right.grow(1.0).h(0.0).w_full()
        } else {
            right.grow(0.56).w(0.0).min_w(0.0).h_full()
        }
    };

    let split = if size == Size::Compact {
        col()
            .key("tools-plugins-split")
            .grow(1.0)
            .h(0.0)
            .w_full()
            .child(list_pane)
            .child(ui::divider(t))
            .child(right_pane)
    } else {
        row()
            .key("tools-plugins-split")
            .grow(1.0)
            .h(0.0)
            .w_full()
            .child(list_pane)
            .child(ui::vdivider(t))
            .child(right_pane)
    };

    col()
        .key("tools-plugins-tab")
        .grow(1.0)
        .h(0.0)
        .w_full()
        .child(filter_bar)
        .child(ui::divider(t))
        .child(split)
}

// ---- Sub-tab 2: Custom Tools -------------------------------------------------------------

fn view_custom_tools(app: &App, cx: &Cx, size: Size) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let is_http = app.tools.custom_kind() == "http";

    let kind_select = ui::select("tools-ct-kind", "Kind")
        .options(["HTTP", "Command"])
        .selected(Some(app.tools.ct_kind_idx))
        .open(app.tools.open_menu == Some(OpenMenu::CustomKind))
        .on_open(|app, open| {
            app.tools.open_menu = open.then_some(OpenMenu::CustomKind);
        })
        .on_choose(|app, idx| {
            app.tools.ct_kind_idx = idx;
            app.tools.ct_dry_run = None;
        })
        .max_w(130.0)
        .build(cx);

    let method_select = ui::select("tools-ct-method", "Method")
        .options(HTTP_METHODS)
        .selected(Some(app.tools.ct_method_idx))
        .open(app.tools.open_menu == Some(OpenMenu::HttpMethod))
        .on_open(|app, open| {
            app.tools.open_menu = open.then_some(OpenMenu::HttpMethod);
        })
        .on_choose(|app, idx| app.tools.ct_method_idx = idx)
        .max_w(110.0)
        .build(cx);

    let header = ui::section_header(
        cx,
        "tools-ct-head",
        "Custom Tool Builder",
        [
            ui::button(cx, "tools-ct-new", "New", Kind::Ghost)
                .on_press(|app, _| app.tools.reset_custom_tool_editor())
                .build(cx),
            ui::button(cx, "tools-ct-dryrun", "Dry Run", Kind::Quiet)
                .on_press(|app, _| run_custom_tool_dry_run(app))
                .build(cx),
            ui::button(
                cx,
                "tools-ct-exec",
                if app.tools.ct_exec_busy {
                    "Running…"
                } else {
                    "Execute"
                },
                Kind::Quiet,
            )
            .icon(Builtin::Play)
            .disabled(app.tools.ct_exec_busy)
            .on_press(|app, _| execute_custom_tool_action(app, false))
            .build(cx),
            ui::button(cx, "tools-ct-save", "Save", Kind::Primary)
                .on_press(|app, _| save_custom_tool(app))
                .build(cx),
        ],
    );

    let form_row_1 = if size == Size::Compact {
        col()
            .w_full()
            .gap(space::SM)
            .child(
                ui::field(cx, "tools-ct-name", "Name", app.tools.ct_name.as_str())
                    .placeholder("Tool name")
                    .on_change(|app, _, v| app.tools.ct_name = v)
                    .build(cx)
                    .w_full(),
            )
            .child(
                ui::field(
                    cx,
                    "tools-ct-desc",
                    "Description",
                    app.tools.ct_description.as_str(),
                )
                .placeholder("Description (include 'passive' for read-only lock)")
                .on_change(|app, _, v| app.tools.ct_description = v)
                .build(cx)
                .w_full(),
            )
            .child(
                row()
                    .w_full()
                    .gap(tk.gap)
                    .align(Align::Center)
                    .child(kind_select)
                    .children(is_http.then_some(method_select))
                    .child(
                        Checkbox::new("tools-ct-enabled", "Enabled")
                            .state(app.tools.ct_enabled)
                            .on_change(|app: &mut App, _, c| app.tools.ct_enabled = c.is_on())
                            .build(cx),
                    ),
            )
    } else {
        row()
            .w_full()
            .gap(tk.gap)
            .align(Align::Center)
            .child(
                ui::field(cx, "tools-ct-name", "Name", app.tools.ct_name.as_str())
                    .placeholder("Tool name")
                    .on_change(|app, _, v| app.tools.ct_name = v)
                    .build(cx)
                    .w(200.0),
            )
            .child(kind_select)
            .children(is_http.then_some(method_select))
            .child(
                ui::field(
                    cx,
                    "tools-ct-desc",
                    "Description",
                    app.tools.ct_description.as_str(),
                )
                .placeholder("Description (include 'passive' for read-only lock)")
                .on_change(|app, _, v| app.tools.ct_description = v)
                .build(cx)
                .grow(1.0)
                .min_w(0.0),
            )
            .child(
                Checkbox::new("tools-ct-enabled", "Enabled")
                    .state(app.tools.ct_enabled)
                    .on_change(|app: &mut App, _, c| app.tools.ct_enabled = c.is_on())
                    .build(cx),
            )
    };

    let target_placeholder = if is_http {
        "http://127.0.0.1:3000/api/invoices/{{id}}"
    } else {
        "curl -sI {{url}}"
    };

    let mut editor = col()
        .key("tools-ct-editor")
        .w_full()
        .pad_xy(tk.inset, tk.block)
        .gap(space::SM)
        .child(form_row_1)
        .child(
            ui::field(
                cx,
                "tools-ct-target",
                "Target template",
                app.tools.ct_target.as_str(),
            )
            .placeholder(target_placeholder)
            .on_change(|app, _, v| app.tools.ct_target = v)
            .build(cx)
            .w_full(),
        )
        .children(is_http.then(|| {
            ui::field(
                cx,
                "tools-ct-body",
                "HTTP body template",
                app.tools.ct_body.as_str(),
            )
            .placeholder("Optional request body template (e.g. {\"id\":\"{{id}}\"})")
            .on_change(|app, _, v| app.tools.ct_body = v)
            .build(cx)
            .w_full()
        }))
        .child(
            row()
                .w_full()
                .gap(tk.gap)
                .align(Align::Center)
                .child(
                    ui::field(
                        cx,
                        "tools-ct-params",
                        "Parameters JSON",
                        app.tools.ct_params.as_str(),
                    )
                    .placeholder("{\"id\":\"101\"}")
                    .on_change(|app, _, v| app.tools.ct_params = v)
                    .build(cx)
                    .grow(1.0)
                    .min_w(0.0),
                )
                .child(
                    ui::field(
                        cx,
                        "tools-ct-schema",
                        "JSON Schema (optional)",
                        app.tools.ct_schema.as_str(),
                    )
                    .placeholder("Optional JSON Schema validation")
                    .on_change(|app, _, v| app.tools.ct_schema = v)
                    .build(cx)
                    .grow(1.0)
                    .min_w(0.0),
                ),
        );

    if let Some(ref approval) = app.tools.ct_pending_approval {
        editor = editor.child(
            row()
                .w_full()
                .gap(tk.gap)
                .align(Align::Center)
                .child(
                    Banner::callout(
                        "tools-ct-approval-banner",
                        Tone::Warning,
                        format!(
                            "Approval required to run \"{}\": {}",
                            approval.tool_name, approval.reason
                        ),
                    )
                    .title("Approval gate")
                    .build(cx)
                    .grow(1.0)
                    .min_w(0.0),
                )
                .child(
                    ui::button(cx, "tools-ct-approval-cancel", "Cancel", Kind::Ghost)
                        .on_press(|app, _| app.tools.ct_pending_approval = None)
                        .build(cx),
                )
                .child(
                    ui::button(cx, "tools-ct-approval-run", "Approve & Run", Kind::Primary)
                        .on_press(|app, _| execute_custom_tool_action(app, true))
                        .build(cx),
                ),
        );
    }

    if let Some(ref dry) = app.tools.ct_dry_run {
        let tone = match dry.policy_decision.as_str() {
            "allow" => Tone::Success,
            "ask" => Tone::Warning,
            _ => Tone::Danger,
        };
        editor = editor.child(
            Banner::callout(
                "tools-ct-dryrun-banner",
                tone,
                format!("{} — Rendered: {}", dry.policy_reason, dry.rendered_target),
            )
            .title(format!(
                "Policy: {}",
                dry.policy_decision.to_ascii_uppercase()
            ))
            .build(cx),
        );
    }

    if let Some(ref res) = app.tools.ct_exec_result {
        let mut out_text = String::new();
        if !res.stdout.is_empty() {
            out_text.push_str(&bound_display_text(&res.stdout));
        }
        if !res.stderr.is_empty() {
            if !out_text.is_empty() {
                out_text.push_str("\n--- stderr ---\n");
            }
            out_text.push_str(&bound_display_text(&res.stderr));
        }
        if out_text.is_empty() {
            out_text = "(no output)".to_string();
        }
        editor = editor
            .child(
                row()
                    .w_full()
                    .gap(tk.gap)
                    .align(Align::Center)
                    .child(role::body_strong(t, format!("Output — {}", res.tool_name)))
                    .child(ui::tag(
                        cx,
                        match res.status_code {
                            Some(code) => format!("HTTP {code}"),
                            None => format!("exit {}", res.exit_code),
                        },
                        run_tone(res),
                    ))
                    .child(ui::tag(
                        cx,
                        format!("{} ms", res.duration_ms),
                        Tone::Neutral,
                    ))
                    .children(
                        res.truncated
                            .then(|| ui::tag(cx, "truncated", Tone::Warning)),
                    )
                    .child(el().grow(1.0))
                    .child(
                        ui::button(cx, "tools-ct-clear-out", "Clear", Kind::Ghost)
                            .on_press(|app, _| app.tools.ct_exec_result = None)
                            .build(cx),
                    ),
            )
            .child(
                col().w_full().h(180.0).child(ui::code_editor(
                    cx,
                    "tools-ct-output",
                    CodeEditor::new("tools-ct-output-ed", "Execution output", out_text)
                        .language("text")
                        .read_only(true),
                )),
            );
    }

    // Saved tools list
    let mut saved_list = col().key("tools-ct-list").w_full();
    saved_list = saved_list.child(ui::section_header(
        cx,
        "tools-ct-saved-head",
        "Saved Custom Tools",
        [ui::tag(
            cx,
            format!("{} tools", app.tools.custom_tools.len()),
            Tone::Neutral,
        )],
    ));
    if app.tools.custom_tools.is_empty() {
        saved_list = saved_list.child(row().pad_xy(tk.inset, tk.block).child(role::body(
            t,
            "No custom tools saved yet. Configure one above and click Save.",
        )));
    } else {
        for rec in &app.tools.custom_tools {
            let selected = app.tools.ct_selected_id.as_deref() == Some(rec.id.as_str());
            let rec_click = rec.clone();
            let rec_del = rec.id.clone();
            let target_preview = serde_json::from_str::<CustomToolTemplate>(&rec.template_json)
                .map(|tpl| tpl.target)
                .unwrap_or_default();
            let mut row_el = row()
                .key(format!("tools-ct-row-{}", rec.id))
                .w_full()
                .h(tk.row_h + space::SM)
                .pad_xy(tk.inset, 0.0)
                .gap(tk.gap)
                .align(Align::Center)
                .hover_fill(if selected {
                    ui::color::selection(t)
                } else {
                    ui::color::hover(t)
                })
                .on_press(move |app: &mut App| app.tools.load_custom_tool_into_editor(&rec_click))
                .child(
                    role::body_strong(t, rec.name.clone())
                        .tooltip(rec.name.clone())
                        .min_w(0.0)
                        .w(180.0),
                )
                .child(ui::tag(cx, rec.kind.clone(), Tone::Accent))
                .child(
                    role::data_muted(t, target_preview.clone())
                        .tooltip(target_preview)
                        .min_w(0.0)
                        .grow(1.0),
                )
                .child(
                    ui::icon_button(
                        cx,
                        &format!("tools-ct-del-{}", rec.id),
                        &format!("Delete {}", rec.name),
                        Builtin::Trash,
                    )
                    .on_press(move |app, _| delete_custom_tool(app, rec_del.clone()))
                    .build(cx),
                );
            if selected {
                row_el = row_el.fill(ui::color::selection(t));
            }
            saved_list = saved_list.child(row_el).child(ui::divider(t));
        }
    }

    col()
        .key("tools-ct-tab")
        .grow(1.0)
        .h(0.0)
        .w_full()
        .scroll_y()
        .child(header)
        .child(editor)
        .child(ui::divider(t))
        .child(saved_list)
}

// ---- Sub-tab 3: Remote MCP ---------------------------------------------------------------

fn view_remote_mcp(app: &App, cx: &Cx, size: Size) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);

    let add_bar = col()
        .key("tools-mcp-add")
        .w_full()
        .pad_xy(tk.inset, tk.block)
        .gap(space::SM)
        .child(if size == Size::Compact {
            col()
                .w_full()
                .gap(space::SM)
                .child(
                    ui::field(
                        cx,
                        "tools-mcp-name",
                        "Server name",
                        app.tools.mcp_name.as_str(),
                    )
                    .placeholder("Server name")
                    .on_change(|app, _, v| app.tools.mcp_name = v)
                    .build(cx)
                    .w_full(),
                )
                .child(
                    ui::field(
                        cx,
                        "tools-mcp-url",
                        "Endpoint URL",
                        app.tools.mcp_url.as_str(),
                    )
                    .placeholder("https://mcp.example.com/mcp")
                    .on_change(|app, _, v| app.tools.mcp_url = v)
                    .build(cx)
                    .w_full(),
                )
        } else {
            row()
                .w_full()
                .gap(tk.gap)
                .align(Align::Center)
                .child(
                    ui::field(
                        cx,
                        "tools-mcp-name",
                        "Server name",
                        app.tools.mcp_name.as_str(),
                    )
                    .placeholder("Server name")
                    .on_change(|app, _, v| app.tools.mcp_name = v)
                    .build(cx)
                    .w(180.0)
                    .shrink(0.0),
                )
                .child(
                    ui::field(
                        cx,
                        "tools-mcp-url",
                        "Endpoint URL",
                        app.tools.mcp_url.as_str(),
                    )
                    .placeholder("https://mcp.example.com/mcp")
                    .on_change(|app, _, v| app.tools.mcp_url = v)
                    .build(cx)
                    .grow(1.0)
                    .min_w(0.0),
                )
        })
        .child({
            let auth_field = ui::field(
                cx,
                "tools-mcp-auth",
                "Auth header (optional)",
                app.tools.mcp_auth_header.as_str(),
            )
            .placeholder("Optional Authorization header value (e.g. Bearer …)")
            .on_change(|app, _, v| app.tools.mcp_auth_header = v)
            .build(cx);
            let local_cb = Checkbox::new("tools-mcp-local", "Allow local")
                .state(app.tools.mcp_allow_local)
                .on_change(|app: &mut App, _, c| app.tools.mcp_allow_local = c.is_on())
                .build(cx)
                .shrink(0.0);
            let add_btn = ui::button(cx, "tools-mcp-add-btn", "Add Server", Kind::Primary)
                .icon(Builtin::Plus)
                .disabled(app.tools.mcp_url.trim().is_empty())
                .on_press(|app, _| add_mcp_server(app))
                .build(cx)
                .shrink(0.0);
            if size == Size::Compact {
                col()
                    .w_full()
                    .gap(space::SM)
                    .child(auth_field.w_full())
                    .child(
                        row()
                            .w_full()
                            .gap(tk.gap)
                            .align(Align::Center)
                            .child(local_cb)
                            .child(el().grow(1.0))
                            .child(add_btn),
                    )
            } else {
                row()
                    .w_full()
                    .gap(tk.gap)
                    .align(Align::Center)
                    .child(auth_field.grow(1.0).min_w(0.0))
                    .child(local_cb)
                    .child(add_btn)
            }
        });

    // Server list
    let mut servers_col = col().key("tools-mcp-servers").w_full();
    servers_col = servers_col.child(ui::section_header(
        cx,
        "tools-mcp-servers-head",
        "Configured Remote MCP Servers",
        [ui::tag(cx, "SSRF-guarded HTTP/SSE", Tone::Accent)],
    ));

    if let Some(err) = &app.tools.mcp_load_error {
        // Refresh retries a read that failed for a passing reason; data that will never parse
        // can only be discarded, and that erases it, so it takes a second press.
        let (words, actions) = if app.tools.mcp_discard_armed {
            (
                format!(
                    "{err}\n\nDiscard erases the saved list. The servers in it cannot be recovered here."
                ),
                vec![
                    ui::button(cx, "tools-mcp-discard-keep", "Keep", Kind::Quiet)
                        .on_press(|app: &mut App, _| app.tools.mcp_discard_armed = false)
                        .build(cx),
                    ui::button(cx, "tools-mcp-discard-confirm", "Discard", Kind::Danger)
                        .on_press(|app: &mut App, _| discard_unreadable_mcp_servers(app))
                        .build(cx),
                ],
            )
        } else {
            (
                err.clone(),
                vec![
                    ui::button(cx, "tools-mcp-discard", "Discard saved list…", Kind::Quiet)
                        .on_press(|app: &mut App, _| discard_unreadable_mcp_servers(app))
                        .build(cx),
                ],
            )
        };
        servers_col = servers_col.child(
            col().w_full().pad_xy(tk.inset, tk.block).child(
                Banner::callout("tools-mcp-load-err", Tone::Danger, words)
                    .title("Saved Remote MCP servers could not be read")
                    .child(row().gap(space::SM).align(Align::Center).children(actions))
                    .build(cx),
            ),
        );
    } else if app.tools.mcp_servers.is_empty() {
        servers_col = servers_col.child(ui::empty_state(
            cx,
            "tools-mcp-empty",
            "No remote MCP servers",
            Some("Add a Streamable-HTTP or SSE MCP server endpoint above. Requests are scope-validated with dial-time SSRF protection."),
            None,
        ));
    } else {
        for srv in &app.tools.mcp_servers {
            let selected = app.tools.mcp_selected_id.as_deref() == Some(srv.id.as_str());
            let probe = app.tools.mcp_probes.get(&srv.id);
            let status_tag = match probe {
                Some(p) => ui::tag(
                    cx,
                    format!("{} · {} tools", p.protocol, p.tools.len()),
                    Tone::Success,
                ),
                None => ui::tag(cx, "Not probed", Tone::Neutral),
            };
            let id_sel = srv.id.clone();
            let srv_probe = srv.clone();
            let id_del = srv.id.clone();

            let mut row_el = row()
                .key(format!("tools-mcp-row-{}", srv.id))
                .w_full()
                .h(tk.row_h + space::SM)
                .pad_xy(tk.inset, 0.0)
                .gap(tk.gap)
                .align(Align::Center)
                .hover_fill(if selected {
                    ui::color::selection(t)
                } else {
                    ui::color::hover(t)
                })
                .on_press(move |app: &mut App| app.tools.mcp_selected_id = Some(id_sel.clone()))
                .child(
                    role::body_strong(t, srv.name.clone())
                        .tooltip(srv.name.clone())
                        .min_w(0.0)
                        .w(150.0),
                )
                .child(
                    role::data_muted(t, srv.endpoint_url.clone())
                        .tooltip(srv.endpoint_url.clone())
                        .min_w(0.0)
                        .grow(1.0),
                )
                .child(status_tag)
                .child(
                    ui::button(
                        cx,
                        &format!("tools-mcp-probe-{}", srv.id),
                        "Probe",
                        Kind::Quiet,
                    )
                    .disabled(app.tools.mcp_probe_busy)
                    .on_press(move |app, _| probe_mcp_server(app, srv_probe.clone()))
                    .build(cx),
                )
                .child(
                    ui::icon_button(
                        cx,
                        &format!("tools-mcp-del-{}", srv.id),
                        &format!("Remove {}", srv.name),
                        Builtin::Trash,
                    )
                    .on_press(move |app, _| remove_mcp_server(app, id_del.clone()))
                    .build(cx),
                );
            if selected {
                row_el = row_el.fill(ui::color::selection(t));
            }
            servers_col = servers_col.child(row_el).child(ui::divider(t));
        }
    }

    // Selected server tool invocation section
    let active_probe = app
        .tools
        .mcp_selected_id
        .as_deref()
        .and_then(|id| app.tools.mcp_probes.get(id));

    let discovered_names: Vec<String> = active_probe
        .map(|p| p.tools.iter().map(|tool| tool.name.clone()).collect())
        .unwrap_or_default();

    let tool_picker = (!discovered_names.is_empty()).then(|| {
        let current_idx = discovered_names
            .iter()
            .position(|n| n == app.tools.mcp_call_tool_name.trim());
        let names_for_cb = discovered_names.clone();
        ui::select("tools-mcp-tool-pick", "Discovered tools")
            .options(discovered_names)
            .selected(current_idx)
            .open(app.tools.open_menu == Some(OpenMenu::McpTool))
            .on_open(|app, open| {
                app.tools.open_menu = open.then_some(OpenMenu::McpTool);
            })
            .on_choose(move |app, idx| {
                if let Some(name) = names_for_cb.get(idx) {
                    app.tools.mcp_call_tool_name = name.clone();
                }
            })
            .max_w(200.0)
            .build(cx)
    });

    let tool_name_field = ui::field(
        cx,
        "tools-mcp-tool-name",
        "Tool name",
        app.tools.mcp_call_tool_name.as_str(),
    )
    .placeholder("Tool name (lookup_cve)")
    .on_change(|app, _, v| app.tools.mcp_call_tool_name = v)
    .build(cx);
    let tool_args_field = ui::field(
        cx,
        "tools-mcp-tool-args",
        "JSON arguments",
        app.tools.mcp_call_args.as_str(),
    )
    .placeholder("{\"id\":\"CVE-2025-0001\"}")
    .on_change(|app, _, v| app.tools.mcp_call_args = v)
    .build(cx);
    let call_tool_btn = ui::button(
        cx,
        "tools-mcp-call-btn",
        if app.tools.mcp_call_busy {
            "Calling…"
        } else {
            "Call Tool"
        },
        Kind::Quiet,
    )
    .disabled(
        app.tools.mcp_call_busy
            || app.tools.mcp_servers.is_empty()
            || app.tools.mcp_call_tool_name.trim().is_empty(),
    )
    .on_press(|app, _| call_selected_mcp_tool(app))
    .build(cx)
    .shrink(0.0);

    let invoke_controls = if size == Size::Compact {
        col()
            .w_full()
            .gap(space::SM)
            .children(tool_picker)
            .child(tool_name_field.w_full())
            .child(
                row()
                    .w_full()
                    .gap(tk.gap)
                    .align(Align::Center)
                    .child(tool_args_field.grow(1.0).min_w(0.0))
                    .child(call_tool_btn),
            )
    } else {
        row()
            .w_full()
            .gap(tk.gap)
            .align(Align::Center)
            .children(tool_picker)
            .child(tool_name_field.w(210.0).shrink(0.0))
            .child(tool_args_field.grow(1.0).min_w(0.0))
            .child(call_tool_btn)
    };

    let mut invoke_col = col()
        .key("tools-mcp-invoke")
        .w_full()
        .pad_xy(tk.inset, tk.block)
        .gap(space::SM)
        .child(invoke_controls);

    if let Some(probe) = active_probe {
        let mut warnings = Vec::new();
        for tool in &probe.tools {
            for w in &tool.security_warnings {
                warnings.push(format!("{}: {w}", tool.name));
            }
        }
        if !warnings.is_empty() {
            invoke_col = invoke_col.child(
                Banner::callout("tools-mcp-warnings", Tone::Warning, warnings.join(" · "))
                    .title("MCP tool screening warnings")
                    .build(cx),
            );
        }
    }

    if let Some(ref output) = app.tools.mcp_call_output {
        invoke_col = invoke_col.child(
            col().w_full().h(220.0).child(ui::code_editor(
                cx,
                "tools-mcp-output",
                CodeEditor::new("tools-mcp-output-ed", "MCP Tool Output", output.as_str())
                    .language("json")
                    .read_only(true),
            )),
        );
    }

    col()
        .key("tools-mcp-tab")
        .grow(1.0)
        .h(0.0)
        .w_full()
        .scroll_y()
        .child(add_bar)
        .child(ui::divider(t))
        .child(servers_col)
        .child(ui::section_header(
            cx,
            "tools-mcp-call-head",
            "Invoke Remote MCP Tool",
            [],
        ))
        .child(invoke_col)
}

// ---- Sub-tab 4: Practice Labs ------------------------------------------------------------

fn view_practice_labs(app: &App, cx: &Cx, size: Size) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let running_url = app.tools.lab_running_url.clone();

    let header = ui::section_header(
        cx,
        "tools-labs-head",
        "Local Practice Labs (127.0.0.1 Loopback Only)",
        [if running_url.is_some() {
            ui::button(
                cx,
                "tools-lab-stop",
                if app.tools.lab_busy {
                    "Stopping…"
                } else {
                    "Stop Lab"
                },
                Kind::Danger,
            )
            .disabled(app.tools.lab_busy)
            .on_press(|app, _| stop_lab_action(app))
            .build(cx)
        } else {
            ui::button(
                cx,
                "tools-lab-start",
                if app.tools.lab_busy {
                    "Starting…"
                } else {
                    "Start Practice Lab"
                },
                Kind::Primary,
            )
            .icon(Builtin::Play)
            .disabled(app.tools.lab_busy || app.host.is_none())
            .on_press(|app, _| start_lab_action(app))
            .build(cx)
        }],
    );

    let mut content = col()
        .key("tools-labs-content")
        .w_full()
        .pad_xy(tk.inset, tk.block)
        .gap(tk.block);

    if let Some(ref url) = running_url {
        let url_copy = url.clone();
        let url_open = url.clone();
        let scope_note = app.tools.lab_scope_host.as_deref().unwrap_or("127.0.0.1");
        let vault_note = if app.tools.lab_vault_seeded {
            "Vault roles seeded: user_a (alice), user_b (bob)."
        } else {
            "Loopback scope enabled."
        };
        content = content
            .child(
                Banner::callout(
                    "tools-lab-running-banner",
                    Tone::Success,
                    format!("Listening on {url} (scope host: {scope_note}). {vault_note}"),
                )
                .title("Practice Lab Active")
                .build(cx),
            )
            .child(
                row()
                    .w_full()
                    .gap(tk.gap)
                    .align(Align::Center)
                    .child(
                        role::data(t, url.clone())
                            .tooltip(url.clone())
                            .min_w(0.0)
                            .grow(1.0),
                    )
                    .child(
                        ui::button(cx, "tools-lab-copy-url", "Copy URL", Kind::Quiet)
                            .icon(Builtin::Copy)
                            .on_press(move |app, act| {
                                act.copy(url_copy.clone());
                                app.toast(Tone::Neutral, "Copied Practice Lab URL.");
                            })
                            .build(cx),
                    )
                    .child(
                        ui::button(cx, "tools-lab-open-url", "Open URL", Kind::Quiet)
                            .icon(Builtin::ExternalLink)
                            .on_press(move |_app, act| {
                                act.open_url(url_open.clone());
                            })
                            .build(cx),
                    ),
            );
    } else {
        content = content.child(
            Banner::callout(
                "tools-lab-idle-banner",
                Tone::Accent,
                "Starts an in-process vulnerable HTTP target strictly bound to 127.0.0.1 (zero Docker required), adds its loopback host to Scope, and seeds demo vault roles (user_a, user_b).",
            )
            .title("Safe Legal Practice Environment")
            .build(cx),
        );
    }

    for lab in STARTER_LABS {
        let full_endpoint = running_url
            .as_ref()
            .map(|base| format!("{base}{}", lab.starter_endpoint));
        let endpoint_display = full_endpoint
            .clone()
            .unwrap_or_else(|| lab.starter_endpoint.to_string());
        let curl_cmd = match &full_endpoint {
            Some(url) if lab.id == "lab-01-idor" => {
                format!("curl -s -H \"Authorization: Bearer demo-token-alice\" \"{url}\"")
            }
            Some(url) => format!("curl -s \"{url}\""),
            None => format!("curl -s \"http://127.0.0.1:PORT{}\"", lab.starter_endpoint),
        };

        let copy_ep = endpoint_display.clone();
        let open_ep = full_endpoint.clone();
        let actions = row()
            .gap(space::SM)
            .align(Align::Center)
            .child(
                ui::button(
                    cx,
                    &format!("tools-lab-copy-{}", lab.id),
                    "Copy URL",
                    Kind::Ghost,
                )
                .disabled(full_endpoint.is_none())
                .on_press(move |app, act| {
                    act.copy(copy_ep.clone());
                    app.toast(Tone::Neutral, "Copied lab endpoint URL.");
                })
                .build(cx),
            )
            .children(open_ep.map(|u| {
                ui::button(
                    cx,
                    &format!("tools-lab-open-{}", lab.id),
                    "Open",
                    Kind::Ghost,
                )
                .on_press(move |_, act| act.open_url(u.clone()))
                .build(cx)
            }))
            .child(
                ui::button(
                    cx,
                    &format!("tools-lab-curl-{}", lab.id),
                    "Paste curl",
                    Kind::Quiet,
                )
                .disabled(full_endpoint.is_none())
                .on_press(move |app, act| {
                    terminal::paste_command(app, act, &curl_cmd);
                })
                .build(cx),
            );

        let card_head = if size == Size::Compact {
            col()
                .w_full()
                .gap(space::XS)
                .child(role::body_strong(t, lab.title).tooltip(lab.title))
                .child(
                    row()
                        .gap(space::SM)
                        .child(ui::tag(cx, lab.vuln_class, Tone::Warning))
                        .child(ui::tag(cx, lab.difficulty, Tone::Accent)),
                )
        } else {
            row()
                .w_full()
                .gap(tk.gap)
                .align(Align::Center)
                .child(
                    role::body_strong(t, lab.title)
                        .tooltip(lab.title)
                        .min_w(0.0)
                        .grow(1.0),
                )
                .child(ui::tag(cx, lab.vuln_class, Tone::Warning))
                .child(ui::tag(cx, lab.difficulty, Tone::Accent))
        };

        content = content
            .child(
                col()
                    .key(format!("tools-lab-card-{}", lab.id))
                    .w_full()
                    .gap(space::XS)
                    .child(card_head)
                    .child(role::body(t, lab.goal))
                    .child(
                        row()
                            .w_full()
                            .gap(tk.gap)
                            .align(Align::Center)
                            .child(
                                role::data_muted(t, endpoint_display.clone())
                                    .tooltip(endpoint_display)
                                    .min_w(0.0)
                                    .grow(1.0),
                            )
                            .child(actions),
                    ),
            )
            .child(ui::divider(t));
    }

    col()
        .key("tools-labs-tab")
        .grow(1.0)
        .h(0.0)
        .w_full()
        .scroll_y()
        .child(header)
        .child(content)
}

/// The plugin whose guide the right pane shows: the selected one while the filters show it.
/// The guide document holds the selected plugin's text, so no other row may stand in for it.
fn shown_plugin<'a>(
    visible: &[&'a LoadedPlugin],
    selected_id: Option<&str>,
) -> Option<&'a LoadedPlugin> {
    let id = selected_id?;
    visible.iter().find(|p| p.id == id).copied()
}

/// A run's tone: an HTTP tool by its status code (it always exits 0), a command by its exit code.
fn run_tone(res: &CustomToolRunOutput) -> Tone {
    let ok = match res.status_code {
        Some(code) => code < 400,
        None => res.exit_code == 0,
    };
    if ok { Tone::Success } else { Tone::Danger }
}

// ---- Unit tests --------------------------------------------------------------------------

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn an_unreadable_mcp_list_can_be_discarded_after_a_confirmation() {
        let mut st = State {
            mcp_load_error: Some("expected value at line 1 column 1".to_string()),
            ..State::default()
        };
        // The first press only arms; nothing is erased and add/remove stay blocked.
        assert!(!press_discard_unreadable_mcp(&mut st));
        assert!(st.mcp_load_error.is_some());
        // The second press erases, and the empty list unblocks add/remove.
        assert!(press_discard_unreadable_mcp(&mut st));
        mcp_list_discarded(&mut st);
        assert_eq!(st.mcp_load_error, None);
        assert!(!st.mcp_discard_armed);
        // A readable list has nothing to discard.
        assert!(!press_discard_unreadable_mcp(&mut st));
    }

    fn plugin(id: &str) -> LoadedPlugin {
        LoadedPlugin {
            id: id.to_string(),
            name: id.to_string(),
            version: "1.0.0".to_string(),
            summary: String::new(),
            suite: "app-web".to_string(),
            tier: 1,
            risk: ActionRisk::Passive,
            capabilities: Vec::new(),
            ephemeral_supported: false,
            installed_on_path: false,
            guide_markdown: format!("# {id}"),
            example_commands: Vec::new(),
        }
    }

    #[test]
    fn guide_pane_never_shows_a_plugin_other_than_the_selected_one() {
        let (httpx, ffuf) = (plugin("httpx"), plugin("ffuf"));
        // The filter hides the selected plugin: no other row stands in for its guide.
        assert!(shown_plugin(&[&ffuf], Some("httpx")).is_none());
        assert_eq!(
            shown_plugin(&[&ffuf, &httpx], Some("httpx")).map(|p| p.id.as_str()),
            Some("httpx")
        );
        assert!(shown_plugin(&[&ffuf, &httpx], None).is_none());
    }

    #[test]
    fn an_http_error_status_is_not_shown_as_success() {
        let run = |status_code, exit_code| CustomToolRunOutput {
            tool_name: "t".to_string(),
            exit_code,
            status_code,
            stdout: String::new(),
            stderr: String::new(),
            duration_ms: 1,
            truncated: false,
        };
        assert_eq!(run_tone(&run(Some(500), 0)), Tone::Danger);
        assert_eq!(run_tone(&run(Some(404), 0)), Tone::Danger);
        assert_eq!(run_tone(&run(Some(200), 0)), Tone::Success);
        assert_eq!(run_tone(&run(None, 2)), Tone::Danger);
        assert_eq!(run_tone(&run(None, 0)), Tone::Success);
    }

    #[test]
    fn registry_loading_reads_repo_registry_and_fallback_builds_suites() {
        let reg_path = resolve_registry_path();
        assert!(
            reg_path.is_some(),
            "expected registry/registry.json to resolve in repo"
        );
        let (suites, plugins) = load_registry_plugins(reg_path.as_deref());
        assert!(!suites.is_empty(), "expected domain suites");
        assert!(!plugins.is_empty(), "expected registry plugins");
        for p in &plugins {
            assert!(
                !p.guide_markdown.trim().is_empty(),
                "empty guide for {}",
                p.id
            );
        }

        // Fallback registry works when path is None.
        let (fb_suites, fb_plugins) = load_registry_plugins(None);
        assert!(!fb_suites.is_empty());
        assert!(fb_plugins.is_empty());

        // Guide command extraction picks fenced shell commands cleanly.
        let md = "## Scoped Example\n```bash\n# comment\n$ httpx -u http://127.0.0.1:3000 -silent\n```\n";
        let cmds = extract_guide_commands(md);
        assert_eq!(cmds, vec!["httpx -u http://127.0.0.1:3000 -silent"]);
    }

    #[test]
    fn custom_tool_dry_run_and_validation_enforce_scope_and_block_injection() {
        let scope = ScopePolicy::new(vec!["127.0.0.1:3000".to_string()], vec![], true);
        let tpl = CustomToolTemplate {
            method: "GET".to_string(),
            target: "http://127.0.0.1:3000/api/invoices/{{id}}".to_string(),
            body: String::new(),
        };
        let (val, map) = parse_json_params_object("{\"id\":\"101\"}").expect("params");
        assert!(val.is_object());
        let dry = dry_run_custom_tool("http", &tpl, &map, &scope);
        assert_eq!(dry.policy_decision, "allow");
        assert_eq!(
            dry.rendered_target,
            "http://127.0.0.1:3000/api/invoices/101"
        );

        // Rejects array/primitive JSON parameters.
        assert!(parse_json_params_object("[1,2]").is_err());
        assert!(parse_json_params_object("\"str\"").is_err());
        assert!(parse_json_params_object("{bad").is_err());

        // Rejects shell injection and shell interpreters in custom command tools.
        let mut bad_params = BTreeMap::new();
        bad_params.insert("arg".to_string(), json!("101; id"));
        assert!(render_validated_custom_command("curl -s {{arg}}", &bad_params).is_err());
        assert!(render_validated_custom_command("sh -c echo", &BTreeMap::new()).is_err());

        let mut ok_params = BTreeMap::new();
        ok_params.insert("url".to_string(), json!("http://127.0.0.1:3000/"));
        let (prog, args, subject) =
            render_validated_custom_command("curl -sI {{url}}", &ok_params).expect("valid cmd");
        assert_eq!(prog, "curl");
        assert_eq!(args, vec!["-sI", "http://127.0.0.1:3000/"]);
        assert_eq!(subject, "curl -sI http://127.0.0.1:3000/");
    }

    #[test]
    fn remote_mcp_config_persists_in_kv_and_enforces_scope() {
        let store = WorkspaceStore::open_in_memory().expect("store");
        assert!(load_remote_mcp_servers(&store).expect("empty").is_empty());

        let server = RemoteMcpServerConfig {
            id: "mcp-1".to_string(),
            name: "Lab MCP".to_string(),
            endpoint_url: "http://127.0.0.1:9000/mcp".to_string(),
            auth_header: Some("Bearer secret".to_string()),
            allow_local: true,
            enabled: true,
        };
        save_remote_mcp_servers(&store, std::slice::from_ref(&server)).expect("save");
        let loaded = load_remote_mcp_servers(&store).expect("load");
        assert_eq!(loaded, vec![server.clone()]);

        // URL validator rejects bad schemes and control chars.
        assert!(validate_mcp_server_url("ftp://example.com").is_err());
        assert!(validate_mcp_server_url("https://example.com/a\nb").is_err());
        assert!(validate_mcp_server_url("https://mcp.example.com/mcp").is_ok());

        // Scope validation clamps allow_local and enforces passive_only_lock on active calls.
        let loopback_scope = ScopePolicy::new(vec!["127.0.0.1:9000".to_string()], vec![], true);
        let ok = prepare_remote_mcp_server_for_scope(server.clone(), &loopback_scope, false)
            .expect("probe ok");
        assert!(ok.allow_local);

        let passive_scope = loopback_scope.with_passive_only_lock(true);
        assert!(prepare_remote_mcp_server_for_scope(server.clone(), &passive_scope, false).is_ok());
        assert!(prepare_remote_mcp_server_for_scope(server, &passive_scope, true).is_err());
    }
}

//! The tools of `penta mcp serve` that act on the target, read the source folder or write to the
//! workspace: `send_http`, `repeat_request`, `run_plugin_action`, `source_list`, `source_read`,
//! `source_grep`, `record_finding` and `verify_poc`.
//!
//! One table ([`WRITE_TOOLS`]) feeds both `tools/list` and `tools/call`, so listing and dispatch
//! cannot drift apart. Every call passes one authorize step before its handler runs: target
//! scope, the passive-only lock, the risk of the action and the workspace's approval rules give
//! one decision. A server has no operator at hand, so a call that needs approval is refused
//! unless a stored approval rule allows it; a caller cannot approve itself through an argument.
//! A refusal is a normal tool result with `isError: true` and the reason. Every decision is
//! written to the approval audit trail.

use std::collections::BTreeMap;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use domain::code_review::MAX_REPO_LIST_FILES;
use domain::{
    BlobStore, ConfinedRepo, FindingEvidenceRecord, FindingRecord, HeaderList, TrafficRecord,
    TrafficScheme, WorkspaceStore, compute_finding_fingerprint, validate_confined_relative_path,
};
use policy::{
    ActionRisk, ApprovalMatchKind, ApprovalRule, ApprovalRuleAction, EffectAction, EffectRules,
    EgressPacer, Engagement, PolicyDecision, ScopePolicy, StreamedOutcome, ToolAction,
    evaluate_effect, evaluate_tool_call_rules, frame_untrusted_output, generate_run_nonce,
};
use proxy::replay::{ReplayOptions, ReplayRequest, ReplayResponse, replay_with_options};
use proxy::suite::ToolSource;
use regex::RegexBuilder;
use serde_json::{Value, json};
use std::sync::Arc;
use tokio::sync::watch;

use super::{scrub_mcp_export_value, scrub_sensitive_text};
use crate::manifest::PluginManifest;
use crate::runner::{
    DockerClient, ParamValue, RunDirs, RunLimits, build_tier2_run_argv, container_name_for,
    plan_host_action, render_and_gate_action_args, resolve_plugin_env, run_host_plan,
    run_tier2_job,
};
use crate::toolreg::{
    JobEgress, ToolCx, ToolDescriptor, ToolError, ToolHost, ToolOutput, argument_lines, preflight,
    rule_subject,
};

/// A boxed future of one tool call; `Err` is a refusal or failure the caller can read.
pub type ToolFuture<'a> = Pin<Box<dyn Future<Output = Result<Value, String>> + 'a>>;

/// Longest body, in bytes, a tool result carries back to the model.
const MAX_BODY_EXCERPT_BYTES: usize = 16 * 1024;
/// Largest request body `send_http` accepts.
const MAX_REQUEST_BODY_BYTES: usize = 1024 * 1024;
/// Largest source file read through `source_read` and `source_grep`.
const MAX_SOURCE_FILE_BYTES: u64 = 1024 * 1024;
/// Largest text `source_read` returns.
const MAX_SOURCE_READ_BYTES: usize = 64 * 1024;
const DEFAULT_SOURCE_LIST: usize = 500;
const MAX_SOURCE_LIST: usize = 2_000;
const DEFAULT_GREP_HITS: usize = 50;
const MAX_GREP_HITS: usize = 200;
const MAX_GREP_LINE_CHARS: usize = 300;
/// Most bytes `source_grep` reads across all files of one call.
const MAX_GREP_SCAN_BYTES: u64 = 32 * 1024 * 1024;
const GREP_REGEX_SIZE_LIMIT: usize = 256 * 1024;
const MAX_REDIRECT_FOLLOW: usize = 5;
const MAX_TITLE_CHARS: usize = 200;
const MAX_SUMMARY_CHARS: usize = 4_000;
const MAX_COUNTEREVIDENCE_CHARS: usize = 2_000;
const MAX_EVIDENCE_ITEMS: usize = 20;
const PLUGIN_RUN_TIMEOUT_SECS: u64 = 120;
const PLUGIN_RUN_OUTPUT_BYTES: usize = 256 * 1024;
const AUDIT_SUMMARY_CHARS: usize = 300;
const AUDIT_ACTOR: &str = "mcp";

/// One `verify_poc` call, handed to the [`PocVerifier`] after the authorize step. Everything the
/// proof gate reads or writes comes from here, so the verifier holds no workspace state.
#[derive(Debug, Clone, Copy)]
pub struct PocSubmission<'a> {
    /// The tool arguments as the caller sent them; the verifier parses them against its schema.
    pub arguments: &'a Value,
    /// The scope read for this call.
    pub policy: &'a ScopePolicy,
    pub store: &'a WorkspaceStore,
    pub blobs: Option<&'a BlobStore>,
    /// The source folder cited code references are read from.
    pub repo_root: Option<&'a Path>,
    pub proxy_url: Option<&'a str>,
}

/// Future of one verification; `Ok` is the verdict the caller reads, `Err` means nothing was
/// decided.
pub type PocFuture<'a> = Pin<Box<dyn Future<Output = Result<Value, String>> + 'a>>;

/// The proof gate behind `verify_poc`. `plugins` cannot depend on the crate that holds the
/// gate, so the binary that links both attaches an implementation; without one `verify_poc` is
/// neither listed nor callable. The verifier alone decides whether a finding is promoted, and
/// this server never writes a verified status itself.
pub trait PocVerifier {
    /// The input schema `tools/list` shows for `verify_poc`.
    fn schema(&self) -> Value;
    fn verify<'a>(&'a self, submission: PocSubmission<'a>) -> PocFuture<'a>;
}

/// Everything the write tools need; built once by `penta mcp serve`.
pub struct McpWriteContext<'a> {
    /// The workspace's current scope. Read on every call so a scope change in the desktop app
    /// applies at once; an error refuses the call (fail closed).
    pub scope: Box<dyn Fn() -> Result<ScopePolicy, String> + 'a>,
    pub store: &'a WorkspaceStore,
    pub blobs: Option<&'a BlobStore>,
    /// The workspace's source folder, when one is set.
    pub repo: Option<ConfinedRepo>,
    /// The workspace folder, which holds the installed plugins and their run folders.
    pub workspace: PathBuf,
    /// The recording proxy, handed to plugins that must send their traffic through it.
    pub proxy_url: Option<String>,
    /// SPKI hash of the proxy's CA, for tools that start a browser behind it.
    pub proxy_ca_spki: Option<String>,
    /// How the tools that start a browser or a shell reach the proxy, when it is a listener
    /// that refuses out-of-scope requests itself. Without it they refuse to start.
    pub job_egress: Option<Arc<dyn JobEgress>>,
    pub verifier: Option<&'a dyn PocVerifier>,
    /// The workspace's engagement record, read on every call like the scope. The tools that act
    /// on a target refuse to run without one in force, and its effect rules decide which
    /// requests run, need approval or are refused.
    pub engagement: Box<dyn Fn() -> Result<Option<Engagement>, String> + 'a>,
    /// The docker client for tier 2 plugins; `None` prepares the user's `docker` on demand.
    pub docker: Option<DockerClient>,
    /// The native engines and installed plugin actions, one tool each.
    pub tools: Option<&'a dyn ToolHost>,
    /// Offer the tools that reach a target or write to the workspace. Without it only the
    /// passive tools that touch neither are listed and callable.
    pub allow_active: bool,
    /// The one pacer every call of this server shares, so the per-host budget holds across
    /// calls. Built from the workspace's noise profile.
    pub pacer: EgressPacer,
}

impl std::fmt::Debug for McpWriteContext<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("McpWriteContext")
            .field("workspace", &self.workspace)
            .field("has_repo", &self.repo.is_some())
            .field("has_verifier", &self.verifier.is_some())
            .field("has_tools", &self.tools.is_some())
            .field("allow_active", &self.allow_active)
            .finish_non_exhaustive()
    }
}

/// What one call wants to do, as far as policy is concerned.
#[derive(Default)]
struct HttpParts {
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl HttpParts {
    fn of(req: &ReplayRequest) -> Self {
        Self {
            headers: req
                .headers
                .iter()
                .map(|(n, v)| (n.to_string(), v.to_string()))
                .collect(),
            body: req.body.clone(),
        }
    }
}

struct Intent {
    /// The headers and body the request carries; a method override in either raises its class.
    parts: HttpParts,
    risk: ActionRisk,
    /// The network target, when the call sends a request.
    url: Option<String>,
    /// Short description used for approval rules and the audit trail.
    subject: String,
}

type IntentFn = for<'a> fn(&McpWriteContext<'a>, &Value) -> Result<Intent, String>;
type CallFn = for<'a> fn(&'a McpWriteContext<'a>, &'a Value, &'a ScopePolicy) -> ToolFuture<'a>;

/// One entry of the table behind `tools/list` and `tools/call`.
struct WriteTool {
    name: &'static str,
    description: &'static str,
    schema: fn() -> Value,
    /// Reaches the target or changes the workspace; an agent host asks the operator first.
    mutating: bool,
    /// Listed and callable only while a [`PocVerifier`] is attached.
    needs_verifier: bool,
    intent: IntentFn,
    call: CallFn,
}

/// Every tool of this module. `tools/list` and `tools/call` both read this table.
static WRITE_TOOLS: &[WriteTool] = &[
    WriteTool {
        name: "send_http",
        description: "Send one HTTP request to an in-scope target and record it in History. \
                      Methods other than GET, HEAD and OPTIONS need an approval rule; a refused \
                      call returns the reason. Redirects are not followed unless asked; only GET, HEAD and OPTIONS \
                      follow them, and only while they stay in scope.",
        schema: send_http_schema,
        mutating: true,
        needs_verifier: false,
        intent: send_http_intent,
        call: |ctx, args, policy| Box::pin(send_http(ctx, args, policy)),
    },
    WriteTool {
        name: "repeat_request",
        description: "Replay a History item with edits (method, url, headers, body). The edited \
                      request is scope-checked, not only the original. The new exchange is \
                      recorded and compared with the old one.",
        schema: repeat_request_schema,
        mutating: true,
        needs_verifier: false,
        intent: repeat_request_intent,
        call: |ctx, args, policy| Box::pin(repeat_request(ctx, args, policy)),
    },
    WriteTool {
        name: "run_plugin_action",
        description: "Run one action of a plugin installed in this workspace inside its sandbox. \
                      Targets are scope-checked and the run needs an approval rule.",
        schema: run_plugin_action_schema,
        mutating: true,
        needs_verifier: false,
        intent: run_plugin_action_intent,
        call: |ctx, args, policy| Box::pin(run_plugin_action(ctx, args, policy)),
    },
    WriteTool {
        name: "source_list",
        description: "List files of the workspace's source folder, optionally under one folder.",
        schema: source_list_schema,
        mutating: false,
        needs_verifier: false,
        intent: source_intent,
        call: |ctx, args, _| Box::pin(std::future::ready(source_list(ctx, args))),
    },
    WriteTool {
        name: "source_read",
        description: "Read a file of the workspace's source folder, optionally a line range. \
                      Paths outside the folder are refused.",
        schema: source_read_schema,
        mutating: false,
        needs_verifier: false,
        intent: source_intent,
        call: |ctx, args, _| Box::pin(std::future::ready(source_read(ctx, args))),
    },
    WriteTool {
        name: "source_grep",
        description: "Search the workspace's source folder for a regular expression and return \
                      file:line:text hits.",
        schema: source_grep_schema,
        mutating: false,
        needs_verifier: false,
        intent: source_intent,
        call: |ctx, args, _| Box::pin(std::future::ready(source_grep(ctx, args))),
    },
    WriteTool {
        name: "record_finding",
        description: "Record a finding as a candidate with its evidence (History IDs or \
                      file:line) and what would show it is a false positive. A finding is never \
                      confirmed by this tool.",
        schema: record_finding_schema,
        mutating: true,
        needs_verifier: false,
        intent: record_finding_intent,
        call: |ctx, args, _| Box::pin(std::future::ready(record_finding(ctx, args))),
    },
    WriteTool {
        name: "verify_poc",
        description: "Submit a finding to the workspace's proof gate. The gate checks the cited \
                      evidence, then sends the attack request, a control request and a replay of \
                      the attack, and stores the finding as verified (L3) or dismissed with the \
                      reason. Severity is computed from the CVSS metrics.",
        schema: verify_poc_schema,
        mutating: true,
        needs_verifier: true,
        intent: verify_poc_intent,
        call: |ctx, args, policy| Box::pin(verify_poc(ctx, args, policy)),
    },
];

fn offered<'t>(ctx: &McpWriteContext<'_>, tool: &'t WriteTool) -> Option<&'t WriteTool> {
    (!tool.needs_verifier || ctx.verifier.is_some()).then_some(tool)
}

/// The `tools/list` entries of the tools this server offers.
#[must_use]
pub fn write_tool_descriptors(ctx: &McpWriteContext<'_>) -> Vec<Value> {
    let mut tools = built_in_descriptors(ctx);
    tools.extend(exposed_registry_tools(ctx).into_iter().map(|d| {
        json!({
            "name": d.name,
            "description": d.description,
            "inputSchema": d.input_schema,
        })
    }));
    tools
}

fn built_in_descriptors(ctx: &McpWriteContext<'_>) -> Vec<Value> {
    WRITE_TOOLS
        .iter()
        .filter_map(|t| offered(ctx, t))
        .map(|t| {
            let schema = match ctx.verifier {
                Some(v) if t.needs_verifier => v.schema(),
                _ => (t.schema)(),
            };
            json!({
                "name": t.name,
                "description": t.description,
                "inputSchema": schema,
            })
        })
        .collect()
}

/// Whether a tool call from an agent host (`send_http`, `mcp__penta__send_http`) reaches the
/// target or changes the workspace, so the host should ask the operator before it runs. The
/// server's own authorize step decides either way; this only drives the prompt.
#[must_use]
pub fn is_write_tool(name: &str) -> bool {
    WRITE_TOOLS.iter().any(|t| {
        t.mutating
            && (name == t.name
                || name
                    .strip_suffix(t.name)
                    .is_some_and(|prefix| prefix.ends_with("__")))
    })
}

/// The read-only tools of `penta mcp serve` that live outside this module.
const WORKSPACE_READ_TOOLS: &[&str] = &[
    "list_assets",
    "query_traffic",
    "list_findings",
    "query_binary_re",
    "get_workspace_summary",
];

/// Whether `name` is a tool of `penta mcp serve` that only reads the workspace or the source
/// folder. Tools this server does not know, `re_*` included, are not read tools.
#[must_use]
pub fn is_read_tool(name: &str) -> bool {
    WORKSPACE_READ_TOOLS.contains(&name)
        || WRITE_TOOLS.iter().any(|t| !t.mutating && t.name == name)
}

/// Run `name` after the authorize step. `None` when this server offers no such tool, so the
/// caller can answer "unknown tool"; otherwise a complete MCP tool result, refusals included.
pub async fn call_write_tool(
    ctx: &McpWriteContext<'_>,
    name: &str,
    arguments: Option<&Value>,
) -> Option<Value> {
    let empty = json!({});
    let args = arguments.unwrap_or(&empty);
    let Some(tool) = WRITE_TOOLS
        .iter()
        .find(|t| t.name == name)
        .and_then(|t| offered(ctx, t))
    else {
        return call_registry_tool(ctx, name, args).await;
    };
    let outcome = run(ctx, tool, args).await;
    Some(match outcome {
        Ok(value) => text_result(&value, false),
        Err(reason) => text_result(&Value::String(scrub_sensitive_text(&reason)), true),
    })
}

/// The registry tools this server lists: sorted by name, and without `allow_active` only the
/// passive ones that touch neither a target nor the workspace.
fn exposed_registry_tools(ctx: &McpWriteContext<'_>) -> Vec<ToolDescriptor> {
    let Some(host) = ctx.tools else {
        return Vec::new();
    };
    let mut tools: Vec<ToolDescriptor> = host
        .descriptors()
        .into_iter()
        .filter(|d| {
            ctx.allow_active || (d.effect.risk == ActionRisk::Passive && d.effect.reads_only())
        })
        .filter(|d| !WRITE_TOOLS.iter().any(|w| w.name == d.name))
        .collect();
    tools.sort_by(|a, b| a.name.cmp(&b.name));
    tools
}

/// The authorize step of a registry tool. Stored approval rules are read first and a Deny
/// rule refuses the call whatever else would allow it. A tool that only reads then runs; any
/// other needs an engagement in force, passes its effect class through the engagement's rules,
/// and needs an Allow rule when those ask (no operator is attached). Returns the scope the call
/// runs under and whether a rule approved it.
fn authorize_registry(
    ctx: &McpWriteContext<'_>,
    descriptor: &ToolDescriptor,
    args: &Value,
) -> Result<(ScopePolicy, bool), String> {
    let name = &descriptor.name;
    let policy =
        (ctx.scope)().map_err(|e| format!("{name}: scope policy unavailable ({e}); refused"))?;
    let rules = load_rules(ctx.store)?;
    // Rules match the whole subject; only the audit row cuts it.
    let subject = rule_subject(descriptor, args);
    let rule = evaluate_tool_call_rules(name, &subject, &rules);
    let audit = |decision: &str| -> Result<(), String> {
        let cut: String = subject.chars().take(AUDIT_SUMMARY_CHARS).collect();
        ctx.store
            .record_approval(
                now_ms(),
                &scrub_sensitive_text(&format!("mcp {cut}")),
                risk_label(descriptor.effect.risk),
                decision,
                AUDIT_ACTOR,
            )
            .map(|_| ())
            .map_err(|e| format!("{name}: audit trail write failed ({e}); refused"))
    };
    if let Some(m) = rule
        .as_ref()
        .filter(|m| m.action == ApprovalRuleAction::Deny)
    {
        audit("deny")?;
        return Err(format!("refused: {}", m.reason));
    }
    let refusal = preflight(descriptor, args, &policy, false).err();
    if let Some(ToolError::PolicyDenied(reason)) = &refusal {
        if !descriptor.effect.reads_only() {
            audit("deny")?;
        }
        return Err(format!("refused: {reason}"));
    }
    if descriptor.effect.reads_only() {
        return Ok((policy, false));
    }
    let engagement = (ctx.engagement)()
        .map_err(|e| format!("the engagement record could not be read ({e}); refused"))?
        .ok_or_else(|| format!("no engagement record: {ENGAGEMENT_HINT}"))?;
    engagement
        .check_active(now_ms())
        .map_err(|e| format!("the engagement does not allow this now ({e}). {ENGAGEMENT_HINT}"))?;
    let lines = argument_lines(args);
    let effect = evaluate_effect(
        &ToolAction::Native {
            tool: name,
            class: descriptor.effect.class,
            lines: &lines,
        },
        &engagement.rules.effects,
        &policy,
    );
    if effect.action == EffectAction::Block {
        audit("deny")?;
        return Err(format!("refused: {}", effect.reason));
    }
    let mut reason = effect.reason.clone();
    let mut ask = effect.action == EffectAction::Ask;
    if let Some(ToolError::ApprovalRequired(why)) = &refusal {
        ask = true;
        reason.clone_from(why);
    }
    let allowed = rule
        .as_ref()
        .is_some_and(|m| m.action == ApprovalRuleAction::Allow);
    if ask && !allowed {
        audit("ask")?;
        return Err(format!(
            "refused: {reason}; no approval rule allows it and no operator is attached to this server"
        ));
    }
    audit(if effect.action == EffectAction::Warn {
        "warn"
    } else {
        "allow"
    })?;
    Ok((policy, ask && allowed))
}

/// Run a registry tool the server exposes. `None` when it is unknown or not exposed, so the
/// caller answers "unknown tool".
async fn call_registry_tool(ctx: &McpWriteContext<'_>, name: &str, args: &Value) -> Option<Value> {
    let host = ctx.tools?;
    let descriptor = exposed_registry_tools(ctx)
        .into_iter()
        .find(|d| d.name == name)?;
    let result = async {
        let (policy, approved) = authorize_registry(ctx, &descriptor, args)?;
        let effects = engagement_effects(ctx);
        let tool_cx = ToolCx {
            policy: &policy,
            store: ctx.store,
            blobs: ctx.blobs,
            bus: None,
            pacer: &ctx.pacer,
            workspace: Some(&ctx.workspace),
            repo_root: ctx.repo.as_ref().map(ConfinedRepo::root_path),
            proxy_url: ctx.proxy_url.as_deref(),
            proxy_ca_spki: ctx.proxy_ca_spki.as_deref(),
            effects: &effects,
            approved,
            cancel: None,
            job_egress: ctx.job_egress.clone(),
        };
        host.call(name, args, &tool_cx)
            .await
            .map_err(|e| e.to_string())
    }
    .await;
    Some(match result {
        Ok(ToolOutput { text, is_error, .. }) => {
            let framed = framed_excerpt(name, &text).0;
            text_result(&Value::String(framed), is_error)
        }
        Err(reason) => text_result(&Value::String(scrub_sensitive_text(&reason)), true),
    })
}

fn text_result(value: &Value, is_error: bool) -> Value {
    let text = match value {
        Value::String(s) => s.clone(),
        other => serde_json::to_string(&scrub_mcp_export_value(other)).unwrap_or_default(),
    };
    let mut out = json!({ "content": [{ "type": "text", "text": text }] });
    if is_error {
        out["isError"] = Value::Bool(true);
    }
    out
}

async fn run(ctx: &McpWriteContext<'_>, tool: &WriteTool, args: &Value) -> Result<Value, String> {
    if !args.is_object() {
        return Err(format!("{}: arguments must be an object", tool.name));
    }
    let intent = (tool.intent)(ctx, args).map_err(|e| format!("{}: {e}", tool.name))?;
    let policy = authorize(ctx, tool, &intent)?;
    (tool.call)(ctx, args, &policy)
        .await
        .map_err(|e| format!("{}: {e}", tool.name))
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}

const fn risk_label(risk: ActionRisk) -> &'static str {
    match risk {
        ActionRisk::Passive => "passive",
        ActionRisk::Active => "active",
        ActionRisk::Intrusive => "intrusive",
    }
}

fn load_rules(store: &WorkspaceStore) -> Result<Vec<ApprovalRule>, String> {
    let rows = store.list_approval_rules().map_err(|e| e.to_string())?;
    Ok(rows
        .into_iter()
        .map(|r| ApprovalRule {
            match_kind: r.match_kind.parse().unwrap_or(ApprovalMatchKind::String),
            action: r.action.parse().unwrap_or(ApprovalRuleAction::Ask),
            id: r.id,
            name: r.name,
            enabled: r.enabled,
            pattern: r.pattern,
        })
        .collect())
}

/// The tools that send to a target or start a process; they need an engagement in force.
const ACTING_TOOLS: &[&str] = &[
    "send_http",
    "repeat_request",
    "run_plugin_action",
    "verify_poc",
];

const ENGAGEMENT_HINT: &str =
    "Set one with `penta engagement set` (who authorized the testing, what it covers, until when).";

/// What the engagement says about one call of an acting tool: a refusal, or whether the
/// request needs approval.
fn engagement_verdict(
    ctx: &McpWriteContext<'_>,
    tool: &WriteTool,
    intent: &Intent,
    policy: &ScopePolicy,
) -> Result<bool, String> {
    let engagement = (ctx.engagement)()
        .map_err(|e| format!("the engagement record could not be read ({e}); refused"))?
        .ok_or_else(|| format!("no engagement record: {ENGAGEMENT_HINT}"))?;
    engagement
        .check_active(now_ms())
        .map_err(|e| format!("the engagement does not allow this now ({e}). {ENGAGEMENT_HINT}"))?;
    let Some(method) = intent
        .url
        .as_ref()
        .filter(|_| tool.name != "run_plugin_action")
        .and_then(|_| intent.subject.split_whitespace().next())
    else {
        // A plugin's own effect class is judged where its command is planned.
        return Ok(false);
    };
    let url = intent.url.as_deref().unwrap_or_default();
    let verdict = evaluate_effect(
        &ToolAction::Http {
            method,
            url,
            headers: &intent.parts.headers,
            body: Some(&intent.parts.body),
        },
        &engagement.rules.effects,
        policy,
    );
    match verdict.action {
        EffectAction::Allow | EffectAction::Warn => Ok(false),
        EffectAction::Ask => Ok(true),
        EffectAction::Block => Err(verdict.reason),
    }
}

/// The effect rules a plugin action is planned under.
fn engagement_effects(ctx: &McpWriteContext<'_>) -> EffectRules {
    (ctx.engagement)()
        .ok()
        .flatten()
        .map(|e| e.rules.effects)
        .unwrap_or_default()
}

/// The one gate before every handler. Returns the scope the handler must reuse, or the reason
/// the call is refused. The decision is written to the audit trail before anything runs.
fn authorize(
    ctx: &McpWriteContext<'_>,
    tool: &WriteTool,
    intent: &Intent,
) -> Result<ScopePolicy, String> {
    authorize_phase(ctx, tool, intent, "")
}

/// [`authorize`] for one of several requests of a call; `phase` ("control", "replay") shows in
/// the audit row, while scope and approval rules see the request's own subject.
fn authorize_phase(
    ctx: &McpWriteContext<'_>,
    tool: &WriteTool,
    intent: &Intent,
    phase: &str,
) -> Result<ScopePolicy, String> {
    let policy = (ctx.scope)()
        .map_err(|e| format!("{}: scope policy unavailable ({e}); refused", tool.name))?;
    let scope = match &intent.url {
        Some(url) => policy.evaluate_url(url, intent.risk),
        None => policy.evaluate_action_risk(intent.risk, &intent.subject),
    };
    let mut approval_needed = intent.risk != ActionRisk::Passive;
    let mut engagement_refused = None;
    if ACTING_TOOLS.contains(&tool.name) {
        match engagement_verdict(ctx, tool, intent, &policy) {
            Ok(ask) => approval_needed |= ask,
            Err(reason) => engagement_refused = Some(reason),
        }
    }
    let mut verdict: Result<(), (&'static str, String)> = match scope {
        PolicyDecision::Allow => Ok(()),
        PolicyDecision::Deny { reason } => Err(("deny", reason)),
        PolicyDecision::RequireApproval { reason } => {
            approval_needed = true;
            Err(("ask", reason))
        }
    };
    if let Some(reason) = engagement_refused
        && !matches!(verdict, Err(("deny", _)))
    {
        verdict = Err(("deny", reason));
    }
    if verdict.is_ok() || matches!(verdict, Err(("ask", _))) {
        match load_rules(ctx.store) {
            Err(e) => {
                verdict = Err((
                    "ask",
                    format!("approval rules could not be read ({e}); refused"),
                ));
            }
            Ok(rules) => match evaluate_tool_call_rules(tool.name, &intent.subject, &rules) {
                Some(m) if m.action == ApprovalRuleAction::Deny => {
                    verdict = Err(("deny", m.reason));
                }
                Some(m) if m.action == ApprovalRuleAction::Allow => verdict = Ok(()),
                Some(m) => verdict = Err(("ask", m.reason)),
                None if approval_needed => {
                    let why = match verdict {
                        Err((_, reason)) => reason,
                        Ok(()) => format!(
                            "{} action '{}' requires operator approval",
                            risk_label(intent.risk),
                            intent.subject
                        ),
                    };
                    verdict = Err((
                        "ask",
                        format!(
                            "{why}; no approval rule allows it and no operator is attached to this server"
                        ),
                    ));
                }
                None => {}
            },
        }
    }
    let decision = match &verdict {
        Ok(()) => "allow",
        Err((label, _)) => label,
    };
    let phase = if phase.is_empty() {
        String::new()
    } else {
        format!(" [{phase}]")
    };
    let summary: String =
        scrub_sensitive_text(&format!("mcp {}{phase}: {}", tool.name, intent.subject))
            .chars()
            .take(AUDIT_SUMMARY_CHARS)
            .collect();
    ctx.store
        .record_approval(
            now_ms(),
            &summary,
            risk_label(intent.risk),
            decision,
            AUDIT_ACTOR,
        )
        .map_err(|e| format!("{}: audit trail write failed ({e}); refused", tool.name))?;
    match verdict {
        Ok(()) => Ok(policy),
        Err((_, reason)) => Err(format!("refused: {reason}")),
    }
}

// ---------------------------------------------------------------------------
// Argument helpers
// ---------------------------------------------------------------------------

fn str_arg<'v>(args: &'v Value, key: &str) -> Result<&'v str, String> {
    args.get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("'{key}' is required and must be a string"))
}

fn opt_str_arg<'v>(args: &'v Value, key: &str) -> Result<Option<&'v str>, String> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s)),
        Some(_) => Err(format!("'{key}' must be a string")),
    }
}

fn opt_usize_arg(args: &Value, key: &str, default: usize, max: usize) -> Result<usize, String> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(default),
        Some(v) => v
            .as_u64()
            .map(|n| usize::try_from(n).unwrap_or(max).clamp(1, max))
            .ok_or_else(|| format!("'{key}' must be a positive integer")),
    }
}

fn clean_header_text(s: &str) -> bool {
    !s.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0)
}

fn headers_arg(args: &Value, key: &str) -> Result<Vec<(String, String)>, String> {
    let Some(raw) = args.get(key).filter(|v| !v.is_null()) else {
        return Ok(Vec::new());
    };
    let map = raw
        .as_object()
        .ok_or_else(|| format!("'{key}' must be an object of header name to value"))?;
    map.iter()
        .map(|(k, v)| {
            let value = v
                .as_str()
                .ok_or_else(|| format!("header '{k}' must be a string"))?;
            if k.is_empty() || !clean_header_text(k) || !clean_header_text(value) {
                return Err(format!("header '{k}' contains a forbidden character"));
            }
            Ok((k.clone(), value.to_string()))
        })
        .collect::<Result<Vec<_>, _>>()
        .map(|all| {
            all.into_iter()
                .filter(|(name, _)| !is_framing_header(name))
                .collect()
        })
}

/// Headers the replay engine computes itself. A caller cannot set them: a changed `Host` would
/// reach another virtual host behind an in-scope address.
fn is_framing_header(name: &str) -> bool {
    ["host", "content-length", "transfer-encoding", "connection"]
        .iter()
        .any(|framing| name.eq_ignore_ascii_case(framing))
}

/// The URL as scope and approval rules both see it: parsed, with the host lower-cased, dot
/// segments resolved, default port dropped and percent-escapes of unreserved characters
/// decoded. The request is sent to this form too, so what was checked is what goes out.
fn canonical_url(raw: &str) -> Result<String, String> {
    let mut parsed = url::Url::parse(raw.trim())
        .map_err(|e| format!("'{}' is not a valid URL: {e}", raw.trim()))?;
    let path = parsed.path().as_bytes();
    let mut decoded = String::with_capacity(path.len());
    let mut i = 0;
    while i < path.len() {
        let unreserved =
            |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~');
        if path[i] == b'%'
            && let Some(hex) = path.get(i + 1..i + 3)
            && let Ok(byte) = u8::from_str_radix(&String::from_utf8_lossy(hex), 16)
        {
            if unreserved(byte) {
                decoded.push(char::from(byte));
            } else {
                decoded.push('%');
                decoded.push_str(&String::from_utf8_lossy(hex).to_ascii_uppercase());
            }
            i += 3;
        } else {
            decoded.push(char::from(path[i]));
            i += 1;
        }
    }
    parsed.set_path(&decoded);
    Ok(parsed.to_string())
}

fn method_arg(args: &Value) -> Result<String, String> {
    let method = opt_str_arg(args, "method")?.unwrap_or("GET").trim();
    if method.is_empty() || !method.bytes().all(|b| b.is_ascii_alphabetic()) {
        return Err(format!("'{method}' is not a valid HTTP method"));
    }
    Ok(method.to_ascii_uppercase())
}

fn body_arg(args: &Value) -> Result<Vec<u8>, String> {
    let Some(body) = opt_str_arg(args, "body")? else {
        return Ok(Vec::new());
    };
    let bytes = match opt_str_arg(args, "body_encoding")?.unwrap_or("utf8") {
        "utf8" => body.as_bytes().to_vec(),
        "base64" => base64::engine::general_purpose::STANDARD
            .decode(body)
            .map_err(|e| format!("'body' is not valid base64: {e}"))?,
        other => return Err(format!("unknown body_encoding '{other}'")),
    };
    if bytes.len() > MAX_REQUEST_BODY_BYTES {
        return Err(format!(
            "request body exceeds {MAX_REQUEST_BODY_BYTES} bytes"
        ));
    }
    Ok(bytes)
}

fn truncate_chars(text: &str, max: usize) -> String {
    text.chars().take(max).collect()
}

fn truncate_bytes(text: &str, max: usize) -> (&str, bool) {
    if text.len() <= max {
        return (text, false);
    }
    let mut end = max;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    (&text[..end], true)
}

fn http_subject(method: &str, url: &str) -> String {
    format!("{method} {url}")
}

// ---------------------------------------------------------------------------
// send_http / repeat_request
// ---------------------------------------------------------------------------

fn send_http_schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["url"],
        "properties": {
            "method": { "type": "string", "default": "GET" },
            "url": { "type": "string", "description": "Absolute http(s) URL of an in-scope target." },
            "headers": { "type": "object", "additionalProperties": { "type": "string" } },
            "body": { "type": "string" },
            "body_encoding": { "type": "string", "enum": ["utf8", "base64"], "default": "utf8" },
            "follow_redirects": { "type": "boolean", "default": false }
        }
    })
}

fn parse_send_http(args: &Value) -> Result<ReplayRequest, String> {
    Ok(ReplayRequest {
        method: method_arg(args)?,
        url: canonical_url(str_arg(args, "url")?)?,
        headers: headers_arg(args, "headers")?.into_iter().collect(),
        body: body_arg(args)?,
    })
}

fn send_http_intent(_: &McpWriteContext<'_>, args: &Value) -> Result<Intent, String> {
    let req = parse_send_http(args)?;
    Ok(Intent {
        parts: HttpParts::of(&req),
        risk: ActionRisk::from_http_method(&req.method),
        subject: http_subject(&req.method, &req.url),
        url: Some(req.url),
    })
}

async fn send_http(
    ctx: &McpWriteContext<'_>,
    args: &Value,
    policy: &ScopePolicy,
) -> Result<Value, String> {
    let req = parse_send_http(args)?;
    let follow = args
        .get("follow_redirects")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let (last, hops) = send_recorded(ctx, policy, &req, follow).await?;
    Ok(response_json(&last, &hops))
}

/// Send `req` through the proxy's replay engine, which checks scope again, pins the address at
/// dial time and records every hop in History. Returns the last response and the traffic IDs of
/// all hops.
async fn send_recorded(
    ctx: &McpWriteContext<'_>,
    policy: &ScopePolicy,
    req: &ReplayRequest,
    follow: bool,
) -> Result<(ReplayResponse, Vec<i64>), String> {
    // Only a passive request follows redirects. A 307 or 308 resends the method and body to a
    // URL nobody authorized, so a request that needed approval stops at its 3xx.
    let follow = follow && ActionRisk::from_http_method(&req.method) == ActionRisk::Passive;
    let options = || ReplayOptions {
        blobs: ctx.blobs,
        actor_label: AUDIT_ACTOR,
        tool_source: ToolSource::Agent,
        ..ReplayOptions::default()
    };
    let mut current = req.clone();
    let mut last = replay_with_options(&current, policy, ctx.store, options())
        .await
        .map_err(|e| e.to_string())?;
    let mut ids = vec![last.traffic_id];
    let send_tool = WRITE_TOOLS.iter().find(|t| t.name == "send_http");
    while follow && ids.len() <= MAX_REDIRECT_FOLLOW {
        let (Some(tool), Some(next)) = (send_tool, redirect_hop(&current, &last)) else {
            break;
        };
        // Each hop is its own call: scope, deny rules and the audit trail see its URL. A hop
        // that is refused ends the chain at the 3xx that pointed to it.
        let intent = Intent {
            parts: HttpParts::of(&next),
            risk: ActionRisk::from_http_method(&next.method),
            subject: http_subject(&next.method, &next.url),
            url: Some(next.url.clone()),
        };
        if authorize(ctx, tool, &intent).is_err() {
            break;
        }
        last = replay_with_options(&next, policy, ctx.store, options())
            .await
            .map_err(|e| e.to_string())?;
        ids.push(last.traffic_id);
        current = next;
    }
    Ok((last, ids))
}

/// The request a passive request's redirect asks for: the `Location` resolved against the
/// current URL and normalized, with no body. A `303` becomes a GET. Headers are carried only
/// to the same origin, so credentials never follow a redirect to another host.
fn redirect_hop(current: &ReplayRequest, response: &ReplayResponse) -> Option<ReplayRequest> {
    if !matches!(response.status_code, 301 | 302 | 303 | 307 | 308) {
        return None;
    }
    let location = response.headers.get("location")?;
    let base = url::Url::parse(&current.url).ok()?;
    let target = base.join(location.trim()).ok()?;
    let method = if response.status_code == 303 && !current.method.eq_ignore_ascii_case("HEAD") {
        "GET".to_string()
    } else {
        current.method.clone()
    };
    let headers = if target.origin() == base.origin() {
        current.headers.clone()
    } else {
        HeaderList::default()
    };
    Some(ReplayRequest {
        method,
        url: canonical_url(target.as_str()).ok()?,
        headers,
        body: Vec::new(),
    })
}

fn headers_object(headers: &HeaderList) -> Value {
    let mut joined: BTreeMap<String, String> = BTreeMap::new();
    for (name, value) in headers {
        joined
            .entry(name.to_ascii_lowercase())
            .and_modify(|v| {
                v.push_str(", ");
                v.push_str(value);
            })
            .or_insert_with(|| value.to_string());
    }
    json!(joined)
}

fn framed_excerpt(source: &str, text: &str) -> (String, bool) {
    let (cut, truncated) = truncate_bytes(text, MAX_BODY_EXCERPT_BYTES);
    let framed = frame_untrusted_output(&generate_run_nonce(), source, &scrub_sensitive_text(cut));
    (framed, truncated)
}

fn response_json(resp: &ReplayResponse, hops: &[i64]) -> Value {
    let (body, truncated) = framed_excerpt("http_response_body", &resp.body_utf8);
    json!({
        "traffic_id": resp.traffic_id,
        "status_code": resp.status_code,
        "headers": headers_object(&resp.headers),
        "body": body,
        "body_truncated": truncated,
        "body_bytes": resp.body.len(),
        "duration_ms": resp.duration_ms,
        "hop_traffic_ids": hops,
    })
}

fn record_url(record: &TrafficRecord) -> String {
    let scheme = match record.scheme {
        TrafficScheme::Https => "https",
        TrafficScheme::Http => "http",
        TrafficScheme::Unknown if record.host.ends_with(":443") => "https",
        TrafficScheme::Unknown => "http",
    };
    format!("{scheme}://{}{}", record.host, record.path)
}

fn repeat_request_schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["traffic_id"],
        "properties": {
            "traffic_id": { "type": "integer", "minimum": 1 },
            "edits": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "method": { "type": "string" },
                    "url": { "type": "string" },
                    "set_headers": { "type": "object", "additionalProperties": { "type": "string" } },
                    "remove_headers": { "type": "array", "items": { "type": "string" } },
                    "body": { "type": "string" },
                    "body_encoding": { "type": "string", "enum": ["utf8", "base64"], "default": "utf8" }
                }
            },
            "follow_redirects": { "type": "boolean", "default": false }
        }
    })
}

/// The request of History item `traffic_id` with the edits applied, and the item itself.
fn build_repeat(
    ctx: &McpWriteContext<'_>,
    args: &Value,
) -> Result<(ReplayRequest, TrafficRecord), String> {
    let id = args
        .get("traffic_id")
        .and_then(Value::as_i64)
        .ok_or("'traffic_id' is required and must be an integer")?;
    let record = ctx
        .store
        .get_traffic_by_id(id)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("no History item with id {id}"))?;
    let empty = json!({});
    let edits = args.get("edits").filter(|v| !v.is_null()).unwrap_or(&empty);
    if !edits.is_object() {
        return Err("'edits' must be an object".to_string());
    }
    let mut headers = HeaderList::from_json(&record.request_headers_json).unwrap_or_default();
    let raw_body = match (&record.request_blob_hash, ctx.blobs) {
        (Some(hash), Some(blobs)) => blobs.get(hash).map_err(|e| e.to_string())?,
        _ => Vec::new(),
    };
    let mut body = proxy::encoding::decode_body_for_text(
        headers.get_joined("content-encoding").as_deref(),
        &raw_body,
    )
    .into_bytes();
    // The engine frames the request itself; the originals would contradict a changed body.
    for framing in [
        "host",
        "content-length",
        "transfer-encoding",
        "connection",
        "content-encoding",
    ] {
        headers.remove(framing);
    }
    for name in edits
        .get("remove_headers")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let name = name.as_str().ok_or("'remove_headers' must hold strings")?;
        headers.remove(name);
    }
    for (name, value) in headers_arg(edits, "set_headers")? {
        headers.set(&name, value);
    }
    if edits.get("body").is_some_and(|v| !v.is_null()) {
        body = body_arg(edits)?;
    }
    let method = match edits.get("method") {
        Some(Value::Null) | None => record.method.to_ascii_uppercase(),
        Some(_) => method_arg(edits)?,
    };
    let url = canonical_url(opt_str_arg(edits, "url")?.unwrap_or(&record_url(&record)))?;
    Ok((
        ReplayRequest {
            method,
            url,
            headers,
            body,
        },
        record,
    ))
}

fn repeat_request_intent(ctx: &McpWriteContext<'_>, args: &Value) -> Result<Intent, String> {
    let (req, _) = build_repeat(ctx, args)?;
    Ok(Intent {
        parts: HttpParts::of(&req),
        risk: ActionRisk::from_http_method(&req.method),
        subject: http_subject(&req.method, &req.url),
        url: Some(req.url),
    })
}

async fn repeat_request(
    ctx: &McpWriteContext<'_>,
    args: &Value,
    policy: &ScopePolicy,
) -> Result<Value, String> {
    let (req, original) = build_repeat(ctx, args)?;
    let follow = args
        .get("follow_redirects")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let original_bytes = match (&original.response_blob_hash, ctx.blobs) {
        (Some(hash), Some(blobs)) => blobs.get(hash).ok().map(|b| b.len()),
        _ => None,
    };
    let (last, hops) = send_recorded(ctx, policy, &req, follow).await?;
    let mut out = response_json(&last, &hops);
    out["original"] = json!({
        "traffic_id": original.id,
        "status_code": original.status_code,
        "response_bytes": original_bytes,
    });
    out["diff"] = json!({
        "status_changed": original.status_code != last.status_code,
        "response_bytes_delta": original_bytes
            .and_then(|o| i64::try_from(o).ok())
            .zip(i64::try_from(last.body.len()).ok())
            .map(|(old, new)| new - old),
    });
    Ok(out)
}

// ---------------------------------------------------------------------------
// run_plugin_action
// ---------------------------------------------------------------------------

fn run_plugin_action_schema() -> Value {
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

fn load_installed_manifest(
    ctx: &McpWriteContext<'_>,
    plugin: &str,
) -> Result<PluginManifest, String> {
    let valid = !plugin.is_empty()
        && plugin.len() <= 96
        && plugin
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !plugin.starts_with('-');
    if !valid {
        return Err(format!("'{plugin}' is not a plugin id"));
    }
    let dir = ctx.workspace.join("plugins").join(plugin);
    let (manifest, _) = PluginManifest::load_from_dir(&dir)
        .map_err(|e| format!("plugin '{plugin}' is not installed in this workspace ({e})"))?;
    if manifest.id != plugin {
        return Err(format!(
            "plugin folder '{plugin}' holds the manifest of '{}'",
            manifest.id
        ));
    }
    Ok(manifest)
}

fn param_values(args: &Value) -> Result<BTreeMap<String, ParamValue>, String> {
    let Some(raw) = args.get("args").filter(|v| !v.is_null()) else {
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

fn run_plugin_action_intent(ctx: &McpWriteContext<'_>, args: &Value) -> Result<Intent, String> {
    let plugin = str_arg(args, "plugin")?;
    let action = str_arg(args, "action")?;
    let manifest = load_installed_manifest(ctx, plugin)?;
    let declared = manifest
        .actions
        .iter()
        .find(|a| a.name == action)
        .ok_or_else(|| format!("plugin '{plugin}' has no action '{action}'"))?;
    // A plugin starts a process or a container, so it is never a passive action.
    Ok(Intent {
        parts: HttpParts::default(),
        risk: declared.risk.max(ActionRisk::Active),
        url: None,
        subject: format!("plugin {plugin} {action}"),
    })
}

async fn run_plugin_action(
    ctx: &McpWriteContext<'_>,
    args: &Value,
    policy: &ScopePolicy,
) -> Result<Value, String> {
    let plugin = str_arg(args, "plugin")?;
    let action = str_arg(args, "action")?;
    let manifest = load_installed_manifest(ctx, plugin)?;
    let values = param_values(args)?;
    let text_values: BTreeMap<String, String> = values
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
    let limits = RunLimits {
        timeout_secs: PLUGIN_RUN_TIMEOUT_SECS,
        max_output_bytes: PLUGIN_RUN_OUTPUT_BYTES,
    };
    let noop: policy::OutputCallback = std::sync::Arc::new(|_, _| {});
    // Nothing cancels a run from here; the time limit stops it.
    let (_keep_open, cancel) = watch::channel(false);
    let refuse = |e: crate::runner::RunnerError| e.to_string();
    let result = match manifest.runtime.tier {
        3 => {
            let run_name = format!("mcp-{}", now_ms());
            let dirs = RunDirs::prepare(&ctx.workspace, &manifest, &run_name).map_err(refuse)?;
            let plan = plan_host_action(
                &manifest,
                action,
                &values,
                &dirs,
                policy,
                &engagement_effects(ctx),
                false,
            )
            .map_err(refuse)?;
            let env =
                resolve_plugin_env(&manifest, action, &values, &BTreeMap::new()).map_err(refuse)?;
            let proxy = (plan.network == "proxy_required")
                .then(|| ctx.proxy_url.clone())
                .flatten();
            let outcome = run_host_plan(&plan, env, proxy.as_deref(), None, limits, noop, cancel)
                .await
                .map_err(refuse)?;
            outcome_json(&plan.command_line(), outcome)
        }
        2 => {
            let run_name = format!("mcp-{}", now_ms());
            let dirs = RunDirs::prepare(&ctx.workspace, &manifest, &run_name).map_err(refuse)?;
            let rendered =
                render_and_gate_action_args(&manifest, action, &text_values, policy, false)
                    .map_err(refuse)?;
            let name = container_name_for(&manifest.id, &run_name);
            let argv =
                build_tier2_run_argv(&manifest, &rendered, &ctx.workspace, &dirs.run_dir, &name)
                    .map_err(refuse)?;
            let client = match &ctx.docker {
                Some(client) => client.clone(),
                None => DockerClient::prepare().await.map_err(refuse)?,
            };
            let outcome = run_tier2_job(
                &argv,
                &name,
                &client,
                &BTreeMap::new(),
                &dirs.run_dir,
                limits,
                noop,
                cancel,
            )
            .await
            .map_err(refuse)?;
            outcome_json(&format!("container {name}"), outcome)
        }
        tier => {
            return Err(format!(
                "tier {tier} plugins run from the desktop app only; this server runs tier 2 and 3 plugins"
            ));
        }
    };
    Ok(result)
}

fn outcome_json(command: &str, outcome: StreamedOutcome) -> Value {
    match outcome {
        StreamedOutcome::Exited(o) => {
            let (stdout, _) = truncate_bytes(&o.stdout, MAX_BODY_EXCERPT_BYTES);
            let (stderr, _) = truncate_bytes(&o.stderr, MAX_BODY_EXCERPT_BYTES);
            let nonce = generate_run_nonce();
            json!({
                "command": command,
                "exit_code": o.exit_code,
                "duration_ms": o.duration_ms,
                "output_truncated": o.truncated,
                "stdout": frame_untrusted_output(&nonce, "plugin_stdout", &scrub_sensitive_text(stdout)),
                "stderr": frame_untrusted_output(&nonce, "plugin_stderr", &scrub_sensitive_text(stderr)),
            })
        }
        StreamedOutcome::Cancelled { duration_ms } => {
            json!({ "command": command, "cancelled": true, "duration_ms": duration_ms })
        }
    }
}

// ---------------------------------------------------------------------------
// source_list / source_read / source_grep
// ---------------------------------------------------------------------------

fn source_intent(_: &McpWriteContext<'_>, args: &Value) -> Result<Intent, String> {
    let subject = ["dir", "path", "pattern"]
        .iter()
        .find_map(|k| args.get(*k).and_then(Value::as_str))
        .unwrap_or("source folder");
    Ok(Intent {
        parts: HttpParts::default(),
        risk: ActionRisk::Passive,
        url: None,
        subject: format!("source {}", truncate_chars(subject, 120)),
    })
}

fn repo<'c>(ctx: &'c McpWriteContext<'_>) -> Result<&'c ConfinedRepo, String> {
    ctx.repo
        .as_ref()
        .ok_or_else(|| "this workspace has no source folder set".to_string())
}

fn source_list_schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "properties": {
            "dir": { "type": "string", "description": "Folder relative to the source root." },
            "max": { "type": "integer", "minimum": 1, "maximum": MAX_SOURCE_LIST, "default": DEFAULT_SOURCE_LIST }
        }
    })
}

fn source_list(ctx: &McpWriteContext<'_>, args: &Value) -> Result<Value, String> {
    let repo = repo(ctx)?;
    let max = opt_usize_arg(args, "max", DEFAULT_SOURCE_LIST, MAX_SOURCE_LIST)?;
    let prefix = match opt_str_arg(args, "dir")?.map(|d| d.trim_end_matches('/')) {
        None | Some("" | ".") => String::new(),
        Some(dir) => {
            validate_confined_relative_path(std::path::Path::new(dir))
                .map_err(|e| e.to_string())?;
            format!("{dir}/")
        }
    };
    let all = repo
        .list_files(MAX_REPO_LIST_FILES)
        .map_err(|e| e.to_string())?;
    let mut files: Vec<&String> = all.iter().filter(|f| f.starts_with(&prefix)).collect();
    let total = files.len();
    files.truncate(max);
    Ok(json!({ "files": files, "total": total, "truncated": total > max }))
}

fn source_read_schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["path"],
        "properties": {
            "path": { "type": "string", "description": "File relative to the source root." },
            "start_line": { "type": "integer", "minimum": 1 },
            "end_line": { "type": "integer", "minimum": 1 }
        }
    })
}

fn source_read(ctx: &McpWriteContext<'_>, args: &Value) -> Result<Value, String> {
    let repo = repo(ctx)?;
    let path = str_arg(args, "path")?;
    let text = repo
        .read_file_to_string_with_limit(path, MAX_SOURCE_FILE_BYTES)
        .map_err(|e| e.to_string())?;
    let total = text.lines().count();
    let start = opt_usize_arg(args, "start_line", 1, usize::MAX)?;
    let end = opt_usize_arg(args, "end_line", total.max(1), usize::MAX)?;
    if start > end {
        return Err("'start_line' is after 'end_line'".to_string());
    }
    let slice: Vec<&str> = text.lines().skip(start - 1).take(end - start + 1).collect();
    let joined = slice.join("\n");
    let (cut, truncated) = truncate_bytes(&joined, MAX_SOURCE_READ_BYTES);
    Ok(json!({
        "path": path,
        "start_line": start,
        "end_line": start + slice.len().saturating_sub(1),
        "total_lines": total,
        "truncated": truncated,
        "text": scrub_sensitive_text(cut),
    }))
}

fn source_grep_schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["pattern"],
        "properties": {
            "pattern": { "type": "string", "description": "Regular expression." },
            "path_glob": { "type": "string", "description": "Limit to paths matching a glob such as src/**/*.rs." },
            "max_hits": { "type": "integer", "minimum": 1, "maximum": MAX_GREP_HITS, "default": DEFAULT_GREP_HITS }
        }
    })
}

/// A glob (`*` within a folder, `**` across folders, `?`) as an anchored regular expression.
fn glob_to_regex(glob: &str) -> Result<regex::Regex, String> {
    let mut out = String::from("^");
    let mut chars = glob.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '*' if chars.peek() == Some(&'*') => {
                chars.next();
                if chars.peek() == Some(&'/') {
                    chars.next();
                    out.push_str("(?:.*/)?");
                } else {
                    out.push_str(".*");
                }
            }
            '*' => out.push_str("[^/]*"),
            '?' => out.push_str("[^/]"),
            other => out.push_str(&regex::escape(&other.to_string())),
        }
    }
    out.push('$');
    RegexBuilder::new(&out)
        .size_limit(GREP_REGEX_SIZE_LIMIT)
        .build()
        .map_err(|e| format!("invalid path_glob: {e}"))
}

fn source_grep(ctx: &McpWriteContext<'_>, args: &Value) -> Result<Value, String> {
    let repo = repo(ctx)?;
    let pattern = str_arg(args, "pattern")?;
    let max_hits = opt_usize_arg(args, "max_hits", DEFAULT_GREP_HITS, MAX_GREP_HITS)?;
    let re = RegexBuilder::new(pattern)
        .size_limit(GREP_REGEX_SIZE_LIMIT)
        .build()
        .map_err(|e| format!("invalid pattern: {e}"))?;
    let glob = opt_str_arg(args, "path_glob")?
        .map(glob_to_regex)
        .transpose()?;
    let files = repo
        .list_files(MAX_REPO_LIST_FILES)
        .map_err(|e| e.to_string())?;
    let mut hits = Vec::new();
    let mut scanned: u64 = 0;
    let mut truncated = false;
    'files: for file in files
        .iter()
        .filter(|f| glob.as_ref().is_none_or(|g| g.is_match(f)))
    {
        let Ok(bytes) = repo.read_file_bytes_with_limit(file, MAX_SOURCE_FILE_BYTES) else {
            continue;
        };
        scanned = scanned.saturating_add(u64::try_from(bytes.len()).unwrap_or(u64::MAX));
        if scanned > MAX_GREP_SCAN_BYTES {
            truncated = true;
            break;
        }
        let Ok(text) = String::from_utf8(bytes) else {
            continue;
        };
        for (idx, line) in text.lines().enumerate() {
            if re.is_match(line) {
                if hits.len() >= max_hits {
                    truncated = true;
                    break 'files;
                }
                hits.push(format!(
                    "{file}:{}:{}",
                    idx + 1,
                    scrub_sensitive_text(&truncate_chars(line.trim(), MAX_GREP_LINE_CHARS))
                ));
            }
        }
    }
    Ok(json!({ "hits": hits, "truncated": truncated }))
}

// ---------------------------------------------------------------------------
// record_finding
// ---------------------------------------------------------------------------

fn record_finding_schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["title", "cwe", "severity", "summary", "evidence", "counterevidence"],
        "properties": {
            "title": { "type": "string", "maxLength": MAX_TITLE_CHARS },
            "cwe": { "type": "string", "pattern": "^CWE-[0-9]{1,5}$" },
            "severity": { "type": "string", "enum": ["info", "low", "medium", "high", "critical"] },
            "summary": { "type": "string", "maxLength": MAX_SUMMARY_CHARS },
            "evidence": {
                "type": "array",
                "minItems": 1,
                "maxItems": MAX_EVIDENCE_ITEMS,
                "items": {
                    "type": "object",
                    "additionalProperties": false,
                    "properties": {
                        "traffic_id": { "type": "integer", "minimum": 1 },
                        "file": { "type": "string" },
                        "line": { "type": "integer", "minimum": 1 }
                    }
                }
            },
            "counterevidence": {
                "type": "string",
                "maxLength": MAX_COUNTEREVIDENCE_CHARS,
                "description": "What would show this is a false positive, or the text 'none found'."
            }
        }
    })
}

fn record_finding_intent(_: &McpWriteContext<'_>, args: &Value) -> Result<Intent, String> {
    Ok(Intent {
        parts: HttpParts::default(),
        risk: ActionRisk::Passive,
        url: None,
        subject: format!(
            "record finding '{}'",
            truncate_chars(str_arg(args, "title")?, 80)
        ),
    })
}

enum Evidence {
    Traffic(i64),
    Source { file: String, line: usize },
}

fn parse_evidence(args: &Value) -> Result<Vec<Evidence>, String> {
    let items = args
        .get("evidence")
        .and_then(Value::as_array)
        .ok_or("'evidence' is required and must be a list")?;
    if items.is_empty() {
        return Err("at least one evidence item is required".to_string());
    }
    if items.len() > MAX_EVIDENCE_ITEMS {
        return Err(format!("at most {MAX_EVIDENCE_ITEMS} evidence items"));
    }
    items
        .iter()
        .map(|item| {
            match (
                item.get("traffic_id"),
                item.get("file").and_then(Value::as_str),
                item.get("line"),
            ) {
                (Some(id), None, None) => id
                    .as_i64()
                    .map(Evidence::Traffic)
                    .ok_or_else(|| "evidence 'traffic_id' must be an integer".to_string()),
                (None, Some(file), Some(line)) => line
                    .as_u64()
                    .and_then(|l| usize::try_from(l).ok())
                    .filter(|l| *l >= 1)
                    .map(|line| Evidence::Source {
                        file: file.to_string(),
                        line,
                    })
                    .ok_or_else(|| "evidence 'line' must be a positive integer".to_string()),
                _ => Err("each evidence item is either {traffic_id} or {file, line}".to_string()),
            }
        })
        .collect()
}

fn record_finding(ctx: &McpWriteContext<'_>, args: &Value) -> Result<Value, String> {
    let title = str_arg(args, "title")?.trim();
    if title.is_empty() || title.chars().count() > MAX_TITLE_CHARS {
        return Err(format!("'title' must be 1 to {MAX_TITLE_CHARS} characters"));
    }
    let cwe = str_arg(args, "cwe")?.trim().to_ascii_uppercase();
    let digits = cwe.strip_prefix("CWE-").unwrap_or("");
    if digits.is_empty() || digits.len() > 5 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err("'cwe' must look like CWE-79".to_string());
    }
    let severity = str_arg(args, "severity")?.trim().to_ascii_lowercase();
    if !["info", "low", "medium", "high", "critical"].contains(&severity.as_str()) {
        return Err("'severity' must be info, low, medium, high or critical".to_string());
    }
    let summary = str_arg(args, "summary")?.trim();
    if summary.is_empty() || summary.chars().count() > MAX_SUMMARY_CHARS {
        return Err(format!(
            "'summary' must be 1 to {MAX_SUMMARY_CHARS} characters"
        ));
    }
    let counter = str_arg(args, "counterevidence")?.trim();
    if counter.is_empty() || counter.chars().count() > MAX_COUNTEREVIDENCE_CHARS {
        return Err(format!(
            "'counterevidence' must be 1 to {MAX_COUNTEREVIDENCE_CHARS} characters; write 'none found' when there is none"
        ));
    }
    // The evidence is checked against the workspace, never trusted as given.
    let evidence = parse_evidence(args)?;
    let mut lines = Vec::new();
    let mut traffic_ids = Vec::new();
    let mut asset: Option<String> = None;
    for item in &evidence {
        match item {
            Evidence::Traffic(id) => {
                let record = ctx
                    .store
                    .get_traffic_by_id(*id)
                    .map_err(|e| e.to_string())?
                    .ok_or_else(|| format!("evidence: no History item with id {id}"))?;
                asset.get_or_insert_with(|| format!("host:{}", record.host));
                traffic_ids.push(*id);
                lines.push(format!("- traffic #{id}"));
            }
            Evidence::Source { file, line } => {
                let text = repo(ctx)?
                    .read_file_to_string_with_limit(file, MAX_SOURCE_FILE_BYTES)
                    .map_err(|e| format!("evidence {file}:{line}: {e}"))?;
                if *line > text.lines().count() {
                    return Err(format!(
                        "evidence {file}:{line}: the file has {} lines",
                        text.lines().count()
                    ));
                }
                asset.get_or_insert_with(|| format!("file:{file}"));
                lines.push(format!("- {file}:{line}"));
            }
        }
    }
    let mut key = blake3::Hasher::new();
    key.update(cwe.as_bytes());
    key.update(title.as_bytes());
    for line in &lines {
        key.update(line.as_bytes());
    }
    let id = format!("mcp-{}", &key.finalize().to_hex()[..16]);
    let body = scrub_sensitive_text(&format!(
        "{summary}\n\nEvidence:\n{}\n\nCounterevidence: {counter}",
        lines.join("\n")
    ));
    let record = FindingRecord {
        id,
        title: scrub_sensitive_text(title),
        severity,
        vuln_class: cwe,
        status: "candidate".to_string(),
        asset_id: asset,
        traffic_id: traffic_ids.first().copied(),
        summary: body,
        poc_script: None,
        created_at_ms: now_ms(),
    };
    // A finding this report matches is never rewritten, whatever its status: the caller's text
    // and severity must not replace a triaged or verified finding's. The new evidence is
    // attached to it instead.
    let asset_key = record.asset_id.clone().unwrap_or_default();
    let fingerprint = compute_finding_fingerprint(&record.vuln_class, &asset_key, &asset_key);
    let existing = ctx
        .store
        .find_finding_by_fingerprint(&fingerprint)
        .map_err(|e| e.to_string())?;
    let (finding_id, deduplicated) = match existing {
        Some(id) => (id, true),
        None => ctx
            .store
            .upsert_finding_dedup(&record)
            .map_err(|e| e.to_string())?,
    };
    let bound: Vec<i64> = ctx
        .store
        .list_finding_evidence(Some(&finding_id))
        .map_err(|e| e.to_string())?
        .into_iter()
        .map(|e| e.traffic_id)
        .collect();
    for traffic_id in traffic_ids.iter().filter(|id| !bound.contains(id)) {
        ctx.store
            .bind_finding_evidence(&FindingEvidenceRecord {
                id: 0,
                finding_id: finding_id.clone(),
                traffic_id: *traffic_id,
                poe_level: "claimed".to_string(),
                note: scrub_sensitive_text(&format!(
                    "reported by an agent: {} | counterevidence: {counter}",
                    truncate_chars(summary, 400)
                )),
                created_at_ms: now_ms(),
            })
            .map_err(|e| e.to_string())?;
    }
    let status = ctx
        .store
        .get_finding(&finding_id)
        .map_err(|e| e.to_string())?
        .map_or_else(|| "candidate".to_string(), |f| f.status);
    Ok(json!({
        "finding_id": finding_id,
        "status": status,
        "deduplicated": deduplicated,
    }))
}

// ---------------------------------------------------------------------------
// verify_poc
// ---------------------------------------------------------------------------

/// Stands in until a verifier is attached; `tools/list` shows the verifier's own schema.
fn verify_poc_schema() -> Value {
    json!({ "type": "object" })
}

/// One request of a `verify_poc` call as the rules see it.
struct PocStep {
    method: String,
    url: String,
    parts: HttpParts,
}

fn poc_step(args: &Value, key: &str) -> Result<PocStep, String> {
    let req = args
        .get(key)
        .and_then(Value::as_object)
        .ok_or_else(|| format!("missing '{key}' request object"))?;
    let url = canonical_url(
        req.get("url")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("missing '{key}.url'"))?,
    )?;
    let method = match req.get("method") {
        None | Some(Value::Null) => "GET".to_string(),
        Some(Value::String(m)) if !m.trim().is_empty() => m.trim().to_ascii_uppercase(),
        Some(_) => return Err(format!("'{key}.method' must be a non-empty string")),
    };
    let headers = headers_arg(&Value::Object(req.clone()), "headers")?;
    let body = opt_str_arg(&Value::Object(req.clone()), "body")?
        .map(|b| b.as_bytes().to_vec())
        .unwrap_or_default();
    Ok(PocStep {
        method,
        url,
        parts: HttpParts { headers, body },
    })
}

fn poc_risk(attack: &PocStep, control: &PocStep) -> ActionRisk {
    [&attack.method, &control.method]
        .into_iter()
        .map(|m| ActionRisk::from_http_method(m))
        .max()
        .unwrap_or(ActionRisk::Passive)
}

fn poc_intent(step: &PocStep, risk: ActionRisk) -> Intent {
    Intent {
        parts: HttpParts {
            headers: step.parts.headers.clone(),
            body: step.parts.body.clone(),
        },
        risk,
        subject: http_subject(&step.method, &step.url),
        url: Some(step.url.clone()),
    }
}

fn verify_poc_intent(_: &McpWriteContext<'_>, args: &Value) -> Result<Intent, String> {
    let attack = poc_step(args, "attack")?;
    let control = poc_step(args, "control")?;
    Ok(poc_intent(&attack, poc_risk(&attack, &control)))
}

async fn verify_poc(
    ctx: &McpWriteContext<'_>,
    args: &Value,
    policy: &ScopePolicy,
) -> Result<Value, String> {
    let verifier = ctx
        .verifier
        .ok_or("no proof gate is attached to this server")?;
    let attack = poc_step(args, "attack")?;
    let control = poc_step(args, "control")?;
    let risk = poc_risk(&attack, &control);
    // The attack was authorized before this handler. The gate also sends the control and a
    // replay of the attack, so each gets its own decision and audit row before anything is sent.
    let tool = WRITE_TOOLS
        .iter()
        .find(|t| t.name == "verify_poc")
        .ok_or("verify_poc is not in the tool table")?;
    authorize_phase(ctx, tool, &poc_intent(&control, risk), "control")?;
    authorize_phase(ctx, tool, &poc_intent(&attack, risk), "replay")?;
    // The gate sends the URLs the rules just checked, not the caller's spelling of them.
    let mut canonical = args.clone();
    for (key, step) in [("attack", &attack), ("control", &control)] {
        canonical[key]["url"] = Value::String(step.url.clone());
    }
    verifier
        .verify(PocSubmission {
            arguments: &canonical,
            policy,
            store: ctx.store,
            blobs: ctx.blobs,
            repo_root: ctx.repo.as_ref().map(ConfinedRepo::root_path),
            proxy_url: ctx.proxy_url.as_deref(),
        })
        .await
}

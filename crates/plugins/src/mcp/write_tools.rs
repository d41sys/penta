//! The tools of `penta-cli mcp serve` that act on the target, read the source folder or write to the
//! workspace: `send_http`, `repeat_request`, `run_plugin_action`, `source_list`, `source_read`,
//! `source_grep`, `record_finding` and `verify_poc`.
//!
//! One table ([`WRITE_TOOLS`]) feeds both `tools/list` and `tools/call`, so listing and dispatch
//! cannot drift apart. Every call passes one authorize step before its handler runs: target
//! scope, the passive-only lock, the risk of the action and the workspace's approval rules give
//! one decision. A server has no operator at hand, so a call that needs approval is refused
//! unless a stored approval rule allows it or the person who started the server granted its
//! host; a request that deletes data needs its own grant, which no rule stands in for. A caller
//! cannot approve itself through an argument.
//! A refusal is a normal tool result with `isError: true` and the reason. Every decision is
//! written to the approval audit trail.

use std::collections::BTreeMap;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use super::SEARCH_TRAFFIC_TOOL;
use crate::traffic_hooks::saved_pipeline;
use base64::Engine as _;
use domain::code_review::MAX_REPO_LIST_FILES;
use domain::{
    BlobStore, ConfinedRepo, EventBus, FindingEvidenceRecord, FindingRecord, HeaderList,
    MachineResult, TrafficRecord, TrafficScheme, TrafficTool, VerdictSource, WorkspaceStore,
    compute_finding_fingerprint, compute_source_fingerprint, validate_confined_relative_path,
};
use policy::{
    ActionRisk, AgentGrants, ApprovalMatchKind, ApprovalRule, ApprovalRuleAction, Effect,
    EgressPacer, PolicyDecision, ScopePolicy, StatefulLeaseRegistry, StreamedOutcome,
    evaluate_tool_call_rules, frame_untrusted_output, generate_run_nonce, request_doubt,
    request_effect, rule_grants_write, tool_rule_note,
};
use proxy::active::parameter_fingerprint;
use proxy::api_map::API_MAP_TOOL;
use proxy::authz::roles::{self, Applied};
use proxy::replay::{ReplayOptions, ReplayRequest, ReplayResponse, replay_with_options};
use proxy::suite::ToolSource;
use proxy::{
    AccountLogin, AccountSend, Caller, LoginBudget, LoginContext, SessionRegistry, SignInMode,
    agent_send_error, holds_session_marker, send_as, strip_all_sessions, with_workspace_controls,
};
use regex::RegexBuilder;
use serde_json::{Value, json};

use crate::actions::{ActionRequest, action_risk, load_installed, run_action_schema, start_action};
use crate::runner::DockerClient;
use proxy::model_view::ModelView;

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
const MAX_PARAMETER_CHARS: usize = 200;
const MAX_SUMMARY_CHARS: usize = 4_000;
const MAX_COUNTEREVIDENCE_CHARS: usize = 2_000;
const MAX_EVIDENCE_ITEMS: usize = 20;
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
    /// The workspace folder, which tells whether `proxy_url` is its own listener.
    pub workspace: &'a Path,
    /// The vault that holds the credentials of the roles a proof names.
    pub view: &'a ModelView,
    /// The workspace's signed-in sessions, for roles that sign in by themselves.
    pub sessions: &'a Arc<SessionRegistry>,
    /// The server's sign-ins of those roles.
    pub budget: &'a Arc<LoginBudget>,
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
    /// What the gate may send for `arguments` besides the attack, the control and the replay,
    /// by name. Each is the attack's request again, and is decided and audited as such.
    fn further_sends(&self, arguments: &Value) -> Vec<&'static str>;
}

/// Everything the write tools need; built once by `penta-cli mcp serve`.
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
    pub verifier: Option<&'a dyn PocVerifier>,
    /// The hosts the person who started the server allowed it to change or delete data on.
    pub grants: AgentGrants,
    /// The docker client for tier 2 plugins; `None` prepares the user's `docker` on demand.
    pub docker: Option<DockerClient>,
    /// The vault roles are sent from, and what has been learned of the workspace's secrets.
    pub view: ModelView,
    /// The workspace's signed-in sessions, for roles that sign in by themselves.
    pub sessions: Arc<SessionRegistry>,
    /// How often this server may still sign each of them in ([`LoginBudget::hourly`]).
    pub budget: Arc<LoginBudget>,
    pub traffic: McpTraffic,
}

/// What a server keeps between calls to send as the saved traffic settings say.
#[derive(Debug, Default)]
pub struct McpTraffic {
    /// Shared with the workspace's other processes; `None` sends unpaced.
    pub pacer: Option<Arc<EgressPacer>>,
    pub leases: Arc<StatefulLeaseRegistry>,
}

impl std::fmt::Debug for McpWriteContext<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("McpWriteContext")
            .field("workspace", &self.workspace)
            .field("has_repo", &self.repo.is_some())
            .field("has_verifier", &self.verifier.is_some())
            .finish_non_exhaustive()
    }
}

/// What one call wants to do, as far as policy is concerned.
struct Intent {
    risk: ActionRisk,
    /// The network target, when the call sends a request.
    url: Option<String>,
    /// What that request can do there; [`Effect::Read`] when none is sent.
    effect: Effect,
    /// Why the body could not be read, when it could not.
    doubt: Option<String>,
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
        name: "list_roles",
        description: "List the logged-in roles of this workspace that `role` can name: their \
                      hosts and which headers they send, never a value. A role with `login` signs in \
                      by itself: name it and set no credential. A role with `unusable` \
                      is refused until a person fixes what it says.",
        schema: list_roles_schema,
        mutating: false,
        needs_verifier: false,
        intent: list_roles_intent,
        call: |ctx, _, _| {
            Box::pin(async move {
                roles::list(ctx.store, &ctx.view.vault, &ctx.sessions)
                    .map(|roles| json!({ "roles": roles }))
            })
        },
    },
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
        schema: run_action_schema,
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
                      file:line) and what would show it is a false positive. A finding is one \
                      weakness in one place: report each endpoint, parameter or source line on \
                      its own. The first evidence item says where it is, so cite the vulnerable \
                      request first. When that place already has a finding of the same CWE, \
                      your evidence joins it and the reply gives its title and place. A finding \
                      is never confirmed by this tool.",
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
                      reason. What verifies depends on the CWE: an XSS needs a script_executed oracle, \
                      an injection a computed or timed one, and text the attack itself sent is \
                      not proof. A proof that holds but is not of the needed kind leaves the \
                      finding open at L2 with what to submit instead. Severity is computed from \
                      the CVSS metrics.",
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
    WRITE_TOOLS
        .iter()
        .filter(|t| t.mutating)
        .map(|t| t.name)
        .chain(["re_rename", "re_comment"])
        .any(|tool| {
            name == tool
                || name
                    .strip_suffix(tool)
                    .is_some_and(|prefix| prefix.ends_with("__"))
        })
}

/// The authorize step of `re_load` (reads a workspace file) and of `re_rename` and
/// `re_comment` (write the binary's project file). `Err` is the refusal as a tool result.
pub(super) fn authorize_re(
    ctx: &McpWriteContext<'_>,
    name: &str,
    arguments: Option<&Value>,
) -> Result<(), Value> {
    let arg = |key: &str| {
        arguments
            .and_then(|a| a.get(key))
            .map(|v| v.as_str().map_or_else(|| v.to_string(), str::to_string))
            .unwrap_or_default()
    };
    let intent = Intent {
        risk: if name == "re_load" {
            ActionRisk::Passive
        } else {
            ActionRisk::Active
        },
        url: None,
        effect: Effect::Read,
        doubt: None,
        subject: match name {
            "re_load" => format!("re_load {}", truncate_chars(&arg("path"), 120)),
            _ => format!(
                "{name} {} at {}",
                truncate_chars(&arg("handle"), 16),
                truncate_chars(&arg("address"), 20)
            ),
        },
    };
    authorize(ctx, name, &intent)
        .map(drop)
        .map_err(|reason| text_result(&Value::String(reason), true))
}

/// The read-only tools of `penta-cli mcp serve` that live outside this module.
const WORKSPACE_READ_TOOLS: &[&str] = &[
    "list_assets",
    "query_traffic",
    SEARCH_TRAFFIC_TOOL,
    API_MAP_TOOL,
    "list_findings",
    "query_binary_re",
    "get_workspace_summary",
];

/// Whether `name` is a tool of `penta-cli mcp serve` that only reads the workspace or the source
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
    let tool = WRITE_TOOLS
        .iter()
        .find(|t| t.name == name)
        .and_then(|t| offered(ctx, t))?;
    let empty = json!({});
    let args = arguments.unwrap_or(&empty);
    let outcome = if let Some(why) = roles::unsendable(tool.name, args) {
        Err(why.to_string())
    } else {
        run(ctx, tool, args).await
    };
    Some(match outcome {
        Ok(value) => text_result(&value, false),
        Err(reason) => text_result(&Value::String(reason), true),
    })
}

fn text_result(value: &Value, is_error: bool) -> Value {
    let text = match value {
        Value::String(s) => s.clone(),
        other => serde_json::to_string(other).unwrap_or_default(),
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
    let policy = authorize(ctx, tool.name, &intent)?;
    let call = (tool.call)(ctx, args, &policy);
    let outcome = if matches!(tool.name, "send_http" | "repeat_request" | "verify_poc") {
        // Read for every call, so a change in the desktop app acts on the next one.
        let controls = saved_pipeline(
            ctx.store,
            &EventBus::new(),
            ctx.traffic.pacer.clone(),
            Arc::clone(&ctx.traffic.leases),
        )
        .map_err(|e| format!("{}: {e}", tool.name))?;
        // A proof is sent as it is given: a hook would prove something else.
        let controls = match tool.name {
            "verify_poc" => controls.as_given(),
            _ => controls,
        };
        with_workspace_controls(controls, call).await
    } else {
        call.await
    };
    outcome.map_err(|e| format!("{}: {e}", tool.name))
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

/// The workspace's saved approval rules. A kind or action that does not read asks.
pub fn load_approval_rules(store: &WorkspaceStore) -> Result<Vec<ApprovalRule>, String> {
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

/// The one gate before every handler. Returns the scope the handler must reuse, or the reason
/// the call is refused. The decision is written to the audit trail before anything runs.
fn authorize(
    ctx: &McpWriteContext<'_>,
    tool: &str,
    intent: &Intent,
) -> Result<ScopePolicy, String> {
    authorize_phase(ctx, tool, intent, "")
}

/// [`authorize`] for one of several requests of a call; `phase` ("control", "replay") shows in
/// the audit row, while scope and approval rules see the request's own subject.
fn authorize_phase(
    ctx: &McpWriteContext<'_>,
    tool: &str,
    intent: &Intent,
    phase: &str,
) -> Result<ScopePolicy, String> {
    let policy =
        (ctx.scope)().map_err(|e| format!("{tool}: scope policy unavailable ({e}); refused"))?;
    let scope = match &intent.url {
        Some(url) => policy.evaluate_url(url, intent.risk),
        None => policy.evaluate_action_risk(intent.risk, &intent.subject),
    };
    let changes = intent.effect != Effect::Read;
    let mut approval_needed = intent.risk != ActionRisk::Passive || changes;
    let mut verdict: Result<(), (&'static str, String)> = match scope {
        PolicyDecision::Allow => Ok(()),
        PolicyDecision::Deny { reason } => Err(("deny", reason)),
        PolicyDecision::RequireApproval { reason } => {
            approval_needed = true;
            Err(("ask", reason))
        }
    };
    // A read by method can still delete: the lock refuses that too.
    if changes && policy.passive_only_lock() && !matches!(verdict, Err(("deny", _))) {
        verdict = Err((
            "deny",
            "passive_only_lock is active: the request changes data".to_string(),
        ));
    }
    let mut gated = policy.with_agent_gate(tool, Arc::from([]), ctx.grants.clone());
    if verdict.is_ok() || matches!(verdict, Err(("ask", _))) {
        match load_approval_rules(ctx.store) {
            Err(e) => {
                verdict = Err((
                    "ask",
                    format!("approval rules could not be read ({e}); refused"),
                ));
            }
            Ok(rules) => {
                let matched = evaluate_tool_call_rules(tool, &intent.subject, &rules);
                let url = intent.url.as_deref().unwrap_or_default();
                // An allow rule lets a request change data only by its method and URL, not by
                // text quoted in the query.
                let method = intent.subject.split(' ').next().unwrap_or_default();
                let ruled = intent.effect == Effect::Read
                    || intent.url.is_none()
                    || rule_grants_write(method, url, &rules);
                let tool_only = tool_rule_note(tool, &rules);
                gated = policy.with_agent_gate(tool, rules.into(), ctx.grants.clone());
                let granted = changes && gated.agent_granted(intent.effect, url);
                match matched {
                    Some(m) if m.action == ApprovalRuleAction::Deny => {
                        verdict = Err(("deny", m.reason));
                    }
                    _ if granted => verdict = Ok(()),
                    _ if intent.effect == Effect::Destroy => {
                        verdict = Err(("ask", ungranted(intent)));
                    }
                    Some(m) if m.action == ApprovalRuleAction::Allow && ruled => {
                        gated.agent_allow(intent.effect, url);
                        verdict = Ok(());
                    }
                    Some(m) if m.action == ApprovalRuleAction::Allow => {
                        verdict = Err(("ask", format!("{}.{tool_only}", ungranted(intent))));
                    }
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
                        let how = if changes {
                            ungranted(intent)
                        } else {
                            "no approval rule allows it and no operator is attached to this server"
                                .to_string()
                        };
                        let off = ctx
                            .store
                            .inactive_grants()
                            .is_ok_and(|g| g.iter().any(|g| g.id.starts_with("rule:")));
                        let note = if off {
                            " (this workspace has allow rules that were not given on this \
                             machine and are off; a person can review them with `penta-cli trust`)"
                        } else {
                            ""
                        };
                        verdict = Err(("ask", format!("{why}; {how}{note}{tool_only}")));
                    }
                    None => {}
                }
            }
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
    let summary: String = ctx
        .view
        .text(
            ctx.store,
            ctx.blobs,
            &format!("mcp {tool}{phase}: {}", intent.subject),
        )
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
        .map_err(|e| format!("{tool}: audit trail write failed ({e}); refused"))?;
    match verdict {
        Ok(()) => Ok(gated),
        Err((_, reason)) => Err(format!("refused: {reason}")),
    }
}

/// Why a request that changes or deletes data is refused here, and how a person allows it.
fn ungranted(intent: &Intent) -> String {
    let at = intent
        .url
        .as_deref()
        .and_then(|u| url::Url::parse(u).ok())
        .and_then(|u| {
            let host = u.host_str()?;
            Some(match u.port() {
                Some(port) => format!("{host}:{port}"),
                None => host.to_string(),
            })
        })
        .unwrap_or_default();
    if intent.effect == Effect::Destroy {
        let what = intent.doubt.as_deref().map_or_else(
            || "deletes data".to_string(),
            |doubt| format!("may delete data ({doubt})"),
        );
        format!(
            "the request {what}, and no operator is attached to this server; a person can \
             start it with `--allow-destroy {at}`. An approval rule does not cover a deletion, and \
             do not try it another way"
        )
    } else {
        format!(
            "no approval rule allows it and no operator is attached to this server; a person can \
             start it with `--allow-write {at}` or save an allow rule"
        )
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

fn list_roles_schema() -> Value {
    json!({ "type": "object", "additionalProperties": false, "properties": {} })
}

fn list_roles_intent(_: &McpWriteContext<'_>, _: &Value) -> Result<Intent, String> {
    Ok(Intent {
        risk: ActionRisk::Passive,
        url: None,
        effect: Effect::Read,
        doubt: None,
        subject: "list_roles".to_string(),
    })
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
            "follow_redirects": { "type": "boolean", "default": false },
            "role": role_schema()
        }
    })
}

fn role_schema() -> Value {
    json!({
        "type": "string",
        "description": "Send as this logged-in role (list_roles names them); 'anon' sends no \
                        credential. Do not also set the headers the role sends."
    })
}

/// The role `args` names, checked against `url`, with its headers put on `headers`.
fn apply_role(
    ctx: &McpWriteContext<'_>,
    args: &Value,
    url: &str,
    headers: &mut HeaderList,
) -> Result<Option<Applied>, String> {
    let Some(name) = opt_str_arg(args, "role")? else {
        return Ok(None);
    };
    let applied = roles::apply(ctx.store, &ctx.view.vault, name, url)?;
    applied.put(headers)?;
    Ok(Some(applied))
}

/// Say in `out` which role the request was sent as, and when its session looks to be over.
/// `left_origin` is set when a redirect led to another origin, where nothing of the role went.
fn name_role(
    out: &mut Value,
    role: Option<&Applied>,
    response: &ReplayResponse,
    left_origin: bool,
) {
    let Some(role) = role else {
        return;
    };
    out["role"] = json!(role.name);
    if left_origin {
        out["role_not_sent_on"] = json!(
            "a redirect led to another origin: this last answer is to a request without the role"
        );
        return;
    }
    if role.looks_expired(response.status_code, &response.headers) {
        out["session"] = json!(
            "looks expired: the server or the token says this role's session is over. A person \
             has to store a new one"
        );
    }
}

fn parse_send_http(args: &Value) -> Result<ReplayRequest, String> {
    Ok(ReplayRequest {
        method: method_arg(args)?,
        url: canonical_url(str_arg(args, "url")?)?,
        headers: headers_arg(args, "headers")?.into_iter().collect(),
        body: body_arg(args)?,
    })
}

/// The intent of one request.
fn request_intent(req: ReplayRequest) -> Intent {
    Intent {
        risk: ActionRisk::from_http_method(&req.method),
        effect: request_effect(&req.method, &req.url, req.headers.iter(), &req.body),
        doubt: request_doubt(req.headers.iter(), &req.body),
        subject: http_subject(&req.method, &req.url),
        url: Some(req.url),
    }
}

fn send_http_intent(_: &McpWriteContext<'_>, args: &Value) -> Result<Intent, String> {
    Ok(request_intent(parse_send_http(args)?))
}

async fn send_http(
    ctx: &McpWriteContext<'_>,
    args: &Value,
    policy: &ScopePolicy,
) -> Result<Value, String> {
    let mut req = parse_send_http(args)?;
    let follow = args
        .get("follow_redirects")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let url = req.url.clone();
    let role = apply_role(ctx, args, &url, &mut req.headers)?;
    let sent = send_recorded(ctx, policy, &req, follow, role.as_ref()).await?;
    let mut out = response_json(ctx, &sent.last, &sent.ids)?;
    name_role(&mut out, role.as_ref(), &sent.last, sent.left_origin);
    if let Some(doubt) = sent.doubt {
        out["session"] = json!(doubt);
    }
    Ok(out)
}

/// Send `req` through the proxy's replay engine, which checks scope again, pins the address at
/// dial time and records every hop in History. Returns the last response and the traffic IDs of
/// all hops.
async fn send_recorded(
    ctx: &McpWriteContext<'_>,
    policy: &ScopePolicy,
    req: &ReplayRequest,
    follow: bool,
    role: Option<&Applied>,
) -> Result<Sent, String> {
    // Only a passive request follows redirects. A 307 or 308 resends the method and body to a
    // URL nobody authorized, so a request that needed approval stops at its 3xx.
    let follow = follow && ActionRisk::from_http_method(&req.method) == ActionRisk::Passive;
    let options = || ReplayOptions {
        blobs: ctx.blobs,
        actor_label: AUDIT_ACTOR,
        tool_source: ToolSource::Agent,
        // Only a call that named a role sends with a vault that fills its handle.
        vault_broker: role.map(|role| &role.vault),
        ..ReplayOptions::default()
    };
    let account = role.and_then(|role| role.account.as_deref());
    let mut current = req.clone();
    let (mut last, mut doubt) = send_hop(ctx, policy, &current, account, options()).await?;
    let mut ids = vec![last.traffic_id];
    let send_tool = WRITE_TOOLS.iter().find(|t| t.name == "send_http");
    let mut left_origin = false;
    while follow && ids.len() <= MAX_REDIRECT_FOLLOW {
        let (Some(tool), Some(next)) = (send_tool, redirect_hop(&current, &last)) else {
            break;
        };
        // Each hop is its own call: scope, deny rules and the audit trail see its URL. A hop
        // that is refused ends the chain at the 3xx that pointed to it.
        if authorize(ctx, tool.name, &request_intent(next.clone())).is_err() {
            break;
        }
        left_origin |= origin(&current.url) != origin(&next.url);
        // Nothing of an account goes on to another origin, nor comes back with a later hop.
        let account = account.filter(|_| !left_origin);
        (last, doubt) = send_hop(ctx, policy, &next, account, options()).await?;
        ids.push(last.traffic_id);
        current = next;
    }
    Ok(Sent {
        last,
        ids,
        left_origin,
        doubt,
    })
}

/// One hop, as `account` when the call named a role that signs in by itself. With what is not
/// known of that account's session.
async fn send_hop(
    ctx: &McpWriteContext<'_>,
    policy: &ScopePolicy,
    req: &ReplayRequest,
    account: Option<&AccountLogin>,
    options: ReplayOptions<'_>,
) -> Result<(ReplayResponse, Option<String>), String> {
    let Some(account) = account else {
        return replay_with_options(req, policy, ctx.store, options)
            .await
            .map(|response| (response, None))
            .map_err(|e| e.to_string());
    };
    let send = AccountSend {
        ctx: LoginContext {
            policy,
            store: ctx.store,
            blobs: ctx.blobs,
            bus: None,
            vault_broker: None,
        },
        sessions: &ctx.sessions,
        caller: Caller::Agent(Arc::clone(&ctx.budget)),
        sign_in: SignInMode::May,
        refused: &|_| false,
        tested: &[],
    };
    send_as(account, req, send, options)
        .await
        .map_err(|e| agent_send_error(account, &e))?
        .for_agent(account)
}

/// What [`send_recorded`] did.
struct Sent {
    last: ReplayResponse,
    /// The History ids of all hops.
    ids: Vec<i64>,
    left_origin: bool,
    /// What is not known of the account's session the last answer came from.
    doubt: Option<String>,
}

fn origin(url: &str) -> Option<url::Origin> {
    url::Url::parse(url).ok().map(|url| url.origin())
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

fn framed_excerpt(ctx: &McpWriteContext<'_>, source: &str, text: &str) -> (String, bool) {
    // Masked before the cut, here and below: a cut can leave half of a secret.
    let text = ctx.view.text(ctx.store, ctx.blobs, text);
    let (cut, truncated) = truncate_bytes(&text, MAX_BODY_EXCERPT_BYTES);
    let framed = frame_untrusted_output(&generate_run_nonce(), source, cut);
    (framed, truncated)
}

fn response_json(
    ctx: &McpWriteContext<'_>,
    resp: &ReplayResponse,
    hops: &[i64],
) -> Result<Value, String> {
    // What is about to be quoted is read for secrets in full, however long.
    for id in hops {
        ctx.view.learn_shown(ctx.store, ctx.blobs, *id)?;
    }
    let (body, truncated) = framed_excerpt(ctx, "http_response_body", &resp.body_utf8);
    let mut out = json!({
        "traffic_id": resp.traffic_id,
        "status_code": resp.status_code,
        "headers": headers_object(&resp.headers),
        "body": body,
        "body_truncated": truncated,
        "body_bytes": resp.body.len(),
        "duration_ms": resp.duration_ms,
        "hop_traffic_ids": hops,
    });
    if let [first, _, ..] = hops {
        out["note"] = json!(format!(
            "Redirects were followed and this is the last hop. The request you sent is History id {first} (the first hop): cite that one as verify_poc's control_traffic_id."
        ));
    }
    Ok(out)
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
            "follow_redirects": { "type": "boolean", "default": false },
            "role": role_schema()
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
    if record.tool == TrafficTool::Login {
        return Err(format!(
            "History id {id} is a step of a login, which holds its password; it is not \
             repeated. Send as the account with `role` instead"
        ));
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
    if args.get("role").is_some_and(|role| !role.is_null()) {
        // The role named now replaces whoever sent the recorded request.
        roles::strip_credentials(ctx.store, &mut headers)?;
        let mut stripped = ReplayRequest {
            method: record.method.clone(),
            url: record_url(&record),
            headers,
            body: Vec::new(),
        };
        strip_all_sessions(ctx.store, &mut stripped)?;
        headers = stripped.headers;
    } else if roles::strip_role_handles(&mut headers)
        || headers.iter().any(|(_, value)| holds_session_marker(value))
    {
        return Err(
            "this request was sent as a role; name the role to send it as in `role` ('anon' \
             for none)"
                .to_string(),
        );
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
    Ok(request_intent(build_repeat(ctx, args)?.0))
}

async fn repeat_request(
    ctx: &McpWriteContext<'_>,
    args: &Value,
    policy: &ScopePolicy,
) -> Result<Value, String> {
    let (mut req, original) = build_repeat(ctx, args)?;
    let url = req.url.clone();
    let role = apply_role(ctx, args, &url, &mut req.headers)?;
    let follow = args
        .get("follow_redirects")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let original_bytes = match (&original.response_blob_hash, ctx.blobs) {
        (Some(hash), Some(blobs)) if !original.response_body_cut() => {
            blobs.get(hash).ok().map(|b| b.len())
        }
        _ => None,
    };
    let Sent {
        last,
        ids,
        left_origin,
        doubt,
    } = send_recorded(ctx, policy, &req, follow, role.as_ref()).await?;
    let mut out = response_json(ctx, &last, &ids)?;
    name_role(&mut out, role.as_ref(), &last, left_origin);
    if let Some(doubt) = doubt {
        out["session"] = json!(doubt);
    }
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

fn run_plugin_action_intent(ctx: &McpWriteContext<'_>, args: &Value) -> Result<Intent, String> {
    let plugin = str_arg(args, "plugin")?;
    let action = str_arg(args, "action")?;
    let (manifest, _) = load_installed(&ctx.workspace, plugin)?;
    Ok(Intent {
        risk: action_risk(&manifest, action)?,
        url: None,
        effect: Effect::Read,
        doubt: None,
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
    let (manifest, _) = load_installed(&ctx.workspace, plugin)?;
    // A refusal or failure can quote the plugin's command, so it is framed like the command.
    let framed_error = |e: String| framed_excerpt(ctx, "plugin_error", &e).0;
    let run = start_action(ActionRequest {
        caller: "mcp",
        workspace: &ctx.workspace,
        manifest: &manifest,
        action,
        args: args.get("args"),
        policy,
        proxy_url: ctx.proxy_url.as_deref(),
        docker: ctx.docker.as_ref(),
    })
    .map_err(framed_error)?;
    let (command, outcome) = run.finish().await.map_err(framed_error)?;
    Ok(outcome_json(ctx, &command, outcome))
}

fn outcome_json(ctx: &McpWriteContext<'_>, command: &str, outcome: StreamedOutcome) -> Value {
    let (command, _) = framed_excerpt(ctx, "plugin_command", command);
    match outcome {
        StreamedOutcome::Exited(o) => {
            let stdout = ctx.view.text(ctx.store, ctx.blobs, &o.stdout);
            let stderr = ctx.view.text(ctx.store, ctx.blobs, &o.stderr);
            let (stdout, _) = truncate_bytes(&stdout, MAX_BODY_EXCERPT_BYTES);
            let (stderr, _) = truncate_bytes(&stderr, MAX_BODY_EXCERPT_BYTES);
            let nonce = generate_run_nonce();
            json!({
                "command": command,
                "exit_code": o.exit_code,
                "duration_ms": o.duration_ms,
                "output_truncated": o.truncated,
                "stdout": frame_untrusted_output(&nonce, "plugin_stdout", stdout),
                "stderr": frame_untrusted_output(&nonce, "plugin_stderr", stderr),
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
        risk: ActionRisk::Passive,
        url: None,
        effect: Effect::Read,
        doubt: None,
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
    let joined = ctx.view.text(ctx.store, ctx.blobs, &slice.join("\n"));
    let (cut, truncated) = truncate_bytes(&joined, MAX_SOURCE_READ_BYTES);
    Ok(json!({
        "path": path,
        "start_line": start,
        "end_line": start + slice.len().saturating_sub(1),
        "total_lines": total,
        "truncated": truncated,
        "text": cut,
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
    let masker = ctx.view.masker(ctx.store, ctx.blobs)?;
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
                    truncate_chars(&masker.scrub(line.trim()), MAX_GREP_LINE_CHARS)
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
                "description": "The first item is the place of the finding: cite the vulnerable request, or the vulnerable line, first.",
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
            "parameter": {
                "type": "string",
                "minLength": 1,
                "maxLength": MAX_PARAMETER_CHARS,
                "description": "The vulnerable parameter of the first cited request, named as in the request. Give it whenever one parameter is at fault."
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
        risk: ActionRisk::Passive,
        url: None,
        effect: Effect::Read,
        doubt: None,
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

/// `host` of a History row without its port, as the scanner names a host in a fingerprint.
fn host_without_port(host: &str) -> String {
    url::Url::parse(&format!("http://{host}"))
        .ok()
        .and_then(|url| url.host_str().map(ToString::to_string))
        .unwrap_or_else(|| host.to_string())
}

/// Where an exchange went, without the values of its query.
fn exchange_place(ctx: &McpWriteContext<'_>, record: &TrafficRecord) -> String {
    let path = record.path.split('?').next().unwrap_or(&record.path);
    ctx.view
        .text(ctx.store, ctx.blobs, &format!("{}{path}", record.host))
}

/// Where a finding is: its asset, its fingerprint and the words for it.
struct FindingPlace {
    asset: String,
    fingerprint: String,
    text: String,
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
    let parameter = match args.get("parameter") {
        None | Some(Value::Null) => None,
        Some(value) => {
            let name = value.as_str().unwrap_or_default().trim();
            if name.is_empty() || name.chars().count() > MAX_PARAMETER_CHARS {
                return Err(format!(
                    "'parameter' must be a name of 1 to {MAX_PARAMETER_CHARS} characters"
                ));
            }
            Some(name)
        }
    };
    // The evidence is checked against the workspace, never trusted as given.
    let evidence = parse_evidence(args)?;
    let mut lines = Vec::new();
    let mut traffic_ids = Vec::new();
    let mut place: Option<FindingPlace> = None;
    for item in &evidence {
        match item {
            Evidence::Traffic(id) => {
                let record = ctx
                    .store
                    .get_traffic_by_id(*id)
                    .map_err(|e| e.to_string())?
                    .ok_or_else(|| format!("evidence: no History item with id {id}"))?;
                place.get_or_insert_with(|| {
                    let host = host_without_port(&record.host);
                    let target = format!("{} {}", record.method, record.path);
                    FindingPlace {
                        asset: format!("host:{}", record.host),
                        fingerprint: match parameter {
                            Some(name) => parameter_fingerprint(&cwe, &host, &target, name),
                            None => compute_finding_fingerprint(&cwe, &host, &target),
                        },
                        text: exchange_place(ctx, &record),
                    }
                });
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
                place.get_or_insert_with(|| FindingPlace {
                    asset: format!("file:{file}"),
                    fingerprint: compute_source_fingerprint(&cwe, file, *line),
                    text: format!("{file}:{line}"),
                });
                lines.push(format!("- {file}:{line}"));
            }
        }
    }
    let place = place.ok_or("'evidence' must cite at least one item")?;
    let mut key = blake3::Hasher::new();
    key.update(place.fingerprint.as_bytes());
    key.update(title.as_bytes());
    for line in &lines {
        key.update(line.as_bytes());
    }
    let id = format!("mcp-{}", &key.finalize().to_hex()[..16]);
    let body = ctx.view.text(
        ctx.store,
        ctx.blobs,
        &format!(
            "{summary}\n\nEvidence:\n{}\n\nCounterevidence: {counter}",
            lines.join("\n")
        ),
    );
    let record = FindingRecord {
        id,
        title: ctx.view.text(ctx.store, ctx.blobs, title),
        severity,
        vuln_class: cwe,
        status: "candidate".to_string(),
        asset_id: Some(place.asset),
        traffic_id: traffic_ids.first().copied(),
        summary: body,
        poc_script: None,
        created_at_ms: now_ms(),
    };
    // A finding this report matches is not rewritten: the caller's text and severity must not
    // replace a triaged or verified finding's. The new evidence is attached to it instead. Only
    // one that nobody but the proof gate dismissed is reopened as this report.
    let (finding_id, deduplicated) = ctx
        .store
        .report_finding(&record, &place.fingerprint, VerdictSource::Agent)
        .map_err(|e| e.to_string())?;
    for traffic_id in &traffic_ids {
        ctx.store
            .bind_finding_evidence_once(&FindingEvidenceRecord {
                id: 0,
                finding_id: finding_id.clone(),
                traffic_id: *traffic_id,
                poe_level: "L1".to_string(),
                note: ctx.view.text(
                    ctx.store,
                    ctx.blobs,
                    &format!(
                        "reported by an agent: {} | counterevidence: {counter}",
                        truncate_chars(&ctx.view.text(ctx.store, ctx.blobs, summary), 400)
                    ),
                ),
                created_at_ms: now_ms(),
            })
            .map_err(|e| e.to_string())?;
    }
    let stored = ctx
        .store
        .get_finding(&finding_id)
        .map_err(|e| e.to_string())?
        .unwrap_or(record);
    let mut reply = json!({
        "finding_id": finding_id,
        "status": stored.status,
        "deduplicated": deduplicated,
    });
    if deduplicated {
        // A person's verdict stays, and the agent is told so.
        let effect = ctx
            .store
            .note_machine_result(
                &finding_id,
                MachineResult::Found,
                VerdictSource::Agent,
                &stored.title,
                now_ms(),
            )
            .map_err(|e| e.to_string())?;
        if let Some(said) = ctx
            .store
            .judged_reply(&finding_id, effect)
            .map_err(|e| e.to_string())?
        {
            reply["person_verdict"] = json!(said);
        }
        // The caller sees which finding took its report, so it can tell a wrong match.
        let exchange = match stored.traffic_id {
            Some(id) => ctx.store.get_traffic_by_id(id).map_err(|e| e.to_string())?,
            None => None,
        };
        reply["title"] = json!(ctx.view.text(ctx.store, ctx.blobs, &stored.title));
        reply["place"] = json!(
            exchange
                .as_ref()
                .map_or(place.text, |record| exchange_place(ctx, record))
        );
    }
    Ok(reply)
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
    effect: Effect,
    doubt: Option<String>,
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
    let headers = req
        .get("headers")
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
        .filter_map(|(name, value)| Some((name.as_str(), value.as_str()?)));
    let body = req.get("body").and_then(Value::as_str).unwrap_or_default();
    let headers: Vec<(&str, &str)> = headers.collect();
    let effect = request_effect(&method, &url, headers.iter().copied(), body.as_bytes());
    let doubt = request_doubt(headers.iter().copied(), body.as_bytes());
    Ok(PocStep {
        method,
        url,
        effect,
        doubt,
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
        risk,
        subject: http_subject(&step.method, &step.url),
        url: Some(step.url.clone()),
        effect: step.effect,
        doubt: step.doubt.clone(),
    }
}

fn verify_poc_intent(_: &McpWriteContext<'_>, args: &Value) -> Result<Intent, String> {
    let attack = poc_step(args, "attack")?;
    let control = poc_step(args, "control")?;
    let mut intent = poc_intent(&attack, poc_risk(&attack, &control));
    if poc_destroys(&attack, &control) {
        // The gate sends nothing for such a proof and says why; scope and deny rules still see
        // the call.
        intent.risk = ActionRisk::Passive;
        intent.effect = Effect::Read;
    }
    Ok(intent)
}

/// Whether proving it would delete data, which the gate never does on its own.
fn poc_destroys(attack: &PocStep, control: &PocStep) -> bool {
    [attack, control]
        .iter()
        .any(|step| step.effect == Effect::Destroy)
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
    let mut policy = policy.clone();
    if !poc_destroys(&attack, &control) {
        let allowed = authorize_phase(ctx, tool.name, &poc_intent(&control, risk), "control")?;
        // What a rule allowed for the control is allowed when the gate sends it.
        if allowed.agent_granted(control.effect, &control.url) {
            policy.agent_allow(control.effect, &control.url);
        }
        let further = verifier.further_sends(args);
        for phase in std::iter::once("replay").chain(further) {
            authorize_phase(ctx, tool.name, &poc_intent(&attack, risk), phase)?;
        }
    }
    // The gate sends the URLs the rules just checked, not the caller's spelling of them.
    let mut canonical = args.clone();
    for (key, step) in [("attack", &attack), ("control", &control)] {
        canonical[key]["url"] = Value::String(step.url.clone());
    }
    verifier
        .verify(PocSubmission {
            arguments: &canonical,
            policy: &policy,
            store: ctx.store,
            blobs: ctx.blobs,
            repo_root: ctx.repo.as_ref().map(ConfinedRepo::root_path),
            proxy_url: ctx.proxy_url.as_deref(),
            workspace: &ctx.workspace,
            view: &ctx.view,
            sessions: &ctx.sessions,
            budget: &ctx.budget,
        })
        .await
}

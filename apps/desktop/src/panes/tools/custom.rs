//! The Custom tools sub-tab: saved HTTP and command tools, built from templates, checked by a
//! dry run against the scope and run only after the gate allows them.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

use domain::{CustomToolRecord, HeaderList};
use plugins::{
    CustomToolDryRunResult, CustomToolTemplate, MAX_CUSTOM_TOOL_OUTPUT_BYTES, dry_run_custom_tool,
    validate_params_against_schema,
};
use policy::{PolicyDecision, SandboxProfile, parse_shell_commands, run_sandboxed_command};
use proxy::{ReplayOptions, ReplayRequest, replay_with_options};
use serde_json::{Value, json};
use weft::kit::Tone;
use weft::{Align, Builtin, Cursor, Cx, El, col, el, row};

use super::{HTTP_METHODS, OpenMenu, State};
use crate::App;
use crate::backend::approval_gate;
use crate::host::{Host, now_ms};
use crate::panes::Pane;
use ui::{self, FadeScroll, Kind, Size, Tokens, form, grid, space, text as role};

const CUSTOM_TOOL_TIMEOUT_SECS: u64 = 15;
const MAX_DISPLAY_OUTPUT_CHARS: usize = 8 * 1024;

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

// ---- Custom tools validation & execution helpers -----------------------------------------

#[derive(Debug, Clone)]
pub(super) struct CustomToolRunOutput {
    pub tool_name: String,
    pub exit_code: i32,
    pub status_code: Option<u16>,
    pub stdout: String,
    pub stderr: String,
    pub duration_ms: u64,
    pub truncated: bool,
}

#[derive(Debug, Clone)]
pub(super) struct PendingCustomApproval {
    tool_name: String,
    reason: String,
    /// What the operator was asked about; "Approve and run" runs this and nothing else.
    runs: String,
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

fn bound_display_text(text: &str) -> String {
    if text.len() <= MAX_DISPLAY_OUTPUT_CHARS {
        return text.to_string();
    }
    let (head, _) = cap_output_utf8(text, MAX_DISPLAY_OUTPUT_CHARS);
    format!("{head}\n… (truncated {} bytes)", text.len() - head.len())
}

// ---- Custom tool actions -----------------------------------------------------------------

/// The id of a tool saved now: the time, and a number after it when a saved tool has that id.
fn new_tool_id(tools: &[CustomToolRecord], now: i64) -> String {
    let base = format!("ct-{now}");
    let mut id = base.clone();
    let mut n = 1;
    while tools.iter().any(|t| t.id == id) {
        id = format!("{base}-{n}");
        n += 1;
    }
    id
}

/// A result of a run for the tool that was open when it started lands only while that tool is
/// still open; a tool opened since keeps its own.
fn apply_dry_run(st: &mut State, opened: Option<String>, dry_run: CustomToolDryRunResult) {
    if st.ct_selected_id == opened {
        st.ct_dry_run = Some(dry_run);
    }
}

fn save_custom_tool(app: &mut App) {
    let Some(host) = app.host.clone() else {
        app.toast(Tone::Danger, "Workspace is not open.");
        return;
    };
    if app.tools.ct_saving {
        return;
    }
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
        .unwrap_or_else(|| new_tool_id(&app.tools.custom_tools, now_ms()));
    let opened = app.tools.ct_selected_id.clone();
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
    app.tools.ct_saving = true;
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
        move |app, _, res| match res {
            Ok((saved, list)) => {
                app.tools.ct_saving = false;
                app.tools.custom_tools = list;
                // Another tool opened while this saved keeps the screen.
                if app.tools.ct_selected_id == opened {
                    app.tools.ct_selected_id = Some(saved.id);
                }
                app.toast(
                    Tone::Success,
                    format!("Saved custom tool \"{}\".", saved.name),
                );
            }
            Err(err) => {
                app.tools.ct_saving = false;
                app.toast(Tone::Danger, format!("Failed to save custom tool: {err}"));
            }
        },
    );
}

fn delete_custom_tool(app: &mut App, id: String) {
    let Some(host) = app.host.clone() else {
        return;
    };
    if app.tools.ct_saving {
        return;
    }
    app.tools.ct_saving = true;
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
                app.tools.ct_saving = false;
                app.tools.custom_tools = list;
                if app.tools.ct_selected_id.as_deref() == Some(deleted_id.as_str()) {
                    app.tools.ct_selected_id = None;
                }
                app.toast(Tone::Neutral, "Deleted custom tool.");
            }
            Err(err) => {
                app.tools.ct_saving = false;
                app.toast(Tone::Danger, format!("Failed to delete custom tool: {err}"));
            }
        },
    );
}

pub(super) fn run_custom_tool_dry_run(app: &mut App) {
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
    let opened = app.tools.ct_selected_id.clone();
    app.spawn(
        async move {
            let scope = host.scope.lock().await.clone();
            dry_run_custom_tool(&kind, &template, &params_map, &scope)
        },
        move |app, _, res| apply_dry_run(&mut app.tools, opened, res),
    );
}

/// Runs the tool in the editor. `approved` is what the operator was shown and allowed, if asked.
pub(super) fn execute_custom_tool_action(app: &mut App, approved: Option<String>) {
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
    let opened = app.tools.ct_selected_id.clone();

    let job = policy::stop::run(
        policy::stop::WorkKind::Command,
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
        ),
    );
    app.spawn(
        async move {
            job.await
                .unwrap_or_else(|stopped| CustomExecOutcome::Failed(stopped.to_string()))
        },
        move |app, _, outcome| {
            app.tools.ct_exec_busy = false;
            let still_open = app.tools.ct_selected_id == opened;
            match outcome {
                CustomExecOutcome::Finished { dry_run, output } => {
                    if still_open {
                        app.tools.ct_dry_run = Some(dry_run);
                        app.tools.ct_exec_result = Some(output);
                    }
                }
                CustomExecOutcome::NeedsApproval {
                    dry_run,
                    tool_name,
                    reason,
                    runs,
                } => {
                    if still_open {
                        app.tools.ct_dry_run = Some(dry_run);
                        app.tools.ct_pending_approval = Some(PendingCustomApproval {
                            tool_name,
                            reason,
                            runs,
                        });
                    }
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
    approved: Option<String>,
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
        runs: String,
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
        let rule_decision = approval_gate::gate_tool_call(
            &host.store,
            &host.vault,
            &tool_name,
            &gate_args,
            "operator",
        )
        .unwrap_or(PolicyDecision::Allow);
        let combined = dry_decision.strictest(rule_decision);
        let runs = format!(
            "{} {}\n{}",
            template.method, dry_run.rendered_target, dry_run.rendered_body
        );
        match combined {
            PolicyDecision::Deny { reason } => {
                return CustomExecOutcome::Failed(format!("Blocked by policy: {reason}"));
            }
            PolicyDecision::RequireApproval { reason } if approved.as_ref() != Some(&runs) => {
                return CustomExecOutcome::NeedsApproval {
                    dry_run,
                    tool_name,
                    reason,
                    runs,
                };
            }
            _ => {}
        }

        let pacer = host.pacer.lock().await.clone();
        let paced_host = extract_host_from_url(&dry_run.rendered_target);
        if let Some(host_part) = paced_host {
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
                if let Some(host_part) = paced_host {
                    pacer.record_status(
                        host_part,
                        resp.status_code,
                        resp.headers.get("retry-after"),
                    );
                }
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
        let combined = dry_decision.strictest(gate_decision);
        let runs = format!("{program:?} {args:?}");
        match combined {
            PolicyDecision::Deny { reason } => {
                return CustomExecOutcome::Failed(format!("Blocked by policy: {reason}"));
            }
            PolicyDecision::RequireApproval { reason } if approved.as_ref() != Some(&runs) => {
                return CustomExecOutcome::NeedsApproval {
                    dry_run,
                    tool_name,
                    reason,
                    runs,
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

// ---- The sub-tab -------------------------------------------------------------------------

pub(super) fn view(app: &App, cx: &Cx, width: f32, size: Size) -> El<App> {
    let body_h = crate::shell::pane_body_size(app, cx, Pane::Tools).map_or(0.0, |(_, h)| h);
    let split = ui::split(
        "tools-ct-split",
        "Drag to resize",
        &app.tools.splits.get("tools-ct-split"),
        (width, body_h),
    )
    .master(size);
    let layout = split.layout();
    split
        .build(
            cx,
            saved_part(app, cx, layout.first.0),
            editor_part(app, cx, layout.second.0),
            |s| s.tools.splits.at("tools-ct-split"),
        )
        .w_full()
        .grow(1.0)
        .h(0.0)
}

/// The saved tools: a row each, Kind, and a Delete.
fn saved_part(app: &App, cx: &Cx, width: f32) -> El<App> {
    let t = cx.theme();
    let st = &app.tools;
    let ink = grid::Ink::of(t);
    let part = ui::part("tools-ct-saved");
    let cols = [
        grid::Col::fill("Saved tool", 120.0),
        grid::Col::text("Kind", 88.0),
        grid::Col::text("", Tokens::of(t).control_h + 2.0 * Tokens::of(t).gap),
    ];
    let table = grid::Table::new(&ink, &cols).fit(width);
    let part = part.bar(table.strip(t, "tools-ct-saved-strip"));
    if st.custom_tools.is_empty() {
        return part
            .body([ui::empty_state(
                cx,
                "tools-ct-empty",
                "No saved tools",
                Some("Fill in the form and save it to reuse it here."),
                Some(
                    ui::button(cx, "tools-ct-save-empty", "Save this tool", Kind::Quiet)
                        .on_press(|app: &mut App, _| save_custom_tool(app))
                        .build(cx),
                ),
            )])
            .build(t);
    }
    let rows = st
        .custom_tools
        .iter()
        .map(|rec| {
            let chosen = st.ct_selected_id.as_deref() == Some(rec.id.as_str());
            let (rec_click, rec_del) = (rec.clone(), rec.id.clone());
            let target = serde_json::from_str::<CustomToolTemplate>(&rec.template_json)
                .map(|tpl| tpl.target)
                .unwrap_or_default();
            let kind = if rec.kind.eq_ignore_ascii_case("command") {
                "Command"
            } else {
                "HTTP"
            };
            table
                .row(
                    chosen,
                    [
                        Some(
                            grid::words(&ink, rec.name.clone(), ink.strong)
                                .tooltip(format!("{}\n{target}", rec.name)),
                        ),
                        Some(grid::words(&ink, kind, ink.body)),
                        Some(
                            ui::icon_button(
                                cx,
                                &format!("tools-ct-del-{}", rec.id),
                                &format!("Delete {}", rec.name),
                                Builtin::Trash,
                            )
                            .on_press(move |app: &mut App, _| {
                                delete_custom_tool(app, rec_del.clone())
                            })
                            .build(cx),
                        ),
                    ],
                )
                .key(format!("tools-ct-row-{}", rec.id))
                .label(rec.name.clone())
                .cursor(Cursor::Pointer)
                .on_press(move |app: &mut App| app.tools.load_custom_tool_into_editor(&rec_click))
        })
        .collect();
    part.body([table.body(cx, "tools-ct-list", "tools-ct-list-scroll", rows, None)])
        .build(t)
}

fn editor_part(app: &App, cx: &Cx, width: f32) -> El<App> {
    let t = cx.theme();
    let size = Size::of(width);
    let tk = Tokens::of(t);
    let st = &app.tools;
    let is_http = st.custom_kind() == "http";
    // Text boxes sit under their labels, as wide as the form; selects and the switch stay on
    // their label's line.
    let mut tool_rows = vec![
        form::stacked(
            cx,
            "tools-ct-name-row",
            "Name",
            "",
            ui::field(cx, "tools-ct-name", "Name", st.ct_name.as_str())
                .placeholder("Tool name")
                .on_change(|app: &mut App, _, v| app.tools.ct_name = v)
                .build(cx),
        ),
        form::stacked(
            cx,
            "tools-ct-desc-row",
            "Description",
            "Say passive to lock it to read-only methods.",
            ui::field(
                cx,
                "tools-ct-desc",
                "Description",
                st.ct_description.as_str(),
            )
            .placeholder("What it does")
            .on_change(|app: &mut App, _, v| app.tools.ct_description = v)
            .build(cx),
        ),
        form::row(
            cx,
            "tools-ct-kind-row",
            size,
            "Kind",
            "",
            ui::select("tools-ct-kind", "Kind")
                .options(["HTTP", "Command"])
                .selected(Some(st.ct_kind_idx))
                .open(st.open_menu == Some(OpenMenu::CustomKind))
                .on_open(|app: &mut App, open| {
                    app.tools.open_menu = open.then_some(OpenMenu::CustomKind)
                })
                .on_choose(|app, idx| {
                    app.tools.ct_kind_idx = idx;
                    app.tools.ct_dry_run = None;
                    app.tools.open_menu = None;
                })
                .max_w(160.0)
                .build(cx),
        ),
    ];
    if is_http {
        tool_rows.push(form::row(
            cx,
            "tools-ct-method-row",
            size,
            "Method",
            "",
            ui::select("tools-ct-method", "Method")
                .options(HTTP_METHODS)
                .selected(Some(st.ct_method_idx))
                .open(st.open_menu == Some(OpenMenu::HttpMethod))
                .on_open(|app: &mut App, open| {
                    app.tools.open_menu = open.then_some(OpenMenu::HttpMethod)
                })
                .on_choose(|app, idx| {
                    app.tools.ct_method_idx = idx;
                    app.tools.open_menu = None;
                })
                .max_w(160.0)
                .build(cx),
        ));
    }
    tool_rows.push(form::row(
        cx,
        "tools-ct-enabled-row",
        size,
        "Enabled",
        "Agents can call it only while it is on.",
        ui::switch("tools-ct-enabled", "Enabled")
            .on(st.ct_enabled)
            .hide_label()
            .on_change(|app: &mut App, _, v| app.tools.ct_enabled = v)
            .build(cx),
    ));

    let mut template_rows = vec![form::stacked(
        cx,
        "tools-ct-target-row",
        if is_http {
            "URL template"
        } else {
            "Command template"
        },
        "Write {{name}} where a parameter goes.",
        ui::field(
            cx,
            "tools-ct-target",
            "Target template",
            st.ct_target.as_str(),
        )
        .placeholder(if is_http {
            "http://127.0.0.1:3000/api/invoices/{{id}}"
        } else {
            "curl -sI {{url}}"
        })
        .on_change(|app: &mut App, _, v| app.tools.ct_target = v)
        .build(cx)
        .w_full(),
    )];
    if is_http {
        template_rows.push(form::stacked(
            cx,
            "tools-ct-body-row",
            "Body template",
            "Optional.",
            ui::text_area("tools-ct-body", "Body template", st.ct_body.clone())
                .placeholder("{\"id\":\"{{id}}\"}")
                .mono()
                .on_change(|app: &mut App, _, v| app.tools.ct_body = v)
                .build(cx),
        ));
    }
    // The schema is part of the tool, saved with it; the parameters are what one run fills in.
    template_rows.push(form::stacked(
        cx,
        "tools-ct-schema-row",
        "Parameter schema",
        "Optional JSON Schema the parameters must match.",
        ui::text_area("tools-ct-schema", "JSON Schema", st.ct_schema.clone())
            .placeholder("{\"type\":\"object\"}")
            .mono()
            .on_change(|app: &mut App, _, v| app.tools.ct_schema = v)
            .build(cx),
    ));
    let input_rows = [form::stacked(
        cx,
        "tools-ct-params-row",
        "Parameters",
        "A JSON object; dry run and execute fill the template with it.",
        ui::text_area("tools-ct-params", "Parameters JSON", st.ct_params.clone())
            .placeholder("{\"id\":\"101\"}")
            .mono()
            .on_change(|app: &mut App, _, v| app.tools.ct_params = v)
            .build(cx),
    )];
    let save = form::actions(
        "tools-ct-save-row",
        [
            el().grow(1.0),
            ui::button(cx, "tools-ct-save", "Save tool", Kind::Primary)
                .on_press(|app, _| save_custom_tool(app))
                .build(cx),
        ],
    );

    let approval = st.ct_pending_approval.as_ref().map(|approval| {
        let runs = approval.runs.clone();
        col().key("tools-ct-approval").w_full().child(
            row()
                .w_full()
                .pad_xy(tk.inset, tk.gap)
                .gap(tk.gap)
                .align(Align::Center)
                .child(
                    role::body(
                        t,
                        format!(
                            "Running \"{}\" needs approval: {}",
                            approval.tool_name, approval.reason
                        ),
                    )
                    .color(t.colors.warning)
                    .min_w(0.0)
                    .grow(1.0),
                )
                .child(
                    ui::button_row("tools-ct-approval-actions")
                        .button("tools-ct-approval-cancel", "Cancel", Kind::Ghost, |b| {
                            b.on_press(|app: &mut App, _| app.tools.ct_pending_approval = None)
                        })
                        .button(
                            "tools-ct-approval-run",
                            "Approve and run",
                            Kind::Primary,
                            |b| {
                                b.on_press(move |app: &mut App, _| {
                                    execute_custom_tool_action(app, Some(runs.clone()));
                                })
                            },
                        )
                        .build(cx),
                ),
        )
    });

    // The tool, what it sends, saving it; then a run's input and what the run gave, in the
    // order they happen.
    let mut body = col()
        .key("tools-ct-editor")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .fade_scroll_y(cx, "tools-ct-tab", ui::Surface::Island)
        .pad_xy(tk.inset, tk.inset)
        .gap(space::XL)
        .child(form::section(cx, "tools-ct-tool", "Tool", None, tool_rows))
        .child(
            col()
                .w_full()
                .child(form::section(
                    cx,
                    "tools-ct-template",
                    "Template",
                    None,
                    template_rows,
                ))
                .child(save),
        )
        .child(form::section(
            cx,
            "tools-ct-input",
            "Run input",
            None,
            input_rows,
        ));

    if let Some(dry) = &st.ct_dry_run {
        let color = match dry.policy_decision.as_str() {
            "allow" => t.colors.success,
            "ask" => t.colors.warning,
            _ => t.colors.danger,
        };
        body = body.child(form::section(
            cx,
            "tools-ct-dryrun-result",
            "Dry run",
            None,
            [
                form::row(
                    cx,
                    "tools-ct-dry-policy",
                    size,
                    "Policy",
                    "",
                    role::body(t, ui::text::capitalize(&dry.policy_decision)).color(color),
                ),
                form::stacked(
                    cx,
                    "tools-ct-dry-reason",
                    "Reason",
                    "",
                    role::body(t, dry.policy_reason.as_str()),
                ),
                form::stacked(
                    cx,
                    "tools-ct-dry-rendered",
                    "Rendered",
                    "",
                    role::data(t, dry.rendered_target.as_str())
                        .max_lines(1)
                        .min_w(0.0)
                        .tooltip(dry.rendered_target.clone()),
                ),
            ],
        ));
    }
    if let Some(res) = &st.ct_exec_result {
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
        let status = match res.status_code {
            Some(code) => format!("HTTP {code}"),
            None => format!("Exit {}", res.exit_code),
        };
        let mut facts = format!("{status}, {} ms", res.duration_ms);
        if res.truncated {
            facts.push_str(", truncated");
        }
        let version = ui::text_version(&out_text);
        body = body.child(form::section(
            cx,
            "tools-ct-output-section",
            "Output",
            None,
            [
                row()
                    .key("tools-ct-output-facts")
                    .w_full()
                    .pad_xy(0.0, tk.gap)
                    .gap(tk.gap)
                    .align(Align::Center)
                    .child(role::body_strong(t, res.tool_name.as_str()).min_w(0.0))
                    .child(ui::text::data(t, facts).color(ui::tool::tone_ink(t, run_tone(res))))
                    .child(el().grow(1.0))
                    .child(
                        ui::button(cx, "tools-ct-clear-out", "Clear", Kind::Ghost)
                            .on_press(|app: &mut App, _| app.tools.ct_exec_result = None)
                            .build(cx),
                    ),
                ui::code_view("tools-ct-output", out_text, version)
                    .max_height(220.0)
                    .build(cx),
            ],
        ));
    }
    let title = match st.ct_name.trim() {
        "" => "Custom tool".to_string(),
        name => name.to_string(),
    };
    ui::part("tools-ct-editor-part")
        .title(title)
        .body(approval.into_iter().chain([body]))
        .build(t)
}

/// A run's tone: an HTTP tool by its status code (it always exits 0), a command by its exit code.
fn run_tone(res: &CustomToolRunOutput) -> Tone {
    let ok = match res.status_code {
        Some(code) => code < 400,
        None => res.exit_code == 0,
    };
    if ok { Tone::Success } else { Tone::Danger }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use policy::ScopePolicy;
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

    fn dry(target: &str) -> CustomToolDryRunResult {
        CustomToolDryRunResult {
            kind: "http".into(),
            rendered_target: target.into(),
            rendered_body: String::new(),
            policy_decision: "allow".into(),
            policy_reason: String::new(),
        }
    }

    #[test]
    fn a_dry_run_lands_only_while_the_tool_it_ran_for_is_open() {
        // Started on ct-1; ct-2 was opened before the answer came.
        let mut st = State {
            ct_selected_id: Some("ct-2".into()),
            ..State::default()
        };
        apply_dry_run(&mut st, Some("ct-1".into()), dry("http://a"));
        assert!(st.ct_dry_run.is_none(), "ct-2 does not show ct-1's run");
        apply_dry_run(&mut st, Some("ct-2".into()), dry("http://b"));
        assert_eq!(st.ct_dry_run.unwrap().rendered_target, "http://b");
    }

    #[test]
    fn an_approval_runs_only_the_command_that_was_shown() {
        let dir = tempfile::tempdir().unwrap();
        domain::init_workspace(&dir.path().join(".penta/workspace"), "lab", &[]).unwrap();
        let folder = dir.path().to_path_buf();
        // The host outlives the runtime the calls run on: it has one of its own.
        let host = Arc::new(Host::open(&folder).unwrap());
        approval_gate::save_rule(
            &host.store,
            "ask-echo".into(),
            "Ask echo".into(),
            true,
            "argv_prefix",
            "echo".into(),
            "ask",
        )
        .unwrap();
        let run = |word: &str, approved: Option<String>| {
            let params = BTreeMap::from([("word".to_string(), json!(word))]);
            execute_custom_tool_on_host(
                Arc::clone(&host),
                CustomToolExecArgs {
                    tool_name: "say".into(),
                    description: String::new(),
                    kind: "command".into(),
                    template: CustomToolTemplate {
                        method: "GET".into(),
                        target: "echo {{word}}".into(),
                        body: String::new(),
                    },
                    params_val: json!({ "word": word }),
                    params_map: params,
                    approved,
                },
            )
        };
        let calls = async {
            let CustomExecOutcome::NeedsApproval { runs, .. } = run("shown", None).await else {
                panic!("the rule asks");
            };
            assert!(matches!(
                run("changed", Some(runs.clone())).await,
                CustomExecOutcome::NeedsApproval { .. }
            ));
            assert!(matches!(
                run("shown", Some(runs)).await,
                CustomExecOutcome::Finished { .. }
            ));
        };
        tokio::runtime::Runtime::new().unwrap().block_on(calls);
    }

    #[test]
    fn an_approval_sends_only_the_request_that_was_shown() {
        let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = server.local_addr().unwrap();
        std::thread::spawn(move || {
            use std::io::{Read, Write};
            for conn in server.incoming() {
                let Ok(mut conn) = conn else { continue };
                let _ = conn.read(&mut [0_u8; 4096]);
                let _ = conn.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
            }
        });
        let dir = tempfile::tempdir().unwrap();
        let target = format!("{addr}");
        domain::init_workspace(
            &dir.path().join(".penta/workspace"),
            "lab",
            &["127.0.0.1".to_string()],
        )
        .unwrap();
        let folder = dir.path().to_path_buf();
        let host = Arc::new(Host::open(&folder).unwrap());
        approval_gate::save_rule(
            &host.store,
            "ask-get".into(),
            "Ask".into(),
            true,
            "string",
            "127.0.0.1".into(),
            "ask",
        )
        .unwrap();
        let run = |path: &str, approved: Option<String>| {
            execute_custom_tool_on_host(
                Arc::clone(&host),
                CustomToolExecArgs {
                    tool_name: "look".into(),
                    description: String::new(),
                    kind: "http".into(),
                    template: CustomToolTemplate {
                        method: "GET".into(),
                        target: format!("http://{target}/{{{{path}}}}"),
                        body: String::new(),
                    },
                    params_val: json!({ "path": path }),
                    params_map: BTreeMap::from([("path".to_string(), json!(path))]),
                    approved,
                },
            )
        };
        let calls = async {
            let CustomExecOutcome::NeedsApproval { runs, .. } = run("shown", None).await else {
                panic!("the rule asks");
            };
            assert!(matches!(
                run("changed", Some(runs.clone())).await,
                CustomExecOutcome::NeedsApproval { .. }
            ));
            assert!(matches!(
                run("shown", Some(runs)).await,
                CustomExecOutcome::Finished { .. }
            ));
        };
        tokio::runtime::Runtime::new().unwrap().block_on(calls);
    }

    #[test]
    fn two_tools_saved_in_one_millisecond_get_two_ids() {
        let record = |id: &str| CustomToolRecord {
            id: id.into(),
            name: "t".into(),
            description: String::new(),
            kind: "http".into(),
            schema_json: String::new(),
            template_json: "{}".into(),
            enabled: true,
            updated_at_ms: 0,
        };
        assert_eq!(new_tool_id(&[], 7), "ct-7");
        assert_eq!(new_tool_id(&[record("ct-7")], 7), "ct-7-1");
        assert_eq!(
            new_tool_id(&[record("ct-7"), record("ct-7-1")], 7),
            "ct-7-2"
        );
    }
}

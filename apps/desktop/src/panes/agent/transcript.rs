//! The chat column: the transcript of the open chat (or what an empty one offers) over the
//! composer. Tool calls are folded to a line with what they came to; one that waits is
//! followed by its approval, and an error says what to do and offers one retry.

use serde_json::Value;
use weft::kit::{ReasoningCard, ReasoningStep};
use weft::{Align, Builtin, Cx, El, col, el, row, wrap_row};

use policy::{Action, ApprovalScope, FileAccess, MethodClass, ReWriteKind, Resource};

use super::acp::{PendingPermissionView, always_allow_permission, respond_permission};
use super::autonomous::{ToolCallDecision, resolve_tool_call, retry_last};
use super::chat;
use super::chats::ChatView;
use super::composer;
use super::mentor;
use super::model::{
    AgentEntry, AgentTaskState, Backend, ChatId, ChatMode, FinishReason, PlanStep, ToolStatus,
    result_summary, tool_target,
};
use super::said::said;
use crate::App;
use ui::{self, Kind, Tokens, space, text};

/// The starters of each empty chat: the names of a label's words and of what it puts in the
/// composer.
type Starters = [(&'static str, &'static str); 3];

const EXAMPLE_PROMPTS: Starters = [
    ("agent.starter.map", "agent.starter.map_prompt"),
    ("agent.starter.idor", "agent.starter.idor_prompt"),
    ("agent.starter.proofs", "agent.starter.proofs_prompt"),
];

const ASK_PROMPTS: Starters = [
    (
        "agent.starter.unverified",
        "agent.starter.unverified_prompt",
    ),
    ("agent.starter.coverage", "agent.starter.coverage_prompt"),
    ("agent.starter.login", "agent.starter.login_prompt"),
];

const PLAN_PROMPTS: Starters = [
    ("agent.starter.plan_idor", "agent.starter.plan_idor_prompt"),
    ("agent.starter.plan_enum", "agent.starter.plan_enum_prompt"),
    (
        "agent.starter.plan_tokens",
        "agent.starter.plan_tokens_prompt",
    ),
];

/// The empty chat's title, its one sentence and its starters.
fn opening(app: &App) -> (String, String, Vec<(String, String)>) {
    let a = &app.agent.autonomous;
    let setup = a.setup();
    let owned = |list: &Starters| {
        list.iter()
            .map(|(label, prompt)| (app.text(label), app.text(prompt)))
            .collect()
    };
    if let Some(Backend::Acp(id)) = &setup.backend {
        let name = app
            .agent
            .linked
            .acp_agent(id)
            .map_or_else(|| id.clone(), |agent| agent.name.clone());
        return (
            app.format("agent.open.acp_title", &[("name", &name)]),
            app.text("agent.open.acp"),
            owned(&EXAMPLE_PROMPTS),
        );
    }
    let (title, sentence, starters) = match setup.mode {
        ChatMode::Ask => (
            "agent.open.ask_title",
            "agent.open.ask",
            owned(&ASK_PROMPTS),
        ),
        ChatMode::Plan => (
            "agent.open.plan_title",
            "agent.open.plan",
            owned(&PLAN_PROMPTS),
        ),
        ChatMode::Act => (
            "agent.open.act_title",
            "agent.open.act",
            owned(&EXAMPLE_PROMPTS),
        ),
        ChatMode::Mentor => (
            "agent.open.mentor_title",
            "agent.open.mentor",
            mentor::example_prompts(&app.agent.mentor.cards)
                .into_iter()
                .map(|p| (shortened(&p), p))
                .collect(),
        ),
    };
    (app.text(title), app.text(sentence), starters)
}

/// A starter's label for a prompt that has none of its own.
fn shortened(prompt: &str) -> String {
    if prompt.chars().count() <= 26 {
        return prompt.to_string();
    }
    let head: String = prompt.chars().take(25).collect();
    format!("{}…", head.trim_end())
}

/// The chat column: the transcript (or the empty chat) over the composer.
pub fn view(app: &App, cx: &Cx, width: f32, height: f32) -> El<App> {
    let a = &app.agent.autonomous;
    let body = match a.open.as_ref().filter(|c| !c.entries.is_empty()) {
        Some(chat_view) => chat::transcript(
            cx,
            "agent-transcript",
            width,
            turns(app, cx, width, chat_view),
        ),
        None => {
            let (title, sentence, starters) = opening(app);
            chat::empty_chat(
                cx,
                "agent-empty",
                width,
                &title,
                &sentence,
                &starters,
                composer::fill,
            )
        }
    };
    app.agent.autonomous.md.sweep();
    col()
        .key("agent-chat")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(body)
        .child(composer::composer(app, cx, width, height))
}

fn turns(app: &App, cx: &Cx, width: f32, view: &ChatView) -> Vec<El<App>> {
    let md = &app.agent.autonomous.md;
    let id = view.meta.id;
    let idle = view.state == AgentTaskState::Idle;
    let last = view.entries.len().saturating_sub(1);
    let mut out = Vec::new();
    // Calls in a row are one group: close together, apart from the text around them.
    let mut calls: Vec<El<App>> = Vec::new();
    let mut waiting = view.state == AgentTaskState::WaitingApproval;
    for (idx, entry) in view.entries.iter().enumerate() {
        if !matches!(entry, AgentEntry::Tool { .. }) {
            close_calls(&mut out, &mut calls, idx);
        }
        match entry {
            AgentEntry::User {
                at_ms,
                text: words,
                attached,
                goal,
            } => {
                let mut meta: Vec<String> = Vec::new();
                if goal.is_some() {
                    meta.push(app.text("agent.goal"));
                }
                meta.extend(attached.iter().cloned());
                out.push(chat::user_turn(
                    cx,
                    &format!("agent-user-{idx}-{at_ms}"),
                    width,
                    words,
                    meta,
                ));
            }
            AgentEntry::Assistant { at_ms, text: words } => {
                out.push(chat::assistant_turn(
                    cx,
                    md,
                    &format!("agent-assistant-{idx}-{at_ms}"),
                    words,
                ));
                let reply_ends = !matches!(
                    view.entries.get(idx + 1),
                    Some(AgentEntry::Assistant { .. } | AgentEntry::Tool { .. })
                );
                if reply_ends && (idle || idx < last) {
                    out.push(chat::reply_tools(
                        cx,
                        &format!("agent-reply-{idx}-{at_ms}"),
                        words,
                        id,
                        *at_ms,
                    ));
                }
            }
            AgentEntry::Thought { at_ms, text: words } => {
                let key = format!("agent-thought-{idx}-{at_ms}");
                let thinking = idx == last && view.state == AgentTaskState::Running;
                let toggle_key = key.clone();
                let mut card = ReasoningCard::new(
                    key.clone(),
                    app.text(if thinking {
                        "agent.thinking"
                    } else {
                        "agent.thought"
                    }),
                    words.clone(),
                )
                .bare(true)
                .open(chat::is_open(app, &key))
                .on_toggle(move |app: &mut App, _| chat::toggle(app, &toggle_key));
                if thinking {
                    card = card.thinking(app.text("agent.thinking"));
                }
                out.push(card.build(cx));
            }
            AgentEntry::Tool {
                at_ms,
                call_id,
                name,
                target,
                arguments,
                status,
                result,
            } => {
                calls.push(chat::tool_row(
                    app,
                    cx,
                    chat::ToolRow {
                        key: format!("agent-tool-{idx}-{at_ms}"),
                        name,
                        target: tool_target(target, arguments),
                        status: *status,
                        summary: result
                            .as_deref()
                            .map(|r| result_summary(cx.strings(), r))
                            .unwrap_or_default(),
                        details: tool_details(app, arguments, result.as_deref()),
                        asking: *status == ToolStatus::PendingApproval,
                    },
                ));
                if *status == ToolStatus::PendingApproval {
                    waiting = true;
                    let asked = agent::ToolCall {
                        id: call_id.clone(),
                        name: name.clone(),
                        arguments: arguments.clone(),
                    };
                    if agent::tool_call_doubt(&asked).is_some() {
                        calls.push(chat::notice(
                            cx,
                            &format!("agent-doubt-{idx}-{at_ms}"),
                            &app.text("agent.unreadable_body"),
                        ));
                    }
                    let offer = view.offers.get(call_id);
                    calls.push(approval_row(app, cx, id, idx, call_id, offer));
                }
            }
            AgentEntry::Plan { steps, .. } => out.push(plan_view(
                app,
                cx,
                idx,
                steps,
                view.state == AgentTaskState::Running,
            )),
            AgentEntry::Notice {
                at_ms,
                text: words,
                error,
            } => {
                let key = format!("agent-notice-{idx}-{at_ms}");
                let words = &said(cx, words);
                if *error {
                    out.push(chat::error_turn(
                        cx,
                        &key,
                        words,
                        retry_for(app, cx, idle && idx == last, id),
                    ));
                } else {
                    out.push(chat::notice(cx, &key, words));
                }
            }
            AgentEntry::Finished {
                at_ms,
                reason,
                detail,
            } => {
                let key = format!("agent-finished-{idx}-{at_ms}");
                let detail = said(cx, detail);
                let words = if detail.is_empty() {
                    cx.text(reason.key()).to_string()
                } else {
                    format!("{}: {detail}", cx.text(reason.key()))
                };
                match reason {
                    FinishReason::Error => out.push(chat::error_turn(
                        cx,
                        &key,
                        if detail.is_empty() { &words } else { &detail },
                        retry_for(app, cx, idle && idx == last, id),
                    )),
                    FinishReason::Answered => {}
                    _ => out.push(chat::notice(cx, &key, &words)),
                }
            }
        }
    }
    close_calls(&mut out, &mut calls, view.entries.len());
    if !view.stream_text.is_empty() {
        out.push(chat::assistant_turn(
            cx,
            md,
            &format!("agent-stream-{id}"),
            &view.stream_text,
        ));
    }
    let acp = &app.agent.acp;
    if acp.chat_id == Some(id) {
        waiting |= !acp.permissions.is_empty();
        for perm in &acp.permissions {
            out.push(permission_view(cx, perm));
        }
    }
    if waiting {
        out.push(chat::status_line(
            cx,
            "agent-waiting",
            &app.text("agent.waiting"),
            false,
        ));
    } else if view.state == AgentTaskState::Running && view.stream_text.is_empty() {
        out.push(chat::status_line(
            cx,
            "agent-working",
            &app.text("agent.working"),
            true,
        ));
    }
    out
}

/// Puts the calls gathered so far into the transcript as one group.
fn close_calls(out: &mut Vec<El<App>>, calls: &mut Vec<El<App>>, before: usize) {
    if calls.is_empty() {
        return;
    }
    out.push(
        col()
            .key(format!("agent-calls-{before}"))
            .w_full()
            .gap(space::XXS)
            .children(calls.drain(..)),
    );
}

fn retry_for(app: &App, cx: &Cx, offer: bool, id: ChatId) -> Option<El<App>> {
    offer.then(|| {
        chat::retry_button(
            cx,
            "agent-retry",
            &app.text("agent.try_again"),
            move |app| retry_last(app, id),
        )
    })
}

/// A call's blocks: the command or the change it makes where its input names one, else its
/// input, then its output.
fn tool_details(app: &App, arguments: &Value, result: Option<&str>) -> Vec<chat::Detail> {
    let block = |label: String, lang, body| chat::Detail { label, lang, body };
    let named = |names: [&str; 2]| {
        names
            .iter()
            .find_map(|n| arguments.get(n).and_then(Value::as_str))
    };
    let mut out = Vec::new();
    if let Some(command) = arguments.get("command").and_then(Value::as_str) {
        out.push(block(app.text("agent.command"), "sh", command.to_string()));
    } else if let (Some(old), Some(new)) = (
        named(["old_string", "old_text"]),
        named(["new_string", "new_text"]),
    ) {
        let mut diff = String::with_capacity(old.len() + new.len() + 64);
        for (sign, side) in [('-', old), ('+', new)] {
            for line in side.lines() {
                diff.push(sign);
                diff.push_str(line);
                diff.push('\n');
            }
        }
        let label = match named(["file_path", "path"]) {
            Some(path) => app.format("agent.change_to", &[("path", &path)]),
            None => app.text("agent.change"),
        };
        out.push(block(label, "diff", diff));
    } else if !arguments.is_null() {
        out.push(block(
            app.text("agent.input"),
            "",
            serde_json::to_string_pretty(arguments).unwrap_or_else(|_| arguments.to_string()),
        ));
    }
    if let Some(res) = result {
        out.push(block(app.text("agent.output"), "", res.to_string()));
    }
    out
}

/// An agent's plan: its steps on one rail, open until folded.
fn plan_view(app: &App, cx: &Cx, idx: usize, steps: &[PlanStep], running: bool) -> El<App> {
    let key = format!("agent-plan-{idx}");
    let folded = format!("{key}-folded");
    let done = steps.iter().filter(|s| s.done).count();
    let active = running
        .then(|| steps.iter().position(|s| !s.done))
        .flatten();
    let rail = steps.iter().enumerate().map(|(i, step)| {
        if step.done {
            ReasoningStep::done(step.content.clone())
        } else if active == Some(i) {
            ReasoningStep::active(step.content.clone())
        } else {
            ReasoningStep::pending(step.content.clone())
        }
    });
    let total = steps.len();
    let title = app.format("agent.plan_done", &[("done", &done), ("total", &total)]);
    ReasoningCard::new(key, title, "")
        .steps(rail)
        .bare(true)
        .open(!chat::is_open(app, &folded))
        .on_toggle(move |app: &mut App, _| chat::toggle(app, &folded))
        .build(cx)
}

/// What "Always allow" covers, in the words shown under the buttons.
fn offer_line(cx: &Cx, key: &str, offer: &ApprovalScope) -> El<App> {
    text::caption(
        cx.theme(),
        cx.format(
            "agent.gate.always_covers",
            &[("scope", &scope_words(cx, offer))],
        ),
    )
    // The end of the line says which credentials are left out.
    .max_lines(6)
    .key(key)
}

/// What "Always allow" covers, in the window's language. The scope keeps its parts to itself,
/// so they are read from the form it is saved in; its own English says whatever is not.
fn scope_words(cx: &Cx, scope: &ApprovalScope) -> String {
    #[derive(serde::Deserialize)]
    struct Parts {
        resource: Resource,
        action: Action,
    }
    let Ok(parts) = serde_json::to_value(scope).and_then(serde_json::from_value::<Parts>) else {
        return scope.to_string();
    };
    match (parts.resource, parts.action) {
        (
            Resource::Http(origin),
            Action::Http {
                tool,
                methods,
                roles,
            },
        ) => {
            let methods = cx.text(match methods {
                MethodClass::Read => "agent.scope.methods_read",
                MethodClass::Write => "agent.scope.methods_write",
                MethodClass::Delete => "agent.scope.methods_delete",
            });
            let roles = roles.into_iter().reduce(|first, second| {
                cx.format("agent.scope.and", &[("first", &first), ("second", &second)])
            });
            let args: [(&str, &dyn std::fmt::Display); 3] =
                [("tool", &tool), ("methods", &methods), ("origin", &origin)];
            match roles {
                Some(roles) => cx.format(
                    "agent.scope.http_as",
                    &[args[0], args[1], args[2], ("roles", &roles)],
                ),
                None => cx.format("agent.scope.http_bare", &args),
            }
        }
        (Resource::File(path), Action::File(access)) => cx.format(
            match access {
                FileAccess::Read => "agent.scope.reading",
                FileAccess::Write => "agent.scope.writing",
            },
            &[("path", &path.display())],
        ),
        // The command is quoted the way the shell reads it, which its own words already are.
        (Resource::Shell(_), _) => {
            let words = scope.to_string();
            words.strip_prefix("commands starting with: ").map_or_else(
                || words.clone(),
                |command| cx.format("agent.scope.commands", &[("command", &command)]),
            )
        }
        (Resource::ReProject(id), Action::ReWrite(kind)) => cx.format(
            match kind {
                ReWriteKind::Rename => "agent.scope.renames",
                ReWriteKind::Comment => "agent.scope.comments",
            },
            &[("id", &id)],
        ),
        _ => scope.to_string(),
    }
}

/// Allow, Allow always (where the call has a scope to save) or Deny for a tool call that waits,
/// with a note for the agent when it is denied.
fn approval_row(
    app: &App,
    cx: &Cx,
    chat_id: ChatId,
    idx: usize,
    call_id: &str,
    offer: Option<&ApprovalScope>,
) -> El<App> {
    let tk = Tokens::of(cx.theme());
    let decide = |decision: ToolCallDecision| {
        let id = call_id.to_string();
        move |app: &mut App, _: &mut weft::Act| {
            resolve_tool_call(app, chat_id, id.clone(), decision);
        }
    };
    let (reject, always, approve) = (
        decide(ToolCallDecision::Reject),
        decide(ToolCallDecision::ApproveAlways),
        decide(ToolCallDecision::Approve),
    );
    let id_input = call_id.to_string();
    let redirect = app
        .agent
        .autonomous
        .redirect_inputs
        .get(call_id)
        .cloned()
        .unwrap_or_default();
    let mut actions = ui::button_row(&format!("agent-gate-{idx}-actions")).button(
        &format!("agent-reject-{idx}"),
        cx.text("agent.gate.deny"),
        Kind::Danger,
        move |b| b.on_press(reject),
    );
    if offer.is_some() {
        actions = actions.button(
            &format!("agent-always-{idx}"),
            cx.text("agent.gate.always"),
            Kind::Quiet,
            move |b| b.on_press(always),
        );
    }
    let actions = actions.button(
        &format!("agent-approve-{idx}"),
        cx.text("agent.gate.allow"),
        Kind::Primary,
        move |b| b.on_press(approve),
    );
    let gate = wrap_row()
        .key(format!("agent-gate-{idx}"))
        .w_full()
        .gap(tk.gap)
        .align(Align::Center)
        .child(actions.build(cx))
        .child(
            ui::field(
                cx,
                &format!("agent-redirect-{idx}"),
                cx.text("agent.gate.note"),
                redirect,
            )
            .placeholder(cx.text("agent.gate.note_placeholder"))
            .on_change(move |app: &mut App, _, v| {
                app.agent
                    .autonomous
                    .redirect_inputs
                    .insert(id_input.clone(), v);
            })
            .build(cx)
            .grow(1.0)
            .min_w(200.0),
        );
    let block = col().w_full().gap(space::SM).child(gate);
    match offer {
        Some(offer) => block.child(offer_line(cx, &format!("agent-gate-{idx}-offer"), offer)),
        None => block,
    }
}

/// What an ACP agent asks to run, with the options it offers and Deny.
fn permission_view(cx: &Cx, perm: &PendingPermissionView) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    // The order of `approval_row`: no first, yes for good, and yes once last as the primary.
    let is_no = |i: &usize| {
        matches!(
            perm.options[*i].kind.as_str(),
            "reject_once" | "reject_always"
        )
    };
    let is_kind = |i: usize, kind: &str| perm.options[i].kind == kind;
    let (mut no, mut yes): (Vec<usize>, Vec<usize>) = (0..perm.options.len()).partition(is_no);
    no.sort_by_key(|&i| !is_kind(i, "reject_once"));
    // The agent may offer several "allow once" options: only the first is the primary.
    let once = yes.iter().position(|&i| is_kind(i, "allow_once"));
    let once = once.map(|at| yes.remove(at));
    let mut group = ui::button_row("agent-acp-perm-actions");
    // The agent's own "reject once" is Penta's Deny; a second one beside it would say it twice.
    let plain_no = no.first().is_some_and(|&i| is_kind(i, "reject_once"));
    if !plain_no {
        let key = perm.key.clone();
        group = group.button(
            "agent-acp-perm-cancel",
            cx.text("agent.gate.deny"),
            Kind::Danger,
            move |b| b.on_press(move |app: &mut App, _| respond_permission(app, key.clone(), None)),
        );
    }
    let option = |group: ui::ButtonRow<App>, idx: usize, kind: Kind| {
        let opt = &perm.options[idx];
        let key = perm.key.clone();
        let opt_id = Some(opt.option_id.clone());
        group.button(
            &format!("agent-acp-perm-opt-{idx}"),
            &opt.name,
            kind,
            move |b| {
                b.on_press(move |app: &mut App, _| {
                    respond_permission(app, key.clone(), opt_id.clone());
                })
            },
        )
    };
    for (at, idx) in no.into_iter().enumerate() {
        // A row has one destructive button: the plain no.
        let kind = if plain_no && at == 0 {
            Kind::Danger
        } else {
            Kind::Quiet
        };
        group = option(group, idx, kind);
    }
    if perm.offer.is_some() {
        let key = perm.key.clone();
        group = group.button(
            "agent-acp-perm-always",
            cx.text("agent.gate.always"),
            Kind::Quiet,
            move |b| b.on_press(move |app: &mut App, _| always_allow_permission(app, key.clone())),
        );
    }
    for idx in yes {
        group = option(group, idx, Kind::Quiet);
    }
    if let Some(idx) = once {
        group = option(group, idx, Kind::Primary);
    }
    let actions = wrap_row()
        .w_full()
        .gap(tk.gap)
        .align(Align::Center)
        .child(group.build(cx));
    let mut block = col()
        .key("agent-acp-permission-gate")
        .w_full()
        .gap(space::SM)
        .child(
            row()
                .w_full()
                .h(tk.control_h)
                .gap(space::SM)
                .align(Align::Center)
                .child(
                    weft::icon(Builtin::Shield)
                        .size(tk.icon)
                        .color(t.colors.warning)
                        .el()
                        .shrink(0.0),
                )
                .child(text::data(t, perm.tool_kind.clone()).shrink(0.0))
                .child(
                    text::caption(t, perm.title.clone())
                        .max_lines(1)
                        .tooltip(perm.title.clone())
                        .min_w(0.0)
                        .shrink(1.0),
                )
                .child(el().grow(1.0))
                .child(
                    text::caption(t, cx.text("agent.status.pending"))
                        .color(t.colors.warning)
                        .shrink(0.0),
                ),
        )
        .child(text::body(t, super::acp::reason_words(cx, &perm.reason)));
    if let Some(cmd) = &perm.command {
        block = block.child(
            ui::code_view(
                format!("agent-acp-perm-cmd-{}", perm.key),
                cmd.clone(),
                ui::text_version(cmd),
            )
            .max_height(160.0)
            .build(cx),
        );
    }
    if perm.command_is_title {
        block = block
            .child(text::caption(t, cx.text("agent.gate.titled")).key("agent-acp-perm-titled"));
    }
    if let Some(input) = &perm.input {
        block = block.child(
            ui::code_view(
                format!("agent-acp-perm-input-{}", perm.key),
                input.clone(),
                ui::text_version(input),
            )
            .max_height(160.0)
            .build(cx),
        );
    }
    block = block.child(actions);
    match &perm.offer {
        Some(offer) => block.child(offer_line(cx, "agent-acp-perm-offer", offer)),
        None => block,
    }
}

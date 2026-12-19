//! The chat column: the transcript of the open chat (or what an empty one offers) over the
//! composer. Tool calls are folded to a line with what they came to; one that waits is
//! followed by its approval, and an error says what to do and offers one retry.

use weft::kit::Tone;
use weft::{Align, Builtin, Cx, El, col, el, row, wrap_row};

use super::acp::{PendingPermissionView, respond_permission};
use super::autonomous::{ToolCallDecision, resolve_tool_call, retry_last};
use super::chat;
use super::chats::ChatView;
use super::composer;
use super::mentor;
use super::model::{
    AgentEntry, AgentTaskState, Backend, ChatId, ChatMode, FinishReason, ToolStatus,
    result_summary, tool_target,
};
use crate::App;
use ui::{self, Kind, Tokens, space, text};

const EXAMPLE_PROMPTS: [&str; 3] = [
    "List the in-scope hosts and the endpoints History has seen for each.",
    "Search History for requests that carry an object id and check them for IDOR between the two roles.",
    "Review the open findings and propose a proof-of-concept request for each.",
];

const ASK_PROMPTS: [&str; 3] = [
    "Which findings are still unverified, and what would verify each?",
    "Which in-scope hosts have no coverage recorded yet?",
    "What has History recorded for the login endpoints?",
];

const PLAN_PROMPTS: [&str; 3] = [
    "Plan a test of the invoice endpoints for IDOR between two roles.",
    "Plan how to check the login form for account enumeration.",
    "Plan a review of how the API handles its tokens.",
];

fn line_and_prompts(app: &App) -> (String, Vec<String>) {
    let a = &app.agent.autonomous;
    let setup = a.setup();
    if let Some(Backend::Acp(id)) = &setup.backend {
        let name = app
            .agent
            .linked
            .acp_agent(id)
            .map_or_else(|| id.clone(), |agent| agent.name.clone());
        return (
            format!("Work with {name}"),
            EXAMPLE_PROMPTS.iter().map(|p| (*p).to_string()).collect(),
        );
    }
    let strings = |list: &[&str]| list.iter().map(|p| (*p).to_string()).collect();
    match setup.mode {
        ChatMode::Ask => (
            "Ask about this workspace".to_string(),
            strings(&ASK_PROMPTS),
        ),
        ChatMode::Plan => ("Plan a test".to_string(), strings(&PLAN_PROMPTS)),
        ChatMode::Act => (
            "What should the agent test?".to_string(),
            strings(&EXAMPLE_PROMPTS),
        ),
        ChatMode::Mentor => (
            "Learn what to test and why".to_string(),
            mentor::example_prompts(&app.agent.mentor.cards),
        ),
    }
}

/// The chat column: the transcript (or the empty chat) over the composer.
pub fn view(app: &App, cx: &Cx, width: f32) -> El<App> {
    let a = &app.agent.autonomous;
    let body = match a.open.as_ref().filter(|c| !c.entries.is_empty()) {
        Some(chat_view) => chat::transcript(
            cx,
            "agent-transcript",
            width,
            turns(app, cx, width, chat_view),
        ),
        None => {
            let (line, prompts) = line_and_prompts(app);
            chat::empty_chat(cx, "agent-empty", width, &line, &prompts, composer::fill)
        }
    };
    app.agent.autonomous.md.sweep();
    col()
        .key("agent-chat")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(body)
        .children(taint_chip(app, cx))
        .child(composer::composer(app, cx, width))
}

/// Stays above the composer while the open chat's run is tainted by instruction-like tool
/// output; ACP chats carry a note that the guard does not reach an external agent's own tools.
fn taint_chip(app: &App, cx: &Cx) -> Option<El<App>> {
    let a = &app.agent.autonomous;
    if let Some(note) = a.open.as_ref().and_then(|c| c.taint.as_ref()) {
        let rest = if a.setup().backend.as_ref().is_some_and(|b| b.is_acp()) {
            "Penta cannot hold this agent's calls: read its next permission request with care."
        } else {
            "Calls that change state need your approval until you clear it."
        };
        let words = format!(
            "Tainted: instruction-like content in `{}` ({}). {rest}",
            note.label,
            note.rule.replace('_', " ")
        );
        return Some(chat::warning_line(cx, "agent-taint-chip", &words));
    }
    a.setup().backend.as_ref().is_some_and(|b| b.is_acp()).then(|| {
        chat::notice(
            cx,
            "agent-acp-guard-note",
            "Penta cannot see what this agent's own tools return, so the prompt-injection guard does not cover it.",
        )
    })
}

fn turns(app: &App, cx: &Cx, width: f32, view: &ChatView) -> Vec<El<App>> {
    let md = &app.agent.autonomous.md;
    let id = view.meta.id;
    let idle = view.state == AgentTaskState::Idle;
    let last = view.entries.len().saturating_sub(1);
    let mut out = Vec::new();
    for (idx, entry) in view.entries.iter().enumerate() {
        match entry {
            AgentEntry::User {
                at_ms,
                text: words,
                attached,
                goal,
            } => {
                let mut meta: Vec<String> = Vec::new();
                if goal.is_some() {
                    meta.push("Goal".to_string());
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
                    out.push(chat::copy_reply(
                        cx,
                        &format!("agent-copy-{idx}-{at_ms}"),
                        words,
                    ));
                }
            }
            AgentEntry::Thought { at_ms, text: words } => out.push(chat::tool_row(
                app,
                cx,
                chat::ToolRow {
                    key: format!("agent-thought-{idx}-{at_ms}"),
                    name: "Thinking",
                    target: words.lines().next().unwrap_or_default().to_string(),
                    status: "",
                    summary: String::new(),
                    tone: Tone::Neutral,
                    details: vec![("Thought", words.clone())],
                    requests: Vec::new(),
                },
            )),
            AgentEntry::Tool {
                at_ms,
                call_id,
                name,
                target,
                arguments,
                status,
                result,
            } => {
                let mut details = Vec::new();
                if !arguments.is_null() {
                    details.push((
                        "Input",
                        serde_json::to_string_pretty(arguments)
                            .unwrap_or_else(|_| arguments.to_string()),
                    ));
                }
                if let Some(res) = result {
                    details.push(("Output", res.clone()));
                }
                out.push(chat::tool_row(
                    app,
                    cx,
                    chat::ToolRow {
                        key: format!("agent-tool-{idx}-{at_ms}"),
                        name,
                        target: tool_target(target, arguments),
                        status: status.label(),
                        summary: result.as_deref().map(result_summary).unwrap_or_default(),
                        tone: status.tone(),
                        details,
                        requests: crate::panes::message::Message::from_tool_call(name, arguments),
                    },
                ));
                if *status == ToolStatus::PendingApproval {
                    let held = view.taint.as_ref().filter(|n| n.held.contains(call_id));
                    if let Some(note) = held {
                        out.push(chat::warning_line(
                            cx,
                            &format!("agent-taint-{idx}"),
                            &format!(
                                "Held: `{}` returned instruction-like content ({}): \"{}\"",
                                note.label,
                                note.rule.replace('_', " "),
                                note.excerpt
                            ),
                        ));
                    }
                    out.push(approval_row(app, cx, id, idx, call_id, held.is_some()));
                }
            }
            AgentEntry::Plan { steps, .. } => out.push(plan_view(cx, idx, steps)),
            AgentEntry::Agents { nodes, .. } => out.push(agents_view(app, cx, id, idx, nodes)),
            AgentEntry::Notice {
                at_ms,
                text: words,
                error,
            } => {
                let key = format!("agent-notice-{idx}-{at_ms}");
                if *error {
                    out.push(chat::error_turn(
                        cx,
                        &key,
                        words,
                        retry_for(cx, idle && idx == last, id),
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
                let words = if detail.is_empty() {
                    reason.label().to_string()
                } else {
                    format!("{}: {detail}", reason.label())
                };
                match reason {
                    FinishReason::Error => out.push(chat::error_turn(
                        cx,
                        &key,
                        &words,
                        retry_for(cx, idle && idx == last, id),
                    )),
                    FinishReason::Answered => {}
                    _ => out.push(chat::notice(cx, &key, &words)),
                }
            }
        }
    }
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
        for perm in &acp.permissions {
            out.push(permission_view(cx, perm));
        }
    }
    match view.state {
        AgentTaskState::Running if view.stream_text.is_empty() => {
            out.push(chat::status_line(cx, "agent-working", "Working…"));
        }
        AgentTaskState::WaitingApproval => {
            out.push(chat::status_line(
                cx,
                "agent-waiting",
                "Waiting for your approval",
            ));
        }
        _ => {}
    }
    out
}

fn retry_for(cx: &Cx, offer: bool, id: ChatId) -> Option<El<App>> {
    offer.then(|| chat::retry_button(cx, "agent-retry", move |app| retry_last(app, id)))
}

/// The agents of a run with specialists as a tree: who started whom, what each is doing, how
/// much it has spent and with which model.
fn agents_view(
    app: &App,
    cx: &Cx,
    chat_id: ChatId,
    idx: usize,
    nodes: &[agent::AgentNode],
) -> El<App> {
    use agent::AgentStatus;
    let t = cx.theme();
    let mut list = col()
        .key(format!("agent-tree-{idx}"))
        .w_full()
        .gap(space::XS)
        .child(text::caption(t, "Agents"));
    // Depth-first from the coordinator, children in the order they started.
    let mut order: Vec<(&agent::AgentNode, usize)> = Vec::new();
    fn walk<'a>(
        nodes: &'a [agent::AgentNode],
        parent: Option<agent::AgentId>,
        depth: usize,
        out: &mut Vec<(&'a agent::AgentNode, usize)>,
    ) {
        for node in nodes.iter().filter(|n| n.parent == parent) {
            out.push((node, depth));
            walk(nodes, Some(node.id), depth + 1, out);
        }
    }
    walk(nodes, None, 0, &mut order);
    for (node, depth) in order {
        let tone = match node.status {
            AgentStatus::Done => Tone::Success,
            AgentStatus::Failed => Tone::Danger,
            AgentStatus::Running | AgentStatus::Waiting | AgentStatus::Queued => Tone::Accent,
            AgentStatus::BudgetStopped => Tone::Warning,
            AgentStatus::Cancelled => Tone::Neutral,
        };
        let detail = format!(
            "{} tokens · {}",
            node.tokens,
            if node.model.is_empty() {
                "no model yet"
            } else {
                node.model.as_str()
            }
        );
        let line = row()
            .key(format!("agent-tree-{idx}-{}", node.id))
            .w_full()
            .gap(space::SM)
            .align(Align::Center)
            .pad_start(space::LG * depth as f32)
            .child(text::data(t, format!("{} {}", node.id, node.specialist)).shrink(0.0))
            .child(ui::tag(cx, node.status.as_str(), tone))
            .child(
                text::caption(t, node.task.objective.clone())
                    .max_lines(1)
                    .tooltip(node.task.objective.clone())
                    .min_w(0.0)
                    .grow(1.0),
            )
            .child(text::caption(t, detail).shrink(0.0));
        list = list.child(line);
        if !node.status.is_terminal() {
            list = list.child(agent_controls(app, cx, chat_id, idx, node.id, depth));
        }
    }
    list
}

/// A note field and a Stop button for one running agent of the tree.
fn agent_controls(
    app: &App,
    cx: &Cx,
    chat_id: ChatId,
    idx: usize,
    agent_id: agent::AgentId,
    depth: usize,
) -> El<App> {
    let note = app
        .agent
        .autonomous
        .steer_inputs
        .get(&(chat_id, agent_id))
        .cloned()
        .unwrap_or_default();
    row()
        .key(format!("agent-tree-{idx}-{agent_id}-controls"))
        .w_full()
        .gap(space::SM)
        .align(Align::Center)
        .pad_start(space::LG * (depth + 1) as f32)
        .child(
            ui::field(
                cx,
                &format!("agent-steer-{idx}-{agent_id}"),
                &format!("Note for {agent_id}"),
                note,
            )
            .placeholder("Tell this agent what to do differently")
            .on_change(move |app: &mut App, _, v| {
                app.agent
                    .autonomous
                    .steer_inputs
                    .insert((chat_id, agent_id), v);
            })
            .build(cx)
            .grow(1.0)
            .min_w(160.0),
        )
        .child(
            ui::button_row(&format!("agent-tree-{idx}-{agent_id}-actions"))
                .button(
                    &format!("agent-steer-send-{idx}-{agent_id}"),
                    "Send note",
                    Kind::Quiet,
                    move |b| {
                        b.on_press(move |app: &mut App, _: &mut weft::Act| {
                            super::autonomous::steer_agent(app, chat_id, agent_id);
                        })
                    },
                )
                .button(
                    &format!("agent-stop-{idx}-{agent_id}"),
                    "Stop",
                    Kind::Danger,
                    move |b| {
                        b.on_press(move |app: &mut App, _: &mut weft::Act| {
                            super::autonomous::stop_agent(app, chat_id, agent_id);
                        })
                    },
                )
                .build(cx),
        )
}

fn plan_view(cx: &Cx, idx: usize, steps: &[super::model::PlanStep]) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let mut list = col()
        .key(format!("agent-plan-{idx}"))
        .w_full()
        .gap(space::XS)
        .child(text::caption(t, "Plan"));
    for step in steps {
        list = list.child(
            row()
                .w_full()
                .gap(space::SM)
                .align(Align::Start)
                .child(
                    weft::icon(if step.done {
                        Builtin::CircleCheck
                    } else {
                        Builtin::Circle
                    })
                    .size(tk.icon)
                    .color(if step.done {
                        t.colors.success
                    } else {
                        t.colors.text_muted
                    })
                    .el()
                    .shrink(0.0),
                )
                .child(text::body(t, step.content.clone()).grow(1.0).min_w(0.0)),
        );
    }
    list
}

/// Allow, Allow always or Deny for a tool call that waits, with a note for the agent when it
/// is denied.
fn approval_row(
    app: &App,
    cx: &Cx,
    chat_id: ChatId,
    idx: usize,
    call_id: &str,
    held: bool,
) -> El<App> {
    let tk = Tokens::of(cx.theme());
    let decide = |decision: ToolCallDecision| {
        let id = call_id.to_string();
        move |app: &mut App, _: &mut weft::Act| {
            resolve_tool_call(app, chat_id, id.clone(), decision);
        }
    };
    let (reject, always, approve, clear) = (
        decide(ToolCallDecision::Reject),
        decide(ToolCallDecision::ApproveAlways),
        decide(ToolCallDecision::Approve),
        decide(ToolCallDecision::ApproveAndClearTaint),
    );
    let mut actions = ui::button_row(&format!("agent-gate-{idx}-actions")).button(
        &format!("agent-reject-{idx}"),
        "Deny",
        Kind::Danger,
        move |b| b.on_press(reject),
    );
    // A held call cannot be allowed for good: the choice is this call, or this call and the
    // taint.
    actions = if held {
        actions.button(
            &format!("agent-clear-{idx}"),
            "Allow and clear taint",
            Kind::Quiet,
            move |b| b.on_press(clear),
        )
    } else {
        actions.button(
            &format!("agent-always-{idx}"),
            "Always allow",
            Kind::Quiet,
            move |b| b.on_press(always),
        )
    };
    let actions = actions.button(
        &format!("agent-approve-{idx}"),
        if held { "Allow once" } else { "Allow" },
        Kind::Primary,
        move |b| b.on_press(approve),
    );
    let id_input = call_id.to_string();
    let redirect = app
        .agent
        .autonomous
        .redirect_inputs
        .get(call_id)
        .cloned()
        .unwrap_or_default();
    wrap_row()
        .key(format!("agent-gate-{idx}"))
        .w_full()
        .gap(tk.gap)
        .align(Align::Center)
        .child(actions.build(cx))
        .child(
            ui::field(
                cx,
                &format!("agent-redirect-{idx}"),
                "Note for the agent when denied",
                redirect,
            )
            .placeholder("Tell the agent what to do instead")
            .on_change(move |app: &mut App, _, v| {
                app.agent
                    .autonomous
                    .redirect_inputs
                    .insert(id_input.clone(), v);
            })
            .build(cx)
            .grow(1.0)
            .min_w(200.0),
        )
}

/// What an ACP agent asks to run, with the options it offers and Deny.
fn permission_view(cx: &Cx, perm: &PendingPermissionView) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let mut group = ui::button_row("agent-acp-perm-actions");
    let mut primary_taken = false;
    for (idx, opt) in perm.options.iter().enumerate() {
        let key = perm.key.clone();
        let opt_id = Some(opt.option_id.clone());
        let kind = match opt.kind.as_str() {
            // The agent may offer several "allow once" options: only the first is the primary.
            "allow_once" if !primary_taken => {
                primary_taken = true;
                Kind::Primary
            }
            "reject_once" | "reject_always" => Kind::Danger,
            _ => Kind::Quiet,
        };
        group = group.button(
            &format!("agent-acp-perm-opt-{idx}"),
            &opt.name,
            kind,
            move |b| {
                b.on_press(move |app: &mut App, _| {
                    respond_permission(app, key.clone(), opt_id.clone());
                })
            },
        );
    }
    let cancel_key = perm.key.clone();
    let actions = wrap_row().w_full().gap(tk.gap).align(Align::Center).child(
        group
            .button("agent-acp-perm-cancel", "Deny", Kind::Ghost, move |b| {
                b.on_press(move |app: &mut App, _| {
                    respond_permission(app, cancel_key.clone(), None)
                })
            })
            .build(cx),
    );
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
                    text::caption(t, "Needs approval")
                        .color(t.colors.warning)
                        .shrink(0.0),
                ),
        )
        .child(text::body(t, perm.reason.clone()));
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
    block.child(actions)
}

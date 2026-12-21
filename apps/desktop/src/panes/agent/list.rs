//! The conversation list: the chats of the workspace grouped by day (pinned ones first), each
//! with its title, what it is doing or when it was last active, and a menu to rename, pin or
//! delete it. Search reads titles and messages.

use std::collections::BTreeSet;
use std::rc::Rc;

use weft::kit::MenuOption;
use weft::{Align, Builtin, Color, Cx, El, Role, col, row};

use super::autonomous::{delete_chat, new_chat, pin_chat, rename_chat, select_chat};
use super::chats::ChatRow;
use super::model::{AgentTaskState, ChatId, ago, day_label};
use crate::App;
use crate::host::now_ms;
use ui::{self, FadeScroll, Size, Tokens, color, form, space, text};

#[derive(Default)]
pub struct ListState {
    pub search: String,
    /// The chats the search finds; `None` while there is no search.
    pub matches: Option<BTreeSet<ChatId>>,
    /// The chat whose menu is open.
    pub menu: Option<ChatId>,
    /// The chat being renamed, and the title typed so far.
    pub rename: Option<(ChatId, String)>,
    /// The chat the operator is asked to confirm deleting.
    pub delete: Option<ChatId>,
}

/// Reads which chats the search finds, after the chats or the search changed.
pub fn refresh_matches(app: &mut App) {
    let a = &mut app.agent.autonomous;
    a.list.matches = (!a.list.search.trim().is_empty()).then(|| a.registry.search(&a.list.search));
}

/// The rows as the list shows them: pinned chats under Pinned, the rest under the day they were
/// last active (the rows come newest first). A search leaves only the chats it finds.
pub fn groups<'a>(
    rows: &'a [ChatRow],
    matches: Option<&BTreeSet<ChatId>>,
    now_ms: i64,
) -> Vec<(String, Vec<&'a ChatRow>)> {
    let mut out: Vec<(String, Vec<&ChatRow>)> = Vec::new();
    for row in rows
        .iter()
        .filter(|r| matches.is_none_or(|m| m.contains(&r.meta.id)))
    {
        let heading = if row.meta.pinned {
            "Pinned".to_string()
        } else {
            day_label(row.meta.updated_ms, now_ms)
        };
        match out.last_mut() {
            Some((last, rows)) if *last == heading => rows.push(row),
            _ => out.push((heading, vec![row])),
        }
    }
    out
}

fn menu_items(row: &ChatRow) -> Vec<MenuOption<App>> {
    let (id, title, pinned) = (row.meta.id, row.meta.title.clone(), row.meta.pinned);
    vec![
        MenuOption::new("Rename")
            .icon(Builtin::Pencil)
            .on_press(move |app: &mut App, _| {
                app.agent.autonomous.list.rename = Some((id, title.clone()));
            }),
        MenuOption::new(if pinned { "Unpin" } else { "Pin" })
            .icon(Builtin::Pin)
            .on_press(move |app: &mut App, _| pin_chat(app, id, !pinned)),
        MenuOption::separator(),
        MenuOption::new("Delete")
            .icon(Builtin::Trash)
            .danger(true)
            .on_press(move |app: &mut App, _| app.agent.autonomous.list.delete = Some(id)),
    ]
}

fn chat_row(app: &App, cx: &Cx, row_data: &ChatRow, now: i64, compact: bool) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let id = row_data.meta.id;
    let chosen = app.agent.autonomous.selected_id == Some(id);
    let caption = match row_data.state {
        AgentTaskState::Idle => ago(row_data.meta.updated_ms, now),
        busy => busy.label().to_string(),
    };
    let menu_key = format!("agent-chat-menu-{id}");
    let menu = ui::dropdown(
        cx,
        &menu_key,
        "Chat actions",
        ui::icon_button(cx, &menu_key, "Chat actions", Builtin::Dots).build(cx),
        app.agent.autonomous.list.menu == Some(id),
    )
    .items(menu_items(row_data))
    .on_open(move |app: &mut App, open| {
        app.agent.autonomous.list.menu = open.then_some(id);
    })
    .build(cx);
    let choose: Rc<dyn Fn(&mut App)> = Rc::new(move |app: &mut App| {
        select_chat(app, id);
        if compact {
            app.agent.autonomous.chats_open = false;
        }
    });
    row()
        .key(format!("agent-chat-row-{id}"))
        .role(Role::Option)
        .label(row_data.meta.title.clone())
        .selected(chosen)
        .focusable()
        .focus_ring(t.colors.focus_ring)
        .w_full()
        .min_h(tk.row_h)
        .pad_xy(tk.inset, space::XS)
        .gap(space::SM)
        .align(Align::Center)
        .fill(if chosen {
            color::selection(t)
        } else {
            Color::TRANSPARENT
        })
        .radius(tk.radius.control)
        .hover_fill(if chosen {
            color::selection(t)
        } else {
            color::hover(t)
        })
        .on_press(move |app: &mut App| choose(app))
        .child(
            col()
                .grow(1.0)
                .min_w(0.0)
                .gap(space::XXS)
                .child(
                    text::body_strong(t, row_data.meta.title.clone())
                        .max_lines(1)
                        .tooltip(row_data.meta.title.clone())
                        .min_w(0.0),
                )
                .child(text::caption(t, caption).color(match row_data.state {
                    AgentTaskState::Idle => t.colors.text_muted,
                    AgentTaskState::Running => t.colors.accent,
                    AgentTaskState::WaitingApproval => t.colors.warning,
                })),
        )
        .child(menu)
}

/// The daemon's jobs for this workspace: state and spend, with the buttons that follow, pause,
/// continue or stop one, and the live lines of the one being followed.
fn jobs_section(app: &App, cx: &Cx) -> Option<El<App>> {
    use crate::backend::job_inbox as jobs;
    use protocol::HostCommand;
    let inbox = &app.agent.inbox;
    if !inbox.connected() {
        return None;
    }
    let t = cx.theme();
    let tk = Tokens::of(t);
    let mut section = col()
        .key("agent-jobs")
        .w_full()
        .pad_xy(tk.inset, tk.gap)
        .gap(space::SM)
        .child(
            row()
                .w_full()
                .align(Align::Center)
                .child(
                    text::caption(t, format!("Background jobs \u{b7} {}", inbox.jobs.len()))
                        .grow(1.0),
                )
                .child(
                    ui::icon_button(
                        cx,
                        "agent-jobs-new",
                        "Start a background job",
                        Builtin::Plus,
                    )
                    .on_press(|app: &mut App, _| {
                        app.agent.inbox.form = Some(jobs::JobForm::default());
                    })
                    .build(cx),
                ),
        );
    for job in inbox.jobs.iter().take(8) {
        let id = job.id.clone();
        let followed = inbox.attached.as_deref() == Some(id.as_str());
        let live = matches!(
            job.state.as_str(),
            "queued" | "running" | "waiting_approval"
        );
        let cap = job
            .limits
            .max_usd
            .map_or(String::new(), |c| format!(" of ${c:.2}"));
        let reason = job
            .pause_reason
            .as_deref()
            .map_or(String::new(), |r| format!(" ({r})"));
        let mut buttons = ui::button_row(&format!("agent-job-act-{id}"));
        let follow_id = id.clone();
        buttons = if followed {
            buttons.button(
                &format!("agent-job-detach-{id}"),
                "Detach",
                ui::Kind::Quiet,
                |b| b.on_press(|app: &mut App, _| jobs::detach(app)),
            )
        } else {
            buttons.button(
                &format!("agent-job-attach-{id}"),
                "Follow",
                ui::Kind::Quiet,
                move |b| b.on_press(move |app: &mut App, _| jobs::attach(app, follow_id.clone())),
            )
        };
        let (pause_id, cancel_id) = (id.clone(), id.clone());
        if live {
            buttons = buttons
                .button(
                    &format!("agent-job-pause-{id}"),
                    "Pause",
                    ui::Kind::Quiet,
                    move |b| {
                        b.on_press(move |app: &mut App, _| {
                            jobs::job_command(
                                app,
                                HostCommand::PauseJob {
                                    job_id: pause_id.clone(),
                                },
                            );
                        })
                    },
                )
                .button(
                    &format!("agent-job-cancel-{id}"),
                    "Cancel",
                    ui::Kind::Danger,
                    move |b| {
                        b.on_press(move |app: &mut App, _| {
                            jobs::job_command(
                                app,
                                HostCommand::CancelJob {
                                    job_id: cancel_id.clone(),
                                },
                            );
                        })
                    },
                );
        } else if job.state == "paused" {
            let resume_id = id.clone();
            buttons = buttons.button(
                &format!("agent-job-resume-{id}"),
                "Resume",
                ui::Kind::Primary,
                move |b| {
                    b.on_press(move |app: &mut App, _| {
                        jobs::job_command(
                            app,
                            HostCommand::ResumeJob {
                                job_id: resume_id.clone(),
                                raise: None,
                                accept_scope_change: false,
                            },
                        );
                    })
                },
            );
        }
        section = section.child(
            col()
                .key(format!("agent-job-{id}"))
                .w_full()
                .pad(tk.inset)
                .gap(space::XS)
                .radius(tk.radius.control)
                .fill(if followed {
                    color::selection(t)
                } else {
                    color::hover(t)
                })
                .child(
                    text::body_strong(t, job.objective.clone())
                        .max_lines(2)
                        .tooltip(job.objective.clone()),
                )
                .child(text::caption(
                    t,
                    format!(
                        "{}{reason} \u{b7} ${:.4}{cap} \u{b7} {} tokens",
                        job.state, job.spent.usd, job.spent.tokens
                    ),
                ))
                .child(buttons.at_end().build(cx)),
        );
    }
    if inbox.attached.is_some() {
        let tail = inbox.log.len().saturating_sub(12);
        section = section.child(
            col()
                .key("agent-job-log")
                .w_full()
                .pad(tk.inset)
                .gap(space::XXS)
                .radius(tk.radius.control)
                .fill(color::hover(t))
                .children(inbox.log[tail..].iter().enumerate().map(|(i, line)| {
                    text::caption(t, line.clone())
                        .max_lines(2)
                        .key(format!("agent-job-log-{i}"))
                })),
        );
    }
    Some(section)
}

/// What a background job waits to be allowed to do: one card per request with its answer buttons.
fn inbox_cards(app: &App, cx: &Cx) -> Option<El<App>> {
    let waiting = &app.agent.inbox.pending;
    if waiting.is_empty() {
        return None;
    }
    let t = cx.theme();
    let tk = Tokens::of(t);
    let mut cards = col()
        .key("agent-inbox")
        .w_full()
        .pad_xy(tk.inset, tk.gap)
        .gap(space::SM)
        .child(text::caption(
            t,
            format!("Waiting for you \u{b7} {}", waiting.len()),
        ));
    for request in waiting {
        let (approve_id, reject_id) = (request.id.clone(), request.id.clone());
        let can_run = !request.truncated;
        let id = request.id.clone();
        cards = cards.child(
            col()
                .key(format!("agent-inbox-{id}"))
                .w_full()
                .pad(tk.inset)
                .gap(space::XS)
                .radius(tk.radius.control)
                .fill(color::hover(t))
                .child(text::body_strong(t, request.tool.clone()).max_lines(1))
                .child(
                    text::caption(t, request.summary.clone())
                        .max_lines(3)
                        .tooltip(request.summary.clone()),
                )
                .child(text::caption(t, request.reason.clone()).color(t.colors.warning))
                .child(
                    ui::button_row(&format!("agent-inbox-act-{id}"))
                        .button(
                            &format!("agent-inbox-no-{id}"),
                            "Reject",
                            ui::Kind::Quiet,
                            move |b| {
                                b.on_press(move |app: &mut App, _| {
                                    crate::backend::job_inbox::resolve(
                                        app,
                                        reject_id.clone(),
                                        false,
                                    );
                                })
                            },
                        )
                        .button(
                            &format!("agent-inbox-yes-{id}"),
                            "Approve",
                            ui::Kind::Primary,
                            move |b| {
                                b.disabled(!can_run).on_press(move |app: &mut App, _| {
                                    crate::backend::job_inbox::resolve(
                                        app,
                                        approve_id.clone(),
                                        true,
                                    );
                                })
                            },
                        )
                        .at_end()
                        .build(cx),
                ),
        );
    }
    Some(cards)
}

/// The list as a part: a search field over the groups.
pub fn list_part(app: &App, cx: &Cx, size: Size) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let a = &app.agent.autonomous;
    let now = now_ms();
    let compact = size == Size::Compact;
    let search = ui::field(
        cx,
        "agent-list-search",
        "Search chats",
        a.list.search.clone(),
    )
    .placeholder("Search chats")
    .on_change(|app: &mut App, _, v| {
        app.agent.autonomous.list.search = v;
        refresh_matches(app);
    })
    .build(cx)
    .w_full();
    let shown = groups(&a.rows, a.list.matches.as_ref(), now);
    let body = if !a.loaded {
        ui::loading_state(cx, "agent-list-loading", "Reading saved chats…")
    } else if a.rows.is_empty() {
        ui::empty_state(
            cx,
            "agent-list-empty",
            "No conversations yet",
            Some("Your first message starts one, and it is kept with this workspace."),
            None,
        )
    } else if shown.is_empty() {
        ui::empty_state(cx, "agent-list-none", "No chat matches", None, None)
    } else {
        let mut list = col()
            .key("agent-chats-list")
            .w_full()
            .grow(1.0)
            .h(0.0)
            .fade_scroll_y(cx, "agent-chats-scroll", ui::Surface::Island)
            .gap(space::XXS);
        for (heading, rows) in shown {
            list = list.child(
                row()
                    .key(format!("agent-chats-group-{heading}"))
                    .w_full()
                    .pad_xy(tk.inset, space::XS)
                    .child(text::caption(t, heading.clone())),
            );
            for r in rows {
                list = list.child(chat_row(app, cx, r, now, compact));
            }
        }
        list
    };
    ui::part("agent-chats")
        .title("Conversations")
        .actions([
            ui::icon_button(cx, "agent-chats-new", "New chat", Builtin::SquarePen)
                .disabled(a.selected_id.is_none() && a.prompt_text.is_empty())
                .on_press(|app: &mut App, _| new_chat(app))
                .build(cx),
        ])
        .body(
            inbox_cards(app, cx)
                .into_iter()
                .chain(jobs_section(app, cx))
                .chain([col().w_full().pad_xy(tk.inset, tk.gap).child(search), body]),
        )
        .build(t)
}

/// The rename and delete dialogs, while one is open.
pub fn dialogs(app: &App, cx: &Cx) -> Vec<El<App>> {
    if let Some(form) = &app.agent.inbox.form {
        let edit = |change: fn(&mut crate::backend::job_inbox::JobForm, String)| {
            move |app: &mut App, _: &mut weft::Act, v: String| {
                if let Some(form) = app.agent.inbox.form.as_mut() {
                    change(form, v);
                }
            }
        };
        let field =
            |key: &'static str,
             label: &'static str,
             value: &str,
             change: fn(&mut crate::backend::job_inbox::JobForm, String)| {
                form::field(
                    cx,
                    key,
                    label,
                    ui::field(cx, &format!("{key}-input"), label, value.to_string())
                        .on_change(edit(change))
                        .build(cx)
                        .w_full(),
                )
            };
        return ui::dialog("agent-job-new", "Start a background job")
            .field(field(
                "agent-job-objective",
                "What should it do?",
                &form.objective,
                |f, v| f.objective = v,
            ))
            .field(field(
                "agent-job-mode",
                "Mode (act, ask, plan)",
                &form.mode,
                |f, v| f.mode = v,
            ))
            .field(field(
                "agent-job-budget",
                "Stop at this many US dollars (empty: no limit)",
                &form.budget_usd,
                |f, v| f.budget_usd = v,
            ))
            .field(field(
                "agent-job-minutes",
                "Stop after this many minutes (empty: no limit)",
                &form.max_minutes,
                |f, v| f.max_minutes = v,
            ))
            .focus("agent-job-objective-input:input")
            .primary("Start", |app: &mut App, _| {
                crate::backend::job_inbox::submit(app)
            })
            .primary_enabled(!form.objective.trim().is_empty())
            .on_dismiss(|app: &mut App, _| app.agent.inbox.form = None)
            .build(cx);
    }
    let l = &app.agent.autonomous.list;
    if let Some((id, title)) = &l.rename {
        let id = *id;
        let commit = move |app: &mut App, _: &mut weft::Act| {
            if let Some((id, title)) = app.agent.autonomous.list.rename.take() {
                rename_chat(app, id, &title);
            }
        };
        return ui::dialog("agent-rename", "Rename chat")
            .field(form::field(
                cx,
                "agent-rename-field",
                "Title",
                ui::field(cx, "agent-rename-input", "Chat title", title.clone())
                    .on_change(move |app: &mut App, _, v| {
                        app.agent.autonomous.list.rename = Some((id, v));
                    })
                    .on_submit(commit)
                    .build(cx)
                    .w_full(),
            ))
            .focus("agent-rename-input:input")
            .primary("Rename", commit)
            .primary_enabled(!title.trim().is_empty())
            .on_dismiss(|app: &mut App, _| app.agent.autonomous.list.rename = None)
            .build(cx);
    }
    if let Some(id) = l.delete {
        let title = app
            .agent
            .autonomous
            .rows
            .iter()
            .find(|r| r.meta.id == id)
            .map_or_else(String::new, |r| r.meta.title.clone());
        return ui::dialog("agent-delete", "Delete chat")
            .field(text::body(
                cx.theme(),
                format!("\u{201c}{title}\u{201d} and its messages are removed from this workspace. This cannot be undone."),
            ))
            .primary("Delete chat", move |app: &mut App, _| {
                app.agent.autonomous.list.delete = None;
                delete_chat(app, id);
            })
            .danger(true)
            .on_dismiss(|app: &mut App, _| app.agent.autonomous.list.delete = None)
            .build(cx);
    }
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::super::chats::ChatMeta;
    use super::*;

    const NOON: i64 = 1_796_119_200_000;
    const DAY: i64 = 86_400_000;

    fn row(id: ChatId, updated_ms: i64, pinned: bool) -> ChatRow {
        ChatRow {
            meta: ChatMeta {
                id,
                title: format!("Chat {id}"),
                pinned,
                created_ms: updated_ms,
                updated_ms,
            },
            state: AgentTaskState::Idle,
            acp: false,
        }
    }

    #[test]
    fn chats_group_by_the_day_they_were_last_active_with_pinned_first() {
        let rows = vec![
            row(1, NOON - 10 * DAY, true),
            row(2, NOON - 60_000, false),
            row(3, NOON - 120_000, false),
            row(4, NOON - DAY, false),
            row(5, NOON - 9 * DAY, false),
        ];
        let heads: Vec<(String, Vec<ChatId>)> = groups(&rows, None, NOON)
            .into_iter()
            .map(|(h, rows)| (h, rows.iter().map(|r| r.meta.id).collect()))
            .collect();
        assert_eq!(
            heads,
            [
                ("Pinned".to_string(), vec![1]),
                ("Today".to_string(), vec![2, 3]),
                ("Yesterday".to_string(), vec![4]),
                ("22 Nov".to_string(), vec![5]),
            ]
        );
        let found = BTreeSet::from([3, 5]);
        let heads: Vec<String> = groups(&rows, Some(&found), NOON)
            .into_iter()
            .map(|(h, _)| h)
            .collect();
        assert_eq!(heads, ["Today", "22 Nov"]);
    }
}

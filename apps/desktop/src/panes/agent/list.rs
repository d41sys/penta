//! The rail of saved chats: the chats of the workspace grouped by day (pinned ones first), each
//! with its title, what it is doing or when it was last active, and a menu to rename, pin or
//! delete it. Search (in the island's header) reads titles and messages.

use std::collections::BTreeSet;

use weft::kit::MenuOption;
use weft::{Align, Builtin, Cx, El, col, icon, row};

use super::autonomous::{delete_chat, pin_chat, rename_chat, select_chat};
use super::chats::ChatRow;
use super::model::{AgentTaskState, ChatId, ago, day_label};
use crate::App;
use crate::host::now_ms;
use ui::{self, RailRow, Size, Tokens, color, form, space, text};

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

/// Rename, pin or delete the chat `row`, behind a "more" button keyed `<prefix>-<id>`.
pub fn chat_menu(app: &App, cx: &Cx, prefix: &str, row_data: &ChatRow) -> El<App> {
    let id = row_data.meta.id;
    let menu_key = format!("{prefix}-{id}");
    ui::dropdown(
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
    .build(cx)
}

fn chat_row(app: &App, cx: &Cx, row_data: &ChatRow, now: i64, compact: bool) -> RailRow<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let id = row_data.meta.id;
    // A busy chat has its mark at the row's end, so every title starts on one line.
    let busy = row_data.state != AgentTaskState::Idle;
    let mark = busy.then(|| {
        let waiting = row_data.state == AgentTaskState::WaitingApproval;
        icon(if waiting {
            Builtin::Shield
        } else {
            Builtin::Clock
        })
        .size(tk.icon)
        .color(if waiting {
            t.colors.warning
        } else {
            t.colors.accent
        })
        .el()
        .shrink(0.0)
    });
    ui::rail_row(format!("agent-chat-row-{id}"), row_data.meta.title.clone())
        .level(1)
        .selected(app.agent.autonomous.selected_id == Some(id))
        .detail(if busy {
            row_data.state.label().to_string()
        } else {
            ago(row_data.meta.updated_ms, now)
        })
        .trail(
            row()
                .shrink(0.0)
                .gap(space::XS)
                .align(Align::Center)
                .children(mark)
                .child(chat_menu(app, cx, "agent-chat-menu", row_data)),
        )
        .on_press(move |app: &mut App, _| {
            select_chat(app, id);
            if compact {
                app.agent.autonomous.chats_open = false;
            }
        })
}

/// The rail of saved chats: its title over the groups, each folding.
pub fn rail(app: &App, cx: &Cx, size: Size) -> El<App> {
    let t = cx.theme();
    let a = &app.agent.autonomous;
    let now = now_ms();
    let compact = size == Size::Compact;
    let shown = groups(&a.rows, a.list.matches.as_ref(), now);
    let body = if !a.loaded {
        ui::loading_state(cx, "agent-list-loading", "Reading saved chats…")
    } else if shown.is_empty() {
        ui::empty_scene(
            cx,
            "agent-list-none",
            ui::Art::NoResults,
            &app.text("agent.no_chat_matches"),
            None,
            None,
        )
    } else {
        let mut rows = Vec::new();
        for (heading, chats) in shown {
            let fold = format!("agent-chats-folded-{heading}");
            let open = !app.agent.expanded.contains(&fold);
            rows.push(
                ui::rail_row(format!("agent-chats-group-{heading}"), heading)
                    .dim(true)
                    .expanded(open)
                    .on_press(move |app: &mut App, _| super::chat::toggle(app, &fold)),
            );
            if open {
                rows.extend(chats.iter().map(|r| chat_row(app, cx, r, now, compact)));
            }
        }
        ui::rail_list(cx, "agent-chats-list", &app.text("agent.chats"), rows)
    };
    col()
        .key("agent-chats")
        .w_full()
        .h_full()
        .min_h(0.0)
        .fill(color::rail(t))
        .radius(0.0)
        .child(ui::rail_head(
            cx,
            "agent-chats-head",
            &app.text("agent.chats"),
            [],
        ))
        .child(body)
}

/// The rename and delete dialogs, while one is open.
pub fn dialogs(app: &App, cx: &Cx) -> Vec<El<App>> {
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
        return ui::dialog("agent-delete", app.text("agent.delete_title"))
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

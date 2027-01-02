//! The Agent pane: one chat. The mode (Ask, Plan, Act, Mentor), the model or ACP agent, the
//! reasoning effort and the approval mode are chosen in the composer; conversations are kept
//! with the workspace and listed beside the chat; `/btw <question>` opens a side panel with a
//! thread of its own.

mod acp;
pub(crate) mod attach;
mod autonomous;
mod backend;
mod chat;
mod chats;
pub(crate) mod composer;
mod grants;
pub(crate) mod limits;
mod list;
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod live;
mod mentor;
pub(crate) mod meter;
pub(crate) mod model;
mod said;
pub(crate) mod settings;
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod shots;
pub(crate) mod side;
mod transcript;

use std::collections::BTreeSet;

use domain::WorkspaceEvent;
use weft::kit::{MenuOption, Tone};
use weft::{Act, Align, Builtin, Cx, El, Justify, col, row};

use crate::App;
use crate::panes::Pane;
use ui::{self, Size, Tokens, text};

#[derive(Default)]
pub struct State {
    /// The linked providers and ACP agents the model picker lists.
    pub(crate) linked: backend::Linked,
    pub autonomous: autonomous::AutonomousState,
    pub acp: acp::AcpState,
    pub mentor: mentor::MentorState,
    pub side: side::SideState,
    /// The folded rows (tool calls, thoughts) the operator opened, by key.
    pub expanded: BTreeSet<String>,
}

/// Retires any active ACP subprocesses and cancels running tasks before switching workspaces
/// or closing the host so stale events cannot leak across workspaces.
pub fn shutdown(state: &mut State, host: &crate::host::Host) {
    if let Err(e) = state.autonomous.registry.end_all(&host.store) {
        eprintln!("a running chat was not saved in full: {e}");
    }
    let next_gen = host.runtime().block_on(state.acp.runtime.retire_all());
    state.acp.generation = next_gen;
}

pub fn load_agent_settings(app: &mut App) {
    let Some(host) = app.host.clone() else {
        return;
    };
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || settings::get_settings_view(&host))
                .await
                .map_err(|e| e.to_string())?
        },
        |app, _, result| match result {
            Ok(view) => {
                app.agent.linked = backend::Linked::from_view(&view);
                meter::refresh(app);
            }
            Err(err) => {
                app.agent.linked.failed = true;
                let err = app.format("agent.settings_error", &[("error", &err)]);
                app.toast(Tone::Danger, err);
                app.read_failed();
            }
        },
    );
}

pub fn opened(app: &mut App, _act: &mut Act) {
    load_agent_settings(app);
    if !app.agent.autonomous.skills_loaded {
        autonomous::load_skills(app);
    }
    autonomous::load_saved(app);
    autonomous::sync(app);
    if !app.agent.mentor.loaded {
        mentor::refresh(app);
    }
}

pub fn on_event(app: &mut App, _act: &mut Act, ev: &WorkspaceEvent) {
    mentor::on_event(app, ev);
}

/// The header's tools: search over the saved chats, the chat list, a new chat, and reload
/// behind More.
pub fn header_tools(app: &App, cx: &Cx) -> ui::HeaderTools<App> {
    let a = &app.agent.autonomous;
    let mut tools = ui::header_tools("agent-toolbar");
    if !a.rows.is_empty() {
        if a.chats_open {
            tools = tools.search(
                "agent-list-search",
                cx.text("agent.head.search"),
                &a.list.search,
                |app: &mut App, v| {
                    app.agent.autonomous.list.search = v;
                    list::refresh_matches(app);
                },
            );
        }
        tools = tools.tool(
            "agent-chats-toggle",
            &app.text("agent.toggle_chats"),
            Builtin::Sidebar,
            false,
            |app: &mut App, _| {
                let a = &mut app.agent.autonomous;
                a.chats_open = !a.chats_open;
            },
        );
    }
    tools
        .tool(
            "agent-new-chat",
            cx.text("agent.head.new_chat"),
            Builtin::SquarePen,
            a.selected_id.is_none() && a.prompt_text.is_empty(),
            |app: &mut App, _| autonomous::new_chat(app),
        )
        .more(
            MenuOption::new(app.text("agent.head.reload"))
                .icon(Builtin::Refresh)
                .on_press(|app: &mut App, _| app.refreshing(reload_all)),
        )
}

/// Reloads the agent settings, the playbooks and the Mentor cards.
fn reload_all(app: &mut App) {
    load_agent_settings(app);
    autonomous::load_skills(app);
    mentor::refresh(app);
}

/// The chat's title and its actions, over the column while the rail is hidden.
fn title_line(app: &App, cx: &Cx, width: f32) -> Option<El<App>> {
    let a = &app.agent.autonomous;
    let chosen = a.rows.iter().find(|r| Some(r.meta.id) == a.selected_id)?;
    let tk = Tokens::of(cx.theme());
    // As wide as the message column and centred as it is.
    let column = (width - 2.0 * chat::side_pad(cx, width)).max(0.0);
    let line = row()
        .w(column)
        .gap(tk.gap)
        .align(Align::Center)
        .child(
            text::body_strong(cx.theme(), chosen.meta.title.clone())
                .max_lines(1)
                .tooltip(chosen.meta.title.clone())
                .grow(1.0)
                .min_w(0.0),
        )
        .child(list::chat_menu(app, cx, "agent-title-menu", chosen));
    Some(
        row()
            .key("agent-title")
            .w_full()
            .shrink(0.0)
            .h(tk.bar_h)
            .justify(Justify::Center)
            .align(Align::Center)
            .child(line),
    )
}

/// The chat as a part when it sits beside the side question.
fn chat_part(app: &App, cx: &Cx, width: f32, height: f32) -> El<App> {
    let body = transcript::view(app, cx, width, height);
    let title = app
        .agent
        .autonomous
        .open
        .as_ref()
        .map_or_else(|| cx.text("agent.head.new_chat"), |c| c.meta.title.as_str());
    ui::part("agent-chat-part")
        .title(title)
        .body([body])
        .build(cx.theme())
}

pub fn view(app: &App, cx: &Cx) -> El<App> {
    let (w, h) = app.body_box(cx, Pane::Agent);
    chat::set_column(app.shell.appearance.chat_width.max_px());
    let size = Size::of(w);
    let a = &app.agent.autonomous;
    let side_on = app.agent.side.open;
    // With no saved chat there is nothing to list, and the empty page has the whole pane.
    let rail_on = a.chats_open && (!a.loaded || !a.rows.is_empty());

    // The chat and the side panel, in the room the rail leaves.
    let chat_and_side = |w: f32, h: f32, title: bool| -> El<App> {
        if !side_on {
            return col()
                .w_full()
                .h_full()
                .children(title.then(|| title_line(app, cx, w)).flatten())
                .child(transcript::view(app, cx, w, h));
        }
        let split = ui::split(
            "agent-side-split",
            cx.text("agent.side.split"),
            &app.agent.side.split,
            (w, h),
        )
        .min(360.0, 300.0)
        .bounds(0.35, 0.8);
        let lay = split.layout();
        split.build(
            cx,
            chat_part(app, cx, lay.first.0, lay.first.1),
            side::side_part(app, cx, lay.second.0),
            |s: &mut App| &mut s.agent.side.split,
        )
    };
    let body = if size == Size::Compact {
        if side_on {
            side::side_part(app, cx, w)
        } else if rail_on {
            list::rail(app, cx, size)
        } else {
            chat_and_side(w, h, true)
        }
    } else if rail_on {
        let split = ui::master_detail(
            "agent-chats-split",
            &app.text("agent.resize_chats"),
            &a.chats_split,
            (w, h),
        );
        let (dw, dh) = split.layout().second;
        split.build(
            cx,
            list::rail(app, cx, size),
            chat_and_side(dw, dh, false),
            |s: &mut App| &mut s.agent.autonomous.chats_split,
        )
    } else {
        chat_and_side(w, h, true)
    };
    col()
        .key("agent-pane")
        .w_full()
        .h_full()
        .child(body)
        .children(list::dialogs(app, cx))
}

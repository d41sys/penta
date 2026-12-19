//! The Agent pane: one chat. The mode (Ask, Plan, Act, Mentor), the model or ACP agent, the
//! reasoning effort and the approval mode are chosen in the composer; conversations are kept
//! with the workspace and listed beside the chat; `/btw <question>` opens a side panel with a
//! thread of its own.

mod acp;
mod attach;
mod autonomous;
mod backend;
mod chat;
mod chats;
mod composer;
pub(crate) mod limits;
mod list;
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod live;
mod mentor;
mod meter;
mod model;
pub(crate) mod review;
pub(crate) mod settings;
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod shots;
mod side;
mod transcript;

use std::collections::BTreeSet;

use domain::WorkspaceEvent;
use weft::kit::Tone;
use weft::{Act, Builtin, Cx, El, col};

use crate::App;
use crate::panes::Pane;
use ui::{self, Size};

#[derive(Default)]
pub struct State {
    /// The linked providers and ACP agents the model picker lists.
    pub(crate) linked: backend::Linked,
    pub autonomous: autonomous::AutonomousState,
    /// Tool calls the daemon's background jobs wait to be allowed to make.
    pub inbox: crate::backend::job_inbox::Inbox,
    pub acp: acp::AcpState,
    pub mentor: mentor::MentorState,
    pub side: side::SideState,
    /// The folded rows (tool calls, thoughts) the operator opened, by key.
    pub expanded: BTreeSet<String>,
}

/// Retires any active ACP subprocesses and cancels running tasks before switching workspaces
/// or closing the host so stale events cannot leak across workspaces.
pub fn shutdown(state: &mut State, host: &crate::host::Host) {
    state.autonomous.registry.cancel_all();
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
            Err(err) => app.toast(Tone::Danger, format!("Agent settings: {err}")),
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

/// The island header's actions (`panes::header_actions`): a new chat, the conversation list,
/// and reload.
pub fn header_actions(app: &App, cx: &Cx) -> Vec<El<App>> {
    let a = &app.agent.autonomous;
    vec![
        ui::chrome_button("agent-new-chat", "New chat", Builtin::SquarePen)
            .disabled(a.selected_id.is_none() && a.prompt_text.is_empty())
            .on_press(|app: &mut App, _| autonomous::new_chat(app))
            .build(cx),
        ui::chrome_button("agent-chats-toggle", "Conversations", Builtin::Sidebar)
            .selected(a.chats_open)
            .on_press(|app: &mut App, _| {
                let a = &mut app.agent.autonomous;
                a.chats_open = !a.chats_open;
            })
            .build(cx),
        ui::chrome_button(
            "agent-reload",
            "Reload models, playbooks and Mentor cards",
            Builtin::Refresh,
        )
        .on_press(|app: &mut App, _| reload_all(app))
        .build(cx),
    ]
}

/// Reloads the agent settings, the playbooks and the Mentor cards.
fn reload_all(app: &mut App) {
    load_agent_settings(app);
    autonomous::load_skills(app);
    mentor::refresh(app);
}

/// The chat as a part when it sits beside others, as it is when it is alone.
fn chat_part(app: &App, cx: &Cx, width: f32, framed: bool) -> El<App> {
    let body = transcript::view(app, cx, width);
    if !framed {
        return body;
    }
    let title = app
        .agent
        .autonomous
        .open
        .as_ref()
        .map_or("New chat", |c| c.meta.title.as_str());
    ui::part("agent-chat-part")
        .title(title)
        .body([body])
        .build(cx.theme())
}

pub fn view(app: &App, cx: &Cx) -> El<App> {
    let (w, h) = crate::shell::pane_body_size(app, cx, Pane::Agent).unwrap_or((0.0, 0.0));
    chat::set_column(app.shell.appearance.chat_width.max_px());
    let size = Size::of(w);
    let a = &app.agent.autonomous;
    let side_on = app.agent.side.open;
    let list_on = a.chats_open;

    let body = if size == Size::Compact {
        if side_on {
            side::side_part(app, cx, w)
        } else if list_on {
            list::list_part(app, cx, size)
        } else {
            chat_part(app, cx, w, false)
        }
    } else {
        // The chat and the side panel, in the room the list leaves.
        let chat_and_side = |app: &App, w: f32, h: f32, framed: bool| -> El<App> {
            if !side_on {
                return chat_part(app, cx, w, framed);
            }
            let split = ui::split(
                "agent-side-split",
                "Chat and side question",
                &app.agent.side.split,
                (w, h),
            )
            .min(360.0, 300.0)
            .bounds(0.35, 0.8);
            let lay = split.layout();
            split.build(
                cx,
                chat_part(app, cx, lay.first.0, true),
                side::side_part(app, cx, lay.second.0),
                |s: &mut App| &mut s.agent.side.split,
            )
        };
        if list_on {
            let split = ui::split(
                "agent-chats-split",
                "Conversations and chat",
                &a.chats_split,
                (w, h),
            )
            .min(220.0, 360.0)
            .max_first(360.0)
            .bounds(0.15, 0.4);
            let lay = split.layout();
            split.build(
                cx,
                list::list_part(app, cx, size),
                chat_and_side(app, lay.second.0, lay.second.1, true),
                |s: &mut App| &mut s.agent.autonomous.chats_split,
            )
        } else {
            chat_and_side(app, w, h, false)
        }
    };
    col()
        .key("agent-pane")
        .w_full()
        .h_full()
        .child(body)
        .children(list::dialogs(app, cx))
}

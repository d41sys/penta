//! Agent & Mentor pane: Autonomous Agent (multi-task + approval gate + playbook skills),
//! ACP Bridge (external ACP agents + permission gate), Mentor Lens (live OWASP ASVS cards),
//! and Side Question (`/btw` read-only workspace Q&A).

mod acp;
mod autonomous;
mod btw;
mod chat;
pub(crate) mod limits;
mod mentor;
pub(crate) mod settings;
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod shots;

use std::collections::BTreeSet;

use penta_core::WorkspaceEvent;
use weft::kit::Tone;
use weft::{Act, Cx, El, col};

use crate::App;
use crate::panes::Pane;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Mode {
    #[default]
    Autonomous,
    AcpBridge,
    MentorLens,
    SideQuestion,
}

impl Mode {
    pub const ALL: [Mode; 4] = [
        Mode::Autonomous,
        Mode::AcpBridge,
        Mode::MentorLens,
        Mode::SideQuestion,
    ];

    pub const fn label(self) -> &'static str {
        match self {
            Mode::Autonomous => "Autonomous",
            Mode::AcpBridge => "ACP bridge",
            Mode::MentorLens => "Mentor",
            Mode::SideQuestion => "Side question",
        }
    }
}

#[derive(Default)]
pub struct State {
    pub mode: Mode,
    pub settings_loaded: bool,
    pub llm_label: Option<String>,
    pub autonomous: autonomous::AutonomousState,
    pub acp: acp::AcpState,
    pub mentor: mentor::MentorState,
    pub btw: btw::BtwState,
    /// The folded rows (tool calls, thoughts) the operator opened, by key.
    pub expanded: BTreeSet<String>,
}

/// Retires any active ACP subprocesses and cancels running autonomous tasks before switching
/// workspaces or closing the host so stale events cannot leak across workspaces.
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
                app.agent.settings_loaded = true;
                app.agent.llm_label = view.settings.default_llm().map(|p| {
                    let key_slot = format!("llm:{}", p.id);
                    let suffix = if view.secrets_set.contains(&key_slot) {
                        ", key set"
                    } else {
                        ""
                    };
                    format!("{} / {}{suffix}", p.kind.label(), p.model)
                });
                let default_id = view.settings.default_acp_agent.clone();
                let agents = view.settings.acp_agents;
                let keep_current = agents
                    .iter()
                    .any(|a| a.id == app.agent.acp.selected_agent_id);
                if !keep_current {
                    app.agent.acp.selected_agent_id =
                        if !default_id.is_empty() && agents.iter().any(|a| a.id == default_id) {
                            default_id
                        } else {
                            agents.first().map(|a| a.id.clone()).unwrap_or_default()
                        };
                }
                app.agent.acp.agents = agents;
                app.agent.acp.detected = view.detected;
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
    autonomous::sync(app);
    if !app.agent.mentor.loaded {
        mentor::refresh(app);
    }
}

pub fn on_event(app: &mut App, _act: &mut Act, ev: &WorkspaceEvent) {
    mentor::on_event(app, ev);
}

/// The header's sub-tabs (`panes::subtabs`).
pub fn subtabs(app: &App) -> Vec<super::SubTab> {
    super::sections(
        "agent-mode",
        Mode::ALL.map(Mode::label),
        Mode::ALL
            .iter()
            .position(|&m| m == app.agent.mode)
            .unwrap_or(0),
    )
}

/// The header's sub-tab at `index` was chosen.
pub fn select_section(app: &mut App, index: usize) {
    if let Some(&mode) = Mode::ALL.get(index) {
        app.agent.mode = mode;
        if mode == Mode::AcpBridge {
            load_agent_settings(app);
        } else if mode == Mode::MentorLens && !app.agent.mentor.loaded {
            mentor::refresh(app);
        }
    }
}

/// The island header's actions (`panes::header_actions`): the shown section's chat actions.
pub fn header_actions(app: &App, cx: &Cx) -> Vec<El<App>> {
    match app.agent.mode {
        Mode::Autonomous => autonomous::header_actions(app, cx),
        Mode::AcpBridge => acp::header_actions(app, cx),
        Mode::MentorLens => mentor::header_actions(app, cx),
        Mode::SideQuestion => btw::header_actions(app, cx),
    }
}

/// Reloads the agent settings, the playbook skills and the mentor cards.
fn reload_all(app: &mut App) {
    load_agent_settings(app);
    autonomous::load_skills(app);
    mentor::refresh(app);
}

pub fn view(app: &App, cx: &Cx) -> El<App> {
    let width = app.pane_width(cx, Pane::Agent);
    chat::set_column(app.shell.appearance.chat_width.max_px());
    let body = match app.agent.mode {
        Mode::Autonomous => autonomous::view(app, cx, width),
        Mode::AcpBridge => acp::view(app, cx, width),
        Mode::MentorLens => mentor::view(app, cx, width),
        Mode::SideQuestion => btw::view(app, cx, width),
    };
    col().key("agent-pane").w_full().h_full().child(body)
}

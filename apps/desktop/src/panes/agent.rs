//! Agent & Mentor pane: Autonomous Agent (multi-task + approval gate + playbook skills),
//! ACP Bridge (external ACP agents + permission gate), Mentor Lens (live OWASP ASVS cards),
//! and Side Question (`/btw` read-only workspace Q&A).

mod acp;
mod autonomous;
mod btw;
mod mentor;
pub(crate) mod settings;

use penta_core::WorkspaceEvent;
use weft::kit::{MenuOption, Tone};
use weft::{Act, Builtin, Cx, El, col};

use crate::App;
use crate::panes::Pane;
use crate::ui::{self, Item, Size, Tokens, space, text, text_w};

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
            Mode::Autonomous => "Autonomous Agent",
            Mode::AcpBridge => "ACP Bridge",
            Mode::MentorLens => "Mentor Lens",
            Mode::SideQuestion => "Side Question (/btw)",
        }
    }
}

#[derive(Default)]
pub struct State {
    pub mode: Mode,
    pub mode_menu_open: bool,
    pub settings_loaded: bool,
    pub llm_label: Option<String>,
    pub autonomous: autonomous::AutonomousState,
    pub acp: acp::AcpState,
    pub mentor: mentor::MentorState,
    pub btw: btw::BtwState,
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
                        " · key set"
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

pub fn view(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let width = app.pane_width(cx, Pane::Agent);
    let size = Size::of(width);
    let s = &app.agent;

    let mode_idx = Mode::ALL.iter().position(|&m| m == s.mode).unwrap_or(0);
    let mode_labels = Mode::ALL.map(Mode::label);
    let full_seg_w: f32 = mode_labels
        .iter()
        .map(|l| text_w(tk.text.label.size, l) + 2.0 * space::MD + space::XXS)
        .sum::<f32>()
        + space::SM;
    let mode_size = if width > 0.0 && width < full_seg_w + 180.0 {
        Size::Compact
    } else {
        size
    };
    let mode_w = if mode_size == Size::Compact {
        text_w(tk.text.label.size, s.mode.label()) + space::XXL + space::MD
    } else {
        full_seg_w
    };

    let mode_seg = ui::segmented("agent-mode", "Agent mode", mode_labels)
        .selected(Some(mode_idx))
        .on_select(|app: &mut App, _, i| {
            app.agent.mode_menu_open = false;
            if let Some(&mode) = Mode::ALL.get(i) {
                app.agent.mode = mode;
                if mode == Mode::AcpBridge {
                    load_agent_settings(app);
                } else if mode == Mode::MentorLens && !app.agent.mentor.loaded {
                    mentor::refresh(app);
                }
            }
        })
        .fold(mode_size, s.mode_menu_open, |app: &mut App, open| {
            app.agent.mode_menu_open = open;
        })
        .build(cx);

    let llm_badge_text = s
        .llm_label
        .clone()
        .unwrap_or_else(|| "ollama / llama3.1".to_string());
    // The badge is `data` text: mono at the label size.
    let badge_w = ui::data_w(tk.text.label.size, &llm_badge_text) + space::LG;
    let llm_badge = text::data_muted(t, llm_badge_text.clone())
        .tooltip(llm_badge_text.clone())
        .min_w(0.0);

    let reload_btn = ui::icon_button(
        cx,
        "agent-reload-settings",
        "Reload agent settings",
        Builtin::Refresh,
    )
    .on_press(|app: &mut App, _| {
        load_agent_settings(app);
        autonomous::load_skills(app);
        mentor::refresh(app);
    })
    .build(cx);

    let tb = ui::toolbar("agent-toolbar", width)
        .start(Item::new(mode_seg, mode_w))
        .end(
            Item::new(llm_badge, badge_w).fold(
                1,
                MenuOption::new(format!("Provider: {llm_badge_text}"))
                    .on_press(|app: &mut App, _| load_agent_settings(app)),
            ),
        )
        .end(Item::new(reload_btn, tk.control_h).fold(
            2,
            MenuOption::new("Reload agent settings").on_press(|app: &mut App, _| {
                load_agent_settings(app);
                autonomous::load_skills(app);
                mentor::refresh(app);
            }),
        ))
        .build(app, cx);

    let body = match s.mode {
        Mode::Autonomous => autonomous::view(app, cx, size),
        Mode::AcpBridge => acp::view(app, cx, size),
        Mode::MentorLens => mentor::view(app, cx),
        Mode::SideQuestion => btw::view(app, cx),
    };

    col()
        .key("agent-pane")
        .w_full()
        .h_full()
        .child(tb)
        .child(ui::divider(t))
        .child(body)
}

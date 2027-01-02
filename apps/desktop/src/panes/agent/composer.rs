//! The composer: one rounded box under the transcript, the chips of what is attached over it.
//! In its foot, from the left: attach (+), mode, model and provider, reasoning effort; from the
//! right: the context meter, the approval mode and Send (Stop while a turn runs).

use std::rc::Rc;

use ::agent::ModelRole;
use weft::kit::{Button, ButtonVariant, MenuOption};
use weft::{Act, Align, Builtin, Color, Cross, Cx, El, Shadow, Side, col, el, row, wrap_row};

use super::attach::{self, Item, Load};
use super::autonomous::{send_prompt, set_backend, update_setup};
use super::backend::{Linked, ProviderView};
use super::model::{ApprovalMode, Backend, ChatMode, DocKind, Effort};
use super::settings::LlmKind;
use super::{acp, chat};
use crate::App;
use crate::panes::settings::Section;
use ui::{self, FadeScroll, Kind, Parts, Tokens, color, space, text};

/// The most lines the words field grows to before it scrolls.
pub(super) const MAX_ROWS: u32 = 8;
/// The longest a model's name is drawn in its picker before it is cut (the tooltip has it all).
const MODEL_LABEL_MAX: usize = 28;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Picker {
    Add,
    Mode,
    Model,
    Effort,
    Approval,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Panel {
    Playbooks,
    Files,
    Requests,
    Findings,
    Meter,
}

impl Panel {
    const fn title_key(self) -> &'static str {
        match self {
            Self::Playbooks => "agent.panel.playbooks",
            Self::Files => "agent.panel.files",
            Self::Requests => "agent.panel.requests",
            Self::Findings => "agent.panel.findings",
            Self::Meter => "agent.panel.context",
        }
    }
}

#[derive(Default)]
pub struct ComposerState {
    /// The picker menu that is open.
    pub open: Option<Picker>,
    /// The panel that is open under the attach button or the meter.
    pub panel: Option<Panel>,
    /// What the panel's list is filtered by.
    pub filter: String,
    pub files: Load<Item>,
    pub requests: Load<Item>,
    pub findings: Load<Item>,
    /// An ACP agent is being checked.
    pub probing: bool,
}

impl ComposerState {
    pub fn reset_panels(&mut self) {
        self.open = None;
        self.panel = None;
        self.filter.clear();
    }
}

fn open_panel(app: &mut App, panel: Panel) {
    let c = &mut app.agent.autonomous.composer;
    c.panel = Some(panel);
    c.filter.clear();
    match panel {
        Panel::Files => attach::load(app, DocKind::File),
        Panel::Requests => attach::load(app, DocKind::Request),
        Panel::Findings => attach::load(app, DocKind::Finding),
        Panel::Playbooks | Panel::Meter => {}
    }
}

fn shorten(words: &str, max: usize) -> String {
    if words.chars().count() <= max {
        words.to_string()
    } else {
        let head: String = words.chars().take(max.saturating_sub(1)).collect();
        format!("{head}…")
    }
}

/// `12.4k` for 12 400: tokens as the meter says them.
pub fn compact(n: u64) -> String {
    if n >= 1_000_000 {
        format!("{:.1}M", n as f64 / 1_000_000.0)
    } else if n >= 10_000 {
        format!("{}k", n / 1000)
    } else if n >= 1000 {
        format!("{:.1}k", n as f64 / 1000.0)
    } else {
        n.to_string()
    }
}

/// A control of the composer's row: words alone, filled on hover or while it is open. Send is
/// the row's one filled button.
fn quiet(cx: &Cx, key: &str, words: &str) -> Button<App> {
    ui::button(cx, key, words, Kind::Ghost).variant(ButtonVariant::Ghost)
}

/// A picker: a button with a chevron that opens `items` above it.
fn picker(
    cx: &Cx,
    (key, label): (&str, &str),
    shown: &str,
    tip: &str,
    which: Picker,
    open: bool,
    items: Vec<MenuOption<App>>,
) -> El<App> {
    let trigger = quiet(cx, key, shown)
        .trailing_icon(Builtin::ChevronDown)
        .selected(open)
        .build(cx)
        .tooltip(tip.to_string());
    ui::dropdown(cx, key, label, trigger, open)
        .items(items)
        .on_open(move |app: &mut App, open| {
            app.agent.autonomous.composer.open = open.then_some(which);
        })
        .placement(Side::Top, Cross::Start)
        .min_width(240.0)
        .build(cx)
}

/// A button of the foot in a box of its own, as a picker's is. A bare button slides to its new
/// place when the row wraps anew (Stop became Send, the count grew) while a picker is there at
/// once, so it would pass over the picker.
fn in_place(button: El<App>) -> El<App> {
    row().shrink(0.0).child(button)
}

/// A control that decides nothing in this chat, drawn disabled with the reason in its tooltip.
fn unavailable(cx: &Cx, key: &str, shown: &str, reason: &str) -> El<App> {
    in_place(
        quiet(cx, key, shown)
            .disabled(true)
            .build(cx)
            .tooltip(reason.to_string()),
    )
}

fn mode_items(app: &App, current: ChatMode) -> Vec<MenuOption<App>> {
    ChatMode::ALL
        .iter()
        .map(|&m| {
            MenuOption::new(app.text(m.key()))
                .hint(app.text(m.hint_key()))
                .checked(m == current)
                .on_press(move |app: &mut App, _| update_setup(app, |s| s.mode = m))
        })
        .collect()
}

fn effort_items(app: &App, current: Effort) -> Vec<MenuOption<App>> {
    Effort::ALL
        .iter()
        .map(|&e| {
            MenuOption::new(app.text(e.key()))
                .checked(e == current)
                .on_press(move |app: &mut App, _| update_setup(app, |s| s.effort = e))
        })
        .collect()
}

fn approval_items(app: &App, current: ApprovalMode) -> Vec<MenuOption<App>> {
    ApprovalMode::ALL
        .iter()
        .map(|&m| {
            MenuOption::new(app.text(m.key()))
                .hint(app.text(m.hint_key()))
                .checked(m == current)
                .on_press(move |app: &mut App, _| update_setup(app, |s| s.approval = m))
        })
        .collect()
}

fn model_items(
    app: &App,
    linked: &Linked,
    current: Option<&Backend>,
    session: Option<&acp::AcpSessionView>,
) -> Vec<MenuOption<App>> {
    let mut items = Vec::new();
    let chosen = |b: &Backend| match current {
        Some(c) => c == b,
        // The default provider is the one a chat with no choice uses.
        None => {
            matches!(b, Backend::Provider(id) if linked.provider_for(None).is_some_and(|p| &p.id == id))
        }
    };
    if !linked.providers.is_empty() {
        items.push(MenuOption::heading(app.text("agent.models.heading")));
        for p in &linked.providers {
            let backend = Backend::Provider(p.id.clone());
            let id = p.id.clone();
            items.push(
                MenuOption::new(p.model.clone())
                    .tag(p.name.clone())
                    .checked(chosen(&backend))
                    .on_press(move |app: &mut App, _| {
                        set_backend(app, Backend::Provider(id.clone()));
                    }),
            );
        }
    }
    let agents: Vec<_> = linked
        .acp_agents
        .iter()
        .map(|a| (a.id.clone(), a.name.clone()))
        .collect();
    let addable: Vec<_> = linked
        .detected
        .iter()
        .filter(|d| d.command.is_some() && !linked.acp_agents.iter().any(|a| a.id == d.preset))
        .map(|d| (d.preset, d.name))
        .collect();
    if !agents.is_empty() || !addable.is_empty() {
        items.push(MenuOption::heading(app.text("agent.models.acp")));
    }
    for (id, name) in agents {
        let backend = Backend::Acp(id.clone());
        items.push(
            MenuOption::new(name)
                .tag("ACP")
                .checked(chosen(&backend))
                .on_press(move |app: &mut App, _| set_backend(app, Backend::Acp(id.clone()))),
        );
    }
    for (preset, name) in addable {
        items.push(
            MenuOption::new(app.format("agent.models.add", &[("name", &name)]))
                .icon(Builtin::Plus)
                .on_press(move |app: &mut App, _| acp::add_detected_agent(app, preset)),
        );
    }
    if let Some(session) = session.filter(|s| !s.models.is_empty()) {
        items.push(MenuOption::separator());
        items.push(MenuOption::heading(
            app.format("agent.models.of", &[("name", &session.agent_name)]),
        ));
        for m in &session.models {
            let id = m.id.clone();
            items.push(
                MenuOption::new(m.name.clone())
                    .checked(session.current_model.as_deref() == Some(m.id.as_str()))
                    .on_press(move |app: &mut App, _| acp::set_model(app, id.clone())),
            );
        }
    }
    if let Some(Backend::Acp(id)) = current {
        items.push(
            MenuOption::new(app.text("agent.models.check"))
                .icon(Builtin::Refresh)
                .on_press({
                    let id = id.clone();
                    move |app: &mut App, _| acp::probe_agent(app, id.clone())
                }),
        );
    }
    if !items.is_empty() {
        items.push(MenuOption::separator());
    } else {
        items.push(MenuOption::heading(app.text("agent.models.none")));
    }
    items.push(
        MenuOption::new(app.text("agent.models.link"))
            .icon(Builtin::Link)
            .on_press(|app: &mut App, act: &mut Act| {
                crate::panes::settings::open_section(app, act, Section::Agents);
            }),
    );
    items
}

fn add_items(app: &App, has_skills: bool) -> Vec<MenuOption<App>> {
    let entry = |icon: Builtin, panel: Panel| {
        MenuOption::new(app.text(panel.title_key()))
            .icon(icon)
            .on_press(move |app: &mut App, _| open_panel(app, panel))
    };
    vec![
        entry(Builtin::BookOpen, Panel::Playbooks).disabled(!has_skills),
        entry(Builtin::File, Panel::Files),
        entry(Builtin::Globe, Panel::Requests),
        entry(Builtin::Bug, Panel::Findings),
    ]
}

/// A chip of something attached: pressing it takes it off.
pub(super) fn chip(
    cx: &Cx,
    key: String,
    icon: Builtin,
    label: &str,
    remove: Rc<dyn Fn(&mut App)>,
) -> El<App> {
    ui::button(cx, &key, &shorten(label, 36), Kind::Quiet)
        .icon(icon)
        .trailing_icon(Builtin::Close)
        .on_press(move |app: &mut App, _| remove(app))
        .build(cx)
        .tooltip(cx.format("agent.attach.remove", &[("label", &label)]))
}

fn chips(app: &App, cx: &Cx) -> Option<El<App>> {
    let a = &app.agent.autonomous;
    let setup = a.setup();
    if setup.skills.is_empty() && setup.docs.is_empty() {
        return None;
    }
    let mut out = wrap_row()
        .key("agent-chips")
        .w_full()
        .gap(space::SM)
        .align(Align::Center);
    for (i, id) in setup.skills.iter().enumerate() {
        let name = a
            .skills
            .iter()
            .find(|s| &s.id == id)
            .map_or(id.as_str(), |s| s.name.as_str());
        let id = id.clone();
        out = out.child(chip(
            cx,
            format!("agent-chip-skill-{i}"),
            Builtin::BookOpen,
            name,
            Rc::new(move |app: &mut App| {
                update_setup(app, |s| {
                    s.skills.remove(&id);
                })
            }),
        ));
    }
    for (i, doc) in setup.docs.iter().enumerate() {
        let source = doc.source.clone();
        let icon = match doc.kind {
            DocKind::File => Builtin::File,
            DocKind::Request => Builtin::Globe,
            DocKind::Finding => Builtin::Bug,
        };
        out = out.child(chip(
            cx,
            format!("agent-chip-doc-{i}"),
            icon,
            &doc.label,
            Rc::new(move |app: &mut App| {
                update_setup(app, |s| s.docs.retain(|d| d.source != source));
            }),
        ));
    }
    Some(out)
}

fn placeholder(app: &App, mode: ChatMode, backend: Option<&Backend>) -> String {
    if let Some(Backend::Acp(id)) = backend {
        let name = app
            .agent
            .linked
            .acp_agent(id)
            .map_or(id.as_str(), |a| a.name.as_str());
        return app.format("agent.placeholder.acp", &[("name", &name)]);
    }
    app.text(match mode {
        ChatMode::Ask => "agent.placeholder.ask",
        ChatMode::Plan => "agent.placeholder.plan",
        ChatMode::Act => "agent.placeholder.act",
        ChatMode::Mentor => "agent.placeholder.mentor",
    })
}

/// Under this width the pickers' words get shorter, so they keep to one row.
const FOOT_SHORT_W: f32 = 720.0;
/// Where the attach panels hang from: the composer's left, as wide as the panel, so that a
/// panel lined up with its end opens at the "+".
const PANEL_ANCHOR: &str = "agent-panel-anchor";
const PANEL_W: f32 = 420.0;

/// The pickers under the words: attach, mode, model and effort, then the context meter and
/// the approval mode.
fn toolbar(app: &App, cx: &Cx, width: f32) -> El<App> {
    let tk = Tokens::of(cx.theme());
    let a = &app.agent.autonomous;
    let c = &a.composer;
    let setup = a.setup();
    let linked = &app.agent.linked;
    let acp_chat = setup.backend.as_ref().is_some_and(Backend::is_acp);
    let short = width < FOOT_SHORT_W;

    let add = ui::dropdown(
        cx,
        "agent-add",
        cx.text("agent.attach.menu"),
        ui::icon_button(cx, "agent-add", cx.text("agent.attach.what"), Builtin::Plus)
            .disabled(acp_chat)
            .build(cx),
        c.open == Some(Picker::Add),
    )
    .items(add_items(app, !a.skills.is_empty()))
    .on_open(|app: &mut App, open| {
        app.agent.autonomous.composer.open = open.then_some(Picker::Add);
    })
    .placement(Side::Top, Cross::Start)
    .min_width(240.0)
    .disabled(acp_chat)
    .build(cx);

    let mut bar = wrap_row()
        .key("agent-foot")
        .w_full()
        .gap(if short { space::XXS } else { tk.gap })
        .align(Align::Center)
        .child(add);
    if acp_chat {
        bar = bar.child(unavailable(
            cx,
            "agent-mode",
            cx.text("agent.mode.act"),
            cx.text("agent.acp.act_only"),
        ));
    } else {
        bar = bar.child(picker(
            cx,
            ("agent-mode", cx.text("agent.mode.label")),
            cx.text(setup.mode.key()),
            cx.text(setup.mode.hint_key()),
            Picker::Mode,
            c.open == Some(Picker::Mode),
            mode_items(app, setup.mode),
        ));
    }
    let model_max = if short { 14 } else { MODEL_LABEL_MAX };
    // Everyone a message can go to is named: also who answers when the model fails, and who
    // shortens a long chat.
    let small = linked.role_provider(ModelRole::Small).map(|p| {
        let small = linked.who(cx.strings(), "agent.models.or", p);
        cx.format("agent.models.small", &[("model", &small)])
    });
    let with_small = |tip: String| match &small {
        Some(small) => format!("{tip}\n{small}"),
        None => tip,
    };
    // The number of the others takes its room from the name: the row gets no wider.
    let shown = |model: &str, first: Option<&ProviderView>| {
        let all = first.and_then(|p| linked.endpoints(Some(p)));
        let others = match all.map_or(0, |all| all.len() - 1) {
            0 => String::new(),
            count => format!(" +{count}"),
        };
        shorten(model, model_max.saturating_sub(others.len())) + &others
    };
    bar = if let Some(p) = linked.mode_provider(setup) {
        // Settings say who answers in this mode: a pick made here would change nothing.
        bar.child(unavailable(
            cx,
            "agent-model",
            &shown(&p.model, Some(p)),
            &with_small(cx.format(
                "agent.models.plan_role",
                &[(
                    "model",
                    &linked.who(cx.strings(), "agent.side.outside_or", p),
                )],
            )),
        ))
    } else {
        let model = linked.label(cx.strings(), setup.backend.as_ref());
        let first = linked.provider_for(setup.backend.as_ref());
        let who = first.map_or_else(
            || model.clone(),
            |p| linked.who(cx.strings(), "agent.models.or", p),
        );
        let tip = cx.format("agent.models.tip", &[("model", &who)]);
        bar.child(picker(
            cx,
            ("agent-model", cx.text("agent.models.label")),
            &shown(&model, first),
            &if acp_chat { tip } else { with_small(tip) },
            Picker::Model,
            c.open == Some(Picker::Model),
            model_items(
                app,
                linked,
                setup.backend.as_ref(),
                app.agent.acp.session.as_ref().filter(
                    |s| matches!(&setup.backend, Some(Backend::Acp(id)) if *id == s.agent_id),
                ),
            ),
        ))
    };
    if acp_chat {
        bar = bar.child(unavailable(
            cx,
            "agent-effort",
            cx.text("agent.effort.word"),
            cx.text("agent.effort.acp"),
        ));
    } else {
        let provider = linked.answering(setup);
        let words = if short {
            cx.text(setup.effort.key()).to_string()
        } else {
            cx.format("agent.effort", &[("level", &cx.text(setup.effort.key()))])
        };
        bar = bar.child(if provider.is_none_or(|p| p.kind != LlmKind::Anthropic) {
            picker(
                cx,
                ("agent-effort", cx.text("agent.effort.label")),
                &words,
                cx.text("agent.effort.tip"),
                Picker::Effort,
                c.open == Some(Picker::Effort),
                effort_items(app, setup.effort),
            )
        } else {
            unavailable(cx, "agent-effort", &words, cx.text("agent.effort.none"))
        });
    }
    bar = bar.child(el().grow(1.0));
    if app.agent.autonomous.meter.local_only {
        bar = bar.child(
            // An icon, so that the row of controls does not wrap when it is there.
            in_place(
                ui::icon_button(
                    cx,
                    "agent-local-only",
                    cx.text("agent.data_local"),
                    Builtin::Shield,
                )
                .on_press(|app: &mut App, act: &mut Act| {
                    crate::panes::settings::open_section(app, act, Section::Agents);
                })
                .build(cx),
            ),
        );
    }
    if acp_chat {
        bar = bar
            .child(unavailable(
                cx,
                "agent-meter",
                cx.text("agent.meter.no_count"),
                cx.text("agent.meter.no_count_acp"),
            ))
            .child(unavailable(
                cx,
                "agent-approval",
                cx.text("agent.approval.acp"),
                cx.text("agent.approval.acp_tip"),
            ));
    } else {
        bar = bar.child(in_place(meter_button(app, cx, short)));
        if setup.mode.acts() {
            bar = bar.child(picker(
                cx,
                ("agent-approval", cx.text("agent.approval.label")),
                cx.text(setup.approval.key()),
                &cx.format(
                    "agent.approval.tip",
                    &[("hint", &cx.text(setup.approval.hint_key()))],
                ),
                Picker::Approval,
                c.open == Some(Picker::Approval),
                approval_items(app, setup.approval),
            ));
        }
    }
    bar
}

/// The one box the words and their controls sit in: the well, with a 1 px ring inside it in
/// Lines (the focus ring while the words are focused). The ring takes no room.
fn field_frame(cx: &Cx, key: &str, focused: bool, parts: [El<App>; 2]) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let ring = if focused {
        Some(color::field_focus(t))
    } else {
        (tk.parts == Parts::Lines).then(|| color::well_line(t))
    };
    let frame = col()
        .key(key)
        .w_full()
        .fill(color::well(t))
        .radius(tk.radius.island)
        .children(parts);
    match ring {
        Some(c) => frame.shadow(Shadow::inset(0.0, 0.0, 0.0, 1.0, c)),
        None => frame,
    }
}

/// The composer: what is attached, over the box with the words and, under them, one row of
/// controls with Send (Stop while a turn runs) at its end.
pub fn composer(app: &App, cx: &Cx, width: f32, height: f32) -> El<App> {
    let tk = Tokens::of(cx.theme());
    let a = &app.agent.autonomous;
    let setup = a.setup();
    let running = a
        .open
        .as_ref()
        .filter(|chat| chat.state != super::model::AgentTaskState::Idle)
        .map(|chat| chat.meta.id);
    let side = chat::side_pad(cx, width);
    let column = (width - 2.0 * side).max(0.0);
    let inner = side - space::SM;

    let area = ui::text_area(
        "agent-prompt",
        cx.text("agent.prompt.label"),
        a.prompt_text.clone(),
    )
    .placeholder(placeholder(app, setup.mode, setup.backend.as_ref()))
    .min_height(tk.control_h)
    .on_change(|app: &mut App, _, v| {
        app.agent.autonomous.prompt_text = v;
        super::meter::refresh(app);
    })
    .on_submit(|app: &mut App, _| send_prompt(app))
    .build(cx)
    .submit_on_enter(true)
    .max_rows(MAX_ROWS)
    .fill(Color::TRANSPARENT)
    .radius(0.0)
    .border(0.0, Color::TRANSPARENT)
    .pad_xy(0.0, tk.gap);
    let action = match running {
        Some(id) => ui::button(cx, "agent-stop", &app.text("agent.stop"), Kind::Quiet)
            .icon(Builtin::Stop)
            .on_press(move |app: &mut App, _| super::autonomous::cancel_task(app, id))
            .build(cx),
        None => ui::button(cx, "agent-send", &app.text("agent.send"), Kind::Primary)
            .icon(Builtin::ArrowUp)
            .disabled(a.prompt_text.trim().is_empty())
            .on_press(|app: &mut App, _| send_prompt(app))
            .build(cx),
    };
    let foot = row()
        .w_full()
        .gap(tk.gap)
        // Beside the last row of a toolbar that wraps, so it stays in the field's corner.
        .align(Align::End)
        .pad_xy(space::SM, space::SM)
        .child(toolbar(app, cx, column).w(0.0).grow(1.0).min_w(0.0))
        .child(action.shrink(0.0));
    let parts = [row().w_full().pad_xy(space::SM, 0.0).child(area), foot];
    let focused = cx.is_focused("agent-prompt:area");

    let mut block = col()
        .key("agent-composer")
        .w_full()
        .shrink(0.0)
        .pad_xy(inner, tk.block)
        .gap(tk.gap)
        .children(chips(app, cx).map(|c| c.pad_xy(space::SM, 0.0)))
        .child(
            col()
                .w_full()
                .child(
                    el().key(PANEL_ANCHOR)
                        .absolute()
                        .left(0.0)
                        .top(0.0)
                        .w(PANEL_W.min(column))
                        .h(0.0),
                )
                .child(field_frame(cx, "agent-composer-field", focused, parts)),
        );
    if let Some(panel) = a.composer.panel {
        block = block.child(panel_view(app, cx, panel, height));
    }
    block
}

/// The meter in the foot: what the next message sends of what one run may spend.
fn meter_button(app: &App, cx: &Cx, short: bool) -> El<App> {
    let m = &app.agent.autonomous.meter;
    let words = match m.used {
        Some(used) if short => format!("{} / {}", compact(used), compact(m.limit)),
        Some(used) => app.format(
            "agent.context_of",
            &[("used", &compact(used)), ("limit", &compact(m.limit))],
        ),
        None => cx.text("agent.meter.no_count").to_string(),
    };
    let open = app.agent.autonomous.composer.panel == Some(Panel::Meter);
    quiet(cx, "agent-meter", &words)
        .disabled(m.used.is_none())
        .selected(open)
        .on_press(move |app: &mut App, _| {
            if open {
                app.agent.autonomous.composer.panel = None;
            } else {
                open_panel(app, Panel::Meter);
            }
        })
        .build(cx)
        .tooltip(cx.text("agent.meter.tip"))
}

// ---- Panels -------------------------------------------------------------------------------

fn close_panel(app: &mut App, _: &mut Act) {
    let c = &mut app.agent.autonomous.composer;
    c.panel = None;
    c.filter.clear();
}

fn panel_view(app: &App, cx: &Cx, panel: Panel, height: f32) -> El<App> {
    let meter = panel == Panel::Meter;
    let shell = ui::popover_panel(
        "agent-panel",
        if meter { "agent-meter" } else { PANEL_ANCHOR },
        cx.text(panel.title_key()),
    )
    .width(if meter { 320.0 } else { PANEL_W })
    .on_close(close_panel);
    if meter {
        shell.child(meter_panel(app, cx)).build(cx)
    } else {
        // The list scrolls within what the pane has over the composer, so the panel stays
        // under the tab strip.
        let room = (height - 320.0).clamp(96.0, 360.0);
        shell.child(attach_panel(app, cx, panel, room)).build(cx)
    }
}

fn meter_panel(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let m = &app.agent.autonomous.meter;
    let mut rows = col().key("agent-meter-rows").w_full().gap(space::XS);
    for (name, tokens) in &m.parts {
        rows = rows.child(
            row()
                .w_full()
                .h(tk.control_h)
                .gap(space::SM)
                .align(Align::Center)
                .child(
                    text::body(t, cx.text(super::meter::part_key(name)))
                        .grow(1.0)
                        .min_w(0.0),
                )
                .child(text::data(t, compact(*tokens)).shrink(0.0)),
        );
    }
    let used = m.used.unwrap_or(0);
    col()
        .w_full()
        .gap(tk.block)
        .child(
            row()
                .w_full()
                .h(tk.control_h)
                .gap(space::SM)
                .align(Align::Center)
                .child(text::body_strong(t, cx.text("agent.meter.next")).grow(1.0))
                .child(text::data(
                    t,
                    cx.format(
                        "agent.meter.of",
                        &[("used", &compact(used)), ("limit", &compact(m.limit))],
                    ),
                )),
        )
        .child(rows)
        .child(text::body(t, app.text("agent.meter_note")).color(t.colors.text_muted))
}

fn attach_panel(app: &App, cx: &Cx, panel: Panel, room: f32) -> El<App> {
    let t = cx.theme();
    let a = &app.agent.autonomous;
    let c = &a.composer;
    let setup = a.setup();
    let (kind, load): (Option<DocKind>, Load<Item>) = match panel {
        Panel::Playbooks => (
            None,
            Load::Ready(
                a.skills
                    .iter()
                    .map(|s| Item {
                        source: s.id.clone(),
                        title: s.name.clone(),
                        detail: attach::Detail::Text(s.summary.clone()),
                    })
                    .collect(),
            ),
        ),
        Panel::Files => (Some(DocKind::File), c.files.clone()),
        Panel::Requests => (Some(DocKind::Request), c.requests.clone()),
        Panel::Findings => (Some(DocKind::Finding), c.findings.clone()),
        Panel::Meter => (None, Load::Idle),
    };
    let nothing = match panel {
        Panel::Playbooks => "agent.attach.no_playbooks",
        Panel::Files => "agent.attach.no_files",
        Panel::Requests => "agent.attach.no_requests",
        _ => "agent.attach.no_findings",
    };
    let list = match load {
        Load::Idle | Load::Loading => {
            ui::loading_state(cx, "agent-attach-loading", cx.text("agent.attach.reading"))
        }
        Load::Failed(err) => ui::error_state(cx, "agent-attach-error", &err, move |app, _| {
            if let Some(kind) = kind {
                attach::reload(app, kind);
            }
        }),
        Load::Ready(items) if items.is_empty() => {
            ui::empty_state(cx, "agent-attach-empty", cx.text(nothing), None, None)
        }
        Load::Ready(items) => {
            let q = c.filter.trim().to_lowercase();
            let now = crate::host::now_ms();
            let shown: Vec<(Item, String)> = items
                .into_iter()
                .map(|i| {
                    let detail = i.detail.words(cx.strings(), now);
                    (i, detail)
                })
                .filter(|(i, detail)| {
                    q.is_empty()
                        || i.title.to_lowercase().contains(&q)
                        || detail.to_lowercase().contains(&q)
                })
                .collect();
            if shown.is_empty() {
                ui::empty_state(
                    cx,
                    "agent-attach-none",
                    cx.text("agent.attach.no_match"),
                    None,
                    None,
                )
            } else {
                let mut list = ui::option_list("agent-attach", cx.text("agent.selected"));
                for (i, (item, detail)) in shown.iter().enumerate() {
                    let on = match kind {
                        None => setup.skills.contains(&item.source),
                        Some(_) => setup.docs.iter().any(|d| d.source == item.source),
                    };
                    list = list.option(
                        format!("agent-attach-opt-{i}"),
                        shorten(&item.title, 44),
                        shorten(detail, 50),
                        on,
                    );
                }
                list.on_toggle(move |app: &mut App, _, i, on| {
                    let Some((item, _)) = shown.get(i) else {
                        return;
                    };
                    match kind {
                        None => {
                            let id = item.source.clone();
                            update_setup(app, |s| {
                                if on {
                                    s.skills.insert(id);
                                } else {
                                    s.skills.remove(&id);
                                }
                            });
                        }
                        Some(kind) => attach::set_attached(app, kind, item.source.clone(), on),
                    }
                })
                .build(cx)
            }
        }
    };
    col()
        .w_full()
        .gap(Tokens::of(t).block)
        .child(
            ui::field(
                cx,
                "agent-attach-filter",
                cx.text("ui.filter"),
                c.filter.clone(),
            )
            .placeholder(cx.text("ui.filter"))
            .on_change(|app: &mut App, _, v| app.agent.autonomous.composer.filter = v)
            .build(cx),
        )
        .child(
            col()
                .key("agent-attach-list")
                .w_full()
                .max_h(room)
                .fade_scroll_y(cx, "agent-attach-scroll", ui::Surface::Raised)
                .child(list),
        )
}

/// Fills the composer with `words`, as an example prompt does.
pub fn fill(app: &mut App, words: String) {
    app.agent.autonomous.prompt_text = words;
    super::meter::refresh(app);
}

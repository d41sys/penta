//! The composer: one radiused field under the transcript with its controls in its foot. Over
//! the words sit the chips of what is attached; in the foot, from the left: attach (+), mode,
//! model and provider, reasoning effort; from the right: the context meter, the approval mode
//! and Send (Stop while a turn runs).

use std::rc::Rc;

use weft::kit::MenuOption;
use weft::{Act, Align, Builtin, Color, Cross, Cx, El, Shadow, Side, col, el, row, wrap_row};

use super::attach::{self, Item, Load};
use super::autonomous::{send_prompt, set_backend, update_setup};
use super::backend::Linked;
use super::model::{ApprovalMode, Backend, ChatMode, DocKind, Effort};
use super::settings::LlmKind;
use super::{acp, chat};
use crate::App;
use crate::panes::settings::Section;
use ui::{self, Kind, Parts, Tokens, color, space, text};

/// The most lines the words field grows to before it scrolls.
const MAX_ROWS: u32 = 8;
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
    const fn title(self) -> &'static str {
        match self {
            Self::Playbooks => "Playbooks",
            Self::Files => "Files",
            Self::Requests => "Requests from History",
            Self::Findings => "Findings",
            Self::Meter => "Context",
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
    let trigger = ui::button(cx, key, shown, Kind::Ghost)
        .trailing_icon(Builtin::ChevronDown)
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

/// A control an ACP agent has no use for, drawn disabled with the reason in its tooltip.
fn unavailable(cx: &Cx, key: &str, shown: &str, reason: &str) -> El<App> {
    ui::button(cx, key, shown, Kind::Ghost)
        .disabled(true)
        .build(cx)
        .tooltip(reason.to_string())
}

fn mode_items(current: ChatMode) -> Vec<MenuOption<App>> {
    ChatMode::ALL
        .iter()
        .map(|&m| {
            MenuOption::new(m.label())
                .hint(m.hint())
                .checked(m == current)
                .on_press(move |app: &mut App, _| update_setup(app, |s| s.mode = m))
        })
        .collect()
}

fn effort_items(current: Effort) -> Vec<MenuOption<App>> {
    Effort::ALL
        .iter()
        .map(|&e| {
            MenuOption::new(e.label())
                .checked(e == current)
                .on_press(move |app: &mut App, _| update_setup(app, |s| s.effort = e))
        })
        .collect()
}

fn approval_items(current: ApprovalMode) -> Vec<MenuOption<App>> {
    ApprovalMode::ALL
        .iter()
        .map(|&m| {
            MenuOption::new(m.label())
                .hint(m.hint())
                .checked(m == current)
                .on_press(move |app: &mut App, _| update_setup(app, |s| s.approval = m))
        })
        .collect()
}

fn model_items(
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
        items.push(MenuOption::heading("Models"));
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
        items.push(MenuOption::heading("ACP agents"));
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
            MenuOption::new(format!("Add {name}"))
                .icon(Builtin::Plus)
                .on_press(move |app: &mut App, _| acp::add_detected_agent(app, preset)),
        );
    }
    if let Some(session) = session.filter(|s| !s.models.is_empty()) {
        items.push(MenuOption::separator());
        items.push(MenuOption::heading(format!(
            "{} models",
            session.agent_name
        )));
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
            MenuOption::new("Check this ACP agent")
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
        items.push(MenuOption::heading("No model is linked yet"));
    }
    items.push(
        MenuOption::new("Link a provider")
            .icon(Builtin::Link)
            .on_press(|app: &mut App, act: &mut Act| {
                crate::panes::settings::open_section(app, act, Section::Agents);
            }),
    );
    items
}

fn add_items(has_skills: bool) -> Vec<MenuOption<App>> {
    let entry = |label: &'static str, icon: Builtin, panel: Panel| {
        MenuOption::new(label)
            .icon(icon)
            .on_press(move |app: &mut App, _| open_panel(app, panel))
    };
    vec![
        entry("Playbooks", Builtin::BookOpen, Panel::Playbooks).disabled(!has_skills),
        entry("Files", Builtin::File, Panel::Files),
        entry("Requests from History", Builtin::Globe, Panel::Requests),
        entry("Findings", Builtin::Bug, Panel::Findings),
    ]
}

/// A chip of something attached: pressing it takes it off.
fn chip(cx: &Cx, key: String, icon: Builtin, label: &str, remove: Rc<dyn Fn(&mut App)>) -> El<App> {
    ui::button(cx, &key, &shorten(label, 36), Kind::Quiet)
        .icon(icon)
        .trailing_icon(Builtin::Close)
        .on_press(move |app: &mut App, _| remove(app))
        .build(cx)
        .tooltip(format!("Remove {label}"))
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

/// The field every control of the composer sits in: the well's grey and the control radius,
/// with a 1 px ring inside it in Lines (the focus ring while the words are focused; none in
/// Surfaces at rest). The ring takes no room, so focus moves nothing.
fn field_frame(cx: &Cx, key: &str, focused: bool, parts: Vec<El<App>>) -> El<App> {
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
        .shrink(0.0)
        .fill(color::well(t))
        .radius(tk.radius.control)
        .children(parts);
    match ring {
        Some(c) => frame.shadow(Shadow::inset(0.0, 0.0, 0.0, 1.0, c)),
        None => frame,
    }
}

fn placeholder(app: &App, mode: ChatMode, backend: Option<&Backend>) -> String {
    if let Some(Backend::Acp(id)) = backend {
        let name = app
            .agent
            .linked
            .acp_agent(id)
            .map_or(id.as_str(), |a| a.name.as_str());
        return format!("Message {name}. /btw asks a side question.");
    }
    match mode {
        ChatMode::Ask => "Ask about this workspace. /btw asks a side question.",
        ChatMode::Plan => "Say what to test; the agent writes the plan. /btw asks aside.",
        ChatMode::Act => "Ask the agent to test something. /goal keeps it going, /btw asks aside.",
        ChatMode::Mentor => "Ask what a weakness is and how to test for it. /btw asks aside.",
    }
    .to_string()
}

/// Under this width the pickers and the Send row take a line each.
const FOOT_STACK_W: f32 = 720.0;

pub fn composer(app: &App, cx: &Cx, width: f32) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let a = &app.agent.autonomous;
    let c = &a.composer;
    let setup = a.setup();
    let linked = &app.agent.linked;
    let acp_chat = setup.backend.as_ref().is_some_and(Backend::is_acp);
    let running = a
        .open
        .as_ref()
        .is_some_and(|chat| chat.state != super::model::AgentTaskState::Idle);
    let blank = a.prompt_text.trim().is_empty();
    let area = ui::text_area("agent-prompt", "Message the agent", a.prompt_text.clone())
        .placeholder(placeholder(app, setup.mode, setup.backend.as_ref()))
        .min_height(2.0 * tk.control_h)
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

    // ---- The foot, left: attach, mode, model, effort -----------------------------------
    let add = ui::dropdown(
        cx,
        "agent-add",
        "Attach",
        ui::icon_button(
            cx,
            "agent-add",
            "Attach a playbook, file, request or finding",
            Builtin::Plus,
        )
        .disabled(acp_chat)
        .build(cx),
        c.open == Some(Picker::Add),
    )
    .items(add_items(!a.skills.is_empty()))
    .on_open(|app: &mut App, open| {
        app.agent.autonomous.composer.open = open.then_some(Picker::Add);
    })
    .placement(Side::Top, Cross::Start)
    .min_width(240.0)
    .disabled(acp_chat)
    .build(cx);

    let mut left = wrap_row()
        .key("agent-foot-left")
        .grow(1.0)
        .min_w(0.0)
        .gap(tk.gap)
        .align(Align::Center)
        .child(add);
    if acp_chat {
        left = left.child(unavailable(
            cx,
            "agent-mode",
            "Act",
            &format!("{}.", super::model::ACP_ACT_ONLY),
        ));
    } else {
        left = left.child(picker(
            cx,
            ("agent-mode", "Mode"),
            setup.mode.label(),
            setup.mode.hint(),
            Picker::Mode,
            c.open == Some(Picker::Mode),
            mode_items(setup.mode),
        ));
    }
    let model = linked.label(setup.backend.as_ref());
    left =
        left.child(picker(
            cx,
            ("agent-model", "Model and provider"),
            &shorten(&model, MODEL_LABEL_MAX),
            &format!("Model and provider: {model}"),
            Picker::Model,
            c.open == Some(Picker::Model),
            model_items(
                linked,
                setup.backend.as_ref(),
                app.agent.acp.session.as_ref().filter(
                    |s| matches!(&setup.backend, Some(Backend::Acp(id)) if *id == s.agent_id),
                ),
            ),
        ));
    if acp_chat {
        left = left.child(unavailable(
            cx,
            "agent-effort",
            "Effort",
            "An ACP agent sets its own reasoning effort",
        ));
    } else {
        let provider = linked.provider_for(setup.backend.as_ref());
        let takes_effort = provider.is_none_or(|p| p.kind != LlmKind::Anthropic);
        let effort = ui::button(cx, "agent-effort", setup.effort.label(), Kind::Ghost)
            .trailing_icon(Builtin::ChevronDown)
            .disabled(!takes_effort)
            .build(cx);
        left = left.child(if takes_effort {
            picker(
                cx,
                ("agent-effort", "Reasoning effort"),
                &format!("Effort {}", setup.effort.label()),
                "Reasoning effort: how hard the model is asked to think",
                Picker::Effort,
                c.open == Some(Picker::Effort),
                effort_items(setup.effort),
            )
        } else {
            effort
                .tooltip("This provider has no reasoning effort setting")
                .opacity(1.0)
        });
    }

    // ---- The foot, right: meter, approval, Send ----------------------------------------
    let mut right = row()
        .key("agent-foot-right")
        .shrink(0.0)
        .gap(tk.gap)
        .align(Align::Center);
    if acp_chat {
        right = right
            .child(unavailable(
                cx,
                "agent-meter",
                "No count",
                "No count: an ACP agent keeps its own context, so Penta cannot weigh the request",
            ))
            .child(unavailable(
                cx,
                "agent-approval",
                "Agent asks",
                "An ACP agent asks for approval itself; its questions appear in the chat",
            ));
    } else {
        right = right.child(meter_button(app, cx));
        if setup.mode.acts() {
            right = right.child(picker(
                cx,
                ("agent-approval", "Approval mode"),
                setup.approval.label(),
                &format!("Approval mode: {}", setup.approval.hint()),
                Picker::Approval,
                c.open == Some(Picker::Approval),
                approval_items(setup.approval),
            ));
        }
    }
    right = right.child(if running {
        let id = a.open.as_ref().map(|chat| chat.meta.id);
        ui::button(cx, "agent-stop", "Stop", Kind::Quiet)
            .icon(Builtin::Stop)
            .on_press(move |app: &mut App, _| {
                if let Some(id) = id {
                    super::autonomous::cancel_task(app, id);
                }
            })
            .build(cx)
    } else {
        ui::button(cx, "agent-send", "Send", Kind::Primary)
            .icon(Builtin::ArrowUp)
            .disabled(blank)
            .on_press(|app: &mut App, _| send_prompt(app))
            .build(cx)
    });

    let foot = if width < FOOT_STACK_W {
        col()
            .key("agent-foot")
            .w_full()
            .gap(tk.gap)
            .align(Align::End)
            .pad_xy(space::SM, space::SM)
            .child(left.w_full().grow(0.0))
            .child(right)
    } else {
        row()
            .key("agent-foot")
            .w_full()
            .gap(tk.gap)
            .align(Align::End)
            .pad_xy(space::SM, space::SM)
            .child(left)
            .child(right)
    };

    let mut parts = Vec::new();
    if let Some(chips) = chips(app, cx) {
        parts.push(el().h(space::SM).shrink(0.0));
        parts.push(chips.pad_xy(space::SM, 0.0));
    }
    parts.push(row().w_full().pad_xy(space::SM, 0.0).child(area));
    parts.push(foot);
    let focused = cx.is_focused("agent-prompt:area");
    let mut block = col()
        .key("agent-composer")
        .w_full()
        .shrink(0.0)
        .pad_xy(chat::side_pad(cx, width) - space::SM, tk.block)
        .child(field_frame(cx, "agent-composer-field", focused, parts));
    if let Some(panel) = c.panel {
        block = block.child(panel_view(app, cx, panel));
    }
    block
}

/// The meter in the foot: what the next message sends of what one run may spend.
fn meter_button(app: &App, cx: &Cx) -> El<App> {
    let m = &app.agent.autonomous.meter;
    let words = match m.used {
        Some(used) => format!("{} / {}", compact(used), compact(m.limit)),
        None => "No count".to_string(),
    };
    let open = app.agent.autonomous.composer.panel == Some(Panel::Meter);
    ui::button(cx, "agent-meter", &words, Kind::Ghost)
        .disabled(m.used.is_none())
        .on_press(move |app: &mut App, _| {
            if open {
                app.agent.autonomous.composer.panel = None;
            } else {
                open_panel(app, Panel::Meter);
            }
        })
        .build(cx)
        .tooltip("Context: what the next message sends, of what a run may spend. Press for the breakdown.")
}

// ---- Panels -------------------------------------------------------------------------------

fn close_panel(app: &mut App, _: &mut Act) {
    let c = &mut app.agent.autonomous.composer;
    c.panel = None;
    c.filter.clear();
}

fn panel_view(app: &App, cx: &Cx, panel: Panel) -> El<App> {
    let anchor = if panel == Panel::Meter {
        "agent-meter"
    } else {
        "agent-add"
    };
    let shell = ui::popover_panel("agent-panel", anchor, panel.title())
        .width(if panel == Panel::Meter { 320.0 } else { 420.0 })
        .on_close(close_panel);
    match panel {
        Panel::Meter => shell.child(meter_panel(app, cx)).build(cx),
        _ => shell.child(attach_panel(app, cx, panel)).build(cx),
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
                .child(text::body(t, *name).grow(1.0).min_w(0.0))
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
                .child(text::body_strong(t, "Next message").grow(1.0))
                .child(text::data(t, format!("{} of {}", compact(used), compact(m.limit)))),
        )
        .child(rows)
        .child(text::body(
            t,
            "Counted from the request that would be sent, a quarter of its bytes a token. The limit is what one run may spend: Settings > Agents > Run limits.",
        )
        .color(t.colors.text_muted))
}

fn attach_panel(app: &App, cx: &Cx, panel: Panel) -> El<App> {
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
                        detail: s.summary.clone(),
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
        Panel::Playbooks => "No playbooks are installed",
        Panel::Files => "No files in this workspace",
        Panel::Requests => "History has no requests yet",
        _ => "No findings yet",
    };
    let list = match load {
        Load::Idle | Load::Loading => ui::loading_state(cx, "agent-attach-loading", "Reading…"),
        Load::Failed(err) => ui::error_state(cx, "agent-attach-error", &err, move |app, _| {
            if let Some(kind) = kind {
                attach::reload(app, kind);
            }
        }),
        Load::Ready(items) if items.is_empty() => {
            ui::empty_state(cx, "agent-attach-empty", nothing, None, None)
        }
        Load::Ready(items) => {
            let q = c.filter.trim().to_lowercase();
            let shown: Vec<Item> = items
                .into_iter()
                .filter(|i| {
                    q.is_empty()
                        || i.title.to_lowercase().contains(&q)
                        || i.detail.to_lowercase().contains(&q)
                })
                .collect();
            if shown.is_empty() {
                ui::empty_state(cx, "agent-attach-none", "Nothing matches", None, None)
            } else {
                let mut list = ui::option_list("agent-attach", panel.title());
                for (i, item) in shown.iter().enumerate() {
                    let on = match kind {
                        None => setup.skills.contains(&item.source),
                        Some(_) => setup.docs.iter().any(|d| d.source == item.source),
                    };
                    list = list.option(
                        format!("agent-attach-opt-{i}"),
                        shorten(&item.title, 44),
                        shorten(&item.detail, 50),
                        on,
                    );
                }
                list.on_toggle(move |app: &mut App, _, i, on| {
                    let Some(item) = shown.get(i) else { return };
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
            ui::field(cx, "agent-attach-filter", "Filter", c.filter.clone())
                .placeholder("Filter")
                .on_change(|app: &mut App, _, v| app.agent.autonomous.composer.filter = v)
                .build(cx),
        )
        .child(list)
}

/// Fills the composer with `words`, as an example prompt does.
pub fn fill(app: &mut App, words: String) {
    app.agent.autonomous.prompt_text = words;
    super::meter::refresh(app);
}

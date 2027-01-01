//! Settings: a panel in the middle of the window, over a dim, that is no tab and no pane
//! (`open`, `close`, `dialog`). A nav down its left side lists the
//! sections and a search that filters the rows of every section by name and words; the open
//! section's groups sit beside it, each row a name and a line on what it does at the start and
//! its control at the end ([`page`]). A pane too narrow for the nav folds it into a select
//! above.
//!
//! The person's own settings (appearance, layout, rendering, keyboard, terminal) are kept in
//! one file, `settings.json`, which the pane's head shows; a saved edit to that file applies
//! to the running app. The engagement's settings (proxy, scope, sessions, hosts, agents) stay
//! with the workspace.
//!
//! Every setting shown changes the running app. The sections are one table ([`SPECS`]): a
//! section is a [`Section`] variant, its entry, and the fn that makes its groups.

mod add_form;
mod advanced;
mod agent_page;
mod agents;
mod appearance;
mod assistant;
mod backups;
mod general;
mod host_rules;
mod hosts;
mod keyboard;
mod layout;
mod local_only;
mod logs;
mod monitoring;
mod network;
mod phone;
mod prefs;
mod reach;
mod rendering;
mod sessions;
mod target;
pub(crate) mod trust;
mod upstream;
pub(crate) use upstream::keep_encrypted;
mod workbench;
mod workspace_page;

use pty::PtyConfig;
use settings::terminal::TerminalPrefs;
use weft::kit::{Dialog, InputShell};
use weft::{
    Act, Align, Builtin, Color, Cx, Edges, El, Icon, KeyEvent, Nav, Role, col, el, icon, row,
    text_field,
};

use crate::App;
use crate::backend::user_settings::UserSettings;
use crate::shell::account_browser::AccountProfile;
use crate::shell::appearance::Appearance;
use crate::shell::browser::BrowserView;
use crate::shell::host::ProxyPage;
use crate::shell::icons;
use settings_ui::page::{self, Group};
use ui::{self, FadeScroll, Kind, Size, Tokens, space, text};

/// A word another crate's enum says for one of its choices, in the window's language. A name
/// that stays English in every language (a tool, a product) is its own.
pub(super) fn word<'a>(cx: &'a Cx, english: &'a str) -> &'a str {
    let key = match english {
        "Right" => "settings.word.right",
        "Below" => "settings.word.below",
        "New tab" => "settings.word.new_tab",
        "Auto" => "settings.word.auto",
        "Separated" => "settings.word.separated",
        "Minimal" => "settings.word.minimal",
        "Flush" => "settings.word.flush",
        "Workspace folder" => "settings.word.workspace_folder",
        "Git branch" => "settings.word.git_branch",
        "Memory usage" => "settings.word.memory_usage",
        "Proxy state" => "settings.word.proxy_state",
        "Active host" => "settings.word.active_host",
        "Session name" => "settings.word.session_name",
        "Frame stats" => "settings.word.frame_stats",
        "Log alerts" => "settings.word.log_alerts",
        "Display" => "settings.word.display",
        "Errors" => "settings.word.errors",
        "Warnings" => "settings.word.warnings",
        "Info" => "settings.word.info",
        "Block" => "settings.word.block",
        "Bar" => "settings.word.bar",
        "Underline" => "settings.word.underline",
        "None" => "settings.word.none",
        "Light" => "settings.word.light",
        "Dark" => "settings.word.dark",
        "Reduced" => "settings.word.reduced",
        "Contrast" => "settings.word.contrast",
        "Switch" => "settings.word.switch",
        "Move here" => "settings.word.move_here",
        "Ask" => "settings.word.ask",
        "Allow" => "settings.word.allow",
        "Deny" => "settings.word.deny",
        "Split" => "settings.word.split",
        "Replace" => "settings.word.replace",
        "Local" => "settings.word.local",
        "Remote" => "settings.word.remote",
        "Disconnected" => "settings.word.disconnected",
        "Connecting" => "settings.word.connecting",
        "Connected" => "settings.word.connected",
        "Reconnecting" => "settings.word.reconnecting",
        "Failed" => "settings.word.failed",
        "Default" => "settings.word.default",
        "Prefix" => "settings.word.prefix",
        "Off" => "settings.word.off",
        "Left" => "settings.word.left",
        "Both" => "settings.word.both",
        "Passwords" => "settings.word.passwords",
        "Always" => "settings.word.always",
        "Global" => "settings.word.global",
        "Editor" => "settings.word.editor",
        "Reverse" => "settings.word.reverse",
        "Find" => "settings.word.find",
        "Modal" => "settings.word.modal",
        "Window and palette" => "settings.word.window_and_palette",
        "Tabs and splits" => "settings.word.tabs_and_splits",
        "Proxy and web" => "settings.word.proxy_and_web",
        "Reverse engineering" => "settings.word.reverse_engineering",
        "Scrollback and find" => "settings.word.scrollback_and_find",
        "Command palette" => "settings.word.command_palette",
        "Command palette (outside text)" => "settings.word.command_palette_outside_text",
        "Settings" => "settings.word.settings",
        "Switch workspace" => "settings.word.switch_workspace",
        "Show or hide files" => "settings.word.show_or_hide_files",
        "Filter files" => "settings.word.filter_files",
        "Quit Penta" => "settings.word.quit_penta",
        "Close pane" => "settings.word.close_pane",
        "Move pane left" => "settings.word.move_pane_left",
        "Move pane right" => "settings.word.move_pane_right",
        "Move pane up" => "settings.word.move_pane_up",
        "Move pane down" => "settings.word.move_pane_down",
        "Balance splits" => "settings.word.balance_splits",
        "Forward held request" => "settings.word.forward_held_request",
        "Drop held request" => "settings.word.drop_held_request",
        "Findings" => "settings.word.findings",
        "Attack graph" => "settings.word.attack_graph",
        "Tools" => "settings.word.tools",
        "Notes" => "settings.word.notes",
        "Find and replace" => "settings.word.find_and_replace",
        "Input" => "settings.word.input",
        "Animation" => "settings.word.animation",
        "Tick" => "settings.word.tick",
        "Wake" => "settings.word.wake",
        "Other" => "settings.word.other",
        "OpenAI-compatible" => "settings.word.openai_compatible",
        _ => return english,
    };
    cx.text(key)
}

/// Whether structured app logs are also appended to the workspace log file.
pub fn logs_write_to_file(app: &App) -> bool {
    app.scope.logs.prefs.write_to_file
}

/// Current agent notification preferences (`Settings -> Agents -> Notifications`).
pub fn agent_notification_prefs(app: &App) -> agent::AgentNotificationPrefs {
    app.scope.agent_wb.settings.notifications.clone()
}

/// The open workspace's active session name, for the status bar.
pub fn active_session_label(app: &App) -> String {
    app.scope
        .sessions
        .manager
        .sessions
        .iter()
        .find(|s| s.id == app.scope.sessions.manager.active_session_id)
        .map_or_else(|| app.text("settings.default_session"), |s| s.name.clone())
}

/// The active remote host label (or `"Local"` when working locally), for the status bar.
pub fn active_host_label(app: &App) -> String {
    app.scope
        .hosts
        .registry
        .hosts
        .first()
        .map_or_else(|| app.text("settings.local"), |h| h.name.clone())
}

/// The panel's size, and the room it leaves round the window's edge.
const PANEL_W: f32 = 1040.0;
const PANEL_H: f32 = 720.0;
const PANEL_MARGIN: f32 = 32.0;
/// Below this width the nav folds into a select above the section.
const FOLD_W: f32 = 640.0;
/// The widest a section's rows run: past it a row's control is too far from its name to read
/// as one line.
const PAGE_MAX_W: f32 = 820.0;

/// A section of Settings, in nav order.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Section {
    #[default]
    General,
    Appearance,
    Sessions,
    Hosts,
    Proxy,
    Scope,
    Agents,
    Assistant,
    Terminal,
    Keyboard,
    Logs,
    Monitoring,
    Advanced,
}

/// One row of the section table.
struct Spec {
    id: &'static str,
    label: &'static str,
    /// Words people type for what the section holds, that its rows do not say. English, and
    /// never shown: the search finds every row of the section by them.
    words: &'static str,
    icon: fn() -> Icon,
    /// Reads what the section shows and is not read yet.
    load: fn(&mut App),
    /// Its groups of rows at a width class.
    groups: fn(&App, &Cx, Size) -> Vec<Group<App>>,
    /// Its actions (a status, then Save and the like), pinned under the rows.
    actions: fn(&App, &Cx) -> Option<El<App>>,
}

/// The sections, in [`Section`]'s order.
const SPECS: [Spec; 13] = [
    Spec {
        id: "general",
        label: "settings.section.general",
        words: "startup launch reopen restore previous tabs",
        icon: icons::settings,
        load: general::load,
        groups: general::groups,
        actions: |_, _| None,
    },
    Spec {
        id: "appearance",
        label: "settings.section.appearance",
        words: "look style font size zoom",
        icon: icons::palette,
        load: appearance::load,
        groups: appearance::groups,
        actions: appearance::actions,
    },
    Spec {
        id: "sessions",
        label: "settings.section.sessions",
        words: "cookies login account browser profile",
        icon: || weft::Builtin::Layers.icon(),
        load: sessions::load,
        groups: sessions::groups,
        actions: sessions::actions,
    },
    Spec {
        id: "hosts",
        label: "settings.section.hosts",
        words: "ssh remote server machine connect",
        icon: || weft::Builtin::Monitor.icon(),
        load: hosts::load,
        groups: hosts::groups,
        actions: hosts::actions,
    },
    Spec {
        id: "proxy",
        label: "settings.section.proxy",
        words: "interception certificate https tls mitm listener port socks",
        icon: icons::global,
        load: network::load,
        groups: network::groups,
        actions: network::actions,
    },
    Spec {
        id: "scope",
        label: "settings.section.scope",
        words: "target allow list include exclude domain",
        icon: icons::target,
        load: target::load,
        groups: target::groups,
        actions: target::actions,
    },
    Spec {
        id: "agents",
        label: "settings.section.agents",
        words: "ai llm model claude codex automation",
        icon: || weft::Builtin::Bot.icon(),
        load: agents::load,
        groups: agents::groups,
        actions: agents::actions,
    },
    Spec {
        id: "assistant",
        label: "settings.section.assistant",
        words: "ai llm chat guard rails",
        icon: || weft::Builtin::Shield.icon(),
        load: assistant::load,
        groups: assistant::groups,
        actions: assistant::actions,
    },
    Spec {
        id: "terminal",
        label: "settings.section.terminal",
        words: "shell console prompt zsh bash",
        icon: || weft::Builtin::SquareTerminal.icon(),
        load: workbench::load_terminal_section,
        groups: workbench::terminal_groups,
        actions: workbench::terminal_actions,
    },
    Spec {
        id: "keyboard",
        label: "settings.section.keyboard",
        words: "shortcut shortcuts hotkey hotkeys keybinding keybindings keymap chord",
        icon: || weft::Builtin::CommandKey.icon(),
        load: keyboard::load,
        groups: keyboard::groups,
        actions: keyboard::actions,
    },
    Spec {
        id: "logs",
        label: "settings.section.logs",
        words: "debug diagnostics trace output file",
        icon: || weft::Builtin::Info.icon(),
        load: logs::load,
        groups: logs::groups,
        actions: logs::actions,
    },
    Spec {
        id: "monitoring",
        label: "settings.section.monitoring",
        words: "metrics performance cpu memory health stats",
        icon: || weft::Builtin::ChartLine.icon(),
        load: monitoring::load,
        groups: monitoring::groups,
        actions: monitoring::actions,
    },
    Spec {
        id: "advanced",
        label: "settings.section.advanced",
        words: "experimental developer flags",
        icon: || weft::Builtin::Blocks.icon(),
        load: advanced::load,
        groups: advanced::groups,
        actions: |_, _| None,
    },
];

impl Section {
    /// Whether the settings file changes any of this section's rows. A section whose settings
    /// stay with the workspace never says so.
    fn edited(self, file: &UserSettings) -> bool {
        use settings::{keymap, layout, rendering, terminal};
        // The appearance group's rows that General and Terminal show.
        const START_UP: &[&str] = &["restore_tabs", "language"];
        const TERMINAL_TEXT: &str = "terminal_text";
        let appearance = |mine: &dyn Fn(&str) -> bool| {
            file.changed(settings::APPEARANCE)
                .and_then(serde_json::Value::as_object)
                .is_some_and(|keys| keys.keys().any(|key| mine(key)))
        };
        let any = |groups: &[&str]| groups.iter().any(|group| file.changed(group).is_some());
        match self {
            Section::General => appearance(&|key| START_UP.contains(&key)),
            Section::Appearance => {
                appearance(&|key| !START_UP.contains(&key) && key != TERMINAL_TEXT)
                    || any(&[layout::GROUP, layout::PRESETS_GROUP, rendering::GROUP])
            }
            Section::Terminal => {
                any(&[terminal::GROUP, terminal::SECURITY_GROUP])
                    || appearance(&|key| key == TERMINAL_TEXT)
            }
            Section::Keyboard => any(&[keymap::GROUP]),
            Section::Sessions
            | Section::Hosts
            | Section::Proxy
            | Section::Scope
            | Section::Agents
            | Section::Assistant
            | Section::Logs
            | Section::Monitoring
            | Section::Advanced => false,
        }
    }

    pub const ALL: [Section; 13] = [
        Section::General,
        Section::Appearance,
        Section::Sessions,
        Section::Hosts,
        Section::Proxy,
        Section::Scope,
        Section::Agents,
        Section::Assistant,
        Section::Terminal,
        Section::Keyboard,
        Section::Logs,
        Section::Monitoring,
        Section::Advanced,
    ];

    fn spec(self) -> &'static Spec {
        &SPECS[self as usize]
    }

    /// Stable id: deep links (`open_section`) and keys (`settings-nav-<id>`).
    pub fn id(self) -> &'static str {
        self.spec().id
    }

    /// The key of the section's name.
    pub fn label(self) -> &'static str {
        self.spec().label
    }

    pub fn icon(self) -> Icon {
        (self.spec().icon)()
    }
}

/// What the search finds: each section with rows that match, with just those groups and rows.
/// Empty for an empty query. Rows do not depend on the width, so any class finds the same.
fn results(app: &App, cx: &Cx, size: Size) -> Vec<(Section, Vec<Group<App>>)> {
    let terms = page::terms(&app.scope.query);
    if terms.is_empty() {
        return Vec::new();
    }
    Section::ALL
        .into_iter()
        .filter_map(|section| {
            let found = page::filtered(
                (section.spec().groups)(app, cx, size),
                &terms,
                section.spec().words,
            );
            (page::count(&found) > 0).then_some((section, found))
        })
        .collect()
}

/// The section on screen while a search is typed: the chosen one if the search finds rows in
/// it, else the first the search finds. `None` when it finds nothing.
fn shown_in(found: &[(Section, Vec<Group<App>>)], chosen: Section) -> Option<Section> {
    found
        .iter()
        .find(|(s, _)| *s == chosen)
        .or_else(|| found.first())
        .map(|(s, _)| *s)
}

#[derive(Debug, Default)]
pub struct State {
    /// Whether the panel is on screen.
    open: bool,
    section: Section,
    /// The nav's search.
    pub(crate) query: String,
    /// The section select of a folded nav.
    nav_open: bool,
    /// The nav's share of the panel, as last dragged.
    split: ui::SplitState,
    /// The listener and CA.
    proxy: Option<ProxyPage>,
    /// Why the proxy settings could not be read.
    proxy_error: Option<String>,
    upstream: upstream::UpstreamState,
    reach: reach::ReachState,
    bind_input: String,
    port_input: String,
    browsers: Option<BrowserView>,
    account_profiles: Vec<AccountProfile>,
    delete_profile: Option<AccountProfile>,
    browser_open: bool,
    profile_open: bool,
    language_open: bool,
    profile_select_open: bool,
    hidden_pane_open: bool,
    workbench: workbench::WorkbenchState,
    layout: layout::LayoutSettingsState,
    rendering: rendering::RenderingSettingsState,
    sessions: sessions::SessionsSettingsState,
    hosts: hosts::HostsSettingsState,
    keyboard: keyboard::KeyboardState,
    logs: logs::LogsSettingsState,
    monitoring: monitoring::MonitoringSettingsState,
    agent_wb: agents::AgentWorkbenchUiState,
    assistant: assistant::AssistantSettingsState,
    agent_page: agent_page::AgentPageState,
    workspace_page: workspace_page::WorkspacePageState,
}

impl State {
    /// The listener fields differ from what is saved.
    fn listener_dirty(&self) -> bool {
        self.proxy.as_ref().is_some_and(|p| {
            p.settings.bind_address != self.bind_input.trim()
                || p.settings.port.to_string() != self.port_input.trim()
        })
    }

    /// Whether a search is typed.
    fn searching(&self) -> bool {
        !self.query.trim().is_empty()
    }
}

/// Open the Settings panel, on the section it was last on.
pub fn open(app: &mut App, _act: &mut Act) {
    app.scope.open = true;
    load(app);
}

/// Close the Settings panel.
fn close(app: &mut App) {
    app.scope.open = false;
    app.scope.nav_open = false;
    // A dialog left open, and what was typed in it, goes with the panel.
    app.scope.upstream = upstream::UpstreamState::default();
    app.scope.delete_profile = None;
}

/// The panel, while it is open: a dialog over a dim, the nav and the section inside it.
pub fn dialog(app: &App, cx: &Cx) -> Vec<El<App>> {
    if !app.scope.open {
        return Vec::new();
    }
    let t = cx.theme();
    let (win_w, win_h) = cx.size();
    let panel_w = PANEL_W.min(win_w - 2.0 * PANEL_MARGIN).max(0.0);
    let panel_h = PANEL_H.min(win_h - 2.0 * PANEL_MARGIN).max(0.0);
    // What the dialog keeps for itself: its padding, and the line with its title and close
    // button, with the gap under it.
    let pad = t.spacing.s5;
    let head = t.text.lg.size * 1.5 + t.spacing.s4;
    let (w, h) = (panel_w - 2.0 * pad, (panel_h - 2.0 * pad - head).max(0.0));
    Dialog::new("settings-panel", cx.text("settings.settings"))
        .close_label(cx.text("settings.close_settings"))
        .size(panel_w)
        .initial_focus("settings-search:input")
        .on_dismiss(|s: &mut App, _| close(s))
        .child(
            el().key("settings-body")
                .w(w)
                .h(h)
                .child(frame(app, cx, (w, h))),
        )
        .build(cx)
        .into_iter()
        .chain(upstream::dialog(app, cx))
        .chain(local_only::dialog(app, cx))
        .chain(general::dialog(app, cx))
        .collect()
}

/// Open Settings on `section`.
pub fn open_section(app: &mut App, act: &mut Act, section: Section) {
    app.scope.section = section;
    app.scope.query.clear();
    open(app, act);
}

/// Read what the shown section needs and is not read yet; while a search is typed, what every
/// section needs, since any may hold a row it finds.
fn load(app: &mut App) {
    if app.scope.searching() {
        for section in Section::ALL {
            (section.spec().load)(app);
        }
    } else {
        (app.scope.section.spec().load)(app);
    }
}

fn select_section(app: &mut App, section: Section) {
    app.scope.section = section;
    app.scope.nav_open = false;
    load(app);
}

/// The Terminal section's shell and prompt, put on a new terminal's `cfg`: an empty setting
/// keeps the login shell. A shell that is not there is an error.
pub fn terminal_launch(prefs: &TerminalPrefs, cfg: &mut PtyConfig) -> Result<(), String> {
    cfg.shell = pty::resolve_shell_setting(&prefs.shell).map_err(|e| e.to_string())?;
    cfg.native_prompt = prefs.native_prompt;
    Ok(())
}

/// The settings file changed under the pane: each section's draft that has no unsaved edit
/// follows the file. `drop_edits` takes the unsaved edits too: the file was put back at its
/// defaults.
pub fn settings_changed(app: &mut App, drop_edits: bool) {
    fn follow<T: Clone + PartialEq>(
        draft: &mut T,
        saved: &mut Option<T>,
        now: &T,
        drop_edits: bool,
    ) {
        let unedited = saved.as_ref().is_some_and(|saved| saved == draft);
        if drop_edits || unedited {
            *draft = now.clone();
        }
        // A section not opened yet starts its draft from the file when it is.
        if saved.is_some() {
            *saved = Some(now.clone());
        }
    }
    let (shell, scope) = (&app.shell, &mut app.scope);
    follow(
        &mut scope.rendering.prefs,
        &mut scope.rendering.saved,
        &shell.rendering_prefs,
        drop_edits,
    );
    follow(
        &mut scope.layout.prefs,
        &mut scope.layout.saved,
        &shell.layout_prefs,
        drop_edits,
    );
    follow(
        &mut scope.keyboard.prefs,
        &mut scope.keyboard.saved,
        &shell.keyboard_prefs,
        drop_edits,
    );
    let wb = &mut scope.workbench;
    follow(
        &mut wb.terminal,
        &mut wb.terminal_saved,
        &shell.terminal_prefs,
        drop_edits,
    );
    follow(
        &mut wb.security,
        &mut wb.security_saved,
        &shell.terminal_security_prefs,
        drop_edits,
    );
    if wb.terminal_saved.is_some() {
        wb.shell_status = Some(prefs::validate_shell_setting(&wb.terminal.shell));
    }
}

pub use self::network::on_file_choice;

fn change(app: &mut App, act: &mut Act, edit: impl FnOnce(&mut Appearance)) {
    let mut next = app.shell.appearance;
    edit(&mut next);
    app.set_appearance(act, next);
}

// ---- The frame ----------------------------------------------------------------------------

/// The width class of a section column in `room`, once the inset each side of the rows is taken
/// off.
fn section_size(room: f32, inset: f32) -> Size {
    Size::of(room.min(PAGE_MAX_W + 2.0 * inset) - 2.0 * inset)
}

/// The settings file's place in the head: a press shows it in the file manager. Nothing when
/// the settings are kept in memory only.
fn file_button(app: &App, cx: &Cx, folded: bool) -> Option<El<App>> {
    let path = app.settings.path()?.to_path_buf();
    let words = cx.text("settings.show_settings_json");
    let open = move |s: &mut App, a: &mut Act| {
        s.settings.ensure_on_disk();
        a.reveal_in_file_manager(path.clone());
    };
    // In a narrow panel the room goes to the search.
    Some(if folded {
        ui::icon_button(cx, "settings-file", words, Builtin::File)
            .on_press(open)
            .build(cx)
    } else {
        ui::button(cx, "settings-file", words, Kind::Ghost)
            .icon(Builtin::File.icon())
            .on_press(open)
            .build(cx)
    })
}

/// Why the settings file does not read, above the section while it does not.
fn file_problem(app: &App, cx: &Cx) -> Option<El<App>> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let why = app.settings.broken()?;
    Some(
        el().key("settings-file-problem")
            .w_full()
            .shrink(0.0)
            .pad_edges(Edges {
                top: 0.0,
                right: tk.inset,
                bottom: tk.inset,
                left: tk.inset,
            })
            .child(
                text::body(
                    t,
                    cx.format("settings.last_settings_that_read_stay", &[("why", &why)]),
                )
                .color(t.colors.danger)
                .max_lines(3),
            ),
    )
}

/// The nav and the section, in a frame of `area`.
fn frame(app: &App, cx: &Cx, area: (f32, f32)) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let folded = area.0 < FOLD_W;
    let split = (!folded).then(|| {
        ui::master_detail(
            "settings-split",
            cx.text("settings.settings_sections"),
            &app.scope.split,
            area,
        )
    });
    let room = split.as_ref().map_or(area.0, |s| s.layout().second.0);
    let size = section_size(room, tk.inset);
    let found = results(app, cx, size);
    let section = if app.scope.searching() {
        shown_in(&found, app.scope.section)
    } else {
        Some(app.scope.section)
    };
    let counts: Vec<(Section, usize)> = found.iter().map(|(s, g)| (*s, page::count(g))).collect();
    // Folded, the section select stands where the title would, naming the same section.
    let lead = if folded {
        section_select(app, cx)
    } else {
        text::heading(
            t,
            section.map_or(cx.text("settings.settings"), |s| cx.text(s.label())),
        )
        .key("settings-title")
        .min_w(0.0)
    };
    let head = row()
        .key("settings-head")
        .w_full()
        .max_w(PAGE_MAX_W + 2.0 * tk.inset)
        .shrink(0.0)
        .pad_edges(Edges {
            top: tk.inset,
            right: tk.inset,
            bottom: tk.inset,
            left: tk.inset,
        })
        .gap(tk.gap)
        .align(Align::Center)
        .child(lead)
        .children((!folded).then(|| el().grow(1.0)))
        .children(folded.then(|| search(app, cx, None).grow(1.0).w(0.0).min_w(0.0)))
        .children(file_button(app, cx, folded));
    let body = match section {
        Some(section) => {
            let groups = if app.scope.searching() {
                found
                    .into_iter()
                    .find(|(s, _)| *s == section)
                    .map(|(_, g)| g)
                    .unwrap_or_default()
            } else {
                (section.spec().groups)(app, cx, size)
            };
            page::view(cx, &format!("settings-{}", section.id()), groups)
                .max_w(PAGE_MAX_W)
                // Up and Down move between the rows' controls.
                .arrow_nav(Nav::Vertical)
        }
        None => ui::empty_state(
            cx,
            "settings-search-empty",
            cx.text("settings.no_settings_match"),
            Some(cx.text("settings.try_another_name_or_clear")),
            None,
        ),
    };
    let scroll = col()
        .w_full()
        .grow(1.0)
        .h(0.0)
        .min_h(0.0)
        .fade_scroll_y(cx, "settings-scroll", ui::Surface::Island)
        .align(Align::Center)
        .pad_edges(Edges {
            top: 0.0,
            right: tk.inset,
            bottom: tk.inset,
            left: tk.inset,
        })
        .child(body);
    let content = col()
        .key("settings-section")
        .grow(1.0)
        .w(0.0)
        .min_w(0.0)
        .h_full()
        // The page is a column of a readable width in the middle of the detail's room.
        .align(Align::Center)
        .child(head)
        .children(file_problem(app, cx))
        .child(scroll);
    let content = match section.and_then(|section| (section.spec().actions)(app, cx)) {
        Some(bar) => content.child(bar.max_w(PAGE_MAX_W + 2.0 * tk.inset)),
        None => content,
    };
    // Cmd+[ and Cmd+] step through the sections the nav lists.
    let listed: Vec<Section> = if app.scope.searching() {
        counts.iter().map(|(s, _)| *s).collect()
    } else {
        Section::ALL.to_vec()
    };
    let shown = section;
    let frame = match split {
        None => col()
            .key("settings-frame")
            .w_full()
            .h_full()
            .child(content.w_full().h(0.0).grow(1.0)),
        Some(split) => el()
            .key("settings-frame")
            .w_full()
            .h_full()
            .child(split.build(
                cx,
                nav(app, cx, &counts),
                content.w_full().h(0.0).grow(1.0),
                |s: &mut App| &mut s.scope.split,
            )),
    };
    frame.on_key(move |s: &mut App, ev: &KeyEvent| {
        if !ev.mods.cmd || ev.mods.ctrl || ev.mods.alt || listed.is_empty() {
            return false;
        }
        let back = match ev.key.as_str() {
            "[" => true,
            "]" => false,
            _ => return false,
        };
        let at = shown.and_then(|now| listed.iter().position(|l| *l == now));
        let last = listed.len() - 1;
        let to = match (at, back) {
            (None, _) => 0,
            (Some(0), true) => last,
            (Some(at), true) => at - 1,
            (Some(at), false) if at == last => 0,
            (Some(at), false) => at + 1,
        };
        select_section(s, listed[to]);
        true
    })
}

fn nav_key(section: Section) -> String {
    format!("settings-nav-{}", section.id())
}

/// A row of the nav: an icon and a name, `trail` at its end.
fn nav_row(
    cx: &Cx,
    glyph: Icon,
    section: Section,
    trail: Option<&str>,
    active: bool,
) -> ui::RailRow<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let row = ui::rail_row(nav_key(section), cx.text(section.label()))
        .lead(icon(glyph).size(tk.icon).color(t.colors.text_muted).el())
        .selected(active)
        .on_press(move |s: &mut App, _| select_section(s, section));
    match trail {
        Some(words) => row.trail(text::caption(t, words).max_lines(1).shrink(0.0)),
        None => row,
    }
}

/// The search over the sections' rows. Down goes on to `below`, the first section listed under
/// it: a field keeps the arrows for its caret, and only a handler of its own sees them first,
/// which `ui::field` has no way to take.
fn search(app: &App, cx: &Cx, below: Option<Section>) -> El<App> {
    const INPUT: &str = "settings-search:input";
    let t = cx.theme();
    let (size, words_px) = ui::input_look(t);
    let words = cx.text("settings.search_settings");
    let input = text_field(INPUT)
        .label(words)
        .value(&app.scope.query)
        .placeholder(words)
        .grow(1.0)
        .min_w(0.0)
        .h_full()
        .align(Align::Center)
        .font_size(words_px)
        .color(t.colors.text_strong)
        .focus_ring(Color::TRANSPARENT)
        .on_change(|s: &mut App, _, v: &str| {
            s.scope.query = v.to_string();
            load(s);
        })
        .on_key_with(move |_: &mut App, act, ev: &KeyEvent| {
            let m = ev.mods;
            let plain = !(m.cmd || m.ctrl || m.alt || m.shift);
            match below {
                Some(section) if plain && ev.key == "ArrowDown" => {
                    act.focus(nav_key(section));
                    true
                }
                _ => false,
            }
        });
    InputShell::new()
        .key("settings-search")
        .size(size)
        .focused(cx.is_focused(INPUT))
        .child(input)
        .build(cx)
        .w_full()
}

/// The nav: the search, then the sections; while a search is typed, the sections that hold
/// rows it finds, each with how many.
fn nav(app: &App, cx: &Cx, counts: &[(Section, usize)]) -> El<App> {
    let tk = Tokens::of(cx.theme());
    let s = &app.scope;
    let current = if s.searching() {
        shown_in_counts(counts, s.section)
    } else {
        Some(s.section)
    };
    let rows: Vec<ui::RailRow<App>> = if s.searching() {
        counts
            .iter()
            .map(|(section, n)| {
                let n = n.to_string();
                nav_row(
                    cx,
                    section.icon(),
                    *section,
                    Some(&n),
                    current == Some(*section),
                )
            })
            .collect()
    } else {
        Section::ALL
            .into_iter()
            .map(|section| {
                // A section the settings file changes says so.
                let edited = section.edited(&app.settings);
                nav_row(
                    cx,
                    section.icon(),
                    section,
                    edited.then_some(cx.text("settings.edited")),
                    current == Some(section),
                )
            })
            .collect()
    };
    let first = if s.searching() {
        counts.first().map(|(section, _)| *section)
    } else {
        Section::ALL.first().copied()
    };
    col()
        .key("settings-nav")
        .role(Role::Navigation)
        .label(cx.text("settings.settings_sections"))
        .w_full()
        .h_full()
        // Up and Down move through the search and the sections, so the list here is not a
        // `rail_list`, which keeps the arrows to its own rows.
        .arrow_nav(Nav::Vertical)
        .child(
            el().w_full()
                .pad_xy(space::SM, tk.block)
                .child(search(app, cx, first)),
        )
        .child(
            el().key("settings-nav-list")
                .w_full()
                .grow(1.0)
                .h(0.0)
                .min_h(0.0)
                .fade_scroll_y(cx, "settings-nav-list-scroll", ui::Surface::Rail)
                .child(
                    col()
                        .w_full()
                        .gap(space::XXS)
                        .pad_xy(space::SM, space::XS)
                        .role(Role::List)
                        .label(cx.text("settings.settings_sections"))
                        .children(rows.into_iter().map(|r| r.build(cx))),
                ),
        )
}

/// [`shown_in`] over the counts the nav was given.
fn shown_in_counts(counts: &[(Section, usize)], chosen: Section) -> Option<Section> {
    counts
        .iter()
        .find(|(s, _)| *s == chosen)
        .or_else(|| counts.first())
        .map(|(s, _)| *s)
}

/// The folded nav: the sections in a select above the section.
fn section_select(app: &App, cx: &Cx) -> El<App> {
    let at = Section::ALL.iter().position(|s| *s == app.scope.section);
    let names = Section::ALL.map(|s| cx.text(s.label()));
    let width = ui::tool::select_w(cx.theme(), &names, f32::MAX);
    let menu = ui::select("settings-nav-select", cx.text("settings.settings_section"))
        .options(names)
        .selected(at)
        .open(app.scope.nav_open)
        .on_open(|s: &mut App, open| s.scope.nav_open = open)
        .on_choose(|s, i| {
            if let Some(&section) = Section::ALL.get(i) {
                s.scope.query.clear();
                select_section(s, section);
            }
        })
        .build(cx);
    col()
        .key("settings-nav")
        .role(Role::Navigation)
        .label(cx.text("settings.settings_sections"))
        .w(width)
        .min_w(0.0)
        .child(menu.w_full())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::sync::Arc;

    use domain::{BlobStore, WorkspaceStore};
    use policy::NoiseProfile;
    use pty::PtyConfig;
    use settings::terminal::TerminalPrefs;
    use weft::{CornerStyle, Density, Runtime, Scheme};

    use super::prefs::save_noise_profile;
    use super::{Section, load, local_only, open_section, terminal_launch};
    use crate::App;
    use crate::backend::approval_gate;
    use crate::backend::workspace_catalog::create_workspace_dir;
    use crate::host::{Host, load_noise_profile};
    use crate::panes::Pane;
    use crate::shell::appearance::{Appearance, TabsPlace, ThemePref};
    use ui::theme::Accent;

    // ---- A headless window ----------------------------------------------------------------

    /// The app over a new workspace in a headless window of `size`, History open.
    fn window(size: (f32, f32)) -> (tempfile::TempDir, Runtime<App>) {
        let temp = tempfile::tempdir().unwrap();
        let dir = create_workspace_dir(&temp.path().join("w"), "W").unwrap();
        let mut rt = Runtime::new(App::new(&dir, true), crate::view, size, 1.0, false);
        crate::setup(&mut rt, true);
        (temp, rt)
    }

    fn appearance(rt: &mut Runtime<App>, edit: impl FnOnce(&mut Appearance)) {
        rt.update(|app, act| {
            let mut next = app.shell.appearance;
            edit(&mut next);
            app.set_appearance(act, next);
        });
        rt.run_proxied();
        for _ in 0..20 {
            rt.advance(0.1);
        }
    }

    /// The Surfaces look: panes as islands with gaps, rounded corners and a focus edge.
    fn surfaces(rt: &mut Runtime<App>) {
        appearance(rt, |a| a.look.parts = ui::Parts::Surfaces);
    }

    fn open_on(rt: &mut Runtime<App>, section: Section) {
        rt.update(|app, act| open_section(app, act, section));
        for _ in 0..8 {
            if rt.run_proxied() == 0 {
                break;
            }
        }
        // The panel's entrance runs to its end.
        for _ in 0..20 {
            rt.advance(0.1);
        }
    }

    /// The drawn command of `kind` (`Rect`, `Border`) that fills `key`'s box, as data.
    fn drawn(rt: &mut Runtime<App>, key: &str, kind: &str) -> String {
        let r = rt
            .rect_of(key)
            .unwrap_or_else(|| panic!("{key} is on screen"));
        let head = format!("{kind} {{ rect: {r:?}");
        rt.frame()
            .cmds
            .iter()
            .map(|c| format!("{c:?}"))
            .find(|c| c.starts_with(&head))
            .unwrap_or_else(|| panic!("{key} draws a {kind} over its box {r:?}"))
    }

    /// The corner radius `key`'s box is filled with.
    fn radius(rt: &mut Runtime<App>, key: &str) -> f32 {
        let cmd = drawn(rt, key, "Rect");
        let at = cmd.find("tl: ").expect("radii") + 4;
        let tail = &cmd[at..];
        tail[..tail.find(',').expect("tl ends")]
            .parse()
            .expect("a number")
    }

    const ISLAND: &str = "shell-island-history";

    #[test]
    fn a_proxy_password_is_saved_to_the_file_and_shown_nowhere() {
        const PASSWORD: &str = "s3cret-pass";
        let (_dir, mut rt) = window((1512.0, 949.0));
        open_on(&mut rt, Section::Proxy);
        let settle = |rt: &mut Runtime<App>| {
            rt.run_proxied();
            for _ in 0..10 {
                rt.advance(0.1);
            }
        };
        assert!(rt.press_key("settings-upstream-add"));
        settle(&mut rt);
        for (field, words) in [
            ("destination", "*.corp.example"),
            ("host", "proxy.corp.example"),
            ("port", "3128"),
            ("username", "alice"),
            ("password", PASSWORD),
        ] {
            assert!(
                rt.focus(&format!("settings-upstream-{field}:input")),
                "{field}"
            );
            assert!(rt.type_text(words), "{field}");
            settle(&mut rt);
        }
        let shown = |rt: &mut Runtime<App>| format!("{}{:?}", rt.tree(), rt.state().scope);
        assert!(!shown(&mut rt).contains(PASSWORD), "while it is typed");
        assert!(rt.press_key("settings-upstream-rule-dialog-primary"));
        settle(&mut rt);
        assert!(
            rt.rect_of("settings-upstream-rule-dialog-primary")
                .is_none()
        );
        assert!(rt.rect_of("settings-row-upstream-rule-0").is_some());

        let store = rt.state().host.as_ref().unwrap().store.clone();
        let saved = store.get_kv(proxy::LISTENER_SETTINGS_KEY).unwrap().unwrap();
        assert!(
            saved.contains("alice") && !saved.contains(PASSWORD),
            "{saved}"
        );
        let kept = proxy::secret_folder(&store.folder().unwrap())
            .unwrap()
            .join(".penta-vault-proxy-auth.json");
        assert!(std::fs::read_to_string(kept).unwrap().contains(PASSWORD));
        let upstream = proxy::Upstream::load(&store).unwrap();
        assert!(matches!(
            upstream.proxy_for("a.corp.example", 443),
            Ok(Some(_))
        ));

        assert!(rt.press_key("settings-upstream-rule-0-edit"));
        settle(&mut rt);
        assert!(rt.rect_of("settings-upstream-password").is_some());
        assert!(!shown(&mut rt).contains(PASSWORD), "once saved");

        // The saved password was typed for that proxy: another port asks for it again.
        assert!(rt.focus("settings-upstream-port:input"));
        assert!(rt.type_text("9"));
        settle(&mut rt);
        assert!(rt.press_key("settings-upstream-rule-dialog-primary"));
        settle(&mut rt);
        assert!(rt.rect_of("settings-upstream-error").is_some());
        assert_eq!(
            store.get_kv(proxy::LISTENER_SETTINGS_KEY).unwrap().unwrap(),
            saved
        );
    }

    #[test]
    fn a_host_override_and_the_limits_are_saved_or_say_what_is_wrong_beside_the_field() {
        let (_dir, mut rt) = window((1512.0, 949.0));
        open_on(&mut rt, Section::Proxy);
        let settle = |rt: &mut Runtime<App>| {
            rt.run_proxied();
            for _ in 0..10 {
                rt.advance(0.1);
            }
        };
        let enter = |rt: &mut Runtime<App>, field: &str, words: &str| {
            assert!(rt.focus(&format!("{field}:input")), "{field}");
            assert!(rt.type_text(words), "{field}");
            settle(rt);
        };
        let store = rt.state().host.as_ref().unwrap().store.clone();
        let saved = || proxy::ListenerSettings::load(&store).unwrap();

        enter(&mut rt, "settings-reach-host", "*.shop.example");
        enter(&mut rt, "settings-reach-address", "shop");
        assert!(rt.press_key("settings-reach-add"));
        settle(&mut rt);
        assert!(rt.rect_of("settings-reach-error").is_some());
        assert!(saved().host_overrides.is_empty());

        // Typing again takes the error away; the field keeps what was typed.
        rt.update(|app, _| app.scope.reach.address.clear());
        enter(&mut rt, "settings-reach-address", "10.20.0.5");
        assert!(rt.rect_of("settings-reach-error").is_none());
        assert!(rt.press_key("settings-reach-add"));
        settle(&mut rt);
        let host = saved().host_overrides.remove(0);
        assert_eq!(
            (host.enabled, host.host.as_str(), host.address.as_str()),
            (true, "*.shop.example", "10.20.0.5")
        );
        assert!(rt.press_key("settings-reach-host-0-on"));
        settle(&mut rt);
        assert!(!saved().host_overrides[0].enabled);
        assert!(rt.press_key("settings-reach-host-0-remove"));
        settle(&mut rt);
        assert!(saved().host_overrides.is_empty());

        enter(&mut rt, "settings-reach-connect", "999");
        assert!(rt.rect_of("settings-reach-connect-error").is_some());
        assert!(rt.press_key("settings-proxy-save"));
        settle(&mut rt);
        assert_eq!(saved().timeouts, proxy::TargetTimeouts::default());
        rt.update(|app, _| app.scope.reach.limits = Default::default());
        enter(&mut rt, "settings-reach-idle", "90");
        assert!(rt.press_key("settings-proxy-save"));
        settle(&mut rt);
        assert_eq!(saved().timeouts.idle, Some(90));
        assert_eq!(saved().timeouts.connect, None);
    }

    // ---- The pane ---------------------------------------------------------------------------

    #[test]
    fn settings_open_as_a_centred_panel_and_add_no_tab() {
        for size in [(900.0, 600.0), (1512.0, 949.0)] {
            let (_dir, mut rt) = window(size);
            assert!(rt.rect_of("settings-frame").is_none());
            let tabs = rt.state().shell.tabs.len();
            let island = rt.rect_of(ISLAND).unwrap();
            open_on(&mut rt, Section::Appearance);
            assert_eq!(rt.state().shell.tabs.len(), tabs, "no tab is added");
            assert_eq!(rt.rect_of(ISLAND).unwrap(), island, "the layout stays");
            let panel = rt.rect_of("settings-panel").expect("the panel");
            assert!(panel.w <= super::PANEL_W + 0.5 && panel.h <= super::PANEL_H + 0.5);
            assert!(
                panel.x >= super::PANEL_MARGIN - 0.5
                    && panel.y >= super::PANEL_MARGIN - 0.5
                    && panel.x + panel.w <= size.0 - super::PANEL_MARGIN + 0.5
                    && panel.y + panel.h <= size.1 - super::PANEL_MARGIN + 0.5,
                "the panel keeps its margin: {panel:?}"
            );
            let centre = (panel.x + panel.w / 2.0, panel.y + panel.h / 2.0);
            assert!(
                (centre.0 - size.0 / 2.0).abs() < 1.0 && (centre.1 - size.1 / 2.0).abs() < 1.0,
                "the panel is centred: {panel:?}"
            );
            let frame = rt.rect_of("settings-frame").expect("the panel's body");
            assert!(
                frame.x >= panel.x
                    && frame.y >= panel.y
                    && frame.x + frame.w <= panel.x + panel.w + 0.5
                    && frame.y + frame.h <= panel.y + panel.h + 0.5,
                "the body sits inside the panel: {frame:?} in {panel:?}"
            );
            assert!(
                frame.h > panel.h * 0.8,
                "and fills it: {frame:?} in {panel:?}"
            );
            let nav = rt.rect_of("settings-nav").unwrap();
            assert!((nav.w - 280.0).abs() <= 1.0, "the shared rail: {nav:?}");
            assert!(rt.rect_of("settings-nav-advanced").is_some());
            let group = rt.rect_of("settings-appearance").expect("the section");
            assert!(
                group.w <= super::PAGE_MAX_W + 0.5,
                "rows stay readable in a wide panel: {group:?}"
            );
            let focus = rt.focused().map(|k| k.as_str().to_string());
            assert!(
                focus
                    .as_deref()
                    .is_some_and(|k| k.starts_with("settings-search")),
                "the search takes the focus: {focus:?}"
            );

            // Opening Settings again changes the section and nothing else.
            open_on(&mut rt, Section::Terminal);
            assert_eq!(rt.state().shell.tabs.len(), tabs);
            assert_eq!(rt.state().scope.section, Section::Terminal);
            assert!(rt.rect_of("settings-terminal-shell").is_some());

            // Escape closes it.
            rt.key_down(&weft::KeyEvent::new("Escape"));
            for _ in 0..20 {
                rt.advance(0.1);
            }
            assert!(rt.rect_of("settings-panel").is_none());
            assert_eq!(rt.state().shell.tabs.len(), tabs);
        }
    }

    #[test]
    fn down_from_the_search_goes_to_the_first_section_listed() {
        let (_dir, mut rt) = window((1512.0, 949.0));
        open_on(&mut rt, Section::Terminal);
        let press = |rt: &mut Runtime<App>, key: &str| {
            rt.key_down(&weft::KeyEvent::new(key));
            rt.advance(0.1);
            rt.focused().map(|k| k.as_str().to_string())
        };
        assert_eq!(
            press(&mut rt, "ArrowDown").as_deref(),
            Some("settings-nav-general")
        );
        let back = press(&mut rt, "ArrowUp");
        assert!(
            back.as_deref()
                .is_some_and(|k| k.starts_with("settings-search")),
            "Up goes back to the field: {back:?}"
        );
        // While a search is typed, the first section that holds a row it finds.
        search(&mut rt, "gpu");
        assert_eq!(
            press(&mut rt, "ArrowDown").as_deref(),
            Some("settings-nav-appearance")
        );
        // With nothing found there is nowhere to go.
        press(&mut rt, "ArrowUp");
        search(&mut rt, "zzqq");
        let stays = press(&mut rt, "ArrowDown");
        assert!(
            stays
                .as_deref()
                .is_some_and(|k| k.starts_with("settings-search")),
            "{stays:?}"
        );
    }

    #[test]
    fn appearance_holds_the_layout_and_rendering_rows() {
        let (_dir, mut rt) = window((1512.0, 949.0));
        open_on(&mut rt, Section::Appearance);
        assert!(rt.rect_of("settings-nav-layout").is_none());
        assert!(rt.rect_of("settings-nav-rendering").is_none());
        for row in ["settings-row-corners", "settings-row-layout-hide-side-tabs"] {
            assert!(rt.rect_of(row).is_some(), "{row}");
        }
        search(&mut rt, "gpu");
        assert_eq!(rt.state().scope.section, Section::Appearance);
        assert!(rt.rect_of("settings-nav-appearance").is_some());
    }

    #[test]
    fn the_frame_stats_switch_shows_the_overlay_once_saved() {
        let (_dir, mut rt) = window((1512.0, 949.0));
        open_on(&mut rt, Section::Appearance);
        rt.update(|app, _| app.scope.rendering.prefs.show_frame_stats_hud = true);
        rt.run_proxied();
        rt.advance(0.1);
        assert!(rt.rect_of("shell-frame-hud").is_none(), "a draft only");
        assert!(rt.press_key("settings-save"));
        rt.run_proxied();
        for _ in 0..5 {
            rt.advance(0.1);
        }
        assert!(rt.rect_of("shell-frame-hud").is_some());
    }

    #[test]
    fn one_save_keeps_the_layout_and_rendering_drafts() {
        let (_dir, mut rt) = window((1512.0, 949.0));
        open_on(&mut rt, Section::Appearance);
        rt.update(|app, _| {
            app.scope.layout.prefs.hide_side_tabs = true;
            app.scope.rendering.prefs.scroll_speed_pct = 150;
        });
        rt.run_proxied();
        for _ in 0..5 {
            rt.advance(0.1);
        }
        assert!(rt.press_key("settings-save"));
        rt.run_proxied();
        rt.update(|app, _| {
            assert_eq!(app.shell.rendering_prefs.scroll_speed_pct, 150);
            assert!(app.shell.layout_prefs.hide_side_tabs);
            assert!(!super::layout::dirty(app) && !super::rendering::dirty(app));
        });
    }

    #[test]
    fn a_nav_row_or_a_deep_link_opens_its_section() {
        let (_dir, mut rt) = window((1280.0, 800.0));
        open_on(&mut rt, Section::Keyboard);
        assert_eq!(rt.state().scope.section, Section::Keyboard);
        let r = rt.rect_of("settings-nav-terminal").unwrap();
        rt.press_at(r.x + r.w / 2.0, r.y + r.h / 2.0);
        assert_eq!(rt.state().scope.section, Section::Terminal);
        assert!(rt.rect_of("settings-terminal-shell").is_some());
    }

    /// Types `query` into the search and lets the popup settle.
    fn search(rt: &mut Runtime<App>, query: &str) {
        rt.update(|app, _| {
            app.scope.query = query.to_string();
            load(app);
        });
        for _ in 0..8 {
            if rt.run_proxied() == 0 {
                break;
            }
        }
        for _ in 0..5 {
            rt.advance(0.1);
        }
    }

    #[test]
    fn the_search_filters_the_rows_of_every_section() {
        let (_dir, mut rt) = window((1280.0, 800.0));
        open_on(&mut rt, Section::General);
        search(&mut rt, "CORN");
        assert!(
            rt.rect_of("settings-row-corners").is_some(),
            "the row it names"
        );
        assert!(
            rt.rect_of("settings-row-theme").is_none(),
            "other rows are filtered out"
        );
        assert!(rt.rect_of("settings-nav-appearance").is_some());
        assert!(
            rt.rect_of("settings-nav-general").is_none(),
            "no match there"
        );
        assert_eq!(
            rt.state().scope.section,
            Section::General,
            "the chosen section is kept; the screen shows the first that matches"
        );
        assert!(rt.rect_of("settings-appearance-0").is_some());

        // Words in a row's help find it too, and rows of several sections are counted.
        search(&mut rt, "proxy");
        assert!(rt.rect_of("settings-nav-proxy").is_some());
        assert!(
            rt.rect_of("settings-nav-appearance").is_some(),
            "the Proxy state row"
        );
        assert!(rt.rect_of("settings-nav-general").is_none());
        let r = rt.rect_of("settings-nav-appearance").unwrap();
        rt.press_at(r.x + r.w / 2.0, r.y + r.h / 2.0);
        for _ in 0..3 {
            rt.advance(0.1);
        }
        assert!(rt.rect_of("settings-row-footer-proxy").is_some());
        assert!(rt.rect_of("settings-row-theme").is_none());

        // Shortcuts are found by their keys.
        search(&mut rt, "⌘,");
        assert!(rt.rect_of("settings-nav-keyboard").is_some());
        assert!(
            rt.rect_of("settings-shortcut-0").is_some()
                || rt.rect_of("settings-keyboard-0").is_some()
                || rt.rect_of("settings-keyboard-0-group").is_some()
        );

        search(&mut rt, "plaid");
        assert!(rt.rect_of("settings-search-empty").is_some());
        search(&mut rt, "  ");
        assert!(
            rt.rect_of("settings-nav-general").is_some(),
            "a blank search shows every section"
        );
    }

    // ---- Appearance takes effect -------------------------------------------------------------

    #[test]
    fn corners_change_islands_controls_and_tags() {
        let (_dir, mut rt) = window((1280.0, 800.0));
        surfaces(&mut rt);
        let mut seen = Vec::new();
        for corners in [CornerStyle::Sharp, CornerStyle::Soft, CornerStyle::Round] {
            appearance(&mut rt, |a| a.look.corners = corners);
            open_on(&mut rt, Section::Proxy);
            seen.push((
                radius(&mut rt, "settings-panel"),
                radius(&mut rt, "settings-proxy-save"),
                radius(&mut rt, "settings-proxy-state"),
            ));
        }
        for i in 0..seen.len() {
            for j in i + 1..seen.len() {
                let (a, b) = (seen[i], seen[j]);
                assert!(
                    a.0 != b.0 && a.1 != b.1 && a.2 != b.2,
                    "two corner styles draw the same island, control or tag: {a:?} {b:?}"
                );
            }
        }
    }

    #[test]
    fn density_changes_the_height_of_controls() {
        let (_dir, mut rt) = window((1280.0, 800.0));
        let mut heights = Vec::new();
        for density in [Density::Compact, Density::Default, Density::Comfortable] {
            appearance(&mut rt, |a| a.look.density = density);
            open_on(&mut rt, Section::Proxy);
            heights.push(rt.rect_of("settings-proxy-save").unwrap().h);
        }
        assert!(
            heights[0] < heights[1] && heights[1] < heights[2],
            "{heights:?}"
        );
    }

    #[test]
    fn the_ui_font_size_changes_the_words() {
        let (_dir, mut rt) = window((1280.0, 800.0));
        open_on(&mut rt, Section::Appearance);
        let base = rt.rect_of("settings-title").unwrap().h;
        appearance(&mut rt, |a| a.look.font_size = 17.0);
        assert!(rt.rect_of("settings-title").unwrap().h > base);
    }

    #[test]
    fn the_theme_switches_light_and_dark() {
        let (_dir, mut rt) = window((1280.0, 800.0));
        appearance(&mut rt, |a| a.theme = ThemePref::Dark);
        assert_eq!(rt.scheme(), Scheme::Dark);
        let dark = drawn(&mut rt, ISLAND, "Rect");
        appearance(&mut rt, |a| a.theme = ThemePref::Light);
        assert_eq!(rt.scheme(), Scheme::Light);
        assert_ne!(drawn(&mut rt, ISLAND, "Rect"), dark, "the island's fill");
    }

    #[test]
    fn the_accent_colours_the_focused_island() {
        let (_dir, mut rt) = window((1280.0, 800.0));
        surfaces(&mut rt);
        // Only the focused island of a tab with several panes has an edge: split one in.
        rt.update(|app, act| {
            app.split(act, crate::shell::Axis::Right, crate::panes::Pane::Repeater)
        });
        let mut focus = String::new();
        rt.update(|app, _| {
            focus = app
                .shell
                .active_tab()
                .map(|t| format!("shell-island-{}", t.focus.id()))
                .unwrap_or_default();
        });
        appearance(&mut rt, |a| a.look.accent = Accent::Rose);
        let rose = drawn(&mut rt, &focus, "Border");
        appearance(&mut rt, |a| a.look.accent = Accent::Emerald);
        assert_ne!(drawn(&mut rt, &focus, "Border"), rose);
    }

    #[test]
    fn choosing_surfaces_applies_at_once_and_the_row_is_in_appearance() {
        let (_dir, mut rt) = window((1280.0, 800.0));
        open_on(&mut rt, Section::Appearance);
        assert!(rt.press_key("settings-parts:1"));
        for _ in 0..20 {
            rt.advance(0.1);
        }
        let mut chosen = None;
        rt.update(|app, _| chosen = Some(app.shell.appearance.look.parts));
        assert_eq!(chosen, Some(ui::Parts::Surfaces));
        assert!(
            rt.rect_of(ISLAND).unwrap().x > 1.0,
            "Surfaces: panes are tiles"
        );
        assert!(rt.press_key("settings-parts:0"));
        for _ in 0..20 {
            rt.advance(0.1);
        }
        assert!(
            rt.rect_of(ISLAND).unwrap().x < 1.0,
            "Lines: panes meet the edge"
        );
    }

    #[test]
    fn the_lines_look_takes_the_gaps_and_corners_away() {
        let (_dir, mut rt) = window((1280.0, 800.0));
        appearance(&mut rt, |a| {
            a.look.parts = ui::Parts::Surfaces;
            a.look.corners = CornerStyle::Round;
        });
        let islands = rt.rect_of(ISLAND).unwrap();
        assert!(radius(&mut rt, ISLAND) > 0.0);
        appearance(&mut rt, |a| a.look.parts = ui::Parts::Lines);
        let flush = rt.rect_of(ISLAND).unwrap();
        assert!(flush.x < islands.x && flush.w > islands.w);
        assert_eq!(radius(&mut rt, ISLAND), 0.0);
    }

    #[test]
    fn side_tabs_move_the_panes_right() {
        let (_dir, mut rt) = window((1280.0, 800.0));
        appearance(&mut rt, |a| a.tabs = TabsPlace::Top);
        let top = rt.rect_of(ISLAND).unwrap();
        appearance(&mut rt, |a| a.tabs = TabsPlace::Side);
        let side = rt.rect_of(ISLAND).unwrap();
        assert!(side.x > top.x && side.w < top.w);
    }

    #[test]
    fn the_status_bar_takes_room_from_the_panes() {
        let (_dir, mut rt) = window((1280.0, 800.0));
        appearance(&mut rt, |a| a.status_bar = false);
        let without = rt.rect_of(ISLAND).unwrap();
        appearance(&mut rt, |a| a.status_bar = true);
        let with = rt.rect_of(ISLAND).unwrap();
        assert!(with.h < without.h, "{with:?} {without:?}");
    }

    // ---- New settings change what they say ---------------------------------------------------

    /// Splits `pane` in beside History, so the tab has two islands.
    fn split_in(rt: &mut Runtime<App>, pane: crate::panes::Pane) {
        rt.update(|app, act| app.split(act, crate::shell::Axis::Right, pane));
        rt.run_proxied();
        for _ in 0..5 {
            rt.advance(0.1);
        }
    }

    /// Whether a layer at `key`'s box is drawn at `opacity`.
    fn layer_at(rt: &mut Runtime<App>, key: &str, opacity: f32) -> bool {
        let r = rt.rect_of(key).unwrap();
        let bounds = format!("bounds: {r:?}");
        let want = format!("opacity: {opacity:?}");
        rt.frame()
            .cmds
            .iter()
            .map(|c| format!("{c:?}"))
            .any(|c| c.starts_with("PushLayer") && c.contains(&bounds) && c.contains(&want))
    }

    #[test]
    fn the_motion_setting_sets_reduced_motion() {
        use crate::shell::appearance::MotionPref;
        let (_dir, mut rt) = window((1280.0, 800.0));
        appearance(&mut rt, |a| a.motion = MotionPref::Reduced);
        assert!(rt.reduced_motion());
        appearance(&mut rt, |a| a.motion = MotionPref::Full);
        assert!(!rt.reduced_motion());
    }

    #[test]
    fn the_gaps_set_the_room_between_panes_and_round_the_window() {
        let (_dir, mut rt) = window((1280.0, 800.0));
        surfaces(&mut rt);
        split_in(&mut rt, crate::panes::Pane::Repeater);
        for (pane_gap, edge_gap) in [(4u8, 0u8), (16, 12)] {
            appearance(&mut rt, |a| {
                a.pane_gap = pane_gap;
                a.edge_gap = edge_gap;
            });
            let a = rt.rect_of(ISLAND).unwrap();
            let b = rt.rect_of("shell-island-repeater").unwrap();
            assert_eq!(a.x, f32::from(edge_gap), "the window's edge");
            assert_eq!(b.x - (a.x + a.w), f32::from(pane_gap), "between the panes");
        }
    }

    #[test]
    fn the_pane_gap_row_moves_the_panes() {
        let (_dir, mut rt) = window((1280.0, 800.0));
        surfaces(&mut rt);
        split_in(&mut rt, crate::panes::Pane::Repeater);
        let gap = |rt: &mut Runtime<App>| {
            let a = rt.rect_of(ISLAND).unwrap();
            rt.rect_of("shell-island-repeater").unwrap().x - (a.x + a.w)
        };
        let before = gap(&mut rt);
        open_on(&mut rt, Section::Appearance);
        assert!(rt.press_key("settings-pane-gap-up"));
        rt.run_proxied();
        for _ in 0..5 {
            rt.advance(0.1);
        }
        assert_eq!(gap(&mut rt), before + 2.0);
        open_on(&mut rt, Section::Appearance);
        assert!(rt.press_key("settings-pane-gap-default"));
        rt.run_proxied();
        for _ in 0..5 {
            rt.advance(0.1);
        }
        assert_eq!(gap(&mut rt), before);
    }

    #[test]
    fn pane_headers_can_be_hidden() {
        use crate::shell::appearance::PaneHeaders;
        let (_dir, mut rt) = window((1280.0, 800.0));
        let id = crate::panes::Pane::Comparer.id();
        let (bar, close) = (
            format!("shell-island-{id}-bar"),
            format!("shell-island-{id}-close"),
        );
        let (bar, close) = (bar.as_str(), close.as_str());
        split_in(&mut rt, crate::panes::Pane::Comparer);
        appearance(&mut rt, |a| a.pane_headers = PaneHeaders::Always);
        assert!(rt.rect_of(bar).is_some());
        assert!(rt.rect_of(close).is_some());
        appearance(&mut rt, |a| a.pane_headers = PaneHeaders::WhenSplit);
        assert!(rt.rect_of(bar).is_some(), "two panes: the headers stay");
        appearance(&mut rt, |a| a.pane_headers = PaneHeaders::Never);
        // The name and the close go; a pane with tools keeps a slim bar so they stay in reach.
        assert!(rt.rect_of(close).is_none());
        assert!(rt.rect_of(bar).is_some(), "Comparer's tools are in its bar");
    }

    #[test]
    fn unfocused_panes_dim_only_when_asked() {
        let (_dir, mut rt) = window((1280.0, 800.0));
        split_in(&mut rt, crate::panes::Pane::Repeater);
        let mut focus = String::new();
        rt.update(|app, _| {
            focus = app
                .shell
                .active_tab()
                .map(|t| format!("shell-island-{}", t.focus.id()))
                .unwrap_or_default();
        });
        let (focused, other) = if focus == "shell-island-repeater" {
            ("shell-island-repeater", ISLAND)
        } else {
            (ISLAND, "shell-island-repeater")
        };
        appearance(&mut rt, |a| a.dim_unfocused = false);
        assert!(!layer_at(&mut rt, other, 0.6));
        appearance(&mut rt, |a| a.dim_unfocused = true);
        assert!(layer_at(&mut rt, other, 0.6));
        assert!(!layer_at(&mut rt, focused, 0.6));
    }

    #[test]
    fn reopen_tabs_off_opens_a_workspace_on_one_history_tab() {
        let (_dir, mut rt) = window((1280.0, 800.0));
        rt.update(|app, act| app.open_in_new_tab(act, crate::panes::Pane::Repeater));
        rt.update(|app, _| app.save_tabs());
        for _ in 0..8 {
            if rt.run_proxied() == 0 {
                break;
            }
        }
        let tabs = |rt: &mut Runtime<App>| {
            let mut n = 0;
            rt.update(|app, act| {
                app.enter_workspace_tabs(act);
                n = app.shell.tabs.len();
            });
            n
        };
        appearance(&mut rt, |a| a.restore_tabs = true);
        assert_eq!(tabs(&mut rt), 2, "the saved tabs come back");
        appearance(&mut rt, |a| a.restore_tabs = false);
        assert_eq!(tabs(&mut rt), 1, "one History tab");
    }

    /// Every name and text on the screen, as the element tree prints it.
    fn drawn_text(rt: &mut Runtime<App>) -> String {
        rt.tree().to_string()
    }

    #[test]
    fn the_scope_pane_and_the_settings_page_show_the_same_words() {
        use crate::panes::scope as s;
        let shared = [
            (s::ALLOW_LABEL, s::ALLOW_HELP),
            (s::DENY_LABEL, s::DENY_HELP),
            (s::LOOPBACK_LABEL, s::LOOPBACK_HELP),
            (s::RECORD_LABEL, s::RECORD_HELP),
            (s::RULES_LABEL, s::RULES_HELP),
        ];
        let words = crate::i18n::catalogs().unwrap().strings_for(&["en"]);
        let shared = shared.map(|(label, help)| (words.get(label), words.get(help)));
        let (_dir, mut rt) = window((1512.0, 949.0));
        open_on(&mut rt, Section::Scope);
        let settings = drawn_text(&mut rt);
        rt.update(|app, act| app.open_in_new_tab(act, Pane::Scope));
        rt.run_proxied();
        for _ in 0..10 {
            rt.advance(0.1);
        }
        let pane = drawn_text(&mut rt);
        for (label, help) in shared {
            for (page, shown) in [("Settings", &settings), ("Scope pane", &pane)] {
                assert!(shown.contains(label), "{page} lacks {label:?}");
                assert!(
                    shown.contains(&help[..24]),
                    "{page} lacks the help of {label:?}"
                );
            }
        }
    }

    #[test]
    fn each_status_bar_widget_can_be_left_out() {
        let (_dir, mut rt) = window((1280.0, 800.0));
        appearance(&mut rt, |a| a.status_bar = true);
        for (key, off) in [
            (
                "shell-footer-path",
                (|a: &mut Appearance| a.footer.path = false) as fn(&mut Appearance),
            ),
            ("shell-footer-proxy", |a| a.footer.proxy = false),
        ] {
            assert!(rt.rect_of(key).is_some(), "{key} starts on the bar");
            appearance(&mut rt, off);
            assert!(rt.rect_of(key).is_none(), "{key} is left out");
        }
    }

    #[test]
    fn the_chat_width_sets_how_wide_the_agent_column_grows() {
        use crate::shell::appearance::ChatWidth;
        let (_dir, mut rt) = window((1512.0, 949.0));
        rt.update(|app, act| app.open_in_new_tab(act, crate::panes::Pane::Agent));
        rt.run_proxied();
        let mut seen = Vec::new();
        for w in [
            ChatWidth::Narrow,
            ChatWidth::Default,
            ChatWidth::Wide,
            ChatWidth::Full,
        ] {
            appearance(&mut rt, |a| a.chat_width = w);
            let r = rt.rect_of("agent-empty-prompts").unwrap();
            seen.push(r.w);
        }
        assert!(seen.windows(2).all(|p| p[0] < p[1]), "{seen:?}");
        assert!(
            seen[0] <= 600.0 && seen[2] <= 960.0,
            "the column passed its width: {seen:?}"
        );
    }

    #[test]
    fn the_terminal_text_row_sets_the_text_size() {
        let (_dir, mut rt) = window((1280.0, 800.0));
        open_on(&mut rt, Section::Terminal);
        assert!(rt.press_key("settings-terminal-text-up"));
        rt.run_proxied();
        let mut size = 0;
        rt.update(|app, _| size = app.shell.appearance.terminal_text);
        assert_eq!(size, 1);
        assert!(rt.press_key("settings-terminal-text-default"));
        rt.run_proxied();
        rt.update(|app, _| size = app.shell.appearance.terminal_text);
        assert_eq!(size, 0);
    }

    /// A workspace moved since its allow rule was saved, so the rule is off, opened on the
    /// Agents page; its buttons switch the rule on and the deletion question off and on.
    #[test]
    fn permissions_from_elsewhere_are_allowed_from_their_row() {
        use crate::backend::trust::asks_before_deleting;
        let temp = tempfile::tempdir().unwrap();
        let author = temp.path().join("author");
        let root = author.join(".penta/workspace");
        domain::init_workspace(&root, "lab", &["api.test".to_string()]).unwrap();
        let store =
            WorkspaceStore::open(domain::WorkspaceLayout::from_root(&root).db_file).unwrap();
        store
            .upsert_approval_rule(&domain::ApprovalRuleRecord {
                id: "r".to_string(),
                name: "Let health checks through".to_string(),
                enabled: true,
                match_kind: "string".to_string(),
                pattern: "POST https://api.test/health".to_string(),
                action: "allow".to_string(),
                created_at_ms: 1,
            })
            .unwrap();
        drop(store);
        let moved = temp.path().join("received");
        std::fs::rename(author, &moved).unwrap();

        let mut rt = Runtime::new(
            App::new(&moved, true),
            crate::view,
            (1280.0, 900.0),
            1.0,
            false,
        );
        crate::setup(&mut rt, true);
        let settle = |rt: &mut Runtime<App>| {
            for _ in 0..8 {
                rt.run_proxied();
                rt.advance(0.1);
            }
        };
        let off = |rt: &mut Runtime<App>| {
            let mut off = (0, false);
            rt.update(|app, _| {
                let store = &app.host.as_ref().unwrap().store;
                off = (
                    store.inactive_grants().unwrap().len(),
                    asks_before_deleting(store),
                );
            });
            off
        };
        open_on(&mut rt, Section::Agents);
        settle(&mut rt);
        assert_eq!(off(&mut rt), (1, true));

        search(&mut rt, "workspace");
        settle(&mut rt);
        picture(&mut rt, "trust-rows");
        assert!(rt.rect_of("settings-row-trust-hosts").is_some());
        assert!(rt.press_key("settings-trust-allow-0"));
        settle(&mut rt);
        assert_eq!(off(&mut rt), (0, true), "allowed");
        assert!(rt.rect_of("settings-trust-allow-0").is_none());

        search(&mut rt, "deletes");
        settle(&mut rt);
        picture(&mut rt, "trust-ask");
        assert!(rt.press_key("settings-agent-ask-delete"));
        settle(&mut rt);
        assert_eq!(off(&mut rt), (0, false), "asking turned off");
        assert!(rt.press_key("settings-agent-ask-delete"));
        settle(&mut rt);
        assert_eq!(off(&mut rt), (0, true), "and on again");
    }

    /// The switch shows what it lets through only while it is on, stores what its controls say,
    /// and the record of sends is listed under it.
    #[test]
    fn keeping_data_local_is_set_from_its_rows() {
        let (_dir, mut rt) = window((1280.0, 900.0));
        let settle = |rt: &mut Runtime<App>| {
            for _ in 0..8 {
                rt.run_proxied();
                rt.advance(0.1);
            }
        };
        let switch = |rt: &mut Runtime<App>| {
            let mut now = domain::LocalOnly::default();
            rt.update(|app, _| now = app.host.as_ref().unwrap().store.local_only());
            now
        };
        open_on(&mut rt, Section::Agents);
        search(&mut rt, "workspace");
        settle(&mut rt);
        assert!(rt.rect_of("settings-row-local-hosts").is_none());
        assert!(rt.press_key("settings-local-only"));
        settle(&mut rt);
        assert!(switch(&mut rt).on);
        search(&mut rt, "host");
        settle(&mut rt);

        rt.update(|app, _| {
            app.scope.workspace_page.local_only.draft_host = "gpu.lan:8000".to_string();
        });
        assert!(rt.press_key("settings-local-host-add"));
        settle(&mut rt);
        assert!(switch(&mut rt).allowed.hosts.is_empty(), "asked first");
        picture(&mut rt, "local-confirm-host");
        assert!(rt.press_key("settings-local-confirm-primary"));
        settle(&mut rt);
        assert!(switch(&mut rt).allowed.hosts.contains("gpu.lan:8000"));
        picture(&mut rt, "local-on");
        let field = rt.rect_of("settings-local-host").unwrap();
        let add = rt.rect_of("settings-local-host-add").unwrap();
        assert!((field.y + field.h / 2.0 - add.y - add.h / 2.0).abs() <= 0.5);
        assert!(rt.press_key("settings-local-host-remove-0"));
        settle(&mut rt);
        assert!(switch(&mut rt).allowed.hosts.is_empty(), "one click back");

        search(&mut rt, "outside");
        settle(&mut rt);
        assert!(rt.press_key("settings-local-outside-agents"));
        settle(&mut rt);
        assert!(!switch(&mut rt).allowed.outside_agents, "asked first");
        assert!(rt.press_key("settings-local-confirm-primary"));
        settle(&mut rt);
        assert!(switch(&mut rt).allowed.outside_agents);
        assert!(rt.press_key("settings-local-outside-agents"));
        settle(&mut rt);
        assert!(!switch(&mut rt).allowed.outside_agents, "one click back");

        search(&mut rt, "workspace");
        settle(&mut rt);
        assert!(rt.press_key("settings-local-only"));
        settle(&mut rt);
        assert!(switch(&mut rt).on, "asked first");
        picture(&mut rt, "local-confirm-off");
        assert!(rt.press_key("settings-local-confirm-primary"));
        settle(&mut rt);
        assert!(!switch(&mut rt).on);
        assert!(rt.press_key("settings-local-only"));
        settle(&mut rt);
        assert!(switch(&mut rt).on);

        // Shown as on, not stored: the default is the person's, and other tests share the folder.
        rt.update(|app, _| app.scope.workspace_page.local_only.new_workspaces = true);
        assert!(rt.press_key("settings-local-new-workspaces"));
        rt.update(|app, _| {
            let asked = app.scope.workspace_page.local_only.confirm.take();
            assert!(matches!(asked, Some(local_only::Loosen::OffForNew)));
        });
        // A list the Tools pane cannot read does not hide how the switch stands.
        rt.update(|app, _| {
            let store = &app.host.as_ref().unwrap().store;
            store.set_kv(proxy::MCP_SERVERS_KEY, "{", 1).unwrap();
            app.scope.workspace_page.local_only = local_only::State::default();
            local_only::load(app);
        });
        search(&mut rt, "host");
        settle(&mut rt);
        assert!(rt.rect_of("settings-row-local-hosts").is_some());
        rt.update(|app, _| {
            let store = &app.host.as_ref().unwrap().store;
            store.set_kv(proxy::MCP_SERVERS_KEY, "[]", 2).unwrap();
        });

        rt.update(|app, _| {
            let store = &app.host.as_ref().unwrap().store;
            ::agent::ModelGate::admit_outside_agent(store, "mcp serve", "").unwrap_err();
            app.scope.workspace_page.loaded = false;
        });
        search(&mut rt, "");
        search(&mut rt, "Purging History keeps");
        settle(&mut rt);
        assert!(rt.rect_of("settings-local-export").is_some());
        picture(&mut rt, "local-sends");
        // More rows than a page or a round number holds: the export has them all.
        rt.update(|app, _| {
            let store = &app.host.as_ref().unwrap().store;
            let one = store.model_sends(1, false).unwrap().remove(0);
            for _ in 0..10_001 {
                store.record_model_send(&one).unwrap();
            }
        });
        assert!(rt.press_key("settings-local-export"));
        let folder = _dir.path().join("w/exports");
        let mut rows = 0;
        for _ in 0..500 {
            rt.run_proxied();
            let written = std::fs::read_dir(&folder)
                .ok()
                .and_then(|mut entries| entries.next())
                .and_then(|entry| std::fs::read(entry.ok()?.path()).ok())
                .and_then(|json| serde_json::from_slice::<Vec<serde_json::Value>>(&json).ok());
            if let Some(written) = written {
                rows = written.len();
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert_eq!(rows, 10_002);
        rt.update(|app, act| {
            let mut next = app.shell.appearance;
            next.theme = crate::shell::appearance::ThemePref::Dark;
            app.set_appearance(act, next);
        });
        settle(&mut rt);
        picture(&mut rt, "local-sends-dark");
    }

    /// Write a picture of the window when `PENTA_TRUST_SHOTS` names a folder.
    fn picture(rt: &mut Runtime<App>, name: &str) {
        let Some(dir) = std::env::var_os("PENTA_TRUST_SHOTS").map(std::path::PathBuf::from) else {
            return;
        };
        std::fs::create_dir_all(&dir).unwrap();
        let mut opts = weft::script::Options::new("trust-shots", &dir);
        opts.pictures = true;
        let shot = format!(
            "settle\nshot {}\n",
            dir.join(format!("{name}.png")).display()
        );
        weft::script::run(rt, &shot, &opts).unwrap();
    }

    #[test]
    fn a_run_limit_row_saves_and_the_next_run_uses_it() {
        use crate::panes::agent::limits::RunLimits;
        let (_dir, mut rt) = window((1280.0, 800.0));
        open_on(&mut rt, Section::Agents);
        assert!(rt.press_key("settings-limit-turns-up"));
        for _ in 0..8 {
            if rt.run_proxied() == 0 {
                break;
            }
        }
        let mut turns = 0;
        rt.update(|app, _| {
            let host = app.host.clone().unwrap();
            let limits = RunLimits::load(&host.store).unwrap_or_default();
            let mut config = agent::AutonomousConfig::new("t");
            limits.apply(&mut config, false);
            turns = config.max_turns;
        });
        assert_eq!(turns, RunLimits::default().turns + 1);
    }

    #[test]
    fn reset_preferences_puts_the_preferences_back_and_keeps_the_rest() {
        use crate::panes::agent::limits::RunLimits;
        let (_dir, mut rt) = window((1280.0, 800.0));
        appearance(&mut rt, |a| {
            a.terminal_text = 3;
            a.pane_gap = 2;
            a.theme = ThemePref::Dark;
        });
        rt.update(|app, _| {
            app.scope.workbench.terminal.scrollback = 500;
            app.scope.agent_page.limits = Some(RunLimits {
                turns: 50,
                ..RunLimits::default()
            });
        });
        rt.update(super::advanced::reset_preferences);
        for _ in 0..8 {
            if rt.run_proxied() == 0 {
                break;
            }
        }
        rt.update(|app, _| {
            assert_eq!(app.shell.appearance, Appearance::default());
            assert_eq!(app.scope.workbench.terminal, TerminalPrefs::default());
            assert_eq!(app.scope.agent_page.limits, Some(RunLimits::default()));
            let host = app.host.clone().unwrap();
            assert_eq!(
                RunLimits::load(&host.store).unwrap_or_default(),
                RunLimits::default()
            );
        });
    }

    // ---- Settings that reach the app ---------------------------------------------------------

    #[test]
    fn the_saved_shell_reaches_a_new_terminal() {
        let mut cfg = PtyConfig::for_workspace(std::env::temp_dir(), None);
        terminal_launch(&TerminalPrefs::default(), &mut cfg).unwrap();
        assert!(cfg.shell.is_none(), "no setting: the login shell");
        assert!(cfg.native_prompt, "on until turned off");

        let prefs = TerminalPrefs {
            shell: "/bin/sh -l".into(),
            native_prompt: false,
            ..TerminalPrefs::default()
        };
        terminal_launch(&prefs, &mut cfg).unwrap();
        let launch = cfg.shell.as_ref().expect("the saved shell");
        assert_eq!(launch.program, std::path::Path::new("/bin/sh"));
        assert!(!cfg.native_prompt);

        let bad = TerminalPrefs {
            shell: "/nonexistent/penta-missing-shell".into(),
            ..TerminalPrefs::default()
        };
        assert!(terminal_launch(&bad, &mut cfg).is_err());
    }

    #[test]
    fn the_scrollback_stepper_stays_within_what_a_terminal_keeps() {
        use settings::terminal::SCROLLBACK_RANGE;
        let mut stepped = usize::MAX;
        settings_ui::page::nudge(&mut stepped, true, 1_000, SCROLLBACK_RANGE);
        assert_eq!(stepped, SCROLLBACK_RANGE.1);
        stepped = 0;
        settings_ui::page::nudge(&mut stepped, false, 1_000, SCROLLBACK_RANGE);
        assert_eq!(stepped, SCROLLBACK_RANGE.0);
    }

    // ---- The settings file --------------------------------------------------------------------

    fn settings_json(dir: &std::path::Path) -> std::path::PathBuf {
        let host = Host::open(dir).unwrap();
        host.workspace_dir.join("settings.json")
    }

    #[test]
    fn a_saved_setting_is_written_to_the_settings_file_and_read_at_the_next_start() {
        let temp = tempfile::tempdir().unwrap();
        let dir = create_workspace_dir(&temp.path().join("w"), "W").unwrap();
        let mut rt = Runtime::new(
            App::new(&dir, true),
            crate::view,
            (1280.0, 800.0),
            1.0,
            false,
        );
        crate::setup(&mut rt, true);
        rt.update(|app, act| {
            open_section(app, act, Section::Terminal);
            app.scope.workbench.terminal.scrollback = 300;
            app.scope.workbench.terminal.copy_on_select = true;
        });
        rt.frame();
        assert!(rt.press_key("settings-terminal-save"));
        rt.update(|app, act| {
            super::change(app, act, |a| a.theme = ThemePref::Dark);
        });
        let file = settings_json(&dir);
        let text = std::fs::read_to_string(&file).unwrap();
        let json: serde_json::Value = jsonc(&text);
        assert_eq!(
            json,
            serde_json::json!({
                "terminal": { "scrollback": 300, "copy_on_select": true },
                "appearance": { "theme": "dark" },
            }),
            "only what differs from the defaults is written:\n{text}"
        );
        drop(rt);

        let app = App::new(&dir, true);
        assert_eq!(app.shell.terminal_prefs.scrollback, 300);
        assert!(app.shell.terminal_prefs.copy_on_select);
        assert_eq!(app.shell.appearance.theme, ThemePref::Dark);
    }

    /// `text` (JSON with comments) as plain JSON.
    fn jsonc(text: &str) -> serde_json::Value {
        let file = settings::file::SettingsFile::parse(text).unwrap();
        file.changed_groups()
            .map(|id| (id.to_string(), file.changed(id).cloned().unwrap()))
            .collect::<serde_json::Map<_, _>>()
            .into()
    }

    #[test]
    fn an_edit_to_the_settings_file_applies_to_the_running_app() {
        let (_temp, mut rt) = window((1280.0, 800.0));
        let file = rt.update(|app, act| {
            open_section(app, act, Section::Appearance);
            app.settings.path().unwrap().to_path_buf()
        });
        std::fs::write(
            &file,
            "{\n  // by hand\n  \"rendering\": { \"scroll_speed_pct\": 150 },\n  \"appearance\": { \"theme\": \"dark\", \"status_bar\": false },\n}\n",
        )
        .unwrap();
        rt.update(|app, act| app.reload_settings(act));
        rt.update(|app, _| {
            assert_eq!(app.shell.rendering_prefs.scroll_speed_pct, 150);
            assert_eq!(
                app.scope.rendering.prefs.scroll_speed_pct, 150,
                "the open draft follows"
            );
            assert_eq!(app.shell.appearance.theme, ThemePref::Dark);
            assert!(!app.shell.appearance.status_bar);
        });
        assert_eq!(rt.scheme(), Scheme::Dark);

        assert!(Section::Appearance.edited(&rt.state().settings));
        assert!(!Section::General.edited(&rt.state().settings));
        assert!(!Section::Proxy.edited(&rt.state().settings));

        // A change made in Settings keeps the comment the person wrote.
        rt.update(|app, act| super::change(app, act, |a| a.status_bar = true));
        let text = std::fs::read_to_string(&file).unwrap();
        assert!(
            text.contains("// by hand") && !text.contains("status_bar"),
            "{text}"
        );
    }

    #[test]
    fn a_settings_file_that_does_not_read_is_left_alone_and_the_last_good_settings_stay() {
        let (_temp, mut rt) = window((1280.0, 800.0));
        let file = rt.update(|app, act| {
            super::change(app, act, |a| a.theme = ThemePref::Dark);
            app.settings.path().unwrap().to_path_buf()
        });
        let broken = "{ \"appearance\": { \"theme\": \"light\" ";
        std::fs::write(&file, broken).unwrap();
        rt.update(|app, act| app.reload_settings(act));
        rt.update(|app, act| {
            assert_eq!(
                app.shell.appearance.theme,
                ThemePref::Dark,
                "the last good value"
            );
            assert!(
                app.settings
                    .broken()
                    .is_some_and(|why| why.contains("line 1"))
            );
            super::change(app, act, |a| a.theme = ThemePref::Light);
        });
        assert_eq!(std::fs::read_to_string(&file).unwrap(), broken);

        std::fs::write(&file, "{ \"appearance\": { \"theme\": \"light\" } }").unwrap();
        rt.update(|app, act| app.reload_settings(act));
        rt.update(|app, _| {
            assert_eq!(app.shell.appearance.theme, ThemePref::Light);
            assert!(app.settings.broken().is_none());
        });
    }

    #[test]
    fn settings_an_earlier_build_kept_in_the_workspace_start_the_settings_file() {
        let temp = tempfile::tempdir().unwrap();
        let dir = create_workspace_dir(&temp.path().join("w"), "W").unwrap();
        {
            let host = Host::open(&dir).unwrap();
            host.store
                .set_kv("weft_appearance", r#"{"theme":"dark","accent":"amber"}"#, 1)
                .unwrap();
            host.store
                .set_kv(
                    "weft_terminal_prefs",
                    r#"{"shell":"/bin/sh -l","scrollback":2000}"#,
                    1,
                )
                .unwrap();
        }
        let app = App::new(&dir, true);
        assert_eq!(app.shell.appearance.theme, ThemePref::Dark);
        assert_eq!(app.shell.terminal_prefs.shell, "/bin/sh -l");
        let text = std::fs::read_to_string(settings_json(&dir)).unwrap();
        assert_eq!(
            jsonc(&text),
            serde_json::json!({
                "appearance": { "theme": "dark" },
                "terminal": { "shell": "/bin/sh -l" },
            }),
            "{text}"
        );
    }

    /// Runs the app's tasks until `done` holds, for at most two seconds.
    fn run_until(rt: &mut Runtime<App>, done: impl Fn(&App) -> bool) {
        for _ in 0..200 {
            rt.run_proxied();
            if done(rt.state()) {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        panic!("the app's tasks did not get there");
    }

    #[test]
    fn a_saved_assessment_identity_shows_on_and_turns_off() {
        let (_temp, mut rt) = window((1280.0, 800.0));
        let store = rt.state().host.as_ref().unwrap().store.clone();
        store
            .set_kv(
                "assessment_identity_json",
                r#"{"enabled":true,"engagement_ref":"ENG-1","allowed_origins":["https://a.test"]}"#,
                1,
            )
            .unwrap();
        open_on(&mut rt, Section::Proxy);
        run_until(&mut rt, |app| {
            app.scope.workspace_page.identity_saved.is_some()
        });
        assert!(rt.state().scope.workspace_page.identity_enabled);
        assert_eq!(rt.state().scope.workspace_page.identity_ref, "ENG-1");

        assert!(rt.press_key("settings-identity-enable"));
        assert!(!rt.state().scope.workspace_page.identity_enabled);
        assert!(rt.press_key("settings-proxy-save"));
        run_until(&mut rt, |app| {
            app.scope
                .workspace_page
                .identity_saved
                .as_ref()
                .is_some_and(|i| !i.enabled)
        });
        let raw = store.get_kv("assessment_identity_json").unwrap().unwrap();
        let saved: serde_json::Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(saved["enabled"], false);
        assert_eq!(saved["engagement_ref"], "ENG-1");
    }

    #[test]
    fn the_noise_profile_round_trips() {
        let store = WorkspaceStore::open_in_memory().unwrap();
        assert_eq!(load_noise_profile(&store), NoiseProfile::Balanced);
        save_noise_profile(&store, NoiseProfile::Quiet).unwrap();
        assert_eq!(load_noise_profile(&store), NoiseProfile::Quiet);
        save_noise_profile(&store, NoiseProfile::Aggressive).unwrap();
        assert_eq!(load_noise_profile(&store), NoiseProfile::Aggressive);
    }

    #[test]
    fn a_reopened_workspace_paces_with_its_saved_noise_profile() {
        let temp = tempfile::tempdir().unwrap();
        let dir = create_workspace_dir(&temp.path().join("w"), "W").unwrap();
        {
            let host = Host::open(&dir).unwrap();
            save_noise_profile(&host.store, NoiseProfile::Quiet).unwrap();
        }
        let host = Host::open(&dir).unwrap();
        let profile = host
            .runtime
            .block_on(async { host.pacer.lock().await.profile() });
        assert_eq!(profile, NoiseProfile::Quiet);
    }

    #[test]
    fn approval_rule_save_list_and_delete() {
        let store = WorkspaceStore::open_in_memory().expect("store");
        assert!(store.list_approval_rules().expect("list").is_empty());
        let saved = approval_gate::save_rule(
            &store,
            "r-deny-rm".into(),
            "Deny recursive delete".into(),
            true,
            "string",
            "rm -rf".into(),
            "deny",
        )
        .expect("save rule");
        assert_eq!(saved.id, "r-deny-rm");
        let listed = store.list_approval_rules().expect("list after save");
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].pattern, "rm -rf");
        assert!(store.delete_approval_rule("r-deny-rm").expect("delete"));
        assert!(store.list_approval_rules().expect("list").is_empty());
    }

    #[test]
    fn integrity_verification_and_blob_gc_compaction() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = WorkspaceStore::open(dir.path().join("workspace.db")).expect("db");
        let blobs = BlobStore::open(dir.path().join("blobs")).expect("blobs");
        let orphan = blobs
            .put(b"unreferenced payload bytes", &domain::blobs::pin())
            .expect("put orphan");
        assert!(blobs.get(&orphan).is_ok());
        let report = store.verify_workspace_integrity(&blobs).expect("verify");
        assert!(report.missing_or_corrupt.is_empty());
        // Written before the grace window, so the clean-up may take it.
        let written = std::time::SystemTime::now() - 2 * domain::blobs::BLOB_REMOVAL_GRACE;
        std::fs::File::open(dir.path().join("blobs").join(&orphan[..2]).join(&orphan))
            .and_then(|f| f.set_modified(written))
            .expect("backdate orphan");
        let gate = domain::blobs::removal_gate();
        let referenced = store.referenced_blob_hashes(&blobs).expect("refs");
        let gc = blobs
            .gc_unreferenced(&referenced, gate.release())
            .expect("gc");
        assert_eq!(gc.files_removed, 1);
        assert!(gc.bytes_freed >= 26);
        store.compact_storage().expect("compact");
        assert!(blobs.get(&orphan).is_err());
    }

    #[test]
    fn rest_api_settings_state_and_key_rotation() {
        let dir = tempfile::tempdir().expect("tempdir");
        let host = Arc::new(Host::open(dir.path()).expect("open host"));
        let initial = host.get_rest_api_status();
        assert!(!initial.enabled);
        assert!(!initial.running);
        assert_eq!(initial.port, 8790);
        let rotated = host.regenerate_rest_api_key().expect("rotate key");
        let key = rotated.api_key.expect("plaintext key returned once");
        assert!(key.starts_with("penta_"));
        assert!(rotated.status.has_key);
        let free_port = std::net::TcpListener::bind("127.0.0.1:0")
            .expect("bind ephemeral")
            .local_addr()
            .expect("addr")
            .port();
        if free_port >= 1024 {
            let started = host
                .runtime()
                .block_on(host.set_rest_api_enabled(true, Some(free_port)))
                .expect("start rest api");
            assert!(started.status.enabled && started.status.running);
            assert_eq!(started.status.port, free_port);
            let stopped = host
                .runtime()
                .block_on(host.set_rest_api_enabled(false, None))
                .expect("stop rest api");
            assert!(!stopped.status.enabled && !stopped.status.running);
        }
    }
}

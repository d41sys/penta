//! Settings: a centred popup over the window (`open`, `overlay`). A nav down its left side
//! lists the sections and a search that filters them and their settings by name; the open
//! section's rows sit beside it, a name and a line on what it does at the start of each row
//! and its control at the end. A panel too narrow for the nav folds it into a select above.
//!
//! Every setting shown changes the running app. The sections are one table ([`SPECS`]): a
//! section is a [`Section`] variant, its entry, and the fn that draws its rows.

mod agent_page;
mod prefs;
mod workbench;
mod workspace_page;

use penta_core::{EventKind, WorkspaceEvent, WorkspaceStore};
use penta_policy::{ScopeProtocol, ScopeRuleKind, ScopeRuleSpec};
use penta_pty::PtyConfig;
use weft::kit::{Choice, RadioGroup, Switch, Tone};
use weft::motion::{Motion, Transition};
use weft::{
    Act, Align, Cx, Edges, El, FileChoice, Icon, Justify, Placement, Role, SaveOptions, col, el,
    icon, overlay as layer, row, wrap_row,
};

use crate::App;
use crate::shell::appearance::{Appearance, CORNERS, DENSITIES, Layout, TabsPlace, ThemePref};
use crate::shell::browser::{BrowserPrefs, BrowserView, ProfileMode};
use crate::shell::host::ProxyPage;
use crate::shell::icons;
use crate::theme::{Accent, BASE_FONT_SIZE, FONT_SIZE_RANGE};
use crate::ui::{self, Kind, Size, Tokens, space, text};

/// The popup's size when the window has the room.
const PANEL: (f32, f32) = (880.0, 620.0);
/// The popup keeps this far from the window's edges.
const PANEL_MARGIN: f32 = space::XL;
/// The nav down the panel's side.
const NAV_W: f32 = 220.0;
/// Below this width the nav folds into a select above the section.
const FOLD_W: f32 = 640.0;
/// The words of a row beside its control never get narrower than this.
const META_MIN_W: f32 = 200.0;
const LOOPBACK: &str = "127.0.0.1";
const ALL_INTERFACES: &str = "0.0.0.0";

/// A section of Settings, in nav order.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Section {
    #[default]
    General,
    Appearance,
    Proxy,
    Scope,
    Agents,
    Terminal,
    Keyboard,
    Advanced,
}

/// One row of the section table.
struct Spec {
    id: &'static str,
    label: &'static str,
    icon: fn() -> Icon,
    /// The names of its settings, for the search.
    settings: &'static [&'static str],
    /// Reads what the section shows and is not read yet.
    load: fn(&mut App),
    /// Its rows at a width class.
    body: fn(&App, &Cx, Size) -> El<App>,
    /// Its actions (a status, then Save and the like), pinned under the rows.
    actions: fn(&App, &Cx) -> Option<El<App>>,
}

/// The sections, in [`Section`]'s order.
const SPECS: [Spec; 8] = [
    Spec {
        id: "general",
        label: "General",
        icon: icons::settings,
        settings: &["Testing browser", "Browser profile"],
        load: load_general,
        body: general_section,
        actions: |_, _| None,
    },
    Spec {
        id: "appearance",
        label: "Appearance",
        icon: icons::palette,
        settings: &[
            "Theme",
            "Light",
            "Dark",
            "Accent color",
            "Layout",
            "Density",
            "Corners",
            "UI font size",
            "Tabs",
            "Status bar",
        ],
        load: |_| {},
        body: appearance_section,
        actions: appearance_actions,
    },
    Spec {
        id: "proxy",
        label: "Proxy and TLS",
        icon: icons::global,
        settings: &[
            "Listener",
            "Bind address",
            "Port",
            "CA certificate",
            "Export CA",
            "SOCKS5 proxy",
            "Assessment User-Agent",
        ],
        load: load_proxy_section,
        body: proxy_section,
        actions: proxy_actions,
    },
    Spec {
        id: "scope",
        label: "Target scope",
        icon: icons::target,
        settings: &[
            "Allowed hosts",
            "Denied hosts",
            "Allow loopback target",
            "Record out-of-scope traffic",
            "Advanced rules",
        ],
        load: load_scope_section,
        body: target_section,
        actions: scope_actions,
    },
    Spec {
        id: "agents",
        label: "Agents",
        icon: || weft::Builtin::Bot.icon(),
        settings: &[
            "LLM providers",
            "Circuit breakers",
            "ACP agents",
            "Credential vault",
            "Noise governor",
            "Approval rules",
        ],
        load: load_agents_section,
        body: agents_section,
        actions: |_, _| None,
    },
    Spec {
        id: "terminal",
        label: "Terminal",
        icon: || weft::Builtin::SquareTerminal.icon(),
        settings: &["Shell"],
        load: load_terminal_section,
        body: |app, cx, _| workbench::terminal_section(app, cx),
        actions: workbench::terminal_actions,
    },
    Spec {
        id: "keyboard",
        label: "Keyboard",
        icon: || weft::Builtin::CommandKey.icon(),
        settings: &["Keyboard shortcuts"],
        load: |_| {},
        body: |app, cx, _| workbench::keyboard_section(app, cx),
        actions: |_, _| None,
    },
    Spec {
        id: "advanced",
        label: "Advanced",
        icon: || weft::Builtin::Blocks.icon(),
        settings: &["REST API", "Storage and integrity", "Export archive"],
        load: load_workspace_services,
        body: advanced_section,
        actions: |_, _| None,
    },
];

impl Section {
    pub const ALL: [Section; 8] = [
        Section::General,
        Section::Appearance,
        Section::Proxy,
        Section::Scope,
        Section::Agents,
        Section::Terminal,
        Section::Keyboard,
        Section::Advanced,
    ];

    fn spec(self) -> &'static Spec {
        &SPECS[self as usize]
    }

    /// Stable id: deep links (`open_section`) and keys (`settings-nav-<id>`).
    pub fn id(self) -> &'static str {
        self.spec().id
    }

    pub fn label(self) -> &'static str {
        self.spec().label
    }

    pub fn icon(self) -> Icon {
        (self.spec().icon)()
    }
}

/// A search result: a section whose name matches, or one of its settings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Hit {
    section: Section,
    setting: Option<&'static str>,
}

/// What the search `query` finds, case aside: each section whose name holds it, then each
/// setting whose name does, in nav order. Empty for an empty query.
fn hits(query: &str) -> Vec<Hit> {
    let q = query.trim().to_lowercase();
    if q.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    for section in Section::ALL {
        if section.label().to_lowercase().contains(&q) {
            out.push(Hit {
                section,
                setting: None,
            });
        }
        for name in section.spec().settings {
            if name.to_lowercase().contains(&q) {
                out.push(Hit {
                    section,
                    setting: Some(name),
                });
            }
        }
    }
    out
}

/// The scope as edited: the host fields are text, as React's are.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Scope {
    allow: Vec<String>,
    deny: Vec<String>,
    allow_loopback_lab: bool,
}

#[derive(Debug, Default)]
pub struct State {
    /// The popup is open.
    open: bool,
    section: Section,
    /// The nav's search.
    query: String,
    /// The section select of a folded nav.
    nav_open: bool,
    /// The scope as last loaded or saved; `None` until the first load.
    saved: Option<Scope>,
    allow_text: String,
    deny_text: String,
    loopback: bool,
    passive_only_lock: bool,
    rules: Vec<ScopeRuleSpec>,
    saving: bool,
    /// The listener and CA, also the record-out-of-scope switch of Target scope.
    proxy: Option<ProxyPage>,
    /// Why the proxy settings could not be read.
    proxy_error: Option<String>,
    bind_input: String,
    port_input: String,
    bind_open: bool,
    browsers: Option<BrowserView>,
    browser_open: bool,
    profile_open: bool,
    workbench: workbench::WorkbenchState,
    agent_page: agent_page::AgentPageState,
    workspace_page: workspace_page::WorkspacePageState,
}

/// The hosts of a typed field: split at commas and spaces, trimmed and lower-cased, as the
/// scope compares them.
fn hosts_in(entry: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for h in entry
        .split(|c: char| c == ',' || c.is_whitespace())
        .map(|h| h.trim().to_ascii_lowercase())
        .filter(|h| !h.is_empty())
    {
        if !out.contains(&h) {
            out.push(h);
        }
    }
    out
}

impl State {
    fn draft(&self) -> Scope {
        Scope {
            allow: hosts_in(&self.allow_text),
            deny: hosts_in(&self.deny_text),
            allow_loopback_lab: self.loopback,
        }
    }

    fn dirty(&self) -> bool {
        self.saved
            .as_ref()
            .is_some_and(|saved| *saved != self.draft())
    }

    /// The listener fields differ from what is saved.
    fn listener_dirty(&self) -> bool {
        self.proxy.as_ref().is_some_and(|p| {
            p.settings.bind_address != self.bind_input.trim()
                || p.settings.port.to_string() != self.port_input.trim()
        })
    }
}

/// Open Settings as the centred popup, on the section it was last on.
pub fn open(app: &mut App, _act: &mut Act) {
    app.scope.open = true;
    load(app);
}

/// Whether the popup is up: window shortcuts leave the panes behind it alone.
pub fn is_open(app: &App) -> bool {
    app.scope.open
}

/// Open Settings on `section`.
pub fn open_section(app: &mut App, act: &mut Act, section: Section) {
    app.scope.section = section;
    app.scope.query.clear();
    open(app, act);
}

fn close(app: &mut App) {
    let s = &mut app.scope;
    s.open = false;
    s.nav_open = false;
    s.bind_open = false;
    s.browser_open = false;
    s.profile_open = false;
}

/// Read what the shown section needs and is not read yet.
fn load(app: &mut App) {
    if let Some(section) = shown(&app.scope) {
        (section.spec().load)(app);
    }
}

fn select_section(app: &mut App, section: Section) {
    app.scope.section = section;
    app.scope.nav_open = false;
    load(app);
}

/// The section on screen: the chosen one, or while a search is typed, the chosen one if the
/// search finds it, else the first the search finds; `None` when it finds nothing.
fn shown(s: &State) -> Option<Section> {
    if s.query.trim().is_empty() {
        return Some(s.section);
    }
    let found = hits(&s.query);
    if found.iter().any(|h| h.section == s.section) {
        Some(s.section)
    } else {
        found.first().map(|h| h.section)
    }
}

/// The Terminal section's shell, put on a new terminal's `cfg`: an empty setting keeps the
/// login shell. An unreadable setting or a shell that is not there is an error.
pub fn terminal_launch(store: &WorkspaceStore, cfg: &mut PtyConfig) -> Result<(), String> {
    let saved = prefs::load_terminal_prefs(store)?;
    cfg.shell = penta_pty::resolve_shell_setting(&saved.shell).map_err(|e| e.to_string())?;
    Ok(())
}

fn load_general(app: &mut App) {
    if app.scope.browsers.is_none() {
        load_browsers(app);
    }
}

fn load_proxy_section(app: &mut App) {
    if app.scope.proxy.is_none() {
        load_proxy(app);
    }
    load_workspace_services(app);
}

fn load_scope_section(app: &mut App) {
    if app.scope.saved.is_none() {
        revert(app);
    }
    if app.scope.proxy.is_none() {
        load_proxy(app);
    }
}

fn load_agents_section(app: &mut App) {
    if !app.scope.agent_page.loaded {
        agent_page::load_agent_page(app);
    }
    load_workspace_services(app);
}

fn load_terminal_section(app: &mut App) {
    if !app.scope.workbench.terminal_loaded {
        workbench::load_terminal(app);
    }
}

fn load_workspace_services(app: &mut App) {
    if !app.scope.workspace_page.loaded {
        workspace_page::load_workspace_page(app);
    }
}

/// A scope change made elsewhere (History's row menu) shows here unless the draft has edits.
pub fn on_event(app: &mut App, _act: &mut Act, ev: &WorkspaceEvent) {
    if ev.kind == EventKind::AssetUpdated && app.scope.saved.is_some() && !app.scope.dirty() {
        revert(app);
    }
}

/// The bus dropped events: the scope is read again unless the draft has edits.
pub fn on_lag(app: &mut App) {
    if app.scope.saved.is_some() && !app.scope.dirty() {
        revert(app);
    }
}

/// Read the scope again, dropping unsaved edits.
fn revert(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    app.spawn(host.scope_snapshot(), |app, _, scope| {
        let saved = Scope {
            allow: scope.allow_hosts().to_vec(),
            deny: scope.deny_hosts().to_vec(),
            allow_loopback_lab: scope.allow_loopback_lab(),
        };
        let s = &mut app.scope;
        s.passive_only_lock = scope.passive_only_lock();
        s.rules = scope.rules().iter().map(|r| r.spec().clone()).collect();
        s.allow_text = saved.allow.join(", ");
        s.deny_text = saved.deny.join(", ");
        s.loopback = saved.allow_loopback_lab;
        s.saved = Some(saved);
    });
}

fn save_scope(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    if app.scope.saving {
        return;
    }
    app.scope.saving = true;
    let d = app.scope.draft();
    app.spawn(
        host.update_scope(d.allow, d.deny, d.allow_loopback_lab),
        |app, _, result| {
            app.scope.saving = false;
            match result {
                Ok(()) => {
                    app.toast(Tone::Success, "Scope saved.");
                    revert(app);
                }
                Err(e) => app.toast(Tone::Danger, format!("Scope not saved: {e}")),
            }
        },
    );
}

fn load_proxy(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    app.scope.proxy_error = None;
    app.spawn(host.proxy_page(), |app, _, result| match result {
        Ok(page) => {
            app.scope.bind_input = page.settings.bind_address.clone();
            app.scope.port_input = page.settings.port.to_string();
            app.scope.proxy = Some(page);
        }
        Err(e) => app.scope.proxy_error = Some(e.to_string()),
    });
}

fn load_browsers(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    app.spawn(host.testing_browsers(), |app, _, result| match result {
        Ok(view) => app.scope.browsers = Some(view),
        Err(e) => app.toast(Tone::Danger, format!("Browsers could not be listed: {e}")),
    });
}

fn save_browser_prefs(app: &mut App, prefs: BrowserPrefs) {
    let Some(host) = app.host.clone() else { return };
    app.spawn(
        host.save_testing_browser_prefs(prefs),
        |app, _, result| match result {
            Ok(view) => app.scope.browsers = Some(view),
            Err(e) => app.toast(Tone::Danger, e),
        },
    );
}

fn save_listener(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    let Ok(port) = app.scope.port_input.trim().parse::<u16>() else {
        app.toast(
            Tone::Danger,
            "Listener not saved: the port must be a number from 1 to 65535.",
        );
        return;
    };
    let bind = app.scope.bind_input.clone();
    app.spawn(
        host.save_listener(bind, port),
        |app, _, result| match result {
            Ok(addr) => {
                if let Some(p) = &mut app.scope.proxy {
                    p.settings.bind_address = addr.ip().to_string();
                    p.settings.port = addr.port();
                }
                app.scope.bind_input = addr.ip().to_string();
                app.scope.port_input = addr.port().to_string();
                let msg = if app.proxy_addr.is_some() {
                    format!("Listener saved. Restart the proxy to listen on {addr}.")
                } else {
                    format!("Listener saved: the proxy will listen on {addr}.")
                };
                app.toast(Tone::Success, msg);
            }
            Err(e) => app.toast(Tone::Danger, format!("Listener not saved: {e}")),
        },
    );
}

fn set_record_out_of_scope(app: &mut App, record: bool) {
    let Some(host) = app.host.clone() else { return };
    app.spawn(
        host.set_record_out_of_scope(record),
        move |app, _, result| match result {
            Ok(()) => {
                if let Some(p) = &mut app.scope.proxy {
                    p.settings.record_out_of_scope = record;
                }
            }
            Err(e) => app.toast(Tone::Danger, format!("Capture setting not saved: {e}")),
        },
    );
}

/// Advanced › Export CA: the save panel's answer.
pub fn on_file_choice(app: &mut App, _act: &mut Act, choice: &FileChoice) {
    let Some(path) = choice.paths.first().cloned() else {
        return;
    };
    let der = choice.tag == "settings-export-ca-der";
    let Some(host) = app.host.clone() else { return };
    app.spawn(host.export_ca(path, der), |app, _, result| match result {
        Ok(path) => app.toast(
            Tone::Success,
            format!("Exported the CA certificate to {}.", path.display()),
        ),
        Err(e) => app.toast(Tone::Danger, format!("CA certificate not exported: {e}")),
    });
}

fn change(app: &mut App, act: &mut Act, edit: impl FnOnce(&mut Appearance)) {
    let mut next = app.shell.appearance;
    edit(&mut next);
    app.set_appearance(act, next);
}

// ---- The frame ----------------------------------------------------------------------------

/// The popup's size: [`PANEL`], or less in a small window, keeping [`PANEL_MARGIN`] round it.
fn panel_size(cx: &Cx) -> (f32, f32) {
    let (w, h) = cx.size();
    (
        PANEL.0.min(w - 2.0 * PANEL_MARGIN).max(0.0),
        PANEL.1.min(h - 2.0 * PANEL_MARGIN).max(0.0),
    )
}

/// The section column's width class in a frame `w` wide.
fn section_size(w: f32) -> Size {
    if w < FOLD_W {
        Size::of(w)
    } else {
        Size::of(w - NAV_W - 1.0)
    }
}

/// The popup's layers while it is open: the dim over the window, then the panel.
pub fn overlay(app: &App, cx: &Cx) -> Vec<El<App>> {
    if !app.scope.open {
        return Vec::new();
    }
    let t = cx.theme();
    let tk = Tokens::of(t);
    let (win_w, win_h) = cx.size();
    let (w, h) = panel_size(cx);
    let gentle: Motion = t.motion.spring_gentle.into();
    let dim = layer()
        .key("settings-popup:scrim")
        .passive()
        .placement(Placement::default().margin(0.0))
        .size(win_w, win_h)
        .fill(ui::color::scrim(t))
        .enter(Transition::fade(Motion::ease(t.motion.normal)))
        .exit(Transition::fade(Motion::ease(t.motion.fast)));
    let panel = layer()
        .key("settings-popup")
        .role(Role::Dialog)
        .label("Settings")
        .modal()
        .size(w, h)
        .radius(tk.radius.island)
        .fill(ui::color::island(t))
        .border(1.0, ui::color::island_line(t))
        .clip()
        .initial_focus("settings-search:input")
        .on_dismiss_with(|s: &mut App, _| close(s))
        .enter(Transition::fade(gentle).scale(0.97))
        .exit(Transition::fade(Motion::ease(t.motion.fast)).scale(0.97))
        .child(frame(app, cx, w));
    vec![dim, panel]
}

/// The nav and the section, in a frame `w` wide.
fn frame(app: &App, cx: &Cx, w: f32) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let size = section_size(w);
    let section = shown(&app.scope);
    let folded = w < FOLD_W;
    // Folded, the section select stands where the title would, naming the same section.
    let lead = if folded {
        section_select(app, cx)
    } else {
        text::heading(t, section.map_or("Settings", Section::label))
            .key("settings-title")
            .min_w(0.0)
    };
    let head = row()
        .key("settings-head")
        .w_full()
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
        .child(el().grow(1.0))
        // Its inset from the panel's top and from its side are both the row's padding.
        .child(
            ui::chrome_button("settings-close", "Close settings", icons::close())
                .on_press(|s: &mut App, _| close(s))
                .build(cx),
        );
    let body = match section {
        Some(section) => (section.spec().body)(app, cx, size),
        None => ui::empty_state(
            cx,
            "settings-search-empty",
            "No settings match",
            Some("Try another name, or clear the search."),
            None,
        ),
    };
    let scroll = col()
        .key("settings-scroll")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .min_h(0.0)
        .scroll_y()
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
        .child(head)
        .child(scroll);
    let content = match section.and_then(|section| (section.spec().actions)(app, cx)) {
        Some(bar) => content.child(ui::divider(t)).child(bar),
        None => content,
    };
    if folded {
        col()
            .key("settings-frame")
            .w_full()
            .h_full()
            .child(content.w_full().h(0.0).grow(1.0))
    } else {
        row()
            .key("settings-frame")
            .w_full()
            .h_full()
            .child(nav(app, cx))
            .child(ui::vdivider(t))
            .child(content)
    }
}

/// A row of the nav: an icon and a name, `trail` at its end.
fn nav_row(
    cx: &Cx,
    key: String,
    glyph: Icon,
    name: &str,
    trail: Option<&str>,
    active: bool,
    section: Section,
) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let ink = if active {
        t.colors.text_strong
    } else {
        t.colors.text_muted
    };
    let mut r = row()
        .key(key)
        .role(Role::Link)
        .label(name)
        .selected(active)
        .focusable()
        .focus_ring(t.colors.focus_ring)
        .w_full()
        .h(tk.control_h)
        .pad_xy(space::SM, 0.0)
        .radius(tk.radius.control)
        .gap(space::SM)
        .align(Align::Center)
        .hover_fill(ui::color::hover(t))
        .on_press(move |s: &mut App| select_section(s, section))
        .child(icon(glyph).size(tk.icon).color(ink).el())
        .child(
            text::body(t, name)
                .color(ink)
                .tooltip(name)
                .grow(1.0)
                .min_w(0.0),
        )
        .children(trail.map(|words| text::caption(t, words).max_lines(1).shrink(0.0)));
    if active {
        r = r.fill(ui::color::selection(t));
    }
    r
}

/// The nav: the search, then the sections, or what the search finds.
fn nav(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let s = &app.scope;
    let current = shown(s);
    let search = ui::field(cx, "settings-search", "Search settings", s.query.clone())
        .placeholder("Search settings")
        .on_change(|s: &mut App, _, v| {
            s.scope.query = v;
            load(s);
        })
        .build(cx)
        .w_full();
    let mut list = col()
        .key("settings-nav")
        .role(Role::Navigation)
        .label("Settings sections")
        .w(NAV_W)
        .h_full()
        .shrink(0.0)
        .pad_xy(space::SM, tk.inset)
        .gap(space::XXS)
        .fill(ui::color::well(t))
        .child(el().w_full().pad_xy(space::SM, 0.0).child(search))
        .child(el().h(tk.block - space::XXS));
    if s.query.trim().is_empty() {
        for section in Section::ALL {
            list = list.child(nav_row(
                cx,
                format!("settings-nav-{}", section.id()),
                section.icon(),
                section.label(),
                None,
                current == Some(section),
                section,
            ));
        }
        return list.scroll_y();
    }
    let found = hits(&s.query);
    if found.is_empty() {
        return list.child(
            el().w_full().pad_xy(space::SM, 0.0).child(
                text::label(
                    t,
                    format!("No settings match \u{201c}{}\u{201d}.", s.query.trim()),
                )
                .key("settings-search-none")
                .max_lines(3),
            ),
        );
    }
    for (i, hit) in found.iter().enumerate() {
        let (key, name, trail) = match hit.setting {
            None => (
                format!("settings-hit-{}", hit.section.id()),
                hit.section.label(),
                None,
            ),
            Some(name) => (
                format!("settings-hit-{}-{i}", hit.section.id()),
                name,
                Some(hit.section.label()),
            ),
        };
        list = list.child(nav_row(
            cx,
            key,
            hit.section.icon(),
            name,
            trail,
            hit.setting.is_none() && current == Some(hit.section),
            hit.section,
        ));
    }
    list.scroll_y()
}

/// The folded nav: the sections in a select above the section.
fn section_select(app: &App, cx: &Cx) -> El<App> {
    let tk = Tokens::of(cx.theme());
    let at = Section::ALL.iter().position(|s| *s == app.scope.section);
    let longest = Section::ALL
        .iter()
        .map(|s| ui::text_w(tk.text.label.size, s.label()))
        .fold(0.0, f32::max);
    let menu = ui::select("settings-nav-select", "Settings section")
        .options(Section::ALL.map(Section::label))
        .selected(at)
        .open(app.scope.nav_open)
        .on_open(|s, open| s.scope.nav_open = open)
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
        .label("Settings sections")
        .w(longest + space::XXL + space::SM)
        .min_w(0.0)
        .child(menu.w_full())
}

/// Groups of rows under their names: hairlines between the rows, no card round them.
fn groups(key: &str, cx: &Cx, parts: Vec<(&str, Vec<El<App>>)>) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let mut c = col().key(key).w_full().gap(space::XL);
    for (i, (name, rows)) in parts.into_iter().enumerate() {
        c = c.child(
            col()
                .w_full()
                .gap(tk.gap)
                .child(text::title(t, name))
                .child(list(&format!("{key}-{i}"), cx, rows)),
        );
    }
    c
}

/// A row's name and what it does.
fn meta(cx: &Cx, label: &str, hint: String) -> El<App> {
    let t = cx.theme();
    col()
        .gap(space::XXS)
        .grow(1.0)
        .min_w(0.0)
        .align(Align::Start)
        .child(text::body_strong(t, label))
        .child(text::label(t, hint).max_lines(4))
}

/// A row of a page: its name and hint, its control at the end; in a compact pane the control
/// goes under the words.
fn setting(
    key: &str,
    cx: &Cx,
    size: Size,
    label: &str,
    hint: impl Into<String>,
    control: El<App>,
) -> El<App> {
    if size == Size::Compact {
        return stacked(key, cx, label, hint, control);
    }
    let tk = Tokens::of(cx.theme());
    row()
        .key(key)
        .w_full()
        .pad_xy(0.0, tk.block)
        .gap(tk.inset)
        .align(Align::Center)
        .child(meta(cx, label, hint.into()).min_w(META_MIN_W))
        .child(el().shrink(0.0).child(control))
}

/// A row whose control takes the row's width, under the words.
fn stacked(key: &str, cx: &Cx, label: &str, hint: impl Into<String>, control: El<App>) -> El<App> {
    let tk = Tokens::of(cx.theme());
    col()
        .key(key)
        .w_full()
        .pad_xy(0.0, tk.block)
        .gap(tk.block)
        .child(meta(cx, label, hint.into()))
        .child(control)
}

/// A row of controls that moves to a second line when the first is full.
fn controls(cx: &Cx) -> El<App> {
    wrap_row()
        .w_full()
        .gap(Tokens::of(cx.theme()).gap)
        .align(Align::Center)
}

/// A section's action bar, pinned under its rows: a status at the start, the actions at the
/// end, inset like the head.
fn footer(cx: &Cx, status: El<App>, actions: Vec<El<App>>) -> El<App> {
    let tk = Tokens::of(cx.theme());
    row()
        .key("settings-actions")
        .w_full()
        .shrink(0.0)
        .pad(tk.inset)
        .gap(tk.gap)
        .align(Align::Center)
        .child(status.min_w(0.0).shrink(1.0))
        .child(el().grow(1.0))
        .children(actions)
}

/// Rows with hairlines between them.
fn list(key: &str, cx: &Cx, rows: Vec<El<App>>) -> El<App> {
    let t = cx.theme();
    let mut c = col().key(key).w_full().child(ui::divider(t));
    for r in rows {
        c = c.child(r).child(ui::divider(t));
    }
    c
}

fn status_text(cx: &Cx, key: &str, words: String) -> El<App> {
    text::data_muted(cx.theme(), words.clone())
        .key(key)
        .tooltip(words)
}

// ---- Appearance ---------------------------------------------------------------------------

fn segmented<T: Copy + PartialEq + 'static>(
    app: &App,
    cx: &Cx,
    size: Size,
    label: &str,
    choices: &[(T, &'static str)],
    now: T,
    set: fn(&mut Appearance, T),
) -> El<App> {
    // Keyed by its name: `settings-theme`, `settings-corners`…
    let key = format!("settings-{}", label.to_lowercase());
    let values: Vec<T> = choices.iter().map(|(v, _)| *v).collect();
    let open = app.shell.overflow.as_deref() == Some(key.as_str());
    let menu = key.clone();
    ui::segmented(&key, label, choices.iter().map(|(_, l)| *l))
        .selected(values.iter().position(|v| *v == now))
        .fold(size, open, move |s, o| {
            s.shell.overflow = o.then(|| menu.clone())
        })
        .on_select(move |s: &mut App, a, i| {
            if let Some(&v) = values.get(i) {
                change(s, a, |ap| set(ap, v));
            }
        })
        .build(cx)
}

fn swatches(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let now = app.shell.appearance.look.accent;
    // A swatch's ring is a control's height less the gap round the dot inside it.
    let ring_d = tk.control_h - space::XS;
    let dot_d = ring_d - space::SM;
    let mut r = row()
        .key("settings-accent")
        .role(Role::RadioGroup)
        .label("Accent color")
        .h(tk.control_h)
        .gap(space::XS)
        .align(Align::Center);
    for accent in Accent::ALL {
        let on = accent == now;
        let mut ring = el()
            .key(format!("settings-accent-{}", accent.id()))
            .role(Role::Radio)
            .label(accent.label())
            .selected(on)
            .focusable()
            .focus_ring(t.colors.focus_ring)
            .tooltip(accent.label())
            .size(ring_d, ring_d)
            .radius(ring_d / 2.0)
            .align(Align::Center)
            .justify(Justify::Center)
            .on_press_with(move |s: &mut App, a| change(s, a, |ap| ap.look.accent = accent))
            .child(
                el().size(dot_d, dot_d)
                    .radius(dot_d / 2.0)
                    .fill(accent.swatch()),
            );
        if on {
            ring = ring.border(2.0, t.colors.text_strong);
        }
        r = r.child(ring);
    }
    r
}

fn font_size(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let px = app.shell.appearance.look.font_size;
    let step = move |s: &mut App, a: &mut Act, by: f32| {
        change(s, a, |ap| {
            ap.look.font_size =
                (ap.look.font_size + by).clamp(FONT_SIZE_RANGE.0, FONT_SIZE_RANGE.1);
        });
    };
    ui::controls(
        cx,
        [
            ui::button(cx, "settings-font-default", "Default", Kind::Ghost)
                .disabled(px == BASE_FONT_SIZE)
                .on_press(|s: &mut App, a| change(s, a, |ap| ap.look.font_size = BASE_FONT_SIZE))
                .build(cx),
            ui::icon_button(cx, "settings-font-down", "Smaller", weft::Builtin::Minus)
                .disabled(px <= FONT_SIZE_RANGE.0)
                .on_press(move |s: &mut App, a| step(s, a, -1.0))
                .build(cx),
            text::figure(t, format!("{px} px"))
                .key("settings-font-size")
                .color(t.colors.text_strong)
                .w(space::XXL + space::LG),
            ui::icon_button(cx, "settings-font-up", "Larger", weft::Builtin::Plus)
                .disabled(px >= FONT_SIZE_RANGE.1)
                .on_press(move |s: &mut App, a| step(s, a, 1.0))
                .build(cx),
        ],
    )
}

fn appearance_section(app: &App, cx: &Cx, size: Size) -> El<App> {
    let a = app.shell.appearance;
    let themes: Vec<(ThemePref, &'static str)> =
        ThemePref::ALL.iter().map(|p| (*p, p.label())).collect();
    let look = vec![
        setting(
            "settings-row-theme",
            cx,
            size,
            "Theme",
            "Light or dark, or follow macOS.",
            segmented(app, cx, size, "Theme", &themes, a.theme, |ap, v| {
                ap.theme = v
            }),
        ),
        setting(
            "settings-row-accent",
            cx,
            size,
            "Accent color",
            "The current selection, focus rings and the primary action.",
            swatches(app, cx),
        ),
        setting(
            "settings-row-corners",
            cx,
            size,
            "Corners",
            "How round panes, controls and tags are.",
            segmented(
                app,
                cx,
                size,
                "Corners",
                &CORNERS,
                a.look.corners,
                |ap, v| ap.look.corners = v,
            ),
        ),
        setting(
            "settings-row-font",
            cx,
            size,
            "UI font size",
            "The size every pane, bar and popup draws its words at.",
            font_size(app, cx),
        ),
    ];
    let layout = vec![
        setting(
            "settings-row-layout",
            cx,
            size,
            "Layout",
            "Panes as separate islands, or flush edge to edge.",
            segmented(
                app,
                cx,
                size,
                "Layout",
                &[(Layout::Islands, "Islands"), (Layout::Flush, "Flush")],
                a.layout,
                |ap, v| ap.layout = v,
            ),
        ),
        setting(
            "settings-row-density",
            cx,
            size,
            "Density",
            "The height of controls and the room between them.",
            segmented(
                app,
                cx,
                size,
                "Density",
                &DENSITIES,
                a.look.density,
                |ap, v| ap.look.density = v,
            ),
        ),
        setting(
            "settings-row-tabs",
            cx,
            size,
            "Tabs",
            "Along the top of the window, or in a column at its left.",
            segmented(
                app,
                cx,
                size,
                "Tabs",
                &[(TabsPlace::Top, "Top"), (TabsPlace::Side, "Side")],
                a.tabs,
                |ap, v| ap.tabs = v,
            ),
        ),
        setting(
            "settings-row-status-bar",
            cx,
            size,
            "Status bar",
            "The bar along the window's bottom edge.",
            Switch::new("settings-status-bar", "Status bar")
                .hide_label()
                .on(a.status_bar)
                .on_change(|s: &mut App, act, on| change(s, act, |ap| ap.status_bar = on))
                .build(cx),
        ),
    ];
    groups(
        "settings-appearance",
        cx,
        vec![("Look", look), ("Window", layout)],
    )
}

fn appearance_actions(app: &App, cx: &Cx) -> Option<El<App>> {
    let a = app.shell.appearance;
    Some(footer(
        cx,
        el(),
        vec![
            ui::button(cx, "settings-reset", "Reset appearance", Kind::Quiet)
                .icon(weft::Builtin::Refresh)
                .disabled(a == Appearance::default())
                .on_press(|s: &mut App, act| s.set_appearance(act, Appearance::default()))
                .build(cx),
        ],
    ))
}

// ---- Target -------------------------------------------------------------------------------

fn rule_pattern(spec: &ScopeRuleSpec) -> String {
    let scheme = match spec.protocol {
        ScopeProtocol::Any => "",
        ScopeProtocol::Http => "http://",
        ScopeProtocol::Https => "https://",
    };
    let host = if spec.host_regex {
        format!("/{}/", spec.host)
    } else {
        spec.host.clone()
    };
    let port = spec.port.map_or_else(String::new, |p| format!(":{p}"));
    format!("{scheme}{host}{port}{}", spec.path)
}

fn rules(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let mut list = col().w_full().gap(space::SM);
    for (i, spec) in app.scope.rules.iter().enumerate() {
        let (kind, tone) = match spec.kind {
            ScopeRuleKind::Include => ("Include", Tone::Success),
            ScopeRuleKind::Exclude => ("Exclude", Tone::Danger),
        };
        let pattern = rule_pattern(spec);
        list = list.child(
            row()
                .key(format!("settings-scope-rule-{i}"))
                .w_full()
                .gap(tk.block)
                .align(Align::Center)
                .child(
                    el().w(space::XXL + space::XL + space::SM)
                        .shrink(0.0)
                        .child(ui::tag(cx, kind, tone)),
                )
                .child(
                    text::data(t, pattern.clone())
                        .color(if spec.enabled {
                            t.colors.text_body
                        } else {
                            t.colors.text_faint
                        })
                        .tooltip(pattern)
                        .grow(1.0)
                        .min_w(0.0),
                )
                .child(text::label(
                    t,
                    if spec.enabled { "Enabled" } else { "Disabled" },
                )),
        );
    }
    list
}

fn hosts_field(app: &App, cx: &Cx, deny: bool) -> El<App> {
    let (key, label, value, placeholder) = if deny {
        (
            "settings-scope-deny",
            "Denied hosts",
            &app.scope.deny_text,
            "prod.example.com, billing.target.local",
        )
    } else {
        (
            "settings-scope-allow",
            "Allowed hosts",
            &app.scope.allow_text,
            "127.0.0.1:3000, *.target.local",
        )
    };
    ui::field(cx, key, label, value.clone())
        .placeholder(placeholder)
        .on_change(move |s: &mut App, _, v| {
            if deny {
                s.scope.deny_text = v;
            } else {
                s.scope.allow_text = v;
            }
        })
        .on_submit(|s: &mut App, _| save_scope(s))
        .build(cx)
        .w_full()
}

fn target_section(app: &App, cx: &Cx, size: Size) -> El<App> {
    let s = &app.scope;
    let mut rows = Vec::new();
    if s.passive_only_lock {
        rows.push(setting(
            "settings-scope-lock",
            cx,
            size,
            "Passive-only lock",
            "penta.yaml locks this workspace to passive actions. Saving here keeps the lock.",
            ui::tag(cx, "Locked", Tone::Warning),
        ));
    }
    rows.push(stacked(
        "settings-row-allow",
        cx,
        "Allowed hosts",
        "Comma-separated hosts, ports, or wildcards authorized for active testing.",
        hosts_field(app, cx, false),
    ));
    rows.push(stacked(
        "settings-row-deny",
        cx,
        "Denied hosts",
        "Never contacted, even from your browser. Overrides allowlist rules.",
        hosts_field(app, cx, true),
    ));
    rows.push(setting(
        "settings-row-loopback",
        cx,
        size,
        "Allow loopback target",
        "Permit automated tools to reach 127.0.0.1 for local targets and the Practice Lab.",
        Switch::new("settings-scope-loopback", "Allow loopback target")
            .hide_label()
            .on(s.loopback)
            .on_change(|s: &mut App, _, on| s.scope.loopback = on)
            .build(cx),
    ));
    let record = s.proxy.as_ref().map(|p| p.settings.record_out_of_scope);
    rows.push(setting(
        "settings-row-record",
        cx,
        size,
        "Record out-of-scope traffic",
        "Off: once scope is set, the proxy passes out-of-scope traffic through without recording it. On: History records everything; scope still decides what automated tools may touch.",
        Switch::new("settings-record-out-of-scope", "Record out-of-scope traffic")
            .hide_label()
            .on(record == Some(true))
            .disabled(record.is_none())
            .on_change(|s: &mut App, _, on| set_record_out_of_scope(s, on))
            .build(cx),
    ));
    if !s.rules.is_empty() {
        rows.push(stacked(
            "settings-row-rules",
            cx,
            "Advanced rules",
            "Include and exclude rules by protocol, host, port and path. A save keeps them; edit them in the Penta app.",
            rules(app, cx),
        ));
    }
    list("settings-target", cx, rows)
}

fn scope_actions(app: &App, cx: &Cx) -> Option<El<App>> {
    let t = cx.theme();
    let s = &app.scope;
    let draft = s.draft();
    let dirty = s.dirty();
    Some(footer(
        cx,
        row()
            .gap(space::SM)
            .min_w(0.0)
            .align(Align::Center)
            .child(
                icon(icons::shield_warning())
                    .size(Tokens::of(t).icon)
                    .color(t.colors.text_muted)
                    .el(),
            )
            .child(status_text(
                cx,
                "settings-scope-count",
                format!("{} allowed, {} denied", draft.allow.len(), draft.deny.len()),
            )),
        vec![
            ui::button(cx, "settings-scope-revert", "Revert", Kind::Ghost)
                .disabled(!dirty)
                .on_press(|s: &mut App, _| revert(s))
                .build(cx),
            ui::button(cx, "settings-scope-save", "Save scope", Kind::Primary)
                .loading(s.saving)
                .on_press(|s: &mut App, _| save_scope(s))
                .build(cx),
        ],
    ))
}

// ---- Proxy --------------------------------------------------------------------------------

fn listener_row(app: &App, cx: &Cx, page: &ProxyPage) -> El<App> {
    let s = &app.scope;
    let mut binds = vec![
        (
            LOOPBACK.to_string(),
            "Loopback only (127.0.0.1)".to_string(),
        ),
        (
            ALL_INTERFACES.to_string(),
            "All interfaces (0.0.0.0)".to_string(),
        ),
    ];
    let bind = s.bind_input.trim().to_string();
    if bind != LOOPBACK && bind != ALL_INTERFACES {
        binds.push((bind.clone(), bind.clone()));
    }
    let values: Vec<String> = binds.iter().map(|(v, _)| v.clone()).collect();
    let select = ui::select("settings-bind", "Proxy bind address")
        .options(binds.into_iter().map(|(_, label)| label))
        .selected(values.iter().position(|v| *v == bind))
        .open(s.bind_open)
        .on_open(|s: &mut App, open| s.scope.bind_open = open)
        .on_choose(move |s: &mut App, i| {
            if let Some(v) = values.get(i) {
                s.scope.bind_input = v.clone();
            }
        });
    let running = app.proxy_addr.is_some();
    let mut fields = ui::controls(
        cx,
        [
            select.build(cx),
            ui::field(cx, "settings-port", "Proxy port", s.port_input.clone())
                .placeholder("8788")
                .on_change(|s: &mut App, _, v| s.scope.port_input = v.trim().to_string())
                .on_submit(|s: &mut App, _| save_listener(s))
                .build(cx)
                .w(space::XXL * 2.0 + space::LG),
            ui::tag(
                cx,
                if running { "running" } else { "stopped" },
                if running {
                    Tone::Success
                } else {
                    Tone::Neutral
                },
            )
            .key("settings-proxy-state"),
        ],
    );
    if bind != LOOPBACK && bind != "::1" {
        fields = fields.child(ui::tag(cx, "network", Tone::Warning));
    }
    let restart = running
        && app.proxy_addr.as_deref()
            != Some(&format!(
                "{}:{}",
                page.settings.bind_address, page.settings.port
            ));
    if restart {
        fields = fields.child(ui::tag(cx, "restart to apply", Tone::Warning));
    }
    let controls = controls(cx).child(fields);
    let hint = match &app.proxy_addr {
        Some(addr) => format!("Running on {addr}."),
        None => "Not running. Used the next time the proxy or testing browser starts.".to_string(),
    };
    stacked(
        "settings-row-listener",
        cx,
        "Listener",
        format!(
            "{hint} Keep it on loopback unless another device must send traffic through Penta."
        ),
        controls,
    )
}

fn ca_row(cx: &Cx, page: &ProxyPage) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let fingerprint = page.fingerprint.clone();
    let file = page.settings.ca_file.clone();
    let save_options = |der: bool| SaveOptions {
        title: Some("Export CA certificate".to_string()),
        name: Some(if der {
            "penta-proxy-ca.der".to_string()
        } else {
            "penta-proxy-ca.pem".to_string()
        }),
        extensions: vec![if der { "der" } else { "pem" }.to_string()],
        ..SaveOptions::default()
    };
    let pem = save_options(false);
    let der = save_options(true);
    let body = col()
        .w_full()
        .gap(tk.gap)
        .child(
            row()
                .w_full()
                .gap(tk.gap)
                .align(Align::Center)
                .child(ui::tag(cx, "SHA-256", Tone::Neutral))
                .child(
                    text::data(t, page.fingerprint.as_str())
                        .key("settings-ca-fingerprint")
                        .tooltip(page.fingerprint.as_str())
                        .selectable()
                        .grow(1.0)
                        .min_w(0.0),
                )
                .child(
                    ui::icon_button(cx, "settings-ca-copy", "Copy fingerprint", icons::copy())
                        .on_press(move |s: &mut App, a| {
                            a.copy(fingerprint.clone());
                            s.toast(Tone::Success, "Copied the CA fingerprint.");
                        })
                        .build(cx),
                ),
        )
        .child(ui::controls(
            cx,
            [
                ui::button(cx, "settings-ca-show", "Show certificate file", Kind::Quiet)
                    .icon(icons::folder_2())
                    .on_press(move |_: &mut App, a| a.reveal_in_file_manager(file.clone()))
                    .build(cx),
                ui::button(cx, "settings-export-pem", "Export PEM…", Kind::Ghost)
                    .icon(icons::download())
                    .on_press(move |_: &mut App, act| {
                        act.save_panel("settings-export-ca-pem", pem.clone())
                    })
                    .build(cx),
                ui::button(cx, "settings-export-der", "Export DER…", Kind::Ghost)
                    .icon(icons::download())
                    .on_press(move |_: &mut App, act| {
                        act.save_panel("settings-export-ca-der", der.clone())
                    })
                    .build(cx),
            ],
        ));
    stacked(
        "settings-row-ca",
        cx,
        "CA certificate",
        "Browsers and devices must trust this certificate before Penta can intercept HTTPS. The testing browser trusts it already. Through the proxy, open http://penta/ to download it on any device.",
        body,
    )
}

fn browser_row(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let hint = "The browser Open browser starts, routed through the proxy with the Penta CA trusted. Chrome for Testing and Chromium do not auto-update or ask you to sign in, so runs stay repeatable.";
    let Some(view) = &app.scope.browsers else {
        return stacked(
            "settings-row-browser",
            cx,
            "Testing browser",
            hint,
            text::label(t, "Looking for browsers…"),
        );
    };
    if view.browsers.is_empty() {
        return stacked(
            "settings-row-browser",
            cx,
            "Testing browser",
            hint,
            text::label(t, "No Chrome, Chromium, Edge or Brave found. Install one, or point another browser at the proxy and trust the CA certificate.")
                .key("settings-browser-none")
                .max_lines(3),
        );
    }
    let prefs = view.prefs.clone();
    let chosen = view.chosen().cloned();
    let ids: Vec<String> = std::iter::once(String::new())
        .chain(view.browsers.iter().map(|b| b.id.clone()))
        .collect();
    let first = view.browsers.first().map_or("none", |b| b.name.as_str());
    let p = prefs.clone();
    let choose_ids = ids.clone();
    let select = ui::select("settings-browser", "Testing browser")
        .max_w(240.0)
        .option(format!("Automatic ({first})"))
        .options(view.browsers.iter().map(|b| {
            if b.for_testing {
                format!("{} (testing build)", b.name)
            } else {
                b.name.clone()
            }
        }))
        .selected(ids.iter().position(|id| *id == prefs.browser))
        .open(app.scope.browser_open)
        .on_open(|s: &mut App, open| s.scope.browser_open = open)
        .on_choose(move |s: &mut App, i| {
            let Some(id) = choose_ids.get(i) else { return };
            let has_profile = s
                .scope
                .browsers
                .as_ref()
                .and_then(|v| {
                    v.browsers
                        .iter()
                        .find(|b| b.id == *id)
                        .or_else(|| v.browsers.first())
                })
                .is_some_and(|b| b.user_data_dir.is_some());
            save_browser_prefs(
                s,
                BrowserPrefs {
                    browser: id.clone(),
                    profile_mode: if has_profile {
                        p.profile_mode
                    } else {
                        ProfileMode::Isolated
                    },
                    profile_directory: String::new(),
                },
            );
        });
    let mut pick = row()
        .w_full()
        .gap(tk.gap)
        .align(Align::Center)
        .child(select.build(cx));
    if let Some(b) = &chosen {
        pick = pick.child(
            text::data_muted(t, b.path.as_str())
                .key("settings-browser-path")
                .tooltip(b.path.as_str())
                .grow(1.0)
                .min_w(0.0),
        );
    } else {
        pick = pick.child(el().grow(1.0));
    }
    pick = pick.child(
        ui::icon_button(
            cx,
            "settings-browser-refresh",
            "Look for browsers again",
            weft::Builtin::Refresh,
        )
        .on_press(|s: &mut App, _| load_browsers(s))
        .build(cx),
    );
    let name = chosen.as_ref().map_or("browser", |b| b.name.as_str());
    let personal_ok = chosen.as_ref().is_some_and(|b| b.user_data_dir.is_some());
    let p = prefs.clone();
    let radio = RadioGroup::new(
        "settings-profile",
        "Browser profile",
        [
            Choice::new("Isolated testing profile (recommended)"),
            Choice::new(format!("My {name} profile (logins, cookies, extensions)"))
                .disabled(!personal_ok),
        ],
    )
    .selected(Some(match prefs.profile_mode {
        ProfileMode::Isolated => 0,
        ProfileMode::Personal => 1,
    }))
    .on_select(move |s: &mut App, _, i| {
        let mut next = p.clone();
        next.profile_mode = if i == 1 {
            ProfileMode::Personal
        } else {
            ProfileMode::Isolated
        };
        save_browser_prefs(s, next);
    })
    .build(cx);
    let mut body = col().w_full().gap(tk.block).child(pick).child(radio);
    if prefs.profile_mode == ProfileMode::Personal
        && let Some(b) = &chosen
    {
        let mut line = row().w_full().gap(tk.gap).align(Align::Center);
        if b.profiles.len() > 1 {
            let dirs: Vec<String> = b.profiles.iter().map(|p| p.directory.clone()).collect();
            let now = if prefs.profile_directory.is_empty() {
                "Default".to_string()
            } else {
                prefs.profile_directory.clone()
            };
            let p = prefs.clone();
            let at = dirs.iter().position(|d| *d == now);
            line = line.child(
                ui::select("settings-profile-dir", "Profile")
                    .options(b.profiles.iter().map(|p| p.name.clone()))
                    .selected(at)
                    .open(app.scope.profile_open)
                    .on_open(|s: &mut App, open| s.scope.profile_open = open)
                    .on_choose(move |s: &mut App, i| {
                        if let Some(dir) = dirs.get(i) {
                            let mut next = p.clone();
                            next.profile_directory = dir.clone();
                            save_browser_prefs(s, next);
                        }
                    })
                    .build(cx),
            );
        }
        let note = if b.running {
            line = line.child(ui::tag(cx, "running", Tone::Warning));
            format!(
                "Quit {0} completely (⌘Q) before opening the testing browser: a running {0} ignores the proxy settings.",
                b.name
            )
        } else {
            format!(
                "Your real profile sends its own background traffic (sync, extensions) through the proxy too. Quit {} before each launch.",
                b.name
            )
        };
        line = line.child(text::label(t, note).max_lines(3).grow(1.0).min_w(0.0));
        body = body.child(line);
    }
    stacked("settings-row-browser", cx, "Testing browser", hint, body)
}

// ---- Sections -----------------------------------------------------------------------------

fn general_section(app: &App, cx: &Cx, _size: Size) -> El<App> {
    groups(
        "settings-general",
        cx,
        vec![("Browser", vec![browser_row(app, cx)])],
    )
}

fn proxy_section(app: &App, cx: &Cx, _size: Size) -> El<App> {
    let t = cx.theme();
    let s = &app.scope;
    let listener = match (&s.proxy, &s.proxy_error) {
        (Some(page), _) => vec![listener_row(app, cx, page), ca_row(cx, page)],
        (None, Some(err)) => vec![
            row()
                .w_full()
                .pad_xy(0.0, Tokens::of(t).block)
                .gap(Tokens::of(t).gap)
                .align(Align::Center)
                .child(
                    text::label(t, format!("The proxy settings could not be read: {err}"))
                        .key("settings-proxy-error")
                        .color(t.colors.danger)
                        .max_lines(3)
                        .grow(1.0)
                        .min_w(0.0),
                )
                .child(
                    ui::button(cx, "settings-proxy-retry", "Try again", Kind::Quiet)
                        .on_press(|s: &mut App, _| load_proxy(s))
                        .build(cx),
                ),
        ],
        (None, None) => {
            vec![text::label(t, "Reading the proxy settings…").key("settings-proxy-loading")]
        }
    };
    let mut sections = vec![
        ("Recording proxy", listener),
        ("SOCKS5", vec![workspace_page::socks5_section(app, cx)]),
        (
            "Assessment identity",
            vec![workspace_page::identity_section(app, cx)],
        ),
    ];
    if let Some(page) = s.proxy.as_ref().filter(|p| blocks_start(&p.advanced)) {
        sections.push(("Saved by the Penta app", penta_app_rows(cx, page)));
    }
    groups("settings-proxy", cx, sections)
}

/// Whether a saved listener field this app does not apply keeps it from starting the proxy
/// (`host::unapplied_settings`).
fn blocks_start(a: &crate::shell::host::Advanced) -> bool {
    !a.tls_passthrough.is_empty()
        || a.invisible_tls_port != 443
        || a.upstream_rules.iter().any(|r| r.starts_with("on"))
}

/// The listener fields the Penta app saved and this app cannot apply, read-only: while one is
/// set, start the proxy from the Penta app or change it there.
fn penta_app_rows(cx: &Cx, page: &ProxyPage) -> Vec<El<App>> {
    let t = cx.theme();
    let a = &page.advanced;
    let value = |key: &str, words: String| text::data(t, words).key(key).max_lines(8).selectable();
    let list_of = |items: &[String]| {
        if items.is_empty() {
            "None".to_string()
        } else {
            items.join("\n")
        }
    };
    let why = "This app cannot apply it, so it will not start the proxy while it is set. Change it in the Penta app.";
    vec![
        stacked(
            "settings-adv-passthrough",
            cx,
            "TLS pass-through",
            format!("Hosts tunneled without interception or recording. {why}"),
            value(
                "settings-adv-passthrough-value",
                list_of(&a.tls_passthrough),
            ),
        ),
        stacked(
            "settings-adv-invisible",
            cx,
            "Invisible TLS target port",
            format!(
                "Where a TLS client that connects straight to the listener goes; 443 is the default. {why}"
            ),
            value(
                "settings-adv-invisible-value",
                a.invisible_tls_port.to_string(),
            ),
        ),
        stacked(
            "settings-adv-upstream",
            cx,
            "Upstream proxy rules",
            format!(
                "The first enabled rule whose destination matches routes the connection. {why}"
            ),
            value("settings-adv-upstream-value", list_of(&a.upstream_rules)),
        ),
    ]
}

/// One Save for the listener (applies at the next proxy start) and the Assessment identity.
fn proxy_actions(app: &App, cx: &Cx) -> Option<El<App>> {
    let s = &app.scope;
    let listener = s.listener_dirty();
    let identity = s.workspace_page.identity_dirty();
    let dirty = listener || identity;
    Some(footer(
        cx,
        status_text(
            cx,
            "settings-proxy-status",
            if dirty { "Unsaved changes" } else { "Saved" }.to_string(),
        ),
        vec![
            ui::button(cx, "settings-proxy-save", "Save", Kind::Primary)
                .disabled(!dirty)
                .loading(s.workspace_page.identity_saving)
                .on_press(|s: &mut App, _| {
                    if s.scope.listener_dirty() {
                        save_listener(s);
                    }
                    workspace_page::save_identity(s);
                })
                .build(cx),
        ],
    ))
}

fn agents_section(app: &App, cx: &Cx, size: Size) -> El<App> {
    let models = agent_page::model_rows(app, cx, size).unwrap_or_else(|| {
        vec![text::label(cx.theme(), "Reading the agent settings…").key("settings-agent-loading")]
    });
    groups(
        "settings-agents",
        cx,
        vec![
            ("Models", models),
            ("Credentials", vec![workspace_page::vault_section(app, cx)]),
            (
                "Safety",
                vec![
                    workspace_page::noise_section(app, cx, size),
                    workspace_page::approval_rules_section(app, cx),
                ],
            ),
        ],
    )
}

fn advanced_section(app: &App, cx: &Cx, _size: Size) -> El<App> {
    groups(
        "settings-advanced",
        cx,
        vec![
            ("REST API", vec![workspace_page::rest_api_section(app, cx)]),
            ("Storage", vec![workspace_page::storage_section(app, cx)]),
        ],
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::sync::Arc;

    use penta_core::{BlobStore, WorkspaceStore};
    use penta_policy::NoiseProfile;
    use penta_pty::PtyConfig;
    use weft::{CornerStyle, Density, Runtime, Scheme};

    use super::prefs::{
        TERMINAL_PREFS_KV, TerminalPrefs, load_noise_profile, save_kv_json, save_noise_profile,
    };
    use super::{Hit, Section, hits, hosts_in, open_section, shown, terminal_launch};
    use crate::App;
    use crate::backend::approval_gate;
    use crate::backend::workspace_catalog::create_workspace_dir;
    use crate::host::Host;
    use crate::shell::appearance::{Appearance, Layout, TabsPlace, ThemePref};
    use crate::theme::Accent;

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

    // ---- The popup -------------------------------------------------------------------------

    #[test]
    fn the_popup_opens_centred_fits_small_windows_and_escape_closes_it() {
        for size in [(900.0, 600.0), (1512.0, 949.0)] {
            let (_dir, mut rt) = window(size);
            assert!(rt.rect_of("settings-popup").is_none());
            open_on(&mut rt, Section::Appearance);
            let p = rt.rect_of("settings-popup").expect("the popup is open");
            assert!(p.x >= super::PANEL_MARGIN - 0.5 && p.y >= super::PANEL_MARGIN - 0.5);
            assert!(p.x + p.w <= size.0 - super::PANEL_MARGIN + 0.5);
            assert!(p.y + p.h <= size.1 - super::PANEL_MARGIN + 0.5);
            assert!(
                ((p.x + p.w / 2.0) - size.0 / 2.0).abs() < 1.0,
                "centred across"
            );
            assert!(
                ((p.y + p.h / 2.0) - size.1 / 2.0).abs() < 1.0,
                "centred down"
            );
            let nav = rt.rect_of("settings-nav").unwrap();
            assert_eq!(nav.w, super::NAV_W);
            assert!(rt.rect_of("settings-nav-advanced").is_some());
            // The close button sits as far from the panel's top as from its side.
            let close = rt.rect_of("settings-close").unwrap();
            let top = close.y - p.y;
            let side = p.x + p.w - (close.x + close.w);
            assert!(
                (top - side).abs() < 0.5,
                "close inset {top} from the top, {side} from the side"
            );
            let focus = rt.focused().map(|k| k.as_str().to_string());
            assert!(
                focus
                    .as_deref()
                    .is_some_and(|k| k.starts_with("settings-search")),
                "the search takes the focus: {focus:?}"
            );
            rt.key_down(&weft::KeyEvent::new("Escape"));
            assert!(!rt.state().scope.open, "Escape closes it");
        }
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
        rt.press_at(1.0, 1.0);
        assert!(!rt.state().scope.open, "a press outside closes it");
    }

    #[test]
    fn the_search_finds_sections_and_settings_by_name() {
        assert_eq!(
            hits("CORN"),
            vec![Hit {
                section: Section::Appearance,
                setting: Some("Corners"),
            }]
        );
        let proxy = hits("proxy");
        assert!(proxy.contains(&Hit {
            section: Section::Proxy,
            setting: None,
        }));
        assert!(proxy.iter().any(|h| h.setting == Some("SOCKS5 proxy")));
        assert!(hits("plaid").is_empty());
        assert!(hits("  ").is_empty());

        let mut s = super::State {
            section: Section::Keyboard,
            query: "shell".into(),
            ..super::State::default()
        };
        assert_eq!(
            shown(&s),
            Some(Section::Terminal),
            "the first hit's section"
        );
        s.query = "plaid".into();
        assert_eq!(shown(&s), None);
        s.query.clear();
        assert_eq!(shown(&s), Some(Section::Keyboard));
    }

    // ---- Appearance takes effect -------------------------------------------------------------

    #[test]
    fn corners_change_islands_controls_and_tags() {
        let (_dir, mut rt) = window((1280.0, 800.0));
        let mut seen = Vec::new();
        for corners in [CornerStyle::Sharp, CornerStyle::Soft, CornerStyle::Round] {
            appearance(&mut rt, |a| a.look.corners = corners);
            open_on(&mut rt, Section::Proxy);
            seen.push((
                radius(&mut rt, ISLAND),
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
        appearance(&mut rt, |a| a.look.accent = Accent::Rose);
        let rose = drawn(&mut rt, ISLAND, "Border");
        appearance(&mut rt, |a| a.look.accent = Accent::Emerald);
        assert_ne!(drawn(&mut rt, ISLAND, "Border"), rose);
    }

    #[test]
    fn flush_layout_takes_the_gaps_and_corners_away() {
        let (_dir, mut rt) = window((1280.0, 800.0));
        appearance(&mut rt, |a| a.layout = Layout::Islands);
        let islands = rt.rect_of(ISLAND).unwrap();
        assert!(radius(&mut rt, ISLAND) > 0.0);
        appearance(&mut rt, |a| a.layout = Layout::Flush);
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

    // ---- Settings that reach the app ---------------------------------------------------------

    #[test]
    fn the_saved_shell_reaches_a_new_terminal() {
        let store = WorkspaceStore::open_in_memory().unwrap();
        let mut cfg = PtyConfig::for_workspace(std::env::temp_dir(), None);
        terminal_launch(&store, &mut cfg).unwrap();
        assert!(cfg.shell.is_none(), "no setting: the login shell");

        let prefs = TerminalPrefs {
            shell: "/bin/sh -l".into(),
        };
        save_kv_json(&store, TERMINAL_PREFS_KV, &prefs).unwrap();
        terminal_launch(&store, &mut cfg).unwrap();
        let launch = cfg.shell.as_ref().expect("the saved shell");
        assert_eq!(launch.program, std::path::Path::new("/bin/sh"));

        let bad = TerminalPrefs {
            shell: "/nonexistent/penta-missing-shell".into(),
        };
        save_kv_json(&store, TERMINAL_PREFS_KV, &bad).unwrap();
        assert!(terminal_launch(&store, &mut cfg).is_err());
    }

    #[test]
    fn a_shell_saved_by_an_earlier_build_still_starts_terminals() {
        let store = WorkspaceStore::open_in_memory().unwrap();
        store
            .set_kv("weft_general_prefs", r#"{"shell":"/bin/sh -l"}"#, 1)
            .unwrap();
        let mut cfg = PtyConfig::for_workspace(std::env::temp_dir(), None);
        terminal_launch(&store, &mut cfg).unwrap();
        let launch = cfg.shell.as_ref().expect("the earlier shell");
        assert_eq!(launch.program, std::path::Path::new("/bin/sh"));
        assert_eq!(
            super::prefs::load_terminal_prefs(&store).unwrap().shell,
            "/bin/sh -l"
        );

        // A save made here, even an empty one (the login shell), wins.
        save_kv_json(&store, TERMINAL_PREFS_KV, &TerminalPrefs::default()).unwrap();
        terminal_launch(&store, &mut cfg).unwrap();
        assert!(cfg.shell.is_none());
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
    fn typed_hosts_split_at_commas_and_spaces_and_lose_repeats() {
        assert_eq!(
            hosts_in(" API.example, new.example\n*.shop.example api.example ,"),
            vec!["api.example", "new.example", "*.shop.example"]
        );
        assert!(hosts_in(" , ").is_empty());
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
            .put(b"unreferenced payload bytes")
            .expect("put orphan");
        assert!(blobs.get(&orphan).is_ok());
        let report = store.verify_workspace_integrity(&blobs).expect("verify");
        assert!(report.missing_or_corrupt.is_empty());
        let referenced = store.referenced_blob_hashes().expect("refs");
        let gc = blobs.gc_unreferenced(&referenced).expect("gc");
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

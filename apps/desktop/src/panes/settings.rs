//! Settings: a centred popup over the window (`open`, `overlay`). A nav down its left side
//! lists the sections and a search that filters the rows of every section by name and words;
//! the open section's groups sit beside it, each row a name and a line on what it does at the
//! start and its control at the end ([`page`]). A panel too narrow for the nav folds it into a
//! select above.
//!
//! Every setting shown changes the running app. The sections are one table ([`SPECS`]): a
//! section is a [`Section`] variant, its entry, and the fn that makes its groups.

mod advanced;
mod agent_page;
mod agents;
mod appearance;
mod assistant;
mod general;
mod hosts;
mod keyboard;
mod layout;
mod logs;
mod monitoring;
mod network;
mod page;
mod prefs;
mod rendering;
mod sessions;
mod target;
mod workbench;
mod workspace_page;

use penta_core::WorkspaceStore;
use penta_pty::PtyConfig;
use weft::motion::{Motion, Transition};
use weft::{
    Act, Align, Cx, Edges, El, Icon, Placement, Role, col, el, icon, overlay as layer, row,
};

use self::page::Group;
use crate::App;
use crate::shell::appearance::Appearance;
use crate::shell::browser::BrowserView;
use crate::shell::host::ProxyPage;
use crate::shell::icons;
use crate::ui::{self, FadeScroll, Size, Tokens, space, text};

/// The popup's size when the window has the room.
const PANEL: (f32, f32) = (880.0, 620.0);
/// The popup keeps this far from the window's edges.
const PANEL_MARGIN: f32 = space::XL;
/// The nav down the panel's side.
const NAV_W: f32 = 220.0;
/// Below this width the nav folds into a select above the section.
const FOLD_W: f32 = 640.0;

/// A section of Settings, in nav order.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Section {
    #[default]
    General,
    Appearance,
    Layout,
    Rendering,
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
    icon: fn() -> Icon,
    /// Reads what the section shows and is not read yet.
    load: fn(&mut App),
    /// Its groups of rows at a width class.
    groups: fn(&App, &Cx, Size) -> Vec<Group>,
    /// Its actions (a status, then Save and the like), pinned under the rows.
    actions: fn(&App, &Cx) -> Option<El<App>>,
}

/// The sections, in [`Section`]'s order.
const SPECS: [Spec; 15] = [
    Spec {
        id: "general",
        label: "General",
        icon: icons::settings,
        load: general::load,
        groups: general::groups,
        actions: |_, _| None,
    },
    Spec {
        id: "appearance",
        label: "Appearance",
        icon: icons::palette,
        load: |_| {},
        groups: appearance::groups,
        actions: appearance::actions,
    },
    Spec {
        id: "layout",
        label: "Layout",
        icon: || weft::Builtin::Layout.icon(),
        load: layout::load,
        groups: layout::groups,
        actions: layout::actions,
    },
    Spec {
        id: "rendering",
        label: "Rendering",
        icon: || weft::Builtin::Sliders.icon(),
        load: rendering::load,
        groups: rendering::groups,
        actions: rendering::actions,
    },
    Spec {
        id: "sessions",
        label: "Sessions",
        icon: || weft::Builtin::Layers.icon(),
        load: sessions::load,
        groups: sessions::groups,
        actions: sessions::actions,
    },
    Spec {
        id: "hosts",
        label: "Hosts",
        icon: || weft::Builtin::Monitor.icon(),
        load: hosts::load,
        groups: hosts::groups,
        actions: hosts::actions,
    },
    Spec {
        id: "proxy",
        label: "Proxy and TLS",
        icon: icons::global,
        load: network::load,
        groups: network::groups,
        actions: network::actions,
    },
    Spec {
        id: "scope",
        label: "Target scope",
        icon: icons::target,
        load: target::load,
        groups: target::groups,
        actions: target::actions,
    },
    Spec {
        id: "agents",
        label: "Agents",
        icon: || weft::Builtin::Bot.icon(),
        load: agents::load,
        groups: agents::groups,
        actions: agents::actions,
    },
    Spec {
        id: "assistant",
        label: "Assistant",
        icon: || weft::Builtin::Shield.icon(),
        load: assistant::load,
        groups: assistant::groups,
        actions: assistant::actions,
    },
    Spec {
        id: "terminal",
        label: "Terminal",
        icon: || weft::Builtin::SquareTerminal.icon(),
        load: workbench::load_terminal_section,
        groups: workbench::terminal_groups,
        actions: workbench::terminal_actions,
    },
    Spec {
        id: "keyboard",
        label: "Keyboard",
        icon: || weft::Builtin::CommandKey.icon(),
        load: keyboard::load,
        groups: keyboard::groups,
        actions: keyboard::actions,
    },
    Spec {
        id: "logs",
        label: "Logs",
        icon: || weft::Builtin::Info.icon(),
        load: logs::load,
        groups: logs::groups,
        actions: logs::actions,
    },
    Spec {
        id: "monitoring",
        label: "Monitoring",
        icon: || weft::Builtin::ChartLine.icon(),
        load: monitoring::load,
        groups: monitoring::groups,
        actions: monitoring::actions,
    },
    Spec {
        id: "advanced",
        label: "Advanced",
        icon: || weft::Builtin::Blocks.icon(),
        load: advanced::load,
        groups: advanced::groups,
        actions: |_, _| None,
    },
];

impl Section {
    pub const ALL: [Section; 15] = [
        Section::General,
        Section::Appearance,
        Section::Layout,
        Section::Rendering,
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

    pub fn label(self) -> &'static str {
        self.spec().label
    }

    pub fn icon(self) -> Icon {
        (self.spec().icon)()
    }
}

/// What the search finds: each section with rows that match, with just those groups and rows.
/// Empty for an empty query. Rows do not depend on the width, so any class finds the same.
fn results(app: &App, cx: &Cx, size: Size) -> Vec<(Section, Vec<Group>)> {
    let terms = page::terms(&app.scope.query);
    if terms.is_empty() {
        return Vec::new();
    }
    Section::ALL
        .into_iter()
        .filter_map(|section| {
            let found = page::filtered((section.spec().groups)(app, cx, size), &terms);
            (page::count(&found) > 0).then_some((section, found))
        })
        .collect()
}

/// The section on screen while a search is typed: the chosen one if the search finds rows in
/// it, else the first the search finds. `None` when it finds nothing.
fn shown_in(found: &[(Section, Vec<Group>)], chosen: Section) -> Option<Section> {
    found
        .iter()
        .find(|(s, _)| *s == chosen)
        .or_else(|| found.first())
        .map(|(s, _)| *s)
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
    /// The listener and CA.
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

/// The Terminal section's shell, put on a new terminal's `cfg`: an empty setting keeps the
/// login shell. An unreadable setting or a shell that is not there is an error.
pub fn terminal_launch(store: &WorkspaceStore, cfg: &mut PtyConfig) -> Result<(), String> {
    let saved = prefs::load_terminal_prefs(store)?;
    cfg.shell = penta_pty::resolve_shell_setting(&saved.shell).map_err(|e| e.to_string())?;
    cfg.native_prompt = saved.native_prompt;
    Ok(())
}

/// Whether selecting text in a terminal copies it. An unreadable setting is off.
pub fn terminal_copy_on_select(store: &WorkspaceStore) -> bool {
    prefs::load_terminal_prefs(store).is_ok_and(|p| p.copy_on_select)
}

/// The Terminal section's scrollback: the rows a new terminal keeps. An unreadable setting
/// keeps the default.
pub fn terminal_scrollback(store: &WorkspaceStore) -> usize {
    prefs::load_terminal_prefs(store).map_or(crate::panes::terminal::SCROLLBACK_ROWS, |p| {
        p.scrollback_rows()
    })
}

pub use self::network::on_file_choice;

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
    let found = results(app, cx, size);
    let section = if app.scope.searching() {
        shown_in(&found, app.scope.section)
    } else {
        Some(app.scope.section)
    };
    let counts: Vec<(Section, usize)> = found.iter().map(|(s, g)| (*s, page::count(g))).collect();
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
        }
        None => ui::empty_state(
            cx,
            "settings-search-empty",
            "No settings match",
            Some("Try another name, or clear the search."),
            None,
        ),
    };
    let scroll = col()
        .w_full()
        .grow(1.0)
        .h(0.0)
        .min_h(0.0)
        .fade_scroll_y(cx, "settings-scroll", ui::Surface::Island)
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
        Some(bar) => content.child(bar),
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
            .child(nav(app, cx, &counts))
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

/// The nav: the search, then the sections; while a search is typed, the sections that hold
/// rows it finds, each with how many.
fn nav(app: &App, cx: &Cx, counts: &[(Section, usize)]) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let s = &app.scope;
    let current = if s.searching() {
        shown_in_counts(counts, s.section)
    } else {
        Some(s.section)
    };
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
        .radius(tk.radius.control)
        .fill(ui::color::well(t))
        .child(el().w_full().pad_xy(space::SM, 0.0).child(search))
        .child(el().h(tk.block - space::XXS));
    if !s.searching() {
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
        return list.fade_scroll_y(cx, "settings-nav", ui::Surface::Well);
    }
    if counts.is_empty() {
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
    for (section, n) in counts {
        list = list.child(nav_row(
            cx,
            format!("settings-nav-{}", section.id()),
            section.icon(),
            section.label(),
            Some(&n.to_string()),
            current == Some(*section),
            *section,
        ));
    }
    list.fade_scroll_y(cx, "settings-nav", ui::Surface::Well)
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
    use super::{Section, load, open_section, terminal_launch};
    use crate::App;
    use crate::backend::approval_gate;
    use crate::backend::workspace_catalog::create_workspace_dir;
    use crate::host::Host;
    use crate::shell::appearance::{Appearance, TabsPlace, ThemePref};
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

    /// The Surfaces look: panes as islands with gaps, rounded corners and a focus edge.
    fn surfaces(rt: &mut Runtime<App>) {
        appearance(rt, |a| a.look.parts = crate::ui::Parts::Surfaces);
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
        assert!(rt.rect_of("settings-search-none").is_some());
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
        assert_eq!(chosen, Some(crate::ui::Parts::Surfaces));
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
        appearance(&mut rt, |a| a.look.parts = crate::ui::Parts::Surfaces);
        let islands = rt.rect_of(ISLAND).unwrap();
        assert!(radius(&mut rt, ISLAND) > 0.0);
        appearance(&mut rt, |a| a.look.parts = crate::ui::Parts::Lines);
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
        assert!(rt.rect_of(bar).is_none());
        assert!(rt.rect_of(close).is_none());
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
        let (_dir, mut rt) = window((1512.0, 949.0));
        open_on(&mut rt, Section::Scope);
        let settings = drawn_text(&mut rt);
        rt.update(|app, act| {
            super::close(app);
            app.open_in_new_tab(act, crate::panes::Pane::Scope);
        });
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
            let mut config = penta_agent::AutonomousConfig::new("t");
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
        let store = WorkspaceStore::open_in_memory().unwrap();
        let mut cfg = PtyConfig::for_workspace(std::env::temp_dir(), None);
        terminal_launch(&store, &mut cfg).unwrap();
        assert!(cfg.shell.is_none(), "no setting: the login shell");

        let prefs = TerminalPrefs {
            shell: "/bin/sh -l".into(),
            ..TerminalPrefs::default()
        };
        save_kv_json(&store, TERMINAL_PREFS_KV, &prefs).unwrap();
        terminal_launch(&store, &mut cfg).unwrap();
        let launch = cfg.shell.as_ref().expect("the saved shell");
        assert_eq!(launch.program, std::path::Path::new("/bin/sh"));

        let bad = TerminalPrefs {
            shell: "/nonexistent/penta-missing-shell".into(),
            ..TerminalPrefs::default()
        };
        save_kv_json(&store, TERMINAL_PREFS_KV, &bad).unwrap();
        assert!(terminal_launch(&store, &mut cfg).is_err());
    }

    #[test]
    fn the_saved_scrollback_sets_how_many_lines_a_new_terminal_keeps() {
        use crate::panes::terminal::SCROLLBACK_ROWS;
        let store = WorkspaceStore::open_in_memory().unwrap();
        assert_eq!(super::terminal_scrollback(&store), SCROLLBACK_ROWS);

        // A blob from before the setting existed has no scrollback and keeps the default.
        store
            .set_kv(TERMINAL_PREFS_KV, r#"{"shell":"/bin/sh -l"}"#, 1)
            .unwrap();
        assert_eq!(super::terminal_scrollback(&store), SCROLLBACK_ROWS);

        let prefs = TerminalPrefs {
            scrollback: 300,
            ..TerminalPrefs::default()
        };
        save_kv_json(&store, TERMINAL_PREFS_KV, &prefs).unwrap();
        let rows = super::terminal_scrollback(&store);
        assert_eq!(rows, 300);

        for (blob, want) in [
            (
                r#"{"shell":"","scrollback":18446744073709551615}"#,
                super::prefs::SCROLLBACK_RANGE.1,
            ),
            (
                r#"{"shell":"","scrollback":0}"#,
                super::prefs::SCROLLBACK_RANGE.0,
            ),
        ] {
            store.set_kv(TERMINAL_PREFS_KV, blob, 2).unwrap();
            let loaded = super::prefs::load_terminal_prefs(&store).unwrap();
            assert_eq!(loaded.scrollback, want, "{blob}");
            let mut stepped = usize::MAX;
            super::page::nudge(&mut stepped, true, 1_000, super::prefs::SCROLLBACK_RANGE);
            assert_eq!(stepped, super::prefs::SCROLLBACK_RANGE.1);
            stepped = 0;
            super::page::nudge(&mut stepped, false, 1_000, super::prefs::SCROLLBACK_RANGE);
            assert_eq!(stepped, super::prefs::SCROLLBACK_RANGE.0);
        }

        let wild = TerminalPrefs {
            scrollback: 3,
            ..TerminalPrefs::default()
        };
        save_kv_json(&store, TERMINAL_PREFS_KV, &wild).unwrap();
        assert_eq!(
            super::terminal_scrollback(&store),
            super::prefs::SCROLLBACK_RANGE.0
        );
    }

    #[test]
    fn the_prompt_and_copy_switches_are_read_back() {
        let store = WorkspaceStore::open_in_memory().unwrap();
        let mut cfg = PtyConfig::for_workspace(std::env::temp_dir(), None);
        assert!(!super::terminal_copy_on_select(&store), "off until chosen");
        terminal_launch(&store, &mut cfg).unwrap();
        assert!(cfg.native_prompt, "on until turned off");

        // A blob from before these switches keeps both defaults.
        store
            .set_kv(TERMINAL_PREFS_KV, r#"{"shell":""}"#, 1)
            .unwrap();
        terminal_launch(&store, &mut cfg).unwrap();
        assert!(cfg.native_prompt && !super::terminal_copy_on_select(&store));

        let flipped = TerminalPrefs {
            native_prompt: false,
            copy_on_select: true,
            ..TerminalPrefs::default()
        };
        save_kv_json(&store, TERMINAL_PREFS_KV, &flipped).unwrap();
        terminal_launch(&store, &mut cfg).unwrap();
        assert!(!cfg.native_prompt);
        assert!(super::terminal_copy_on_select(&store));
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
            .put(b"unreferenced payload bytes", &penta_core::blobs::pin())
            .expect("put orphan");
        assert!(blobs.get(&orphan).is_ok());
        let report = store.verify_workspace_integrity(&blobs).expect("verify");
        assert!(report.missing_or_corrupt.is_empty());
        // Written before the grace window, so the clean-up may take it.
        let written = std::time::SystemTime::now() - 2 * penta_core::blobs::BLOB_REMOVAL_GRACE;
        std::fs::File::open(dir.path().join("blobs").join(&orphan[..2]).join(&orphan))
            .and_then(|f| f.set_modified(written))
            .expect("backdate orphan");
        let gate = penta_core::blobs::removal_gate();
        let referenced = store.referenced_blob_hashes().expect("refs");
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

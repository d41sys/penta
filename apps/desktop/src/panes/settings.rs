//! Settings, as React's `SettingsShell`: the pages down the side, the open page beside them
//! with its eyebrow, title and a list of rows. A wide pane lists the pages by name, a regular one in an
//! icon rail, a compact one in a menu above the page. All 9 pages are wired:
//! General, Appearance, Terminal, Keyboard, Programs (Workbench) and Target, Proxy, Agent & AI,
//! Workspace (Engagement).
//!
//! Target follows the Tauri app's Settings › Target (`update_scope_config`): the host lists and
//! the loopback switch are saved together; the passive-only lock and the advanced rules are kept
//! by a save and shown as they are. Proxy edits the listener's bind address and port, shows the
//! CA and picks the testing browser; the listener fields the Weft app cannot apply are shown
//! read-only under Advanced.

mod agent_page;
mod prefs;
mod workbench;
mod workspace_page;

use penta_core::{EventKind, WorkspaceEvent};
use penta_policy::{ScopeProtocol, ScopeRuleKind, ScopeRuleSpec};
use weft::kit::{Choice, Dialog, RadioGroup, Switch, Tone};
use weft::{
    Act, Align, Cx, Edges, El, Family, FileChoice, Icon, Justify, Role, SaveOptions, col, el, icon,
    row, wrap_row,
};

use crate::App;
use crate::panes::Pane;
use crate::shell::appearance::{Appearance, CORNERS, DENSITIES, Layout, TabsPlace, ThemePref};
use crate::shell::browser::{BrowserPrefs, BrowserView, ProfileMode};
use crate::shell::host::ProxyPage;
use crate::shell::icons;
use crate::theme::{Accent, BASE_FONT_SIZE, FONT_SIZE_RANGE};
use crate::ui::{self, Item, Kind, Size, Tokens, space, text};

/// The page list of a wide pane.
const NAV_W: f32 = 208.0;
/// The icon rail of a regular pane: a 32 px link between two 8 px margins, so its icon sits on
/// the pane inset.
const RAIL_W: f32 = 48.0;
/// The page column's widest.
const PAGE_MAX_W: f32 = 720.0;
/// The words of a row beside its control never get narrower than this.
const META_MIN_W: f32 = 200.0;
const LOOPBACK: &str = "127.0.0.1";
const ALL_INTERFACES: &str = "0.0.0.0";

/// All 9 pages of React's `SETTINGS_TABS`, with their group.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Page {
    General,
    #[default]
    Appearance,
    Terminal,
    Keyboard,
    Programs,
    Target,
    Proxy,
    Agent,
    Workspace,
}

impl Page {
    const ALL: [Page; 9] = [
        Page::General,
        Page::Appearance,
        Page::Terminal,
        Page::Keyboard,
        Page::Programs,
        Page::Target,
        Page::Proxy,
        Page::Agent,
        Page::Workspace,
    ];

    fn id(self) -> &'static str {
        match self {
            Page::General => "general",
            Page::Appearance => "appearance",
            Page::Terminal => "terminal",
            Page::Keyboard => "keyboard",
            Page::Programs => "programs",
            Page::Target => "target",
            Page::Proxy => "proxy",
            Page::Agent => "agent",
            Page::Workspace => "workspace",
        }
    }

    fn label(self) -> &'static str {
        match self {
            Page::General => "General",
            Page::Appearance => "Appearance",
            Page::Terminal => "Terminal",
            Page::Keyboard => "Keyboard",
            Page::Programs => "Programs",
            Page::Target => "Target",
            Page::Proxy => "Proxy",
            Page::Agent => "Agent & AI",
            Page::Workspace => "Workspace",
        }
    }

    fn icon(self) -> Icon {
        match self {
            Page::General => icons::settings(),
            Page::Appearance => icons::palette(),
            Page::Terminal => weft::Builtin::SquareTerminal.icon(),
            Page::Keyboard => weft::Builtin::CommandKey.icon(),
            Page::Programs => weft::Builtin::Blocks.icon(),
            Page::Target => icons::target(),
            Page::Proxy => icons::global(),
            Page::Agent => weft::Builtin::Bot.icon(),
            Page::Workspace => weft::Builtin::Shield.icon(),
        }
    }

    fn group(self) -> &'static str {
        match self {
            Page::General | Page::Appearance | Page::Terminal | Page::Keyboard | Page::Programs => {
                "Workbench"
            }
            Page::Target | Page::Proxy | Page::Agent | Page::Workspace => "Engagement",
        }
    }

    /// The page's place in React's full list, for the eyebrow.
    fn number(self) -> u8 {
        match self {
            Page::General => 1,
            Page::Appearance => 2,
            Page::Terminal => 3,
            Page::Keyboard => 4,
            Page::Programs => 5,
            Page::Target => 6,
            Page::Proxy => 7,
            Page::Agent => 8,
            Page::Workspace => 9,
        }
    }

    /// The page's section head: a title when it does not repeat the page's, and what it is.
    fn section(self) -> (Option<&'static str>, &'static str) {
        match self {
            Page::General => (
                None,
                "Shell launch command, default start folder, close confirmation, and clipboard or link behavior.",
            ),
            Page::Appearance => (
                None,
                "Customize window chrome, accent and spacing density. Changes apply immediately and persist across restarts.",
            ),
            Page::Terminal => (
                None,
                "PTY typography, scrollback retention, cursor styling, paste safety guards, and shell integration.",
            ),
            Page::Keyboard => (
                None,
                "Global desktop hotkey preference and the full reference of workspace keyboard shortcuts.",
            ),
            Page::Programs => (
                Some("Program surfaces"),
                "Display preferences for AI chat transcripts, reasoning folds, diffs, and code blocks.",
            ),
            Page::Target => (
                Some("Target scope"),
                "In-scope hosts are recorded and intercepted. Out-of-scope traffic from your browser passes through untouched. Leave the allowlist empty to record everything. Scanners and other automated tools only touch in-scope hosts.",
            ),
            Page::Proxy => (
                Some("HTTP Proxy"),
                "The recording proxy every tool and the testing browser send traffic through.",
            ),
            Page::Agent => (
                Some("Agent & AI"),
                "LLM providers and failover circuit breakers, local ACP agent adapters, and outbound alert channels.",
            ),
            Page::Workspace => (
                Some("Workspace controls"),
                "Loopback REST API, Credential Vault, BLAKE3 storage integrity, assessment identity, noise pacing, approval rules, and SOCKS5.",
            ),
        }
    }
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
    page: Page,
    /// The scope as last loaded or saved; `None` until the first load.
    saved: Option<Scope>,
    allow_text: String,
    deny_text: String,
    loopback: bool,
    passive_only_lock: bool,
    rules: Vec<ScopeRuleSpec>,
    saving: bool,
    /// The Proxy page's settings, also the record-out-of-scope switch of Target.
    proxy: Option<ProxyPage>,
    bind_input: String,
    port_input: String,
    bind_open: bool,
    advanced_open: bool,
    browsers: Option<BrowserView>,
    browser_open: bool,
    profile_open: bool,
    /// The page menu of a compact pane.
    nav_open: bool,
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

/// Open Settings on `page`.
pub fn open_page(app: &mut App, act: &mut Act, page: Page) {
    app.scope.page = page;
    app.open_pane(act, Pane::Settings);
}

pub fn opened(app: &mut App, _act: &mut Act) {
    load(app);
}

/// Read what the open page shows and is not read yet.
fn load(app: &mut App) {
    if app.scope.saved.is_none() {
        revert(app);
    }
    match app.scope.page {
        Page::General => {
            if !app.scope.workbench.general_loaded {
                workbench::load_general(app);
            }
        }
        Page::Appearance => {}
        Page::Terminal => {
            if !app.scope.workbench.terminal_loaded {
                workbench::load_terminal(app);
            }
        }
        Page::Keyboard => {
            if !app.scope.workbench.keyboard_loaded {
                workbench::load_keyboard(app);
            }
        }
        Page::Programs => {
            if !app.scope.workbench.programs_loaded {
                workbench::load_programs(app);
            }
        }
        Page::Target => {
            if app.scope.proxy.is_none() {
                load_proxy(app);
            }
        }
        Page::Proxy => {
            if app.scope.proxy.is_none() {
                load_proxy(app);
            }
            if app.scope.browsers.is_none() {
                load_browsers(app);
            }
        }
        Page::Agent => {
            if !app.scope.agent_page.loaded {
                agent_page::load_agent_page(app);
            }
        }
        Page::Workspace => {
            if !app.scope.workspace_page.loaded {
                workspace_page::load_workspace_page(app);
            }
        }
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

fn select_page(app: &mut App, page: Page) {
    app.scope.page = page;
    app.scope.nav_open = false;
    load(app);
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
    app.spawn(host.proxy_page(), |app, _, result| match result {
        Ok(page) => {
            app.scope.bind_input = page.settings.bind_address.clone();
            app.scope.port_input = page.settings.port.to_string();
            app.scope.proxy = Some(page);
        }
        Err(e) => app.toast(Tone::Danger, format!("Proxy settings: {e}")),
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

/// The page list: names in a column (wide), icons in a rail (regular).
fn nav(app: &App, cx: &Cx, rail: bool) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let mut list = col()
        .key("settings-nav")
        .role(Role::Navigation)
        .label("Settings pages")
        .h_full()
        .shrink(0.0)
        .pad_xy(space::SM, tk.block)
        .gap(space::XXS)
        .scroll_y();
    list = if rail { list.w(RAIL_W) } else { list.w(NAV_W) };
    let mut group = "";
    for page in Page::ALL {
        if page.group() != group {
            if rail {
                if !group.is_empty() {
                    list = list.child(el().h(tk.block - space::XXS));
                }
            } else {
                list = list.child(
                    row()
                        .h(tk.control_h)
                        .pad_xy(space::SM, 0.0)
                        .align(Align::Center)
                        .child(text::caption(t, page.group())),
                );
            }
            group = page.group();
        }
        let active = app.scope.page == page;
        let ink = if active {
            t.colors.text_strong
        } else {
            t.colors.text_muted
        };
        let mut b = row()
            .key(format!("settings-nav-{}", page.id()))
            .role(Role::Link)
            .label(page.label())
            .selected(active)
            .focusable()
            .focus_ring(t.colors.focus_ring)
            .h(tk.control_h)
            .radius(tk.radius.control)
            .gap(space::SM)
            .align(Align::Center)
            .hover_fill(ui::color::hover(t))
            .tooltip(page.label())
            .on_press(move |s: &mut App| select_page(s, page))
            .child(icon(page.icon()).size(tk.icon).color(ink).el());
        b = if rail {
            b.w(tk.control_h).justify(Justify::Center)
        } else {
            b.w_full()
                .pad_xy(space::SM, 0.0)
                .child(text::body(t, page.label()).color(ink).max_lines(1))
        };
        if active {
            b = b.fill(ui::color::selection(t));
        }
        list = list.child(b);
    }
    row()
        .h_full()
        .shrink(0.0)
        .child(list)
        .child(ui::vdivider(t))
}

/// The page menu above a compact pane's page.
fn page_menu(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let at = Page::ALL.iter().position(|p| *p == app.scope.page);
    let longest = Page::ALL
        .iter()
        .map(|p| ui::text_w(tk.text.label.size, p.label()))
        .fold(0.0, f32::max);
    let menu = ui::select("settings-nav-select", "Settings page")
        .options(Page::ALL.map(Page::label))
        .selected(at)
        .open(app.scope.nav_open)
        .on_open(|s, open| s.scope.nav_open = open)
        .on_choose(|s, i| {
            if let Some(&page) = Page::ALL.get(i) {
                select_page(s, page);
            }
        })
        .build(cx);
    col()
        .key("settings-nav")
        .role(Role::Navigation)
        .label("Settings pages")
        .w_full()
        .shrink(0.0)
        .child(
            ui::toolbar("settings-nav-bar", app.pane_width(cx, Pane::Settings))
                .start(Item::new(menu, longest + space::XXL + space::SM))
                .build(app, cx),
        )
        .child(ui::divider(t))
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

/// The last row of a list: a status at the start, the page's actions at the end.
fn footer(cx: &Cx, status: El<App>, actions: Vec<El<App>>) -> El<App> {
    let tk = Tokens::of(cx.theme());
    row()
        .w_full()
        .pad_xy(0.0, tk.block)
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
    key: &str,
    label: &str,
    choices: &[(T, &'static str)],
    now: T,
    set: fn(&mut Appearance, T),
) -> El<App> {
    let values: Vec<T> = choices.iter().map(|(v, _)| *v).collect();
    let open = app.shell.overflow.as_deref() == Some(key);
    let menu = key.to_string();
    let size = app.pane_size(cx, Pane::Settings);
    ui::segmented(key, label, choices.iter().map(|(_, l)| *l))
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
            text::figure(t, format!("{px}px"))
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

fn appearance_page(app: &App, cx: &Cx, size: Size) -> El<App> {
    let a = app.shell.appearance;
    let themes: Vec<(ThemePref, &'static str)> =
        ThemePref::ALL.iter().map(|p| (*p, p.label())).collect();
    let rows = vec![
        setting(
            "settings-row-theme",
            cx,
            size,
            "Theme",
            "Dark Glass or warm Kami light surfaces, or follow macOS.",
            segmented(
                app,
                cx,
                "settings-theme",
                "Theme",
                &themes,
                a.theme,
                |ap, v| ap.theme = v,
            ),
        ),
        setting(
            "settings-row-accent",
            cx,
            size,
            "Accent color",
            "Focus rings, block icons, and terminal cursor.",
            swatches(app, cx),
        ),
        setting(
            "settings-row-layout",
            cx,
            size,
            "Layout style",
            "Floating rounded islands or edge-to-edge flush panes.",
            segmented(
                app,
                cx,
                "settings-layout",
                "Layout style",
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
            "Controls toolbar height and panel spacing.",
            segmented(
                app,
                cx,
                "settings-density",
                "Density",
                &DENSITIES,
                a.look.density,
                |ap, v| ap.look.density = v,
            ),
        ),
        setting(
            "settings-row-corners",
            cx,
            size,
            "Corners",
            "Corner radius for tiles, cards, and controls.",
            segmented(
                app,
                cx,
                "settings-corners",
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
            "What the window's frame, panes, sheets and popups draw at. Default follows Penta's 13 px.",
            font_size(app, cx),
        ),
        setting(
            "settings-row-tabs",
            cx,
            size,
            "Tabs",
            match a.tabs {
                TabsPlace::Top => "Along the top of the window, or in a column at its left.",
                TabsPlace::Side => {
                    "In a column at the window's left. The top bar keeps the workspace, + and the tools."
                }
            },
            segmented(
                app,
                cx,
                "settings-tabs",
                "Tabs",
                &[(TabsPlace::Top, "Top"), (TabsPlace::Side, "Side")],
                a.tabs,
                |ap, v| ap.tabs = v,
            ),
        ),
        footer(
            cx,
            status_text(
                cx,
                "settings-appearance-status",
                format!(
                    "{}px, {}",
                    a.look.font_size,
                    match a.layout {
                        Layout::Islands => "islands",
                        Layout::Flush => "flush",
                    }
                ),
            ),
            vec![
                ui::button(cx, "settings-reset", "Reset defaults", Kind::Quiet)
                    .icon(weft::Builtin::Refresh)
                    .on_press(|s: &mut App, a| s.set_appearance(a, Appearance::default()))
                    .build(cx),
            ],
        ),
    ];
    list("settings-appearance", cx, rows)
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

fn target_page(app: &App, cx: &Cx, size: Size) -> El<App> {
    let t = cx.theme();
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
    let draft = s.draft();
    let dirty = s.dirty();
    rows.push(footer(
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
    ));
    list("settings-target", cx, rows)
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
    let controls = controls(cx)
        .child(fields)
        .child(el().grow(1.0))
        .child(ui::controls(
            cx,
            [
                ui::button(cx, "settings-advanced", "Advanced…", Kind::Ghost)
                    .on_press(|s: &mut App, _| s.scope.advanced_open = true)
                    .build(cx),
                ui::button(cx, "settings-listener-save", "Save", Kind::Primary)
                    .disabled(!s.listener_dirty())
                    .on_press(|s: &mut App, _| save_listener(s))
                    .build(cx),
            ],
        ));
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
        .child(
            row().child(
                ui::button(cx, "settings-ca-show", "Show certificate file", Kind::Quiet)
                    .icon(icons::folder_2())
                    .on_press(move |_: &mut App, a| a.reveal_in_file_manager(file.clone()))
                    .build(cx),
            ),
        );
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
                format!("{} · testing build", b.name)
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

fn advanced_dialog(cx: &Cx, page: &ProxyPage) -> [El<App>; 2] {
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
    let size = Size::Regular;
    let rows = vec![
        stacked(
            "settings-adv-passthrough",
            cx,
            "TLS pass-through",
            "Hosts tunneled without interception or recording.",
            value(
                "settings-adv-passthrough-value",
                list_of(&a.tls_passthrough),
            ),
        ),
        setting(
            "settings-adv-invisible",
            cx,
            size,
            "Invisible TLS target port",
            "Where a TLS client that connects straight to the listener is forwarded.",
            value(
                "settings-adv-invisible-value",
                a.invisible_tls_port.to_string(),
            ),
        ),
        setting(
            "settings-adv-verify",
            cx,
            size,
            "Verify upstream certificates",
            "Refuse upstream certificates that fail verification.",
            value(
                "settings-adv-verify-value",
                if a.verify_upstream_tls { "On" } else { "Off" }.to_string(),
            ),
        ),
        stacked(
            "settings-adv-upstream",
            cx,
            "Upstream proxy rules",
            "The first rule whose destination matches routes the connection.",
            value("settings-adv-upstream-value", list_of(&a.upstream_rules)),
        ),
        setting(
            "settings-adv-export",
            cx,
            size,
            "Export CA",
            "Save the CA certificate for a device or another browser.",
            ui::controls(
                cx,
                [
                    ui::button(cx, "settings-export-pem", "PEM…", Kind::Quiet)
                        .icon(icons::download())
                        .on_press(move |_: &mut App, act| {
                            act.save_panel("settings-export-ca-pem", pem.clone())
                        })
                        .build(cx),
                    ui::button(cx, "settings-export-der", "DER…", Kind::Quiet)
                        .icon(icons::download())
                        .on_press(move |_: &mut App, act| {
                            act.save_panel("settings-export-ca-der", der.clone())
                        })
                        .build(cx),
                ],
            ),
        ),
    ];
    Dialog::new("settings-advanced-dialog", "Advanced proxy settings")
        .description("Saved in this workspace. This app shows them and does not apply them: while one differs from its default, start the proxy from the Penta app.")
        .size(640.0)
        .child(list("settings-advanced-list", cx, rows))
        .on_dismiss(|s: &mut App, _| s.scope.advanced_open = false)
        .build(cx)
}

fn proxy_page(app: &App, cx: &Cx) -> (El<App>, Option<[El<App>; 2]>) {
    let Some(page) = &app.scope.proxy else {
        return (
            text::label(cx.theme(), "Loading proxy settings…").key("settings-proxy-loading"),
            None,
        );
    };
    let rows = vec![
        listener_row(app, cx, page),
        ca_row(cx, page),
        browser_row(app, cx),
    ];
    let dialog = app.scope.advanced_open.then(|| advanced_dialog(cx, page));
    (list("settings-proxy", cx, rows), dialog)
}

pub fn view(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let size = app.pane_size(cx, Pane::Settings);
    let page = app.scope.page;
    let (body, dialog) = match page {
        Page::General => (workbench::general_page(app, cx, size), None),
        Page::Appearance => (appearance_page(app, cx, size), None),
        Page::Terminal => (workbench::terminal_page(app, cx, size), None),
        Page::Keyboard => (workbench::keyboard_page(app, cx, size), None),
        Page::Programs => (workbench::programs_page(app, cx, size), None),
        Page::Target => (target_page(app, cx, size), None),
        Page::Proxy => proxy_page(app, cx),
        Page::Agent => (agent_page::agent_page(app, cx, size), None),
        Page::Workspace => (workspace_page::workspace_page(app, cx, size), None),
    };
    let header = col()
        .w_full()
        .gap(space::XS)
        .child(
            text::caption(t, format!("{:02} · {}", page.number(), page.group()))
                .key("settings-eyebrow")
                .family(Family::Mono)
                .color(t.colors.accent),
        )
        .child(
            if size == Size::Compact {
                text::heading(t, page.label())
            } else {
                text::display(t, page.label())
            }
            .key("settings-title"),
        );
    let (title, about) = page.section();
    let section = col()
        .w_full()
        .gap(tk.block)
        .child(
            col()
                .w_full()
                .gap(space::XS)
                .children(title.map(|title| text::title(t, title)))
                .child(text::body(t, about).color(t.colors.text_muted)),
        )
        .child(body);
    let doc = col()
        .key("settings-page")
        .w_full()
        .max_w(PAGE_MAX_W)
        .gap(space::XL)
        .child(header)
        .child(section);
    let scroll = col()
        .key("settings-scroll")
        .grow(1.0)
        .w(0.0)
        .min_w(0.0)
        .h_full()
        .scroll_y()
        .align(Align::Start)
        .pad_edges(Edges {
            top: space::XL,
            right: tk.inset,
            bottom: space::XXL,
            left: tk.inset,
        })
        .child(doc);
    let mut root = match size {
        Size::Compact => col()
            .child(page_menu(app, cx))
            .child(scroll.w_full().h(0.0).grow(1.0)),
        Size::Regular => row().child(nav(app, cx, true)).child(scroll),
        Size::Wide => row().child(nav(app, cx, false)).child(scroll),
    }
    .key("settings-pane")
    .w_full()
    .h_full();
    if let Some([scrim, dialog]) = dialog {
        root = root.child(scrim).child(dialog);
    }
    root
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::sync::Arc;

    use penta_core::{AlertChannelConfig, AlertChannelKind, BlobStore, WorkspaceStore};
    use penta_policy::{AssessmentIdentity, NoiseProfile};

    use super::hosts_in;
    use super::prefs::{
        ChatLayout, CursorShape, DiffLayout, GENERAL_PREFS_KV, GeneralPrefs, KEYBOARD_PREFS_KV,
        KeyboardPrefs, LinkClickBehavior, PROGRAMS_PREFS_KV, ProgramsPrefs, TERMINAL_PREFS_KV,
        TerminalPrefs, load_alert_channels, load_assessment_identity, load_kv_json,
        load_noise_profile, parse_origins, save_alert_channels, save_assessment_identity,
        save_kv_json, save_noise_profile, validate_shell_setting,
    };
    use crate::backend::approval_gate;
    use crate::host::Host;

    #[test]
    fn typed_hosts_split_at_commas_and_spaces_and_lose_repeats() {
        assert_eq!(
            hosts_in(" API.example, new.example\n*.shop.example api.example ,"),
            vec!["api.example", "new.example", "*.shop.example"]
        );
        assert!(hosts_in(" , ").is_empty());
    }

    #[test]
    fn workbench_and_workspace_prefs_round_trip_through_kv() {
        let store = WorkspaceStore::open_in_memory().expect("store");

        let general = GeneralPrefs {
            shell: "/bin/sh -l".into(),
            start_folder: "/tmp/eng".into(),
            confirm_on_close: false,
            copy_on_select: true,
            link_click: LinkClickBehavior::CopyUrl,
        };
        save_kv_json(&store, GENERAL_PREFS_KV, &general).expect("save general");
        let loaded_gen: GeneralPrefs =
            load_kv_json(&store, GENERAL_PREFS_KV).expect("load general");
        assert_eq!(loaded_gen, general);
        assert!(validate_shell_setting("").expect("empty shell").is_none());
        assert!(validate_shell_setting("/nonexistent/penta-missing-shell").is_err());

        let term = TerminalPrefs {
            font_size: 15,
            scrollback_lines: 50_000,
            cursor_shape: CursorShape::Bar,
            visual_bell: false,
            confirm_risky_paste: true,
            sanitize_paste_controls: false,
            native_prompt: false,
            native_completions: true,
        };
        save_kv_json(&store, TERMINAL_PREFS_KV, &term).expect("save terminal");
        let loaded_term: TerminalPrefs =
            load_kv_json(&store, TERMINAL_PREFS_KV).expect("load terminal");
        assert_eq!(loaded_term, term);

        let kbd = KeyboardPrefs {
            global_hotkey_enabled: true,
            global_hotkey: "⌃⌥P".into(),
        };
        save_kv_json(&store, KEYBOARD_PREFS_KV, &kbd).expect("save keyboard");
        let loaded_kbd: KeyboardPrefs =
            load_kv_json(&store, KEYBOARD_PREFS_KV).expect("load keyboard");
        assert_eq!(loaded_kbd, kbd);

        let progs = ProgramsPrefs {
            chat_layout: ChatLayout::Transcript,
            fold_thinking: false,
            diff_layout: DiffLayout::Unified,
            wrap_code: true,
            tab_width: 2,
        };
        save_kv_json(&store, PROGRAMS_PREFS_KV, &progs).expect("save programs");
        let loaded_progs: ProgramsPrefs =
            load_kv_json(&store, PROGRAMS_PREFS_KV).expect("load programs");
        assert_eq!(loaded_progs, progs);

        let channels = vec![AlertChannelConfig {
            id: "slack-secops".into(),
            name: "SecOps".into(),
            kind: AlertChannelKind::Slack,
            endpoint_url: "https://hooks.slack.com/services/T1/B2/SECRET".into(),
            min_severity: "high".into(),
            enabled: true,
            vulnclass_include: vec![],
            vulnclass_exclude: vec![],
        }];
        save_alert_channels(&store, &channels).expect("save alerts");
        assert_eq!(load_alert_channels(&store).expect("load alerts"), channels);

        let identity = AssessmentIdentity {
            enabled: true,
            engagement_ref: "ENG-42".into(),
            allowed_origins: parse_origins("https://app.lab.local, http://127.0.0.1:3000"),
        };
        save_assessment_identity(&store, &identity).expect("save identity");
        assert_eq!(
            load_assessment_identity(&store).expect("load identity"),
            identity
        );

        save_noise_profile(&store, NoiseProfile::Quiet).expect("save noise");
        assert_eq!(load_noise_profile(&store), NoiseProfile::Quiet);
        save_noise_profile(&store, NoiseProfile::Aggressive).expect("save aggressive");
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
        assert!(
            store
                .list_approval_rules()
                .expect("list after delete")
                .is_empty()
        );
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

        let report = store
            .verify_workspace_integrity(&blobs)
            .expect("verify integrity");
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

        // Pick a free loopback port >= 1024 to test enable/disable cleanly.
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
            assert!(started.status.enabled);
            assert!(started.status.running);
            assert_eq!(started.status.port, free_port);

            let stopped = host
                .runtime()
                .block_on(host.set_rest_api_enabled(false, None))
                .expect("stop rest api");
            assert!(!stopped.status.enabled);
            assert!(!stopped.status.running);
        }
    }
}

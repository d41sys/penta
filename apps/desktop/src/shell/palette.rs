//! The command palette (`/` or ⌘K, after Tern's): a search field, a row of category chips, the
//! matches grouped under headings, each an icon tile, a title, words of meta and its shortcut,
//! and a footer of key hints. A row is selected by a fill alone. Also the window's shortcuts,
//! from one table that both registers them and lists them (`shortcut_table`).

use std::path::PathBuf;
use std::rc::Rc;

use weft::motion::{Motion, Transition};
use weft::{
    Act, Align, Builtin, Cross, Cx, El, Icon, KeyEvent, Placement, Rect, Role, Shortcuts, Side,
    col, el, icon, overlay, row, text_field,
};

use super::{Axis, Dir, icons};
use crate::App;
use crate::panes::settings::{self, Section};
use crate::panes::{Pane, intercept};
use crate::ui::{self, FadeScroll, Tokens, space, text};

/// The panel's width, and how far down the window it sits.
const PANEL_W: f32 = 640.0;
const PANEL_TOP: f32 = 0.12;
/// The search row's and a list row's heights, and the icon tile.
const SEARCH_H: f32 = 48.0;
const ROW_H: f32 = 40.0;
const TILE: f32 = 26.0;
/// The list's tallest.
const LIST_MAX_H: f32 = 420.0;

/// A palette category: its chip, and the heading its rows stand under.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Scope {
    #[default]
    All,
    Panes,
    Commands,
    Proxy,
    Workspaces,
    Settings,
}

impl Scope {
    const ALL: [Scope; 6] = [
        Scope::All,
        Scope::Panes,
        Scope::Commands,
        Scope::Proxy,
        Scope::Workspaces,
        Scope::Settings,
    ];

    fn label(self) -> &'static str {
        match self {
            Scope::All => "All",
            Scope::Panes => "Panes",
            Scope::Commands => "Commands",
            Scope::Proxy => "Proxy",
            Scope::Workspaces => "Workspaces",
            Scope::Settings => "Settings",
        }
    }

    fn id(self) -> &'static str {
        match self {
            Scope::All => "all",
            Scope::Panes => "panes",
            Scope::Commands => "commands",
            Scope::Proxy => "proxy",
            Scope::Workspaces => "workspaces",
            Scope::Settings => "settings",
        }
    }

    /// The scope `delta` chips along, wrapping.
    fn step(self, delta: isize) -> Scope {
        let at = Scope::ALL.iter().position(|s| *s == self).unwrap_or(0);
        let n = Scope::ALL.len() as isize;
        Scope::ALL[(at as isize + delta).rem_euclid(n) as usize]
    }
}

/// What a row does.
#[derive(Clone, Debug, PartialEq)]
enum Run {
    Pane(Pane),
    Split(Axis, Pane),
    Move(Dir),
    ClosePane,
    Find,
    Theme,
    Proxy,
    Browser,
    CopyCa,
    RevealCa,
    Workspace(PathBuf),
    OpenFolder,
    NewWorkspace,
    Settings,
    Section(Section),
}

/// One row of the palette.
struct Entry {
    id: String,
    title: String,
    meta: Option<String>,
    glyph: Icon,
    keys: Option<String>,
    scope: Scope,
    keywords: &'static [&'static str],
    run: Run,
}

impl Entry {
    fn new(
        scope: Scope,
        id: impl Into<String>,
        title: impl Into<String>,
        glyph: Icon,
        run: Run,
    ) -> Entry {
        Entry {
            id: id.into(),
            title: title.into(),
            meta: None,
            glyph,
            keys: None,
            scope,
            keywords: &[],
            run,
        }
    }

    fn keys(mut self, keys: Option<String>) -> Entry {
        self.keys = keys;
        self
    }

    fn meta(mut self, meta: impl Into<String>) -> Entry {
        self.meta = Some(meta.into());
        self
    }

    fn keywords(mut self, words: &'static [&'static str]) -> Entry {
        self.keywords = words;
        self
    }

    /// How well `needle` (lowercase) names this row, best first; `None` when it does not.
    /// A title match outranks a keyword match, so typing a pane's name picks that pane.
    fn rank(&self, needle: &str) -> Option<u8> {
        let title = self.title.to_lowercase();
        if needle.is_empty() || title == needle {
            Some(0)
        } else if title.starts_with(needle) {
            Some(1)
        } else if title.contains(needle) {
            Some(2)
        } else if self.keywords.iter().any(|k| k.contains(needle)) {
            Some(3)
        } else {
            None
        }
    }
}

/// The chord the shortcut table binds for `id`, as a menu shows it.
fn keys_of(id: &str) -> Option<String> {
    TABLE.with(|t| t.label(id))
}

thread_local! {
    /// The window's shortcuts, built once per thread to read their chords back for rows.
    static TABLE: Shortcuts<App> = shortcuts();
}

/// Every row of the palette, in category order; split rows only once there is a query, so the
/// empty palette is not a wall of them.
fn entries(app: &App, cx: &Cx, query: bool) -> Vec<Entry> {
    let mut out = Vec::new();
    for p in Pane::ALL {
        let mut e = Entry::new(Scope::Panes, p.id(), p.title(), p.icon(), Run::Pane(p))
            .keys(keys_of(&format!("shell-pane-{}", p.id())))
            .keywords(pane_keywords(p));
        if let Some(g) = p.group() {
            e = e.meta(g.title());
        }
        out.push(e);
    }
    out.push(
        Entry::new(
            Scope::Commands,
            "find",
            "Find and replace",
            icons::magnifier(),
            Run::Find,
        )
        .keys(keys_of("shell-find")),
    );
    out.push(
        Entry::new(
            Scope::Commands,
            "close-pane",
            "Close pane",
            icons::close(),
            Run::ClosePane,
        )
        .keys(keys_of("shell-close-pane")),
    );
    for dir in Dir::ALL {
        out.push(
            Entry::new(
                Scope::Commands,
                format!("move-{}", dir.label()),
                format!("Move pane {}", dir.label()),
                Builtin::Move.icon(),
                Run::Move(dir),
            )
            .keys(keys_of(&format!("shell-move-{}", dir.label()))),
        );
    }
    let theme = if cx.is_dark() {
        "Switch to light theme"
    } else {
        "Switch to dark theme"
    };
    out.push(
        Entry::new(
            Scope::Commands,
            "theme-toggle",
            theme,
            Builtin::Contrast.icon(),
            Run::Theme,
        )
        .keywords(&["theme", "dark", "light", "appearance"]),
    );
    if query {
        for p in Pane::ALL {
            for (axis, glyph) in [
                (Axis::Right, icons::columns_2()),
                (Axis::Down, icons::rows_2()),
            ] {
                out.push(Entry::new(
                    Scope::Commands,
                    format!("split-{}-{}", axis.label(), p.id()),
                    format!("Split {} {}", p.title(), axis.label()),
                    glyph,
                    Run::Split(axis, p),
                ));
            }
        }
    }
    let proxy = match &app.proxy_addr {
        Some(addr) => Entry::new(
            Scope::Proxy,
            "proxy-toggle",
            "Stop proxy",
            icons::radio(),
            Run::Proxy,
        )
        .meta(addr.as_str()),
        None => Entry::new(
            Scope::Proxy,
            "proxy-toggle",
            "Start proxy",
            icons::radio(),
            Run::Proxy,
        ),
    };
    out.push(proxy.keywords(&["listener", "mitm"]));
    out.push(
        Entry::new(
            Scope::Proxy,
            "open-browser",
            "Open browser",
            icons::global(),
            Run::Browser,
        )
        .keywords(&["chrome", "testing"]),
    );
    out.push(
        Entry::new(
            Scope::Proxy,
            "copy-ca",
            "Copy CA certificate",
            icons::copy(),
            Run::CopyCa,
        )
        .keywords(&["pem", "certificate", "trust"]),
    );
    out.push(
        Entry::new(
            Scope::Proxy,
            "reveal-ca",
            "Show CA certificate in Finder",
            icons::folder_2(),
            Run::RevealCa,
        )
        .keywords(&["certificate"]),
    );
    let current = app.host.as_ref().map(|h| h.folder.as_path());
    for (i, w) in app.shell.workspace_recent.iter().enumerate() {
        if current.is_some_and(|c| c == w.path.as_path()) {
            continue;
        }
        out.push(
            Entry::new(
                Scope::Workspaces,
                format!("workspace-{i}"),
                w.name.as_str(),
                Builtin::Layers.icon(),
                Run::Workspace(w.path.clone()),
            )
            .meta(super::footer::shown_path(app, &w.path)),
        );
    }
    out.push(Entry::new(
        Scope::Workspaces,
        "open-folder",
        "Open folder…",
        icons::folder_2(),
        Run::OpenFolder,
    ));
    out.push(Entry::new(
        Scope::Workspaces,
        "new-workspace",
        "New workspace…",
        icons::add(),
        Run::NewWorkspace,
    ));
    out.push(
        Entry::new(
            Scope::Settings,
            "settings",
            "Settings",
            icons::settings(),
            Run::Settings,
        )
        .keys(keys_of("shell-settings"))
        .keywords(&["preferences"]),
    );
    for s in Section::ALL {
        out.push(
            Entry::new(
                Scope::Settings,
                format!("settings-{}", s.id()),
                s.label(),
                s.icon(),
                Run::Section(s),
            )
            .meta("Settings"),
        );
    }
    out
}

/// The rows the palette shows for `scope` and `query`.
fn visible(app: &App, cx: &Cx, scope: Scope, query: &str) -> Vec<Entry> {
    let needle = query.trim().to_lowercase();
    let mut rows: Vec<(u8, Entry)> = entries(app, cx, !needle.is_empty())
        .into_iter()
        .filter(|e| scope == Scope::All || e.scope == scope)
        .filter_map(|e| Some((e.rank(&needle)?, e)))
        .collect();
    rows.sort_by_key(|(rank, _)| *rank);
    rows.into_iter().map(|(_, e)| e).collect()
}

impl App {
    /// Open the palette on All.
    pub fn open_palette(&mut self) {
        self.shell.chrome.scope = Scope::All;
        self.palette.open();
    }

    fn palette_scope(&mut self, scope: Scope) {
        self.shell.chrome.scope = scope;
        let q = self.palette.query().to_string();
        self.palette.set_query(q);
    }

    fn run_entry(&mut self, act: &mut Act, run: Run, dark: bool) {
        self.palette.close();
        match run {
            Run::Pane(p) => self.open_pane(act, p),
            Run::Split(axis, p) => self.split(act, axis, p),
            Run::Move(dir) => self.move_focused_pane(act, dir),
            Run::ClosePane => {
                if let Some(pane) = self.shell.active_tab().map(|t| t.focus) {
                    self.close_pane(act, pane);
                }
            }
            Run::Find => super::find::toggle(self, act),
            Run::Theme => self.toggle_theme(act, dark),
            Run::Proxy => self.toggle_proxy(),
            Run::Browser => self.open_browser(),
            Run::CopyCa => self.copy_ca(),
            Run::RevealCa => self.reveal_ca(),
            Run::Workspace(path) => self.switch_workspace(act, path),
            Run::OpenFolder => act.open_panel(
                "shell-workspace-pick",
                weft::OpenOptions::default()
                    .directories(true)
                    .title("Open workspace folder"),
            ),
            Run::NewWorkspace => self.open_workspace_gate(),
            Run::Settings => settings::open(self, act),
            Run::Section(s) => settings::open_section(self, act, s),
        }
    }
}

fn pane_keywords(p: Pane) -> &'static [&'static str] {
    match p {
        Pane::History => &["traffic", "http", "requests", "httpql"],
        Pane::Intercept => &["proxy", "mitm", "breakpoints"],
        Pane::MatchReplace => &["rewrite", "replace", "regex", "luau", "script", "hooks"],
        Pane::Repeater => &["replay", "http2", "race", "curl"],
        Pane::SiteMap => &["target", "tree", "hosts"],
        Pane::Scope => &["target", "allow", "deny", "include", "exclude", "rules"],
        Pane::Issues => &["target", "definitions", "checks", "cwe", "severity"],
        Pane::Reverse => &[
            "binary",
            "disassembly",
            "ghidra",
            "functions",
            "strings",
            "elf",
        ],
        Pane::WebSockets => &["ws", "frames", "realtime"],
        Pane::Intruder => &["fuzz", "payloads", "sniper", "pitchfork"],
        Pane::Decoder => &["encode", "base64", "jwt", "hash"],
        Pane::Comparer => &["diff", "compare"],
        Pane::Sequencer => &["entropy", "tokens", "fips", "randomness"],
        Pane::Logger => &["stream", "all tools"],
        Pane::Organizer => &["collections", "bookmarks", "triage"],
        Pane::Sessions => &["macros", "cookies", "auth"],
        Pane::Authz => &["bola", "idor", "rbac", "roles", "matrix"],
        Pane::Collaborator => &["oast", "oob", "ssrf", "dns", "callback"],
        Pane::Poc => &["csrf", "clickjacking", "html"],
        Pane::Scans => &["crawl", "spider", "desync", "openapi", "params", "active"],
        Pane::Dashboard => &[
            "dashboard",
            "overview",
            "metrics",
            "lessons",
            "rsi",
            "telemetry",
            "analytics",
        ],
        Pane::Findings => &["issues", "vulns", "retest", "sarif", "export"],
        Pane::Graph => &["dual graph", "assets", "exploration", "hypotheses"],
        Pane::Workflows => &["dag", "suites", "cbom", "pqc", "w01"],
        Pane::Protect => &[
            "secrets",
            "vault",
            "honeytoken",
            "redactor",
            "posture",
            "static re",
        ],
        Pane::Agent => &["mentor", "acp", "autonomous", "ai", "approvals"],
        Pane::Tools => &["plugins", "mcp", "labs", "guides"],
        Pane::Extensions => &["luau", "yaml", "custom checks"],
        Pane::Notes => &["docs", "markdown", "files", "playbooks"],
        Pane::Terminal => &["pty", "shell", "cli"],
        Pane::CodeReview => &["w13", "w14", "variant", "opengrep", "stride", "atlas"],
        Pane::Bench => &["w20", "eval", "asr", "inspect", "garak", "pyrit", "gate"],
        Pane::DynamicRe => &[
            "w15", "pcap", "ble", "can", "modbus", "crash", "fuzz", "frida", "firmware",
        ],
        Pane::BlueCrypto => &[
            "w16", "w17", "yara", "sigma", "falco", "cti", "dfir", "tabletop", "oauth", "saml",
        ],
        Pane::Privacy => &["w18", "pii", "dsar", "linddun", "gdpr", "ropa", "dpia"],
        Pane::PolicyGrc => &[
            "w19",
            "grc",
            "sspm",
            "opa",
            "kyverno",
            "terraform",
            "ace",
            "compliance",
            "attestation",
        ],
    }
}

/// A shortcut's keys as small chips (`⌘` `1`).
fn chips(cx: &Cx, keys: &str) -> El<App> {
    let parts: Vec<String> = keys.chars().map(String::from).collect();
    ui::key_hint(cx, parts.iter().map(String::as_str))
}

fn scope_chip(cx: &Cx, scope: Scope, on: bool) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let mut chip = row()
        .key(format!("shell-palette-scope-{}", scope.id()))
        .role(Role::Tab)
        .label(scope.label())
        .selected(on)
        .h(tk.tag_h + space::XS)
        .pad_xy(space::MD, 0.0)
        .radius((tk.tag_h + space::XS) / 2.0)
        .align(Align::Center)
        .hover_fill(ui::color::hover(t))
        .on_press(move |s: &mut App| s.palette_scope(scope))
        .child(text::label(t, scope.label()).color(if on {
            t.colors.accent
        } else {
            t.colors.text_muted
        }));
    if on {
        chip = chip.fill(ui::color::selection(t));
    }
    chip
}

/// What a row of the palette's list is.
#[derive(Clone, Copy)]
enum Item {
    Heading(Scope),
    /// The entry at this place of the shown entries.
    Row(usize),
}

/// The list of the palette's rows: only the ones in sight are built.
const ITEMS: &str = "shell-palette-items";

/// The height of a category's heading.
const HEAD_H: f32 = 32.0;

/// How far past the list's edge rows are built, in px.
const OVERSCAN_PX: f32 = 80.0;

fn heading(cx: &Cx, scope: Scope) -> El<App> {
    row()
        .key(format!("shell-palette-group-{}", scope.id()))
        .w_full()
        .h(HEAD_H)
        .align(Align::End)
        .pad_edges(weft::Edges {
            top: 0.0,
            right: space::SM,
            bottom: space::XS,
            left: space::SM,
        })
        .child(text::caption(cx.theme(), scope.label()))
}

fn entry_row(cx: &Cx, e: &Entry, selected: bool, run: Handler) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let mut r = row()
        .key(format!("shell-palette-row-{}", e.id))
        .role(Role::Option)
        .label(e.title.as_str())
        .selected(selected)
        .w_full()
        .h(ROW_H)
        .shrink(0.0)
        .pad_start(space::SM)
        .pad_end(space::MD)
        .gap(space::MD)
        .radius(tk.radius.control)
        .align(Align::Center)
        .hover_fill(ui::color::hover(t))
        .on_press_with(move |s: &mut App, a| run(s, a))
        .child(
            el().size(TILE, TILE)
                .shrink(0.0)
                .radius(tk.radius.tag + space::XXS)
                .fill(ui::color::well(t))
                .center()
                .child(
                    icon(e.glyph.clone())
                        .size(tk.text.body.size + 1.0)
                        .color(if selected {
                            t.colors.text_strong
                        } else {
                            t.colors.text_muted
                        })
                        .el(),
                ),
        )
        .child(
            text::body(t, e.title.as_str())
                .color(if selected {
                    t.colors.text_strong
                } else {
                    t.colors.text_body
                })
                .max_lines(1)
                .shrink(0.0)
                .max_w(PANEL_W / 2.0)
                .tooltip(e.title.as_str()),
        );
    if let Some(meta) = &e.meta {
        r = r.child(
            text::caption(t, meta.as_str())
                .max_lines(1)
                .min_w(0.0)
                .shrink(1.0)
                .tooltip(meta.as_str()),
        );
    }
    r = r.child(el().grow(1.0));
    if let Some(keys) = &e.keys {
        r = r.child(chips(cx, keys));
    }
    if selected {
        r = r.fill(ui::color::hover(t));
    }
    r
}

fn hint(cx: &Cx, keys: &[&str], words: &str) -> El<App> {
    let t = cx.theme();
    row()
        .shrink(0.0)
        .gap(space::XS)
        .align(Align::Center)
        .child(ui::key_hint(cx, keys.iter().copied()))
        .child(text::caption(t, words))
}

pub fn palette(app: &App, cx: &Cx) -> Vec<El<App>> {
    if !app.palette.is_open() {
        return Vec::new();
    }
    let t = cx.theme();
    let tk = Tokens::of(t);
    let (w, h) = cx.size();
    let dark = cx.is_dark();
    let scope = app.shell.chrome.scope;
    let query = app.palette.query().to_string();
    let rows = visible(app, cx, scope, &query);
    let count = rows.len();
    let active = app.palette.active().min(count.saturating_sub(1));
    let rows = Rc::new(rows);
    let runs: Rc<Vec<Handler>> = Rc::new(
        rows.iter()
            .map(|e| {
                let run = e.run.clone();
                let f: Handler =
                    Rc::new(move |s: &mut App, a: &mut Act| s.run_entry(a, run.clone(), dark));
                f
            })
            .collect(),
    );
    // What the list shows, in order: a heading where the category changes, then its rows.
    let mut items: Vec<Item> = Vec::with_capacity(count + Scope::ALL.len());
    let mut place: Vec<usize> = Vec::with_capacity(count);
    let mut under = None;
    for (i, e) in rows.iter().enumerate() {
        if under != Some(e.scope) {
            under = Some(e.scope);
            items.push(Item::Heading(e.scope));
        }
        place.push(items.len());
        items.push(Item::Row(i));
    }
    let items = Rc::new(items);
    let nav = runs.clone();
    let place = Rc::new(place);
    let nav_place = place.clone();
    let empty = query.is_empty();
    let search = text_field("shell-palette:search")
        .role(Role::ComboBox)
        .label("Search commands")
        .placeholder("Run a command or go to a pane…")
        .value(query.as_str())
        .expanded(true)
        .controls("shell-palette-list")
        .focus_ring(weft::Color::TRANSPARENT)
        .grow(1.0)
        .min_w(0.0)
        .h(tk.control_h)
        .font_size(tk.text.title.size)
        .color(t.colors.text_strong)
        .on_change(|s: &mut App, _, v: &str| s.palette.set_query(v))
        .on_key_with(move |s: &mut App, a, ev: &KeyEvent| {
            let m = ev.mods;
            let plain = !(m.ctrl || m.alt || m.cmd || m.shift);
            let go = |s: &mut App, a: &mut Act, delta: isize| {
                s.palette.step(delta, count);
                if let Some(at) = nav_place.get(s.palette.active()) {
                    a.scroll_to_row(ITEMS, *at, Align::Stretch);
                }
            };
            match ev.key.as_str() {
                "ArrowDown" if plain => go(s, a, 1),
                "ArrowUp" if plain => go(s, a, -1),
                "ArrowRight" if plain && empty => s.palette_scope(scope.step(1)),
                "ArrowLeft" if plain && empty => s.palette_scope(scope.step(-1)),
                "Tab" if empty && !(m.ctrl || m.alt || m.cmd) => {
                    s.palette_scope(scope.step(if m.shift { -1 } else { 1 }));
                }
                "Enter" => {
                    let at = s.palette.active().min(count.saturating_sub(1));
                    match nav.get(at) {
                        Some(run) => run(s, a),
                        None => return false,
                    }
                }
                "Escape" => s.palette.close(),
                _ => return false,
            }
            true
        });
    let search_row = row()
        .key("shell-palette-head")
        .w_full()
        .h(SEARCH_H)
        .shrink(0.0)
        .pad_xy(tk.inset, 0.0)
        .gap(space::MD)
        .align(Align::Center)
        .child(
            icon(icons::magnifier())
                .size(tk.icon)
                .color(t.colors.text_muted)
                .el(),
        )
        .child(search)
        .child(ui::key_hint(cx, ["esc"]));

    let mut chips_row = row()
        .key("shell-palette-scopes")
        .role(Role::TabList)
        .label("Categories")
        .w_full()
        .pad_xy(space::SM, space::SM)
        .gap(space::XXS)
        .align(Align::Center);
    for s in Scope::ALL {
        chips_row = chips_row.child(scope_chip(cx, s, s == scope));
    }

    let mut list = col()
        .key("shell-palette-list")
        .role(Role::ListBox)
        .label("Commands")
        .w_full()
        .max_h(LIST_MAX_H.min(h * 0.58))
        .pad_edges(weft::Edges {
            top: 0.0,
            right: space::SM,
            bottom: space::SM,
            left: space::SM,
        })
        .fade_scroll_y(cx, "shell-palette-list", ui::Surface::Raised);
    if rows.is_empty() {
        list = list.child(
            ui::empty_state(
                cx,
                "shell-palette-empty",
                "Nothing matches",
                Some("Try other words, or another category."),
                None,
            )
            .pad_xy(space::MD, space::XL),
        );
    }
    if !rows.is_empty() {
        let (row_items, row_rows) = (items.clone(), rows.clone());
        let estimate_items = items.clone();
        list = list.child(
            weft::list(
                ITEMS,
                items.len(),
                move |i| match row_items[i] {
                    Item::Heading(s) => format!("shell-palette-group-{}", s.id()),
                    Item::Row(r) => format!("shell-palette-row-{}", row_rows[r].id),
                },
                move |_: &App, cx: &Cx, i| match items[i] {
                    Item::Heading(s) => heading(cx, s),
                    Item::Row(r) => entry_row(cx, &rows[r], r == active, runs[r].clone()),
                },
            )
            .overscan(OVERSCAN_PX)
            .estimate(move |i| match estimate_items[i] {
                Item::Heading(_) => HEAD_H,
                Item::Row(_) => ROW_H,
            }),
        );
    }

    let footer = row()
        .key("shell-palette-foot")
        .w_full()
        .h(ROW_H)
        .shrink(0.0)
        .pad_xy(tk.inset, 0.0)
        .gap(space::LG)
        .align(Align::Center)
        .child(hint(cx, &["↑", "↓"], "navigate"))
        .child(hint(cx, &["↵"], "run"))
        .child(hint(cx, &["←", "→"], "category"))
        .child(el().grow(1.0))
        .child(hint(cx, &["esc"], "close"));

    let line = || {
        el().w_full()
            .h(1.0)
            .shrink(0.0)
            .fill(ui::color::hairline(t))
    };
    let dim = overlay()
        .key("shell-palette:scrim")
        .passive()
        .placement(Placement::default().margin(0.0))
        .size(w, h)
        .fill(ui::color::scrim(t))
        .enter(Transition::fade(Motion::ease(t.motion.normal)))
        .exit(Transition::fade(Motion::ease(t.motion.fast)));
    let panel = overlay()
        .key("shell-palette")
        .role(Role::Dialog)
        .label("Command palette")
        .modal()
        .anchor_rect(Rect::new(0.0, h * PANEL_TOP, w, 0.0))
        .placement(
            Placement::default()
                .side(Side::Bottom)
                .cross(Cross::Center)
                .gap(0.0),
        )
        .w(PANEL_W)
        .max_w((w - 2.0 * space::XL).max(200.0))
        .radius(tk.radius.island)
        .fill(t.colors.raised)
        .border(1.0, t.colors.line)
        .clip()
        .initial_focus("shell-palette:search")
        .on_dismiss_with(|s: &mut App, _| s.palette.close())
        .enter(Transition::fade(Motion::ease(t.motion.normal)))
        .exit(Transition::fade(Motion::ease(t.motion.fast)))
        .child(
            col()
                .w_full()
                .child(search_row)
                .child(line())
                .child(chips_row)
                .child(list)
                .child(line())
                .child(footer),
        );
    vec![dim, panel]
}

/// What a row runs.
type Handler = Rc<dyn Fn(&mut App, &mut Act)>;

/// The bindings: chord, id, what it is called in the shortcut list, and what it does.
type Action = Box<dyn Fn(&mut App, &mut Act)>;

fn bindings() -> Vec<(&'static str, String, &'static str, Action)> {
    let mut out: Vec<(&'static str, String, &'static str, Action)> = Vec::new();
    for pane in Pane::ALL {
        let chord = match pane {
            Pane::History => "mod+1",
            Pane::Intercept => "mod+2",
            Pane::Repeater => "mod+3",
            Pane::Findings => "mod+4",
            Pane::Graph => "mod+5",
            Pane::Agent => "mod+6",
            Pane::Tools => "mod+7",
            Pane::Notes => "mod+8",
            Pane::Terminal => "mod+t",
            _ => continue,
        };
        out.push((
            chord,
            format!("shell-pane-{}", pane.id()),
            pane.title(),
            Box::new(move |s: &mut App, a: &mut Act| s.open_pane(a, pane)),
        ));
    }
    for dir in Dir::ALL {
        let (chord, label) = match dir {
            Dir::Left => ("alt+shift+mod+arrowleft", "Move pane left"),
            Dir::Right => ("alt+shift+mod+arrowright", "Move pane right"),
            Dir::Up => ("alt+shift+mod+arrowup", "Move pane up"),
            Dir::Down => ("alt+shift+mod+arrowdown", "Move pane down"),
        };
        out.push((
            chord,
            format!("shell-move-{}", dir.label()),
            label,
            Box::new(move |s: &mut App, a: &mut Act| s.move_focused_pane(a, dir)),
        ));
    }
    let fixed: [(&'static str, &'static str, &'static str, Action); 8] = [
        (
            "mod+,",
            "shell-settings",
            "Settings",
            Box::new(settings::open),
        ),
        (
            "mod+k",
            "shell-palette",
            "Command palette",
            Box::new(|s: &mut App, _: &mut Act| {
                if s.palette.is_open() {
                    s.palette.close();
                } else {
                    s.open_palette();
                }
            }),
        ),
        (
            "/",
            "shell-palette-slash",
            "Command palette (outside a text field)",
            Box::new(|s: &mut App, _: &mut Act| {
                if !s.palette.is_open() {
                    s.open_palette();
                }
            }),
        ),
        (
            "mod+f",
            "shell-find",
            "Find and replace",
            Box::new(super::find::toggle),
        ),
        (
            "mod+w",
            "shell-close-pane",
            "Close pane",
            Box::new(|s: &mut App, a: &mut Act| {
                if let Some(pane) = s.shell.active_tab().map(|t| t.focus) {
                    s.close_pane(a, pane);
                }
            }),
        ),
        (
            "mod+shift+f",
            "intercept-forward",
            "Forward the held request",
            Box::new(|s: &mut App, _: &mut Act| intercept::shortcut(s, false)),
        ),
        (
            "mod+shift+x",
            "intercept-drop",
            "Drop the held request",
            Box::new(|s: &mut App, _: &mut Act| intercept::shortcut(s, true)),
        ),
        (
            "mod+q",
            "shell-quit",
            "Quit Penta",
            Box::new(|_: &mut App, a: &mut Act| a.quit()),
        ),
    ];
    out.extend(
        fixed
            .into_iter()
            .map(|(chord, id, label, run)| (chord, id.to_string(), label, run)),
    );
    out
}

/// The window's shortcuts.
pub fn shortcuts() -> Shortcuts<App> {
    bindings()
        .into_iter()
        .fold(Shortcuts::new(), |table, (chord, id, _, run)| {
            let live = OVER_DIALOGS.contains(&id.as_str());
            table.bind(chord, &id, move |s: &mut App, a| {
                if live || !covered(s) {
                    run(s, a);
                }
            })
        })
}

/// The shortcuts that still work while a dialog covers the panes: the ones that open a popup
/// or leave the app. The rest act on panes the person cannot see.
const OVER_DIALOGS: [&str; 4] = [
    "shell-settings",
    "shell-palette",
    "shell-palette-slash",
    "shell-quit",
];

/// Whether a dialog (Settings, the workspace dialog, About, the palette) covers the panes.
fn covered(app: &App) -> bool {
    settings::is_open(app)
        || app.shell.workspace_gate_open
        || app.shell.chrome.about
        || app.palette.is_open()
}

/// What each shortcut does and its keys as shown, from the same bindings `shortcuts`
/// registers: for the Keyboard settings.
pub fn shortcut_table() -> Vec<(&'static str, String)> {
    TABLE.with(|table| {
        bindings()
            .into_iter()
            .filter_map(|(_, id, label, _)| table.label(&id).map(|keys| (label, keys)))
            .collect()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scopes_wrap_both_ways() {
        assert_eq!(Scope::All.step(-1), Scope::Settings);
        assert_eq!(Scope::Settings.step(1), Scope::All);
        assert_eq!(Scope::Panes.step(1), Scope::Commands);
    }

    #[test]
    fn the_table_lists_what_the_shortcuts_bind() {
        let table = shortcut_table();
        let keys = |label: &str| {
            table
                .iter()
                .find(|(l, _)| *l == label)
                .map(|(_, k)| k.clone())
        };
        assert_eq!(keys("Settings").as_deref(), Some("⌘,"));
        assert_eq!(keys("Find and replace").as_deref(), Some("⌘F"));
        assert_eq!(keys("Command palette").as_deref(), Some("⌘K"));
        assert_eq!(keys("HTTP History").as_deref(), Some("⌘1"));
        assert_eq!(table.len(), bindings().len());
    }
}

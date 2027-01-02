//! The command palette (`/` or ⌘K, after Tern's): a search field, a row of category chips, the
//! matches grouped under headings, each an icon tile, a title, words of meta and its shortcut,
//! and a footer of key hints. A row is selected by a fill alone. Also the window's shortcuts,
//! from one table that both registers them and lists them (`shortcut_table`).

use std::path::PathBuf;
use std::rc::Rc;

use weft::kit::Tone;
use weft::motion::{Motion, Transition};
use weft::{
    Act, Align, Builtin, Cross, Cx, El, Icon, KeyEvent, Placement, Rect, Role, Shortcuts, Side,
    Strings, col, el, icon, overlay, row, text_field,
};

use super::launcher::{self, Category, Tool};
use super::workspace::{WorkspaceKind, saved_tab_count};
use super::{Axis, Dir, icons};
use crate::App;
use crate::backend::workspace_catalog::RecentWorkspace;
use crate::panes::settings::{self, Section};
use crate::panes::{Block, Pane, intercept};
use ui::{self, FadeScroll, Tokens, space, text};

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
            Scope::All => "shell.palette.scope_all",
            Scope::Panes => "shell.palette.scope_panes",
            Scope::Commands => "shell.palette.scope_commands",
            Scope::Proxy => "shell.palette.scope_proxy",
            Scope::Workspaces => "shell.palette.scope_workspaces",
            Scope::Settings => "shell.palette.scope_settings",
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
pub(super) enum Run {
    Pane(Pane),
    /// Analytics & Logs with its Logger sub-tab chosen.
    Logger,
    Files,
    NewNote,
    RequestNote,
    FindingNote,
    WorkspaceNote,
    StopAll,
    Tool(Tool),
    /// A row that is already what is open: it only closes the palette.
    Stay,
    Split(Axis, Pane),
    Move(Dir),
    ClosePane,
    ZoomPane,
    ReopenClosedTab,
    MoveTab(bool),
    ParkPane,
    UnparkPane(Block),
    FloatPane,
    DockPane(::workspace::Edge),
    Undock(::workspace::Edge),
    DockFloating,
    MoveFloating,
    EqualizeSplits,
    SizeSplit(f32),
    Find,
    Theme,
    Proxy,
    Browser,
    CopyCa,
    RevealCa,
    MacProxy,
    Workspace(PathBuf),
    OpenFolder,
    NewWorkspace,
    Settings,
    Section(Section),
    /// The About dialog.
    About,
}

/// What a workspace row knows besides its words.
#[derive(Clone, Debug, PartialEq)]
struct Work {
    path: PathBuf,
    current: bool,
    tabs: Option<usize>,
}

/// One row of the palette.
struct Entry {
    id: String,
    title: String,
    meta: Option<String>,
    glyph: Icon,
    keys: Option<String>,
    scope: Scope,
    /// The heading a tool stands under in the Panes list.
    category: Option<Category>,
    keywords: Vec<&'static str>,
    /// The English name of a pane or tool, which finds it as its title does in any language.
    english: &'static str,
    workspace: Option<Work>,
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
            category: None,
            keywords: Vec::new(),
            english: "",
            workspace: None,
            run,
        }
    }

    fn english(mut self, name: &'static str) -> Entry {
        self.english = name;
        self
    }

    fn category(mut self, category: Category) -> Entry {
        self.category = Some(category);
        self
    }

    fn workspace(mut self, work: Work) -> Entry {
        self.workspace = Some(work);
        self
    }

    fn keys(mut self, keys: Option<String>) -> Entry {
        self.keys = keys;
        self
    }

    fn meta(mut self, meta: impl Into<String>) -> Entry {
        self.meta = Some(meta.into());
        self
    }

    fn keywords(mut self, words: impl Into<Vec<&'static str>>) -> Entry {
        self.keywords = words.into();
        self
    }

    /// How well `needle` (lowercase) names this row, best first; `None` when it does not.
    /// A title match outranks a keyword match, so typing a pane's name picks that pane.
    fn rank(&self, needle: &str) -> Option<u8> {
        let title = self.title.to_lowercase();
        let english = self.english.to_lowercase();
        if needle.is_empty() || title == needle || english == needle {
            Some(0)
        } else if title.starts_with(needle) || english.starts_with(needle) {
            Some(1)
        } else if title.contains(needle) || english.contains(needle) {
            Some(2)
        } else if self.keywords.iter().any(|k| k.contains(needle)) {
            Some(3)
        } else {
            None
        }
    }
}

/// The chord the shortcut table binds for `id`, respecting user overrides or presets when set.
pub(crate) fn keys_of_app(app: &App, id: &str) -> Option<String> {
    let kb = &app.shell.keyboard_prefs;
    if kb.preset != super::keymap::KeymapPreset::Default || kb.overrides.contains_key(id) {
        let resolved =
            super::keymap::ResolvedKeymap::resolve(kb, &std::collections::BTreeMap::new());
        return resolved.chord_for(id);
    }
    keys_of(id)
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
    for (category, tools) in launcher::catalog() {
        for tool in tools {
            let keys = match tool {
                Tool::Pane(p) => keys_of(&format!("shell-pane-{}", p.id())),
                Tool::Group(_) => None,
            };
            out.push(
                Entry::new(
                    Scope::Panes,
                    tool.id(),
                    cx.text(tool.title_key()),
                    tool.icon(),
                    Run::Tool(tool),
                )
                .category(category)
                .keys(keys)
                .english(tool.title())
                .keywords(tool.keywords()),
            );
        }
    }
    // The File and Note panes have no cell in the + menu; the palette opens them.
    for p in [Pane::File, Pane::Note] {
        out.push(
            Entry::new(
                Scope::Panes,
                p.id(),
                cx.text(p.title_key()),
                p.icon(),
                Run::Pane(p),
            )
            .category(super::launcher::Category::Workbench)
            .english(p.title())
            .keywords(pane_keywords(p)),
        );
    }
    // A search also reaches a merged tool's sub-tabs, which the list itself folds away.
    if query {
        for p in Pane::ALL {
            if let Some(g) = p.group() {
                out.push(
                    Entry::new(
                        Scope::Panes,
                        p.id(),
                        cx.text(p.title_key()),
                        p.icon(),
                        Run::Pane(p),
                    )
                    .keys(keys_of(&format!("shell-pane-{}", p.id())))
                    .english(p.title())
                    .keywords(pane_keywords(p))
                    .meta(cx.text(g.title_key())),
                );
            }
        }
    }
    // The Logger is a sub-tab of Analytics & Logs, found by its own name.
    if query {
        out.push(
            Entry::new(
                Scope::Panes,
                "logger",
                cx.text("shell.palette.logger"),
                Pane::Dashboard.icon(),
                Run::Logger,
            )
            .keywords(["logs", "stream", "all tools"])
            .meta(cx.text(Pane::Dashboard.title_key())),
        );
    }
    out.push(
        Entry::new(
            Scope::Commands,
            "find",
            cx.text("shell.palette.find_and_replace"),
            icons::magnifier(),
            Run::Find,
        )
        .keys(keys_of("shell-find")),
    );
    out.push(
        Entry::new(
            Scope::Commands,
            "close-pane",
            cx.text("shell.palette.close_pane"),
            icons::close(),
            Run::ClosePane,
        )
        .keys(keys_of_app(app, "shell-close-pane")),
    );
    out.push(
        Entry::new(
            Scope::Commands,
            "zoom-pane",
            if app.shell.zoomed.is_some() {
                cx.text("shell.palette.unzoom_pane")
            } else {
                cx.text("shell.palette.zoom_pane")
            },
            Builtin::Layout.icon(),
            Run::ZoomPane,
        )
        .keys(keys_of_app(app, "shell-zoom-pane"))
        .keywords(["zoom", "maximize", "focus", "split"]),
    );
    out.push(
        Entry::new(
            Scope::Commands,
            "reopen-closed-tab",
            cx.text("shell.palette.reopen_closed_tab"),
            Builtin::Layers.icon(),
            Run::ReopenClosedTab,
        )
        .keys(keys_of_app(app, "shell-reopen-tab"))
        .keywords(["reopen", "restore", "undo", "tab"]),
    );
    for (id, label, forward) in [
        (
            "move-tab-left",
            cx.text("shell.palette.move_tab_left"),
            false,
        ),
        (
            "move-tab-right",
            cx.text("shell.palette.move_tab_right"),
            true,
        ),
    ] {
        out.push(
            Entry::new(
                Scope::Commands,
                id,
                label,
                Builtin::Layers.icon(),
                Run::MoveTab(forward),
            )
            .keywords(["reorder", "tab", "order"]),
        );
    }
    out.push(
        Entry::new(
            Scope::Commands,
            "park-pane",
            cx.text("shell.palette.park_focused_pane"),
            Builtin::Layers.icon(),
            Run::ParkPane,
        )
        .keys(keys_of_app(app, "shell-park-pane"))
        .keywords(["park", "stash", "hide", "layout"]),
    );
    out.push(
        Entry::new(
            Scope::Commands,
            "float-pane",
            cx.text("shell.palette.float_focused_pane_over_every"),
            Builtin::Layers.icon(),
            Run::FloatPane,
        )
        .keys(keys_of_app(app, "shell-float-pane"))
        .keywords(["float", "pip", "picture", "pin", "layout"]),
    );
    for edge in ::workspace::Edge::ALL {
        out.push(
            Entry::new(
                Scope::Commands,
                format!("dock-pane-{}", edge.id()),
                cx.format(
                    "shell.palette.dock_focused_pane_on",
                    &[("id", &cx.text(super::side_key(edge.id())))],
                ),
                Builtin::Layout.icon(),
                Run::DockPane(edge),
            )
            .keywords(["dock", "side", "panel", "edge", "layout"]),
        );
        if let Some(dock) = app.shell.layout_runtime.docks.get(edge) {
            out.push(
                Entry::new(
                    Scope::Commands,
                    format!("undock-{}", edge.id()),
                    cx.format(
                        "shell.palette.move_from_dock_to_tab",
                        &[
                            ("pane", &crate::panes::label(cx.strings(), dock.pane)),
                            ("edge", &cx.text(super::side_key(edge.id()))),
                        ],
                    ),
                    dock.pane.icon(),
                    Run::Undock(edge),
                )
                .meta(cx.text("shell.palette.docked"))
                .keywords(["undock", "dock", "restore", "tab"]),
            );
        }
    }
    if let Some(floating) = app.shell.floating() {
        out.push(
            Entry::new(
                Scope::Commands,
                "dock-floating",
                cx.format(
                    "shell.palette.dock_back_in_tab",
                    &[("crate", &(crate::panes::label(cx.strings(), floating)))],
                ),
                floating.icon(),
                Run::DockFloating,
            )
            .meta(cx.text("shell.palette.floating"))
            .keywords(["dock", "float", "pip", "restore"]),
        );
        out.push(
            Entry::new(
                Scope::Commands,
                "move-floating",
                cx.format(
                    "shell.palette.move_to_next_corner",
                    &[("crate", &(crate::panes::label(cx.strings(), floating)))],
                ),
                floating.icon(),
                Run::MoveFloating,
            )
            .meta(cx.text("shell.palette.floating"))
            .keywords(["corner", "float", "pip", "move"]),
        );
    }
    for &parked in &app.shell.layout_runtime.parked {
        out.push(
            Entry::new(
                Scope::Commands,
                format!("unpark-{}", parked.id()),
                cx.format(
                    "shell.palette.unpark",
                    &[("crate", &(crate::panes::label(cx.strings(), parked)))],
                ),
                parked.icon(),
                Run::UnparkPane(parked),
            )
            .meta(cx.text("shell.palette.parked"))
            .keywords(["unpark", "restore", "parked"]),
        );
    }
    out.push(
        Entry::new(
            Scope::Commands,
            "equalize-splits",
            cx.text("shell.palette.equalize_splits"),
            Builtin::Layout.icon(),
            Run::EqualizeSplits,
        )
        .keywords(["balance", "equal", "splits", "ratio"]),
    );
    for (id, label, ratio) in [
        (
            "size-split-third",
            cx.text("shell.palette.size_focused_split_to_1"),
            1.0 / 3.0,
        ),
        (
            "size-split-half",
            cx.text("shell.palette.size_focused_split_to_1_2"),
            0.5,
        ),
        (
            "size-split-two-thirds",
            cx.text("shell.palette.size_focused_split_to_2"),
            2.0 / 3.0,
        ),
    ] {
        out.push(
            Entry::new(
                Scope::Commands,
                id,
                label,
                Builtin::Layout.icon(),
                Run::SizeSplit(ratio),
            )
            .keywords(["size", "split", "resize", "third", "half"]),
        );
    }
    for dir in Dir::ALL {
        out.push(
            Entry::new(
                Scope::Commands,
                format!("move-{}", dir.label()),
                cx.format(
                    "shell.palette.move_pane",
                    &[("label", &cx.text(super::side_key(dir.label())))],
                ),
                Builtin::Move.icon(),
                Run::Move(dir),
            )
            .keys(keys_of(&format!("shell-move-{}", dir.label()))),
        );
    }
    let theme = if cx.is_dark() {
        cx.text("shell.palette.switch_to_light_theme")
    } else {
        cx.text("shell.palette.switch_to_dark_theme")
    };
    out.push(
        Entry::new(
            Scope::Commands,
            "files-toggle",
            cx.text("shell.palette.show_or_hide_files"),
            Builtin::Folder.icon(),
            Run::Files,
        )
        .keys(keys_of("shell-files-toggle"))
        .keywords(["files", "tree", "explorer", "sidebar"]),
    );
    out.push(
        Entry::new(
            Scope::Commands,
            "stop-all",
            cx.text("shell.footer.stop_all_tooltip"),
            Builtin::Stop.icon(),
            Run::StopAll,
        )
        .keys(keys_of("shell-stop-all"))
        .keywords(["stop", "cancel", "halt", "abort", "panic", "kill"]),
    );
    out.push(
        Entry::new(
            Scope::Commands,
            "note-new",
            cx.text("shell.palette.new_note"),
            Builtin::PenLine.icon(),
            Run::NewNote,
        )
        .english("New note")
        .keywords(["note", "write", "markdown"]),
    );
    out.push(
        Entry::new(
            Scope::Commands,
            "note-request",
            cx.text("shell.palette.note_for_selected_request"),
            Builtin::PenLine.icon(),
            Run::RequestNote,
        )
        .keywords(["note", "request", "history"]),
    );
    out.push(
        Entry::new(
            Scope::Commands,
            "note-finding",
            cx.text("shell.palette.note_for_selected_finding"),
            Builtin::PenLine.icon(),
            Run::FindingNote,
        )
        .keywords(["note", "finding"]),
    );
    out.push(
        Entry::new(
            Scope::Commands,
            "note-workspace",
            cx.text("shell.palette.workspace_note"),
            Builtin::PenLine.icon(),
            Run::WorkspaceNote,
        )
        .keywords(["note", "notes", "scratch"]),
    );
    out.push(
        Entry::new(
            Scope::Commands,
            "theme-toggle",
            theme,
            Builtin::Contrast.icon(),
            Run::Theme,
        )
        .keywords(["theme", "dark", "light", "appearance"]),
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
                    cx.format(
                        "shell.palette.split",
                        &[
                            ("title", &cx.text(p.title_key())),
                            ("label", &cx.text(super::side_key(axis.label()))),
                        ],
                    ),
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
            cx.text("shell.palette.stop_proxy"),
            icons::radio(),
            Run::Proxy,
        )
        .meta(addr.as_str()),
        None => Entry::new(
            Scope::Proxy,
            "proxy-toggle",
            cx.text("shell.palette.start_proxy"),
            icons::radio(),
            Run::Proxy,
        ),
    };
    out.push(proxy.keywords(["listener", "mitm"]));
    if super::system_proxy::offered() {
        let words = if app.mac_proxy.is_on() {
            "shell.palette.mac_proxy_off"
        } else {
            "shell.palette.mac_proxy_on"
        };
        out.push(
            Entry::new(
                Scope::Proxy,
                "mac-proxy-toggle",
                cx.text(words),
                icons::global(),
                Run::MacProxy,
            )
            .keywords(["system proxy", "macos", "apps", "networksetup"]),
        );
    }
    out.push(
        Entry::new(
            Scope::Proxy,
            "open-browser",
            cx.text("shell.palette.open_browser"),
            icons::global(),
            Run::Browser,
        )
        .keywords(["chrome", "testing"]),
    );
    out.push(
        Entry::new(
            Scope::Proxy,
            "copy-ca",
            cx.text("shell.palette.copy_ca_certificate"),
            icons::copy(),
            Run::CopyCa,
        )
        .keywords(["pem", "certificate", "trust", "copy ca"]),
    );
    out.push(
        Entry::new(
            Scope::Proxy,
            "reveal-ca",
            cx.format(
                "shell.palette.ca_certificate",
                &[("manager", &crate::i18n::file_manager_label())],
            ),
            icons::folder_2(),
            Run::RevealCa,
        )
        .keywords(["certificate", "finder", "explorer", "folder"]),
    );
    let tabs_of = |path: &std::path::Path| {
        app.shell
            .chrome
            .tab_counts
            .iter()
            .find(|(p, _)| p == path)
            .map(|(_, n)| *n)
    };
    if let Some(h) = &app.host {
        let name = recent_of(app, &h.folder).map_or(h.name(), |e| e.title());
        out.push(
            Entry::new(
                Scope::Workspaces,
                "workspace-current",
                name,
                WorkspaceKind::Local.icon(),
                Run::Stay,
            )
            .meta(super::footer::shown_path(app, &h.folder))
            .workspace(Work {
                path: recent_of(app, &h.folder)
                    .map_or_else(|| h.folder.clone(), |e| e.path.clone()),
                current: true,
                tabs: Some(app.shell.tabs.len()),
            }),
        );
    }
    for (i, w) in app.shell.workspace_recent.iter().enumerate() {
        if app
            .host
            .as_ref()
            .is_some_and(|h| same_folder(&h.folder, &w.path))
        {
            continue;
        }
        out.push(
            Entry::new(
                Scope::Workspaces,
                format!("workspace-{i}"),
                w.title(),
                WorkspaceKind::Local.icon(),
                Run::Workspace(w.path.clone()),
            )
            .meta(super::footer::shown_path(app, &w.path))
            .workspace(Work {
                path: w.path.clone(),
                current: false,
                tabs: tabs_of(&w.path),
            }),
        );
    }
    out.push(Entry::new(
        Scope::Workspaces,
        "open-folder",
        cx.text("shell.palette.open_folder"),
        icons::folder_2(),
        Run::OpenFolder,
    ));
    out.push(Entry::new(
        Scope::Workspaces,
        "new-workspace",
        cx.text("shell.palette.new_workspace"),
        icons::add(),
        Run::NewWorkspace,
    ));
    out.push(
        Entry::new(
            Scope::Settings,
            "settings",
            cx.text("shell.palette.settings"),
            icons::settings(),
            Run::Settings,
        )
        .keys(keys_of_app(app, "shell-settings"))
        .keywords(["preferences"]),
    );
    out.push(
        Entry::new(
            Scope::Commands,
            "about",
            cx.text("shell.menus.about_penta"),
            icons::info_circle(),
            Run::About,
        )
        .english("About Penta")
        .keywords(["about", "version"]),
    );
    for s in Section::ALL {
        out.push(
            Entry::new(
                Scope::Settings,
                format!("settings-{}", s.id()),
                cx.text(s.label()),
                s.icon(),
                Run::Section(s),
            )
            .meta(cx.text("shell.palette.settings")),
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

/// Whether two paths name one folder.
fn same_folder(a: &std::path::Path, b: &std::path::Path) -> bool {
    a == b
        || a.canonicalize()
            .ok()
            .zip(b.canonicalize().ok())
            .is_some_and(|(a, b)| a == b)
}

/// The listed workspace at `folder`.
pub(super) fn recent_of<'a>(app: &'a App, folder: &std::path::Path) -> Option<&'a RecentWorkspace> {
    app.shell
        .workspace_recent
        .iter()
        .find(|e| same_folder(&e.path, folder))
}

impl App {
    /// Open the palette on All.
    pub fn open_palette(&mut self) {
        self.shell.chrome.scope = Scope::All;
        self.read_tab_counts();
        self.palette.open();
    }

    /// Open the palette on its Workspaces category: the header's workspace button, the
    /// account menu and ⇧⌘O.
    pub fn open_workspaces(&mut self) {
        self.shell.chrome.scope = Scope::Workspaces;
        self.read_tab_counts();
        self.palette.open();
    }

    /// How many tabs each listed workspace but the open one has saved, read from its own store.
    fn read_tab_counts(&mut self) {
        self.shell.chrome.workspace_rename = None;
        let open = self.host.as_ref().map(|h| h.folder.clone());
        self.shell.chrome.tab_counts = self
            .shell
            .workspace_recent
            .iter()
            .filter(|e| !open.as_ref().is_some_and(|o| same_folder(o, &e.path)))
            .filter_map(|e| Some((e.path.clone(), saved_tab_count(&e.path)?)))
            .collect();
    }

    fn palette_scope(&mut self, scope: Scope) {
        self.shell.chrome.scope = scope;
        let q = self.palette.query().to_string();
        self.palette.set_query(q);
    }

    pub(super) fn run_entry(&mut self, act: &mut Act, run: Run, dark: bool) {
        self.palette.close();
        match run {
            Run::Pane(p) => self.open_pane(act, p),
            Run::Files => self.toggle_files_panel(act),
            Run::StopAll => super::stop::stop_everything(self),
            Run::RequestNote => match self.history.selected() {
                Some(id) => {
                    crate::panes::note::open_for(self, act, crate::panes::note::Attach::Request(id))
                }
                None => self.toast(
                    weft::kit::Tone::Warning,
                    self.text("shell.palette.select_request_first"),
                ),
            },
            Run::FindingNote => match self.findings.selected_finding().map(str::to_string) {
                Some(id) => {
                    crate::panes::note::open_for(self, act, crate::panes::note::Attach::Finding(id))
                }
                None => self.toast(
                    weft::kit::Tone::Warning,
                    self.text("shell.palette.select_finding_first"),
                ),
            },
            Run::NewNote => crate::panes::note::new_note(self, act),
            Run::WorkspaceNote => crate::panes::note::open_workspace_note(self, act),
            Run::Logger => {
                crate::panes::dashboard::show_logger(self);
                self.open_pane(act, Pane::Dashboard);
            }
            Run::Tool(tool) => {
                let pane = tool.pane(&self.shell.chrome.last_member, self.shell.profile);
                self.open_pane(act, pane);
            }
            Run::Stay => {}
            Run::Split(axis, p) => self.split_another(act, axis, p),
            Run::Move(dir) => self.move_focused_pane(act, dir),
            Run::ClosePane => {
                if let Some(pane) = self.shell.active_tab().map(|t| t.focus) {
                    self.close_pane(act, pane);
                }
            }
            Run::ZoomPane => self.toggle_zoom_pane(),
            Run::ReopenClosedTab => self.reopen_closed_tab(act),
            Run::MoveTab(forward) => self.move_active_tab(act, forward),
            Run::ParkPane => self.park_focused_pane(act),
            Run::UnparkPane(pane) => self.unpark_pane(act, pane),
            Run::FloatPane => self.float_focused_pane(act),
            Run::DockPane(edge) => self.dock_focused_pane(act, edge),
            Run::Undock(edge) => self.undock_pane(act, edge),
            Run::DockFloating => self.dock_floating_pane(act),
            Run::MoveFloating => {
                self.shell.move_floating();
            }
            Run::EqualizeSplits => self.equalize_splits(),
            Run::SizeSplit(ratio) => self.size_focused_split(ratio),
            Run::Find => super::find::toggle(self, act),
            Run::Theme => self.toggle_theme(act, dark),
            Run::Proxy => self.toggle_proxy(),
            Run::Browser => self.open_browser(),
            Run::CopyCa => self.copy_ca(),
            Run::RevealCa => self.reveal_ca(),
            Run::MacProxy => self.toggle_mac_proxy(),
            Run::Workspace(path) => self.switch_workspace(act, path),
            Run::OpenFolder => act.open_panel(
                "shell-workspace-pick",
                weft::OpenOptions::default()
                    .directories(true)
                    .title(self.text("shell.palette.open_workspace_folder")),
            ),
            Run::NewWorkspace => self.open_workspace_gate(),
            Run::Settings => settings::open(self, act),
            Run::Section(s) => settings::open_section(self, act, s),
            Run::About => self.shell.chrome.about = true,
        }
    }
}

pub(super) fn pane_keywords(p: Pane) -> &'static [&'static str] {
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
            "logger",
            "logs",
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
        Pane::Agent => &[
            "mentor",
            "acp",
            "btw",
            "side question",
            "autonomous",
            "ai",
            "approvals",
        ],
        Pane::Tools => &["plugins", "mcp", "labs", "guides"],
        Pane::Extensions => &["luau", "yaml", "custom checks"],
        Pane::Notes => &["notes", "kb", "docs", "knowledge", "playbooks", "skills"],
        Pane::File => &["files", "editor", "viewer"],
        Pane::Note => &["notes", "markdown", "memo"],
        Pane::Terminal => &["pty", "shell", "cli"],
        Pane::CodeReview => &["w13", "w14", "variant", "opengrep", "stride", "atlas"],
        Pane::Bench => &["w20", "eval", "asr", "inspect", "garak", "gate"],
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
        .label(cx.text(scope.label()))
        .selected(on)
        .h(tk.tag_h + space::XS)
        .pad_xy(space::MD, 0.0)
        .radius(tk.radius.control)
        .align(Align::Center)
        .hover_fill(ui::color::hover(t))
        .on_press(move |s: &mut App| s.palette_scope(scope))
        .child(text::label(t, cx.text(scope.label())).color(if on {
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
    /// A category's heading in the Panes list.
    Category(Category),
    /// The entry at this place of the shown entries.
    Row(usize),
}

/// The list of the palette's rows: only the ones in sight are built.
const ITEMS: &str = "shell-palette-items";

/// The height of a category's heading.
const HEAD_H: f32 = 32.0;
/// The height of a category's heading in the Panes list.
const CATEGORY_H: f32 = 28.0;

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
        .child(text::caption(cx.theme(), cx.text(scope.label())))
}

/// A category's heading in the Panes list: quieter than a scope's.
fn category_heading(cx: &Cx, category: Category) -> El<App> {
    row()
        .key(format!("shell-palette-group-panes-{}", category.id()))
        .w_full()
        .h(CATEGORY_H)
        .align(Align::End)
        .pad_edges(weft::Edges {
            top: 0.0,
            right: space::SM,
            bottom: space::XS,
            left: space::SM,
        })
        .child(
            text::caption(cx.theme(), cx.text(category.label()))
                .color(cx.theme().colors.text_muted),
        )
}

/// The words of a workspace's tab count.
fn tab_count(words: &Strings, n: usize) -> String {
    words.plural("shell.palette.tab_count", n as f64, &[])
}

/// The tail of a workspace row: its tab count, the mark of the open one, and Rename and
/// Remove while the row is reached.
fn workspace_tail(cx: &Cx, e: &Entry, work: &Work) -> Vec<El<App>> {
    let t = cx.theme();
    let mut out = Vec::new();
    if let Some(n) = work.tabs {
        out.push(
            text::caption(t, tab_count(cx.strings(), n))
                .key(format!("shell-palette-tabs-{}", e.id))
                .shrink(0.0),
        );
    }
    if work.current {
        out.push(ui::tag(cx, cx.text("shell.palette.current"), Tone::Accent));
    }
    let (path, title) = (work.path.clone(), e.title.clone());
    out.push(
        ui::chrome_button(
            &format!("shell-palette-rename-{}", e.id),
            &cx.format("shell.palette.rename", &[("title", &e.title)]),
            Builtin::Pencil.icon(),
        )
        .on_press(move |s: &mut App, a| {
            s.shell.chrome.workspace_rename = Some((path.clone(), title.clone()));
            a.focus("shell-palette-rename");
        })
        .build(cx)
        .show_on_hover(),
    );
    if !work.current {
        let path = work.path.clone();
        out.push(
            ui::chrome_button(
                &format!("shell-palette-remove-{}", e.id),
                &cx.format(
                    "shell.palette.remove_from_list_its_folder",
                    &[("title", &e.title)],
                ),
                icons::close(),
            )
            .on_press(move |s: &mut App, _| s.forget_recent_workspace(&path))
            .build(cx)
            .show_on_hover(),
        );
    }
    out
}

/// The field a workspace's title becomes while it is renamed: Enter keeps the name, Escape
/// leaves it, an empty name takes the workspace's own back.
fn rename_field(cx: &Cx, work: &Work, draft: &str) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let path = work.path.clone();
    text_field("shell-palette-rename")
        .label(cx.text("shell.palette.workspace_name"))
        .value(draft)
        .grow(1.0)
        .min_w(0.0)
        .h(tk.control_h)
        .font_size(tk.text.body.size)
        .color(t.colors.text_strong)
        .on_change(|s: &mut App, _, v: &str| {
            if let Some((_, d)) = s.shell.chrome.workspace_rename.as_mut() {
                *d = v.to_string();
            }
        })
        .on_key_with(move |s: &mut App, a, ev: &KeyEvent| match ev.key.as_str() {
            "Enter" => {
                if let Some((_, name)) = s.shell.chrome.workspace_rename.take() {
                    s.rename_workspace(&path, &name);
                }
                a.focus("shell-palette:search");
                true
            }
            "Escape" => {
                s.shell.chrome.workspace_rename = None;
                a.focus("shell-palette:search");
                true
            }
            _ => false,
        })
}

fn entry_row(cx: &Cx, e: &Entry, selected: bool, renaming: Option<&str>, run: Handler) -> El<App> {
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
        .animate(Motion::ease(t.motion.fast));
    r = match (&e.workspace, renaming) {
        (Some(work), Some(draft)) => r.child(rename_field(cx, work, draft)),
        _ => r.child(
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
        ),
    };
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
    if let Some(work) = &e.workspace {
        r = r.children(workspace_tail(cx, e, work));
    }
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
    let mut sorted = None;
    for (i, e) in rows.iter().enumerate() {
        if under != Some(e.scope) {
            under = Some(e.scope);
            sorted = None;
            items.push(Item::Heading(e.scope));
        }
        // With no query the Panes list stands in its categories; a search ranks across them.
        if query.is_empty() && e.scope == Scope::Panes && e.category != sorted {
            sorted = e.category;
            if let Some(c) = sorted {
                items.push(Item::Category(c));
            }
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
        .label(cx.text("shell.palette.search_commands"))
        .placeholder(cx.text("shell.palette.run_command_or_go_to"))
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
        .label(cx.text("shell.palette.categories"))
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
        .label(cx.text("shell.palette.commands"))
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
                cx.text("shell.palette.nothing_matches"),
                Some(cx.text("shell.palette.try_other_words_or_another")),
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
                    Item::Category(c) => format!("shell-palette-group-panes-{}", c.id()),
                    Item::Row(r) => format!("shell-palette-row-{}", row_rows[r].id),
                },
                move |app: &App, cx: &Cx, i| match items[i] {
                    Item::Heading(s) => heading(cx, s),
                    Item::Category(c) => category_heading(cx, c),
                    Item::Row(r) => {
                        let e = &rows[r];
                        let renaming = app
                            .shell
                            .chrome
                            .workspace_rename
                            .as_ref()
                            .filter(|(p, _)| e.workspace.as_ref().is_some_and(|w| &w.path == p))
                            .map(|(_, draft)| draft.as_str());
                        entry_row(cx, e, r == active, renaming, runs[r].clone())
                    }
                },
            )
            .gap(space::XXS)
            .overscan(OVERSCAN_PX)
            .estimate(move |i| match estimate_items[i] {
                Item::Heading(_) => HEAD_H,
                Item::Category(_) => CATEGORY_H,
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
        .label(cx.text("shell.palette.command_palette"))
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
    let fixed: [(&'static str, &'static str, &'static str, Action); 16] = [
        (
            "mod+b",
            "shell-files-toggle",
            "Show or hide files",
            Box::new(|s: &mut App, a: &mut Act| s.toggle_files_panel(a)),
        ),
        (
            "mod+shift+e",
            "shell-files-filter",
            "Filter files",
            Box::new(|s: &mut App, a: &mut Act| s.focus_files_filter(a)),
        ),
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
            "mod+shift+o",
            "shell-workspaces",
            "Switch workspace",
            Box::new(|s: &mut App, _: &mut Act| {
                if !s.palette.is_open() || s.shell.chrome.scope != Scope::Workspaces {
                    s.open_workspaces();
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
            "mod+shift+enter",
            "shell-zoom-pane",
            "Zoom pane",
            Box::new(|s: &mut App, _: &mut Act| s.toggle_zoom_pane()),
        ),
        (
            "alt+shift+mod+t",
            "shell-reopen-tab",
            "Reopen closed tab",
            Box::new(|s: &mut App, a: &mut Act| s.reopen_closed_tab(a)),
        ),
        (
            "alt+mod+f",
            "shell-float-pane",
            "Float focused pane over every tab",
            Box::new(|s: &mut App, a: &mut Act| s.float_focused_pane(a)),
        ),
        (
            "alt+mod+p",
            "shell-park-pane",
            "Park focused pane",
            Box::new(|s: &mut App, a: &mut Act| s.park_focused_pane(a)),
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
        (
            "alt+mod+s",
            "shell-stop-all",
            "Stop all",
            Box::new(|s: &mut App, _: &mut Act| super::stop::stop_everything(s)),
        ),
    ];
    out.extend(
        fixed
            .into_iter()
            .map(|(chord, id, label, run)| (chord, id.to_string(), label, run)),
    );
    out
}

/// Normalize a live Weft [`KeyEvent`] into a [`super::keymap::KeyChord`] honoring `swap_ctrl_cmd`.
fn event_to_chord(ev: &KeyEvent, swap_ctrl_cmd: bool) -> Option<super::keymap::KeyChord> {
    let key = match ev.key.as_str() {
        "ArrowLeft" => "Left".to_string(),
        "ArrowRight" => "Right".to_string(),
        "ArrowUp" => "Up".to_string(),
        "ArrowDown" => "Down".to_string(),
        "Escape" => "Esc".to_string(),
        "Enter" => "Enter".to_string(),
        " " | "Space" => "Space".to_string(),
        "Tab" => "Tab".to_string(),
        "Backspace" => "Backspace".to_string(),
        "Delete" => "Delete".to_string(),
        "Control" | "Shift" | "Alt" | "Meta" | "Super" => return None,
        other if other.len() == 1 => other.to_ascii_uppercase(),
        other => other.to_string(),
    };
    let (ctrl, cmd) = if swap_ctrl_cmd {
        (ev.mods.cmd, ev.mods.ctrl)
    } else {
        (ev.mods.ctrl, ev.mods.cmd)
    };
    Some(super::keymap::KeyChord {
        mods: super::keymap::KeyMods {
            ctrl,
            alt: ev.mods.alt,
            shift: ev.mods.shift,
            cmd,
        },
        key,
        modifier_tap: false,
    })
}

/// Dispatch a command ID from [`bindings`] (or extended keymap commands).
pub(super) fn run_command_by_id(app: &mut App, act: &mut Act, id: &str) -> bool {
    let live = OVER_DIALOGS.contains(&id);
    if !live && covered(app) {
        return false;
    }
    for (_, cmd_id, _, run) in bindings() {
        if cmd_id == id {
            run(app, act);
            return true;
        }
    }
    match id {
        "shell-split-right" => {
            if app.shell.active_tab().is_none() {
                return false;
            }
            app.split_another(act, Axis::Right, Pane::Terminal);
            true
        }
        "shell-split-down" => {
            if app.shell.active_tab().is_none() {
                return false;
            }
            app.split_another(act, Axis::Down, Pane::Terminal);
            true
        }
        "shell-equalize-splits" => {
            app.equalize_splits();
            true
        }
        _ => false,
    }
}

/// Live window-level key dispatcher honoring `app.shell.keyboard_prefs`: handles dynamic
/// runtime rebinds, preset changes, `swap_ctrl_cmd`, and multi-key prefix sequences (`Ctrl+B` …).
pub fn dispatch_key_window(app: &mut App, act: &mut Act, ev: &KeyEvent) -> bool {
    let kb = app.shell.keyboard_prefs.clone();
    let Some(chord) = event_to_chord(ev, kb.swap_ctrl_cmd) else {
        return false;
    };
    let resolved = super::keymap::ResolvedKeymap::resolve(&kb, &std::collections::BTreeMap::new());

    if let Some(prefix) = app.shell.pending_prefix.take() {
        let two = super::keymap::KeySequence(vec![prefix, chord.clone()]);
        if let Some(entry) = resolved
            .bindings
            .iter()
            .find(|e| e.sequence.as_ref() == Some(&two))
        {
            return run_command_by_id(app, act, &entry.id);
        }
        return false;
    }

    // Check whether this chord starts any multi-key sequence in the active resolved keymap.
    let starts_multi = resolved.bindings.iter().any(|e| {
        e.sequence
            .as_ref()
            .is_some_and(|seq| seq.0.len() >= 2 && seq.0[0] == chord)
    });
    if starts_multi {
        app.shell.pending_prefix = Some(chord);
        return true;
    }

    let single = super::keymap::KeySequence(vec![chord]);
    if let Some(entry) = resolved
        .bindings
        .iter()
        .find(|e| e.sequence.as_ref() == Some(&single))
    {
        return run_command_by_id(app, act, &entry.id);
    }
    false
}

/// Whether `id` is still active at its static registration chord under the current `KeyboardPrefs`.
fn static_chord_still_active(
    prefs: &super::keymap::KeyboardPrefs,
    id: &str,
    static_chord: &str,
) -> bool {
    if let Some(ov) = prefs.overrides.get(id) {
        return match ov {
            super::keymap::KeybindOverride::Unbind => false,
            super::keymap::KeybindOverride::Bind(raw) => super::keymap::KeySequence::parse(raw)
                .ok()
                .and_then(|seq| seq.to_weft_chord(prefs.swap_ctrl_cmd))
                .is_some_and(|c| c.eq_ignore_ascii_case(static_chord)),
        };
    }
    if prefs.preset == super::keymap::KeymapPreset::Default && !prefs.swap_ctrl_cmd {
        return true;
    }
    let resolved =
        super::keymap::ResolvedKeymap::resolve(prefs, &std::collections::BTreeMap::new());
    match resolved.bindings.iter().find(|e| e.id == id) {
        Some(entry) => entry
            .sequence
            .as_ref()
            .and_then(|seq| seq.to_weft_chord(prefs.swap_ctrl_cmd))
            .is_some_and(|c| c.eq_ignore_ascii_case(static_chord)),
        None => true,
    }
}

/// Build the window's [`Shortcuts`] table resolved against `prefs`.
pub fn shortcuts_for(prefs: &super::keymap::KeyboardPrefs) -> Shortcuts<App> {
    let resolved =
        super::keymap::ResolvedKeymap::resolve(prefs, &std::collections::BTreeMap::new());
    bindings()
        .into_iter()
        .fold(Shortcuts::new(), |table, (default_chord, id, _, run)| {
            if matches!(
                prefs.overrides.get(&id),
                Some(super::keymap::KeybindOverride::Unbind)
            ) {
                return table;
            }
            let effective_chord = effective_chord(prefs, &resolved, &id, default_chord);
            let live = OVER_DIALOGS.contains(&id.as_str());
            let id_check = id.clone();
            let chord_check = effective_chord.clone();
            table.bind(&effective_chord, &id, move |s: &mut App, a| {
                if !static_chord_still_active(&s.shell.keyboard_prefs, &id_check, &chord_check) {
                    return;
                }
                if live || !covered(s) {
                    run(s, a);
                }
            })
        })
}

/// The chord the window's table binds `id` to under `prefs`.
fn effective_chord(
    prefs: &super::keymap::KeyboardPrefs,
    resolved: &super::keymap::ResolvedKeymap,
    id: &str,
    default_chord: &str,
) -> String {
    resolved
        .bindings
        .iter()
        .find(|e| e.id == id)
        .and_then(|e| e.sequence.as_ref())
        .and_then(|seq| seq.to_weft_chord(prefs.swap_ctrl_cmd))
        .unwrap_or_else(|| {
            if prefs.swap_ctrl_cmd {
                swap_weft_mod_ctrl(default_chord)
            } else {
                default_chord.to_string()
            }
        })
}

/// Whether the chord the window's table has for `id` still runs it: not after it was unbound
/// or rebound in Settings, which the table (made at start) does not follow.
pub(super) fn chord_still_bound(app: &App, id: &str) -> bool {
    let started = app
        .shell
        .chrome
        .bound_keys
        .get()
        .unwrap_or(&app.shell.keyboard_prefs);
    let resolved =
        super::keymap::ResolvedKeymap::resolve(started, &std::collections::BTreeMap::new());
    let default_chord = DEFAULTS.with(|d| d.get(id).copied());
    default_chord.is_some_and(|d| {
        let chord = effective_chord(started, &resolved, id, d);
        static_chord_still_active(&app.shell.keyboard_prefs, id, &chord)
    })
}

thread_local! {
    /// Each shortcut's default chord, by its id.
    static DEFAULTS: std::collections::HashMap<String, &'static str> =
        bindings().into_iter().map(|(chord, id, ..)| (id, chord)).collect();
}

fn swap_weft_mod_ctrl(chord: &str) -> String {
    chord
        .split('+')
        .map(|part| match part {
            "mod" => "ctrl",
            "ctrl" => "mod",
            other => other,
        })
        .collect::<Vec<_>>()
        .join("+")
}

/// The window's default shortcuts.
pub fn shortcuts() -> Shortcuts<App> {
    shortcuts_for(&super::keymap::KeyboardPrefs::default())
}

/// The shortcuts that still work while a dialog covers the panes: the ones that open a popup
/// or leave the app, and the emergency stop. The rest act on panes the person cannot see.
pub(super) const OVER_DIALOGS: [&str; 6] = [
    "shell-settings",
    "shell-workspaces",
    "shell-palette",
    "shell-palette-slash",
    "shell-quit",
    "shell-stop-all",
];

/// Whether a dialog of the window (not one that a pane draws) covers the panes.
pub(super) fn covered(app: &App) -> bool {
    app.shell.workspace_gate_open
        || app.shell.chrome.about
        || app.palette.is_open()
        || app.scope.open
        || app.message.results.is_some()
        || app.message.page.is_some()
        || app.tag_preview.is_some()
        || app.decoded.is_some()
        || app.crash_report.is_some()
        || crate::panes::files::is_asking(app)
}

//! The shell: the top bar, the tabs, each tab's split tree of panes drawn as islands, the
//! notifications, the command palette and the shortcuts. Only the Appearance settings and the
//! tab strip (its tabs, splits, colours and groups) persist; the first run opens one HTTP
//! History tab.
//!
//! The layout holds blocks ([`Block`]): a kind of pane and which of that kind it is. Most kinds
//! hold one state for the whole app, so they are open in at most one place (opened or split in
//! where they already are, they move there); a kind that keeps its state per instance, the
//! terminal, can be open in several.

pub mod account_browser;
mod actions;
pub mod appearance;
mod backups;
pub mod browser;
mod elsewhere;
pub mod find;
pub mod footer;
pub mod host;
pub mod icons;
#[cfg(test)]
mod idle;
pub mod keymap;
mod launcher;
pub mod layout_state;
mod menubar;
mod menus;
mod palette;
pub mod phone;
pub(crate) mod profile;
mod recording;
pub mod rendering;
mod stage;
pub(crate) mod stop;
mod tab_drag;
pub mod tabs;
mod topbar;
mod workspace;

use std::time::{SystemTime, UNIX_EPOCH};

use weft::kit::{DropdownModel, Tone};

use crate::backend::workspace_catalog::RecentWorkspace;
use crate::panes::{Block, Pane};
use appearance::Appearance;

/// Read again which accounts a testing browser can be opened for.
pub(crate) fn refresh_accounts(app: &mut crate::App) {
    let Some(host) = app.host.clone() else {
        app.shell.accounts.clear();
        return;
    };
    let epoch = app.workspace_epoch;
    app.spawn(host.browser_accounts(), move |app, _, accounts| {
        // Roles that cannot be read give none: Authz says why.
        if app.workspace_epoch == epoch {
            app.shell.accounts = accounts.unwrap_or_default();
        }
    });
}

/// A colour as the browser's theme setting takes it.
pub(crate) fn rgb(color: weft::Color) -> [u8; 3] {
    // Channels are 0 to 1, so the cast only rounds.
    [color.r, color.g, color.b].map(|c| (c.clamp(0.0, 1.0) * 255.0).round() as u8)
}

pub use menubar::menu_bar;
pub(crate) use palette::keys_of_app;
pub use palette::{dispatch_key_window, palette, shortcuts_for};
pub use stage::{pane_body_size, stage};
pub use topbar::{open_browser_button, top_bar, traffic_lights};
pub use workspace::{GateError, GateField, workspace_gate};

pub use ::workspace::{Axis, Dir, Node, SplitNode, Zone};
use ::workspace::{RATIO_RANGE, set_parent_split_ratio};

#[derive(Clone, Debug, PartialEq)]
pub struct Tab {
    pub id: u32,
    pub root: Node<Block>,
    /// The pane with focus: the one an accent edge marks and a split goes beside.
    pub focus: Block,
    pub color: tabs::TabColor,
    /// The [`tabs::TabGroup`] it belongs to.
    pub group: Option<u32>,
}

impl Tab {
    pub fn panes(&self) -> Vec<Block> {
        let mut out = Vec::new();
        self.root.panes(&mut out);
        out
    }

    /// What the tab strip calls the tab: the open file's or note's name for a File or Note
    /// pane, else [`Tab::title`].
    pub fn title_in(&self, app: &crate::App) -> String {
        match self.focus.kind {
            Pane::File => crate::panes::files::tab_title(app),
            Pane::Note => crate::panes::note::tab_title(app),
            _ => app.text(
                self.focus
                    .group()
                    .map_or(self.focus.title_key(), |g| g.title_key()),
            ),
        }
    }

    /// The focused pane's tool: its group's title (Proxy, Target) or its own, never the title
    /// of a sub-tab of the group, whatever else the tab holds.
    pub fn title(&self) -> String {
        let focus = self.focus;
        focus
            .group()
            .map_or(focus.title(), |g| g.title())
            .to_string()
    }
}

/// One entry of the notification history: every toast the app showed.
#[derive(Clone, Debug)]
pub struct Note {
    pub tone: Tone,
    pub text: String,
    /// Unix ms when it was shown.
    pub at: u64,
    pub read: bool,
}

/// How many notifications the history keeps.
const NOTES_KEPT: usize = 50;

/// The key of a side's name (`Dir::label`, `Axis::label`, `Edge::id`), to put in a sentence.
pub(crate) fn side_key(word: &str) -> &'static str {
    match word {
        "left" => "shell.side.left",
        "right" => "shell.side.right",
        "up" => "shell.side.up",
        "down" => "shell.side.down",
        "top" => "shell.side.top",
        _ => "shell.side.bottom",
    }
}

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// A divider drag under way: the split and its ratio when the drag began.
#[derive(Clone, Copy, Debug)]
struct Drag {
    split: u32,
    from: f32,
}

#[derive(Debug, Default)]
pub struct State {
    pub tabs: Vec<Tab>,
    /// The tab groups, in no order of their own: a group sits where its first tab does.
    pub groups: Vec<tabs::TabGroup>,
    pub active: usize,
    next_id: u32,
    /// The tab strip as last saved (`App::save_tabs`).
    saved_layout: String,
    /// A write of the layout is running, and the newest layout that waits for it.
    saving: bool,
    /// The files panel's width when its divider was taken hold of.
    files_drag_w: f32,
    /// The size a dock had when the drag of its divider began.
    dock_drag: f32,
    pending_layout: Option<String>,
    pub appearance: Appearance,
    pub notes: Vec<Note>,
    drag: Option<Drag>,
    /// Find and replace: the pane it is open for, the query and its options.
    find: find::State,
    /// The top bar's menus, tab menu, palette scope and status-bar readings (shell/menus.rs).
    chrome: menus::Chrome,
    /// The + popover.
    add_menu: DropdownModel,
    ca_menu: DropdownModel,
    /// Open browser, when it has accounts to choose from.
    browser_menu: DropdownModel,
    /// The accounts a testing browser can be opened for.
    pub accounts: Vec<account_browser::BrowserAccount>,
    /// The list of every tab, offered while the strip cannot show them all.
    tab_list: DropdownModel,
    bell: DropdownModel,
    /// The tab strip's view and content widths when last laid out.
    tab_strip: (f32, f32),
    /// A testing browser launch is under way.
    pub opening_browser: bool,
    /// The open overflow menu, by its key: a toolbar's "More" (`ui::toolbar`), a segmented
    /// control folded into a menu in a compact pane (`ui::Segmented::fold`).
    pub overflow: Option<String>,
    /// Whether the Workspace Gate / Switcher modal dialog is open.
    pub workspace_gate_open: bool,
    /// Recent workspaces loaded from `~/.penta/desktop.json` for the switcher modal.
    pub workspace_recent: Vec<RecentWorkspace>,
    /// Folder path input in the "Create New Workspace" form.
    pub workspace_create_path: String,
    /// The person typed or picked that folder, so the name no longer proposes one.
    pub workspace_create_path_chosen: bool,
    /// Workspace name input in the "Create New Workspace" form.
    pub workspace_create_name: String,
    /// Why the last open or create failed, and the field it is about.
    pub workspace_gate_error: Option<workspace::GateError>,
    /// Which panes the open workspace lists.
    pub profile: ::settings::profile::WorkspaceProfile,
    /// Comprehensive layout preferences.
    pub layout_prefs: layout_state::LayoutPrefs,
    /// Parked panes, saved layout presets, and pre-mutation rearrangement undo snapshot.
    pub layout_runtime: layout_state::LayoutRuntime,
    /// Layered keyboard shortcut and input preferences.
    pub keyboard_prefs: keymap::KeyboardPrefs,
    /// Pending first chord of a multi-key prefix shortcut sequence (e.g. `Ctrl+B`).
    pub pending_prefix: Option<keymap::KeyChord>,
    /// Block temporarily zoomed to fill its active tab (`⇧⌘↩`).
    pub zoomed: Option<Block>,
    /// Recently closed tabs (newest last, capped to 20) for `⌥⇧⌘T` Reopen Closed Tab.
    pub closed_tabs: Vec<Vec<Block>>,
    /// Rendering engine and debug overlay preferences.
    pub rendering_prefs: rendering::RenderingPrefs,
    /// What a new terminal starts with (shell, scrollback, prompt, copy on select).
    pub terminal_prefs: settings::terminal::TerminalPrefs,
    /// Terminal security (OSC 52/8/9, paste guards, output folding, command lenses).
    pub terminal_security_prefs: settings::terminal::TerminalSecurityPrefs,
    /// Files & editor preferences (auto-save, line numbers, wrap, tab width, sort).
    pub editor_prefs: settings::editor::EditorPrefs,
    /// Structured in-memory application log ring buffer.
    pub app_logs: domain::AppLogRingBuffer,
    /// Rolling 240-frame performance monitor and Chrome Trace recorder.
    pub perf_monitor: domain::PerformanceMonitor,
}

impl State {
    fn next_id(&mut self) -> u32 {
        self.next_id += 1;
        self.next_id
    }

    pub fn active_tab(&self) -> Option<&Tab> {
        self.tabs.get(self.active)
    }

    /// The pane is the one with focus in the active tab: it may take the keys when it opens. One
    /// beside another, floating or docked may not, as it is told so at every change of tab.
    pub fn in_front(&self, pane: impl Into<Block>) -> bool {
        let pane = pane.into();
        self.active_tab().is_some_and(|tab| tab.focus == pane)
    }

    /// The pane is out of the tabs and in view with every one of them: it floats or is docked.
    pub fn aside(&self, pane: impl Into<Block>) -> bool {
        let pane = pane.into();
        self.floating() == Some(pane) || self.layout_runtime.docks.edge_of(pane).is_some()
    }

    /// The pane is in the active tab, floats over it, or is docked beside it.
    pub fn visible(&self, pane: impl Into<Block>) -> bool {
        let pane = pane.into();
        self.aside(pane) || self.active_tab().is_some_and(|t| t.root.contains(pane))
    }

    /// Every pane the layout holds: in the tabs, parked and floating.
    pub fn blocks(&self) -> Vec<Block> {
        let mut out = Vec::new();
        for tab in &self.tabs {
            tab.root.panes(&mut out);
        }
        out.extend(&self.layout_runtime.parked);
        out.extend(self.floating());
        out.extend(self.layout_runtime.docks.panes());
        out
    }

    /// The pane floating over every tab.
    pub fn floating(&self) -> Option<Block> {
        self.layout_runtime.floating.map(|(p, _)| p)
    }

    /// `pane` is about to be placed in a tab: it is no longer parked or floating.
    fn unstash(&mut self, pane: impl Into<Block>) {
        let pane = pane.into();
        self.layout_runtime.unpark(pane);
        self.layout_runtime.docks.remove(pane);
        if self.floating() == Some(pane) {
            self.layout_runtime.floating = None;
        }
    }

    fn tab_of(&self, pane: impl Into<Block>) -> Option<usize> {
        let pane = pane.into();
        self.tabs.iter().position(|t| t.root.contains(pane))
    }

    /// Go to the tab that holds `pane` and focus it. A group member not open takes the
    /// island of its group shown nearest (the active tab, else the first tab with one); any
    /// other pane opens in a new tab.
    pub fn reveal(&mut self, pane: impl Into<Block>) {
        let pane = pane.into();
        if self.aside(pane) {
            // It is in view over or beside the tabs already.
        } else if let Some(at) = self.tab_of(pane) {
            self.active = at;
            self.tabs[at].focus = pane;
        } else if let Some((at, island)) = self.group_island(pane) {
            self.active = at;
            self.show_member(island, pane);
        } else {
            self.push_tab(pane);
        }
    }

    /// The tab and island showing a member of `pane`'s group: the active tab first, and in a
    /// tab its focused pane before the others.
    fn group_island(&self, pane: impl Into<Block>) -> Option<(usize, Block)> {
        let pane = pane.into();
        let group = pane.group()?;
        let island = |t: &Tab| {
            Some(t.focus)
                .filter(|p| p.group() == Some(group))
                .or_else(|| t.panes().into_iter().find(|p| p.group() == Some(group)))
        };
        self.active_tab()
            .and_then(island)
            .map(|p| (self.active, p))
            .or_else(|| {
                self.tabs
                    .iter()
                    .enumerate()
                    .find_map(|(at, t)| island(t).map(|p| (at, p)))
            })
    }

    fn push_tab(&mut self, pane: impl Into<Block>) {
        let pane = pane.into();
        self.unstash(pane);
        let id = self.next_id();
        self.tabs.push(Tab {
            id,
            root: Node::Leaf(pane),
            focus: pane,
            color: tabs::TabColor::default(),
            group: None,
        });
        self.active = self.tabs.len() - 1;
    }

    /// Take `pane` out of whichever tab holds it; a tab left empty closes.
    fn detach(&mut self, pane: impl Into<Block>) {
        let pane = pane.into();
        self.unstash(pane);
        if self.zoomed == Some(pane) {
            self.zoomed = None;
        }
        let Some(at) = self.tab_of(pane) else { return };
        let tab = &mut self.tabs[at];
        let root = std::mem::replace(&mut tab.root, Node::Leaf(pane));
        match root.without(pane) {
            Some(mut rest) => {
                if tab.focus == pane {
                    tab.focus = rest.first_pane();
                }
                if self.layout_prefs.balance_splits_automatically {
                    ::workspace::equalize_node_ratios(&mut rest);
                }
                tab.root = rest;
            }
            None => self.remove_tab(at),
        }
    }

    fn remove_tab(&mut self, at: usize) {
        if at >= self.tabs.len() {
            return;
        }
        let removed = self.tabs.remove(at);
        if self.zoomed.is_some_and(|z| removed.root.contains(z)) {
            self.zoomed = None;
        }
        if self.active > at || self.active >= self.tabs.len() {
            self.active = self.active.saturating_sub(1);
        }
        self.prune_groups();
    }

    /// Remember what the window's shortcut table was made from.
    pub(crate) fn keys_bound(&self, prefs: &keymap::KeyboardPrefs) {
        // Set once, when the window is set up.
        let _ = self.chrome.bound_keys.set(prefs.clone());
    }

    /// Reopen the most recently closed tab (with its split layout). Returns `true` if one was restored.
    pub fn reopen_closed_tab(&mut self) -> bool {
        let Some(panes) = self.closed_tabs.pop() else {
            return false;
        };
        let Some((&first, rest)) = panes.split_first() else {
            return false;
        };
        self.open_in_new_tab(first);
        for &pane in rest {
            let _ = self.split(Axis::Right, pane);
        }
        true
    }

    /// Toggle zooming the active tab's focused pane to fill the whole tab.
    pub fn toggle_zoom(&mut self) -> bool {
        let Some(tab) = self.tabs.get(self.active) else {
            return false;
        };
        if matches!(tab.root, Node::Leaf(_)) {
            self.zoomed = None;
            return false;
        }
        if self.zoomed == Some(tab.focus) {
            self.zoomed = None;
        } else {
            self.zoomed = Some(tab.focus);
        }
        true
    }

    /// Set the ratio of the split immediately containing the focused pane (`0.2..=0.8`).
    pub fn size_focused_split(&mut self, ratio: f32) -> bool {
        let Some(tab) = self.tabs.get_mut(self.active) else {
            return false;
        };
        let target = tab.focus;
        let clamped = ratio.clamp(RATIO_RANGE.0, RATIO_RANGE.1);
        set_parent_split_ratio(&mut tab.root, target, clamped)
    }

    /// Open `pane` honoring `layout_prefs.new_pane_placement`.
    pub fn open_with_placement(&mut self, pane: impl Into<Block>) {
        let pane = pane.into();
        match self.layout_prefs.new_pane_placement {
            layout_state::NewPanePlacement::NewTab => self.open_in_new_tab(pane),
            layout_state::NewPanePlacement::SplitRight => {
                if !self.split(Axis::Right, pane) {
                    self.reveal(pane);
                }
            }
            layout_state::NewPanePlacement::SplitDown => {
                if !self.split(Axis::Down, pane) {
                    self.reveal(pane);
                }
            }
            layout_state::NewPanePlacement::WhereItFits => {
                let panes = self.active_tab().map_or(0, |t| t.panes().len());
                if panes == 0 {
                    self.open_in_new_tab(pane);
                } else if panes == 1 {
                    if !self.split(Axis::Right, pane) {
                        self.reveal(pane);
                    }
                } else if panes == 2 {
                    if !self.split(Axis::Down, pane) {
                        self.reveal(pane);
                    }
                } else {
                    self.open_in_new_tab(pane);
                }
            }
        }
    }

    /// The + menu's row: `pane` in a tab of its own (React's `openBlockInNewTab`). A pane that
    /// already has a tab to itself is gone to.
    pub fn open_in_new_tab(&mut self, pane: impl Into<Block>) {
        let pane = pane.into();
        if let Some(at) = self.tab_of(pane)
            && self.tabs[at].root == Node::Leaf(pane)
        {
            self.active = at;
            return;
        }
        self.detach(pane);
        self.push_tab(pane);
    }

    /// Put `pane` beside the focused pane of the active tab (React's `splitFocusedWith`);
    /// `false` when there is nothing to split or `pane` is the focused one.
    pub fn split(&mut self, axis: Axis, pane: impl Into<Block>) -> bool {
        let pane = pane.into();
        let Some(focus) = self.active_tab().map(|t| t.focus) else {
            return false;
        };
        if focus == pane {
            return false;
        }
        let tab_id = self.tabs[self.active].id;
        self.detach(pane);
        // Detaching may have closed a tab before this one.
        let Some(at) = self.tabs.iter().position(|t| t.id == tab_id) else {
            return false;
        };
        self.active = at;
        let id = self.next_id();
        let tab = &mut self.tabs[at];
        if tab.root.split(focus, axis, pane, id) {
            tab.focus = pane;
            if self.layout_prefs.balance_splits_automatically {
                ::workspace::equalize_node_ratios(&mut tab.root);
            }
        }
        true
    }

    /// Reset all split dividers in the active tab to equal proportions.
    pub fn equalize_active_splits(&mut self) -> bool {
        let Some(tab) = self.tabs.get_mut(self.active) else {
            return false;
        };
        ::workspace::equalize_node_ratios(&mut tab.root)
    }

    /// Park `pane` off-screen without clearing its state; its split collapses.
    pub fn park_pane(&mut self, pane: impl Into<Block>) -> bool {
        let pane = pane.into();
        if self.tab_of(pane).is_none() {
            return false;
        }
        self.detach(pane);
        self.layout_runtime.park(pane)
    }

    /// Deal a parked pane back into the workspace (beside focused pane or as a new tab).
    pub fn unpark_pane(&mut self, pane: impl Into<Block>) -> bool {
        let pane = pane.into();
        if !self.layout_runtime.unpark(pane) {
            return false;
        }
        self.place(pane);
        true
    }

    /// Float `pane` over every tab, out of its split. The pane that floated before it is
    /// parked: one floats at a time.
    pub fn float_pane(&mut self, pane: impl Into<Block>) -> bool {
        let pane = pane.into();
        if self.floating() == Some(pane) || self.tab_of(pane).is_none() {
            return false;
        }
        let corner = match self.layout_runtime.floating.take() {
            Some((old, corner)) => {
                self.layout_runtime.park(old);
                corner
            }
            None => ::workspace::Corner::default(),
        };
        self.detach(pane);
        self.layout_runtime.floating = Some((pane, corner));
        true
    }

    /// Dock `pane` on `edge` of the window, out of its tab: it stays beside every tab. The
    /// pane that was docked there goes back to a tab. `false` when nothing changed.
    pub fn dock_pane(&mut self, pane: impl Into<Block>, edge: ::workspace::Edge) -> bool {
        let pane = pane.into();
        if self.layout_runtime.docks.edge_of(pane) == Some(edge) || !self.blocks().contains(&pane) {
            return false;
        }
        self.detach(pane);
        if let Some(old) = self.layout_runtime.docks.put(edge, pane) {
            self.place(old);
        }
        true
    }

    /// Put a floating or docked `pane` back in a tab.
    pub fn reveal_in_tab(&mut self, pane: impl Into<Block>) {
        let pane = pane.into();
        if self.aside(pane) {
            self.unstash(pane);
            self.place(pane);
        }
    }

    /// Put the pane docked on `edge` back in a tab; `false` when the edge is empty.
    pub fn undock(&mut self, edge: ::workspace::Edge) -> bool {
        let Some(pane) = self.layout_runtime.docks.take(edge) else {
            return false;
        };
        self.place(pane);
        true
    }

    /// Put the floating pane back in a tab; `false` when none floats.
    pub fn dock_floating(&mut self) -> bool {
        let Some((pane, _)) = self.layout_runtime.floating.take() else {
            return false;
        };
        self.place(pane);
        true
    }

    /// Move the floating pane to the next corner; `false` when none floats.
    pub fn move_floating(&mut self) -> bool {
        match &mut self.layout_runtime.floating {
            Some((_, corner)) => {
                *corner = corner.next();
                true
            }
            None => false,
        }
    }

    /// Put a pane that is in no tab where new panes go (Settings › Layout).
    fn place(&mut self, pane: impl Into<Block>) {
        let pane = pane.into();
        match self.layout_prefs.new_pane_placement {
            layout_state::NewPanePlacement::SplitRight => {
                if !self.split(Axis::Right, pane) {
                    self.reveal(pane);
                }
            }
            layout_state::NewPanePlacement::SplitDown => {
                if !self.split(Axis::Down, pane) {
                    self.reveal(pane);
                }
            }
            layout_state::NewPanePlacement::NewTab => self.open_in_new_tab(pane),
            layout_state::NewPanePlacement::WhereItFits => self.reveal(pane),
        }
    }

    /// Capture open tabs and parked panes as a serializable layout snapshot.
    pub fn capture_layout_snapshot(
        &self,
        name: &str,
        saved_at_ms: i64,
    ) -> layout_state::LayoutSnapshot {
        let tab_panes = self
            .tabs
            .iter()
            .map(|t| t.panes().into_iter().map(|p| p.id().to_string()).collect())
            .collect();
        let parked_panes = self
            .layout_runtime
            .parked
            .iter()
            .map(|p| p.id().to_string())
            .collect();
        layout_state::LayoutSnapshot {
            name: name.to_string(),
            tab_panes,
            active_tab: self.active,
            parked_panes,
            saved_at_ms,
        }
    }

    /// Restore a previously captured layout snapshot without closing running services.
    pub fn restore_layout_snapshot(&mut self, snap: &layout_state::LayoutSnapshot) {
        if snap.tab_panes.is_empty() {
            return;
        }
        self.tabs.clear();
        self.groups.clear();
        self.next_id = 0;
        for group in &snap.tab_panes {
            let panes: Vec<Block> = group
                .iter()
                .filter_map(|id| Block::parse(id, &Pane::ALL))
                .collect();
            let Some((&first, rest)) = panes.split_first() else {
                continue;
            };
            self.push_tab(first);
            for &pane in rest {
                let _ = self.split(Axis::Right, pane);
            }
        }
        if self.tabs.is_empty() {
            self.push_tab(Pane::History);
        }
        self.active = snap.active_tab.min(self.tabs.len().saturating_sub(1));
        // A pane is parked once, and only when nothing else holds it.
        let mut parked: Vec<Block> = Vec::new();
        for pane in snap
            .parked_panes
            .iter()
            .filter_map(|id| Block::parse(id, &Pane::ALL))
        {
            if !self.aside(pane) && self.tab_of(pane).is_none() && !parked.contains(&pane) {
                parked.push(pane);
            }
        }
        self.layout_runtime.parked = parked;
        self.zoomed = None;
        self.closed_tabs.clear();
    }

    /// Close `pane`'s island; its tab closes with its last pane.
    pub fn close_pane(&mut self, pane: impl Into<Block>) {
        let pane = pane.into();
        // The last pane of a tab takes the tab with it: that is a tab to reopen.
        if self
            .tab_of(pane)
            .is_some_and(|at| matches!(self.tabs[at].root, Node::Leaf(_)))
        {
            self.remember_closed(vec![pane]);
        }
        self.detach(pane);
    }

    pub fn close_tab(&mut self, at: usize) {
        if let Some(tab) = self.tabs.get(at) {
            self.remember_closed(tab.panes());
        }
        self.remove_tab(at);
    }

    /// Keeps the panes of a tab the person closed, for [`State::reopen_closed_tab`]. A tab
    /// that went because its pane moved elsewhere (docked, floated, parked, split into
    /// another tab) is not one: the pane is still open.
    fn remember_closed(&mut self, panes: Vec<Block>) {
        self.closed_tabs.push(panes);
        if self.closed_tabs.len() > 20 {
            self.closed_tabs.remove(0);
        }
    }

    pub fn focus(&mut self, pane: impl Into<Block>) {
        let pane = pane.into();
        if let Some(tab) = self.tabs.get_mut(self.active)
            && tab.root.contains(pane)
        {
            tab.focus = pane;
        }
    }

    /// Drop `pane` on `target`'s `zone` in the active tab; the moved pane takes the focus.
    /// `false` when nothing moved.
    pub fn move_pane(
        &mut self,
        pane: impl Into<Block>,
        target: impl Into<Block>,
        zone: Zone,
    ) -> bool {
        let pane = pane.into();
        let target = target.into();
        let id = self.next_id + 1;
        let Some(tab) = self.tabs.get_mut(self.active) else {
            return false;
        };
        let Some(next) = tab.root.moved(pane, target, zone, id) else {
            return false;
        };
        tab.root = next;
        tab.focus = pane;
        self.next_id = id;
        true
    }

    /// Move the focused pane of the active tab `dir`: it swaps with the pane beside it that
    /// way, or with none there goes to that edge of the whole tab. `false` when nothing moved.
    pub fn move_focused(&mut self, dir: Dir) -> bool {
        let id = self.next_id + 1;
        let Some(tab) = self.tabs.get_mut(self.active) else {
            return false;
        };
        let pane = tab.focus;
        let next = match tab.root.neighbour(pane, dir) {
            Some(other) => tab.root.moved(pane, other, Zone::Centre, id),
            None => tab.root.moved_to_edge(pane, dir.zone(), id),
        };
        let Some(next) = next else { return false };
        tab.root = next;
        self.next_id = id;
        true
    }

    /// Show the group member `member` in `at`'s island in the active tab: when it is shown in
    /// another island of the tab the two swap, when it is in another tab it moves here and
    /// `at` closes, else it takes `at`'s place. It takes the focus. `false` when nothing
    /// changed. In the floating pane the member floats in `at`'s place and `at` closes.
    pub fn show_member(&mut self, at: impl Into<Block>, member: impl Into<Block>) -> bool {
        let at = at.into();
        let member = member.into();
        if at == member {
            return false;
        }
        if let Some((floating, corner)) = self.layout_runtime.floating
            && floating == at
        {
            self.detach(member);
            self.layout_runtime.floating = Some((member, corner));
            return true;
        }
        if self.layout_runtime.docks.edge_of(at).is_some() {
            self.detach(member);
            return self.layout_runtime.docks.replace(at, member);
        }
        let Some(tab_id) = self
            .active_tab()
            .filter(|t| t.root.contains(at))
            .map(|t| t.id)
        else {
            return false;
        };
        self.unstash(member);
        if self.tabs[self.active].root.contains(member) {
            let tab = &mut self.tabs[self.active];
            tab.root.swap(at, member);
            tab.focus = member;
            return true;
        }
        self.detach(member);
        let Some(here) = self.tabs.iter().position(|t| t.id == tab_id) else {
            return false;
        };
        self.active = here;
        let tab = &mut self.tabs[here];
        tab.root.swap(at, member);
        tab.focus = member;
        true
    }

    fn start_drag(&mut self, split: u32) {
        let from = self
            .tabs
            .get_mut(self.active)
            .and_then(|t| t.root.ratio_mut(split))
            .map(|r| *r);
        self.drag = from.map(|from| Drag { split, from });
    }

    /// The divider moved `delta` of the split's room since the drag began.
    fn drag_to(&mut self, delta: f32) {
        let Some(drag) = self.drag else { return };
        if let Some(r) = self
            .tabs
            .get_mut(self.active)
            .and_then(|t| t.root.ratio_mut(drag.split))
        {
            *r = (drag.from + delta).clamp(RATIO_RANGE.0, RATIO_RANGE.1);
        }
    }

    fn dragging(&self, split: u32) -> bool {
        self.drag.is_some_and(|d| d.split == split)
    }

    pub fn push_note(&mut self, tone: Tone, text: String) {
        self.notes.insert(
            0,
            Note {
                tone,
                text,
                at: now_ms(),
                read: false,
            },
        );
        self.notes.truncate(NOTES_KEPT);
    }

    pub fn unread(&self) -> usize {
        self.notes.iter().filter(|n| !n.read).count()
    }
}

impl crate::App {
    /// The palette's "Move pane left/right/up/down" (⌥⇧⌘ and an arrow).
    pub fn move_focused_pane(&mut self, act: &mut weft::Act, dir: Dir) {
        if self.shell.move_focused(dir)
            && let Some(tab) = self.shell.active_tab()
        {
            act.focus(format!("shell-island-{}", tab.focus.id()));
        }
    }

    /// A group member chosen in `at`'s header: shown in its island ([`State::show_member`]).
    pub fn show_member(
        &mut self,
        act: &mut weft::Act,
        at: impl Into<Block>,
        member: impl Into<Block>,
    ) {
        let at = at.into();
        let member = member.into();
        if self.shell.show_member(at, member) {
            self.opened_active(act);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A tab of `panes`, the first alone and each next one split after the focused one.
    fn tab_of(panes: &[(Axis, Block)]) -> State {
        let mut s = State::default();
        for (i, &(axis, p)) in panes.iter().enumerate() {
            if i == 0 {
                s.reveal(p);
            } else {
                s.split(axis, p);
            }
        }
        s
    }

    /// No pane twice, no split with an empty side (`Node` cannot hold one), the panes kept.
    fn assert_sound(root: &Node<Block>, want: &[Block]) {
        let mut got = panes_of(root);
        got.sort_by_key(|p| p.id());
        let mut want = want.to_vec();
        want.sort_by_key(|p| p.id());
        assert_eq!(got, want);
    }

    fn panes_of(node: &Node<Block>) -> Vec<Block> {
        let mut out = Vec::new();
        node.panes(&mut out);
        out
    }

    fn split(axis: Axis, first: Node<Block>, second: Node<Block>) -> Node<Block> {
        Node::Split(Box::new(SplitNode {
            id: 0,
            axis,
            ratio: 0.5,
            first,
            second,
        }))
    }

    const H: Block = Block::first(Pane::History);
    const I: Block = Block::first(Pane::Intercept);
    const R: Block = Block::first(Pane::Repeater);
    const W: Block = Block::first(Pane::WebSockets);

    #[test]
    fn dropping_on_each_edge_splits_that_side_of_the_target() {
        // H | (R / I): move H onto each edge of I.
        let cases = [
            (Zone::Left, split(Axis::Right, Node::Leaf(H), Node::Leaf(I))),
            (
                Zone::Right,
                split(Axis::Right, Node::Leaf(I), Node::Leaf(H)),
            ),
            (Zone::Top, split(Axis::Down, Node::Leaf(H), Node::Leaf(I))),
            (
                Zone::Bottom,
                split(Axis::Down, Node::Leaf(I), Node::Leaf(H)),
            ),
        ];
        for (zone, inner) in cases {
            let mut s = tab_of(&[(Axis::Right, H), (Axis::Right, R), (Axis::Down, I)]);
            assert!(s.move_pane(H, I, zone), "{zone:?}");
            let want = split(Axis::Down, Node::Leaf(R), inner);
            assert!(
                s.tabs[0].root.same_shape(&want),
                "{zone:?}: {:?}",
                s.tabs[0].root
            );
            assert_eq!(s.tabs[0].focus, H);
            assert_sound(&s.tabs[0].root, &[H, R, I]);
        }
    }

    #[test]
    fn dropping_on_the_centre_swaps_the_two() {
        let mut s = tab_of(&[(Axis::Right, H), (Axis::Right, R), (Axis::Down, I)]);
        assert!(s.move_pane(H, I, Zone::Centre));
        let want = split(
            Axis::Right,
            Node::Leaf(I),
            split(Axis::Down, Node::Leaf(R), Node::Leaf(H)),
        );
        assert!(s.tabs[0].root.same_shape(&want));
        assert_sound(&s.tabs[0].root, &[H, R, I]);
    }

    #[test]
    fn a_move_that_changes_nothing_is_refused() {
        let mut s = tab_of(&[(Axis::Right, H)]);
        assert!(!s.move_pane(H, H, Zone::Left), "the only pane");
        assert!(!s.move_focused(Dir::Left), "the only pane");
        assert_eq!(s.tabs[0].root, Node::Leaf(H));
        let mut s = tab_of(&[(Axis::Right, H), (Axis::Right, R)]);
        let before = s.tabs[0].root.clone();
        assert!(!s.move_pane(R, H, Zone::Right), "already right of it");
        assert!(
            !s.move_pane(R, I, Zone::Left),
            "the target is not in the tab"
        );
        assert_eq!(s.tabs[0].root, before);
    }

    #[test]
    fn keyboard_moves_swap_with_a_neighbour_or_go_to_the_tab_edge() {
        let mut s = tab_of(&[(Axis::Right, H), (Axis::Right, R)]);
        assert!(s.move_focused(Dir::Left));
        assert_eq!(s.tabs[0].panes(), vec![R, H]);
        assert_eq!(s.tabs[0].focus, R);
        assert!(!s.move_focused(Dir::Left), "already at the left edge");
        assert!(s.move_focused(Dir::Down));
        let want = split(Axis::Down, Node::Leaf(H), Node::Leaf(R));
        assert!(s.tabs[0].root.same_shape(&want));
        assert!(s.move_focused(Dir::Up));
        assert_eq!(s.tabs[0].panes(), vec![R, H]);
        assert_sound(&s.tabs[0].root, &[H, R]);
    }

    #[test]
    fn a_kind_that_allows_it_is_open_twice_and_the_others_once() {
        let mut s = state_with(Pane::Terminal);
        let second = Block {
            kind: Pane::Terminal,
            instance: 1,
        };
        assert_eq!(Block::free(Pane::Terminal, s.blocks()), Some(second));
        assert!(s.split(Axis::Right, second));
        assert_eq!(s.tabs.len(), 1);
        assert_eq!(
            s.tabs[0].panes(),
            vec![Block::first(Pane::Terminal), second]
        );
        assert_eq!(s.tabs[0].focus, second);
        // A parked or floating one still holds its number.
        assert!(s.park_pane(second));
        assert_eq!(
            Block::free(Pane::Terminal, s.blocks()).map(|b| b.instance),
            Some(2)
        );
        assert!(s.unpark_pane(second));
        // Closing the first frees its number for the next.
        s.close_pane(Pane::Terminal);
        assert_eq!(s.tabs[0].panes(), vec![second]);
        assert_eq!(
            Block::free(Pane::Terminal, s.blocks()),
            Some(Block::first(Pane::Terminal))
        );
        // History holds one state for the app: there is no second one to open.
        s.reveal(Pane::History);
        assert_eq!(Block::free(Pane::History, s.blocks()), None);
    }

    #[test]
    fn a_docked_pane_leaves_its_tab_stays_beside_every_tab_and_goes_back() {
        use ::workspace::Edge;
        let mut s = state_with(H);
        s.split(Axis::Right, R);
        assert!(s.dock_pane(R, Edge::Right));
        assert!(!s.dock_pane(R, Edge::Right), "already there");
        assert!(!s.dock_pane(W, Edge::Left), "a pane that is not open");
        assert_eq!(s.tabs[0].panes(), vec![H]);
        assert!(s.visible(R) && s.aside(R));
        // Another tab: the docked pane is still in view, and opening it adds nothing.
        s.open_in_new_tab(I);
        assert!(s.visible(R));
        s.reveal(R);
        assert_eq!((s.tabs.len(), s.tabs[1].panes()), (2, vec![I]));
        // Another pane on that edge sends the first back to the tab; a pane moves edge to edge.
        assert!(s.dock_pane(I, Edge::Right));
        assert_eq!(s.layout_runtime.docks.panes(), vec![I]);
        assert!(s.tab_of(R).is_some());
        assert!(s.dock_pane(I, Edge::Bottom));
        assert_eq!(s.layout_runtime.docks.edge_of(I), Some(Edge::Bottom));
        assert_eq!(s.layout_runtime.docks.get(Edge::Right), None);
        // Split into a tab, it is docked no more; so is one that is closed.
        s.split(Axis::Down, I);
        assert!(s.layout_runtime.docks.is_empty());
        assert!(s.dock_pane(I, Edge::Left));
        s.close_pane(I);
        assert!(s.layout_runtime.docks.is_empty() && !s.blocks().contains(&I));
        // Undocking puts it back in a tab.
        assert!(s.dock_pane(R, Edge::Left));
        assert!(s.undock(Edge::Left));
        assert!(!s.undock(Edge::Left));
        assert!(s.tab_of(R).is_some());
    }

    #[test]
    fn only_a_tab_the_person_closed_is_one_to_reopen() {
        use ::workspace::Edge;
        // A tab that went because its pane moved elsewhere is not a closed tab.
        let mut s = state_with(H);
        s.open_in_new_tab(R);
        assert!(s.dock_pane(R, Edge::Right));
        s.open_in_new_tab(I);
        assert!(s.float_pane(I));
        s.open_in_new_tab(W);
        assert!(s.park_pane(W));
        assert_eq!(s.tabs.len(), 1);
        assert!(!s.reopen_closed_tab());
        assert!(s.aside(R) && s.aside(I), "what moved stays where it went");
        // The last pane of a tab closed, and a tab closed whole, are.
        s.open_in_new_tab(W);
        s.close_pane(W);
        assert!(s.reopen_closed_tab());
        assert!(s.tab_of(W).is_some());
        s.close_tab(s.tab_of(W).unwrap_or(0));
        assert!(s.reopen_closed_tab());
        assert!(!s.reopen_closed_tab());
    }

    #[test]
    fn a_floating_pane_leaves_its_tab_stays_in_view_and_docks_back() {
        let mut s = tab_of(&[(Axis::Right, H), (Axis::Right, R)]);
        assert!(s.float_pane(R));
        assert_eq!(s.tabs[0].panes(), vec![H]);
        assert_eq!(s.floating(), Some(R));
        assert!(s.visible(R), "it floats over the active tab");
        assert!(!s.float_pane(R), "it floats already");
        assert!(s.move_floating());
        assert!(s.dock_floating());
        assert_eq!(s.floating(), None);
        assert!(s.tabs.iter().any(|t| t.root.contains(R)));
        assert!(!s.dock_floating());
        assert!(!s.move_floating());
    }

    #[test]
    fn a_section_picked_in_the_floating_pane_floats_in_its_place_and_no_pane_is_lost() {
        let mut s = State::default();
        s.push_tab(Pane::History);
        s.push_tab(Pane::Findings);
        s.push_tab(Pane::Intercept);
        assert!(s.float_pane(Block::first(Pane::History)));
        // Its own section again changes nothing.
        assert!(!s.show_member(Block::first(Pane::History), Block::first(Pane::History)));
        assert_eq!(s.floating(), Some(Block::first(Pane::History)));
        // A member open in a tab leaves the tab and floats.
        assert!(s.show_member(Block::first(Pane::History), Block::first(Pane::Intercept)));
        assert_eq!(s.floating(), Some(Block::first(Pane::Intercept)));
        assert_eq!(s.tab_of(Block::first(Pane::Intercept)), None);
        // A parked member leaves the strip and floats.
        s.push_tab(Pane::WebSockets);
        assert!(s.park_pane(Block::first(Pane::WebSockets)));
        assert!(s.show_member(
            Block::first(Pane::Intercept),
            Block::first(Pane::WebSockets)
        ));
        assert_eq!(s.floating(), Some(Block::first(Pane::WebSockets)));
        assert!(
            !s.layout_runtime
                .parked
                .contains(&Block::first(Pane::WebSockets))
        );
        // Going to the floating pane leaves it floating.
        s.reveal(Pane::WebSockets);
        assert_eq!(s.floating(), Some(Block::first(Pane::WebSockets)));
        assert_eq!(s.tab_of(Block::first(Pane::WebSockets)), None);
    }

    #[test]
    fn one_pane_floats_at_a_time_and_the_one_before_is_parked() {
        let mut s = tab_of(&[(Axis::Right, H), (Axis::Right, R), (Axis::Right, I)]);
        assert!(s.float_pane(R));
        assert!(s.float_pane(I));
        assert_eq!(s.floating(), Some(I));
        assert_eq!(s.layout_runtime.parked, vec![R]);
    }

    #[test]
    fn a_pane_opened_in_a_tab_is_no_longer_parked_or_floating() {
        let mut s = tab_of(&[(Axis::Right, H), (Axis::Right, R), (Axis::Right, I)]);
        assert!(s.park_pane(R));
        assert!(s.float_pane(I));
        s.reveal(R);
        assert!(s.layout_runtime.parked.is_empty());
        s.open_in_new_tab(I);
        assert_eq!(s.floating(), None);
        assert_eq!(s.tabs.iter().filter(|t| t.root.contains(I)).count(), 1);
        assert!(s.park_pane(H));
        s.close_pane(H);
        assert!(
            s.layout_runtime.parked.is_empty(),
            "a closed pane is not kept parked"
        );
    }

    #[test]
    fn choosing_a_member_swaps_with_its_island_in_the_same_tab() {
        let mut s = tab_of(&[(Axis::Right, H), (Axis::Right, W)]);
        s.focus(H);
        assert!(s.show_member(H, W));
        assert_eq!(s.tabs[0].panes(), vec![W, H]);
        assert_eq!(s.tabs[0].focus, W);
    }

    #[test]
    fn choosing_a_member_in_another_tab_moves_it_here() {
        let mut s = tab_of(&[(Axis::Right, I)]);
        s.reveal(R);
        s.split(Axis::Right, H);
        assert_eq!((s.tabs.len(), s.active), (2, 1));
        assert!(s.show_member(H, I));
        assert_eq!(s.tabs.len(), 1, "Intercept's tab closed with it");
        assert_eq!(s.active, 0);
        assert_eq!(s.tabs[0].panes(), vec![R, I]);
        assert_eq!(s.tabs[0].focus, I);
        assert!(!s.show_member(I, I));
    }

    #[test]
    fn choosing_a_member_not_open_takes_the_islands_place_and_closing_closes_it_alone() {
        let mut s = tab_of(&[(Axis::Right, R), (Axis::Right, H)]);
        assert!(s.show_member(H, W));
        assert_eq!(s.tabs[0].panes(), vec![R, W]);
        assert_eq!(
            s.tabs[0].title(),
            "Proxy",
            "the tab names the tool, not its sub-tab"
        );
        s.close_pane(W);
        assert_eq!(s.tabs[0].root, Node::Leaf(R));
    }

    #[test]
    fn a_tab_of_one_group_takes_the_group_title() {
        let mut s = tab_of(&[(Axis::Right, H), (Axis::Right, W)]);
        assert_eq!(s.tabs[0].title(), "Proxy");
        s.split(Axis::Down, R);
        assert_eq!(s.tabs[0].title(), "Repeater");
        s.focus(H);
        assert_eq!(s.tabs[0].title(), "Proxy", "not the sub-tab History is on");
    }

    #[test]
    fn a_proxy_tab_keeps_its_title_on_any_sub_tab_and_beside_another_tool() {
        let mut s = state_with(I);
        assert_eq!(s.tabs[0].title(), "Proxy");
        assert!(s.split(Axis::Right, R));
        s.focus(I);
        assert_eq!(s.tabs[0].title(), "Proxy");
        s.focus(R);
        assert_eq!(s.tabs[0].title(), "Repeater");
    }

    fn state_with(pane: impl Into<Block>) -> State {
        let mut s = State::default();
        s.reveal(pane);
        s
    }

    #[test]
    fn splitting_puts_the_pane_after_the_focused_one() {
        let mut s = state_with(Pane::History);
        assert!(s.split(Axis::Right, Block::first(Pane::Repeater)));
        let tab = &s.tabs[0];
        assert_eq!(
            tab.panes(),
            vec![Block::first(Pane::History), Block::first(Pane::Repeater)]
        );
        assert_eq!(tab.focus, Block::first(Pane::Repeater));
        assert_eq!(tab.title(), "Repeater");
        assert!(s.split(Axis::Down, Block::first(Pane::Intercept)));
        assert_eq!(s.tabs[0].title(), "Proxy");
    }

    #[test]
    fn a_pane_open_elsewhere_moves_and_its_empty_tab_closes() {
        let mut s = state_with(Pane::Repeater);
        s.reveal(Pane::History);
        assert_eq!((s.tabs.len(), s.active), (2, 1));
        assert!(s.split(Axis::Right, Block::first(Pane::Repeater)));
        assert_eq!(s.tabs.len(), 1);
        assert_eq!(s.active, 0);
        assert_eq!(
            s.tabs[0].panes(),
            vec![Block::first(Pane::History), Block::first(Pane::Repeater)]
        );
    }

    #[test]
    fn closing_a_pane_collapses_its_split_and_moves_the_focus() {
        let mut s = state_with(Pane::History);
        s.split(Axis::Right, Pane::Repeater);
        s.close_pane(Pane::Repeater);
        assert_eq!(s.tabs[0].root, Node::Leaf(Block::first(Pane::History)));
        assert_eq!(s.tabs[0].focus, Block::first(Pane::History));
        s.close_pane(Pane::History);
        assert!(s.tabs.is_empty());
    }

    #[test]
    fn a_divider_drag_moves_the_ratio_within_its_bounds() {
        let mut s = state_with(Pane::History);
        s.split(Axis::Right, Pane::Repeater);
        let Node::Split(split) = &s.tabs[0].root else {
            panic!("a split");
        };
        let id = split.id;
        s.start_drag(id);
        s.drag_to(0.1);
        let ratio = |s: &mut State| s.tabs[0].root.ratio_mut(id).map(|r| *r);
        assert_eq!(ratio(&mut s), Some(0.6));
        s.drag_to(0.9);
        assert_eq!(ratio(&mut s), Some(RATIO_RANGE.1));
    }

    #[test]
    fn revealing_a_closed_member_takes_the_groups_island_in_the_active_tab() {
        let mut s = state_with(Pane::History);
        s.split(Axis::Right, Pane::Repeater);
        s.reveal(Pane::Intercept);
        assert_eq!(s.tabs.len(), 1);
        assert_eq!(
            s.tabs[0].panes(),
            vec![Block::first(Pane::Intercept), Block::first(Pane::Repeater)]
        );
        assert_eq!(s.tabs[0].focus, Block::first(Pane::Intercept));
    }

    #[test]
    fn revealing_a_closed_member_goes_to_the_tab_that_shows_its_group() {
        let mut s = state_with(Pane::History);
        s.reveal(Pane::Repeater);
        assert_eq!((s.tabs.len(), s.active), (2, 1));
        s.reveal(Pane::WebSockets);
        assert_eq!((s.tabs.len(), s.active), (2, 0));
        assert_eq!(s.tabs[0].root, Node::Leaf(Block::first(Pane::WebSockets)));
        assert_eq!(s.tabs[0].focus, Block::first(Pane::WebSockets));
        assert_eq!(s.tabs[1].root, Node::Leaf(Block::first(Pane::Repeater)));
    }

    #[test]
    fn revealing_an_open_member_only_goes_to_it() {
        let mut s = state_with(Pane::History);
        s.split(Axis::Right, Pane::WebSockets);
        s.reveal(Pane::Repeater);
        s.reveal(Pane::History);
        assert_eq!((s.tabs.len(), s.active), (2, 0));
        assert_eq!(
            s.tabs[0].panes(),
            vec![Block::first(Pane::History), Block::first(Pane::WebSockets)]
        );
        assert_eq!(s.tabs[0].focus, Block::first(Pane::History));
    }

    #[test]
    fn revealing_a_member_with_no_group_island_opens_a_tab() {
        let mut s = state_with(Pane::Repeater);
        s.reveal(Pane::Intercept);
        assert_eq!((s.tabs.len(), s.active), (2, 1));
        assert_eq!(s.tabs[1].root, Node::Leaf(Block::first(Pane::Intercept)));
    }

    #[test]
    fn a_member_opened_in_a_new_tab_gets_an_island_of_its_own() {
        let mut s = state_with(Pane::History);
        s.open_in_new_tab(Pane::Intercept);
        assert_eq!((s.tabs.len(), s.active), (2, 1));
        assert_eq!(s.tabs[0].root, Node::Leaf(Block::first(Pane::History)));
        assert_eq!(s.tabs[1].root, Node::Leaf(Block::first(Pane::Intercept)));
    }

    #[test]
    fn opening_in_a_new_tab_takes_the_pane_out_of_its_split() {
        let mut s = state_with(Pane::History);
        s.split(Axis::Down, Pane::Intercept);
        s.open_in_new_tab(Pane::Intercept);
        assert_eq!(s.tabs.len(), 2);
        assert_eq!(s.tabs[0].root, Node::Leaf(Block::first(Pane::History)));
        assert_eq!(s.tabs[1].root, Node::Leaf(Block::first(Pane::Intercept)));
        assert_eq!(s.active, 1);
    }

    #[test]
    #[allow(clippy::unwrap_used, clippy::expect_used)]
    fn workspace_switcher_swaps_host_resets_panes_and_handles_gate_actions() {
        use std::net::TcpListener;
        use weft::{FileChoice, PanelKind, Runtime};

        use crate::App;
        use crate::backend::workspace_catalog::create_workspace_dir;

        let temp = tempfile::tempdir().unwrap();
        let dir_a = create_workspace_dir(&temp.path().join("alpha"), "Alpha").unwrap();
        let dir_b = create_workspace_dir(&temp.path().join("beta"), "Beta").unwrap();

        let mut rt = Runtime::new(
            App::new(&dir_a, true),
            crate::view,
            (1280.0, 800.0),
            1.0,
            false,
        );
        crate::setup(&mut rt, true);

        // Headless runs keep the workspace gate closed by default.
        assert!(!rt.state().shell.workspace_gate_open);
        assert_eq!(rt.state().host.as_ref().unwrap().name(), "Alpha");

        // Start a live REST API on workspace Alpha to confirm switch_workspace stops it cleanly
        // while keeping Alpha's persisted enabled config intact.
        let free_port = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let host_a = rt.state().host.clone().unwrap();
        let started = host_a
            .runtime()
            .block_on(host_a.set_rest_api_enabled(true, Some(free_port)))
            .unwrap();
        assert!(started.status.running);
        drop(host_a);

        // Mutate a pane state and open the workspace gate modal; render one frame to verify view.
        let ui = rt.proxy();
        ui.send(|app: &mut App, _| {
            app.intercept.held = 7;
            app.open_workspace_gate();
            app.set_new_workspace_path("/chosen/before".into());
        });
        rt.run_proxied();
        assert!(rt.state().shell.workspace_gate_open);
        rt.finish_rows();

        // Switch via folder picker FileChoice into Beta.
        let dir_b_pick = dir_b.clone();
        ui.send(move |app: &mut App, act| {
            let choice = FileChoice {
                tag: "shell-workspace-pick".to_string(),
                kind: PanelKind::Open,
                paths: vec![dir_b_pick],
            };
            app.on_shell_file_choice(act, &choice);
        });
        for _ in 0..8 {
            if rt.run_proxied() == 0 {
                break;
            }
        }

        assert_eq!(rt.state().host.as_ref().unwrap().name(), "Beta");
        assert!(!rt.state().shell.workspace_gate_open);
        // A folder chosen before the switch is not held against the next name.
        assert!(!rt.state().shell.workspace_create_path_chosen);
        assert_eq!(rt.state().intercept.held, 0);
        assert!(
            !rt.state()
                .host
                .as_ref()
                .unwrap()
                .get_rest_api_status()
                .running
        );
        assert!(
            rt.state()
                .shell
                .notes
                .iter()
                .any(|n| n.text.contains("Switched workspace to Beta"))
        );
        // The workspace left stays in the list, so it can be switched back to.
        assert_eq!(rt.state().shell.workspace_recent.len(), 2);
        assert_eq!(rt.state().shell.workspace_recent[0].name, "Beta");
        assert_eq!(rt.state().shell.workspace_recent[1].name, "Alpha");

        // Create a brand new workspace via the modal form and verify it switches in.
        let dir_c = temp.path().join("gamma");
        let dir_c_str = dir_c.display().to_string();
        ui.send(move |app: &mut App, act| {
            app.open_workspace_gate();
            app.set_new_workspace_path(dir_c_str);
            app.shell.workspace_create_name = "Gamma".to_string();
            app.create_and_open_workspace(act);
        });
        for _ in 0..8 {
            if rt.run_proxied() == 0 {
                break;
            }
        }
        assert_eq!(rt.state().host.as_ref().unwrap().name(), "Gamma");
        assert_eq!(rt.state().shell.workspace_recent.len(), 3);
        assert_eq!(rt.state().shell.workspace_recent[0].name, "Gamma");

        // Forget Beta from recent list.
        let forget_b = dir_b.clone();
        ui.send(move |app: &mut App, _| {
            app.forget_recent_workspace(&forget_b);
        });
        rt.run_proxied();
        assert_eq!(rt.state().shell.workspace_recent.len(), 2);
        assert_eq!(rt.state().shell.workspace_recent[0].name, "Gamma");
    }
}

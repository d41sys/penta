//! The shell: the top bar, the tabs, each tab's split tree of panes drawn as islands, the
//! notifications, the command palette and the shortcuts. Only the Appearance settings and the
//! tab strip (its tabs, splits, colours and groups) persist; the first run opens one HTTP
//! History tab.
//!
//! Each pane kind holds one state for the whole app, so a pane is open in at most one place: a
//! pane opened or split in where it already is moves there.

mod actions;
pub mod appearance;
pub mod browser;
pub mod find;
pub mod footer;
pub mod host;
pub mod icons;
#[cfg(test)]
mod idle;
pub mod keymap;
mod launcher;
pub mod layout_state;
mod menus;
mod palette;
pub mod rendering;
mod stage;
pub mod tabs;
mod topbar;
mod workspace;

use std::time::{SystemTime, UNIX_EPOCH};

use weft::kit::{DropdownModel, Tone};

use crate::backend::workspace_catalog::RecentWorkspace;
use crate::panes::Pane;
use appearance::Appearance;

pub use palette::{palette, shortcuts};
pub use stage::{pane_body_size, pane_body_width, stage};
pub use topbar::{top_bar, traffic_lights};
pub use workspace::{GateError, GateField, workspace_gate};

/// Which way a split lays out its two sides: React's `horizontal` (side by side, "split
/// right") and `vertical` (one above the other, "split down").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Axis {
    Right,
    Down,
}

impl Axis {
    pub fn label(self) -> &'static str {
        match self {
            Axis::Right => "right",
            Axis::Down => "down",
        }
    }
}

/// The smallest and largest share a split gives its first side (React's `updateRatio`).
const RATIO_RANGE: (f32, f32) = (0.2, 0.8);

/// Where a pane dropped on an island lands: beside it on one of its edges, or in its place
/// (the two swap).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Zone {
    Left,
    Right,
    Top,
    Bottom,
    Centre,
}

impl Zone {
    pub const ALL: [Zone; 5] = [
        Zone::Left,
        Zone::Right,
        Zone::Top,
        Zone::Bottom,
        Zone::Centre,
    ];

    /// The last part of its drop target's key.
    pub fn id(self) -> &'static str {
        match self {
            Zone::Left => "left",
            Zone::Right => "right",
            Zone::Top => "top",
            Zone::Bottom => "bottom",
            Zone::Centre => "centre",
        }
    }

    /// The split an edge makes, and whether the moved pane is its first side.
    fn split(self) -> Option<(Axis, bool)> {
        match self {
            Zone::Left => Some((Axis::Right, true)),
            Zone::Right => Some((Axis::Right, false)),
            Zone::Top => Some((Axis::Down, true)),
            Zone::Bottom => Some((Axis::Down, false)),
            Zone::Centre => None,
        }
    }
}

/// A way the keyboard moves the focused pane.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dir {
    Left,
    Right,
    Up,
    Down,
}

impl Dir {
    pub const ALL: [Dir; 4] = [Dir::Left, Dir::Right, Dir::Up, Dir::Down];

    pub fn label(self) -> &'static str {
        match self {
            Dir::Left => "left",
            Dir::Right => "right",
            Dir::Up => "up",
            Dir::Down => "down",
        }
    }

    /// The edge of the whole tab a pane with no neighbour this way goes to.
    fn zone(self) -> Zone {
        match self {
            Dir::Left => Zone::Left,
            Dir::Right => Zone::Right,
            Dir::Up => Zone::Top,
            Dir::Down => Zone::Bottom,
        }
    }
}

/// A pane's share of its tab: x, y, width, height out of 1.
type Share = [f32; 4];

#[derive(Clone, Debug, PartialEq)]
pub enum Node {
    Leaf(Pane),
    Split(Box<SplitNode>),
}

#[derive(Clone, Debug, PartialEq)]
pub struct SplitNode {
    pub id: u32,
    pub axis: Axis,
    /// The first side's share of the room, in [`RATIO_RANGE`].
    pub ratio: f32,
    pub first: Node,
    pub second: Node,
}

impl Node {
    /// The panes from left to right, top to bottom.
    pub fn panes(&self, out: &mut Vec<Pane>) {
        match self {
            Node::Leaf(p) => out.push(*p),
            Node::Split(s) => {
                s.first.panes(out);
                s.second.panes(out);
            }
        }
    }

    fn first_pane(&self) -> Pane {
        match self {
            Node::Leaf(p) => *p,
            Node::Split(s) => s.first.first_pane(),
        }
    }

    pub fn contains(&self, pane: Pane) -> bool {
        match self {
            Node::Leaf(p) => *p == pane,
            Node::Split(s) => s.first.contains(pane) || s.second.contains(pane),
        }
    }

    /// Every leaf `a` becomes `b` and every `b` becomes `a`.
    fn swap(&mut self, a: Pane, b: Pane) {
        match self {
            Node::Leaf(p) if *p == a => *p = b,
            Node::Leaf(p) if *p == b => *p = a,
            Node::Leaf(_) => {}
            Node::Split(s) => {
                s.first.swap(a, b);
                s.second.swap(a, b);
            }
        }
    }

    /// `side` and `new` split in two along `axis`, `new` first when `new_first`.
    fn paired(side: Node, new: Pane, axis: Axis, new_first: bool, id: u32) -> Node {
        let new = Node::Leaf(new);
        let (first, second) = if new_first { (new, side) } else { (side, new) };
        Node::Split(Box::new(SplitNode {
            id,
            axis,
            ratio: 0.5,
            first,
            second,
        }))
    }

    /// The leaf `at` split with `new` along `axis`; `false` when `at` is not here.
    fn dock(&mut self, at: Pane, new: Pane, axis: Axis, new_first: bool, id: u32) -> bool {
        match self {
            Node::Leaf(p) if *p == at => {
                *self = Node::paired(Node::Leaf(at), new, axis, new_first, id);
                true
            }
            Node::Leaf(_) => false,
            Node::Split(s) => {
                s.first.dock(at, new, axis, new_first, id)
                    || s.second.dock(at, new, axis, new_first, id)
            }
        }
    }

    /// The tree with `pane` dropped on `target`'s `zone` (`id` names a split it makes), or
    /// `None` when that moves nothing: the pane is the target, either is not here, or it
    /// would land where it is.
    pub fn moved(&self, pane: Pane, target: Pane, zone: Zone, id: u32) -> Option<Node> {
        if pane == target || !self.contains(pane) || !self.contains(target) {
            return None;
        }
        let next = match zone.split() {
            None => {
                let mut next = self.clone();
                next.swap(pane, target);
                next
            }
            Some((axis, new_first)) => {
                let mut rest = self.clone().without(pane)?;
                rest.dock(target, pane, axis, new_first, id);
                rest
            }
        };
        (!next.same_shape(self)).then_some(next)
    }

    /// The tree with `pane` on the `zone` edge of the whole of it, or `None` when it is
    /// already there or alone.
    fn moved_to_edge(&self, pane: Pane, zone: Zone, id: u32) -> Option<Node> {
        let (axis, new_first) = zone.split()?;
        let rest = self.clone().without(pane)?;
        let next = Node::paired(rest, pane, axis, new_first, id);
        (!next.same_shape(self)).then_some(next)
    }

    /// The same panes in the same splits, whatever the ids and ratios.
    fn same_shape(&self, other: &Node) -> bool {
        match (self, other) {
            (Node::Leaf(a), Node::Leaf(b)) => a == b,
            (Node::Split(a), Node::Split(b)) => {
                a.axis == b.axis && a.first.same_shape(&b.first) && a.second.same_shape(&b.second)
            }
            _ => false,
        }
    }

    /// Each pane's share of the tab, gutters left out.
    fn shares(&self, at: Share, out: &mut Vec<(Pane, Share)>) {
        match self {
            Node::Leaf(p) => out.push((*p, at)),
            Node::Split(s) => {
                let [x, y, w, h] = at;
                let (a, b) = match s.axis {
                    Axis::Right => (
                        [x, y, w * s.ratio, h],
                        [x + w * s.ratio, y, w * (1.0 - s.ratio), h],
                    ),
                    Axis::Down => (
                        [x, y, w, h * s.ratio],
                        [x, y + h * s.ratio, w, h * (1.0 - s.ratio)],
                    ),
                };
                s.first.shares(a, out);
                s.second.shares(b, out);
            }
        }
    }

    /// The pane beside `pane` on its `dir` side that shares the most of that edge with it.
    fn neighbour(&self, pane: Pane, dir: Dir) -> Option<Pane> {
        const EPS: f32 = 1e-4;
        let mut shares = Vec::new();
        self.shares([0.0, 0.0, 1.0, 1.0], &mut shares);
        let [x, y, w, h] = shares.iter().find(|(p, _)| *p == pane)?.1;
        let overlap = |a0: f32, a1: f32, b0: f32, b1: f32| (a1.min(b1) - a0.max(b0)).max(0.0);
        shares
            .iter()
            .filter(|(p, _)| *p != pane)
            .filter_map(|&(p, [px, py, pw, ph])| {
                let touches = match dir {
                    Dir::Left => (px + pw - x).abs() < EPS,
                    Dir::Right => (px - (x + w)).abs() < EPS,
                    Dir::Up => (py + ph - y).abs() < EPS,
                    Dir::Down => (py - (y + h)).abs() < EPS,
                };
                let shared = match dir {
                    Dir::Left | Dir::Right => overlap(y, y + h, py, py + ph),
                    Dir::Up | Dir::Down => overlap(x, x + w, px, px + pw),
                };
                (touches && shared > EPS).then_some((p, shared))
            })
            .max_by(|a, b| a.1.total_cmp(&b.1))
            .map(|(p, _)| p)
    }

    /// Put `new` beside `at`, after it (React's `splitLeaf`): `false` when `at` is not here.
    fn split(&mut self, at: Pane, axis: Axis, new: Pane, id: u32) -> bool {
        match self {
            Node::Leaf(p) if *p == at => {
                *self = Node::Split(Box::new(SplitNode {
                    id,
                    axis,
                    ratio: 0.5,
                    first: Node::Leaf(at),
                    second: Node::Leaf(new),
                }));
                true
            }
            Node::Leaf(_) => false,
            Node::Split(s) => s.first.split(at, axis, new, id) || s.second.split(at, axis, new, id),
        }
    }

    /// The tree without `pane`; a split left with one side becomes that side (`closeLeaf`).
    fn without(self, pane: Pane) -> Option<Node> {
        match self {
            Node::Leaf(p) => (p != pane).then_some(Node::Leaf(p)),
            Node::Split(s) => {
                let SplitNode {
                    id,
                    axis,
                    ratio,
                    first,
                    second,
                } = *s;
                match (first.without(pane), second.without(pane)) {
                    (Some(first), Some(second)) => Some(Node::Split(Box::new(SplitNode {
                        id,
                        axis,
                        ratio,
                        first,
                        second,
                    }))),
                    (Some(side), None) | (None, Some(side)) => Some(side),
                    (None, None) => None,
                }
            }
        }
    }

    fn contains_split(&self, id: u32) -> bool {
        match self {
            Node::Leaf(_) => false,
            Node::Split(s) => {
                s.id == id || s.first.contains_split(id) || s.second.contains_split(id)
            }
        }
    }

    fn ratio_mut(&mut self, id: u32) -> Option<&mut f32> {
        match self {
            Node::Leaf(_) => None,
            Node::Split(s) => {
                if s.id == id {
                    return Some(&mut s.ratio);
                }
                if s.first.contains_split(id) {
                    s.first.ratio_mut(id)
                } else {
                    s.second.ratio_mut(id)
                }
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Tab {
    pub id: u32,
    pub root: Node,
    /// The pane with focus: the one an accent edge marks and a split goes beside.
    pub focus: Pane,
    pub color: tabs::TabColor,
    /// The [`tabs::TabGroup`] it belongs to.
    pub group: Option<u32>,
}

impl Tab {
    pub fn panes(&self) -> Vec<Pane> {
        let mut out = Vec::new();
        self.root.panes(&mut out);
        out
    }

    /// What the tab strip calls the tab: the open file's or note's name for a File or Note
    /// pane, else [`Tab::title`].
    pub fn title_in(&self, app: &crate::App) -> String {
        match self.focus {
            Pane::File => crate::panes::files::tab_title(app),
            Pane::Note => crate::panes::note::tab_title(app),
            _ => self.title(),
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
    /// Workspace name input in the "Create New Workspace" form.
    pub workspace_create_name: String,
    /// Why the last open or create failed, and the field it is about.
    pub workspace_gate_error: Option<workspace::GateError>,
    /// Comprehensive layout preferences.
    pub layout_prefs: layout_state::LayoutPrefs,
    /// Parked panes, saved layout presets, and pre-mutation rearrangement undo snapshot.
    pub layout_runtime: layout_state::LayoutRuntime,
    /// Layered keyboard shortcut and input preferences.
    pub keyboard_prefs: keymap::KeyboardPrefs,
    /// Rendering engine and debug overlay preferences.
    pub rendering_prefs: rendering::RenderingPrefs,
    /// Structured in-memory application log ring buffer.
    pub app_logs: penta_core::AppLogRingBuffer,
    /// Rolling 240-frame performance monitor and Chrome Trace recorder.
    pub perf_monitor: penta_core::PerformanceMonitor,
}

impl State {
    fn next_id(&mut self) -> u32 {
        self.next_id += 1;
        self.next_id
    }

    pub fn active_tab(&self) -> Option<&Tab> {
        self.tabs.get(self.active)
    }

    /// The pane is in the active tab.
    pub fn visible(&self, pane: Pane) -> bool {
        self.active_tab().is_some_and(|t| t.root.contains(pane))
    }

    fn tab_of(&self, pane: Pane) -> Option<usize> {
        self.tabs.iter().position(|t| t.root.contains(pane))
    }

    /// Go to the tab that holds `pane` and focus it. A group member not open takes the
    /// island of its group shown nearest (the active tab, else the first tab with one); any
    /// other pane opens in a new tab.
    pub fn reveal(&mut self, pane: Pane) {
        if let Some(at) = self.tab_of(pane) {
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
    fn group_island(&self, pane: Pane) -> Option<(usize, Pane)> {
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

    fn push_tab(&mut self, pane: Pane) {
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
    fn detach(&mut self, pane: Pane) {
        let Some(at) = self.tab_of(pane) else { return };
        let tab = &mut self.tabs[at];
        let root = std::mem::replace(&mut tab.root, Node::Leaf(pane));
        match root.without(pane) {
            Some(rest) => {
                if tab.focus == pane {
                    tab.focus = rest.first_pane();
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
        self.tabs.remove(at);
        if self.active > at || self.active >= self.tabs.len() {
            self.active = self.active.saturating_sub(1);
        }
        self.prune_groups();
    }

    /// The + menu's row: `pane` in a tab of its own (React's `openBlockInNewTab`). A pane that
    /// already has a tab to itself is gone to.
    pub fn open_in_new_tab(&mut self, pane: Pane) {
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
    pub fn split(&mut self, axis: Axis, pane: Pane) -> bool {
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
                layout_state::equalize_node_ratios(&mut tab.root);
            }
        }
        true
    }

    /// Reset all split dividers in the active tab to equal proportions.
    pub fn equalize_active_splits(&mut self) -> bool {
        let Some(tab) = self.tabs.get_mut(self.active) else {
            return false;
        };
        layout_state::equalize_node_ratios(&mut tab.root)
    }

    /// Park `pane` off-screen without clearing its state; its split collapses.
    pub fn park_pane(&mut self, pane: Pane) -> bool {
        if self.tab_of(pane).is_none() {
            return false;
        }
        self.detach(pane);
        self.layout_runtime.park(pane)
    }

    /// Deal a parked pane back into the workspace (beside focused pane or as a new tab).
    pub fn unpark_pane(&mut self, pane: Pane) -> bool {
        if !self.layout_runtime.unpark(pane) {
            return false;
        }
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
        true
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
            let panes: Vec<Pane> = group
                .iter()
                .filter_map(|id| Pane::ALL.iter().copied().find(|p| p.id() == id))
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
        self.layout_runtime.parked = snap
            .parked_panes
            .iter()
            .filter_map(|id| Pane::ALL.iter().copied().find(|p| p.id() == id))
            .collect();
    }

    /// Close `pane`'s island; its tab closes with its last pane.
    pub fn close_pane(&mut self, pane: Pane) {
        self.detach(pane);
    }

    pub fn close_tab(&mut self, at: usize) {
        self.remove_tab(at);
    }

    pub fn focus(&mut self, pane: Pane) {
        if let Some(tab) = self.tabs.get_mut(self.active)
            && tab.root.contains(pane)
        {
            tab.focus = pane;
        }
    }

    /// Drop `pane` on `target`'s `zone` in the active tab; the moved pane takes the focus.
    /// `false` when nothing moved.
    pub fn move_pane(&mut self, pane: Pane, target: Pane, zone: Zone) -> bool {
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
    /// changed.
    pub fn show_member(&mut self, at: Pane, member: Pane) -> bool {
        let Some(tab_id) = self
            .active_tab()
            .filter(|t| t.root.contains(at))
            .map(|t| t.id)
        else {
            return false;
        };
        if at == member {
            return false;
        }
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
    pub fn show_member(&mut self, act: &mut weft::Act, at: Pane, member: Pane) {
        if self.shell.show_member(at, member) {
            self.opened_active(act);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A tab of `panes`, the first alone and each next one split after the focused one.
    fn tab_of(panes: &[(Axis, Pane)]) -> State {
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
    fn assert_sound(root: &Node, want: &[Pane]) {
        let mut got = root.panes_vec();
        got.sort_by_key(|p| p.id());
        let mut want = want.to_vec();
        want.sort_by_key(|p| p.id());
        assert_eq!(got, want);
    }

    impl Node {
        fn panes_vec(&self) -> Vec<Pane> {
            let mut out = Vec::new();
            self.panes(&mut out);
            out
        }
    }

    fn split(axis: Axis, first: Node, second: Node) -> Node {
        Node::Split(Box::new(SplitNode {
            id: 0,
            axis,
            ratio: 0.5,
            first,
            second,
        }))
    }

    use Pane::{History as H, Intercept as I, Repeater as R, WebSockets as W};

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

    fn state_with(pane: Pane) -> State {
        let mut s = State::default();
        s.reveal(pane);
        s
    }

    #[test]
    fn splitting_puts_the_pane_after_the_focused_one() {
        let mut s = state_with(Pane::History);
        assert!(s.split(Axis::Right, Pane::Repeater));
        let tab = &s.tabs[0];
        assert_eq!(tab.panes(), vec![Pane::History, Pane::Repeater]);
        assert_eq!(tab.focus, Pane::Repeater);
        assert_eq!(tab.title(), "Repeater");
        assert!(s.split(Axis::Down, Pane::Intercept));
        assert_eq!(s.tabs[0].title(), "Proxy");
    }

    #[test]
    fn a_pane_open_elsewhere_moves_and_its_empty_tab_closes() {
        let mut s = state_with(Pane::Repeater);
        s.reveal(Pane::History);
        assert_eq!((s.tabs.len(), s.active), (2, 1));
        assert!(s.split(Axis::Right, Pane::Repeater));
        assert_eq!(s.tabs.len(), 1);
        assert_eq!(s.active, 0);
        assert_eq!(s.tabs[0].panes(), vec![Pane::History, Pane::Repeater]);
    }

    #[test]
    fn closing_a_pane_collapses_its_split_and_moves_the_focus() {
        let mut s = state_with(Pane::History);
        s.split(Axis::Right, Pane::Repeater);
        s.close_pane(Pane::Repeater);
        assert_eq!(s.tabs[0].root, Node::Leaf(Pane::History));
        assert_eq!(s.tabs[0].focus, Pane::History);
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
        assert_eq!(s.tabs[0].panes(), vec![Pane::Intercept, Pane::Repeater]);
        assert_eq!(s.tabs[0].focus, Pane::Intercept);
    }

    #[test]
    fn revealing_a_closed_member_goes_to_the_tab_that_shows_its_group() {
        let mut s = state_with(Pane::History);
        s.reveal(Pane::Repeater);
        assert_eq!((s.tabs.len(), s.active), (2, 1));
        s.reveal(Pane::WebSockets);
        assert_eq!((s.tabs.len(), s.active), (2, 0));
        assert_eq!(s.tabs[0].root, Node::Leaf(Pane::WebSockets));
        assert_eq!(s.tabs[0].focus, Pane::WebSockets);
        assert_eq!(s.tabs[1].root, Node::Leaf(Pane::Repeater));
    }

    #[test]
    fn revealing_an_open_member_only_goes_to_it() {
        let mut s = state_with(Pane::History);
        s.split(Axis::Right, Pane::WebSockets);
        s.reveal(Pane::Repeater);
        s.reveal(Pane::History);
        assert_eq!((s.tabs.len(), s.active), (2, 0));
        assert_eq!(s.tabs[0].panes(), vec![Pane::History, Pane::WebSockets]);
        assert_eq!(s.tabs[0].focus, Pane::History);
    }

    #[test]
    fn revealing_a_member_with_no_group_island_opens_a_tab() {
        let mut s = state_with(Pane::Repeater);
        s.reveal(Pane::Intercept);
        assert_eq!((s.tabs.len(), s.active), (2, 1));
        assert_eq!(s.tabs[1].root, Node::Leaf(Pane::Intercept));
    }

    #[test]
    fn a_member_opened_in_a_new_tab_gets_an_island_of_its_own() {
        let mut s = state_with(Pane::History);
        s.open_in_new_tab(Pane::Intercept);
        assert_eq!((s.tabs.len(), s.active), (2, 1));
        assert_eq!(s.tabs[0].root, Node::Leaf(Pane::History));
        assert_eq!(s.tabs[1].root, Node::Leaf(Pane::Intercept));
    }

    #[test]
    fn opening_in_a_new_tab_takes_the_pane_out_of_its_split() {
        let mut s = state_with(Pane::History);
        s.split(Axis::Down, Pane::Intercept);
        s.open_in_new_tab(Pane::Intercept);
        assert_eq!(s.tabs.len(), 2);
        assert_eq!(s.tabs[0].root, Node::Leaf(Pane::History));
        assert_eq!(s.tabs[1].root, Node::Leaf(Pane::Intercept));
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
            app.shell.workspace_create_path = dir_c_str;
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

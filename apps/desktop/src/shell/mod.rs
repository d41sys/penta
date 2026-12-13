//! The shell: the top bar, the tabs, each tab's split tree of panes drawn as islands, the
//! notifications, the command palette and the shortcuts. Nothing of it persists but the
//! Appearance settings; the first run opens one HTTP History tab.
//!
//! Each pane kind holds one state for the whole app, so a pane is open in at most one place: a
//! pane opened or split in where it already is moves there.

mod actions;
pub mod appearance;
pub mod browser;
pub mod host;
pub mod icons;
mod palette;
mod stage;
mod topbar;

use std::time::{SystemTime, UNIX_EPOCH};

use weft::kit::{DropdownModel, Tone};

use crate::backend::workspace_catalog::RecentWorkspace;
use crate::panes::Pane;
use appearance::Appearance;

pub use palette::{palette, shortcuts};
pub use stage::{pane_body_size, stage};
pub use topbar::{top_bar, workspace_gate};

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
}

impl Tab {
    pub fn panes(&self) -> Vec<Pane> {
        let mut out = Vec::new();
        self.root.panes(&mut out);
        out
    }

    /// React's `tabDisplayTitle`: one pane's title, two joined by ` · `, or the first `+N`.
    pub fn title(&self) -> String {
        let panes = self.panes();
        match panes.as_slice() {
            [] => String::new(),
            [one] => one.title().to_string(),
            [a, b] => format!("{} · {}", a.title(), b.title()),
            [first, rest @ ..] => format!("{} +{}", first.title(), rest.len()),
        }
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
    pub active: usize,
    next_id: u32,
    pub appearance: Appearance,
    pub notes: Vec<Note>,
    drag: Option<Drag>,
    /// The + popover.
    add_menu: DropdownModel,
    /// The pane pickers of the top bar's split buttons.
    split_right_menu: DropdownModel,
    split_down_menu: DropdownModel,
    ca_menu: DropdownModel,
    workspace_menu: DropdownModel,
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
    /// Validation or switch error shown inside the Workspace Gate modal.
    pub workspace_gate_error: Option<String>,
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

    /// Go to the tab that holds `pane` and focus it, or open it in a new tab.
    pub fn reveal(&mut self, pane: Pane) {
        match self.tab_of(pane) {
            Some(at) => {
                self.active = at;
                self.tabs[at].focus = pane;
            }
            None => self.push_tab(pane),
        }
    }

    fn push_tab(&mut self, pane: Pane) {
        let id = self.next_id();
        self.tabs.push(Tab {
            id,
            root: Node::Leaf(pane),
            focus: pane,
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
        }
        true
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

#[cfg(test)]
mod tests {
    use super::*;

    fn state_with(pane: Pane) -> State {
        let mut s = State::default();
        s.reveal(pane);
        s
    }

    #[test]
    fn splitting_puts_the_pane_after_the_focused_one_and_titles_join() {
        let mut s = state_with(Pane::History);
        assert!(s.split(Axis::Right, Pane::Repeater));
        let tab = &s.tabs[0];
        assert_eq!(tab.panes(), vec![Pane::History, Pane::Repeater]);
        assert_eq!(tab.focus, Pane::Repeater);
        assert_eq!(tab.title(), "HTTP History · Repeater");
        assert!(s.split(Axis::Down, Pane::Intercept));
        assert_eq!(s.tabs[0].title(), "HTTP History +2");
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
        assert_eq!(rt.state().shell.workspace_recent.len(), 1);
        assert_eq!(rt.state().shell.workspace_recent[0].name, "Beta");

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
        assert_eq!(rt.state().shell.workspace_recent.len(), 2);
        assert_eq!(rt.state().shell.workspace_recent[0].name, "Gamma");

        // Forget Beta from recent list.
        let forget_b = dir_b.clone();
        ui.send(move |app: &mut App, _| {
            app.forget_recent_workspace(&forget_b);
        });
        rt.run_proxied();
        assert_eq!(rt.state().shell.workspace_recent.len(), 1);
        assert_eq!(rt.state().shell.workspace_recent[0].name, "Gamma");
    }
}

//! What a tab carries beyond its panes: a colour and a place in a named group. A group's tabs
//! stay side by side in the strip, and a folded group shows only its chip (and the active tab,
//! so it stays in reach). A tab's colour is a mark (its icon and dot), never a fill: fills are
//! greys ([`fill`], [`hover_fill`]). Dragging moves tabs ([`State::drop_tab`] and its
//! siblings) and the whole layout is saved and read back ([`State::layout_json`],
//! [`State::read_layout`]).

use serde::{Deserialize, Serialize};
use weft::{Color, Theme};

use super::{Axis, Block, Node, SplitNode, State, Tab, Zone};
use crate::panes::Pane;
use ui::color::{self, Hue};

/// A tab's or a group chip's fill: none at rest, a grey while it is the chosen one. Never a
/// colour of the tab, and never the accent.
pub fn fill(t: &Theme, selected: bool) -> Option<Color> {
    selected.then(|| color::pressed(t))
}

/// The fill under the pointer: a lighter grey than [`fill`]'s.
pub fn hover_fill(t: &Theme) -> Color {
    color::hover(t)
}

/// A tab's colour; grey unless the person picks another.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum TabColor {
    #[default]
    Grey,
    Red,
    Orange,
    Yellow,
    Green,
    Blue,
    Purple,
    Pink,
}

impl TabColor {
    pub const ALL: [TabColor; 8] = [
        TabColor::Grey,
        TabColor::Red,
        TabColor::Orange,
        TabColor::Yellow,
        TabColor::Green,
        TabColor::Blue,
        TabColor::Purple,
        TabColor::Pink,
    ];

    /// The colour's name as a menu shows it; [`TabColor::label`] is what a saved tab holds.
    pub fn name(self) -> &'static str {
        match self {
            TabColor::Grey => "Gray",
            _ => self.label(),
        }
    }

    /// The colour a saved label names.
    fn from_label(label: &str) -> Option<TabColor> {
        TabColor::ALL.into_iter().find(|c| c.label() == label)
    }

    pub fn label(self) -> &'static str {
        match self {
            TabColor::Grey => "Grey",
            TabColor::Red => "Red",
            TabColor::Orange => "Orange",
            TabColor::Yellow => "Yellow",
            TabColor::Green => "Green",
            TabColor::Blue => "Blue",
            TabColor::Purple => "Purple",
            TabColor::Pink => "Pink",
        }
    }

    /// The mark's colour; grey is the muted ink.
    pub fn ink(self, t: &Theme) -> Color {
        let hue = match self {
            TabColor::Grey => return t.colors.text_muted,
            TabColor::Red => Hue::Red,
            TabColor::Orange => Hue::Orange,
            TabColor::Yellow => Hue::Yellow,
            TabColor::Green => Hue::Green,
            TabColor::Blue => Hue::Blue,
            TabColor::Purple => Hue::Purple,
            TabColor::Pink => Hue::Pink,
        };
        color::hue(t, hue)
    }
}

/// A named run of tabs that fold together.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TabGroup {
    pub id: u32,
    pub name: String,
    pub color: TabColor,
    pub collapsed: bool,
}

impl State {
    fn tab_at(&self, tab: u32) -> Option<usize> {
        self.tabs.iter().position(|t| t.id == tab)
    }

    pub(super) fn group(&self, id: u32) -> Option<&TabGroup> {
        self.groups.iter().find(|g| g.id == id)
    }

    /// Move the tab at `from` to `to` (an index in the list without it), keeping the active
    /// tab active.
    fn move_tab(&mut self, from: usize, to: usize) {
        let active = self.tabs.get(self.active).map(|t| t.id);
        let tab = self.tabs.remove(from);
        let to = to.min(self.tabs.len());
        self.tabs.insert(to, tab);
        if let Some(id) = active
            && let Some(at) = self.tab_at(id)
        {
            self.active = at;
        }
    }

    /// Where a tab joining `group` goes: after the group's last tab, in the list without the
    /// tab at `moving`.
    fn group_end(&self, group: u32, moving: usize) -> Option<usize> {
        let last = self
            .tabs
            .iter()
            .enumerate()
            .filter(|(at, t)| *at != moving && t.group == Some(group))
            .map(|(at, _)| at)
            .next_back()?;
        Some(if last > moving { last } else { last + 1 })
    }

    pub(super) fn set_tab_color(&mut self, tab: u32, color: TabColor) {
        if let Some(at) = self.tab_at(tab) {
            self.tabs[at].color = color;
        }
    }

    /// The key of group `id`'s chip: by its place among the groups (`shell-group-1` the first
    /// made), so a script names it without knowing ids.
    pub(super) fn group_key(&self, id: u32) -> String {
        let at = self.groups.iter().position(|g| g.id == id).unwrap_or(0);
        format!("shell-group-{}", at + 1)
    }

    /// Put the tab in a new group of its own, named "Group N", in its colour.
    pub(super) fn add_to_new_group(&mut self, tab: u32) -> Option<u32> {
        let at = self.tab_at(tab)?;
        self.remove_from_group(tab);
        let id = self.next_id();
        let n = (1..)
            .find(|n| {
                let name = format!("Group {n}");
                !self.groups.iter().any(|g| g.name == name)
            })
            .unwrap_or(1);
        self.groups.push(TabGroup {
            id,
            name: format!("Group {n}"),
            color: self.tabs[at].color,
            collapsed: false,
        });
        let at = self.tab_at(tab)?;
        self.tabs[at].group = Some(id);
        Some(id)
    }

    /// Put the tab in `group`, after its last tab.
    pub(super) fn add_to_group(&mut self, tab: u32, group: u32) {
        if self.group(group).is_none() {
            return;
        }
        let Some(at) = self.tab_at(tab) else { return };
        if self.tabs[at].group == Some(group) {
            return;
        }
        self.remove_from_group(tab);
        let Some(at) = self.tab_at(tab) else { return };
        if let Some(to) = self.group_end(group, at) {
            self.move_tab(at, to);
        }
        if let Some(at) = self.tab_at(tab) {
            self.tabs[at].group = Some(group);
        }
        self.prune_groups();
    }

    /// Take the tab out of its group; it stands after the group's last tab. A group left
    /// with no tab goes.
    pub(super) fn remove_from_group(&mut self, tab: u32) {
        let Some(at) = self.tab_at(tab) else { return };
        let Some(group) = self.tabs[at].group.take() else {
            return;
        };
        if let Some(to) = self.group_end(group, at) {
            self.move_tab(at, to);
        }
        self.prune_groups();
    }

    pub(super) fn rename_group(&mut self, group: u32, name: &str) {
        let name = name.trim();
        if name.is_empty() {
            return;
        }
        if let Some(g) = self.groups.iter_mut().find(|g| g.id == group) {
            g.name = name.to_string();
        }
    }

    pub(super) fn toggle_group(&mut self, group: u32) {
        if let Some(g) = self.groups.iter_mut().find(|g| g.id == group) {
            g.collapsed = !g.collapsed;
        }
    }

    /// Drop the groups no tab is in.
    pub(super) fn prune_groups(&mut self) {
        let tabs = &self.tabs;
        self.groups
            .retain(|g| tabs.iter().any(|t| t.group == Some(g.id)));
    }

    /// The tab is drawn in the strip: not in a folded group, unless it is the active tab.
    pub(super) fn tab_shown(&self, at: usize) -> bool {
        let Some(tab) = self.tabs.get(at) else {
            return false;
        };
        at == self.active
            || tab
                .group
                .and_then(|g| self.group(g))
                .is_none_or(|g| !g.collapsed)
    }

    /// The tab at `at` is the first of its group: the group's chip stands before it.
    pub(super) fn starts_group(&self, at: usize) -> Option<&TabGroup> {
        let group = self.tabs.get(at)?.group?;
        let first = at == 0 || self.tabs[at - 1].group != Some(group);
        if first { self.group(group) } else { None }
    }

    /// Close every tab but `tab`.
    pub(super) fn close_other_tabs(&mut self, tab: u32) {
        self.tabs.retain(|t: &Tab| t.id == tab);
        self.active = 0;
        self.prune_groups();
    }

    /// The tab count of `group`.
    pub(super) fn group_len(&self, group: u32) -> usize {
        self.tabs.iter().filter(|t| t.group == Some(group)).count()
    }

    /// The tab ids in order, with each one's group: what a drop may change.
    fn arrangement(&self) -> Vec<(u32, Option<u32>)> {
        self.tabs.iter().map(|t| (t.id, t.group)).collect()
    }

    /// Take the tab `moved` out and put it back at `place` (an index in the list without
    /// it) in `group`; the active tab stays the active one. `false` when that changes
    /// nothing.
    fn relocate(
        &mut self,
        moved: u32,
        group: Option<u32>,
        place: impl FnOnce(&[Tab]) -> Option<usize>,
    ) -> bool {
        let Some(from) = self.tab_at(moved) else {
            return false;
        };
        let before = self.arrangement();
        let active = self.tabs.get(self.active).map(|t| t.id);
        let mut tab = self.tabs.remove(from);
        let Some(at) = place(&self.tabs) else {
            self.tabs.insert(from, tab);
            return false;
        };
        tab.group = group;
        self.tabs.insert(at.min(self.tabs.len()), tab);
        if let Some(id) = active
            && let Some(at) = self.tab_at(id)
        {
            self.active = at;
        }
        self.prune_groups();
        self.arrangement() != before
    }

    /// Drop the tab `moved` before or after the tab `target`. It takes the group of `target`
    /// (none for a tab of no group), so a drop between two grouped tabs joins the group and a
    /// drop beside a loose tab leaves it. `false` when nothing changed.
    pub(super) fn drop_tab(&mut self, moved: u32, target: u32, after: bool) -> bool {
        if moved == target {
            return false;
        }
        let Some(group) = self.tab_at(target).map(|at| self.tabs[at].group) else {
            return false;
        };
        self.relocate(moved, group, |rest| {
            rest.iter()
                .position(|t| t.id == target)
                .map(|at| at + usize::from(after))
        })
    }

    /// Move the tab `tab` one place toward the end (`forward`) or the start, as a drop on the
    /// far half of its neighbour does. `false` at either end.
    pub(super) fn shift_tab(&mut self, tab: u32, forward: bool) -> bool {
        let Some(at) = self.tab_at(tab) else {
            return false;
        };
        let next = if forward {
            Some(at + 1)
        } else {
            at.checked_sub(1)
        };
        let Some(neighbour) = next.and_then(|i| self.tabs.get(i)).map(|t| t.id) else {
            return false;
        };
        self.drop_tab(tab, neighbour, forward)
    }

    /// Drop the tab `moved` on `group`'s chip: on the chip's later half it joins the group
    /// as its first tab, on the earlier half it stands loose just before the group.
    pub(super) fn drop_on_chip(&mut self, moved: u32, group: u32, join: bool) -> bool {
        self.relocate(moved, join.then_some(group), |rest| {
            rest.iter().position(|t| t.group == Some(group))
        })
    }

    /// Drop the tab `moved` after the last tab, in no group.
    pub(super) fn drop_at_end(&mut self, moved: u32) -> bool {
        self.relocate(moved, None, |rest| Some(rest.len()))
    }

    /// Dock the whole tab `moved` on the `zone` edge of the pane `target`, which is in
    /// another tab: its panes join that tab beside `target` and its own tab goes. The tab
    /// that took them becomes the active one, focused on the moved tab's focused pane.
    /// `false` when `zone` is no edge, `moved` holds `target`, or either is not here.
    pub(super) fn merge_tab(&mut self, moved: u32, target: impl Into<Block>, zone: Zone) -> bool {
        let target = target.into();
        let Some((axis, first)) = zone.split() else {
            return false;
        };
        let (Some(from), Some(host)) = (self.tab_at(moved), self.tab_of(target)) else {
            return false;
        };
        if from == host {
            return false;
        }
        let host_id = self.tabs[host].id;
        let id = self.next_id();
        // Docked first, taken from the strip after: a dock that does not take leaves the tab
        // where it was.
        let (tree, focus) = (self.tabs[from].root.clone(), self.tabs[from].focus);
        let at = &mut self.tabs[host];
        if !::workspace::graft(&mut at.root, target, tree, axis, first, id) {
            return false;
        }
        at.focus = focus;
        self.tabs.remove(from);
        self.active = self.tab_at(host_id).unwrap_or(0);
        self.prune_groups();
        true
    }
}

/// The largest id a saved tab or group may keep; a larger one is made new on reading.
const ID_LIMIT: u32 = 1 << 24;

/// The saved form of the tab strip: ids as the person sees them, so a hand-edited value reads
/// plainly. What does not read is left out; what does still reads.
#[derive(Serialize, Deserialize, Default)]
#[serde(default)]
struct Saved {
    /// The id of the tab that was active.
    active: u32,
    tabs: Vec<SavedTab>,
    groups: Vec<SavedGroup>,
    /// The panes docked on the window's edges; left out of the JSON while there is none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    docks: Vec<SavedDock>,
}

#[derive(Serialize, Deserialize)]
struct SavedDock {
    edge: String,
    pane: String,
    size: f32,
}

#[derive(Serialize, Deserialize)]
struct SavedTab {
    id: u32,
    root: SavedNode,
    focus: String,
    color: String,
    group: Option<u32>,
}

#[derive(Serialize, Deserialize)]
struct SavedGroup {
    id: u32,
    name: String,
    color: String,
    collapsed: bool,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum SavedNode {
    Pane(String),
    Split {
        axis: String,
        ratio: f32,
        first: Box<SavedNode>,
        second: Box<SavedNode>,
    },
}

impl SavedNode {
    fn of(node: &Node<Block>) -> SavedNode {
        match node {
            Node::Leaf(p) => SavedNode::Pane(p.id().to_string()),
            Node::Split(s) => SavedNode::Split {
                axis: s.axis.label().to_string(),
                ratio: s.ratio,
                first: Box::new(SavedNode::of(&s.first)),
                second: Box::new(SavedNode::of(&s.second)),
            },
        }
    }

    /// The tree, with each pane once (`seen` has those already placed) and each split a
    /// fresh id from `id`; `None` when no pane of it reads.
    fn read(
        &self,
        seen: &mut Vec<Block>,
        unknown: &mut Vec<String>,
        migrated: &mut bool,
        id: &mut impl FnMut() -> u32,
    ) -> Option<Node<Block>> {
        match self {
            SavedNode::Pane(p) => {
                // Logger is a sub-tab of the Dashboard now: a saved Logger pane that takes
                // the Dashboard's place is a migration, told so the Logger sub-tab is chosen.
                let old = p == "logger";
                let Some(pane) =
                    Block::parse(p, &Pane::ALL).or_else(|| old.then_some(Pane::Dashboard.into()))
                else {
                    unknown.push(p.clone());
                    return None;
                };
                if seen.contains(&pane) {
                    return None;
                }
                *migrated |= old;
                seen.push(pane);
                Some(Node::Leaf(pane))
            }
            SavedNode::Split {
                axis,
                ratio,
                first,
                second,
            } => {
                let first = first.read(seen, unknown, migrated, id);
                let second = second.read(seen, unknown, migrated, id);
                match (first, second) {
                    (Some(first), Some(second)) => Some(Node::Split(Box::new(SplitNode {
                        id: id(),
                        axis: if axis == Axis::Down.label() {
                            Axis::Down
                        } else {
                            Axis::Right
                        },
                        ratio: ratio.clamp(super::RATIO_RANGE.0, super::RATIO_RANGE.1),
                        first,
                        second,
                    }))),
                    (side, None) | (None, side) => side,
                }
            }
        }
    }
}

impl State {
    /// A layout is to be saved: the one to write now, or `None` when it is written already or
    /// a write is running (the newest layout waits for it, and replaces any older that waits).
    pub(super) fn want_save(&mut self, raw: String) -> Option<String> {
        if !self.saving && raw == self.saved_layout {
            return None;
        }
        self.pending_layout = Some(raw);
        if self.saving {
            return None;
        }
        self.saving = true;
        self.pending_layout.take()
    }

    /// A write of `raw` ended: it is the saved layout when it worked. The layout that waited
    /// meanwhile and is not the saved one is the next to write.
    pub(super) fn written(&mut self, raw: String, ok: bool) -> Option<String> {
        self.saving = false;
        if ok {
            self.saved_layout = raw;
        }
        let next = self
            .pending_layout
            .take()
            .filter(|p| *p != self.saved_layout)?;
        self.saving = true;
        Some(next)
    }

    /// The saved layout is of another workspace: nothing is saved, written or waiting.
    pub(super) fn forget_saved(&mut self) {
        self.saved_layout.clear();
        self.pending_layout = None;
        self.saving = false;
    }

    /// The tabs, their order, colours, groups and the active tab, as JSON.
    pub(super) fn layout_json(&self) -> String {
        let saved = Saved {
            active: self.active_tab().map_or(0, |t| t.id),
            tabs: self
                .tabs
                .iter()
                .map(|t| SavedTab {
                    id: t.id,
                    root: SavedNode::of(&t.root),
                    focus: t.focus.id().to_string(),
                    color: t.color.label().to_string(),
                    group: t.group,
                })
                .collect(),
            groups: self
                .groups
                .iter()
                .map(|g| SavedGroup {
                    id: g.id,
                    name: g.name.clone(),
                    color: g.color.label().to_string(),
                    collapsed: g.collapsed,
                })
                .collect(),
            docks: ::workspace::Edge::ALL
                .into_iter()
                .filter_map(|edge| {
                    let dock = self.layout_runtime.docks.get(edge)?;
                    Some(SavedDock {
                        edge: edge.id().to_string(),
                        pane: dock.pane.id().to_string(),
                        size: dock.size,
                    })
                })
                .collect(),
        };
        serde_json::to_string(&saved).unwrap_or_default()
    }

    /// Replace the tabs with those of `raw`, as [`State::layout_json`] wrote them. A pane that is not known (its name goes to
    /// `unknown`) or is already placed is left out, a tab with no pane goes. `Some(migrated)`: whether a saved Logger
    /// pane became the Dashboard (the Logger sub-tab is to be chosen, once); `None`, and nothing
    /// changed, when no tab reads.
    fn read_layout(&mut self, raw: &str, unknown: &mut Vec<String>) -> Option<bool> {
        let Ok(saved) = serde_json::from_str::<Saved>(raw) else {
            return None;
        };
        // An id is kept when it is sane and its own; a repeated or huge one is made new, so a
        // hand-edited value cannot clash with another or overflow the counter.
        let sane = |id: u32| (1..=ID_LIMIT).contains(&id);
        let mut kept_tabs: Vec<u32> = Vec::new();
        for t in &saved.tabs {
            if sane(t.id) && !kept_tabs.contains(&t.id) {
                kept_tabs.push(t.id);
            }
        }
        let mut kept_groups: Vec<u32> = Vec::new();
        for g in &saved.groups {
            if sane(g.id) && !kept_groups.contains(&g.id) {
                kept_groups.push(g.id);
            }
        }
        let mut next = kept_tabs
            .iter()
            .chain(&kept_groups)
            .copied()
            .max()
            .unwrap_or(0);
        let mut id = || {
            next += 1;
            next
        };
        // The saved id of each group, and the one it has now.
        let mut group_ids: Vec<(u32, u32)> = Vec::new();
        for g in &saved.groups {
            if group_ids.iter().any(|(old, _)| *old == g.id) {
                continue;
            }
            let new = if kept_groups.contains(&g.id) {
                g.id
            } else {
                id()
            };
            group_ids.push((g.id, new));
        }
        let mut tab_ids: Vec<(u32, u32)> = Vec::new();
        let mut placed: Vec<u32> = Vec::new();
        let mut seen = Vec::new();
        let mut migrated = false;
        let mut tabs = Vec::new();
        for t in &saved.tabs {
            let Some(root) = t.root.read(&mut seen, unknown, &mut migrated, &mut id) else {
                continue;
            };
            let mut panes = Vec::new();
            root.panes(&mut panes);
            let focus = Block::parse(&t.focus, &Pane::ALL)
                .filter(|p| panes.contains(p))
                .unwrap_or_else(|| root.first_pane());
            let fresh = if kept_tabs.contains(&t.id) && !placed.contains(&t.id) {
                t.id
            } else {
                id()
            };
            placed.push(fresh);
            if !tab_ids.iter().any(|(old, _)| *old == t.id) {
                tab_ids.push((t.id, fresh));
            }
            tabs.push(Tab {
                id: fresh,
                root,
                focus,
                color: TabColor::from_label(&t.color).unwrap_or_default(),
                group: t
                    .group
                    .and_then(|g| group_ids.iter().find(|(old, _)| *old == g))
                    .map(|(_, new)| *new),
            });
        }
        // A docked pane is one no tab holds, on an edge nothing else is saved on.
        let mut docks = ::workspace::Docks::default();
        for d in &saved.docks {
            let Some(pane) = Block::parse(&d.pane, &Pane::ALL) else {
                unknown.push(d.pane.clone());
                continue;
            };
            let Some(edge) = ::workspace::Edge::from_id(&d.edge) else {
                continue;
            };
            if seen.contains(&pane) || docks.get(edge).is_some() {
                continue;
            }
            seen.push(pane);
            docks.put(edge, pane);
            docks.resize(edge, d.size);
        }
        // Every pane may be docked and no tab left: that is a layout too.
        if tabs.is_empty() && docks.is_empty() {
            return None;
        }
        self.active = tab_ids
            .iter()
            .find(|(old, _)| *old == saved.active)
            .and_then(|(_, new)| tabs.iter().position(|t| t.id == *new))
            .unwrap_or(0);
        self.next_id = next;
        let mut seen_groups = Vec::new();
        self.groups = saved
            .groups
            .iter()
            .filter(|g| {
                let fresh = !seen_groups.contains(&g.id);
                seen_groups.push(g.id);
                fresh
            })
            .filter_map(|g| {
                let (_, new) = group_ids.iter().find(|(old, _)| *old == g.id)?;
                Some(TabGroup {
                    id: *new,
                    name: g.name.clone(),
                    color: TabColor::from_label(&g.color).unwrap_or_default(),
                    collapsed: g.collapsed,
                })
            })
            .collect();
        self.tabs = tabs;
        self.layout_runtime.docks = docks;
        for tab in &mut self.tabs {
            if tab
                .group
                .is_some_and(|g| !self.groups.iter().any(|x| x.id == g))
            {
                tab.group = None;
            }
        }
        self.prune_groups();
        Some(migrated)
    }
}

impl crate::App {
    /// Save the tab strip when it differs from what was last written. One write runs at a
    /// time and the newest layout is the one written next; what is written is marked saved
    /// only once it is, so a failed write is tried again by the next change. A failure is told
    /// in a toast.
    pub(crate) fn save_tabs(&mut self) {
        let raw = self.shell.layout_json();
        if self.host.is_none() || raw.is_empty() {
            return;
        }
        if let Some(raw) = self.shell.want_save(raw) {
            self.write_tabs(raw);
        }
    }

    fn write_tabs(&mut self, raw: String) {
        let Some(host) = self.host.clone() else {
            return;
        };
        let folder = host.folder.clone();
        let written = raw.clone();
        self.spawn(host.save_tabs(raw), move |app, _, result| {
            // The workspace it was for is the one still open.
            if app.host.as_ref().map(|h| &h.folder) != Some(&folder) {
                return;
            }
            let ok = result.is_ok();
            if let Err(e) = result {
                app.toast(
                    weft::kit::Tone::Danger,
                    app.format("shell.tabs.tabs_not_saved", &[("e", &e)]),
                );
            }
            if let Some(next) = app.shell.written(written, ok) {
                app.write_tabs(next);
            }
        });
    }

    /// The saved strip `raw` names panes this version does not have: keep it as it was, since
    /// the next save drops them, and say so.
    fn keep_unread_tabs(&mut self, raw: &str, unknown: &[String]) {
        let kept = self.host.as_ref().map(|h| h.keep_unread_tabs(raw));
        let names = unknown.join(", ");
        match kept {
            Some(Err(e)) => self.toast(
                weft::kit::Tone::Danger,
                self.format("shell.tabs.tabs_not_saved", &[("e", &e)]),
            ),
            _ => self.toast(
                weft::kit::Tone::Warning,
                self.format("shell.tabs.panes_not_in_this_version", &[("names", &names)]),
            ),
        }
    }

    /// Read the saved tab strip of the workspace into the shell; `false` when there is none.
    pub(crate) fn restore_tabs(&mut self) -> bool {
        let Some(raw) = self.host.as_ref().and_then(|h| h.saved_tabs()) else {
            return false;
        };
        let mut unknown = Vec::new();
        let read = self.shell.read_layout(&raw, &mut unknown);
        if !unknown.is_empty() {
            self.keep_unread_tabs(&raw, &unknown);
        }
        let Some(migrated) = read else {
            return false;
        };
        self.shell.saved_layout = raw;
        if migrated {
            // Once: the layout is written again at once with the new pane id, so the next
            // start finds no Logger in it.
            crate::panes::dashboard::show_logger(self);
            self.save_tabs();
        }
        true
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::panes::Pane;

    /// Tabs of History, Intercept, Repeater and Decoder, in that order.
    fn four() -> (State, [u32; 4]) {
        let mut s = State::default();
        for p in [
            Block::first(Pane::History),
            Block::first(Pane::Intercept),
            Block::first(Pane::Repeater),
            Block::first(Pane::Decoder),
        ] {
            s.open_in_new_tab(p);
        }
        let ids = [s.tabs[0].id, s.tabs[1].id, s.tabs[2].id, s.tabs[3].id];
        (s, ids)
    }

    fn order(s: &State) -> Vec<u32> {
        s.tabs.iter().map(|t| t.id).collect()
    }

    #[test]
    fn shifting_a_tab_moves_it_one_place_and_the_order_is_saved() {
        let (mut s, [a, b, c, d]) = four();
        // Decoder (`d`) is active, opened last.
        assert!(s.shift_tab(d, false));
        assert_eq!(order(&s), vec![a, b, d, c]);
        assert_eq!(s.tabs[s.active].id, d, "the active tab goes with its place");
        assert!(s.shift_tab(a, true));
        assert_eq!(order(&s), vec![b, a, d, c]);
        assert_eq!(s.tabs[s.active].id, d);
        assert!(
            !s.shift_tab(b, false),
            "the first tab has no place before it"
        );
        assert!(!s.shift_tab(c, true), "the last tab has no place after it");
        assert_eq!(order(&s), vec![b, a, d, c]);
        let mut back = State::default();
        assert!(
            back.read_layout(&s.layout_json(), &mut Vec::new())
                .is_some()
        );
        let titles = |s: &State| -> Vec<Vec<Block>> { s.tabs.iter().map(|t| t.panes()).collect() };
        assert_eq!(titles(&back), titles(&s));
        assert_eq!(back.tabs[back.active].panes(), s.tabs[s.active].panes());
    }

    #[test]
    fn a_tab_joining_a_group_moves_beside_its_tabs() {
        let (mut s, [a, b, c, d]) = four();
        let g = s.add_to_new_group(a).unwrap();
        s.add_to_group(d, g);
        assert_eq!(order(&s), vec![a, d, b, c]);
        assert_eq!(s.tabs[1].group, Some(g));
        // The active tab (Decoder, opened last) stays active where it went.
        assert_eq!(s.tabs[s.active].id, d);
        assert_eq!(s.starts_group(0).map(|g| g.id), Some(g));
        assert!(s.starts_group(1).is_none());
    }

    #[test]
    fn leaving_a_group_puts_the_tab_after_it_and_an_empty_group_goes() {
        let (mut s, [a, b, c, _]) = four();
        let g = s.add_to_new_group(a).unwrap();
        s.add_to_group(b, g);
        s.add_to_group(c, g);
        s.remove_from_group(a);
        assert_eq!(order(&s)[..3], [b, c, a]);
        assert_eq!(s.tabs[2].group, None);
        s.remove_from_group(b);
        s.remove_from_group(c);
        assert!(s.groups.is_empty());
    }

    #[test]
    fn moving_a_tab_between_groups_keeps_both_groups_together() {
        let (mut s, [a, b, c, d]) = four();
        let g1 = s.add_to_new_group(a).unwrap();
        s.add_to_group(b, g1);
        let g2 = s.add_to_new_group(c).unwrap();
        s.add_to_group(d, g2);
        s.add_to_group(a, g2);
        assert_eq!(order(&s), vec![b, c, d, a]);
        let groups: Vec<_> = s.tabs.iter().map(|t| t.group).collect();
        assert_eq!(groups, vec![Some(g1), Some(g2), Some(g2), Some(g2)]);
    }

    #[test]
    fn a_folded_group_hides_its_tabs_but_the_active_one() {
        let (mut s, [a, b, _, _]) = four();
        let g = s.add_to_new_group(a).unwrap();
        s.add_to_group(b, g);
        s.active = 1;
        s.toggle_group(g);
        assert!(!s.tab_shown(0));
        assert!(s.tab_shown(1), "the active tab stays in reach");
        assert!(s.tab_shown(2));
        s.toggle_group(g);
        assert!(s.tab_shown(0));
    }

    #[test]
    fn closing_the_last_tab_of_a_group_removes_the_group() {
        let (mut s, [a, _, _, _]) = four();
        s.add_to_new_group(a).unwrap();
        s.close_tab(0);
        assert!(s.groups.is_empty());
    }

    #[test]
    fn close_other_tabs_keeps_one_and_its_group() {
        let (mut s, [a, b, c, _]) = four();
        let g = s.add_to_new_group(a).unwrap();
        let other = s.add_to_new_group(c).unwrap();
        s.add_to_group(b, g);
        s.close_other_tabs(b);
        assert_eq!(order(&s), vec![b]);
        assert_eq!(s.active, 0);
        assert_eq!(s.groups.iter().map(|g| g.id).collect::<Vec<_>>(), vec![g]);
        assert!(s.group(other).is_none());
    }

    #[test]
    fn new_groups_get_free_names_and_renames_ignore_blanks() {
        let (mut s, [a, b, _, _]) = four();
        let g1 = s.add_to_new_group(a).unwrap();
        let g2 = s.add_to_new_group(b).unwrap();
        assert_eq!(s.group(g2).unwrap().name, "Group 2");
        s.rename_group(g1, "  Auth  ");
        s.rename_group(g2, "   ");
        assert_eq!(s.group(g1).unwrap().name, "Auth");
        assert_eq!(s.group(g2).unwrap().name, "Group 2");
    }

    #[test]
    fn a_dropped_tab_goes_before_or_after_its_target_and_takes_its_group() {
        let (mut s, [a, b, c, d]) = four();
        assert!(s.drop_tab(c, a, false));
        assert_eq!(order(&s), vec![c, a, b, d]);
        assert!(s.drop_tab(c, d, true));
        assert_eq!(order(&s), vec![a, b, d, c]);
        assert!(!s.drop_tab(a, a, true), "a tab dropped on itself stays");
        assert!(!s.drop_tab(a, b, false), "a tab dropped where it is stays");
        assert_eq!(s.tabs[s.active].id, d, "the active tab stays active");
        // Into a group by dropping beside one of its tabs, out by dropping beside a loose one.
        let g = s.add_to_new_group(b).unwrap();
        assert!(s.drop_tab(c, b, true));
        assert_eq!(s.tabs.iter().filter(|t| t.group == Some(g)).count(), 2);
        assert_eq!(s.group_len(g), 2);
        assert!(s.drop_tab(c, a, false));
        assert_eq!(s.group_len(g), 1);
        assert_eq!(s.tabs[0].group, None);
    }

    #[test]
    fn a_group_chip_takes_a_tab_in_or_leaves_it_before_the_group() {
        let (mut s, [a, b, c, d]) = four();
        let g = s.add_to_new_group(b).unwrap();
        assert!(s.drop_on_chip(d, g, true));
        assert_eq!(order(&s), vec![a, d, b, c]);
        assert_eq!(s.group_len(g), 2);
        assert!(s.drop_on_chip(b, g, false));
        assert_eq!(s.tabs[1].id, b);
        assert_eq!(s.tabs[1].group, None);
        assert_eq!(s.group_len(g), 1);
        assert!(s.drop_at_end(d));
        assert_eq!(s.tabs.last().map(|t| t.id), Some(d));
        assert!(s.groups.is_empty(), "a group left with no tab goes");
    }

    #[test]
    fn a_tab_dropped_on_a_pane_edge_docks_its_panes_there() {
        let (mut s, [a, b, _, _]) = four();
        let target = s.tabs[0].focus;
        let moved = s.tabs[1].focus;
        assert!(!s.merge_tab(a, target, Zone::Right), "its own panes");
        assert!(!s.merge_tab(b, target, Zone::Centre), "no edge");
        assert!(s.merge_tab(b, target, Zone::Left));
        assert_eq!(s.tabs.len(), 3);
        assert_eq!(s.active, 0);
        assert_eq!(s.tabs[0].panes(), vec![moved, target]);
        assert_eq!(s.tabs[0].focus, moved);
    }

    #[test]
    fn the_strip_reads_back_as_it_was_saved() {
        let (mut s, [a, b, c, _]) = four();
        let g = s.add_to_new_group(a).unwrap();
        s.add_to_group(c, g);
        s.set_tab_color(b, TabColor::Blue);
        s.toggle_group(g);
        s.drop_tab(b, a, false);
        let target = s.tabs[1].focus;
        s.merge_tab(s.tabs[3].id, target, Zone::Bottom);
        let mut back = State::default();
        assert!(
            back.read_layout(&s.layout_json(), &mut Vec::new())
                .is_some()
        );
        assert_eq!(back.tabs, s.tabs);
        assert_eq!(back.groups, s.groups);
        assert_eq!(back.active, s.active);
        // A new id never repeats a saved one.
        let fresh = back.next_id();
        assert!(back.tabs.iter().all(|t| t.id < fresh));
        assert!(back.groups.iter().all(|g| g.id < fresh));
        assert!(
            State::default()
                .read_layout("not json", &mut Vec::new())
                .is_none()
        );
        assert!(
            State::default()
                .read_layout(r#"{"tabs":[]}"#, &mut Vec::new())
                .is_none()
        );
    }

    #[test]
    fn a_saved_pane_that_is_unknown_or_placed_twice_is_left_out() {
        let raw = r#"{"active":2,"tabs":[
            {"id":1,"root":{"pane":"history"},"focus":"history","color":"Plaid","group":9},
            {"id":2,"root":{"split":{"axis":"right","ratio":9.0,
                "first":{"pane":"history"},"second":{"pane":"nowhere"}}},"focus":"x","color":"Red","group":null}
        ]}"#;
        let mut s = State::default();
        assert!(s.read_layout(raw, &mut Vec::new()).is_some());
        assert_eq!(s.tabs.len(), 1, "the second tab held only a placed pane");
        assert_eq!(s.tabs[0].color, TabColor::Grey);
        assert_eq!(s.tabs[0].group, None);
        assert_eq!(s.active, 0);
    }

    #[test]
    fn a_saved_id_that_is_huge_or_repeated_is_made_new_and_nothing_overflows() {
        let raw = format!(
            r#"{{"active":{max},"tabs":[
            {{"id":{max},"root":{{"pane":"history"}},"focus":"history","color":"Grey","group":{max}}},
            {{"id":3,"root":{{"pane":"repeater"}},"focus":"repeater","color":"Grey","group":null}},
            {{"id":3,"root":{{"pane":"decoder"}},"focus":"decoder","color":"Grey","group":null}}
        ],"groups":[
            {{"id":{max},"name":"A","color":"Grey","collapsed":false}},
            {{"id":{max},"name":"B","color":"Grey","collapsed":false}}
        ]}}"#,
            max = u32::MAX
        );
        let mut s = State::default();
        assert!(s.read_layout(&raw, &mut Vec::new()).is_some());
        let ids: Vec<u32> = s.tabs.iter().map(|t| t.id).collect();
        assert_eq!(ids.len(), 3);
        let mut unique = ids.clone();
        unique.sort_unstable();
        unique.dedup();
        assert_eq!(unique.len(), 3, "no two tabs share an id: {ids:?}");
        assert_eq!(s.tabs[1].id, 3, "a sane id is kept");
        assert!(ids.iter().all(|i| *i < ID_LIMIT));
        assert_eq!(s.groups.len(), 1, "a repeated group is read once");
        assert_eq!(s.tabs[0].group, Some(s.groups[0].id));
        assert_eq!(s.active, 0, "the huge active id still names its tab");
        // The counter has room.
        assert!(s.next_id() > *ids.iter().max().unwrap());
    }

    #[test]
    fn a_second_terminal_is_saved_under_its_own_id_and_read_back_as_itself() {
        let second = Block {
            kind: Pane::Terminal,
            instance: 1,
        };
        let mut s = State::default();
        s.reveal(Pane::Terminal);
        s.split(Axis::Down, second);
        let raw = s.layout_json();
        assert!(raw.contains(r#""pane":"terminal-2""#), "{raw}");
        let mut back = State::default();
        assert!(back.read_layout(&raw, &mut Vec::new()).is_some());
        assert_eq!(
            back.tabs[0].panes(),
            vec![Block::first(Pane::Terminal), second]
        );
        assert_eq!(back.tabs[0].focus, second);
        // A number on a kind that has one state is not a pane.
        let raw = raw.replace("terminal-2", "history-2");
        let mut back = State::default();
        assert!(back.read_layout(&raw, &mut Vec::new()).is_some());
        assert_eq!(back.tabs[0].panes(), vec![Block::first(Pane::Terminal)]);
    }

    #[test]
    fn the_docks_are_saved_with_their_sizes_and_read_back() {
        use ::workspace::Edge;
        let mut s = State::default();
        s.reveal(Pane::History);
        assert!(
            !s.layout_json().contains("docks"),
            "none docked, none saved"
        );
        s.split(Axis::Right, Pane::Repeater);
        s.split(Axis::Right, Pane::Terminal);
        assert!(s.dock_pane(Pane::Repeater, Edge::Right));
        assert!(s.dock_pane(Pane::Terminal, Edge::Bottom));
        s.layout_runtime.docks.resize(Edge::Right, 420.0);
        let raw = s.layout_json();
        let mut back = State::default();
        assert!(back.read_layout(&raw, &mut Vec::new()).is_some());
        assert_eq!(back.layout_runtime.docks, s.layout_runtime.docks);
        assert_eq!(back.tabs[0].panes(), vec![Block::first(Pane::History)]);
        // A dock naming a pane a tab holds, an edge twice or no edge at all is left out.
        let raw = raw
            .replace(r#""pane":"repeater""#, r#""pane":"history""#)
            .replace(r#""edge":"bottom""#, r#""edge":"top""#);
        let mut back = State::default();
        assert!(back.read_layout(&raw, &mut Vec::new()).is_some());
        assert!(back.layout_runtime.docks.is_empty());
        // The only pane docked: no tab is left, and the dock still reads back.
        let mut s = State::default();
        s.reveal(Pane::History);
        assert!(s.dock_pane(Pane::History, Edge::Left));
        assert!(s.tabs.is_empty());
        let mut back = State::default();
        assert!(
            back.read_layout(&s.layout_json(), &mut Vec::new())
                .is_some()
        );
        assert!(back.tabs.is_empty());
        assert_eq!(back.layout_runtime.docks, s.layout_runtime.docks);
    }

    #[test]
    fn a_saved_logger_pane_becomes_the_dashboard_once() {
        let logger = r#"{"active":1,"tabs":[
            {"id":1,"root":{"pane":"logger"},"focus":"logger","color":"Grey","group":null}]}"#;
        let mut s = State::default();
        assert_eq!(
            s.read_layout(logger, &mut Vec::new()),
            Some(true),
            "the Logger pane was migrated"
        );
        assert_eq!(s.tabs[0].panes(), vec![Block::first(Pane::Dashboard)]);
        // Saved again, the layout names the Dashboard: reading it migrates nothing, so the
        // sub-tab the person chose since stays.
        let saved = s.layout_json();
        assert!(!saved.contains("logger"));
        let mut back = State::default();
        assert_eq!(back.read_layout(&saved, &mut Vec::new()), Some(false));

        // Both in one layout: one Dashboard pane, and the Logger is not what placed it when
        // the Dashboard came first.
        let both = r#"{"active":1,"tabs":[
            {"id":1,"root":{"pane":"dashboard"},"focus":"dashboard","color":"Grey","group":null},
            {"id":2,"root":{"pane":"logger"},"focus":"logger","color":"Grey","group":null}]}"#;
        let mut s = State::default();
        assert_eq!(s.read_layout(both, &mut Vec::new()), Some(false));
        let dashboards = s
            .tabs
            .iter()
            .flat_map(Tab::panes)
            .filter(|p| p.kind == Pane::Dashboard)
            .count();
        assert_eq!(dashboards, 1);
    }

    #[test]
    fn saves_go_one_at_a_time_the_newest_last_and_a_failed_one_is_tried_again() {
        let mut s = State::default();
        assert_eq!(s.want_save("a".into()).as_deref(), Some("a"));
        assert_eq!(s.want_save("b".into()), None, "a write is running");
        assert_eq!(s.want_save("c".into()), None);
        // The write of `a` ends: `c` replaced `b`, and is next.
        assert_eq!(s.written("a".into(), true).as_deref(), Some("c"));
        assert_eq!(s.saved_layout, "a");
        assert_eq!(s.written("c".into(), true), None);
        assert_eq!(s.saved_layout, "c");
        assert_eq!(s.want_save("c".into()), None, "nothing new to write");

        let mut s = State::default();
        assert_eq!(s.want_save("a".into()).as_deref(), Some("a"));
        assert_eq!(s.written("a".into(), false), None);
        assert_eq!(s.saved_layout, "", "a failed write marks nothing saved");
        assert_eq!(
            s.want_save("a".into()).as_deref(),
            Some("a"),
            "the next save writes it again"
        );
        // A layout that waited and equals what just got written is not written twice.
        assert_eq!(s.want_save("a".into()), None);
        assert_eq!(s.written("a".into(), true), None);
    }

    #[test]
    fn a_dock_that_does_not_take_leaves_both_tabs_where_they_were() {
        let (mut s, [_, b, _, _]) = four();
        let before = s.tabs.clone();
        // A merge onto a pane of the same tab, or on no edge, changes nothing either.
        let own = s.tabs[1].focus;
        assert!(!s.merge_tab(b, own, Zone::Right));
        assert!(!s.merge_tab(b, s.tabs[0].focus, Zone::Centre));
        assert_eq!(s.tabs, before);
    }

    /// A colour is a mark, never a fill: a tab's fill takes no colour, and in each state (rest,
    /// hover, selected), for every accent and both schemes, it is a grey.
    #[test]
    fn tab_fills_are_greys_whatever_the_tab_colour_or_the_accent() {
        use ui::theme::{Accent, Look, penta_pair};
        let grey = |c: Color| (c.r.max(c.g).max(c.b) - c.r.min(c.g).min(c.b)) < 0.12;
        for accent in Accent::ALL {
            let look = Look {
                accent,
                ..Look::default()
            };
            let (light, dark) = penta_pair(look);
            for t in [light, dark] {
                assert_eq!(fill(&t, false), None);
                let selected = fill(&t, true).unwrap();
                for color in [selected, hover_fill(&t)] {
                    assert!(grey(color), "{accent:?} {:?}: {color:?}", t.scheme);
                }
                assert_ne!(selected, hover_fill(&t));
            }
        }
    }
}

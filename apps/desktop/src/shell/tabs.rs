//! What a tab carries beyond its panes: a colour and a place in a named group. A group's tabs
//! stay side by side in the strip, and a folded group shows only its chip (and the active tab,
//! so it stays in reach).

use weft::{Color, Theme};

use super::{State, Tab};
use crate::ui::color::{self, Hue};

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
            Pane::History,
            Pane::Intercept,
            Pane::Repeater,
            Pane::Decoder,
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
}

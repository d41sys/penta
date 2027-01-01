//! A tab held over the strip or the side column: the tabs and group chips between where it was
//! and where it would land slide aside and leave it a gap, and letting go puts it in the gap.
//!
//! Where it would land is kept in [`Slot`]. Each tab and chip under the pointer moves it when the
//! pointer passes its middle toward the gap, so the item slides away and the pointer is left
//! over the gap; it does not slide back until the pointer passes its middle the other way.

use weft::{Act, Cx, El, Point};

use super::State;
use crate::App;
use ui::space;

/// What the held tab would stand beside, if let go now.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Anchor {
    /// Before or after this tab, in its group.
    Tab(u32),
    /// Before this group's chip (loose), or after it (its first tab).
    Chip(u32),
    /// After the last tab, in no group.
    End,
}

/// Where the held tab `held` would land.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) struct Slot {
    pub(super) held: u32,
    pub(super) anchor: Anchor,
    pub(super) after: bool,
}

/// One thing drawn in the strip, in order.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Item {
    Tab(u32),
    Chip(u32),
}

impl Item {
    fn anchor(self) -> Anchor {
        match self {
            Item::Tab(id) => Anchor::Tab(id),
            Item::Chip(g) => Anchor::Chip(g),
        }
    }
}

/// The chips and shown tabs in the order `topbar::tab_items` draws them.
fn items(shell: &State) -> Vec<Item> {
    let mut out = Vec::new();
    for at in 0..shell.tabs.len() {
        if let Some(group) = shell.starts_group(at) {
            out.push(Item::Chip(group.id));
        }
        if shell.tab_shown(at) {
            out.push(Item::Tab(shell.tabs[at].id));
        }
    }
    out
}

/// A tab drag over the strip, as one view run sees it.
pub(super) struct Slide {
    held: u32,
    /// The items without the held tab.
    rest: Vec<Item>,
    /// Where the held tab was, and where its gap is now: indices in `rest`.
    from: usize,
    gap: usize,
    /// How far an item slides: the held tab's length and the strip's gap.
    shift: f32,
    side: bool,
}

impl Slide {
    /// The drag in progress, when it is a tab of this strip that is held.
    pub(super) fn of(app: &App, cx: &Cx, side: bool) -> Option<Slide> {
        let drag = cx.drag()?;
        let held = super::topbar::tab_payload(&drag.payload)?;
        let mut rest = items(&app.shell);
        let from = rest.iter().position(|i| *i == Item::Tab(held))?;
        rest.remove(from);
        let at = |item: Item| rest.iter().position(|i| *i == item);
        let gap = match app.shell.chrome.tab_slot.filter(|s| s.held == held) {
            Some(Slot {
                anchor: Anchor::End,
                ..
            }) => Some(rest.len()),
            Some(Slot {
                anchor: Anchor::Tab(id),
                after,
                ..
            }) => at(Item::Tab(id)).map(|i| i + usize::from(after)),
            Some(Slot {
                anchor: Anchor::Chip(g),
                after,
                ..
            }) => at(Item::Chip(g)).map(|i| i + usize::from(after)),
            None => None,
        }
        .unwrap_or(from);
        let length = if side { drag.size.h } else { drag.size.w };
        Some(Slide {
            held,
            rest,
            from,
            gap,
            shift: length + space::XXS,
            side,
        })
    }

    /// How far `item` is drawn from its place: toward the held tab's old place when the gap
    /// is beyond it, away from the gap otherwise.
    pub(super) fn offset(&self, item: Item) -> f32 {
        match self.rest.iter().position(|i| *i == item) {
            Some(i) if i >= self.gap && i < self.from => self.shift,
            Some(i) if i >= self.from && i < self.gap => -self.shift,
            _ => 0.0,
        }
    }

    /// `el`, the item `item`, drawn where the slide has it and moving the gap when the
    /// pointer passes its middle toward the gap.
    pub(super) fn item(&self, el: El<App>, item: Item) -> El<App> {
        let Some(i) = self.rest.iter().position(|x| *x == item) else {
            return el;
        };
        let offset = self.offset(item);
        let el = if self.side {
            el.translate(0.0, offset)
        } else {
            el.translate(offset, 0.0)
        };
        let (held, gap, side) = (self.held, self.gap, self.side);
        el.on_pointer_move_with(move |s: &mut App, a: &mut Act, p: Point| {
            let Some(size) = a.box_size() else {
                a.view_unchanged();
                return;
            };
            let (at, length) = if side { (p.y, size.h) } else { (p.x, size.w) };
            let after = if i < gap && at < length / 2.0 {
                false
            } else if i >= gap && at > length / 2.0 {
                true
            } else {
                a.view_unchanged();
                return;
            };
            set(
                s,
                a,
                Slot {
                    held,
                    anchor: item.anchor(),
                    after,
                },
            );
        })
    }

    /// `zone`, the room after the last tab: the gap goes to the end while the pointer is on it.
    pub(super) fn end(&self, zone: El<App>) -> El<App> {
        let held = self.held;
        zone.on_pointer_move_with(move |s: &mut App, a: &mut Act, _| {
            set(
                s,
                a,
                Slot {
                    held,
                    anchor: Anchor::End,
                    after: true,
                },
            );
        })
    }
}

/// With no tab held, a pointer on a tab forgets the slot of a drag that ended away from the
/// strip, so the next drag starts with no gap.
pub(super) fn forget(el: El<App>) -> El<App> {
    el.on_pointer_move_with(|s: &mut App, a: &mut Act, _| {
        if s.shell.chrome.tab_slot.take().is_none() {
            a.view_unchanged();
        }
    })
}

fn set(s: &mut App, a: &mut Act, slot: Slot) {
    if s.shell.chrome.tab_slot == Some(slot) {
        a.view_unchanged();
    } else {
        s.shell.chrome.tab_slot = Some(slot);
    }
}

/// Lets the tab `moved` go: into the gap the slide left for it, or else by `fallback` (a drop
/// with no slot, from a pointer that never crossed an item).
pub(super) fn land(
    s: &mut App,
    a: &mut Act,
    moved: u32,
    fallback: impl FnOnce(&mut State) -> bool,
) {
    let slot = s.shell.chrome.tab_slot.take().filter(|x| x.held == moved);
    let changed = match slot {
        Some(Slot {
            anchor: Anchor::Tab(id),
            after,
            ..
        }) => s.shell.drop_tab(moved, id, after),
        Some(Slot {
            anchor: Anchor::Chip(g),
            after,
            ..
        }) => s.shell.drop_on_chip(moved, g, after),
        Some(Slot {
            anchor: Anchor::End,
            ..
        }) => s.shell.drop_at_end(moved),
        None => fallback(&mut s.shell),
    };
    if changed {
        s.save_tabs();
        a.scroll_into_view(format!("shell-tab-{moved}"));
    }
}

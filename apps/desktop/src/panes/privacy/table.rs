//! What the pane's tables share: the rows one lists, held until what they depend on changes
//! ([`Cache`]), and the virtual grid that draws them ([`grid`]): a sticky head over a `list`
//! that builds only the rows in sight, with the keys that move the choice (the way Issues and
//! History do it).
//!
//! A frame that moves the pointer or the caret runs neither the filter nor the sort: it asks
//! the cache for the listing of the stamp it has and gets the one it already holds.

use std::cell::RefCell;
use std::rc::Rc;

use weft::{Act, Align, Cx, El, KeyEvent, Role, ScrollState, col, list};

use crate::App;
use crate::ui::{self, Held, grid};

/// The rows one table lists, as places in the data behind it, in the order shown.
pub(super) struct Listing {
    pub(super) rows: Vec<usize>,
}

impl Listing {
    pub(super) fn len(&self) -> usize {
        self.rows.len()
    }

    /// The row that lists the item at place `at`.
    pub(super) fn position(&self, at: usize) -> Option<usize> {
        self.rows.iter().position(|&r| r == at)
    }
}

/// A table's listing and the stamp it was made for. [`Cache::get`] makes it again only when
/// the stamp is not the one held.
#[derive(Default)]
pub(super) struct Cache(RefCell<Option<(u64, Rc<Held<Listing>>)>>);

impl Cache {
    pub(super) fn get(&self, stamp: u64, make: impl FnOnce() -> Listing) -> Rc<Held<Listing>> {
        if let Some((held, listing)) = &*self.0.borrow()
            && *held == stamp
        {
            return Rc::clone(listing);
        }
        let listing = Held::new(make());
        *self.0.borrow_mut() = Some((stamp, Rc::clone(&listing)));
        listing
    }
}

/// The stamp of what a listing is made from.
pub(super) fn stamp(parts: impl std::hash::Hash) -> u64 {
    use std::hash::Hasher;
    let mut h = std::hash::DefaultHasher::new();
    parts.hash(&mut h);
    h.finish()
}

/// Builds the head row of a table for the frame.
pub(super) type HeadFn = Rc<dyn Fn(&App, &Cx) -> El<App>>;
/// Builds the row of the item at a place of the data (its key is set here).
pub(super) type RowFn = Rc<dyn Fn(&App, &Cx, usize) -> El<App>>;

/// What a grid is made of: its key, its rows and how a key acts.
pub(super) struct Grid {
    /// The list's key; the head is `<key>:head`.
    pub(super) key: &'static str,
    /// What a row's key starts with; the item's place follows.
    pub(super) row_key: &'static str,
    pub(super) label: &'static str,
    pub(super) listing: Rc<Held<Listing>>,
    pub(super) columns: usize,
    pub(super) head: HeadFn,
    pub(super) row: RowFn,
    /// The place of the chosen item.
    pub(super) chosen: Option<usize>,
    /// What choosing the item at a place does.
    pub(super) choose: fn(&mut App, usize),
}

/// The virtual grid: the head as the list's first (sticky) row, then a row per listed item.
pub(super) fn grid(cx: &Cx, g: Grid) -> El<App> {
    let t = cx.theme();
    let row_h = grid::Ink::of(t).row_h;
    let count = g.listing.len();
    let (key, row_key, scroll_key) = (g.key, g.row_key, g.key.to_string());
    let held = Rc::clone(&g.listing);
    let head = Rc::clone(&g.head);
    let build = Rc::clone(&g.row);
    let mut grid = list(
        key,
        count + 1,
        move |i| match i.checked_sub(1).and_then(|r| held.rows.get(r)) {
            Some(at) => format!("{row_key}{at}"),
            None => format!("{key}:head"),
        },
        move |s: &App, cx: &Cx, i| match i.checked_sub(1) {
            Some(r) => build(s, cx, r),
            None => head(s, cx),
        },
    )
    .role(Role::Grid)
    .label(g.label)
    .a11y_grid(count + 1, g.columns)
    .estimate(move |_| row_h)
    .sticky_header_rows(1, |_| 0)
    .w_full()
    .h_full()
    .scroll()
    .hide_bar_x()
    .hide_bar_y()
    .focusable()
    .focus_ring(t.colors.focus_ring)
    .on_key_with({
        let listing = Rc::clone(&g.listing);
        let (choose, chosen) = (g.choose, g.chosen);
        move |s: &mut App, a: &mut Act, ev: &KeyEvent| {
            on_key(s, a, &listing, chosen, choose, ev, key, row_h)
        }
    })
    .on_scroll_with(move |_: &mut App, a: &mut Act, st: ScrollState| {
        // Scrolling moves what is drawn, not what the view reads, unless an edge's fade comes
        // or goes.
        if !ui::track(&scroll_key, &st) {
            a.view_unchanged();
        }
    });
    if let Some(at) = g.chosen {
        grid = grid.active_descendant(format!("{row_key}{at}"));
    }
    // The fades lie over the grid, the top one under its sticky head.
    col().w_full().h_full().child(grid).children(ui::fades_over(
        cx,
        key,
        ui::Surface::Island,
        row_h,
    ))
}

/// The keys of a grid: the arrows, Page Up and Down, Home and End move the choice. A key that
/// changes nothing says so, so the view does not run for it.
#[allow(clippy::too_many_arguments)]
fn on_key(
    app: &mut App,
    act: &mut Act,
    listing: &Listing,
    chosen: Option<usize>,
    choose: fn(&mut App, usize),
    ev: &KeyEvent,
    key: &str,
    row_h: f32,
) -> bool {
    let m = ev.mods;
    if listing.len() == 0 || m.alt || m.shift {
        act.view_unchanged();
        return false;
    }
    let at = chosen.and_then(|c| listing.position(c));
    let page = grid::page_rows(key, row_h, row_h);
    let Some(to) = grid::nav_target(ev, at, listing.len(), page) else {
        act.view_unchanged();
        return false;
    };
    let Some(&place) = listing.rows.get(to) else {
        act.view_unchanged();
        return false;
    };
    if at == Some(to) {
        act.view_unchanged();
        return true;
    }
    choose(app, place);
    // The head is the list's first row.
    act.scroll_to_row(key, to + 1, Align::Stretch);
    true
}

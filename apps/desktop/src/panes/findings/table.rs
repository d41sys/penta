//! What the Issues and the queue tables share: the rows a table lists, held until what they
//! depend on changes ([`Cache`]), and the virtual grid that draws them ([`grid`]), the way
//! History's grid does: a sticky head over a `list` that builds only the rows in sight, with
//! the keys that move the choice.
//!
//! A frame that moves the pointer or the caret runs neither the filter nor the sort: it asks
//! the cache for the listing of the stamp it has, and gets the one it already holds.

use std::cell::RefCell;
use std::rc::Rc;

use weft::{Act, Align, Cx, El, KeyEvent, Role, ScrollState, col, list};

use super::IssueRow;
use crate::App;
use crate::ui::{self, Held, grid};

/// The rows one table lists, as places in the pane's issues, in the order shown.
pub(super) struct Listing {
    pub(super) rows: Vec<usize>,
    /// The id of each row, for its key.
    ids: Vec<String>,
    /// Whether the issue at a place is listed.
    shown: Vec<bool>,
}

impl Listing {
    pub(super) fn new(issues: &[Rc<IssueRow>], rows: Vec<usize>) -> Listing {
        let mut shown = vec![false; issues.len()];
        for &at in &rows {
            shown[at] = true;
        }
        let ids = rows
            .iter()
            .map(|&at| issues[at].finding.id.clone())
            .collect();
        Listing { rows, ids, shown }
    }

    pub(super) fn len(&self) -> usize {
        self.rows.len()
    }

    /// Whether the issue at place `at` of the pane's issues is listed.
    pub(super) fn lists(&self, at: usize) -> bool {
        self.shown.get(at).copied().unwrap_or(false)
    }

    /// The row of the finding `id`.
    pub(super) fn position(&self, id: &str) -> Option<usize> {
        self.ids.iter().position(|i| i == id)
    }

    /// The id of every listed row.
    pub(super) fn ids(&self) -> impl Iterator<Item = &str> {
        self.ids.iter().map(String::as_str)
    }

    /// Whether the table lists something and every row it lists is in `set`.
    pub(super) fn all_in(&self, set: &std::collections::HashSet<String>) -> bool {
        !self.ids.is_empty()
            && set.len() >= self.ids.len()
            && self.ids.iter().all(|i| set.contains(i))
    }

    pub(super) fn id(&self, row: usize) -> Option<&str> {
        self.ids.get(row).map(String::as_str)
    }
}

/// A table's listing and the stamp it was made for. [`Cache::get`] makes it again only when the
/// stamp is not the one held.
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

    /// The listing held now, if any.
    #[cfg(test)]
    pub(super) fn held(&self) -> Option<Rc<Held<Listing>>> {
        self.0.borrow().as_ref().map(|(_, l)| Rc::clone(l))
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
/// Builds the row at a position of the listing.
pub(super) type RowFn = Rc<dyn Fn(&App, &Cx, usize) -> El<App>>;

/// What a grid is made of: its key, its rows and how a row and a key act.
pub(super) struct Grid {
    /// The list's key; the head is `<key>:head`.
    pub(super) key: &'static str,
    /// What a row's key starts with; the finding's id follows.
    pub(super) row_key: &'static str,
    pub(super) label: &'static str,
    pub(super) listing: Rc<Held<Listing>>,
    pub(super) columns: usize,
    /// The head row, with its select-all box where the table has one.
    pub(super) head: HeadFn,
    /// The element of the row at a place in the listing (its key is set here).
    pub(super) row: RowFn,
    /// The id of the chosen finding, when it is listed.
    pub(super) chosen: Option<String>,
    /// What choosing the finding `id` does.
    pub(super) choose: fn(&mut App, String),
    /// What Space does on the finding `id`, if anything.
    pub(super) space: Option<fn(&mut App, &str)>,
}

/// The virtual grid: the head as the list's first (sticky) row, then a row per listed finding.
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
        move |i| match i.checked_sub(1).and_then(|r| held.id(r)) {
            Some(id) => format!("{row_key}{id}"),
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
        let (choose, space, chosen) = (g.choose, g.space, g.chosen.clone());
        move |s: &mut App, a: &mut Act, ev: &KeyEvent| {
            on_key(
                s,
                a,
                &listing,
                chosen.as_deref(),
                choose,
                space,
                ev,
                key,
                row_h,
            )
        }
    })
    .on_scroll_with(move |_: &mut App, a: &mut Act, st: ScrollState| {
        // Scrolling moves what is drawn, not what the view reads, unless an edge's fade comes
        // or goes.
        if !ui::track(&scroll_key, &st) {
            a.view_unchanged();
        }
    });
    if let Some(id) = &g.chosen {
        grid = grid.active_descendant(format!("{row_key}{id}"));
    }
    // The fades lie over the grid, the top one under its sticky head.
    col().w_full().h_full().child(grid).children(ui::fades_over(
        cx,
        key,
        ui::Surface::Island,
        row_h,
    ))
}

/// The keys of a grid: the arrows, Page Up and Down, Home and End move the choice, Space acts
/// on the chosen row. A key that changes nothing says so, so the view does not run for it.
#[allow(clippy::too_many_arguments)]
fn on_key(
    app: &mut App,
    act: &mut Act,
    listing: &Listing,
    chosen: Option<&str>,
    choose: fn(&mut App, String),
    space: Option<fn(&mut App, &str)>,
    ev: &KeyEvent,
    key: &str,
    row_h: f32,
) -> bool {
    let m = ev.mods;
    if listing.len() == 0 || m.alt || m.shift {
        act.view_unchanged();
        return false;
    }
    let at = chosen.and_then(|id| listing.position(id));
    let page = grid::page_rows(key, row_h, row_h);
    if let Some(to) = grid::nav_target(ev, at, listing.len(), page) {
        let Some(id) = listing.id(to).map(str::to_string) else {
            act.view_unchanged();
            return false;
        };
        if at == Some(to) {
            act.view_unchanged();
            return true;
        }
        choose(app, id);
        // The head is the list's first row.
        act.scroll_to_row(key, to + 1, Align::Stretch);
        return true;
    }
    match (ev.key.as_str(), space, chosen) {
        ("Space" | " ", Some(space), Some(id)) if !m.cmd => {
            space(app, id);
            true
        }
        _ => {
            act.view_unchanged();
            false
        }
    }
}

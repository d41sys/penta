//! A virtual list table, one for every pane: the rows a table lists, held until what they
//! depend on changes ([`Cache`]), and the grid that draws them ([`grid`]), the way History's
//! does: a sticky head over a `list` that builds only the rows in sight, with the keys that
//! move the choice.
//!
//! A frame that moves the pointer or the caret runs neither the filter nor the sort: it asks
//! the cache for the listing of the stamp it has, and gets the one it already holds.
//!
//! ```ignore
//! let listing = cache.get(stamp((rev, &filter)), || {
//!     Listing::new(rows_in_order, |at| issues[*at].id.clone())
//! });
//! listing::grid(cx, listing::Grid { key: "t", row_key: "t:", label: "Things", listing, columns: 4,
//!     head, row, chosen, choose, space: None })
//! ```

use std::cell::RefCell;
use std::collections::HashSet;
use std::hash::Hash;
use std::rc::Rc;

use weft::{Act, Align, Cx, El, KeyEvent, Role, ScrollState, col, list};

use super::{self as ui, Held, grid};

/// The rows one table lists, as the handles `R` the pane makes them from (a place in its
/// records, say), in the order shown, each with the id its key is made from.
pub struct Listing<R> {
    pub rows: Vec<R>,
    /// The id of each row, for its key.
    ids: Vec<String>,
    shown: HashSet<R>,
}

impl<R: Clone + Eq + Hash> Listing<R> {
    /// The listing of `rows`, each named by `id_of`.
    pub fn new(rows: Vec<R>, id_of: impl Fn(&R) -> String) -> Listing<R> {
        let ids = rows.iter().map(id_of).collect();
        let shown = rows.iter().cloned().collect();
        Listing { rows, ids, shown }
    }

    pub fn len(&self) -> usize {
        self.rows.len()
    }

    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    /// Whether `row` is listed.
    pub fn lists(&self, row: &R) -> bool {
        self.shown.contains(row)
    }

    /// The row of the record `id`.
    pub fn position(&self, id: &str) -> Option<usize> {
        self.ids.iter().position(|i| i == id)
    }

    /// The id of every listed row.
    pub fn ids(&self) -> impl Iterator<Item = &str> {
        self.ids.iter().map(String::as_str)
    }

    /// Whether the table lists something and every row it lists is in `set`.
    pub fn all_in(&self, set: &HashSet<String>) -> bool {
        !self.ids.is_empty()
            && set.len() >= self.ids.len()
            && self.ids.iter().all(|i| set.contains(i))
    }

    pub fn id(&self, row: usize) -> Option<&str> {
        self.ids.get(row).map(String::as_str)
    }
}

/// A table's listing and the stamp it was made for. [`Cache::get`] makes it again only when the
/// stamp is not the one held.
pub struct Cache<R>(RefCell<Option<Stamped<R>>>);

/// A listing and the stamp it was made for.
type Stamped<R> = (u64, Rc<Held<Listing<R>>>);

impl<R> Default for Cache<R> {
    fn default() -> Self {
        Cache(RefCell::new(None))
    }
}

impl<R: Clone + Eq + Hash + 'static> Cache<R> {
    pub fn get(&self, stamp: u64, make: impl FnOnce() -> Listing<R>) -> Rc<Held<Listing<R>>> {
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
    pub fn held(&self) -> Option<Rc<Held<Listing<R>>>> {
        self.0.borrow().as_ref().map(|(_, l)| Rc::clone(l))
    }
}

/// The stamp of what a listing is made from.
pub fn stamp(parts: impl std::hash::Hash) -> u64 {
    use std::hash::Hasher;
    let mut h = std::hash::DefaultHasher::new();
    parts.hash(&mut h);
    h.finish()
}

/// Builds the head row of a table for the frame.
pub type HeadFn<S> = Rc<dyn Fn(&S, &Cx) -> El<S>>;
/// Builds the row at a position of the listing.
pub type RowFn<S> = Rc<dyn Fn(&S, &Cx, usize) -> El<S>>;

/// What a grid is made of: its key, its rows and how a row and a key act.
pub struct Grid<'a, S, R> {
    /// The list's key; the head is `<key>:head`.
    pub key: &'static str,
    /// What a row's key starts with; the finding's id follows.
    pub row_key: &'static str,
    pub label: &'a str,
    pub listing: Rc<Held<Listing<R>>>,
    pub columns: usize,
    /// The head row, with its select-all box where the table has one.
    pub head: HeadFn<S>,
    /// The element of the row at a place in the listing (its key is set here).
    pub row: RowFn<S>,
    /// The id of the chosen finding, when it is listed.
    pub chosen: Option<String>,
    /// What choosing the finding `id` does.
    pub choose: fn(&mut S, String),
    /// What Space does on the finding `id`, if anything.
    pub space: Option<fn(&mut S, &str)>,
}

/// The virtual grid: the head as the list's first (sticky) row, then a row per listed finding.
pub fn grid<S: 'static, R: Clone + Eq + Hash + 'static>(cx: &Cx, g: Grid<'_, S, R>) -> El<S> {
    let row_h = grid::Ink::of(cx.theme()).row_h;
    grid_on(cx, g, ui::Surface::Island, row_h)
}

/// [`grid`] on `surface` with rows about `row_h` high, for a long list that is a rail.
pub fn grid_on<S: 'static, R: Clone + Eq + Hash + 'static>(
    cx: &Cx,
    g: Grid<'_, S, R>,
    surface: ui::Surface,
    row_h: f32,
) -> El<S> {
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
        move |s: &S, cx: &Cx, i| match i.checked_sub(1) {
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
    // The chosen row shows the focus; a ring round the whole table is cut to a line along its
    // top edge where it meets the pane.
    .focus_ring(weft::Color::TRANSPARENT)
    .on_key_with({
        let listing = Rc::clone(&g.listing);
        let (choose, space, chosen) = (g.choose, g.space, g.chosen.clone());
        move |s: &mut S, a: &mut Act, ev: &KeyEvent| {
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
    .on_scroll_with(move |_: &mut S, a: &mut Act, st: ScrollState| {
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
    col()
        .w_full()
        .h_full()
        .child(grid)
        .children(ui::fades_over(cx, key, surface, row_h))
}

/// The keys of a grid: the arrows, Page Up and Down, Home and End move the choice, Space acts
/// on the chosen row. A key that changes nothing says so, so the view does not run for it.
#[allow(clippy::too_many_arguments)]
fn on_key<R: Clone + Eq + Hash, S: 'static>(
    app: &mut S,
    act: &mut Act,
    listing: &Listing<R>,
    chosen: Option<&str>,
    choose: fn(&mut S, String),
    space: Option<fn(&mut S, &str)>,
    ev: &KeyEvent,
    key: &str,
    row_h: f32,
) -> bool {
    let m = ev.mods;
    if listing.is_empty() || m.alt || m.shift {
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

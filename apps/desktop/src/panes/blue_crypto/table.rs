//! The virtual grid the pane's long tables share: a sticky head over a `list` that builds only
//! the rows in sight, with the keys that move the choice (the way Issues and History do it).
//!
//! The rows are places `0..count` in data the caller holds; a frame that moves the pointer
//! builds neither the data nor the rows out of sight.

use std::rc::Rc;

use weft::{Act, Align, Cx, El, KeyEvent, Role, ScrollState, col, list};

use crate::App;
use ui::{self, grid};

/// Builds the head row of a table for the frame.
pub(super) type HeadFn = Rc<dyn Fn(&App, &Cx) -> El<App>>;
/// Builds the row at a place of the data (its key is set here).
pub(super) type RowFn = Rc<dyn Fn(&App, &Cx, usize) -> El<App>>;

/// What a grid is made of: its key, its rows and how a key acts.
pub(super) struct Grid {
    /// The list's key; the head is `<key>:head`.
    pub(super) key: &'static str,
    /// What a row's key starts with; the place follows.
    pub(super) row_key: &'static str,
    pub(super) label: &'static str,
    /// The surface it lies on, which its edge fades take.
    pub(super) on: ui::Surface,
    pub(super) count: usize,
    pub(super) columns: usize,
    /// The head row, sticky over the rows; none when the part's strip names the columns.
    pub(super) head: Option<HeadFn>,
    pub(super) row: RowFn,
    /// The place of the chosen row.
    pub(super) chosen: Option<usize>,
    /// What choosing the row at a place does; a grid whose rows are pressed to act has none.
    pub(super) choose: Option<fn(&mut App, usize)>,
}

/// The virtual grid: the head, when there is one, as the list's first (sticky) row, then a row
/// per place.
pub(super) fn grid(cx: &Cx, g: Grid) -> El<App> {
    let t = cx.theme();
    let row_h = grid::Ink::of(t).row_h;
    let (key, row_key, count) = (g.key, g.row_key, g.count);
    let scroll_key = key.to_string();
    let head = g.head.clone();
    let top = usize::from(head.is_some());
    let build = Rc::clone(&g.row);
    let mut grid = list(
        key,
        count + top,
        move |i| match i.checked_sub(top) {
            Some(at) => format!("{row_key}{at}"),
            None => format!("{key}:head"),
        },
        move |s: &App, cx: &Cx, i| match (i.checked_sub(top), &head) {
            (Some(r), _) => build(s, cx, r),
            (None, Some(head)) => head(s, cx),
            (None, None) => col(),
        },
    )
    .role(Role::Grid)
    .label(g.label)
    .a11y_grid(count + top, g.columns)
    .estimate(move |_| row_h)
    .w_full()
    .h_full()
    .scroll()
    .hide_bar_x()
    .hide_bar_y()
    .focusable()
    .focus_ring(t.colors.focus_ring)
    .on_key_with({
        let (choose, chosen) = (g.choose, g.chosen);
        move |s: &mut App, a: &mut Act, ev: &KeyEvent| {
            let Some(choose) = choose else {
                a.view_unchanged();
                return false;
            };
            on_key(s, a, count, chosen, choose, ev, key, row_h, top)
        }
    })
    .on_scroll_with(move |_: &mut App, a: &mut Act, st: ScrollState| {
        // Scrolling moves what is drawn, not what the view reads, unless an edge's fade comes
        // or goes.
        if !ui::track(&scroll_key, &st) {
            a.view_unchanged();
        }
    });
    if top == 1 {
        grid = grid.sticky_header_rows(1, |_| 0);
    }
    if let Some(at) = g.chosen {
        grid = grid.active_descendant(format!("{row_key}{at}"));
    }
    // The fades lie over the grid, the top one under its sticky head.
    col()
        .w_full()
        .h_full()
        .child(grid)
        .children(ui::fades_over(cx, key, g.on, row_h))
}

/// The keys of a grid: the arrows, Page Up and Down, Home and End move the choice. A key that
/// changes nothing says so, so the view does not run for it.
#[allow(clippy::too_many_arguments)]
fn on_key(
    app: &mut App,
    act: &mut Act,
    count: usize,
    chosen: Option<usize>,
    choose: fn(&mut App, usize),
    ev: &KeyEvent,
    key: &str,
    row_h: f32,
    top: usize,
) -> bool {
    let m = ev.mods;
    if count == 0 || m.alt || m.shift {
        act.view_unchanged();
        return false;
    }
    let page = grid::page_rows(key, row_h, row_h);
    let Some(to) = grid::nav_target(ev, chosen, count, page) else {
        act.view_unchanged();
        return false;
    };
    if chosen == Some(to) {
        act.view_unchanged();
        return true;
    }
    choose(app, to);
    // The head, when there is one, is the list's first row.
    act.scroll_to_row(key, to + top, Align::Stretch);
    true
}

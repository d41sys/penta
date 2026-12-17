//! A virtual table: a sticky head over a `list` that builds only the rows in sight, with the
//! keys that move the choice. The rows are asked for by position when they scroll into view, so
//! a table of a million rows costs what its screenful does, and a frame that moves the pointer
//! builds none of the others.

use std::rc::Rc;

use weft::{Act, Align, Cx, El, KeyEvent, Role, ScrollState, col, list};

use crate::App;
use crate::ui::{self, grid};

/// Builds the head row.
pub(super) type Head = Rc<dyn Fn() -> El<App>>;
/// Builds the row at a position, chosen or not.
pub(super) type Row = Rc<dyn Fn(&App, &Cx, usize) -> El<App>>;

pub(super) struct VList {
    /// The list's key; the head is `<key>:head`.
    pub key: String,
    /// What a row's key starts with; its position follows.
    pub row_key: &'static str,
    pub label: &'static str,
    pub count: usize,
    pub columns: usize,
    pub head: Head,
    pub row: Row,
    /// The chosen row, when it is listed.
    pub chosen: Option<usize>,
    /// What choosing the row at a position does.
    pub choose: fn(&mut App, usize),
}

/// The head as the list's first (sticky) row, then a row per position.
pub(super) fn vlist(cx: &Cx, v: VList) -> El<App> {
    let t = cx.theme();
    let row_h = grid::Ink::of(t).row_h;
    let (key, row_key) = (v.key, v.row_key);
    let (head, build) = (v.head, v.row);
    let (head_key, scroll_key) = (key.clone(), key.clone());
    let mut grid = list(
        &key,
        v.count + 1,
        move |i| match i.checked_sub(1) {
            Some(r) => format!("{row_key}{r}"),
            None => format!("{head_key}:head"),
        },
        move |s: &App, cx: &Cx, i| match i.checked_sub(1) {
            Some(r) => build(s, cx, r),
            None => head(),
        },
    )
    .role(Role::Grid)
    .label(v.label)
    .a11y_grid(v.count + 1, v.columns)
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
        let keys = Keys {
            count: v.count,
            chosen: v.chosen,
            choose: v.choose,
            key: key.clone(),
            row_h,
        };
        move |s: &mut App, a: &mut Act, ev: &KeyEvent| on_key(s, a, &keys, ev)
    })
    .on_scroll_with(move |_: &mut App, a: &mut Act, st: ScrollState| {
        // Scrolling moves what is drawn, not what the view reads, unless an edge's fade comes
        // or goes.
        if !ui::track(&scroll_key, &st) {
            a.view_unchanged();
        }
    });
    if let Some(r) = v.chosen {
        grid = grid.active_descendant(format!("{row_key}{r}"));
    }
    col().w_full().h_full().child(grid).children(ui::fades_over(
        cx,
        &key,
        ui::Surface::Island,
        row_h,
    ))
}

/// What the keys of a table need to know.
struct Keys {
    count: usize,
    chosen: Option<usize>,
    choose: fn(&mut App, usize),
    key: String,
    row_h: f32,
}

/// The arrows, Page Up and Down, Home and End move the choice. A key that changes nothing says
/// so, so the view does not run for it.
fn on_key(app: &mut App, act: &mut Act, k: &Keys, ev: &KeyEvent) -> bool {
    let m = ev.mods;
    if k.count == 0 || m.alt || m.shift {
        act.view_unchanged();
        return false;
    }
    let page = grid::page_rows(&k.key, k.row_h, k.row_h);
    match grid::nav_target(ev, k.chosen, k.count, page) {
        Some(to) if k.chosen != Some(to) => {
            (k.choose)(app, to);
            // The head is the list's first row.
            act.scroll_to_row(&k.key, to + 1, Align::Stretch);
            true
        }
        Some(_) => {
            act.view_unchanged();
            true
        }
        None => {
            act.view_unchanged();
            false
        }
    }
}

//! A table of many rows, drawn the way History's grid is: a sticky head over a list that builds
//! only the rows in sight, with the keys that move the choice. The rows' data stays where the
//! pane keeps it; a frame builds the few rows it shows.

use std::rc::Rc;

use weft::{Act, Align, Cursor, Cx, El, KeyEvent, Role, ScrollState, Strings, col, list};

use crate::App;
use ui::{self, grid};

/// The cells of the row at a place: one per column of the model.
pub(super) type Cells = Rc<dyn Fn(&App, &Cx, &grid::Ink, usize) -> Vec<Option<El<App>>>>;

pub(super) struct VGrid {
    /// The list's key; the head is `<key>:head`.
    pub key: &'static str,
    /// What a row's key starts with; its place follows.
    pub row_key: &'static str,
    pub label: String,
    /// The columns, their heads in the window's words.
    pub cols: fn(&Strings) -> Vec<grid::Col<'_>>,
    /// The width the columns are fitted to.
    pub width: f32,
    pub count: usize,
    pub chosen: Option<usize>,
    pub cells: Cells,
    /// What choosing the row at a place does.
    pub choose: fn(&mut App, usize),
    /// What the table lies on when a title strip sits directly above it: the head then takes
    /// the colour of the rows, so two grey bars are never stacked.
    pub under_strip: Option<ui::Surface>,
    /// The last column ends on the inset the first starts at.
    pub inset_end: bool,
}

pub(super) fn vgrid(cx: &Cx, g: VGrid) -> El<App> {
    grid_view(cx, g, true)
}

/// [`vgrid`] without its head row: the part's strip (see [`grid::Table::strip`]) is the head.
pub(super) fn vgrid_rows(cx: &Cx, g: VGrid) -> El<App> {
    grid_view(cx, g, false)
}

fn grid_view(cx: &Cx, g: VGrid, head: bool) -> El<App> {
    let t = cx.theme();
    let ink = grid::Ink::of(t);
    let row_h = ink.row_h;
    let VGrid {
        key,
        row_key,
        label,
        cols,
        width,
        count,
        chosen,
        cells,
        choose,
        under_strip,
        inset_end,
    } = g;
    let scroll_key = key.to_string();
    let columns = cols(cx.strings()).len();
    // Rows start after the head row when there is one.
    let top = usize::from(head);
    let mut view = list(
        key,
        count + top,
        move |i| match i.checked_sub(top) {
            Some(r) => format!("{row_key}{r}"),
            None => format!("{key}:head"),
        },
        move |s: &App, cx: &Cx, i| {
            let ink = match under_strip {
                Some(on) => grid::Ink::under_strip(cx.theme(), on),
                None => grid::Ink::of(cx.theme()),
            };
            let cols = cols(cx.strings());
            let table = grid::Table::new(&ink, &cols).fit(width);
            let table = if inset_end { table.inset_end() } else { table };
            match i.checked_sub(top) {
                Some(r) => table
                    .row(chosen == Some(r), cells(s, cx, &ink, r))
                    .key(format!("{row_key}{r}"))
                    .cursor(Cursor::Pointer)
                    .on_press(move |s: &mut App| choose(s, r)),
                None => table.head(),
            }
        },
    )
    .role(Role::Grid)
    .label(label)
    .a11y_grid(count + top, columns)
    .estimate(move |_| row_h)
    .w_full()
    .h_full()
    .scroll()
    .hide_bar_x()
    .hide_bar_y()
    .focusable()
    .focus_ring(t.colors.focus_ring)
    .on_key_with(move |s: &mut App, a: &mut Act, ev: &KeyEvent| {
        if count == 0 || ev.mods.alt || ev.mods.shift {
            a.view_unchanged();
            return false;
        }
        let page = grid::page_rows(key, row_h, row_h);
        let Some(to) = grid::nav_target(ev, chosen, count, page) else {
            a.view_unchanged();
            return false;
        };
        if chosen == Some(to) {
            a.view_unchanged();
            return true;
        }
        choose(s, to);
        a.scroll_to_row(key, to + top, Align::Stretch);
        true
    })
    .on_scroll_with(move |_: &mut App, a: &mut Act, st: ScrollState| {
        if !ui::track(&scroll_key, &st) {
            a.view_unchanged();
        }
    });
    if head {
        view = view.sticky_header_rows(1, |_| 0);
    }
    if let Some(at) = chosen {
        view = view.active_descendant(format!("{row_key}{at}"));
    }
    col()
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(view)
        .children(ui::fades_over(cx, key, ui::Surface::Island, row_h))
}

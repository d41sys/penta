//! A small data table on the grid's pieces ([`ui::grid`]) for the assessment tools (Scans,
//! Authorization, Collaborator): a head row, rows with the one selection style, columns that
//! are fixed or share what is left.

use weft::{Align, Color, Cx, El, Family, TextAlign, col, row};

use crate::App;
use crate::ui::{self, grid, space};

/// A column's width: fixed, or a share of what the fixed ones leave.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum W {
    Px(f32),
    Grow(f32),
}

/// A column: its head, its width, and whether it holds figures (right-aligned).
pub type Col<'a> = (&'a str, W, bool);

/// The width of a column whose widest words are `widest`.
pub fn fit(ink: &grid::Ink, widest: &str) -> W {
    W::Px((ui::data_w(ink.size, widest) + ink.inset + ink.pad + space::XS).ceil())
}

fn sized(el: El<App>, w: W) -> El<App> {
    match w {
        W::Px(px) => el.w(px).shrink(0.0),
        W::Grow(share) => el.w(0.0).grow(share).min_w(0.0),
    }
}

fn px(w: W) -> f32 {
    match w {
        W::Px(px) => px,
        W::Grow(_) => 0.0,
    }
}

/// The head row and the hairline under it.
pub fn head(cx: &Cx, ink: &grid::Ink, key: &str, cols: &[Col]) -> El<App> {
    col()
        .key(key)
        .w_full()
        .shrink(0.0)
        .child(row().w_full().h(ink.row_h).align(Align::Center).children(
            cols.iter().enumerate().map(|(i, (label, w, numeric))| {
                sized(grid::header_cell(ink, i, px(*w), label, *numeric), *w)
            }),
        ))
        .child(ui::divider(cx.theme()))
}

/// A row keyed `key` of `cells`, one per column of `cols`.
pub fn row_of(
    ink: &grid::Ink,
    key: impl Into<String>,
    selected: bool,
    cols: &[Col],
    cells: Vec<El<App>>,
) -> El<App> {
    let cells = cells
        .into_iter()
        .zip(cols)
        .enumerate()
        .map(|(i, (inner, (_, w, _)))| sized(grid::cell(ink, i, px(*w), Some(inner)), *w));
    grid::row_of(ink, selected, None, 0.0, cells).key(key.into())
}

/// Words in a cell: sans, one line, cut with "…" under a tooltip.
pub fn words(ink: &grid::Ink, s: impl Into<String>, color: Color) -> El<App> {
    let s = s.into();
    grid::data(ink, s.clone(), color)
        .family(Family::Text)
        .tooltip(s)
}

/// Data in a cell: mono, one line, cut with "…" under a tooltip.
pub fn data(ink: &grid::Ink, s: impl Into<String>, color: Color) -> El<App> {
    let s = s.into();
    grid::data(ink, s.clone(), color).tooltip(s)
}

/// A figure in a cell: mono, right-aligned.
pub fn figure(ink: &grid::Ink, s: impl Into<String>) -> El<App> {
    grid::data(ink, s, ink.body).text_align(TextAlign::End)
}

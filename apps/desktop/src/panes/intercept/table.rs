//! The plain tables the Proxy tools draw (Intercept's queue and rules, Match and replace's
//! rules, the WebSocket lists): fixed or shared column widths on [`grid`]'s metrics, a head
//! with the hairline under it, rows with the one selection style.

use weft::{Cx, El, Family, Role, TextAlign, Theme, row};

use crate::App;
use ui::{self, Tokens, grid, space, text as role, text_w};

/// A column's width: fixed, or a share of what the fixed ones leave.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum W {
    Px(f32),
    Share(f32),
}

/// The width of a column whose widest words are `widest`, on `ink`'s metrics.
pub fn fit(ink: &grid::Ink, column: usize, widest: &str) -> W {
    let before = if column == 0 { ink.inset } else { ink.pad };
    W::Px(ui::data_w(ink.size, widest) + before + ink.pad + space::XS)
}

fn sized(el: El<App>, w: W) -> El<App> {
    match w {
        W::Px(px) => el.w(px).shrink(0.0),
        W::Share(share) => el.w(0.0).grow(share).min_w(0.0),
    }
}

fn px(w: W) -> f32 {
    match w {
        W::Px(px) => px,
        W::Share(_) => 0.0,
    }
}

/// The column titles whose figures compare row to row: their heads and cells ([`num`]) align
/// at the end.
const NUMERIC: [&str; 5] = ["#", "Length", "Sent", "Received", "Version"];

/// A table's head: label cells on the grid's metrics, the hairline under it; a [`NUMERIC`]
/// title aligns with its figures.
pub fn head(key: &str, ink: &grid::Ink, cols: &[(&str, W)]) -> El<App> {
    grid::head_row(ink, 0.0, head_cells(ink, cols)).key(key.to_string())
}

/// A table's column names as a part's strip (see [`grid::strip_row`]): the part has no title.
pub fn strip(t: &Theme, key: &str, ink: &grid::Ink, cols: &[(&str, W)]) -> El<App> {
    grid::strip_row(t, key, 0.0, head_cells(ink, cols))
}

fn head_cells(ink: &grid::Ink, cols: &[(&str, W)]) -> Vec<El<App>> {
    cols.iter()
        .enumerate()
        .map(|(i, (label, w))| {
            let numeric = NUMERIC.contains(label);
            sized(grid::header_cell(ink, i, px(*w), label, numeric), *w)
        })
        .collect()
}

/// A body cell holding `inner`.
pub fn cell(ink: &grid::Ink, column: usize, w: W, inner: El<App>) -> El<App> {
    sized(grid::cell(ink, column, px(w), Some(inner)), w)
}

/// A table row with the one selection style and the hairline under it.
pub fn row_of(
    key: impl Into<String>,
    ink: &grid::Ink,
    selected: bool,
    cells: impl IntoIterator<Item = El<App>>,
) -> El<App> {
    grid::row_of(ink, selected, None, 0.0, cells).key(key.into())
}

/// Words in a cell: sans, one line, cut with "…" under a tooltip.
pub fn words(ink: &grid::Ink, s: impl Into<String>, color: weft::Color) -> El<App> {
    let s = s.into();
    grid::data(ink, s.clone(), color)
        .family(Family::Text)
        .tooltip(s)
}

/// Data in a cell: mono, one line, cut with "…" under a tooltip.
pub fn data(ink: &grid::Ink, s: impl Into<String>, color: weft::Color) -> El<App> {
    let s = s.into();
    grid::data(ink, s.clone(), color).tooltip(s)
}

/// A figure in a [`NUMERIC`] column: mono, aligned at the end.
pub fn num(ink: &grid::Ink, s: impl Into<String>, color: weft::Color) -> El<App> {
    data(ink, s, color).text_align(TextAlign::End)
}

/// An empty region: what belongs here and the one action that fills it.
pub fn empty(key: &str, title: &str, words: &str, cx: &Cx, action: Option<El<App>>) -> El<App> {
    ui::empty_state(cx, key, title, Some(words), action)
        .role(Role::Status)
        .label(title.to_string())
}

/// A muted line on the inset (a note under an editor, an error under a form), its words in a
/// tooltip when cut.
pub fn note(cx: &Cx, key: &str, words: impl Into<String>, color: weft::Color) -> El<App> {
    let words = words.into();
    let tk = Tokens::of(cx.theme());
    row()
        .w_full()
        .shrink(0.0)
        .pad_xy(tk.inset, space::SM)
        .child(
            role::label(cx.theme(), words.clone())
                .key(key.to_string())
                .color(color)
                .tooltip(words)
                .w(0.0)
                .grow(1.0),
        )
}

/// How wide a button of `label` is drawn (`icon`: with a glyph before it), on the side of too
/// wide, for a toolbar's fold.
pub fn control_w(t: &Theme, label: &str, icon: bool) -> f32 {
    let tk = Tokens::of(t);
    let glyph = if icon { tk.icon + space::SM } else { 0.0 };
    text_w(tk.text.body.size, label) + 2.0 * space::MD + glyph
}

/// How wide a two- to four-way `segmented` of `labels` is drawn, for a toolbar's fold.
pub fn segmented_w(t: &Theme, labels: &[&str]) -> f32 {
    let size = Tokens::of(t).text.label.size;
    labels
        .iter()
        .map(|l| text_w(size, l) + 2.0 * space::MD + space::XXS)
        .sum::<f32>()
        + 2.0 * space::XXS
}

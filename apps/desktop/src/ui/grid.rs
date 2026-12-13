//! The pieces of a data grid: head cells, body cells, numeric cells and a row with the one
//! selection style. A grid has no outer border: its head sits on the region's hairline, its
//! first column's words on the pane inset, numbers right-aligned in mono.
//!
//! [`Ink`] is copied out of the theme once per frame, so a cached row (History builds its rows
//! once per change and keeps them) owns what it needs and costs nothing to rebuild.

use weft::{Align, Color, El, Family, Role, TextAlign, Theme, el, row, text};

use super::tokens::{REGULAR, SEMIBOLD, Tokens, color};

/// What a grid's cells and rows draw with.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Ink {
    pub size: f32,
    pub line_h: f32,
    pub body: Color,
    pub muted: Color,
    pub strong: Color,
    pub semibold: u16,
    /// Room each side of a cell's words.
    pub pad: f32,
    /// Room before the first column's words: they sit on the pane inset.
    pub inset: f32,
    pub row_h: f32,
    pub selection: Color,
    pub hover: Color,
    pub line: Color,
}

impl Ink {
    pub fn of(t: &Theme) -> Ink {
        let tk = Tokens::of(t);
        Ink {
            size: tk.text.label.size,
            line_h: tk.text.label.line,
            body: t.colors.text_body,
            muted: t.colors.text_muted,
            strong: t.colors.text_strong,
            semibold: SEMIBOLD,
            pad: tk.gap,
            inset: tk.inset,
            row_h: tk.row_h,
            selection: color::selection(t),
            hover: color::hover(t),
            line: color::hairline(t),
        }
    }
}

fn frame<S>(ink: &Ink, column: usize, width: f32) -> El<S> {
    let start = if column == 0 { ink.inset } else { ink.pad };
    row()
        .w(width)
        .shrink(0.0)
        .h_full()
        .pad_start(start)
        .pad_end(ink.pad)
        .align(Align::Center)
        .clip()
}

/// A head cell: sans label, sentence case, muted; `numeric` heads align with their figures.
pub fn header_cell<S>(ink: &Ink, column: usize, width: f32, label: &str, numeric: bool) -> El<S> {
    frame(ink, column, width)
        .role(Role::ColumnHeader)
        .a11y_column_index(column)
        .child(
            text(label)
                .font_size(ink.size)
                .line_height(ink.line_h)
                .weight(REGULAR)
                .color(ink.muted)
                .max_lines(1)
                .w(0.0)
                .grow(1.0)
                .text_align(if numeric {
                    TextAlign::End
                } else {
                    TextAlign::Start
                }),
        )
}

/// A body cell holding `inner` (a text takes the cell's width and ends in "…").
pub fn cell<S>(ink: &Ink, column: usize, width: f32, inner: Option<El<S>>) -> El<S> {
    frame(ink, column, width)
        .role(Role::Cell)
        .a11y_column_index(column)
        .children(inner)
}

/// Mono words of a cell in `ink`'s data size. A figure that compares with the ones above and
/// below it is right-aligned: `.text_align(TextAlign::End)`, its head `numeric`.
pub fn data<S>(ink: &Ink, s: impl Into<String>, color: Color) -> El<S> {
    text(super::text::sanitize_display(s))
        .family(Family::Mono)
        .tabular_nums()
        .font_size(ink.size)
        .line_height(ink.line_h)
        .color(color)
        .max_lines(1)
        .w(0.0)
        .grow(1.0)
}

/// A row of `cells`: the selection tint when `selected`, a `tint` of its own (a highlight)
/// under it, the hover wash, and the hairline under it.
pub fn row_of<S: 'static>(
    ink: &Ink,
    selected: bool,
    tint: Option<Color>,
    min_w: f32,
    cells: impl IntoIterator<Item = El<S>>,
) -> El<S> {
    let mut line = row()
        .role(Role::Row)
        .w_full()
        .min_w(min_w)
        .h(ink.row_h)
        .align(Align::Center)
        .selected(selected)
        .hover_fill(if selected { ink.selection } else { ink.hover });
    if selected {
        line = line.fill(ink.selection);
    }
    if let Some(tint) = tint {
        line = line.child(
            el().absolute()
                .left(0.0)
                .right(0.0)
                .top(0.0)
                .bottom(0.0)
                .fill(tint),
        );
    }
    line.children(cells).child(
        el().absolute()
            .left(0.0)
            .right(0.0)
            .bottom(0.0)
            .h(1.0)
            .fill(ink.line),
    )
}

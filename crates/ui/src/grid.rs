//! The pieces of a data grid: head cells, body cells, numeric cells and a row with the one
//! selection style. A grid has no outer border: its head sits on the region's hairline, its
//! first column's words on the pane inset, numbers right-aligned in mono.
//!
//! [`Ink`] is copied out of the theme once per frame, so a cached row (History builds its rows
//! once per change and keeps them) owns what it needs and costs nothing to rebuild.
//!
//! A plain table is a [`Table`]: one column model ([`Col`]: words, a figure, or a column that
//! fills), its head, and its rows; the columns that do not fit leave by their drop priority.

use std::rc::Rc;

use weft::{
    Align, Color, Cursor, Cx, El, Family, KeyEvent, Role, TextAlign, Theme, col, el, row, text,
};

use super::scroll::{FadeScroll, Surface};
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
    /// The fill of a header row.
    pub head: Color,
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
            head: color::head_solid(t),
        }
    }

    /// The ink of a table that stands directly under a title strip: the strip is the part's
    /// one grey bar, so the header row is the colour of the rows (`on`, what the table lies
    /// on: the island, or the well of a part that has one) and only its hairline sets it off.
    /// Two grey bars are never one on the other.
    pub fn under_strip(t: &Theme, on: Surface) -> Ink {
        Ink {
            head: on.color(t),
            ..Ink::of(t)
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

/// Whether a head `label` is cut with "…" in a `column` of `width`: wider than the room the
/// cell leaves it.
fn label_is_cut(ink: &Ink, column: usize, width: f32, label: &str) -> bool {
    let start = if column == 0 { ink.inset } else { ink.pad };
    super::text_w(ink.size, label) > width - start - ink.pad
}

/// A head cell: sans label, sentence case, muted; `numeric` heads align with their figures. A
/// label the column cuts has its full words as a tooltip; one that fits has none.
pub fn header_cell<S>(ink: &Ink, column: usize, width: f32, label: &str, numeric: bool) -> El<S> {
    // A head may be a column of the person's own, whose title came with the workspace.
    let label = super::text::sanitize_display(label);
    let label = label.as_str();
    let head = text(label)
        .font_size(ink.size)
        .line_height(ink.line_h)
        .weight(REGULAR)
        .color(ink.muted)
        .max_lines(1);
    let head = if label_is_cut(ink, column, width, label) {
        head.tooltip(label)
    } else {
        head
    };
    frame(ink, column, width)
        .role(Role::ColumnHeader)
        .a11y_column_index(column)
        .child(head.w(0.0).grow(1.0).text_align(if numeric {
            TextAlign::End
        } else {
            TextAlign::Start
        }))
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

/// Sans words of a cell, one line, cut with "…" under their tooltip.
pub fn words<S>(ink: &Ink, s: impl Into<String>, color: Color) -> El<S> {
    let s = super::text::sanitize_display(s);
    data(ink, s.clone(), color).family(Family::Text).tooltip(s)
}

/// Mono words of a cell (a path, an id), one line, cut with "…" under their tooltip.
pub fn mono<S>(ink: &Ink, s: impl Into<String>, color: Color) -> El<S> {
    let s = super::text::sanitize_display(s);
    data(ink, s.clone(), color).tooltip(s)
}

/// A figure of a numeric column: mono, tabular, right-aligned.
pub fn figure<S>(ink: &Ink, s: impl Into<String>) -> El<S> {
    data(ink, s, ink.body).text_align(TextAlign::End)
}

/// The rows a Page key moves in the table whose scroll view is `scroll_key`: the rows its view
/// shows less `head` px of sticky header, one row less so the one at the edge stays in sight.
/// A table that has not been laid out yet moves by one.
pub fn page_rows(scroll_key: &str, row_h: f32, head: f32) -> usize {
    let shown = super::scroll::viewport(scroll_key).map_or(0.0, |(_, h)| (h - head) / row_h);
    (shown as usize).saturating_sub(1).max(1)
}

/// Where the keys of a table of `count` rows move its choice from row `at` (none yet): an
/// arrow one row, with the shortcut key to the first or last, Page Up and Down by `page` rows
/// (see [`page_rows`]), Home and End to the ends. `None` for any other key, or an empty table.
pub fn nav_target(ev: &KeyEvent, at: Option<usize>, count: usize, page: usize) -> Option<usize> {
    let last = count.checked_sub(1)?;
    match ev.key.as_str() {
        "ArrowDown" if ev.mods.cmd => Some(last),
        "ArrowUp" if ev.mods.cmd => Some(0),
        "ArrowDown" => Some(at.map_or(0, |p| (p + 1).min(last))),
        "ArrowUp" => Some(at.map_or(0, |p| p.saturating_sub(1))),
        "PageDown" => Some(at.map_or(0, |p| (p + page).min(last))),
        "PageUp" => Some(at.map_or(0, |p| p.saturating_sub(page))),
        "Home" => Some(0),
        "End" => Some(last),
        _ => None,
    }
}

/// A table column: its head, its width (the least width when it fills), whether it holds
/// figures (head and cells right-aligned in mono), whether it takes the room the others
/// leave, and when it leaves a narrow table (0 never; the highest leaves first).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Col<'a> {
    pub title: &'a str,
    pub w: f32,
    pub numeric: bool,
    pub fill: bool,
    pub drop: u8,
}

impl<'a> Col<'a> {
    /// Words, `w` wide.
    pub const fn text(title: &'a str, w: f32) -> Col<'a> {
        Col {
            title,
            w,
            numeric: false,
            fill: false,
            drop: 0,
        }
    }

    /// Figures, `w` wide.
    pub const fn num(title: &'a str, w: f32) -> Col<'a> {
        Col {
            numeric: true,
            ..Col::text(title, w)
        }
    }

    /// Words taking the room the other columns leave, `min_w` at least.
    pub const fn fill(title: &'a str, min_w: f32) -> Col<'a> {
        Col {
            fill: true,
            ..Col::text(title, min_w)
        }
    }

    /// Leaves a table too narrow for every column, the highest `at` first.
    pub const fn drops(self, at: u8) -> Col<'a> {
        Col { drop: at, ..self }
    }
}

/// The least width a table of `cols` keeps.
pub fn cols_w(cols: &[Col]) -> f32 {
    cols.iter().map(|c| c.w).sum()
}

/// A plain table: its columns fitted to a width, its head and its rows on one [`Ink`].
pub struct Table<'a> {
    ink: Ink,
    cols: &'a [Col<'a>],
    keep: Vec<usize>,
    end_inset: bool,
}

impl<'a> Table<'a> {
    /// A table of every column in `cols`.
    pub fn new(ink: &Ink, cols: &'a [Col<'a>]) -> Table<'a> {
        Table {
            ink: *ink,
            cols,
            keep: (0..cols.len()).collect(),
            end_inset: false,
        }
    }

    /// The last column ends as far from the edge as the first starts.
    pub fn inset_end(mut self) -> Table<'a> {
        self.end_inset = true;
        self
    }

    /// `cell`, the `d`th of those shown, with the closing inset when it is the last.
    fn closed<S>(&self, d: usize, cell: El<S>) -> El<S> {
        if self.end_inset && d + 1 == self.keep.len() {
            cell.pad_end(self.ink.inset)
        } else {
            cell
        }
    }

    /// The columns that fit in `width` stay; the others leave by their drop priority.
    pub fn fit(mut self, width: f32) -> Table<'a> {
        let cols = self.cols;
        let w = |keep: &[usize]| keep.iter().map(|&i| cols[i].w).sum::<f32>();
        while w(&self.keep) > width {
            let Some(at) = self
                .keep
                .iter()
                .enumerate()
                .filter(|(_, i)| cols[**i].drop > 0)
                .max_by_key(|(_, i)| (cols[**i].drop, **i))
                .map(|(at, _)| at)
            else {
                break;
            };
            self.keep.remove(at);
        }
        self
    }

    /// The least width the shown columns keep.
    pub fn min_w(&self) -> f32 {
        self.keep.iter().map(|&i| self.cols[i].w).sum()
    }

    fn sized<S>(c: &Col, cell: El<S>) -> El<S> {
        if c.fill {
            cell.w(0.0).grow(1.0).min_w(c.w)
        } else {
            cell
        }
    }

    /// The head: a muted label per shown column, the hairline under it.
    pub fn head<S>(&self) -> El<S> {
        let ink = &self.ink;
        let cells = self.keep.iter().enumerate().map(|(d, &i)| {
            let c = &self.cols[i];
            self.closed(
                d,
                Self::sized(c, header_cell(ink, d, c.w, c.title, c.numeric)),
            )
        });
        head_row(ink, self.min_w(), cells)
    }

    /// A row of `cells`, one per column of the model (the cells of columns that left are
    /// dropped), with the one selection style.
    pub fn row<S: 'static>(
        &self,
        selected: bool,
        cells: impl IntoIterator<Item = Option<El<S>>>,
    ) -> El<S> {
        let mut cells: Vec<Option<El<S>>> = cells.into_iter().collect();
        let ink = &self.ink;
        let shown = self.keep.iter().enumerate().map(|(d, &i)| {
            let c = &self.cols[i];
            let inner = cells.get_mut(i).and_then(Option::take);
            self.closed(d, Self::sized(c, cell(ink, d, c.w, inner)))
        });
        row_of(ink, selected, None, self.min_w(), shown.collect::<Vec<_>>())
    }

    /// The head over a row per line, as tall as its rows (inside a scroll of its own).
    pub fn block<S: 'static>(&self, key: &str, lines: Vec<Line<S>>) -> El<S> {
        col()
            .key(key)
            .w_full()
            .shrink(0.0)
            .child(self.head())
            .children(lines.into_iter().map(|line| {
                let r = self
                    .row(line.selected, line.cells.into_iter().map(Some))
                    .key(line.key);
                match line.press {
                    Some(press) => r
                        .cursor(Cursor::Pointer)
                        .on_press(move |s: &mut S| press(s)),
                    None => r,
                }
            }))
    }

    /// The head over `rows` scrolling under it in `scroll_key`, filling its region; `note`
    /// (how many rows it draws of how many) closes the list.
    pub fn list<S: 'static>(
        &self,
        cx: &Cx,
        key: &str,
        scroll_key: &str,
        rows: Vec<El<S>>,
        note: Option<String>,
    ) -> El<S> {
        col()
            .key(key)
            .w_full()
            .grow(1.0)
            .h(0.0)
            .min_h(0.0)
            .child(self.head())
            .child(Self::scroll(cx, scroll_key, rows, note))
    }

    /// The columns' names as a part's strip keyed `key` (goes in [`super::Part::bar`]): a list
    /// that is a whole part has one header, never a title strip over a header row. What a title
    /// would count goes in the list's note, under the rows.
    pub fn strip<S>(&self, t: &Theme, key: &str) -> El<S> {
        let ink = &self.ink;
        let cells = self.keep.iter().enumerate().map(|(d, &i)| {
            let c = &self.cols[i];
            Self::sized(c, header_cell(ink, d, c.w, c.title, c.numeric))
        });
        strip_row(t, key, self.min_w(), cells)
    }

    /// [`Table::list`] under [`Table::strip`]: the rows and the note, no header row of its own.
    pub fn body<S: 'static>(
        &self,
        cx: &Cx,
        key: &str,
        scroll_key: &str,
        rows: Vec<El<S>>,
        note: Option<String>,
    ) -> El<S> {
        col()
            .key(key)
            .w_full()
            .grow(1.0)
            .h(0.0)
            .min_h(0.0)
            .child(Self::scroll(cx, scroll_key, rows, note))
    }

    /// The rows of a list, scrolling in `scroll_key`, `note` closing them.
    fn scroll<S: 'static>(
        cx: &Cx,
        scroll_key: &str,
        rows: Vec<El<S>>,
        note: Option<String>,
    ) -> El<S> {
        let note = note.filter(|n| !n.is_empty()).map(|n| self::note(cx, n));
        col()
            .w_full()
            .grow(1.0)
            .h(0.0)
            .fade_scroll_y(cx, scroll_key, Surface::Island)
            .children(rows)
            .children(note)
    }
}

/// What closes a list under its rows: how many it draws of how many, in a caption on the pane
/// inset. A list whose head is the part's strip says its count here.
pub fn note<S>(cx: &Cx, words: impl Into<String>) -> El<S> {
    col()
        .w_full()
        .shrink(0.0)
        .pad_xy(Tokens::of(cx.theme()).inset, super::space::SM)
        .child(
            super::text::caption(cx.theme(), words)
                .w_full()
                .max_lines(4),
        )
}

/// What a press on a [`Line`] does.
type Press<S> = Rc<dyn Fn(&mut S)>;

/// A row of a [`Table::block`]: its key, whether it is the chosen one, a cell per column, and
/// what a press on it does.
pub struct Line<S> {
    key: String,
    selected: bool,
    cells: Vec<El<S>>,
    press: Option<Press<S>>,
}

impl<S> Line<S> {
    pub fn new(key: impl Into<String>, cells: Vec<El<S>>) -> Line<S> {
        Line {
            key: key.into(),
            selected: false,
            cells,
            press: None,
        }
    }

    /// Whether the line is the chosen one, and what a press on it does.
    pub fn chosen(mut self, selected: bool, press: impl Fn(&mut S) + 'static) -> Line<S> {
        self.selected = selected;
        self.press = Some(Rc::new(press));
        self
    }
}

/// A table's header row: `cells` (see [`header_cell`]) on the one header fill, a row high, with
/// the hairline under it. Every header the kit or a pane draws is this row.
pub fn head_row<S>(ink: &Ink, min_w: f32, cells: impl IntoIterator<Item = El<S>>) -> El<S> {
    row()
        .role(Role::Row)
        .w_full()
        .min_w(min_w)
        .h(ink.row_h)
        .shrink(0.0)
        .fill(ink.head)
        .align(Align::Center)
        .children(cells)
        .child(
            el().absolute()
                .left(0.0)
                .right(0.0)
                .bottom(0.0)
                .h(1.0)
                .fill(ink.line),
        )
}

/// A header's `cells` (see [`header_cell`]) as a part's strip keyed `key`: the strip's tint and
/// height, no hairline. Goes in [`super::Part::bar`] in place of a title, so a part that is a
/// table has one header. [`Table::strip`] is this for a [`Table`].
pub fn strip_row<S>(
    t: &Theme,
    key: &str,
    min_w: f32,
    cells: impl IntoIterator<Item = El<S>>,
) -> El<S> {
    let tk = Tokens::of(t);
    row()
        .key(key)
        .role(Role::Row)
        .w_full()
        .min_w(min_w)
        .h(tk.control_h + 2.0 * super::space::XS)
        .shrink(0.0)
        .fill(color::strip(t))
        .align(Align::Center)
        .children(cells)
}

/// A row of `cells`: the selection tint when `selected`, a `tint` of its own (a highlight)
/// under it and the hover wash. No rule: the fills carry the rows.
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
    line.children(cells)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ink() -> Ink {
        Ink::of(&crate::theme::penta_pair(crate::theme::Look::default()).1)
    }

    #[test]
    fn a_head_has_a_tooltip_only_when_its_column_cuts_it() {
        let ink = ink();
        let label = "Authorization";
        let full = super::super::text_w(ink.size, label);
        let wide = full + ink.inset + ink.pad + 8.0;
        assert!(
            !label_is_cut(&ink, 0, wide, label),
            "a wide column shows it whole"
        );
        assert!(
            !label_is_cut(&ink, 1, full + 2.0 * ink.pad, label),
            "an exact fit is not cut"
        );
        assert!(
            label_is_cut(&ink, 1, full, label),
            "a narrowed column cuts it"
        );
        assert!(label_is_cut(&ink, 0, 40.0, label));
    }

    #[test]
    fn a_table_row_is_32_px() {
        assert_eq!(ink().row_h, 32.0);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod head_tests {
    use weft::{Cx, El, col};

    use super::*;
    use crate::Parts;
    use crate::testing::{Demo, fills, window};

    const COLS: [Col; 3] = [
        Col::fill("Name", 120.0),
        Col::text("Method", 80.0),
        Col::num("Size", 60.0),
    ];

    fn view(_: &Demo, cx: &Cx) -> El<Demo> {
        let ink = Ink::of(cx.theme());
        let table = Table::new(&ink, &COLS);
        col().child(table.head().key("head"))
    }

    fn hostile(_: &Demo, cx: &Cx) -> El<Demo> {
        let ink = Ink::of(cx.theme());
        col().child(header_cell(&ink, 0, 40.0, "User\u{202e}gnp.exe\u{7}", false).key("cell"))
    }

    #[test]
    fn a_head_title_is_cleaned_like_other_untrusted_text() {
        let mut rt = window(hostile, (400.0, 200.0), true, Parts::Lines);
        let tree = rt.tree().to_string();
        assert!(tree.contains("User"), "{tree}");
        assert!(
            !tree.contains('\u{202e}') && !tree.contains("\\u0007"),
            "{tree}"
        );
    }

    #[test]
    fn a_table_head_is_the_grey_head_token_in_every_theme_and_look() {
        for parts in Parts::ALL {
            for dark in [true, false] {
                let mut rt = window(view, (400.0, 200.0), dark, parts);
                let head = rt.rect_of("head").expect("the head");
                let (light, darker) = crate::theme::penta_pair(crate::theme::Look::default());
                let t = if dark { darker } else { light };
                let c = color::head_solid(&t);
                assert!(
                    fills(&mut rt, head, c),
                    "{parts:?} dark {dark}: the head row has the head fill"
                );
                // Opaque, so the rows that scroll under a pinned head do not show through it,
                // and still a step from the island, not a block.
                assert_eq!(c.a, 1.0, "the head covers what is under it");
                let island = color::island(&t);
                let step = (c.r - island.r).abs() + (c.g - island.g).abs() + (c.b - island.b).abs();
                assert!(step > 0.0 && step < 0.36, "a step, not a block: {step}");
                // A tint of the page's own ink, never the accent.
                let accent = t.colors.accent;
                assert!(
                    (c.r - accent.r).abs() + (c.g - accent.g).abs() + (c.b - accent.b).abs() > 0.3,
                    "the head is not accent-tinted"
                );
            }
        }
    }
}

//! Forms: a [`group`] is a filled, rounded box with its title inside; a [`grid`] gives its fields
//! equal columns by their [`Width`] class. A [`section`] is a group of rows, a [`row`] for a single-line
//! control (its label and help on the left, the control at the end) and a [`stacked`] row for a
//! multi-line one (label, help, then the well across the row). Settings is the reference.
//!
//! Type is fixed here: a row's label is `body_strong` (13/600), its help `label` (12, muted,
//! up to four lines), a group's title `title` (15/600) and its description `body`, muted.
//! A switch or a select stays on its label's line ([`inline`]), never alone under it. The
//! actions that end a form go in [`super::action_bar`]. A form is at most [`COLUMN_W`] wide.

use weft::{Align, Cx, El, Theme, col, el};

use super::Size;
use super::text;
use super::tokens::{Tokens, color, space};

/// The least width a row keeps for its words beside its control.
pub const LABEL_MIN_W: f32 = 200.0;

/// The widest a form's content column grows.
pub const COLUMN_W: f32 = 880.0;

/// A labelled value of a detail: the label, then the value in mono (cut under a tooltip).
pub fn fact<S: 'static>(t: &Theme, label: &str, value: String) -> El<S> {
    weft::row()
        .w_full()
        .gap(space::SM)
        .align(Align::Center)
        .child(text::label(t, label).w(112.0).shrink(0.0))
        .child(text::data(t, value.clone()).tooltip(value).min_w(0.0))
}

/// A read-only value at the end of a form row: up to three lines.
pub fn value<S: 'static>(t: &Theme, s: impl Into<String>) -> El<S> {
    text::body(t, s).max_lines(3).min_w(0.0)
}

/// The content column of a form-like pane (Scope, Scan, PoC): `content` centred in the pane,
/// at most [`COLUMN_W`] wide, so a wide pane has the same room on both sides rather than dead
/// space on one. The pane's own scroll view gives the inset either side.
pub fn column<S: 'static>(key: &str, content: El<S>) -> El<S> {
    col()
        .key(key)
        .w_full()
        .align(Align::Center)
        .child(content.w_full().max_w(COLUMN_W))
}

/// The room inside a [`group`] of a [`column`], what a [`grid`] in it is told: `width` is the
/// pane's (or the part's), before the inset its view keeps on both sides.
pub fn group_w(t: &Theme, width: f32) -> f32 {
    let inset = Tokens::of(t).inset;
    ((width - 2.0 * inset).min(COLUMN_W) - 2.0 * inset).max(0.0)
}

/// A row's label over its help.
fn words<S: 'static>(cx: &Cx, label: &str, help: &str) -> El<S> {
    let t = cx.theme();
    let mut c = col()
        .gap(space::XXS)
        .grow(1.0)
        .min_w(0.0)
        .align(Align::Start)
        .child(text::body_strong(t, label));
    if !help.is_empty() {
        c = c.child(text::label(t, help).max_lines(4));
    }
    c
}

/// A single-line control's row: `label` and `help` (empty for none) on the left, `control` at
/// the end. In a [`Size::Compact`] region the control goes under the words; a short control
/// (a switch, a select) uses [`inline`] to stay beside them.
pub fn row<S: 'static>(
    cx: &Cx,
    key: &str,
    size: Size,
    label: &str,
    help: impl AsRef<str>,
    control: El<S>,
) -> El<S> {
    let help = help.as_ref();
    if size == Size::Compact {
        return stacked(cx, key, label, help, control);
    }
    inline(cx, key, label, help, control)
}

/// [`row`] at every width: the words on the left and `control` at the end, even in a compact
/// region. For a switch or a select, which never goes alone on a line under its label.
pub fn inline<S: 'static>(
    cx: &Cx,
    key: &str,
    label: &str,
    help: impl AsRef<str>,
    control: El<S>,
) -> El<S> {
    let help = help.as_ref();
    let tk = Tokens::of(cx.theme());
    weft::row()
        .key(key)
        .w_full()
        .pad_xy(0.0, tk.block)
        .gap(tk.inset)
        .align(Align::Center)
        .child(words(cx, label, help).min_w(LABEL_MIN_W))
        .child(el().shrink(0.0).child(control))
}

/// A multi-line control's row: `label`, `help`, then `control` (a [`super::text_area`], a
/// list) across the row.
pub fn stacked<S: 'static>(
    cx: &Cx,
    key: &str,
    label: &str,
    help: impl AsRef<str>,
    control: El<S>,
) -> El<S> {
    let tk = Tokens::of(cx.theme());
    col()
        .key(key)
        .w_full()
        .pad_xy(0.0, tk.block)
        .gap(tk.block)
        .child(words(cx, label, help.as_ref()))
        .child(weft::row().w_full().child(control))
}

/// A labelled control in an editor laid out by gaps, not hairlines: `label` (12, muted) over
/// `control`, on a line of its own: a control with a width keeps it, one that grows takes the
/// line. Keyed `key`.
pub fn field<S: 'static>(cx: &Cx, key: &str, label: &str, control: El<S>) -> El<S> {
    col()
        .key(key)
        .min_w(0.0)
        .gap(space::XS)
        .child(text::label(cx.theme(), label).max_lines(2))
        .child(weft::row().w_full().child(control))
}

/// [`field`] with its `help` behind an icon beside the label. Keyed `key`, the icon
/// `<key>-help`.
pub fn helped<S: 'static>(cx: &Cx, key: &str, label: &str, help: &str, control: El<S>) -> El<S> {
    col()
        .key(key)
        .min_w(0.0)
        .gap(space::XS)
        .child(
            weft::row()
                .gap(space::XS)
                .align(Align::Center)
                .child(text::label(cx.theme(), label))
                .child(crate::info(cx, &format!("{key}-help"), help)),
        )
        .child(weft::row().w_full().child(control))
}

/// The row of buttons that ends a form (Cancel, Save at its end, a side action at its start),
/// put under the form's rows rather than among them: parted from the last row by a gap, never
/// a hairline. Keyed `key`; `buttons` in a row (a grown spacer among them pushes the rest to the
/// end).
pub fn actions<S: 'static>(key: &str, buttons: impl IntoIterator<Item = El<S>>) -> El<S> {
    col()
        .w_full()
        .pad_edges(weft::Edges {
            top: space::LG,
            right: 0.0,
            bottom: 0.0,
            left: 0.0,
        })
        .child(
            weft::row()
                .key(key)
                .w_full()
                .max_w(COLUMN_W)
                .gap(space::SM)
                .align(Align::Center)
                .children(buttons),
        )
}

/// Rows of a group, told apart by their own room, not by lines.
pub fn rows<S: 'static>(_cx: &Cx, key: &str, rows: impl IntoIterator<Item = El<S>>) -> El<S> {
    col().key(key).w_full().max_w(COLUMN_W).children(rows)
}

/// A grouped form: a filled, rounded box with its title inside (`title`, and `help` behind an
/// icon beside it), then `body`, rows told apart by space. Keyed `<key>`.
pub fn group<S: 'static>(
    cx: &Cx,
    key: &str,
    title: &str,
    help: Option<El<S>>,
    body: impl IntoIterator<Item = El<S>>,
) -> El<S> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let head = (!title.is_empty()).then(|| {
        weft::row()
            .w_full()
            .gap(space::XS)
            .align(Align::Center)
            .child(text::title(t, title))
            .children(help)
    });
    col()
        .key(format!("{key}-group"))
        .w_full()
        .max_w(COLUMN_W)
        .shrink(0.0)
        .pad(tk.inset)
        .gap(tk.block)
        .radius(tk.radius.island)
        .fill(color::group(t))
        .children(head)
        .children(body)
}

/// What a control's width follows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Width {
    /// A number, a verb, a switch: a quarter of the form.
    Short,
    /// A name, a select of sentences: half of the form.
    Medium,
    /// A URL, a pattern: the whole line.
    Full,
}

impl Width {
    /// The least px a control of the class is drawn in.
    pub const fn min(self) -> f32 {
        match self {
            Width::Short => 96.0,
            Width::Medium => 200.0,
            Width::Full => 240.0,
        }
    }
}

/// The rows the cells of a `width` px [`grid`] land in, each cell's width: four equal columns
/// (two, then one, when a column would be narrower than a short control), a cell as many
/// columns as its class needs, and the last cell of a line up to the grid's right edge.
pub fn grid_rows(width: f32, gap: f32, cells: &[Width]) -> Vec<Vec<f32>> {
    let columns: usize = [4, 2]
        .into_iter()
        .find(|&n| unit(width, gap, n) >= Width::Short.min())
        .unwrap_or(1);
    let unit = unit(width, gap, columns);
    let span_w = |n: usize| unit * n as f32 + gap * (n - 1) as f32;
    let mut lines: Vec<Vec<f32>> = Vec::new();
    let mut used = columns;
    for class in cells {
        let mut span = match class {
            Width::Short => 1,
            Width::Medium => (columns / 2).max(1),
            Width::Full => columns,
        };
        while span < columns && span_w(span) < class.min() {
            span += 1;
        }
        if used + span > columns {
            lines.push(Vec::new());
            used = 0;
        }
        used += span;
        // A whole line takes the px the floored unit leaves; a shorter one leaves its room
        // empty, so the columns of one line stand under those of the next.
        if let Some(line) = lines.last_mut() {
            line.push(if span == columns { width } else { span_w(span) });
        }
    }
    lines
}

fn unit(width: f32, gap: f32, columns: usize) -> f32 {
    ((width - gap * (columns - 1) as f32) / columns as f32).floor()
}

/// Fields in equal columns, `width` px wide (the box they sit in): each cell is a labelled
/// control ([`field`]) with the class that says how wide it is.
pub fn grid<S: 'static>(cx: &Cx, width: f32, cells: Vec<(Width, El<S>)>) -> El<S> {
    let tk = Tokens::of(cx.theme());
    let classes: Vec<Width> = cells.iter().map(|c| c.0).collect();
    let mut cells = cells.into_iter();
    let mut out = col().w_full().gap(tk.block);
    for line in grid_rows(width, tk.gap, &classes) {
        let mut r = weft::row().w_full().gap(tk.gap).align(Align::Start);
        for w in line {
            if let Some((_, el)) = cells.next() {
                r = r.child(el.w(w).shrink(0.0));
            }
        }
        out = out.child(r);
    }
    out
}

/// What is wrong with a field, in red under it. Keyed `key`.
pub fn error<S: 'static>(t: &Theme, key: &str, words: &str) -> El<S> {
    text::label(t, words)
        .key(key)
        .color(t.colors.danger)
        .role(weft::Role::Alert)
        .max_lines(3)
}

/// What the person should weigh before going on (an unsigned plugin, a method that changes
/// data), in the warning colour at its place. Keyed `key`.
pub fn warning<S: 'static>(t: &Theme, key: &str, words: &str) -> El<S> {
    text::label(t, words)
        .key(key)
        .color(t.colors.warning)
        .max_lines(6)
}

/// A titled group of rows: `title`, a one-line `description` when there is one, then the rows in
/// a [`group`]. Its rows are keyed `<key>-rows`.
pub fn section<S: 'static>(
    cx: &Cx,
    key: &str,
    title: &str,
    description: Option<&str>,
    body: impl IntoIterator<Item = El<S>>,
) -> El<S> {
    section_notes(cx, key, title, description, body, [])
}

/// A [`section`] with `notes` under its group, one line each, muted, keyed `<key>-notes`.
pub fn section_notes<'a, S: 'static>(
    cx: &Cx,
    key: &str,
    title: &str,
    description: Option<&str>,
    body: impl IntoIterator<Item = El<S>>,
    notes: impl IntoIterator<Item = &'a str>,
) -> El<S> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let about = description.map(|d| text::body(t, d).color(t.colors.text_muted));
    let inside = about
        .into_iter()
        .chain([rows(cx, &format!("{key}-rows"), body)]);
    let group = group(cx, key, title, None, inside);
    let mut notes = notes.into_iter().peekable();
    let notes = notes.peek().is_some().then(|| {
        col()
            .key(format!("{key}-notes"))
            .w_full()
            .gap(space::XS)
            .pad_xy(tk.inset, 0.0)
            .children(notes.map(|n| text::label(t, n).color(t.colors.text_muted).max_lines(6)))
    });
    col()
        .key(key)
        .w_full()
        .max_w(COLUMN_W)
        .gap(tk.gap)
        .child(group)
        .children(notes)
}

/// Sections one under the other, a large gap between them.
pub fn sections<S: 'static>(key: &str, parts: impl IntoIterator<Item = El<S>>) -> El<S> {
    col().key(key).w_full().gap(space::XL).children(parts)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_field_of_a_grid_is_narrower_than_its_class_and_lines_share_their_columns() {
        use Width::{Full, Medium, Short};
        let cells = [Short, Short, Medium, Full, Medium, Short];
        let gap = 8.0;
        for width in (240..=900).step_by(4) {
            let width = width as f32;
            let lines = grid_rows(width, gap, &cells);
            let widths: Vec<f32> = lines.iter().flatten().copied().collect();
            assert_eq!(widths.len(), cells.len());
            for (w, class) in widths.iter().zip(cells) {
                assert!(*w >= class.min(), "{class:?} is {w} px in {width}");
            }
            for line in &lines {
                let end = line.iter().sum::<f32>() + gap * (line.len() - 1) as f32;
                assert!(end <= width + 0.5, "{line:?} ends at {end} of {width}");
            }
            // A short field is as wide on a full line as on a line it has to itself, and a
            // whole line reaches the edge.
            assert!((widths[0] - widths[cells.len() - 1]).abs() < 0.5);
            assert!((widths[3] - width).abs() < 0.5);
        }
    }
}

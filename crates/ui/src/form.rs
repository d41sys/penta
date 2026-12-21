//! Forms: a [`section`] of rows with hairlines between them, a [`row`] for a single-line
//! control (its label and help on the left, the control at the end) and a [`stacked`] row for a
//! multi-line one (label, help, then the well across the row). Settings is the reference.
//!
//! Type is fixed here: a row's label is `body_strong` (13/600), its help `label` (12, muted,
//! up to four lines), a section's title `title` (15/600) and its description `body`, muted.
//! A section's rows are a group: one well (grey fill, the control radius, a 1 px line in Lines)
//! with hairlines between the rows, its title over it and its notes under it. A switch or a
//! select stays on its label's line ([`inline`]), never alone under it.

use weft::{Align, Cx, El, Theme, col, el};

use super::Size;
use super::layout::divider;
use super::part::frame;
use super::text;
use super::tokens::{Parts, Tokens, space};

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

/// Rows with a hairline between them, none above the first or below the last.
pub fn rows<S: 'static>(cx: &Cx, key: &str, rows: impl IntoIterator<Item = El<S>>) -> El<S> {
    let t = cx.theme();
    let mut c = col().key(key).w_full();
    for (i, r) in rows.into_iter().enumerate() {
        if i > 0 {
            c = c.child(divider(t));
        }
        c = c.child(r);
    }
    c
}

/// A titled group of rows: `title`, a one-line `description` when there is one, then the rows in
/// a group with hairlines between them. Its rows are keyed `<key>-rows`.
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
    let mut head = col().w_full().gap(space::XXS).child(text::title(t, title));
    if let Some(d) = description {
        head = head.child(text::body(t, d).color(t.colors.text_muted));
    }
    let group = col()
        .key(format!("{key}-group"))
        .w_full()
        .pad_xy(tk.inset, 0.0)
        .child(rows(cx, &format!("{key}-rows"), body));
    // Lines: rows under a hairline, no box. Surfaces: a card.
    let group = match tk.parts {
        Parts::Lines => col().w_full().child(divider(t)).child(group),
        Parts::Surfaces => frame(group, t, None),
    };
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
        .gap(tk.gap)
        .child(head)
        .child(group)
        .children(notes)
}

/// Sections one under the other, a large gap between them.
pub fn sections<S: 'static>(key: &str, parts: impl IntoIterator<Item = El<S>>) -> El<S> {
    col().key(key).w_full().gap(space::XL).children(parts)
}

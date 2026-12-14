//! Forms: a [`section`] of rows with hairlines between them, a [`row`] for a single-line
//! control (its label and help on the left, the control at the end) and a [`stacked`] row for a
//! multi-line one (label, help, then the well across the row). Settings is the reference.
//!
//! Type is fixed here: a row's label is `body_strong` (13/600), its help `label` (12, muted,
//! up to four lines), a section's title `title` (15/600) and its description `body`, muted.
//! No card round a section: hairlines are the structure.

use weft::{Align, Cx, El, col, el};

use super::Size;
use super::layout::divider;
use super::text;
use super::tokens::{Tokens, space};
use crate::App;

/// The least width a row keeps for its words beside its control.
pub const LABEL_MIN_W: f32 = 200.0;

/// A row's label over its help.
fn words(cx: &Cx, label: &str, help: &str) -> El<App> {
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
/// the end. In a [`Size::Compact`] region the control goes under the words.
pub fn row(
    cx: &Cx,
    key: &str,
    size: Size,
    label: &str,
    help: impl AsRef<str>,
    control: El<App>,
) -> El<App> {
    let help = help.as_ref();
    if size == Size::Compact {
        return stacked(cx, key, label, help, control);
    }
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
pub fn stacked(
    cx: &Cx,
    key: &str,
    label: &str,
    help: impl AsRef<str>,
    control: El<App>,
) -> El<App> {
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
pub fn field(cx: &Cx, key: &str, label: &str, control: El<App>) -> El<App> {
    col()
        .key(key)
        .min_w(0.0)
        .gap(space::XS)
        .child(text::label(cx.theme(), label).max_lines(2))
        .child(weft::row().w_full().child(control))
}

/// Rows with a hairline between them, none above the first or below the last.
pub fn rows(cx: &Cx, key: &str, rows: impl IntoIterator<Item = El<App>>) -> El<App> {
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

/// A titled group of rows: `title`, a one-line `description` when there is one, then the rows
/// with hairlines between them. Its rows are keyed `<key>-rows`.
pub fn section(
    cx: &Cx,
    key: &str,
    title: &str,
    description: Option<&str>,
    body: impl IntoIterator<Item = El<App>>,
) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let mut head = col().w_full().gap(space::XXS).child(text::title(t, title));
    if let Some(d) = description {
        head = head.child(text::body(t, d).color(t.colors.text_muted));
    }
    col()
        .key(key)
        .w_full()
        .gap(tk.gap)
        .child(head)
        .child(rows(cx, &format!("{key}-rows"), body))
}

/// Sections one under the other, a large gap between them.
pub fn sections(key: &str, parts: impl IntoIterator<Item = El<App>>) -> El<App> {
    col().key(key).w_full().gap(space::XL).children(parts)
}

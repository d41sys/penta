//! The "add one" lines of a settings page: some fields and the button that adds them.

use weft::{Align, Cx, El, col, row};

use crate::App;
use ui::{Size, Tokens};

/// `fields` (each with its share of the line) and `add` that adds them. One line when there
/// is room. Compact, every field but the last has a line of its own, and the last shares its
/// line with `add`, so each placeholder reads whole.
pub(super) fn add_form(cx: &Cx, size: Size, fields: Vec<(El<App>, f32)>, add: El<App>) -> El<App> {
    let gap = Tokens::of(cx.theme()).gap;
    let line = || row().w_full().gap(gap).align(Align::Center);
    if size != Size::Compact {
        return fields
            .into_iter()
            .fold(line(), |l, (f, share)| l.child(f.grow(share).min_w(0.0)))
            .child(add);
    }
    let mut lines = col().w_full().gap(gap);
    let mut fields = fields.into_iter().peekable();
    while let Some((f, share)) = fields.next() {
        if fields.peek().is_some() {
            lines = lines.child(f.w_full());
        } else {
            lines = lines.child(line().child(f.grow(share).min_w(0.0)).child(add));
            return lines;
        }
    }
    lines.child(line().child(add))
}

//! A text field shows each `\r\n` and lone `\r` of its text as one `\n`, so its offsets are not
//! the text's. Every selection read from a field or set on one goes through here: what comes
//! out is offsets into the text, and [`InField`] is the only thing a field is given.

use std::ops::Range;

use weft::{Act, Cx};

/// A range of what a field shows, made from a range of its text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InField(Range<usize>);

impl InField {
    /// `range` of `text`, as the field showing `text` counts it.
    pub fn of(text: &str, range: Range<usize>) -> Self {
        Self(shown(text, range.start)..shown(text, range.end))
    }

    /// Selects this in the field keyed `field`.
    pub fn select(self, act: &mut Act, field: impl Into<weft::Key>) {
        act.set_selection(field, self.0.start, self.0.end);
    }
}

/// Where the byte `at` of `text` is in what a field shows.
fn shown(text: &str, at: usize) -> usize {
    let at = at.min(text.len());
    let pairs = text.as_bytes()[..at]
        .windows(2)
        .filter(|w| w == b"\r\n")
        .count();
    at - pairs
}

/// Where the byte `at` of what a field shows is in `text`; `None` past its end or inside a
/// character.
fn in_text(text: &str, at: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut out = 0;
    for _ in 0..at {
        if out >= bytes.len() {
            return None;
        }
        out += if bytes[out..].starts_with(b"\r\n") {
            2
        } else {
            1
        };
    }
    text.is_char_boundary(out).then_some(out)
}

/// Where `range` of `written` is in `now`, the text the pane holds after writing it: a pane may
/// change a line of its own while it takes a text (Content-Length), and everything on either
/// side of that stays with its neighbours.
pub fn moved(written: &str, now: &str, range: Range<usize>) -> Range<usize> {
    let (a, b) = (written.as_bytes(), now.as_bytes());
    let same_start = a.iter().zip(b).take_while(|(x, y)| x == y).count();
    if range.end <= same_start {
        return range;
    }
    let same_end = a
        .iter()
        .rev()
        .zip(b.iter().rev())
        .take_while(|(x, y)| x == y)
        .count();
    if range.start >= a.len() - same_end {
        return range.start + b.len() - a.len()..range.end + b.len() - a.len();
    }
    // The range covers what changed: keep what still fits.
    let fit = |mut at: usize| {
        at = at.min(now.len());
        while !now.is_char_boundary(at) {
            at -= 1;
        }
        at
    };
    let start = fit(range.start);
    start..fit((range.end + b.len()).saturating_sub(a.len())).max(start)
}

/// The selected bytes of `text` in the field keyed `field` (a text area's `<key>:area`, a code
/// editor's `<key>:input`); `None` when nothing is selected.
pub fn selection(cx: &Cx, field: &str, text: &str) -> Option<Range<usize>> {
    let s = cx.selection(field)?;
    let (from, to) = (s.anchor.min(s.head), s.anchor.max(s.head));
    if from >= to {
        return None;
    }
    Some(in_text(text, from)?..in_text(text, to)?)
}

/// Where the caret of the field keyed `field` is in `text` (the end when unknown).
pub fn caret(cx: &Cx, field: &str, text: &str) -> usize {
    cx.selection(field)
        .and_then(|s| in_text(text, s.head))
        .unwrap_or(text.len())
}

/// The text selected in the field keyed `field`.
pub fn selected_text<'a>(cx: &Cx, field: &str, text: &'a str) -> Option<&'a str> {
    selection(cx, field, text).map(|r| &text[r])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offsets_map_over_crlf_lone_cr_and_multibyte_text() {
        let text = "a\r\né\rb\n\r\nz";
        let field = "a\né\nb\n\nz";
        for (at, _) in field.char_indices().chain([(field.len(), ' ')]) {
            let mapped = in_text(text, at);
            let back = mapped.map(|m| shown(text, m));
            assert_eq!(back, Some(at), "{at}");
        }
        let at = field.find('é').map(|f| in_text(text, f));
        assert_eq!(at, Some(text.find('é')));
        assert_eq!(InField::of(text, 3..5), InField(2..4));
        assert_eq!(in_text(text, field.len() + 1), None);
        assert_eq!(in_text(text, 3), None, "inside é");
    }
}

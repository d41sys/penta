//! Text wells: [`text_area`], the one multi-line input, and [`code_view`], the one read-only
//! text, with the [`Marks`] find lays over a shown text.
//!
//! A well is tinted ([`color::well`]), its words inset the same on all four sides
//! ([`WELL_PAD`]); focus shows as the caret and a neutral 1 px line, never the accent.

use std::hash::{Hash, Hasher};
use std::ops::Range;
use std::rc::Rc;
use std::sync::Arc;

use weft::{
    Act, Align, Color, Cx, El, FIELD_TEXT_INSET, Family, Span, col, list, memo, row, span,
    text_area as field,
};

use super::UiState;
use super::bounded;
use super::part::LINE;
use super::scroll::{FadeScroll, Surface};
use super::tokens::{Tokens, color, space};

/// The room between a well's edge and its words, on every side: where the words of a one-line
/// field start (the kit's 8 px inside its 1 px line), so stacked fields share an edge. A field
/// draws its text `FIELD_TEXT_INSET` inside its own box, so the box is set in by that much less.
pub const WELL_PAD: f32 = LINE + space::SM - FIELD_TEXT_INSET;

type Change<S> = Rc<dyn Fn(&mut S, &mut Act, String)>;
type Submit<S> = Rc<dyn Fn(&mut S, &mut Act)>;

/// A multi-line text input in a well, keyed `key:area`.
pub struct TextArea<S> {
    key: String,
    label: String,
    value: String,
    placeholder: Option<String>,
    min_h: f32,
    height: Height,
    mono: bool,
    on_change: Option<Change<S>>,
    on_submit: Option<Submit<S>>,
    /// Set for an editor of a message that may be too long to hold whole: which message, and
    /// its whole length when the field holds only its head (see [`bounded`]).
    bounded: Option<(String, Option<usize>)>,
    invalid: bool,
}

#[derive(Clone, Copy, PartialEq)]
enum Height {
    /// As tall as its text, from `min_h`.
    Text,
    /// Fixed; longer text scrolls inside.
    Fixed(f32),
    /// The room its parent gives it.
    Fill,
    /// A one-line field that grows with its text up to so many lines.
    Lines(u32),
}

/// A multi-line text input named `label` holding `value`.
pub fn text_area<S: 'static>(
    key: impl Into<String>,
    label: impl Into<String>,
    value: impl Into<String>,
) -> TextArea<S> {
    TextArea {
        key: key.into(),
        label: label.into(),
        value: value.into(),
        placeholder: None,
        min_h: 84.0,
        height: Height::Text,
        mono: false,
        on_change: None,
        on_submit: None,
        bounded: None,
        invalid: false,
    }
}

/// A [`text_area`] for message `scope` whose text may be long: a text over [`bounded::CAP`]
/// shows its head under a strip with Edit all, and `on_change` gets the whole text, the
/// tail put back. `full` is not copied beyond what the field shows.
pub fn bounded_text_area<S: crate::UiState>(
    key: impl Into<String>,
    label: impl Into<String>,
    scope: impl Into<String>,
    full: &str,
) -> TextArea<S> {
    let (key, scope) = (key.into(), scope.into());
    let shown = bounded::shown(&format!("{key}:area"), &scope, full);
    let capped = shown.capped;
    let mut area = text_area(key, label, shown.head);
    area.bounded = Some((scope, capped));
    area
}

impl<S: UiState> TextArea<S> {
    /// Shown, muted, while it is empty.
    pub fn placeholder(mut self, words: impl Into<String>) -> Self {
        self.placeholder = Some(words.into());
        self
    }

    /// Its least height, px, frame included (84 by default); it grows with its text.
    pub fn min_height(mut self, px: f32) -> Self {
        self.min_h = px;
        self
    }

    /// A fixed height, px, frame included; a longer text scrolls inside it.
    pub fn height(mut self, px: f32) -> Self {
        self.height = Height::Fixed(px);
        self
    }

    /// As tall as a one-line field, so it sits in a row with a button; it grows with its text
    /// up to `lines` lines, and a longer text scrolls.
    pub fn up_to_lines(mut self, lines: u32) -> Self {
        self.height = Height::Lines(lines);
        self
    }

    /// As tall as the room its parent gives it (an editor region).
    pub fn fill(mut self) -> Self {
        self.height = Height::Fill;
        self
    }

    /// A danger line round the box: its text is not acceptable.
    pub fn invalid(mut self, on: bool) -> Self {
        self.invalid = on;
        self
    }

    /// Mono type, no spellcheck: a request, a payload list, code.
    pub fn mono(mut self) -> Self {
        self.mono = true;
        self
    }

    /// The new text after each edit.
    pub fn on_change(mut self, f: impl Fn(&mut S, &mut Act, String) + 'static) -> Self {
        self.on_change = Some(Rc::new(f));
        self
    }

    /// ⌘↵.
    pub fn on_submit(mut self, f: impl Fn(&mut S, &mut Act) + 'static) -> Self {
        self.on_submit = Some(Rc::new(f));
        self
    }

    pub fn build(self, cx: &Cx) -> El<S> {
        let t = cx.theme();
        let tk = Tokens::of(t);
        let key = format!("{}:area", self.key);
        // A well keeps its 1 px line at rest (none in Surfaces) so focus moves nothing.
        let line = if self.invalid {
            Some(t.colors.danger)
        } else {
            cx.is_focused(&key).then(|| color::field_focus(t))
        };
        let (size, lh) = if self.mono {
            (tk.text.label.size, tk.text.label.line)
        } else {
            (tk.text.body.size, tk.text.body.line)
        };
        // The field is the well: one multi-line box, its words `WELL_PAD` in.
        let mut area = field(key.clone())
            .label(self.label)
            .value(&self.value)
            .w_full()
            .pad(WELL_PAD)
            .fill(color::well(t))
            .focus_ring(Color::TRANSPARENT)
            .font_size(size)
            .line_height(lh)
            .color(t.colors.text_strong)
            .hide_bar_y();
        area = match self.height {
            Height::Text => area.shrink(0.0).min_h(self.min_h),
            Height::Fixed(h) => area.shrink(0.0).h(h),
            Height::Lines(lines) => area
                .shrink(0.0)
                .min_h(tk.control_h)
                .pad_xy(WELL_PAD, (tk.control_h - lh) / 2.0 - LINE)
                .min_rows(1)
                .max_rows(lines),
            // An editor region: the region is the well, edge to edge, with no line around it.
            // Its words sit on the pane inset, as a strip's title does.
            Height::Fill => area
                .grow(1.0)
                .h(0.0)
                .min_h(self.min_h)
                .pad(tk.inset - FIELD_TEXT_INSET),
        };
        if self.height != Height::Fill {
            area = super::part::frame(area, t, line);
        }
        if self.mono {
            area = area.family(Family::Mono).spellcheck(false);
        }
        if let Some(p) = &self.placeholder {
            area = area.placeholder(p);
        }
        let scope = self.bounded.as_ref().map(|(scope, _)| scope.clone());
        if let Some(f) = self.on_change {
            let editor = key.clone();
            area = area.on_change(move |s: &mut S, a, v: &str| {
                let text = match &scope {
                    Some(scope) => bounded::merged(&editor, scope, v.to_string()),
                    None => v.to_string(),
                };
                f(s, a, text)
            });
        }
        if let Some(f) = self.on_submit {
            area = area.on_submit(move |s: &mut S, a| f(s, a));
        }
        match self.bounded {
            Some((scope, Some(total))) => {
                let strip = bounded::strip(cx, &key, &scope, total, None);
                let held = col().w_full().child(strip).child(area);
                match self.height {
                    Height::Fill => held.grow(1.0).h(0.0),
                    _ => held,
                }
            }
            _ => area,
        }
    }
}

/// The matches find lays over a shown text: byte ranges of the text, in order, and which one
/// is current.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Marks {
    pub ranges: Rc<[Range<usize>]>,
    pub current: Option<usize>,
}

impl Marks {
    /// The marks that touch `line` (a byte range of the text), relative to its start, each
    /// with whether it is the current one.
    pub fn within(&self, line: Range<usize>) -> Vec<(Range<usize>, bool)> {
        let from = self.ranges.partition_point(|r| r.end <= line.start);
        let mut out = Vec::new();
        for (i, r) in self.ranges.iter().enumerate().skip(from) {
            if r.start >= line.end && !(r.is_empty() && r.start == line.start) {
                break;
            }
            let s = r.start.max(line.start) - line.start;
            let e = r.end.min(line.end) - line.start;
            if e > s {
                out.push((s..e, self.current == Some(i)));
            }
        }
        out
    }
}

/// The byte range each line of `lines` takes in the text they make joined by `\n`.
pub fn line_ranges(lens: impl IntoIterator<Item = usize>) -> Vec<Range<usize>> {
    let mut at = 0;
    lens.into_iter()
        .map(|n| {
            let r = at..at + n;
            at += n + 1;
            r
        })
        .collect()
}

/// Spans for a line of coloured `runs` with `marks` (from [`Marks::within`]) laid over them:
/// a match gets the find tint, the current one the stronger tint.
pub fn marked_spans<'a>(
    t: &weft::Theme,
    runs: impl IntoIterator<Item = (&'a str, Color)>,
    marks: &[(Range<usize>, bool)],
) -> Vec<Span> {
    let (hit, here) = (color::find_mark(t), color::find_current(t));
    let mut out = Vec::new();
    let mut at = 0;
    for (words, ink) in runs {
        let end = at + words.len();
        let mut cut = at;
        while cut < end {
            // The mark the byte at `cut` is in, or the next one to start.
            let inside = marks.iter().find(|(r, _)| r.start <= cut && cut < r.end);
            let (stop, back) = match inside {
                Some((r, cur)) => (r.end.min(end), Some(if *cur { here } else { hit })),
                None => (
                    marks
                        .iter()
                        .map(|(r, _)| r.start)
                        .filter(|&s| s > cut)
                        .min()
                        .unwrap_or(end)
                        .min(end),
                    None,
                ),
            };
            let piece = words.get(cut - at..stop - at).unwrap_or_default();
            let mut sp = span(piece).color(ink);
            if let Some(b) = back {
                sp = sp.background(b);
            }
            out.push(sp);
            cut = stop;
        }
        at = end;
    }
    out
}

/// A hash of a line's marks, for the memo version of the line they are drawn on.
pub fn marks_version(marks: &[(Range<usize>, bool)]) -> u64 {
    let mut h = std::hash::DefaultHasher::new();
    marks.hash(&mut h);
    h.finish()
}

/// A read-only text in a well: mono lines that scroll both ways, built as they come into
/// sight. Line `i` is keyed `<key>-l<i>` and its text `<key>-t<i>`;
/// the scroller is `<key>-scroll`.
pub struct CodeView {
    key: String,
    text: Arc<str>,
    version: u64,
    max_h: Option<f32>,
}

/// A version for [`code_view`] from the text itself, for a short text with no revision.
pub fn text_version(text: &str) -> u64 {
    let mut h = std::hash::DefaultHasher::new();
    text.hash(&mut h);
    h.finish()
}

/// A read-only view of `text`; `version` moves when the text does (a revision, a hash).
pub fn code_view(key: impl Into<String>, text: impl Into<Arc<str>>, version: u64) -> CodeView {
    CodeView {
        key: key.into(),
        text: text.into(),
        version,
        max_h: None,
    }
}

impl CodeView {
    /// As tall as its lines up to `px`, then scrolling: a block in a page, not a region.
    pub fn max_height(mut self, px: f32) -> Self {
        self.max_h = Some(px);
        self
    }

    pub fn build<S: 'static>(self, cx: &Cx) -> El<S> {
        let t = cx.theme();
        let tk = Tokens::of(t);
        let key = self.key;
        let text = self.text;
        let lines: Rc<[Range<usize>]> = line_ranges(text.split('\n').map(str::len)).into();
        let widest = lines.iter().map(Range::len).max().unwrap_or(0);
        let widest_w = lines
            .iter()
            .find(|r| r.len() == widest)
            .map_or(0.0, |r| super::data_w(tk.text.label.size, &text[r.clone()]));
        let (size, lh) = (tk.text.label.size, tk.text.label.line);
        let ink = t.colors.text_body;
        // A block in Lines is framed: its line takes a pixel of the inset, so the words start at it.
        let inset = if self.max_h.is_some() && tk.parts == super::tokens::Parts::Lines {
            tk.inset - LINE
        } else {
            tk.inset
        };
        let version = self
            .version
            .wrapping_mul(4)
            .wrapping_add(u64::from(t.scheme == weft::Scheme::Dark));
        let (row_key, text_key, memo_key) =
            (format!("{key}-l"), format!("{key}-t"), format!("{key}-m"));
        let count = lines.len();
        let scroll = format!("{key}-scroll");
        let line_h = lh + 2.0 * space::XXS;
        let pad_y = space::MD;
        // A block in a page is a rounded well; a region is the well, edge to edge.
        let (outer, inner) = match self.max_h {
            Some(max) => {
                let h = (count as f32 * line_h + 2.0 * pad_y).min(max);
                (col().shrink(0.0).clip(), col().h(h))
            }
            None => (col().grow(1.0).h(0.0), col().grow(1.0).h(0.0)),
        };
        let outer = outer.key(key.clone()).w_full().fill(color::well(t));
        let outer = if self.max_h.is_some() {
            super::part::frame(outer, t, None)
        } else {
            outer
        };
        outer.child(
            inner
                .w_full()
                .pad_xy(0.0, pad_y)
                .fade_scroll(cx, &scroll, Surface::Well)
                .child(
                    list(
                        format!("{key}-lines"),
                        count,
                        move |i| format!("{row_key}{i}"),
                        move |_: &S, _: &Cx, i| {
                            let r = lines[i].clone();
                            let text = Arc::clone(&text);
                            let text_key = format!("{text_key}{i}");
                            memo(format!("{memo_key}{i}"), version, move || {
                                let body = weft::text(text[r].to_string()).color(ink);
                                row()
                                    .h(line_h)
                                    .align(Align::Center)
                                    .pad_xy(inset, 0.0)
                                    .child(
                                        body.key(text_key)
                                            .family(Family::Mono)
                                            .font_size(size)
                                            .line_height(lh)
                                            .max_lines(1)
                                            .selectable(),
                                    )
                            })
                        },
                    )
                    .min_w(widest_w + 2.0 * inset),
                ),
        )
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn marks_split_by_line_and_keep_the_current_one() {
        let text = "abc\nxabcx\n\nabc";
        let lines = line_ranges(text.split('\n').map(str::len));
        assert_eq!(lines, vec![0..3, 4..9, 10..10, 11..14]);
        let m = Marks {
            ranges: vec![0..3, 5..8, 11..14].into(),
            current: Some(1),
        };
        assert_eq!(m.within(lines[0].clone()), vec![(0..3, false)]);
        assert_eq!(m.within(lines[1].clone()), vec![(1..4, true)]);
        assert!(m.within(lines[2].clone()).is_empty());
        assert_eq!(m.within(lines[3].clone()), vec![(0..3, false)]);
        // A match across a line break marks both parts.
        let across = Marks {
            ranges: std::iter::once(2..6).collect(),
            current: None,
        };
        assert_eq!(across.within(lines[0].clone()), vec![(2..3, false)]);
        assert_eq!(across.within(lines[1].clone()), vec![(0..2, false)]);
    }

    #[test]
    fn marked_spans_cut_runs_at_the_marks() {
        let t = weft::Theme::dark();
        let red = Color::TRANSPARENT;
        let blue = Color::TRANSPARENT;
        let spans = marked_spans(&t, [("GET /a", red), ("bc d", blue)], &[(4..8, true)]);
        // "GET " | "/a" (marked) | "bc" (marked) | " d"
        assert_eq!(spans.len(), 4);
    }
}

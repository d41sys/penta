//! The Hex tab: the file's bytes, sixteen to a row, in windows of [`HEX_WINDOW`] bytes. A
//! window is a virtual list, so only the rows in sight are built; the window moves with
//! Earlier and Later, with a typed offset, or by choosing a section, a string or a symbol,
//! which also marks its bytes.

use std::rc::Rc;

use weft::{Builtin, Cx, El, Family, col, rich, row};

use super::summary::{bytes_words, hex};
use super::vlist::{Head, Row, VList, vlist};
use super::{Doc, HEX_ROW, HEX_WINDOW, State, goto_offset, hex_window};
use crate::App;
use ui::{self, Kind, grid, text};

/// A hex row's words: the offset, the sixteen bytes, their text, and which parts of them are
/// marked (character ranges in the line, `true` for the ones that mark the chosen bytes).
pub(super) struct HexLine {
    pub offset: String,
    pub bytes: String,
    pub ascii: String,
    pub marks: Vec<(std::ops::Range<usize>, bool)>,
}

/// The row of `bytes` at file offset `at`, with `select` (offset and length) marked.
pub(super) fn hex_line(at: u64, bytes: &[u8], select: Option<(u64, u64)>, text: bool) -> HexLine {
    let mut hexed = String::with_capacity(HEX_ROW as usize * 3 + 1);
    let mut ascii = String::with_capacity(HEX_ROW as usize);
    for k in 0..HEX_ROW as usize {
        if k == 8 {
            hexed.push(' ');
        }
        match bytes.get(k) {
            Some(b) => {
                hexed.push_str(&format!("{b:02x} "));
                if text {
                    ascii.push(if (0x20..0x7f).contains(b) {
                        char::from(*b)
                    } else {
                        '.'
                    });
                }
            }
            None => hexed.push_str("   "),
        }
    }
    // The offset takes eight digits, then two spaces, the bytes, two spaces, the text.
    let offset = format!("{at:08x}");
    let (bytes_at, ascii_at) = (offset.len() + 2, offset.len() + 2 + hexed.len() + 2);
    let mut marks = Vec::new();
    if let Some((from, len)) = select {
        let (a, b) = (from.max(at), (from + len).min(at + bytes.len() as u64));
        if a < b {
            let (first, last) = ((a - at) as usize, (b - at) as usize);
            let col = |k: usize| k * 3 + usize::from(k >= 8);
            marks.push((bytes_at + col(first)..bytes_at + col(last - 1) + 2, true));
            if text {
                marks.push((ascii_at + first..ascii_at + last, true));
            }
        }
    }
    HexLine {
        offset,
        bytes: hexed,
        ascii,
        marks,
    }
}

/// The rows the window starting at `base` has.
fn rows_in_window(len: u64, base: u64) -> usize {
    (len.saturating_sub(base).min(HEX_WINDOW)).div_ceil(HEX_ROW) as usize
}

/// The text column needs the width of the row; in a pane narrower than this the view shows
/// the bytes only.
const TEXT_MIN_W: f32 = 1100.0;

/// From this pane width the bytes' span sits beside Earlier and Later; under it, under them.
const SPAN_BESIDE_W: f32 = 640.0;

pub(super) fn view(s: &State, cx: &Cx, doc: &Doc, width: f32) -> El<App> {
    let text_col = width >= TEXT_MIN_W;
    let t = cx.theme();
    let len = doc.bin.file_len();
    if len == 0 {
        return ui::empty_state(
            cx,
            "reverse-hex-none",
            cx.text("reverse.hex.empty"),
            None,
            None,
        );
    }
    let base = s.hex.base.min(len - 1) & !(HEX_ROW - 1);
    let rows = rows_in_window(len, base);
    let end = (base + HEX_WINDOW).min(len);
    let hint = cx.text("reverse.hex.offset_hint");
    let go = ui::field(
        cx,
        "reverse-hex-goto",
        cx.text("reverse.hex.go_to"),
        s.hex.goto.clone(),
    )
    .placeholder(hint)
    .on_change(|app: &mut App, _, v| {
        app.reverse.hex.goto = v;
        app.reverse.hex.goto_error = None;
    })
    .on_submit(|app: &mut App, _| goto_offset(app))
    .build(cx)
    .w(ui::control_w(t, hint, true).max(220.0));
    let span = text::caption(
        t,
        cx.format(
            "reverse.hex.span",
            &[
                ("from", &hex(base)),
                ("to", &hex(end - 1)),
                ("size", &bytes_words(len)),
            ],
        ),
    )
    .max_lines(1);
    let earlier = ui::button(
        cx,
        "reverse-hex-earlier",
        cx.text("reverse.earlier"),
        Kind::Ghost,
    )
    .icon(Builtin::ChevronUp)
    .disabled(base == 0)
    .on_press(|app: &mut App, _| hex_window(app, -1))
    .build(cx);
    let later = ui::button(
        cx,
        "reverse-hex-later",
        cx.text("reverse.later"),
        Kind::Ghost,
    )
    .icon(Builtin::ChevronDown)
    .disabled(end >= len)
    .on_press(|app: &mut App, _| hex_window(app, 1))
    .build(cx);
    let strip = ui::strip(cx, "reverse-hex-bar");
    let strip = if width < SPAN_BESIDE_W {
        strip
            .child(ui::strip_head(cx, vec![go], vec![earlier, later]))
            .child(span)
    } else {
        strip.child(ui::strip_head(cx, vec![go], vec![span, earlier, later]))
    };
    let strip = match &s.hex.goto_error {
        Some(e) => strip.child(text::caption(t, e.clone()).color(t.colors.danger)),
        None => strip,
    };
    let ink = grid::Ink::of(t);
    let row_h = ink.row_h;
    let (body, muted) = (ink.body, ink.muted);
    let offset_word = cx.text("reverse.col.offset").to_string();
    let text_word = text_col.then(|| format!(" {}", cx.text("reverse.hex.text")));
    let head: Head = Rc::new(move || {
        let digits: String = (0..HEX_ROW)
            .map(|k| format!("{k:02x} {}", if k == 7 { " " } else { "" }))
            .collect();
        let words = format!(
            "{offset_word:<8}  {digits}{}",
            text_word.as_deref().unwrap_or("")
        );
        let label = rich([weft::span(words).color(ink.muted)])
            .family(Family::Mono)
            .font_size(ink.size)
            .line_height(ink.line_h)
            .max_lines(1);
        grid::head_row(&ink, 0.0, [row().pad_start(ink.inset).child(label)])
    });
    let line_row: Row = Rc::new(move |app: &App, cx: &Cx, i: usize| {
        let t = cx.theme();
        let Some(doc) = app.reverse.doc.as_ref() else {
            return col();
        };
        let at = base + i as u64 * HEX_ROW;
        let bytes = doc.bin.file_bytes(at, HEX_ROW as usize);
        let l = hex_line(at, bytes, app.reverse.hex.select, text_col);
        let sep = "  ";
        let runs = [
            (l.offset.as_str(), muted),
            (sep, body),
            (l.bytes.as_str(), body),
            (sep, body),
            (l.ascii.as_str(), muted),
        ];
        let words = rich(ui::marked_spans(t, runs, &l.marks))
            .family(Family::Mono)
            .tabular_nums()
            .font_size(ink.size)
            .line_height(ink.line_h)
            .max_lines(1);
        row()
            .key(format!("reverse-hex-row:{i}"))
            .w_full()
            .h(row_h)
            .shrink(0.0)
            .pad_xy(ink.inset, 0.0)
            .child(words)
            .on_press(move |app: &mut App| select_row(app, at))
    });
    let selected = s
        .hex
        .select
        .filter(|&(from, _)| from >= base && from < base + HEX_WINDOW)
        .map(|(from, _)| ((from - base) / HEX_ROW) as usize);
    let list = vlist(
        cx,
        VList {
            key: format!("reverse-hex-{base:x}"),
            row_key: "reverse-hex-row:",
            label: cx.text("reverse.col.bytes"),
            count: rows,
            columns: 1,
            head,
            row: line_row,
            chosen: selected,
            choose: choose_row,
        },
    );
    col()
        .key("reverse-hex")
        .w_full()
        .h_full()
        .min_h(0.0)
        .child(strip)
        .child(col().w_full().grow(1.0).min_h(0.0).child(list))
}

fn select_row(app: &mut App, at: u64) {
    app.reverse.hex.select = Some((at, HEX_ROW));
}

fn choose_row(app: &mut App, row: usize) {
    let at = app.reverse.hex.base & !(HEX_ROW - 1);
    select_row(app, at + row as u64 * HEX_ROW);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_hex_line_shows_bytes_text_and_marks_the_chosen_ones_in_both() {
        let bytes: Vec<u8> = (0x41..0x51).collect();
        let l = hex_line(0x10, &bytes, Some((0x12, 3)), true);
        assert_eq!(l.offset, "00000010");
        assert!(l.bytes.starts_with("41 42 43 "));
        assert_eq!(l.ascii, "ABCDEFGHIJKLMNOP");
        let line = format!("{}  {}  {}", l.offset, l.bytes, l.ascii);
        let [(hexed, _), (text, _)] = &l.marks[..] else {
            panic!("two marks")
        };
        assert_eq!(&line[hexed.clone()], "43 44 45");
        assert_eq!(&line[text.clone()], "CDE");
    }

    #[test]
    fn a_short_last_line_keeps_the_text_column_in_place_and_a_selection_past_it_marks_nothing() {
        let l = hex_line(0, &[0, 0x7f, 0x20], Some((100, 4)), true);
        assert_eq!(l.ascii, ".. ");
        assert!(l.marks.is_empty());
        assert_eq!(l.bytes.len(), 16 * 3 + 1);
    }

    #[test]
    fn a_selection_across_the_gap_in_the_middle_marks_it_whole() {
        let bytes = [0u8; 16];
        let l = hex_line(0, &bytes, Some((7, 2)), true);
        let line = format!("{}  {}  {}", l.offset, l.bytes, l.ascii);
        assert_eq!(&line[l.marks[0].0.clone()], "00  00");
    }

    #[test]
    fn a_window_has_a_row_per_sixteen_bytes_up_to_its_size() {
        assert_eq!(rows_in_window(100, 0), 7);
        assert_eq!(
            rows_in_window(100 << 20, 0),
            (HEX_WINDOW / HEX_ROW) as usize
        );
        assert_eq!(rows_in_window(100 << 20, (100 << 20) - 16), 1);
    }
}

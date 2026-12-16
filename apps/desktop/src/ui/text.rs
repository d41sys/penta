//! Text by role, never by size. Sans for the interface; mono only for data (addresses, ids,
//! methods, status codes, headers, bodies, code, measured figures). Two weights. Line heights
//! are fixed per role.
//!
//! Single-line roles (caption, label, data) end in "…" when they do not fit: give such a text
//! a `.tooltip(..)` with its whole words where it can be cut.

use weft::{El, Family, Theme, text};

use super::tokens::{REGULAR, SEMIBOLD, Step, Tokens};
use crate::theme;

/// Strip UTF-8 BOM / zero-width no-break space (`U+FEFF`) from UI display strings.
/// macOS CoreFoundation's `CFStringCreateWithBytes(..., UTF8, false)` drops a leading
/// `U+FEFF`, which shortens the attributed string by one UTF-16 code unit relative to
/// Rust's UTF-16 span lengths and triggers an out-of-bounds `CFRunArray` read.
pub fn sanitize_display(s: impl Into<String>) -> String {
    let s = s.into();
    if !s.chars().any(prose_unfit) {
        return s;
    }
    s.chars()
        .filter(|&c| c != '\u{feff}')
        .map(|c| if prose_unfit(c) { '\u{fffd}' } else { c })
        .collect()
}

/// Only the U+FEFF of a BOM removed: for what the user typed, which is never otherwise altered.
pub fn strip_bom(s: impl Into<String>) -> String {
    let s = s.into();
    if s.contains('\u{feff}') {
        s.replace('\u{feff}', "")
    } else {
        s
    }
}

/// A character [`sanitize_display`] replaces: a C0 or C1 control other than the line break,
/// return and tab, a bidi override or isolate or mark (U+202A-202E, U+2066-2069, U+200E/F,
/// U+061C), a tag character, or another default-ignorable that is not what prose is written
/// with: U+200C and U+200D (Persian and Indic words, emoji sequences) and the variation
/// selectors (U+FE00-FE0F, U+E0100-E01EF) stay. U+FEFF is dropped.
fn prose_unfit(c: char) -> bool {
    match c {
        '\n' | '\r' | '\t' | '\u{200c}' | '\u{200d}' | '\u{fe00}'..='\u{fe0f}' => false,
        '\u{e0100}'..='\u{e01ef}' => false,
        '\u{feff}'
        | '\u{202a}'..='\u{202e}'
        | '\u{2066}'..='\u{2069}'
        | '\u{200e}'
        | '\u{200f}'
        | '\u{061c}'
        | '\u{e0000}'..='\u{e007f}' => true,
        // Zero-width space, word joiner and the invisible operators, soft hyphen, fillers.
        '\u{200b}'
        | '\u{2060}'..='\u{206f}'
        | '\u{00ad}'
        | '\u{034f}'
        | '\u{115f}'
        | '\u{1160}'
        | '\u{17b4}'
        | '\u{17b5}'
        | '\u{180b}'..='\u{180f}'
        | '\u{3164}'
        | '\u{ffa0}' => true,
        c => c.is_control(),
    }
}

/// One line of text from outside that names a thing an attacker controls (a host, a
/// certificate's subject, a file or tool or header name): every control, line break and
/// invisible character (`penta_pty::is_invisible`, the table that keeps pasted commands
/// reviewable) replaced with U+FFFD, cut at `max` characters with an ellipsis. Prose is
/// [`sanitize_display`].
pub fn sanitize_identifier(s: &str, max: usize) -> String {
    let mut out: String = s
        .chars()
        .take(max)
        .map(|c| {
            if c.is_control() || penta_pty::is_invisible(c) {
                '\u{fffd}'
            } else {
                c
            }
        })
        .collect();
    if s.chars().nth(max).is_some() {
        out.push('…');
    }
    out
}

fn set<S>(s: impl Into<String>, step: Step, weight: u16) -> El<S> {
    text(sanitize_display(s))
        .font_size(step.size)
        .line_height(step.line)
        .weight(weight)
}

/// 11 px, muted, one line: meta, counts, captions under a control.
pub fn caption<S>(t: &Theme, s: impl Into<String>) -> El<S> {
    set(s, Tokens::of(t).text.caption, REGULAR)
        .color(t.colors.text_muted)
        .max_lines(1)
}

/// 12 px, muted, one line: table heads, chips, tags, tabs, field labels, hints.
pub fn label<S>(t: &Theme, s: impl Into<String>) -> El<S> {
    set(s, Tokens::of(t).text.label, REGULAR)
        .color(t.colors.text_muted)
        .max_lines(1)
}

/// 13 px: running text and descriptions; it wraps.
pub fn body<S>(t: &Theme, s: impl Into<String>) -> El<S> {
    set(s, Tokens::of(t).text.body, REGULAR).color(t.colors.text_body)
}

/// 13 px semibold: the name of a row, a section's own title in a header, an island's title.
pub fn body_strong<S>(t: &Theme, s: impl Into<String>) -> El<S> {
    set(s, Tokens::of(t).text.body, SEMIBOLD)
        .color(t.colors.text_strong)
        .max_lines(1)
}

/// 15 px semibold: a section of a page, an empty state's head.
pub fn title<S>(t: &Theme, s: impl Into<String>) -> El<S> {
    set(s, Tokens::of(t).text.title, SEMIBOLD)
        .color(t.colors.text_strong)
        .max_lines(1)
}

/// 17 px semibold: a Settings page's title in a compact pane.
pub fn heading<S>(t: &Theme, s: impl Into<String>) -> El<S> {
    set(s, Tokens::of(t).text.heading, SEMIBOLD).color(t.colors.text_strong)
}

/// 12 px mono, tabular figures, one line: traffic data.
pub fn data<S>(t: &Theme, s: impl Into<String>) -> El<S> {
    set(s, Tokens::of(t).text.label, REGULAR)
        .family(Family::Mono)
        .tabular_nums()
        .color(t.colors.text_body)
        .max_lines(1)
}

/// [`data`] in the muted ink: ids, times, empty values.
pub fn data_muted<S>(t: &Theme, s: impl Into<String>) -> El<S> {
    data(t, s).color(t.colors.text_muted)
}

/// [`data`] that compares with the figures above and below it: right-aligned in its box.
pub fn figure<S>(t: &Theme, s: impl Into<String>) -> El<S> {
    data(t, s).text_align(weft::TextAlign::End)
}

/// An HTTP method in its data colour, semibold.
pub fn method<S>(t: &Theme, m: &str) -> El<S> {
    data(t, m).color(theme::method_color(t, m)).weight(SEMIBOLD)
}

/// The size of [`data`], for a field or an editor that sets its own text.
pub fn data_size(t: &Theme) -> f32 {
    Tokens::of(t).text.label.size
}

/// `word` with its first letter in capitals and the rest as it is: a stored word (`"high"`,
/// `"advanced"`) as a label that is not shouted. Lower the word first when it may arrive in
/// capitals.
pub fn capitalize(word: &str) -> String {
    let mut chars = word.chars();
    chars.next().map_or_else(String::new, |first| {
        first.to_uppercase().chain(chars).collect()
    })
}

#[cfg(test)]
mod tests {
    use super::{capitalize, sanitize_display, sanitize_identifier};

    #[test]
    fn sanitize_display_strips_utf8_bom_without_touching_normal_text() {
        assert_eq!(sanitize_display("\u{feff}hello"), "hello");
        assert_eq!(sanitize_display("line1\n\u{feff}line2"), "line1\nline2");
        assert_eq!(
            sanitize_display("HTTP/1.1 200 OK — ✓"),
            "HTTP/1.1 200 OK — ✓"
        );
    }

    #[test]
    fn prose_keeps_emoji_and_joiners_and_loses_controls_and_bidi() {
        let prose =
            "✔️ ❤️ 👩\u{200d}💻 \u{0645}\u{06cc}\u{200c}\u{062e}\u{0648}\u{0627}\u{0647}\u{0645}";
        assert_eq!(sanitize_display(prose), prose);
        assert_eq!(
            sanitize_display("a\u{202e}b\u{2066}c\u{7}d\u{e0041}e\u{200b}f"),
            "a\u{fffd}b\u{fffd}c\u{fffd}d\u{fffd}e\u{fffd}f"
        );
        assert_eq!(sanitize_display("one\r\ntwo\tthree"), "one\r\ntwo\tthree");
        assert_eq!(sanitize_display("\u{feff}x"), "x");
    }

    #[test]
    fn an_identifier_loses_everything_invisible_and_is_cut() {
        assert_eq!(sanitize_identifier("✔️", 9), "✔\u{fffd}");
        assert_eq!(sanitize_identifier("👩\u{200d}💻", 9), "👩\u{fffd}💻");
        assert_eq!(sanitize_identifier("a\u{200c}b", 9), "a\u{fffd}b");
        assert_eq!(sanitize_identifier("a\nb", 10), "a\u{fffd}b");
        assert_eq!(sanitize_identifier("abcdef", 3), "abc…");
        assert_eq!(sanitize_identifier("abc", 3), "abc");
    }

    #[test]
    fn a_word_gets_a_capital_and_keeps_the_rest() {
        assert_eq!(capitalize("high"), "High");
        assert_eq!(capitalize("CVE list"), "CVE list");
        assert_eq!(capitalize("élevé"), "Élevé");
        assert_eq!(capitalize(""), "");
    }
}

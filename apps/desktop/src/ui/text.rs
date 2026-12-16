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
    if s.contains('\u{feff}') {
        s.replace('\u{feff}', "")
    } else {
        s
    }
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
    use super::{capitalize, sanitize_display};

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
    fn a_word_gets_a_capital_and_keeps_the_rest() {
        assert_eq!(capitalize("high"), "High");
        assert_eq!(capitalize("CVE list"), "CVE list");
        assert_eq!(capitalize("élevé"), "Élevé");
        assert_eq!(capitalize(""), "");
    }
}

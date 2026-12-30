//! Text a target or a tool wrote, put into a Markdown report so that it reads as itself: no
//! image a viewer fetches, no link, emphasis or HTML.

use std::fmt::Write as _;

/// `text` as one line of Markdown. A word holding an address is set as code, which no viewer
/// turns into a link.
pub(crate) fn line(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for piece in text.split_inclusive(char::is_whitespace) {
        let word = piece.trim_end_matches(char::is_whitespace);
        if is_address(word) {
            out.push_str(&code(word.trim_matches('`')));
        } else {
            for c in word.chars() {
                if "\\`*_[]()<>#!|&~".contains(c) {
                    out.push('\\');
                }
                out.push(c);
            }
        }
        for c in piece[word.len()..].chars() {
            out.push(if matches!(c, '\r' | '\n') { ' ' } else { c });
        }
    }
    out
}

/// [`line`] for each line of `text`; the line breaks stay.
pub(crate) fn block(text: &str) -> String {
    text.lines().map(line).collect::<Vec<_>>().join("\n")
}

/// `text` as a code span, whatever backticks it holds.
pub(crate) fn code(text: &str) -> String {
    let text = text.replace(['\r', '\n'], " ");
    let ticks = "`".repeat(longest_backtick_run(&text) + 1);
    // The spaces keep a backtick of the text off the fence.
    let pad = if ticks.len() > 1 { " " } else { "" };
    format!("{ticks}{pad}{text}{pad}{ticks}")
}

/// A fenced code block that nothing in `text` can close.
pub(crate) fn fenced(out: &mut String, language: &str, text: &str) {
    let fence = "`".repeat(longest_backtick_run(text).max(2) + 1);
    let _ = writeln!(out, "{fence}{language}\n{text}\n{fence}");
}

fn is_address(word: &str) -> bool {
    word.contains("://")
        || word
            .as_bytes()
            .windows(4)
            .any(|w| w.eq_ignore_ascii_case(b"www."))
}

fn longest_backtick_run(text: &str) -> usize {
    text.split(|c| c != '`').map(str::len).max().unwrap_or(0)
}

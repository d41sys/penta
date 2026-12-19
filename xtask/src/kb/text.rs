//! Plain-text cleanup shared by the feed parsers.

/// Longest summary kept in the index, in characters.
pub(crate) const SUMMARY_CHARS: usize = 240;

/// Collapse whitespace and drop markup, citations and link targets from one line of text.
pub(crate) fn clean_inline(raw: &str) -> String {
    let mut s = strip_between(raw, "(Citation:", ")");
    s = strip_between(&s, "[[", "]]");
    s = strip_tags(&s);
    s = strip_links(&s);
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// First paragraph of `raw`, cleaned and cut to [`SUMMARY_CHARS`].
pub(crate) fn summarize(raw: &str) -> String {
    let first = raw
        .replace("\r\n", "\n")
        .split("\n\n")
        .map(clean_inline)
        .find(|p| !p.is_empty())
        .unwrap_or_default();
    truncate(&first, SUMMARY_CHARS)
}

/// Cut `s` to at most `max` characters, preferring a word boundary, and mark the cut.
pub(crate) fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_string();
    }
    let cut: String = s.chars().take(max - 1).collect();
    let keep = match cut.rfind(' ') {
        Some(at) if cut[..at].chars().count() >= max * 2 / 3 => &cut[..at],
        _ => cut.as_str(),
    };
    format!("{}…", keep.trim_end_matches([' ', ',', ';', ':', '.']))
}

/// Remove every `open … close` span (the span is dropped, text after it is kept).
fn strip_between(s: &str, open: &str, close: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(start) = rest.find(open) {
        out.push_str(&rest[..start]);
        let after = &rest[start + open.len()..];
        match after.find(close) {
            Some(end) => rest = &after[end + close.len()..],
            None => {
                rest = "";
                break;
            }
        }
    }
    out.push_str(rest);
    out
}

fn strip_tags(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut in_tag = false;
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '<' if chars
                .peek()
                .is_some_and(|n| n.is_ascii_alphabetic() || *n == '/') =>
            {
                in_tag = true;
            }
            '>' if in_tag => in_tag = false,
            _ if !in_tag => out.push(c),
            _ => {}
        }
    }
    out
}

/// `[text](target)` becomes `text`.
fn strip_links(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(open) = rest.find('[') {
        out.push_str(&rest[..open]);
        let after = &rest[open + 1..];
        if let Some(mid) = after.find("](")
            && let Some(end) = after[mid + 2..].find(')')
        {
            out.push_str(&after[..mid]);
            rest = &after[mid + 2 + end + 1..];
            continue;
        }
        out.push('[');
        rest = after;
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_citations_links_and_tags() {
        let raw = "Use <code>cmd.exe</code> (Citation: Foo 2020) to run [PowerShell](https://x/y) now.[[ref-1]]";
        assert_eq!(clean_inline(raw), "Use cmd.exe to run PowerShell now.");
    }

    #[test]
    fn summary_takes_first_paragraph_and_caps_length() {
        let long = "word ".repeat(100);
        let s = summarize(&format!("\n\n{long}\n\nsecond"));
        assert!(s.chars().count() <= SUMMARY_CHARS);
        assert!(s.ends_with('…'));
        assert_eq!(summarize("one\n\ntwo"), "one");
    }
}

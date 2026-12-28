//! Links in terminal output: web addresses and file paths (`src/main.rs:42:7`), found in a
//! row's text. Opening them is the pane's business; this only says where they are.

use std::ops::Range;

/// What a link opens.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Target {
    Url(String),
    /// A file as written (absolute, `~/`, or relative to the shell's folder), and the line
    /// after it if there was one.
    Path {
        path: String,
        line: Option<u32>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Link {
    /// Bytes of the row's text the link covers.
    pub range: Range<usize>,
    pub target: Target,
}

/// The characters a link never contains: they end it.
fn ends_link(c: char) -> bool {
    c.is_whitespace() || c.is_control() || matches!(c, '"' | '\'' | '`' | '<' | '>' | '|' | '\\')
}

/// Punctuation that follows a link in prose, not part of it.
fn trailing(c: char) -> bool {
    matches!(
        c,
        '.' | ',' | ';' | ':' | '!' | '?' | ')' | ']' | '}' | '\'' | '"'
    )
}

/// The links in `text`, left to right, none overlapping.
pub(super) fn find(text: &str) -> Vec<Link> {
    let mut out = Vec::new();
    let mut start = None;
    let mut spans: Vec<Range<usize>> = Vec::new();
    for (i, c) in text.char_indices() {
        match (start, ends_link(c)) {
            (None, false) => start = Some(i),
            (Some(s), true) => {
                spans.push(s..i);
                start = None;
            }
            _ => {}
        }
    }
    if let Some(s) = start {
        spans.push(s..text.len());
    }
    for span in spans {
        // A word wrapped in brackets or quotes: `(src/a.rs:3)`.
        let mut from = span.start;
        let word = &text[span.clone()];
        let lead = word.len() - word.trim_start_matches(['(', '[', '{']).len();
        from += lead;
        let mut to = span.end;
        while to > from && text[from..to].chars().next_back().is_some_and(trailing) {
            // A path's `:12:3` ends in digits, not punctuation, so only prose is cut here.
            to -= text[from..to].chars().next_back().map_or(1, char::len_utf8);
        }
        if to <= from {
            continue;
        }
        let token = &text[from..to];
        if let Some(target) = classify(token) {
            out.push(Link {
                range: from..to,
                target,
            });
        }
    }
    out
}

fn classify(token: &str) -> Option<Target> {
    if let Some(rest) = token
        .strip_prefix("https://")
        .or_else(|| token.strip_prefix("http://"))
    {
        let host = rest.split(['/', '?', '#']).next().unwrap_or("");
        return (!host.is_empty() && !host.starts_with('.')).then(|| Target::Url(token.into()));
    }
    if token.contains("://") {
        return None;
    }
    let (path, line) = split_line(token);
    let rooted = path.starts_with('/')
        || path.starts_with("./")
        || path.starts_with("../")
        || path.starts_with("~/");
    let named = path.contains('/') && has_extension(path.rsplit('/').next().unwrap_or(""));
    // A bare `/` or `//` is not a file.
    if path.chars().all(|c| c == '/' || c == '.' || c == '~') {
        return None;
    }
    // `/a` alone could be a flag or a fraction; a rooted path needs a second part.
    let plausible = if rooted {
        path.len() > 1 && (path.matches('/').count() >= 2 || has_extension(path))
    } else {
        named
    };
    plausible.then(|| Target::Path {
        path: path.into(),
        line,
    })
}

fn has_extension(name: &str) -> bool {
    match name.rsplit_once('.') {
        Some((stem, ext)) => {
            !stem.is_empty()
                && (1..=8).contains(&ext.len())
                && ext.chars().all(|c| c.is_ascii_alphanumeric())
                && ext.chars().any(|c| c.is_ascii_alphabetic())
        }
        None => false,
    }
}

/// `path:12:3` -> (`path`, 12).
fn split_line(token: &str) -> (&str, Option<u32>) {
    let mut path = token;
    let mut nums = Vec::new();
    for _ in 0..2 {
        match path.rsplit_once(':') {
            Some((rest, n)) if !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()) => {
                nums.push(n.parse::<u32>().ok());
                path = rest;
            }
            _ => break,
        }
    }
    // With `:line:col` the line is the one nearer the path.
    (path, nums.last().copied().flatten())
}

/// The link at byte `at` of the row, if any.
pub(super) fn at(links: &[Link], at: usize) -> Option<&Link> {
    links.iter().find(|l| l.range.contains(&at))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn targets(text: &str) -> Vec<(String, Target)> {
        find(text)
            .into_iter()
            .map(|l| (text[l.range].to_string(), l.target))
            .collect()
    }

    #[test]
    fn web_addresses_lose_the_punctuation_that_follows_them() {
        assert_eq!(
            targets("see https://example.com/a?b=1, and (http://x.test/p)."),
            [
                (
                    "https://example.com/a?b=1".into(),
                    Target::Url("https://example.com/a?b=1".into())
                ),
                (
                    "http://x.test/p".into(),
                    Target::Url("http://x.test/p".into())
                ),
            ]
        );
        assert!(targets("file:///etc/passwd javascript:alert(1) ftp://x/y").is_empty());
    }

    #[test]
    fn paths_carry_their_line_and_prose_is_left_alone() {
        let got = targets("error at src/main.rs:42:7: bad, see ./notes.txt and /var/log/a.log");
        assert_eq!(
            got,
            [
                (
                    "src/main.rs:42:7".into(),
                    Target::Path {
                        path: "src/main.rs".into(),
                        line: Some(42)
                    }
                ),
                (
                    "./notes.txt".into(),
                    Target::Path {
                        path: "./notes.txt".into(),
                        line: None
                    }
                ),
                (
                    "/var/log/a.log".into(),
                    Target::Path {
                        path: "/var/log/a.log".into(),
                        line: None
                    }
                ),
            ]
        );
        assert!(targets("and/or 1/2 a/b -rf / // ~ ./ v1.2").is_empty());
    }

    #[test]
    fn the_link_under_a_byte_is_found() {
        let text = "x https://a.test y";
        let links = find(text);
        assert!(at(&links, 0).is_none());
        assert!(at(&links, 5).is_some());
        assert!(at(&links, text.len() - 1).is_none());
    }
}

//! What a recorded response body points at and hides, for the message menu's Engagement tools:
//! the links it carries (`href`, `src`, `action`), the comments in it and the scripts it runs or
//! loads, and whether it references a given URL (Find references).
//!
//! Pure text functions: nothing is requested and the body is never interpreted beyond the
//! patterns below, so they run on any attacker-controlled response.

use std::collections::HashSet;
use std::sync::LazyLock;

use regex::Regex;
use url::Url;

/// Bodies are searched up to this many bytes; the rest is ignored.
pub const MAX_BODY_BYTES: usize = 2 * 1024 * 1024;
/// One page yields at most this many links, comments or scripts.
pub const MAX_RESULTS: usize = 1_000;
/// A comment or an inline script is shown up to this many characters.
pub const MAX_SNIPPET_CHARS: usize = 400;

static ATTR: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)[\s"'/](?:href|src|action)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+))"#)
        .unwrap_or_else(|_| unreachable!())
});
static HTML_COMMENT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?s)<!--(.*?)-->").unwrap_or_else(|_| unreachable!()));
static SCRIPT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?is)<script\b([^>]*)>(.*?)</script\s*>").unwrap_or_else(|_| unreachable!())
});
static SRC_ATTR: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)(?:^|[\s"'/])src\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+))"#)
        .unwrap_or_else(|_| unreachable!())
});
/// `/* … */` and `// …` comments in script text. A string literal is matched first so a `//`
/// inside one (`"http://…"`) is not read as a comment.
static JS_COMMENT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?s)"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'|`(?:\\.|[^`\\])*`|/\*(.*?)\*/|//([^\n]*)"#,
    )
    .unwrap_or_else(|_| unreachable!())
});

fn bounded(body: &str) -> &str {
    if body.len() <= MAX_BODY_BYTES {
        return body;
    }
    let mut end = MAX_BODY_BYTES;
    while !body.is_char_boundary(end) {
        end -= 1;
    }
    &body[..end]
}

fn snippet(text: &str) -> String {
    let flat: String = text
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .filter(|c| !c.is_control())
        .collect();
    match flat.char_indices().nth(MAX_SNIPPET_CHARS) {
        Some((at, _)) => format!("{}…", &flat[..at]),
        None => flat,
    }
}

/// One attribute value resolved against `base` as a browser would: tabs and line breaks
/// removed, `&amp;` read as `&`, the fragment dropped. `None` for anything but an http(s) URL.
#[must_use]
pub fn resolve(base: &Url, value: &str) -> Option<String> {
    let v: String = value
        .chars()
        .filter(|c| !matches!(c, '\t' | '\r' | '\n'))
        .collect();
    let v = v.trim().replace("&amp;", "&");
    if v.is_empty() || v.starts_with('#') {
        return None;
    }
    let mut url = base.join(&v).ok()?;
    if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none() {
        return None;
    }
    url.set_fragment(None);
    Some(url.to_string())
}

fn first_group(c: &regex::Captures<'_>) -> Option<String> {
    c.get(1)
        .or_else(|| c.get(2))
        .or_else(|| c.get(3))
        .map(|m| m.as_str().to_string())
}

/// The absolute http(s) URLs `body` links to (`href`, `src`, `action`), resolved against the
/// response's own URL `base`, in document order without repeats. Empty when `base` is not a URL.
#[must_use]
pub fn links(body: &str, base: &str) -> Vec<String> {
    let Ok(base) = Url::parse(base) else {
        return Vec::new();
    };
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for c in ATTR.captures_iter(bounded(body)) {
        if out.len() >= MAX_RESULTS {
            break;
        }
        if let Some(abs) = first_group(&c).and_then(|v| resolve(&base, &v))
            && seen.insert(abs.clone())
        {
            out.push(abs);
        }
    }
    out
}

/// Where a comment was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommentKind {
    Html,
    Script,
}

impl CommentKind {
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Html => "HTML",
            Self::Script => "Script",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Comment {
    pub kind: CommentKind,
    /// The comment's words, whitespace folded, control characters removed, cut when long.
    pub text: String,
}

/// The comments in `body`: HTML `<!-- -->` comments, then `//` and `/* */` comments inside
/// inline `<script>` blocks. A body that is a script itself (no `<script>` tag but a
/// JavaScript content type, `script_body`) is read as script throughout. Empty comments are
/// left out.
#[must_use]
pub fn comments(body: &str, script_body: bool) -> Vec<Comment> {
    let body = bounded(body);
    let mut out = Vec::new();
    let push = |kind: CommentKind, raw: &str, out: &mut Vec<Comment>| {
        let text = snippet(raw);
        if !text.is_empty() && out.len() < MAX_RESULTS {
            out.push(Comment { kind, text });
        }
    };
    if script_body {
        for c in JS_COMMENT.captures_iter(body) {
            if let Some(m) = c.get(1).or_else(|| c.get(2)) {
                push(CommentKind::Script, m.as_str(), &mut out);
            }
        }
        return out;
    }
    for c in HTML_COMMENT.captures_iter(body) {
        if let Some(m) = c.get(1) {
            push(CommentKind::Html, m.as_str(), &mut out);
        }
    }
    for s in SCRIPT.captures_iter(body) {
        let Some(code) = s.get(2) else { continue };
        for c in JS_COMMENT.captures_iter(code.as_str()) {
            if let Some(m) = c.get(1).or_else(|| c.get(2)) {
                push(CommentKind::Script, m.as_str(), &mut out);
            }
        }
    }
    out
}

/// A script a page runs: loaded from a URL, or written inline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Script {
    /// `<script src>`, resolved against the page's URL.
    External(String),
    /// The text of an inline `<script>`, folded and cut like a comment.
    Inline(String),
}

/// The scripts of `body`, in document order: each `<script src>` (resolved against `base`) and
/// each non-empty inline `<script>` block.
#[must_use]
pub fn scripts(body: &str, base: &str) -> Vec<Script> {
    let base = Url::parse(base).ok();
    let mut out = Vec::new();
    for (src, code) in script_blocks(bounded(body)) {
        if out.len() >= MAX_RESULTS {
            break;
        }
        if let Some(src) = src {
            let resolved = base.as_ref().and_then(|b| resolve(b, &src));
            out.push(Script::External(resolved.unwrap_or_else(|| snippet(&src))));
            continue;
        }
        let code = snippet(code);
        if !code.is_empty() {
            out.push(Script::Inline(code));
        }
    }
    out
}

/// Each `<script>` block of `body`, in document order: its `src` attribute when it has one,
/// and the whole text written inside it.
pub(crate) fn script_blocks(body: &str) -> impl Iterator<Item = (Option<String>, &str)> {
    SCRIPT.captures_iter(body).map(|s| {
        let attrs = s.get(1).map_or("", |m| m.as_str());
        let src = SRC_ATTR.captures(attrs).and_then(|c| first_group(&c));
        (src, s.get(2).map_or("", |m| m.as_str()))
    })
}

/// `url` without its fragment and with a bare origin's path as `/`, for comparing.
fn normalized(url: &str) -> Option<String> {
    let mut u = Url::parse(url).ok()?;
    u.set_fragment(None);
    Some(u.to_string())
}

/// Whether the response `body` at `base` links to `target` (the same URL once resolved, the
/// query included and the fragment ignored).
#[must_use]
pub fn references(body: &str, base: &str, target: &str) -> bool {
    let Some(want) = normalized(target) else {
        return false;
    };
    links(body, base).contains(&want)
}

#[cfg(test)]
mod tests {
    use super::*;

    const PAGE: &str = r#"<html><head><title>Shop</title>
<!-- TODO: remove debug=1 before launch -->
<script src="/static/app.js"></script>
<script>
  // load the cart
  var api = "http://api.shop.test/v1"; /* keep in sync
     with the backend */
</script>
</head><body>
<a href="/cart?x=1&amp;y=2#top">Cart</a>
<a href='https://other.test/'>Out</a>
<a href=javascript:alert(1)>No</a>
<a href="mailto:a@b.test">Mail</a>
<form action="login"><img src="//cdn.shop.test/logo.png"></form>
<a href="/cart?x=1&y=2">Again</a>
</body></html>"#;

    #[test]
    fn links_resolve_against_the_page_and_skip_non_web_targets() {
        let found = links(PAGE, "https://shop.test/shop/index.html");
        assert_eq!(
            found,
            vec![
                "https://shop.test/static/app.js",
                "https://shop.test/cart?x=1&y=2",
                "https://other.test/",
                "https://shop.test/shop/login",
                "https://cdn.shop.test/logo.png",
            ]
        );
    }

    #[test]
    fn a_base_that_is_not_a_url_yields_nothing() {
        assert!(links(PAGE, "not a url").is_empty());
    }

    #[test]
    fn comments_come_from_html_and_inline_scripts_not_from_strings() {
        let found = comments(PAGE, false);
        let texts: Vec<(&str, &str)> = found
            .iter()
            .map(|c| (c.kind.label(), c.text.as_str()))
            .collect();
        assert_eq!(
            texts,
            vec![
                ("HTML", "TODO: remove debug=1 before launch"),
                ("Script", "load the cart"),
                ("Script", "keep in sync with the backend"),
            ]
        );
    }

    #[test]
    fn a_script_body_is_read_as_script_throughout() {
        let js = "let u = 'a//b'; // real\n/* block */";
        let texts: Vec<String> = comments(js, true).into_iter().map(|c| c.text).collect();
        assert_eq!(texts, vec!["real", "block"]);
    }

    #[test]
    fn comment_text_loses_control_characters_and_is_cut() {
        let long = format!("<!-- a\u{1b}[2Jb {} -->", "x".repeat(MAX_SNIPPET_CHARS * 2));
        let c = &comments(&long, false)[0];
        assert!(!c.text.chars().any(char::is_control), "{:?}", c.text);
        assert!(c.text.ends_with('…'));
        assert_eq!(c.text.chars().count(), MAX_SNIPPET_CHARS + 1);
    }

    #[test]
    fn scripts_list_sources_and_inline_blocks_in_order() {
        let found = scripts(PAGE, "https://shop.test/shop/");
        assert_eq!(found.len(), 2);
        assert_eq!(
            found[0],
            Script::External("https://shop.test/static/app.js".to_string())
        );
        match &found[1] {
            Script::Inline(code) => assert!(code.starts_with("// load the cart"), "{code}"),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn references_match_the_resolved_url_without_fragment() {
        let base = "https://shop.test/shop/index.html";
        assert!(references(PAGE, base, "https://shop.test/cart?x=1&y=2"));
        assert!(references(
            PAGE,
            base,
            "https://shop.test/cart?x=1&y=2#frag"
        ));
        assert!(!references(PAGE, base, "https://shop.test/cart"));
        assert!(!references(PAGE, base, "garbage"));
    }

    #[test]
    fn a_huge_body_is_cut_on_a_character_boundary() {
        let body = format!("{}é<a href=\"/x\">", "a".repeat(MAX_BODY_BYTES - 1));
        assert!(links(&body, "https://shop.test/").is_empty());
    }
}

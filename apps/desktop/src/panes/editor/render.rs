//! The message editor's Render view. Weft draws pictures but has no HTML engine, and running
//! a recorded page's markup or scripts inside the app is exactly what must not happen. So:
//! - a picture response (PNG, JPEG, GIF, WebP) is drawn as the picture, from its bytes;
//! - an HTML response is shown as a text outline: its title, headings, links, forms and their
//!   fields, pictures by their alt text, and its visible text, with scripts, styles and
//!   comments left out. Nothing in it is fetched, run or styled;
//! - anything else has no render (the Raw view shows it). To see a page as a browser draws it,
//!   use the message menu's Open response in browser, which serves it sandboxed through the
//!   proxy (`penta_proxy::show`).

use std::sync::LazyLock;

use regex::Regex;

use super::convert::html_decode;

/// What the Render view draws for a response.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Render {
    Picture,
    Outline(Vec<Line>),
    None,
}

/// One line of an HTML outline.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Line {
    Title(String),
    Heading(u8, String),
    Text(String),
    Link {
        text: String,
        href: String,
    },
    Form {
        method: String,
        action: String,
    },
    Field {
        kind: String,
        name: String,
        value: String,
    },
    Image {
        alt: String,
        src: String,
    },
}

/// Lines an outline shows at most.
pub const MAX_LINES: usize = 2_000;
/// Characters one line keeps.
const MAX_LINE_CHARS: usize = 300;

/// The Render view for a response with `content_type` and `body`.
pub fn decide(content_type: &str, body: &[u8]) -> Render {
    let ct = content_type.to_ascii_lowercase();
    if picture_type(&ct, body) {
        return Render::Picture;
    }
    if ct.starts_with("text/html") || ct.starts_with("application/xhtml") {
        return Render::Outline(outline(&String::from_utf8_lossy(body)));
    }
    Render::None
}

/// A picture by its type, confirmed by its first bytes (a mislabelled body is not drawn).
fn picture_type(ct: &str, body: &[u8]) -> bool {
    let magic = body.starts_with(b"\x89PNG\r\n\x1a\n")
        || body.starts_with(b"\xff\xd8\xff")
        || body.starts_with(b"GIF87a")
        || body.starts_with(b"GIF89a")
        || (body.len() > 12 && &body[..4] == b"RIFF" && &body[8..12] == b"WEBP");
    ct.starts_with("image/") && magic
}

static DROP: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?is)<!--.*?-->|<script\b.*?</script\s*>|<style\b.*?</style\s*>|<template\b.*?</template\s*>|<noscript\b.*?</noscript\s*>")
        .unwrap_or_else(|_| unreachable!())
});
static TAG: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?s)<(/?)([a-zA-Z][a-zA-Z0-9]*)([^>]*)>").unwrap_or_else(|_| unreachable!())
});
static ATTR: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)([a-z-]+)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+))"#)
        .unwrap_or_else(|_| unreachable!())
});

fn clean(text: &str) -> String {
    let decoded = html_decode(text);
    let flat: String = decoded
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .filter(|c| !c.is_control())
        .collect();
    match flat.char_indices().nth(MAX_LINE_CHARS) {
        Some((at, _)) => format!("{}…", &flat[..at]),
        None => flat,
    }
}

fn attr(attrs: &str, name: &str) -> String {
    ATTR.captures_iter(attrs)
        .find(|c| {
            c.get(1)
                .is_some_and(|m| m.as_str().eq_ignore_ascii_case(name))
        })
        .and_then(|c| c.get(2).or_else(|| c.get(3)).or_else(|| c.get(4)))
        .map(|m| clean(m.as_str()))
        .unwrap_or_default()
}

/// What is open while the outline walks the page.
enum Open {
    None,
    Title(String),
    Heading(u8, String),
    Link(String, String),
}

/// The outline of an HTML page, in document order.
pub fn outline(html: &str) -> Vec<Line> {
    let html = DROP.replace_all(html, " ");
    let mut out = Vec::new();
    let mut open = Open::None;
    let mut text = String::new();
    let mut at = 0;
    let flush = |text: &mut String, out: &mut Vec<Line>| {
        let t = clean(text);
        if !t.is_empty() {
            out.push(Line::Text(t));
        }
        text.clear();
    };
    for c in TAG.captures_iter(&html) {
        if out.len() >= MAX_LINES {
            break;
        }
        let Some(whole) = c.get(0) else { continue };
        let between = &html[at..whole.start()];
        at = whole.end();
        match &mut open {
            Open::Title(t) | Open::Heading(_, t) | Open::Link(_, t) => t.push_str(between),
            Open::None => text.push_str(between),
        }
        let closing = c.get(1).is_some_and(|m| !m.as_str().is_empty());
        let name = c
            .get(2)
            .map_or(String::new(), |m| m.as_str().to_ascii_lowercase());
        let attrs = c.get(3).map_or("", |m| m.as_str());
        let level = match name.as_str() {
            "h1" | "h2" | "h3" | "h4" | "h5" | "h6" => name[1..].parse::<u8>().ok(),
            _ => None,
        };
        if closing {
            let done = match (&open, name.as_str()) {
                (Open::Title(t), "title") => Some(Line::Title(clean(t))),
                (Open::Heading(l, t), _) if level == Some(*l) => Some(Line::Heading(*l, clean(t))),
                (Open::Link(href, t), "a") => Some(Line::Link {
                    text: clean(t),
                    href: href.clone(),
                }),
                _ => None,
            };
            if let Some(line) = done {
                if !matches!(&line, Line::Title(t) | Line::Heading(_, t) if t.is_empty()) {
                    out.push(line);
                }
                open = Open::None;
            } else if matches!(
                name.as_str(),
                "p" | "div" | "li" | "tr" | "section" | "article"
            ) {
                flush(&mut text, &mut out);
            }
            continue;
        }
        if !matches!(open, Open::None) {
            continue;
        }
        match name.as_str() {
            "title" => {
                flush(&mut text, &mut out);
                open = Open::Title(String::new());
            }
            "a" => {
                flush(&mut text, &mut out);
                open = Open::Link(attr(attrs, "href"), String::new());
            }
            "form" => {
                flush(&mut text, &mut out);
                let method = attr(attrs, "method");
                out.push(Line::Form {
                    method: if method.is_empty() {
                        "GET".to_string()
                    } else {
                        method.to_ascii_uppercase()
                    },
                    action: attr(attrs, "action"),
                });
            }
            "input" | "select" | "textarea" | "button" => {
                flush(&mut text, &mut out);
                let kind = match name.as_str() {
                    "input" => {
                        let k = attr(attrs, "type");
                        if k.is_empty() {
                            "text".to_string()
                        } else {
                            k.to_ascii_lowercase()
                        }
                    }
                    other => other.to_string(),
                };
                out.push(Line::Field {
                    kind,
                    name: attr(attrs, "name"),
                    value: attr(attrs, "value"),
                });
            }
            "img" => {
                flush(&mut text, &mut out);
                out.push(Line::Image {
                    alt: attr(attrs, "alt"),
                    src: attr(attrs, "src"),
                });
            }
            "br" | "p" | "div" | "li" | "tr" | "td" | "th" | "section" | "article" | "header"
            | "footer" | "nav" | "main" => flush(&mut text, &mut out),
            _ => {
                if let Some(l) = level {
                    flush(&mut text, &mut out);
                    open = Open::Heading(l, String::new());
                }
            }
        }
    }
    text.push_str(&html[at.min(html.len())..]);
    flush(&mut text, &mut out);
    out.truncate(MAX_LINES);
    out
}

/// One outline line as the view writes it.
pub fn line_text(line: &Line) -> String {
    match line {
        Line::Title(t) => format!("Title: {t}"),
        Line::Heading(l, t) => format!("{} {t}", "#".repeat(usize::from(*l))),
        Line::Text(t) => t.clone(),
        Line::Link { text, href } if text.is_empty() => format!("Link: {href}"),
        Line::Link { text, href } => format!("Link: {text} ({href})"),
        Line::Form { method, action } => format!("Form: {method} {action}"),
        Line::Field { kind, name, value } if value.is_empty() => format!("  Field {kind}: {name}"),
        Line::Field { kind, name, value } => format!("  Field {kind}: {name} = {value}"),
        Line::Image { alt, src } if alt.is_empty() => format!("Picture: {src}"),
        Line::Image { alt, src } => format!("Picture: {alt} ({src})"),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn pictures_need_both_the_type_and_the_bytes() {
        let png = b"\x89PNG\r\n\x1a\n rest";
        assert_eq!(decide("image/png", png), Render::Picture);
        assert_eq!(decide("image/png", b"<svg/>"), Render::None);
        assert_eq!(decide("text/plain", png), Render::None);
        assert_eq!(decide("application/json", b"{}"), Render::None);
    }

    #[test]
    fn an_html_page_outlines_without_scripts_styles_or_comments() {
        let page = r#"<html><head><title>Shop &amp; Co</title><style>p{color:red}</style>
<script>alert("x")</script></head><body><!-- secret -->
<h1>Welcome</h1><p>Hello <b>you</b>.</p>
<a href="/cart">Your cart</a>
<form method="post" action="/login"><input name="user"><input type="password" name="pw">
<button>Go</button></form><img src="/logo.png" alt="Logo"></body></html>"#;
        let lines: Vec<String> = outline(page).iter().map(line_text).collect();
        assert_eq!(
            lines,
            vec![
                "Title: Shop & Co",
                "# Welcome",
                "Hello you.",
                "Link: Your cart (/cart)",
                "Form: POST /login",
                "  Field text: user",
                "  Field password: pw",
                "  Field button: ",
                "Go",
                "Picture: Logo (/logo.png)",
            ]
        );
        assert!(
            !lines
                .iter()
                .any(|l| l.contains("alert") || l.contains("secret") || l.contains("color"))
        );
    }

    #[test]
    fn outline_text_has_no_control_characters() {
        let lines = outline("<p>a\u{1b}[31mred\u{7}</p>");
        assert_eq!(lines, vec![Line::Text("a[31mred".to_string())]);
    }

    #[test]
    fn decide_reads_html_by_type() {
        match decide("text/html; charset=utf-8", b"<h2>Hi</h2>") {
            Render::Outline(lines) => assert_eq!(lines, vec![Line::Heading(2, "Hi".to_string())]),
            other => panic!("{other:?}"),
        }
    }
}

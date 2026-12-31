//! A tolerant XML tokenizer that keeps the byte offsets of what it reads: the audit writes into
//! those offsets and the WSDL import builds its tree from them. It reads no DTD and resolves no
//! external entity; a `<!DOCTYPE` is only reported.

use std::ops::Range;

/// One attribute of a start tag; `value` is the range between the quotes.
pub(crate) struct Attr {
    pub(crate) name: Range<usize>,
    pub(crate) value: Range<usize>,
    pub(crate) quote: u8,
}

pub(crate) enum Token {
    Start {
        name: Range<usize>,
        attrs: Vec<Attr>,
        /// `<a/>`: no end tag follows.
        empty: bool,
    },
    End,
    /// Character data with the white space around it left out; never blank.
    Text(Range<usize>),
    Cdata(Range<usize>),
    Doctype,
}

/// Where `needle` first is in `hay` from `from` on.
pub(crate) fn find(hay: &[u8], from: usize, needle: &[u8]) -> Option<usize> {
    hay.get(from..)?
        .windows(needle.len())
        .position(|window| window == needle)
        .map(|at| from + at)
}

fn is_name_end(byte: u8) -> bool {
    byte.is_ascii_whitespace() || matches!(byte, b'/' | b'>' | b'=' | b'<' | b'"' | b'\'')
}

fn skip_space(b: &[u8], mut at: usize) -> usize {
    while b.get(at).is_some_and(u8::is_ascii_whitespace) {
        at += 1;
    }
    at
}

/// Reads `body` from the start; stops at the first thing that is not XML.
pub(crate) struct Tokens<'a> {
    body: &'a [u8],
    at: usize,
}

impl<'a> Tokens<'a> {
    pub(crate) const fn new(body: &'a [u8]) -> Self {
        Self { body, at: 0 }
    }

    /// Whether all of it was read.
    pub(crate) fn finished(&self) -> bool {
        self.at >= self.body.len()
    }

    /// The start tag whose `<` is at `self.at`.
    fn start_tag(&mut self) -> Option<Token> {
        let b = self.body;
        let from = self.at + 1;
        let mut at = from;
        while b.get(at).is_some_and(|&c| !is_name_end(c)) {
            at += 1;
        }
        if at == from {
            return None;
        }
        let name = from..at;
        let mut attrs = Vec::new();
        loop {
            at = skip_space(b, at);
            match *b.get(at)? {
                b'>' => {
                    self.at = at + 1;
                    return Some(Token::Start {
                        name,
                        attrs,
                        empty: false,
                    });
                }
                b'/' if b.get(at + 1) == Some(&b'>') => {
                    self.at = at + 2;
                    return Some(Token::Start {
                        name,
                        attrs,
                        empty: true,
                    });
                }
                _ => {}
            }
            let start = at;
            while b.get(at).is_some_and(|&c| !is_name_end(c)) {
                at += 1;
            }
            let attr = start..at;
            at = skip_space(b, at);
            if attr.is_empty() || b.get(at) != Some(&b'=') {
                return None;
            }
            at = skip_space(b, at + 1);
            let quote = *b.get(at)?;
            if quote != b'"' && quote != b'\'' {
                return None;
            }
            let end = find(b, at + 1, &[quote])?;
            attrs.push(Attr {
                name: attr,
                value: at + 1..end,
                quote,
            });
            at = end + 1;
        }
    }

    /// The end of a `<!DOCTYPE`, its internal subset included.
    fn doctype(&mut self) -> Option<Token> {
        let mut depth = 0_usize;
        while let Some(&c) = self.body.get(self.at) {
            self.at += 1;
            match c {
                b'[' => depth += 1,
                b']' => depth = depth.saturating_sub(1),
                b'>' if depth == 0 => break,
                _ => {}
            }
        }
        Some(Token::Doctype)
    }
}

impl Iterator for Tokens<'_> {
    type Item = Token;

    fn next(&mut self) -> Option<Token> {
        let b = self.body;
        loop {
            if self.at >= b.len() {
                return None;
            }
            if b[self.at] != b'<' {
                let end = find(b, self.at, b"<").unwrap_or(b.len());
                let text = &b[self.at..end];
                let from = self.at + (text.len() - text.trim_ascii_start().len());
                let to = self.at + text.trim_ascii_end().len();
                self.at = end;
                if from < to {
                    return Some(Token::Text(from..to));
                }
                continue;
            }
            let rest = &b[self.at..];
            if rest.starts_with(b"<!--") {
                self.at = find(b, self.at + 4, b"-->")? + 3;
            } else if rest.starts_with(b"<![CDATA[") {
                let from = self.at + 9;
                let to = find(b, from, b"]]>")?;
                self.at = to + 3;
                return Some(Token::Cdata(from..to));
            } else if rest.starts_with(b"<!") {
                return self.doctype();
            } else if rest.starts_with(b"<?") {
                self.at = find(b, self.at + 2, b"?>")? + 2;
            } else if rest.starts_with(b"</") {
                self.at = find(b, self.at + 2, b">")? + 1;
                return Some(Token::End);
            } else {
                return self.start_tag();
            }
        }
    }
}

/// `text` with the five predefined entities and character references read; any other entity
/// stays as written.
pub(crate) fn decode_entities(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find('&') {
        out.push_str(&rest[..at]);
        rest = &rest[at..];
        // The longest reference read here is `&#x10FFFF;`.
        let found = rest
            .bytes()
            .take(12)
            .position(|c| c == b';')
            .and_then(|end| {
                let read = match &rest[1..end] {
                    "amp" => Some('&'),
                    "lt" => Some('<'),
                    "gt" => Some('>'),
                    "quot" => Some('"'),
                    "apos" => Some('\''),
                    name => name
                        .strip_prefix("#x")
                        .map(|hex| u32::from_str_radix(hex, 16))
                        .or_else(|| name.strip_prefix('#').map(str::parse::<u32>))
                        .and_then(Result::ok)
                        .and_then(char::from_u32),
                };
                read.map(|c| (c, end + 1))
            });
        match found {
            Some((c, length)) => {
                out.push(c);
                rest = &rest[length..];
            }
            None => {
                out.push('&');
                rest = &rest[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

/// `text` as character data.
pub(crate) fn escape_text(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// `text` inside an attribute quoted with `quote`.
pub(crate) fn escape_attr(text: &str, quote: u8) -> String {
    let out = escape_text(text)
        .replace('\r', "&#13;")
        .replace('\n', "&#10;")
        .replace('\t', "&#9;");
    if quote == b'"' {
        out.replace('"', "&quot;")
    } else {
        out.replace('\'', "&apos;")
    }
}

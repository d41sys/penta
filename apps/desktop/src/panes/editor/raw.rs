//! A raw HTTP message taken apart into what the Inspector edits (the start line, headers,
//! query, cookies, body parameters) and put back together, keeping everything it did not touch
//! byte for byte: the line endings, the header order and case, the other parameters' encoding.
//! Whenever the body changes, `Content-Length` follows it.
//!
//! An Inspector edit (set, add or remove a row) writes what a person would type in the raw
//! view: query and form text URL-encoded, a cookie in cookie syntax, a header as one line. An
//! edit that would break that syntax (a line break in a header, a `;` in a cookie value) is
//! refused with the reason ([`Edit`]) rather than changed behind the person's back.
//!
//! With conversion tags on ([`Raw::with_tags`]) a tag is one piece of text: nothing is split
//! inside it, and it is read and written as it is typed while the text round it is encoded.

use std::borrow::Cow;
use std::sync::Arc;

use proxy::tags::{self, Piece, Place};

use super::convert::{url_decode, url_encode};
use crate::http_text::crlf_body;

/// Why an Inspector edit was not made, in words for the person who typed it.
pub type Refused = &'static str;

/// An Inspector edit: the rewritten message, or why it was refused.
pub type Edit = Result<Raw, Refused>;

pub const LINE_BREAK: Refused = "editor.refused.line_break";
pub const HEADER_NAME: Refused = "editor.refused.header_name";
pub const COOKIE_NAME: Refused = "editor.refused.cookie_name";
pub const COOKIE_VALUE: Refused = "editor.refused.cookie_value";
pub const NO_NAME: Refused = "editor.refused.no_name";
pub const PART_NAME: Refused = "editor.refused.part_name";
pub const PART_BOUNDARY: Refused = "editor.refused.part_boundary";
pub const FILE_PART: Refused = "editor.refused.file_part";
pub const NO_CLOSE: Refused = "editor.refused.no_close";
pub const NOT_OBJECT: Refused = "editor.refused.not_object";
pub const NO_PARAMS: Refused = "editor.refused.no_params";

fn has_line_break(text: &str) -> bool {
    text.contains(['\r', '\n'])
}

/// A message split at its first blank line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Raw {
    pub start: String,
    /// Every head line after the start line exactly as written: malformed lines, folded
    /// continuations and repeated headers included. An edit rewrites only the line it edits.
    lines: Vec<String>,
    pub body: String,
    /// The line ending the head uses: `\r\n` or `\n`.
    pub eol: &'static str,
    /// The body's length when parsed: `Content-Length` is rewritten only when it changes.
    parsed_len: usize,
    /// Whether its conversion tags run ([`proxy::tags`]).
    tags: bool,
    /// With tags, the body when parsed: an edit may change the length it is sent with and not
    /// the one it is typed with.
    parsed: Option<Arc<str>>,
}

/// A head line's header name and value (trimmed), or `None` for a line that is not a header:
/// one without a colon, or a folded continuation (it starts with a space or a tab).
pub(super) fn header_field(line: &str) -> Option<(&str, &str)> {
    if line.starts_with([' ', '\t']) {
        return None;
    }
    let (n, v) = line.split_once(':')?;
    let n = n.trim();
    (!n.is_empty()).then(|| (n, v.trim()))
}

impl Raw {
    /// Split `text` at whichever blank line comes first (`\r\n\r\n` or `\n\n`); the head's
    /// line ending is the one its first line break uses, so an LF head keeps a CRLF body
    /// (a multipart one) whole.
    pub fn parse(text: &str) -> Raw {
        Raw::with_tags(text, false)
    }

    /// [`Raw::parse`] of a text whose conversion tags run or not.
    pub fn with_tags(text: &str, tags: bool) -> Raw {
        let crlf = text.find("\r\n\r\n");
        let lf = text.find("\n\n");
        let (head, body, blank) = match (crlf, lf) {
            (Some(c), Some(l)) if c < l => (&text[..c], &text[c + 4..], "\r\n"),
            (_, Some(l)) => (&text[..l], &text[l + 2..], "\n"),
            (Some(c), None) => (&text[..c], &text[c + 4..], "\r\n"),
            (None, None) => (text, "", "\r\n"),
        };
        let shape = shape(head, tags);
        let eol = match shape.find('\n') {
            Some(at) if shape[..at].ends_with('\r') => "\r\n",
            Some(_) => "\n",
            None => blank,
        };
        let mut at = 0;
        let mut parts = shape.split(eol).map(|line| {
            let from = at;
            at += line.len() + eol.len();
            head[from..from + line.len()].to_string()
        });
        Raw {
            start: parts.next().unwrap_or_default(),
            lines: parts.collect(),
            body: body.to_string(),
            eol,
            parsed_len: body.len(),
            tags,
            parsed: tags.then(|| Arc::from(body)),
        }
    }

    /// `text` of this message with its tags covered, for finding what parts it.
    fn shape<'a>(&self, text: &'a str) -> Cow<'a, str> {
        shape(text, self.tags)
    }

    /// `text` with `change` made to all but what is written for the tags.
    fn round_tags(&self, text: &str, change: impl Fn(&str) -> String) -> String {
        if !self.tags {
            return change(text);
        }
        tags::pieces(text)
            .into_iter()
            .map(|(tag, piece)| match tag {
                true => Cow::Borrowed(piece),
                false => Cow::Owned(change(piece)),
            })
            .collect()
    }

    /// `text`, which tags are read in, as it is typed: what is written for them as it is and the
    /// plain text decoded, with each `<@` that decoding made written so that it starts no tag.
    fn read_round_tags(text: &str, decode: impl Fn(&str) -> Option<String>) -> Option<String> {
        let mut out = String::with_capacity(text.len());
        // Whether the last piece is a `<@` or `</@` that the next may make a tag of.
        let mut started = false;
        for (tag, piece) in tags::pieces(text) {
            if tag {
                out.push_str(piece);
                started = matches!(piece, "<@" | "</@");
                continue;
            }
            let plain = decode(piece)?;
            let named = piece.starts_with(|c: char| c.is_ascii_alphabetic());
            if started && !named && plain.starts_with(|c: char| c.is_ascii_alphabetic() || c == '@')
            {
                out.push('@');
            }
            out.push_str(&tags::escape(&plain));
            started = false;
        }
        Some(out)
    }

    /// A query or form value as a person reads it.
    fn form_read(&self, text: &str) -> String {
        if !self.tags {
            return form_decode(text);
        }
        Self::read_round_tags(text, |plain| Some(form_decode(plain)))
            .unwrap_or_else(|| text.to_string())
    }

    /// A value typed into the Inspector, written into a query or form.
    fn form_written(&self, text: &str) -> String {
        self.round_tags(text, |plain| url_encode(plain, true))
    }

    /// A JSON string of the body as a person reads it; as written when it is none.
    fn json_read(&self, raw: &str) -> String {
        if !self.tags {
            return json_unquote(raw);
        }
        let Some(inner) = raw.strip_prefix('"').and_then(|r| r.strip_suffix('"')) else {
            return raw.to_string();
        };
        Self::read_round_tags(inner, |plain| {
            serde_json::from_str(&format!("\"{plain}\"")).ok()
        })
        .unwrap_or_else(|| raw.to_string())
    }

    /// `text` as a JSON string of the body.
    fn json_written(&self, text: &str) -> String {
        let inner = self.round_tags(text, |plain| {
            let quoted = json_string(plain);
            quoted[1..quoted.len() - 1].to_string()
        });
        format!("\"{inner}\"")
    }

    /// Whether `text` reads as JSON, a whole tag in it standing for a value or for part of a
    /// string.
    fn reads_as_json(&self, text: &str) -> bool {
        let filled: String = if self.tags {
            tags::pieces(text)
                .into_iter()
                .map(|(tag, piece)| match tag && piece.ends_with('>') {
                    true => "1",
                    false => piece,
                })
                .collect()
        } else {
            text.to_string()
        };
        serde_json::from_str::<serde_json::Value>(&filled).is_ok()
    }

    /// `text` without the characters `is` holds of, but those in a tag.
    fn without(&self, text: &str, is: fn(char) -> bool) -> String {
        let shape = self.shape(text);
        text.char_indices()
            .filter(|&(at, c)| !is(c) || shape.as_bytes()[at] != text.as_bytes()[at])
            .map(|(_, c)| c)
            .collect()
    }

    /// The target's path and query (`/a?b=1` gives `("/a", Some("b=1"))`).
    fn split_target<'a>(&self, target: &'a str) -> (&'a str, Option<&'a str>) {
        match self.shape(target).find('?') {
            Some(at) => (&target[..at], Some(&target[at + 1..])),
            None => (target, None),
        }
    }

    /// The length the body is sent with when an edit changed it: what its tags make, with the
    /// line breaks of a request sent as it is typed. `None` when that length did not change, so
    /// that one written wrong on purpose stays, and when a tag cannot run, so that it is unknown.
    fn new_length(&self) -> Option<usize> {
        let Some(parsed) = &self.parsed else {
            return (self.body.len() != self.parsed_len).then_some(self.body.len());
        };
        if **parsed == *self.body {
            return None;
        }
        let sent = |body: &str| {
            let made = tags::expand(&[Piece::Text(&crlf_body(body))], Place::Body).ok()?;
            Some(made.bytes.len())
        };
        let new = sent(&self.body)?;
        (sent(parsed) != Some(new)).then_some(new)
    }

    /// The message as text: the head lines as they are and, when the body's length changed
    /// (and it is not chunked), every `Content-Length` set to it, or one added for a
    /// non-empty body that had none.
    pub fn to_text(&self) -> String {
        let chunked = self
            .header("transfer-encoding")
            .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));
        let len = (!chunked)
            .then(|| self.new_length())
            .flatten()
            .map(|len| len.to_string());
        let mut text = String::with_capacity(
            self.start.len()
                + self.lines.iter().map(|l| l.len() + 2).sum::<usize>()
                + self.body.len()
                + 32,
        );
        text.push_str(&self.start);
        let mut found = false;
        for line in &self.lines {
            text.push_str(self.eol);
            match (&len, header_field(line)) {
                (Some(len), Some((n, v))) if n.eq_ignore_ascii_case("content-length") => {
                    found = true;
                    // One a tag makes is the tag's.
                    if self.tags && tags::names_tag(v) {
                        text.push_str(line);
                        continue;
                    }
                    text.push_str(n);
                    text.push_str(": ");
                    text.push_str(len);
                }
                _ => text.push_str(line),
            }
        }
        if let Some(len) = len.filter(|_| !found && !self.body.is_empty()) {
            text.push_str(self.eol);
            text.push_str("Content-Length: ");
            text.push_str(&len);
        }
        text.push_str(self.eol);
        text.push_str(self.eol);
        text.push_str(&self.body);
        text
    }

    /// The header lines' names and values, in order (lines that are not headers left out).
    pub fn headers(&self) -> Vec<(&str, &str)> {
        self.lines.iter().filter_map(|l| header_field(l)).collect()
    }

    /// The index in `lines` of header `index` (as [`Raw::headers`] counts them).
    fn line_of(&self, index: usize) -> Option<usize> {
        self.lines
            .iter()
            .enumerate()
            .filter(|(_, l)| header_field(l).is_some())
            .nth(index)
            .map(|(i, _)| i)
    }

    pub fn header(&self, name: &str) -> Option<&str> {
        self.lines
            .iter()
            .filter_map(|l| header_field(l))
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v)
    }

    /// Set the first `name` header's value (its line rewritten, the name kept as written), or
    /// add the header at the end.
    pub fn set_header(&mut self, name: &str, value: String) {
        let at = self
            .lines
            .iter()
            .position(|l| header_field(l).is_some_and(|(n, _)| n.eq_ignore_ascii_case(name)));
        match at {
            Some(i) => {
                let written = header_field(&self.lines[i])
                    .map_or(name, |(n, _)| n)
                    .to_string();
                self.lines[i] = format!("{written}: {value}");
            }
            None => self.lines.push(format!("{name}: {value}")),
        }
    }

    pub fn remove_header(&mut self, name: &str) {
        self.lines
            .retain(|l| !header_field(l).is_some_and(|(n, _)| n.eq_ignore_ascii_case(name)));
    }

    fn is_cookie_line(line: &str) -> bool {
        header_field(line).is_some_and(|(n, _)| n.eq_ignore_ascii_case("cookie"))
    }

    /// Rewrite header `index`'s name or value; the other half of the line stays as written.
    fn set_header_at(&mut self, index: usize, which: Field, text: &str) {
        let Some(i) = self.line_of(index) else { return };
        let line = &self.lines[i];
        let Some(colon) = line.find(':') else { return };
        self.lines[i] = match which {
            Field::Name => format!("{text}{}", &line[colon..]),
            Field::Value => format!("{}: {text}", &line[..colon]),
        };
    }

    /// The request line's method, target and version.
    pub fn request_line(&self) -> (&str, &str, &str) {
        let shape = self.shape(&self.start);
        let mut at = 0;
        let mut parts = shape.splitn(3, ' ').map(|part| {
            let from = at;
            at += part.len() + 1;
            &self.start[from..from + part.len()]
        });
        (
            parts.next().unwrap_or_default(),
            parts.next().unwrap_or_default(),
            parts.next().unwrap_or_default(),
        )
    }

    pub fn set_request_line(&mut self, method: &str, target: &str, version: &str) {
        self.start = [method, target, version]
            .into_iter()
            .filter(|p| !p.is_empty())
            .collect::<Vec<_>>()
            .join(" ");
    }

    fn content_type(&self) -> String {
        self.header("content-type")
            .unwrap_or_default()
            .to_ascii_lowercase()
    }
}

/// `text` with its tags covered when they run, else as it is.
fn shape(text: &str, tags: bool) -> Cow<'_, str> {
    if tags {
        tags::masked(text)
    } else {
        Cow::Borrowed(text)
    }
}

/// One non-empty `name=value` segment of a query or a form, as written: its span in the text
/// and where its `=` is (a segment may have none).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Seg {
    start: usize,
    end: usize,
    eq: Option<usize>,
}

impl Seg {
    fn name(self, text: &str) -> &str {
        &text[self.start..self.eq.unwrap_or(self.end)]
    }

    fn value(self, text: &str) -> &str {
        self.eq.map_or("", |e| &text[e + 1..self.end])
    }
}

/// `a=1&b=2` split at `&`; empty segments are skipped.
fn segs(text: &str) -> Vec<Seg> {
    let mut out = Vec::new();
    let mut start = 0;
    for part in text.split('&') {
        let end = start + part.len();
        if !part.is_empty() {
            out.push(Seg {
                start,
                end,
                eq: part.find('=').map(|e| start + e),
            });
        }
        start = end + 1;
    }
    out
}

/// The names and values of the segments of `text` in `raw`, decoded for reading.
fn decoded_segs(raw: &Raw, text: &str) -> Vec<(String, String)> {
    segs(&raw.shape(text))
        .into_iter()
        .map(|s| (raw.form_read(s.name(text)), raw.form_read(s.value(text))))
        .collect()
}

/// `text` of `raw` with segment `index`'s name or value replaced by `with`, encoded; a
/// segment written without `=` gains one for its value. The other segments stay as written.
fn set_seg(raw: &Raw, text: &str, index: usize, field: Field, with: &str) -> String {
    let with = &raw.form_written(with);
    let Some(s) = segs(&raw.shape(text)).get(index).copied() else {
        return text.to_string();
    };
    match (field, s.eq) {
        (Field::Name, eq) => splice(text, (s.start, eq.unwrap_or(s.end)), with),
        (Field::Value, Some(eq)) => splice(text, (eq + 1, s.end), with),
        (Field::Value, None) => splice(text, (s.end, s.end), &format!("={with}")),
    }
}

/// `text` of `raw` with `name=value`, encoded, added last.
fn add_seg(raw: &Raw, text: &str, name: &str, value: &str) -> String {
    let (name, value) = (raw.form_written(name), raw.form_written(value));
    let sep = if text.is_empty() || text.ends_with('&') {
        ""
    } else {
        "&"
    };
    format!("{text}{sep}{name}={value}")
}

/// `text` of `raw` without segment `index` and one `&` beside it.
fn remove_seg(raw: &Raw, text: &str, index: usize) -> String {
    let Some(s) = segs(&raw.shape(text)).get(index).copied() else {
        return text.to_string();
    };
    let span = if text[s.end..].starts_with('&') {
        (s.start, s.end + 1)
    } else if s.start > 0 {
        (s.start - 1, s.end)
    } else {
        (s.start, s.end)
    };
    splice(text, span, "")
}

/// A query or form value as a person reads it: `+` is a space, `%XX` decoded; as written when
/// its bytes are not text.
fn form_decode(text: &str) -> String {
    url_decode(&text.replace('+', " ")).unwrap_or_else(|_| text.to_string())
}

/// Which part of a request a parameter row edits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Field {
    Name,
    Value,
}

/// The query parameters of a request, decoded for reading.
pub fn query_params(raw: &Raw) -> Vec<(String, String)> {
    let (_, target, _) = raw.request_line();
    raw.split_target(target)
        .1
        .map(|query| decoded_segs(raw, query))
        .unwrap_or_default()
}

/// The request with its query rewritten by `edit`; a query left empty drops its `?`.
fn with_query(raw: &Raw, edit: impl FnOnce(&str) -> String) -> Raw {
    let mut out = raw.clone();
    let (method, target, version) = raw.request_line();
    let (path, query) = raw.split_target(target);
    let query = edit(query.unwrap_or_default());
    let target = if query.is_empty() {
        path.to_string()
    } else {
        format!("{path}?{query}")
    };
    out.set_request_line(method, &target, version);
    out
}

/// The request with query parameter `index`'s name or value replaced by `text` (encoded).
pub fn set_query_param(raw: &Raw, index: usize, field: Field, text: &str) -> Edit {
    Ok(with_query(raw, |q| set_seg(raw, q, index, field, text)))
}

/// The request with `name=value` (encoded) added as its last query parameter.
pub fn add_query_param(raw: &Raw, name: &str, value: &str) -> Edit {
    Ok(with_query(raw, |q| add_seg(raw, q, name, value)))
}

/// The request without query parameter `index`.
pub fn remove_query_param(raw: &Raw, index: usize) -> Raw {
    with_query(raw, |q| remove_seg(raw, q, index))
}

/// One cookie of a Cookie header: the head line it is on and, in that line, the spans of its
/// name and of its value (when it has `=`), trimmed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Crumb {
    line: usize,
    name: (usize, usize),
    value: Option<(usize, usize)>,
}

impl Crumb {
    /// The span of the whole `name=value`.
    fn entry(self) -> (usize, usize) {
        (self.name.0, self.value.map_or(self.name.1, |v| v.1))
    }
}

fn trim_span(text: &str, (s, e): (usize, usize)) -> (usize, usize) {
    let t = &text[s..e];
    let from = s + (t.len() - t.trim_start().len());
    (from, (s + t.trim_end().len()).max(from))
}

/// The cookies of every Cookie header line, in order.
fn crumbs(raw: &Raw) -> Vec<Crumb> {
    let mut out = Vec::new();
    for (li, line) in raw.lines.iter().enumerate() {
        if !Raw::is_cookie_line(line) {
            continue;
        }
        let line = &*raw.shape(line);
        let Some(colon) = line.find(':') else {
            continue;
        };
        let mut at = colon + 1;
        for part in line[colon + 1..].split(';') {
            let end = at + part.len();
            let (s, e) = trim_span(line, (at, end));
            if s < e {
                out.push(match line[s..e].find('=') {
                    Some(q) => Crumb {
                        line: li,
                        name: trim_span(line, (s, s + q)),
                        value: Some(trim_span(line, (s + q + 1, e))),
                    },
                    None => Crumb {
                        line: li,
                        name: (s, e),
                        value: None,
                    },
                });
            }
            at = end + 1;
        }
    }
    out
}

/// The `name=value` pairs of the Cookie header(s), as written.
pub fn cookies(raw: &Raw) -> Vec<(String, String)> {
    crumbs(raw)
        .into_iter()
        .map(|c| {
            let line = &raw.lines[c.line];
            let value = c.value.map_or("", |v| &line[v.0..v.1]);
            (line[c.name.0..c.name.1].to_string(), value.to_string())
        })
        .collect()
}

/// Whether `text` can be written as the name or value of a cookie of `raw`.
fn cookie_text(raw: &Raw, field: Field, text: &str) -> Result<(), Refused> {
    let text = &*raw.shape(text);
    match field {
        Field::Name if text.contains(['=', ';', ',', ' ', '\t', '\r', '\n']) => Err(COOKIE_NAME),
        Field::Value if has_line_break(text) => Err(LINE_BREAK),
        Field::Value if text.contains(';') => Err(COOKIE_VALUE),
        _ => Ok(()),
    }
}

/// The request with cookie `index`'s name or value replaced: only that cookie's text changes.
pub fn set_cookie(raw: &Raw, index: usize, field: Field, text: &str) -> Edit {
    cookie_text(raw, field, text)?;
    let mut out = raw.clone();
    let Some(c) = crumbs(raw).get(index).copied() else {
        return Ok(out);
    };
    let line = &raw.lines[c.line];
    out.lines[c.line] = match (field, c.value) {
        (Field::Name, _) => splice(line, c.name, text),
        (Field::Value, Some(v)) => splice(line, v, text),
        (Field::Value, None) => splice(line, (c.name.1, c.name.1), &format!("={text}")),
    };
    Ok(out)
}

/// The request with cookie `name=value` added last, to the last Cookie header (one is added
/// when there is none).
pub fn add_cookie(raw: &Raw, name: &str, value: &str) -> Edit {
    if name.is_empty() {
        return Err(NO_NAME);
    }
    cookie_text(raw, Field::Name, name)?;
    cookie_text(raw, Field::Value, value)?;
    let mut out = raw.clone();
    let last = raw.lines.iter().rposition(|l| Raw::is_cookie_line(l));
    match last.and_then(|li| Some((li, raw.lines[li].find(':')?))) {
        Some((li, colon)) => {
            let line = &raw.lines[li];
            out.lines[li] = if line[colon + 1..].trim().is_empty() {
                format!("{}: {name}={value}", &line[..colon])
            } else {
                let base = line.trim_end();
                let sep = if base.ends_with(';') { " " } else { "; " };
                format!("{base}{sep}{name}={value}")
            };
        }
        None => out.lines.push(format!("Cookie: {name}={value}")),
    }
    Ok(out)
}

/// The request without cookie `index` and the `;` beside it; a Cookie header left empty is
/// removed.
pub fn remove_cookie(raw: &Raw, index: usize) -> Raw {
    let mut out = raw.clone();
    let Some(c) = crumbs(raw).get(index).copied() else {
        return out;
    };
    let line = &raw.lines[c.line];
    let (s, e) = c.entry();
    let rest = &line[e..];
    let after = rest.trim_start();
    let span = if after.starts_with(';') {
        let semi = e + (rest.len() - after.len());
        let next = &line[semi + 1..];
        (s, semi + 1 + (next.len() - next.trim_start().len()))
    } else {
        match line[..s].trim_end().strip_suffix(';') {
            Some(before) => (before.len(), e),
            None => (s, e),
        }
    };
    let left = splice(line, span, "");
    let empty = left
        .split_once(':')
        .is_none_or(|(_, v)| v.trim_matches([';', ' ', '\t']).is_empty());
    if empty {
        out.lines.remove(c.line);
    } else {
        out.lines[c.line] = left;
    }
    out
}

/// Whether `text` can be written as a header's name or value.
fn header_text(field: Field, text: &str) -> Result<(), Refused> {
    match field {
        Field::Name if text.is_empty() => Err(NO_NAME),
        Field::Name if text.contains([':', ' ', '\t', '\r', '\n']) => Err(HEADER_NAME),
        Field::Value if has_line_break(text) => Err(LINE_BREAK),
        _ => Ok(()),
    }
}

/// The message with header `index`'s name or value replaced: only that line changes.
pub fn set_header(raw: &Raw, index: usize, which: Field, text: &str) -> Edit {
    header_text(which, text)?;
    let mut out = raw.clone();
    out.set_header_at(index, which, text);
    Ok(out)
}

/// The message with header `name: value` added as the last head line.
pub fn add_header(raw: &Raw, name: &str, value: &str) -> Edit {
    header_text(Field::Name, name)?;
    header_text(Field::Value, value)?;
    let mut out = raw.clone();
    out.lines.push(format!("{name}: {value}"));
    Ok(out)
}

/// The message without header `index`'s line (and the folded lines that continue it).
pub fn remove_header(raw: &Raw, index: usize) -> Raw {
    let mut out = raw.clone();
    if let Some(at) = raw.line_of(index) {
        let folded = raw.lines[at + 1..]
            .iter()
            .take_while(|l| l.starts_with([' ', '\t']))
            .count();
        out.lines.drain(at..=at + folded);
    }
    out
}

/// The request line's method, path (with its query) and protocol, as the attributes table
/// edits them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Attribute {
    Method,
    Path,
    Protocol,
}

pub fn set_attribute(raw: &Raw, attr: Attribute, text: &str) -> Raw {
    let mut out = raw.clone();
    let clean = raw.without(text, char::is_whitespace);
    let (m, t, v) = raw.request_line();
    match attr {
        Attribute::Method => out.set_request_line(&clean, t, v),
        Attribute::Path => out.set_request_line(m, &clean, v),
        Attribute::Protocol => out.set_request_line(m, t, &clean),
    }
    out
}

/// How a request body carries parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BodyKind {
    Form,
    Json,
    Multipart,
}

impl BodyKind {
    pub const ALL: [BodyKind; 3] = [BodyKind::Form, BodyKind::Multipart, BodyKind::Json];

    pub const fn label(self) -> &'static str {
        match self {
            Self::Form => "Form URL-encoded",
            Self::Json => "JSON",
            Self::Multipart => "Multipart",
        }
    }
}

/// What the body is by its content type, or by its look when there is none.
pub fn body_kind(raw: &Raw) -> Option<BodyKind> {
    let ct = raw.content_type();
    if ct.contains("multipart/form-data") {
        return boundary(&ct).map(|_| BodyKind::Multipart);
    }
    if ct.contains("json") {
        return Some(BodyKind::Json);
    }
    if ct.contains("x-www-form-urlencoded") {
        return Some(BodyKind::Form);
    }
    let t = raw.body.trim_start();
    if ct.is_empty() && t.starts_with('{') {
        return Some(BodyKind::Json);
    }
    None
}

fn boundary(content_type: &str) -> Option<String> {
    content_type.split(';').find_map(|p| {
        let (k, v) = p.trim().split_once('=')?;
        k.trim()
            .eq_ignore_ascii_case("boundary")
            .then(|| v.trim().trim_matches('"').to_string())
            .filter(|b| !b.is_empty())
    })
}

/// A body parameter for the Inspector: its decoded name and value, and whether the value can
/// be edited (a file part's cannot).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BodyParam {
    pub name: String,
    pub value: String,
    pub editable_value: bool,
}

// ---- JSON top level ----------------------------------------------------------------------

/// Byte spans of one top-level member of a JSON object: the key (with its quotes) and the
/// value as written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Member {
    pub key: (usize, usize),
    pub value: (usize, usize),
}

fn skip_ws(b: &[u8], mut i: usize) -> usize {
    while i < b.len() && b[i].is_ascii_whitespace() {
        i += 1;
    }
    i
}

fn string_end(b: &[u8], start: usize) -> Option<usize> {
    let mut i = start + 1;
    while i < b.len() {
        match b[i] {
            b'\\' => i += 2,
            b'"' => return Some(i + 1),
            _ => i += 1,
        }
    }
    None
}

fn value_end(b: &[u8], start: usize) -> Option<usize> {
    match b.get(start)? {
        b'"' => string_end(b, start),
        b'{' | b'[' => {
            let mut depth = 0_usize;
            let mut i = start;
            while i < b.len() {
                match b[i] {
                    b'"' => {
                        i = string_end(b, i)?;
                        continue;
                    }
                    b'{' | b'[' => depth += 1,
                    b'}' | b']' => {
                        depth -= 1;
                        if depth == 0 {
                            return Some(i + 1);
                        }
                    }
                    _ => {}
                }
                i += 1;
            }
            None
        }
        _ => {
            let mut i = start;
            while i < b.len() && !matches!(b[i], b',' | b'}' | b']') && !b[i].is_ascii_whitespace()
            {
                i += 1;
            }
            Some(i)
        }
    }
}

/// The members of a top-level JSON object, `None` when the text is not one.
pub(super) fn members(text: &str) -> Option<Vec<Member>> {
    let b = text.as_bytes();
    let mut i = skip_ws(b, 0);
    if b.get(i) != Some(&b'{') {
        return None;
    }
    i = skip_ws(b, i + 1);
    let mut out = Vec::new();
    if b.get(i) == Some(&b'}') {
        return Some(out);
    }
    loop {
        if b.get(i) != Some(&b'"') {
            return None;
        }
        let key_end = string_end(b, i)?;
        let key = (i, key_end);
        i = skip_ws(b, key_end);
        if b.get(i) != Some(&b':') {
            return None;
        }
        let vs = skip_ws(b, i + 1);
        let ve = value_end(b, vs)?;
        if ve == vs {
            return None;
        }
        out.push(Member {
            key,
            value: (vs, ve),
        });
        i = skip_ws(b, ve);
        match b.get(i) {
            Some(b',') => i = skip_ws(b, i + 1),
            Some(b'}') => return Some(out),
            _ => return None,
        }
    }
}

fn json_string(text: &str) -> String {
    serde_json::Value::String(text.to_string()).to_string()
}

fn json_unquote(raw: &str) -> String {
    serde_json::from_str::<String>(raw).unwrap_or_else(|_| raw.to_string())
}

// ---- Multipart ---------------------------------------------------------------------------

/// One part of a multipart body: the span of its `name` value in the body, of its content, of
/// the whole part (its delimiter line up to the next delimiter), and whether it is a file.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Part {
    name: (usize, usize),
    content: (usize, usize),
    whole: (usize, usize),
    file: bool,
}

fn parts(body: &str, boundary: &str) -> Vec<Part> {
    let delim = format!("--{boundary}");
    let mut out = Vec::new();
    let mut at = match body.find(&delim) {
        Some(i) => i + delim.len(),
        None => return out,
    };
    while let Some(next_rel) = body[at..].find(&delim) {
        let next = at + next_rel;
        let section = &body[at..next];
        let head_end = section
            .find("\r\n\r\n")
            .map(|i| (i, 4))
            .or_else(|| section.find("\n\n").map(|i| (i, 2)));
        if let Some((he, sep)) = head_end {
            let head = &section[..he];
            let lower = head.to_ascii_lowercase();
            if let Some(n) = lower
                .match_indices("name=\"")
                .map(|(n, _)| n)
                .find(|&n| n == 0 || !lower.as_bytes()[n - 1].is_ascii_alphanumeric())
            {
                let ns = at + n + 6;
                if let Some(ne_rel) = body[ns..next].find('"') {
                    let content_start = at + he + sep;
                    let mut content_end = next;
                    if body[..content_end].ends_with("\r\n") {
                        content_end -= 2;
                    } else if body[..content_end].ends_with('\n') {
                        content_end -= 1;
                    }
                    out.push(Part {
                        name: (ns, ns + ne_rel),
                        content: (content_start, content_end.max(content_start)),
                        whole: (at - delim.len(), next),
                        file: lower.contains("filename="),
                    });
                }
            }
        }
        at = next + delim.len();
        if body[at..].starts_with("--") {
            break;
        }
    }
    out
}

/// The body parameters, decoded for reading: form pairs, a JSON object's top-level members
/// (strings unquoted, other values as written) or multipart part names (file parts' contents
/// not shown).
pub fn body_params(raw: &Raw) -> Vec<BodyParam> {
    match body_kind(raw) {
        Some(BodyKind::Form) => decoded_segs(raw, &raw.body)
            .into_iter()
            .map(|(name, value)| BodyParam {
                name,
                value,
                editable_value: true,
            })
            .collect(),
        Some(BodyKind::Json) => members(&raw.shape(&raw.body))
            .unwrap_or_default()
            .into_iter()
            .map(|m| {
                let value = &raw.body[m.value.0..m.value.1];
                BodyParam {
                    name: raw.json_read(&raw.body[m.key.0..m.key.1]),
                    value: if value.starts_with('"') {
                        raw.json_read(value)
                    } else {
                        value.to_string()
                    },
                    editable_value: true,
                }
            })
            .collect(),
        Some(BodyKind::Multipart) => {
            let Some(b) = boundary(&raw.content_type_raw()) else {
                return Vec::new();
            };
            parts(&raw.shape(&raw.body), &b)
                .into_iter()
                .map(|p| BodyParam {
                    name: raw.body[p.name.0..p.name.1].to_string(),
                    value: if p.file {
                        crate::i18n::format(
                            "editor.file_content",
                            &[("bytes", &(p.content.1 - p.content.0))],
                        )
                    } else {
                        raw.body[p.content.0..p.content.1].to_string()
                    },
                    editable_value: !p.file,
                })
                .collect()
        }
        None => Vec::new(),
    }
}

impl Raw {
    /// The Content-Type as written (a multipart boundary is case-sensitive).
    fn content_type_raw(&self) -> String {
        self.header("content-type").unwrap_or_default().to_string()
    }
}

fn splice(body: &str, span: (usize, usize), with: &str) -> String {
    let mut out = String::with_capacity(body.len() + with.len());
    out.push_str(&body[..span.0]);
    out.push_str(with);
    out.push_str(&body[span.1..]);
    out
}

/// A multipart part name of `raw` as written in `name="…"`: refused with a quote or a line break.
fn part_name(raw: &Raw, text: &str) -> Result<(), Refused> {
    if raw.shape(text).contains(['"', '\r', '\n']) {
        return Err(PART_NAME);
    }
    Ok(())
}

/// A multipart part's text content: refused when it holds the boundary's delimiter.
fn part_value(text: &str, boundary: &str) -> Result<(), Refused> {
    if text.contains(&format!("--{boundary}")) {
        return Err(PART_BOUNDARY);
    }
    Ok(())
}

/// A value added to a JSON object: as typed when it reads as JSON (a number, `true`, an
/// object, a quoted string), else as a JSON string.
fn json_value(raw: &Raw, text: &str) -> String {
    if serde_json::from_str::<serde_json::Value>(text).is_ok() {
        text.trim().to_string()
    } else {
        raw.json_written(text)
    }
}

/// The request with body parameter `index`'s name or value replaced by `text`, written as the
/// body's kind writes it (form-encoded, a JSON string or a raw JSON value, a multipart name).
pub fn set_body_param(raw: &Raw, index: usize, field: Field, text: &str) -> Edit {
    let mut out = raw.clone();
    match body_kind(raw) {
        Some(BodyKind::Form) => {
            out.body = set_seg(raw, &raw.body, index, field, text);
        }
        Some(BodyKind::Json) => {
            let members = members(&raw.shape(&raw.body));
            if let Some(m) = members.and_then(|ms| ms.get(index).copied()) {
                out.body = match field {
                    Field::Name => splice(&raw.body, m.key, &raw.json_written(text)),
                    Field::Value => {
                        let was_string = raw.body[m.value.0..].starts_with('"');
                        let written = if !was_string && raw.reads_as_json(text) {
                            text.trim().to_string()
                        } else {
                            raw.json_written(text)
                        };
                        splice(&raw.body, m.value, &written)
                    }
                };
            }
        }
        Some(BodyKind::Multipart) => {
            if let Some(b) = boundary(&raw.content_type_raw())
                && let Some(p) = parts(&raw.shape(&raw.body), &b).get(index)
            {
                out.body = match field {
                    Field::Name => {
                        part_name(raw, text)?;
                        splice(&raw.body, p.name, text)
                    }
                    Field::Value if p.file => return Err(FILE_PART),
                    Field::Value => {
                        part_value(text, &b)?;
                        splice(&raw.body, p.content, text)
                    }
                };
            }
        }
        None => {}
    }
    Ok(out)
}

/// The request with body parameter `name` = `value` added last, written as the body's kind
/// writes it: a form pair (encoded), a JSON member (in the object's own spacing), or a text
/// part before the closing boundary (in the body's own line endings).
pub fn add_body_param(raw: &Raw, name: &str, value: &str) -> Edit {
    let mut out = raw.clone();
    match body_kind(raw) {
        Some(BodyKind::Form) => {
            out.body = add_seg(raw, &raw.body, name, value);
        }
        Some(BodyKind::Json) => {
            let ms = members(&raw.shape(&raw.body)).ok_or(NOT_OBJECT)?;
            let body = &raw.body;
            let (key, val) = (raw.json_written(name), json_value(raw, value));
            out.body = match ms.as_slice() {
                [] => {
                    let open = skip_ws(body.as_bytes(), 0) + 1;
                    splice(body, (open, open), &format!("{key}:{val}"))
                }
                [first, rest @ ..] => {
                    let colon = &body[first.key.1..first.value.0];
                    let sep = match rest.first() {
                        Some(second) => &body[first.value.1..second.key.0],
                        None if colon.contains(' ') => ", ",
                        None => ",",
                    };
                    let end = rest.last().unwrap_or(first).value.1;
                    splice(body, (end, end), &format!("{sep}{key}{colon}{val}"))
                }
            };
        }
        Some(BodyKind::Multipart) => {
            let b = boundary(&raw.content_type_raw()).ok_or(NO_CLOSE)?;
            part_name(raw, name)?;
            part_value(value, &b)?;
            let close = raw.body.rfind(&format!("--{b}--")).ok_or(NO_CLOSE)?;
            let first = raw.body.find(&format!("--{b}")).unwrap_or(close);
            let eol = if raw.body[first + b.len() + 2..].starts_with("\r\n") {
                "\r\n"
            } else {
                "\n"
            };
            let part = format!(
                "--{b}{eol}Content-Disposition: form-data; name=\"{name}\"{eol}{eol}{value}{eol}"
            );
            out.body = splice(&raw.body, (close, close), &part);
        }
        None => return Err(NO_PARAMS),
    }
    Ok(out)
}

/// The request without body parameter `index`: a form pair and one `&`, a JSON member and one
/// comma, or a whole multipart part.
pub fn remove_body_param(raw: &Raw, index: usize) -> Raw {
    let mut out = raw.clone();
    match body_kind(raw) {
        Some(BodyKind::Form) => out.body = remove_seg(raw, &raw.body, index),
        Some(BodyKind::Json) => {
            let ms = members(&raw.shape(&raw.body)).unwrap_or_default();
            let span = match (index.checked_sub(1), ms.get(index), ms.get(index + 1)) {
                (_, Some(m), Some(next)) => Some((m.key.0, next.key.0)),
                (Some(prev), Some(m), None) => ms.get(prev).map(|p| (p.value.1, m.value.1)),
                (None, Some(m), None) => Some((m.key.0, m.value.1)),
                _ => None,
            };
            if let Some(span) = span {
                out.body = splice(&raw.body, span, "");
            }
        }
        Some(BodyKind::Multipart) => {
            if let Some(b) = boundary(&raw.content_type_raw())
                && let Some(p) = parts(&raw.shape(&raw.body), &b).get(index)
            {
                out.body = splice(&raw.body, p.whole, "");
            }
        }
        None => {}
    }
    out
}

/// The decoded name/value pairs the body carries, in order, for moving them elsewhere.
fn param_list(raw: &Raw) -> Vec<(String, String)> {
    body_params(raw)
        .into_iter()
        .filter(|p| p.editable_value)
        .map(|p| (p.name, p.value))
        .collect()
}

fn form_body(raw: &Raw, params: &[(String, String)]) -> String {
    params
        .iter()
        .map(|(n, v)| format!("{}={}", raw.form_written(n), raw.form_written(v)))
        .collect::<Vec<_>>()
        .join("&")
}

/// A boundary in the form Chrome writes, that appears nowhere in `content`.
fn fresh_boundary(content: &str) -> String {
    let mut n: u64 = content.bytes().fold(0xcbf2_9ce4_8422_2325, |h, b| {
        (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3)
    });
    loop {
        let b = format!("----WebKitFormBoundary{n:016x}");
        if !content.contains(&b) {
            return b;
        }
        n = n.wrapping_add(1);
    }
}

/// The request with its body parameters rewritten as `kind` (Change body encoding), the
/// Content-Type set to match. Values are carried as text; file parts are dropped (they have
/// no text form). `None` when the body has no parameters to move.
pub fn change_body_encoding(raw: &Raw, kind: BodyKind) -> Option<Raw> {
    let params = param_list(raw);
    if params.is_empty() && !raw.body.trim().is_empty() {
        return None;
    }
    let mut out = raw.clone();
    match kind {
        BodyKind::Form => {
            out.body = form_body(raw, &params);
            out.set_header(
                "Content-Type",
                "application/x-www-form-urlencoded".to_string(),
            );
        }
        BodyKind::Json => {
            let fields = params
                .iter()
                .map(|(n, v)| format!("{}:{}", raw.json_written(n), raw.json_written(v)))
                .collect::<Vec<_>>()
                .join(",");
            out.body = format!("{{{fields}}}");
            out.set_header("Content-Type", "application/json".to_string());
        }
        BodyKind::Multipart => {
            let all: String = params
                .iter()
                .flat_map(|(n, v)| [n.as_str(), v.as_str()])
                .collect();
            let b = fresh_boundary(&all);
            let mut body = String::new();
            for (n, v) in &params {
                let name = raw.without(n, |c| matches!(c, '"' | '\r' | '\n'));
                body.push_str(&format!(
                    "--{b}\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n{v}\r\n"
                ));
            }
            body.push_str(&format!("--{b}--\r\n"));
            out.body = body;
            out.set_header("Content-Type", format!("multipart/form-data; boundary={b}"));
        }
    }
    Some(out)
}

/// Change request method: a GET becomes a POST with its query moved into a form body
/// (`Content-Length: 0` when there is none, Transfer-Encoding dropped); any other method
/// becomes a GET with its body parameters moved into the query (the body, Content-Type,
/// Content-Length and Transfer-Encoding dropped; no line break reaches the request line).
pub fn change_method(raw: &Raw) -> Raw {
    let (method, target, version) = raw.request_line();
    let (path, query) = raw.split_target(target);
    let mut out = raw.clone();
    out.remove_header("transfer-encoding");
    if method.eq_ignore_ascii_case("GET") {
        out.body = query.unwrap_or_default().to_string();
        out.set_request_line("POST", path, version);
        out.set_header(
            "Content-Type",
            "application/x-www-form-urlencoded".to_string(),
        );
        if out.body.is_empty() {
            out.set_header("Content-Length", "0".to_string());
        }
        return out;
    }
    let chunked = raw
        .header("transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));
    let moved = match body_kind(raw) {
        // A chunked body's text is framed, not parameters.
        _ if chunked => String::new(),
        Some(BodyKind::Form) => raw.body.clone(),
        Some(_) => form_body(raw, &param_list(raw)),
        None => String::new(),
    };
    let moved = raw.without(moved.trim(), char::is_control);
    let joined: Vec<&str> = query
        .into_iter()
        .chain((!moved.is_empty()).then_some(moved.as_str()))
        .filter(|q| !q.is_empty())
        .collect();
    let target = if joined.is_empty() {
        path.to_string()
    } else {
        format!("{path}?{}", joined.join("&"))
    };
    out.set_request_line("GET", &target, version);
    out.body.clear();
    out.remove_header("content-type");
    out.remove_header("content-length");
    out
}

/// Paste URL as request: a GET for `text` (a URL, or a bare host that is taken as `http://`),
/// keeping `current`'s headers but Host and the body's; with the URL it requests. `None` when
/// the text is not a host or a URL.
pub fn request_for_url(text: &str, current: Option<&Raw>) -> Option<(String, String)> {
    let text = text.trim();
    if text.is_empty() || text.chars().any(char::is_whitespace) {
        return None;
    }
    let (scheme, rest) = match text.split_once("://") {
        Some((s, r)) if s.eq_ignore_ascii_case("http") || s.eq_ignore_ascii_case("https") => {
            (s.to_ascii_lowercase(), r)
        }
        Some(_) => return None,
        None => ("http".to_string(), text),
    };
    let split = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let host = &rest[..split];
    let host = host.rsplit_once('@').map_or(host, |(_, h)| h);
    if host.is_empty()
        || !host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '[' | ']' | '_'))
    {
        return None;
    }
    let tail = rest[split..].split('#').next().unwrap_or_default();
    let target = if tail.starts_with('/') {
        tail.to_string()
    } else {
        format!("/{tail}")
    };
    let eol = current.map_or("\r\n", |c| c.eol);
    let mut lines = vec![format!("Host: {host}")];
    if let Some(c) = current {
        // The old head's other lines stay as written (a folded line goes with its header).
        let dropped = [
            "host",
            "content-length",
            "content-type",
            "transfer-encoding",
        ];
        let mut keep = true;
        for line in &c.lines {
            if let Some((n, _)) = header_field(line) {
                keep = !dropped.iter().any(|h| n.eq_ignore_ascii_case(h));
            } else if !line.starts_with([' ', '\t']) {
                keep = true;
            }
            if keep {
                lines.push(line.clone());
            }
        }
    }
    let version = current
        .map(|c| c.request_line().2)
        .filter(|v| v.starts_with("HTTP/"))
        .unwrap_or("HTTP/1.1");
    let raw = Raw {
        start: format!("GET {target} {version}"),
        lines,
        body: String::new(),
        eol,
        parsed_len: 0,
        tags: false,
        parsed: None,
    };
    Some((format!("{scheme}://{host}{target}"), raw.to_text()))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    const POST: &str = "POST /cart?x=1&y=a%20b HTTP/1.1\r\nHost: shop.test\r\nCookie: sid=abc; theme=dark\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 11\r\n\r\nq=1&name=Al";

    fn cl(text: &str) -> usize {
        Raw::parse(text)
            .header("content-length")
            .unwrap()
            .parse()
            .unwrap()
    }

    fn body(text: &str) -> &str {
        text.split_once("\r\n\r\n").unwrap().1
    }

    #[test]
    fn query_params_decode_and_edits_encode_only_the_row() {
        let raw = Raw::parse(POST);
        assert_eq!(
            query_params(&raw),
            vec![
                ("x".to_string(), "1".to_string()),
                ("y".to_string(), "a b".to_string())
            ]
        );
        let out = set_query_param(&raw, 0, Field::Value, "1&z=2")
            .unwrap()
            .to_text();
        assert!(
            out.starts_with("POST /cart?x=1%26z%3d2&y=a%20b HTTP/1.1\r\n"),
            "{out}"
        );
    }

    #[test]
    fn a_form_body_edit_keeps_content_length_right() {
        let raw = Raw::parse(POST);
        let out = set_body_param(&raw, 1, Field::Value, "Alice Smith")
            .unwrap()
            .to_text();
        assert_eq!(body(&out), "q=1&name=Alice%20Smith");
        assert_eq!(cl(&out), body(&out).len());
    }

    #[test]
    fn cookie_edits_change_only_their_cookie_and_refuse_injection() {
        let raw = Raw::parse(POST);
        assert_eq!(cookies(&raw)[1], ("theme".to_string(), "dark".to_string()));
        let out = set_cookie(&raw, 1, Field::Value, "light").unwrap();
        assert_eq!(out.to_text(), POST.replace("theme=dark", "theme=light"));
        assert_eq!(
            set_cookie(&raw, 1, Field::Value, "light; admin=1"),
            Err(COOKIE_VALUE)
        );
        assert_eq!(
            set_cookie(&raw, 1, Field::Value, "light\r\nX: y"),
            Err(LINE_BREAK)
        );
        assert_eq!(set_cookie(&raw, 0, Field::Name, "a=b"), Err(COOKIE_NAME));
    }

    #[test]
    fn an_lf_head_keeps_its_crlf_multipart_body_whole() {
        let text = "POST /u HTTP/1.1\nHost: a\nContent-Type: multipart/form-data; boundary=X\n\n--X\r\nContent-Disposition: form-data; name=\"f\"\r\n\r\nv\r\n--X--\r\n";
        let raw = Raw::parse(text);
        assert_eq!(raw.eol, "\n");
        assert_eq!(raw.headers().len(), 2);
        assert_eq!(raw.header("content-disposition"), None);
        assert!(
            raw.body.starts_with("--X\r\nContent-Disposition"),
            "{:?}",
            raw.body
        );
        let params = body_params(&raw);
        assert_eq!(
            (params[0].name.as_str(), params[0].value.as_str()),
            ("f", "v")
        );
        assert_eq!(raw.to_text(), text);
    }

    #[test]
    fn an_edit_rewrites_only_its_line_and_keeps_odd_lines_byte_for_byte() {
        let text = "GET / HTTP/1.1\r\nHost:   a.test  \r\nX-Folded: one\r\n  two\r\nnot a header\r\nContent-Length: 3\r\ncontent-length: 4\r\nX-Last:v\r\n\r\nabc";
        let raw = Raw::parse(text);
        assert_eq!(raw.to_text(), text);
        let out = set_header(&raw, 4, Field::Value, "w").unwrap().to_text();
        assert_eq!(out, text.replace("X-Last:v", "X-Last: w"));
        let out = set_header(&raw, 1, Field::Name, "X-Renamed")
            .unwrap()
            .to_text();
        assert_eq!(out, text.replace("X-Folded: one", "X-Renamed: one"));
        // A body edit sets every Content-Length, the rest stays.
        let mut longer = raw.clone();
        longer.body.push_str("de");
        let out = longer.to_text();
        assert_eq!(
            out,
            text.replace("Content-Length: 3", "Content-Length: 5")
                .replace("content-length: 4", "content-length: 5")
                .replace("\r\n\r\nabc", "\r\n\r\nabcde")
        );
    }

    #[test]
    fn change_method_keeps_the_request_line_one_line_and_framing_right() {
        let post = Raw::parse(
            "POST /p HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 5\r\n\r\na=1\r\n",
        );
        let get = change_method(&post).to_text();
        assert!(get.starts_with("GET /p?a=1 HTTP/1.1\r\n"), "{get:?}");
        assert_eq!(get.matches("\r\n").count(), 2, "{get:?}");
        let chunked = Raw::parse(
            "POST /p HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\nTransfer-Encoding: chunked\r\n\r\n3\r\na=1\r\n0\r\n\r\n",
        );
        let get = change_method(&chunked).to_text();
        assert!(get.starts_with("GET /p HTTP/1.1\r\n"), "{get:?}");
        assert!(
            !get.to_ascii_lowercase().contains("transfer-encoding"),
            "{get:?}"
        );
        let bare = Raw::parse("GET /p HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n");
        let post = change_method(&bare).to_text();
        assert_eq!(
            post,
            "POST /p HTTP/1.1\r\nHost: h\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 0\r\n\r\n"
        );
    }

    #[test]
    fn header_edits_with_a_line_break_are_refused() {
        let raw = Raw::parse(POST);
        for text in ["evil.test\r\nX-Injected: 1", "a\nb", "a\rb"] {
            assert_eq!(set_header(&raw, 0, Field::Value, text), Err(LINE_BREAK));
            assert_eq!(add_header(&raw, "X-New", text), Err(LINE_BREAK));
        }
        assert_eq!(set_header(&raw, 0, Field::Name, "X\r\nY"), Err(HEADER_NAME));
        assert_eq!(set_header(&raw, 0, Field::Name, "X: y"), Err(HEADER_NAME));
        assert_eq!(add_header(&raw, "", "v"), Err(NO_NAME));
    }

    #[test]
    fn json_members_edit_in_place_keeping_order_and_types() {
        let text = "POST /api HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: 40\r\n\r\n{\"b\": 1, \"a\": \"x\\\"y\", \"o\": {\"k\": [1,2]}}";
        let raw = Raw::parse(text);
        let params = body_params(&raw);
        let shown: Vec<(&str, &str)> = params
            .iter()
            .map(|p| (p.name.as_str(), p.value.as_str()))
            .collect();
        assert_eq!(
            shown,
            vec![("b", "1"), ("a", "x\"y"), ("o", "{\"k\": [1,2]}")]
        );
        let out = set_body_param(&raw, 0, Field::Value, "true").unwrap();
        assert_eq!(
            out.body,
            "{\"b\": true, \"a\": \"x\\\"y\", \"o\": {\"k\": [1,2]}}"
        );
        let out = set_body_param(&raw, 1, Field::Value, "q\"").unwrap();
        assert!(out.body.contains("\"a\": \"q\\\"\""), "{}", out.body);
        let out = set_body_param(&raw, 2, Field::Name, "renamed").unwrap();
        assert!(out.body.contains("\"renamed\": {"), "{}", out.body);
        let text = out.to_text();
        assert_eq!(cl(&text), out.body.len());
    }

    #[test]
    fn multipart_names_and_text_values_edit_file_parts_stay() {
        let body = "--XyZ\r\nContent-Disposition: form-data; name=\"user\"\r\n\r\nbob\r\n--XyZ\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\nContent-Type: text/plain\r\n\r\nDATA\r\n--XyZ--\r\n";
        let text = format!(
            "POST /up HTTP/1.1\r\nContent-Type: multipart/form-data; boundary=XyZ\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let raw = Raw::parse(&text);
        let params = body_params(&raw);
        assert_eq!(params[0].name, "user");
        assert_eq!(params[0].value, "bob");
        assert_eq!(params[1].name, "f");
        assert!(!params[1].editable_value);
        assert_eq!(
            set_body_param(&raw, 0, Field::Name, "login\"x"),
            Err(PART_NAME)
        );
        let out = set_body_param(&raw, 0, Field::Name, "login").unwrap();
        assert!(out.body.contains("name=\"login\""), "{}", out.body);
        let out = set_body_param(&raw, 0, Field::Value, "alice").unwrap();
        assert!(out.body.contains("\r\n\r\nalice\r\n--XyZ"), "{}", out.body);
        assert_eq!(set_body_param(&raw, 1, Field::Value, "x"), Err(FILE_PART));
        assert_eq!(
            set_body_param(&raw, 0, Field::Value, "a\r\n--XyZ--"),
            Err(PART_BOUNDARY)
        );
        let out_text = out.to_text();
        assert_eq!(cl(&out_text), out.body.len());
    }

    #[test]
    fn get_and_post_trade_parameters() {
        let get = Raw::parse("GET /s?q=a%20b&n=1 HTTP/1.1\r\nHost: h\r\n\r\n");
        let post = change_method(&get);
        let text = post.to_text();
        assert!(text.starts_with("POST /s HTTP/1.1\r\n"), "{text}");
        assert_eq!(body(&text), "q=a%20b&n=1");
        assert_eq!(cl(&text), 11);
        assert_eq!(
            post.header("content-type"),
            Some("application/x-www-form-urlencoded")
        );
        let back = change_method(&post).to_text();
        assert_eq!(back, "GET /s?q=a%20b&n=1 HTTP/1.1\r\nHost: h\r\n\r\n");
        // A POST with a query and a form body keeps both in the query.
        let mixed = change_method(&Raw::parse(POST)).to_text();
        assert!(
            mixed.starts_with("GET /cart?x=1&y=a%20b&q=1&name=Al HTTP/1.1"),
            "{mixed}"
        );
        assert!(!mixed.to_ascii_lowercase().contains("content-length"));
    }

    #[test]
    fn body_encodings_convert_between_each_other() {
        let raw = Raw::parse(POST);
        let json = change_body_encoding(&raw, BodyKind::Json).unwrap();
        assert_eq!(json.body, "{\"q\":\"1\",\"name\":\"Al\"}");
        assert_eq!(json.header("content-type"), Some("application/json"));
        let multi = change_body_encoding(&json, BodyKind::Multipart).unwrap();
        let ct = multi.header("content-type").unwrap().to_string();
        assert!(
            ct.starts_with("multipart/form-data; boundary=----WebKitFormBoundary"),
            "{ct}"
        );
        let back = change_body_encoding(&multi, BodyKind::Form).unwrap();
        assert_eq!(back.body, "q=1&name=Al");
        let text = back.to_text();
        assert_eq!(cl(&text), back.body.len());
        // A body with no parameters to move is left alone.
        let plain = Raw::parse("POST / HTTP/1.1\r\nContent-Type: text/plain\r\n\r\nhello");
        assert_eq!(change_body_encoding(&plain, BodyKind::Json), None);
    }

    #[test]
    fn a_pasted_url_becomes_a_get_with_the_old_headers() {
        let current = Raw::parse(POST);
        let (url, text) =
            request_for_url("https://api.test:8443/v1/x?a=1#frag", Some(&current)).unwrap();
        assert_eq!(url, "https://api.test:8443/v1/x?a=1");
        assert!(text.starts_with("GET /v1/x?a=1 HTTP/1.1\r\nHost: api.test:8443\r\nCookie: sid=abc; theme=dark\r\n\r\n"), "{text}");
        assert!(!text.to_ascii_lowercase().contains("content-length"));
        let (url, _) = request_for_url("shop.test", None).unwrap();
        assert_eq!(url, "http://shop.test/");
        assert_eq!(request_for_url("javascript:alert(1)", None), None);
        assert_eq!(request_for_url("two words", None), None);
        assert_eq!(request_for_url("http://bad host\r\n/", None), None);
    }

    #[test]
    fn attributes_rewrite_the_request_line_without_spaces() {
        let raw = Raw::parse(POST);
        let out = set_attribute(&raw, Attribute::Method, "PUT x");
        assert!(out.start.starts_with("PUTx /cart?x=1"), "{}", out.start);
        let out = set_attribute(&raw, Attribute::Path, "/new path");
        assert_eq!(out.start, "POST /newpath HTTP/1.1");
    }

    /// `text` parsed, edited by `edit` and written back.
    fn edited(text: &str, edit: impl FnOnce(&Raw) -> Edit) -> String {
        edit(&Raw::parse(text)).unwrap().to_text()
    }

    fn removed(text: &str, remove: impl FnOnce(&Raw) -> Raw) -> String {
        remove(&Raw::parse(text)).to_text()
    }

    #[test]
    fn query_rows_add_last_encoded_and_remove_with_their_ampersand() {
        let added = edited(POST, |r| add_query_param(r, "a b", "1&2"));
        assert_eq!(
            added,
            POST.replace("?x=1&y=a%20b ", "?x=1&y=a%20b&a%20b=1%262 ")
        );
        assert_eq!(removed(&added, |r| remove_query_param(r, 2)), POST);
        assert_eq!(
            removed(POST, |r| remove_query_param(r, 0)),
            POST.replace("?x=1&y=a%20b", "?y=a%20b")
        );
        let last = removed(POST, |r| remove_query_param(r, 1));
        assert_eq!(last, POST.replace("?x=1&y=a%20b", "?x=1"));
        assert_eq!(
            removed(&last, |r| remove_query_param(r, 0)),
            POST.replace("?x=1&y=a%20b", "")
        );
        // LF message, no query yet, an empty value.
        let lf = "GET /s HTTP/1.1\nHost: a\n\n";
        let added = edited(lf, |r| add_query_param(r, "n", ""));
        assert_eq!(added, "GET /s?n= HTTP/1.1\nHost: a\n\n");
        assert_eq!(removed(&added, |r| remove_query_param(r, 0)), lf);
        // A segment without `=` and the other segments stay as written.
        let odd = "GET /s?flag&b=%41 HTTP/1.1\r\nHost: a\r\n\r\n";
        assert_eq!(
            removed(odd, |r| remove_query_param(r, 1)),
            "GET /s?flag HTTP/1.1\r\nHost: a\r\n\r\n"
        );
        assert_eq!(
            edited(odd, |r| set_query_param(r, 0, Field::Value, "1")),
            "GET /s?flag=1&b=%41 HTTP/1.1\r\nHost: a\r\n\r\n"
        );
    }

    #[test]
    fn form_rows_add_and_remove_with_content_length_following() {
        let added = edited(POST, |r| add_body_param(r, "name 2", "x y"));
        let want = "q=1&name=Al&name%202=x%20y";
        assert_eq!(
            added,
            POST.replace(
                "Content-Length: 11",
                &format!("Content-Length: {}", want.len())
            )
            .replace("q=1&name=Al", want)
        );
        assert_eq!(removed(&added, |r| remove_body_param(r, 2)), POST);
        assert_eq!(
            removed(POST, |r| remove_body_param(r, 0)),
            POST.replace("Content-Length: 11", "Content-Length: 7")
                .replace("q=1&name=Al", "name=Al")
        );
        // A chunked body keeps its framing: no Content-Length is added.
        let chunked = "POST /p HTTP/1.1\nContent-Type: application/x-www-form-urlencoded\nTransfer-Encoding: chunked\n\na=1";
        assert_eq!(
            edited(chunked, |r| add_body_param(r, "b", "")),
            format!("{chunked}&b=")
        );
    }

    #[test]
    fn cookie_rows_add_to_the_last_header_and_remove_with_their_semicolon() {
        let added = edited(POST, |r| add_cookie(r, "lang", "en"));
        assert_eq!(added, POST.replace("theme=dark", "theme=dark; lang=en"));
        assert_eq!(removed(&added, |r| remove_cookie(r, 2)), POST);
        assert_eq!(
            removed(POST, |r| remove_cookie(r, 0)),
            POST.replace("sid=abc; ", "")
        );
        let one = removed(POST, |r| remove_cookie(r, 1));
        assert_eq!(one, POST.replace("; theme=dark", ""));
        assert_eq!(
            removed(&one, |r| remove_cookie(r, 0)),
            POST.replace("Cookie: sid=abc; theme=dark\r\n", "")
        );
        // Compact cookies and two Cookie lines, LF: only the touched text changes.
        let lf = "GET / HTTP/1.1\nCookie: a=1;b=2\nCookie: c=\nHost: h\n\n";
        assert_eq!(
            removed(lf, |r| remove_cookie(r, 0)),
            lf.replace("a=1;b=2", "b=2")
        );
        assert_eq!(
            edited(lf, |r| set_cookie(r, 1, Field::Value, "3")),
            lf.replace("b=2", "b=3")
        );
        assert_eq!(
            removed(lf, |r| remove_cookie(r, 2)),
            lf.replace("Cookie: c=\n", "")
        );
        assert_eq!(
            edited(lf, |r| add_cookie(r, "d", "")),
            lf.replace("c=\n", "c=; d=\n")
        );
        let bare = "GET / HTTP/1.1\nHost: h\n\n";
        assert_eq!(
            edited(bare, |r| add_cookie(r, "s", "1")),
            "GET / HTTP/1.1\nHost: h\nCookie: s=1\n\n"
        );
        let raw = Raw::parse(bare);
        assert_eq!(add_cookie(&raw, "", "1"), Err(NO_NAME));
        assert_eq!(add_cookie(&raw, "a b", "1"), Err(COOKIE_NAME));
        assert_eq!(add_cookie(&raw, "s", "1;x=2"), Err(COOKIE_VALUE));
        assert_eq!(add_cookie(&raw, "s", "1\r\nX: y"), Err(LINE_BREAK));
    }

    #[test]
    fn header_rows_add_last_and_remove_only_their_line() {
        let crlf = "GET / HTTP/1.1\r\nX-A: 1\r\nX-A: 2\r\nX-Folded: a\r\n  b\r\nHost: h\r\n\r\n";
        // A duplicate name: the second X-A alone goes, or alone changes.
        assert_eq!(
            removed(crlf, |r| remove_header(r, 1)),
            crlf.replace("X-A: 2\r\n", "")
        );
        assert_eq!(
            edited(crlf, |r| set_header(r, 1, Field::Value, "")),
            crlf.replace("X-A: 2", "X-A: ")
        );
        // A folded header goes with its continuation.
        assert_eq!(
            removed(crlf, |r| remove_header(r, 2)),
            crlf.replace("X-Folded: a\r\n  b\r\n", "")
        );
        let added = edited(crlf, |r| add_header(r, "X-A", ""));
        assert_eq!(added, crlf.replace("Host: h\r\n", "Host: h\r\nX-A: \r\n"));
        assert_eq!(removed(&added, |r| remove_header(r, 4)), crlf);
        let lf = "HTTP/1.1 200 OK\nContent-Type: text/plain\nContent-Length: 2\n\nok";
        assert_eq!(
            edited(lf, |r| add_header(r, "Set-Cookie", "s=1; HttpOnly")),
            lf.replace("Length: 2\n", "Length: 2\nSet-Cookie: s=1; HttpOnly\n")
        );
        assert_eq!(
            removed(lf, |r| remove_header(r, 0)),
            lf.replace("Content-Type: text/plain\n", "")
        );
    }

    #[test]
    fn json_rows_add_in_the_object_s_spacing_and_remove_with_one_comma() {
        let msg = |body: &str| {
            format!(
                "POST /api HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            )
        };
        let spaced = msg("{\"b\": 1, \"a\": \"x\"}");
        assert_eq!(
            edited(&spaced, |r| add_body_param(r, "c", "2")),
            msg("{\"b\": 1, \"a\": \"x\", \"c\": 2}")
        );
        assert_eq!(
            edited(&spaced, |r| add_body_param(r, "d", "hi")),
            msg("{\"b\": 1, \"a\": \"x\", \"d\": \"hi\"}")
        );
        assert_eq!(
            edited(&msg("{\"a\":1}"), |r| add_body_param(r, "c", "")),
            msg("{\"a\":1,\"c\":\"\"}")
        );
        assert_eq!(
            edited(&msg("{}"), |r| add_body_param(r, "c", "true")),
            msg("{\"c\":true}")
        );
        assert_eq!(
            removed(&spaced, |r| remove_body_param(r, 0)),
            msg("{\"a\": \"x\"}")
        );
        assert_eq!(
            removed(&spaced, |r| remove_body_param(r, 1)),
            msg("{\"b\": 1}")
        );
        assert_eq!(
            removed(&msg("{\"b\": 1}"), |r| remove_body_param(r, 0)),
            msg("{}")
        );
        let list = Raw::parse(&msg("[1]"));
        assert_eq!(add_body_param(&list, "a", "1"), Err(NOT_OBJECT));
        let plain = Raw::parse("POST / HTTP/1.1\r\nContent-Type: text/plain\r\n\r\nhi");
        assert_eq!(add_body_param(&plain, "a", "1"), Err(NO_PARAMS));
    }

    const SIGNED: &str = "<@hmac_sha256('k&=;\"')>a=1&b=2</@hmac_sha256>";

    fn with_body(target: &str, kind: &str, body: &str) -> String {
        format!(
            "POST {target} HTTP/1.1\r\nHost: a\r\nContent-Type: {kind}\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
    }

    fn target_of(raw: &Raw) -> String {
        raw.request_line().1.to_string()
    }

    fn named(rows: &[(&str, &str)]) -> Vec<(String, String)> {
        rows.iter()
            .map(|(n, v)| ((*n).to_string(), (*v).to_string()))
            .collect()
    }

    #[test]
    fn a_tag_in_a_row_stays_as_typed_and_only_the_text_round_it_is_encoded() {
        let text = with_body(
            "/<@url_encode>a? b</@url_encode>?v=<@base64_encode>bob</@base64_encode>&k=1",
            "application/x-www-form-urlencoded",
            &format!("s={SIGNED}&n=x"),
        );
        let raw = Raw::with_tags(&text, true);
        assert_eq!(raw.to_text(), text);
        assert_eq!(
            query_params(&raw),
            named(&[("v", "<@base64_encode>bob</@base64_encode>"), ("k", "1")])
        );
        let typed = "a b <@base64_encode>amy & co</@base64_encode>&c";
        let out = set_query_param(&raw, 0, Field::Value, typed).unwrap();
        assert_eq!(
            target_of(&out),
            "/<@url_encode>a? b</@url_encode>?v=a%20b%20<@base64_encode>amy & co</@base64_encode>%26c&k=1"
        );
        assert_eq!(query_params(&out)[0].1, typed);
        let out = add_query_param(&raw, "t", "<@timestamp/>=").unwrap();
        assert!(target_of(&out).ends_with("&k=1&t=<@timestamp/>%3d"));

        assert_eq!(param_list(&raw), named(&[("s", SIGNED), ("n", "x")]));
        let out = set_body_param(&raw, 1, Field::Value, "y z").unwrap();
        assert_eq!(out.body, format!("s={SIGNED}&n=y%20z"));
        assert_eq!(remove_body_param(&raw, 0).body, "n=x");
        let out = set_attribute(&raw, Attribute::Path, "/ <@md5>a b</@md5> c");
        assert_eq!(target_of(&out), "/<@md5>a b</@md5>c");

        // With tags off it is text like any other.
        let off = Raw::parse(&with_body(
            "/?v=1",
            "application/x-www-form-urlencoded",
            &format!("s={SIGNED}"),
        ));
        assert_eq!(body_params(&off).len(), 3);
        let out = set_query_param(&off, 0, Field::Value, "<@uuid/>").unwrap();
        assert_eq!(target_of(&out), "/?v=%3c%40uuid%2f%3e");
    }

    #[test]
    fn a_tag_typed_a_letter_at_a_time_reads_back_as_it_was_typed() {
        let typed = "é&<<@md5>x&y=<@uuid/> z</@md5>+<@hmac_sha1('a&b')>c</@hmac_sha1>=<@@d%41";
        let start = with_body(
            "/?v=0&k=<@md5>1&2</@md5>",
            "application/json",
            r#"{"v":"0","k":"<@md5>",</@md5>"}"#,
        );
        for end in (1..=typed.len()).filter(|&at| typed.is_char_boundary(at)) {
            let typed = &typed[..end];
            let raw = Raw::with_tags(&start, true);
            let raw = set_query_param(&raw, 0, Field::Value, typed).unwrap();
            let raw = set_body_param(&raw, 0, Field::Value, typed).unwrap();
            let raw = Raw::with_tags(&raw.to_text(), true);
            assert_eq!(query_params(&raw)[0].1, typed);
            assert_eq!(body_params(&raw)[0].value, typed);
        }
    }

    #[test]
    fn a_plain_tag_start_is_shown_escaped_so_that_an_edit_does_not_make_it_a_tag() {
        let text = "GET /?v=%3C%40uuid%2F%3E HTTP/1.1\r\nHost: a\r\n\r\n";
        let raw = Raw::with_tags(text, true);
        assert_eq!(query_params(&raw), named(&[("v", "<@@uuid/>")]));
        let out = set_query_param(&raw, 0, Field::Value, "<@@uuid/> ").unwrap();
        assert_eq!(target_of(&out), "/?v=<@@uuid%2f%3e%20");
        assert_eq!(
            query_params(&Raw::parse(text)),
            named(&[("v", "<@uuid/>")]),
            "with tags off it is as it was"
        );
    }

    #[test]
    fn a_cookie_is_parted_outside_its_tags() {
        let text = format!("GET / HTTP/1.1\r\nCookie: s={SIGNED}; k=1\r\n\r\n");
        let raw = Raw::with_tags(&text, true);
        assert_eq!(cookies(&raw), named(&[("s", SIGNED), ("k", "1")]));
        let tag = "<@base64_encode>a;b</@base64_encode>";
        let out = set_cookie(&raw, 1, Field::Value, tag).unwrap();
        assert_eq!(out.to_text(), text.replace("k=1", &format!("k={tag}")));
        assert_eq!(
            set_cookie(&raw, 1, Field::Value, &format!("{tag};")),
            Err(COOKIE_VALUE)
        );
    }

    #[test]
    fn a_body_changes_its_encoding_and_keeps_its_tags() {
        let form = format!("s={SIGNED}&n=x%22y");
        let json = format!(r#"{{"s":"{SIGNED}","n":"x\"y"}}"#);
        let text = with_body("/", "application/x-www-form-urlencoded", &form);
        let raw = Raw::with_tags(&text, true);
        let as_json = change_body_encoding(&raw, BodyKind::Json).unwrap();
        assert_eq!(as_json.body, json);
        let as_json = Raw::with_tags(&as_json.to_text(), true);
        let back = change_body_encoding(&as_json, BodyKind::Form).unwrap();
        assert_eq!(back.body, form);
        let parts = change_body_encoding(&raw, BodyKind::Multipart).unwrap();
        assert!(parts.body.contains(&format!("\r\n\r\n{SIGNED}\r\n--")));

        let get = change_method(&as_json);
        assert_eq!(target_of(&get), format!("/?{form}"));
        let post = change_method(&Raw::with_tags(&get.to_text(), true));
        assert_eq!((target_of(&post), post.body), ("/".to_string(), form));
    }

    #[test]
    fn a_json_value_that_is_a_tag_stays_without_quotes() {
        let text = with_body("/", "application/json", r#"{"t":<@timestamp/>,"s":"a"}"#);
        let raw = Raw::with_tags(&text, true);
        assert_eq!(
            param_list(&raw),
            named(&[("t", "<@timestamp/>"), ("s", "a")])
        );
        let out = set_body_param(&raw, 0, Field::Value, "<@timestamp_ms/>").unwrap();
        assert_eq!(out.body, r#"{"t":<@timestamp_ms/>,"s":"a"}"#);
        let out = set_body_param(&raw, 1, Field::Value, "<@uuid/>\"").unwrap();
        assert_eq!(out.body, r#"{"t":<@timestamp/>,"s":"<@uuid/>\""}"#);
        // The start of a tag is no value: it is text until the tag is whole.
        for start in ["<@", "</@", "<@@"] {
            let out = set_body_param(&raw, 0, Field::Value, start).unwrap();
            assert_eq!(out.body, format!(r#"{{"t":"{start}","s":"a"}}"#));
        }
    }

    #[test]
    fn text_that_only_decoding_makes_a_tag_of_is_shown_escaped() {
        let text = with_body(
            "/?v=<@%75uid/>&w=<@%40uuid/>&x=</@%6dd5>",
            "application/json",
            r#"{"v":"<@\u0075uid/>"}"#,
        );
        let raw = Raw::with_tags(&text, true);
        let rows = query_params(&raw);
        assert_eq!(
            rows,
            named(&[("v", "<@@uuid/>"), ("w", "<@@@uuid/>"), ("x", "</@@md5>")])
        );
        assert_eq!(param_list(&raw), named(&[("v", "<@@uuid/>")]));
        // Written back, each is still sent as the same text.
        let sent = |query: &str| {
            let made = tags::expand(&[Piece::Text(query)], Place::Body).unwrap();
            form_decode(&String::from_utf8(made.bytes).unwrap())
        };
        for (at, (_, value)) in rows.iter().enumerate() {
            let out = set_query_param(&raw, at, Field::Value, value).unwrap();
            assert_eq!(
                sent(raw.request_line().1),
                sent(out.request_line().1),
                "{value}"
            );
        }
    }

    #[test]
    fn a_part_name_ends_outside_its_tags() {
        let name = r#"<@hmac_sha1("k")>a</@hmac_sha1>"#;
        let text = with_body(
            "/",
            "multipart/form-data; boundary=XyZ",
            &format!(
                "--XyZ\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\nv\r\n--XyZ--\r\n"
            ),
        );
        let raw = Raw::with_tags(&text, true);
        assert_eq!(param_list(&raw), named(&[(name, "v")]));
        let out = set_body_param(&raw, 0, Field::Name, "n").unwrap();
        assert!(out.body.contains("; name=\"n\"\r\n"), "{}", out.body);
        let back = set_body_param(&out, 0, Field::Name, name).unwrap();
        assert_eq!(back.body, raw.body);
        assert_eq!(
            set_body_param(&raw, 0, Field::Name, &format!("{name}\"")),
            Err(PART_NAME)
        );
    }

    #[test]
    fn a_body_edit_writes_the_length_its_tags_are_sent_with() {
        let edited = |body: &str, at: usize, value: &str| {
            let text = with_body("/", "application/x-www-form-urlencoded", body);
            let raw = Raw::with_tags(&text, true);
            let out = set_body_param(&raw, at, Field::Value, value).unwrap();
            (cl(&text), cl(&out.to_text()))
        };
        let (_, length) = edited("a=<@base64_encode>bob</@base64_encode>&n=1", 1, "12");
        assert_eq!(length, "a=Ym9i&n=12".len());
        // As long as before in the editor, not on the wire.
        let (_, length) = edited("a=<@sha256>bob</@sha256>", 0, "<@sha512>bob</@sha512>");
        assert_eq!(length, 2 + 128);
        // A request sent as it is typed has its line breaks written as CRLF.
        let (_, length) = edited("a=x\ny&n=1", 1, "12");
        assert_eq!(length, "a=x\r\ny&n=12".len());
        // A length that was wrong on purpose stays while the body is sent as long as before.
        let text = with_body("/", "application/x-www-form-urlencoded", "a=1&n=1")
            .replace("Content-Length: 7", "Content-Length: 5");
        let raw = Raw::with_tags(&text, true);
        let out = set_body_param(&raw, 1, Field::Value, "2").unwrap();
        assert_eq!(cl(&out.to_text()), 5);
        // A tag that cannot run gives no length to write.
        let (before, length) = edited("a=<@base64_decode>!</@base64_decode>&n=1", 1, "12");
        assert_eq!(length, before);
    }

    #[test]
    fn a_length_a_tag_makes_outlives_an_edit_of_the_body() {
        let text = "POST / HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: <@url_decode>3</@url_decode>\r\n\r\na=1";
        let raw = Raw::with_tags(text, true);
        let out = set_body_param(&raw, 0, Field::Value, "12").unwrap();
        assert_eq!(out.to_text(), text.replace("a=1", "a=12"));
    }

    #[test]
    fn multipart_rows_add_a_text_part_before_the_closing_boundary() {
        let msg = |body: &str, eol: &str| {
            format!(
                "POST /up HTTP/1.1{eol}Content-Type: multipart/form-data; boundary=XyZ{eol}Content-Length: {}{eol}{eol}{body}",
                body.len()
            )
        };
        for eol in ["\r\n", "\n"] {
            let user = format!(
                "--XyZ{eol}Content-Disposition: form-data; name=\"user\"{eol}{eol}bob{eol}"
            );
            let role = format!(
                "--XyZ{eol}Content-Disposition: form-data; name=\"role\"{eol}{eol}admin{eol}"
            );
            let close = format!("--XyZ--{eol}");
            let text = msg(&format!("{user}{close}"), eol);
            let added = edited(&text, |r| add_body_param(r, "role", "admin"));
            assert_eq!(added, msg(&format!("{user}{role}{close}"), eol));
            let shown = body_params(&Raw::parse(&added));
            assert_eq!(
                (shown[1].name.as_str(), shown[1].value.as_str()),
                ("role", "admin")
            );
            assert_eq!(removed(&added, |r| remove_body_param(r, 1)), text);
            assert_eq!(
                removed(&added, |r| remove_body_param(r, 0)),
                msg(&format!("{role}{close}"), eol)
            );
        }
        let raw = Raw::parse(&msg("--XyZ--\r\n", "\r\n"));
        assert_eq!(add_body_param(&raw, "a\"b", "v"), Err(PART_NAME));
        assert_eq!(add_body_param(&raw, "a", "x--XyZ"), Err(PART_BOUNDARY));
        let open = Raw::parse(&msg("--XyZ\r\n", "\r\n"));
        assert_eq!(add_body_param(&open, "a", "v"), Err(NO_CLOSE));
    }
}

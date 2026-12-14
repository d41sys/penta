//! A raw HTTP message taken apart into what the Inspector edits (the start line, headers,
//! query, cookies, body parameters) and put back together, keeping everything it did not touch
//! byte for byte: the line endings, the header order and case, the other parameters' encoding.
//! Whenever the body changes, `Content-Length` follows it.

use super::convert::{url_decode, url_encode};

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
}

/// A head line's header name and value (trimmed), or `None` for a line that is not a header:
/// one without a colon, or a folded continuation (it starts with a space or a tab).
fn header_field(line: &str) -> Option<(&str, &str)> {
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
        let crlf = text.find("\r\n\r\n");
        let lf = text.find("\n\n");
        let (head, body, blank) = match (crlf, lf) {
            (Some(c), Some(l)) if c < l => (&text[..c], &text[c + 4..], "\r\n"),
            (_, Some(l)) => (&text[..l], &text[l + 2..], "\n"),
            (Some(c), None) => (&text[..c], &text[c + 4..], "\r\n"),
            (None, None) => (text, "", "\r\n"),
        };
        let eol = match head.find('\n') {
            Some(at) if head[..at].ends_with('\r') => "\r\n",
            Some(_) => "\n",
            None => blank,
        };
        let mut parts = head.split(eol);
        let start = parts.next().unwrap_or_default().to_string();
        Raw {
            start,
            lines: parts.map(str::to_string).collect(),
            body: body.to_string(),
            eol,
            parsed_len: body.len(),
        }
    }

    /// The message as text: the head lines as they are and, when the body's length changed
    /// (and it is not chunked), every `Content-Length` set to it, or one added for a
    /// non-empty body that had none.
    pub fn to_text(&self) -> String {
        let chunked = self
            .header("transfer-encoding")
            .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));
        let len =
            (!chunked && self.body.len() != self.parsed_len).then(|| self.body.len().to_string());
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
                (Some(len), Some((n, _))) if n.eq_ignore_ascii_case("content-length") => {
                    found = true;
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
        let mut parts = self.start.splitn(3, ' ');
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

/// One `name=value` pair of a query or a form, as written.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pair {
    pub name: String,
    pub value: String,
}

/// `a=1&b=2` split into pairs as written (no decoding); empty segments are skipped.
pub fn pairs(text: &str) -> Vec<Pair> {
    text.split('&')
        .filter(|s| !s.is_empty())
        .map(|s| match s.split_once('=') {
            Some((n, v)) => Pair {
                name: n.to_string(),
                value: v.to_string(),
            },
            None => Pair {
                name: s.to_string(),
                value: String::new(),
            },
        })
        .collect()
}

pub fn join_pairs(pairs: &[Pair]) -> String {
    pairs
        .iter()
        .map(|p| format!("{}={}", p.name, p.value))
        .collect::<Vec<_>>()
        .join("&")
}

/// A query or form value as a person reads it: `+` is a space, `%XX` decoded; as written when
/// its bytes are not text.
pub fn form_decode(text: &str) -> String {
    url_decode(&text.replace('+', " ")).unwrap_or_else(|_| text.to_string())
}

/// A value typed into the Inspector, written into a query or form.
pub fn form_encode(text: &str) -> String {
    url_encode(text, true)
}

/// The target's path and query (`/a?b=1` gives `("/a", Some("b=1"))`).
pub fn split_target(target: &str) -> (&str, Option<&str>) {
    match target.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (target, None),
    }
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
    split_target(target)
        .1
        .map(pairs)
        .unwrap_or_default()
        .into_iter()
        .map(|p| (form_decode(&p.name), form_decode(&p.value)))
        .collect()
}

/// The request with query parameter `index`'s name or value replaced by `text` (encoded).
pub fn set_query_param(raw: &Raw, index: usize, field: Field, text: &str) -> Raw {
    let mut out = raw.clone();
    let (method, target, version) = raw.request_line();
    let (path, query) = split_target(target);
    let mut list = query.map(pairs).unwrap_or_default();
    if let Some(p) = list.get_mut(index) {
        match field {
            Field::Name => p.name = form_encode(text),
            Field::Value => p.value = form_encode(text),
        }
    }
    let target = format!("{path}?{}", join_pairs(&list));
    out.set_request_line(method, &target, version);
    out
}

/// The `name=value` pairs of the Cookie header(s), as written.
pub fn cookies(raw: &Raw) -> Vec<(String, String)> {
    raw.headers()
        .into_iter()
        .filter(|(n, _)| n.eq_ignore_ascii_case("cookie"))
        .flat_map(|(_, v)| v.split(';'))
        .map(str::trim)
        .filter(|c| !c.is_empty())
        .map(|c| match c.split_once('=') {
            Some((n, v)) => (n.trim().to_string(), v.trim().to_string()),
            None => (c.to_string(), String::new()),
        })
        .collect()
}

/// The request with cookie `index` changed; the cookies are written back as one header.
pub fn set_cookie(raw: &Raw, index: usize, field: Field, text: &str) -> Raw {
    let mut list = cookies(raw);
    if let Some((n, v)) = list.get_mut(index) {
        // A cookie value or name cannot hold `;` or a line break: they would start another.
        let clean: String = text
            .chars()
            .filter(|c| !matches!(c, ';' | '\r' | '\n'))
            .collect();
        match field {
            Field::Name => *n = clean.replace('=', ""),
            Field::Value => *v = clean,
        }
    }
    let mut out = raw.clone();
    let joined = list
        .iter()
        .map(|(n, v)| format!("{n}={v}"))
        .collect::<Vec<_>>()
        .join("; ");
    let is_cookie =
        |l: &String| header_field(l).is_some_and(|(n, _)| n.eq_ignore_ascii_case("cookie"));
    let first = out.lines.iter().position(is_cookie);
    out.lines.retain(|l| !is_cookie(l));
    let at = first.unwrap_or(out.lines.len()).min(out.lines.len());
    out.lines.insert(at, format!("Cookie: {joined}"));
    out
}

/// A header name or value as typed, without the line breaks that would start another header.
fn header_text(text: &str) -> String {
    text.chars().filter(|c| !matches!(c, '\r' | '\n')).collect()
}

/// The message with header `index`'s name or value replaced: only that line changes.
pub fn set_header(raw: &Raw, index: usize, which: Field, text: &str) -> Raw {
    let mut out = raw.clone();
    let text = match which {
        Field::Name => header_text(text).replace(':', ""),
        Field::Value => header_text(text),
    };
    out.set_header_at(index, which, &text);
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
    let clean: String = text.chars().filter(|c| !c.is_whitespace()).collect();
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
struct Member {
    key: (usize, usize),
    value: (usize, usize),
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
fn members(text: &str) -> Option<Vec<Member>> {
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

/// One part of a multipart body: the span of its `name` value in the body, of its content, and
/// whether it is a file.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Part {
    name: (usize, usize),
    content: (usize, usize),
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
        Some(BodyKind::Form) => pairs(&raw.body)
            .into_iter()
            .map(|p| BodyParam {
                name: form_decode(&p.name),
                value: form_decode(&p.value),
                editable_value: true,
            })
            .collect(),
        Some(BodyKind::Json) => members(&raw.body)
            .unwrap_or_default()
            .into_iter()
            .map(|m| {
                let value = &raw.body[m.value.0..m.value.1];
                BodyParam {
                    name: json_unquote(&raw.body[m.key.0..m.key.1]),
                    value: if value.starts_with('"') {
                        json_unquote(value)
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
            parts(&raw.body, &b)
                .into_iter()
                .map(|p| BodyParam {
                    name: raw.body[p.name.0..p.name.1].to_string(),
                    value: if p.file {
                        format!("{} bytes of file content", p.content.1 - p.content.0)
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

/// The request with body parameter `index`'s name or value replaced by `text`, written as the
/// body's kind writes it (form-encoded, a JSON string or a raw JSON value, a multipart name).
pub fn set_body_param(raw: &Raw, index: usize, field: Field, text: &str) -> Raw {
    let mut out = raw.clone();
    match body_kind(raw) {
        Some(BodyKind::Form) => {
            let mut list = pairs(&raw.body);
            if let Some(p) = list.get_mut(index) {
                match field {
                    Field::Name => p.name = form_encode(text),
                    Field::Value => p.value = form_encode(text),
                }
            }
            out.body = join_pairs(&list);
        }
        Some(BodyKind::Json) => {
            if let Some(m) = members(&raw.body).and_then(|ms| ms.get(index).copied()) {
                out.body = match field {
                    Field::Name => splice(&raw.body, m.key, &json_string(text)),
                    Field::Value => {
                        let was_string = raw.body[m.value.0..].starts_with('"');
                        let written = if !was_string
                            && serde_json::from_str::<serde_json::Value>(text).is_ok()
                        {
                            text.trim().to_string()
                        } else {
                            json_string(text)
                        };
                        splice(&raw.body, m.value, &written)
                    }
                };
            }
        }
        Some(BodyKind::Multipart) => {
            if let Some(b) = boundary(&raw.content_type_raw())
                && let Some(p) = parts(&raw.body, &b).get(index)
            {
                out.body = match field {
                    Field::Name => {
                        let clean: String = text
                            .chars()
                            .filter(|c| !matches!(c, '"' | '\r' | '\n'))
                            .collect();
                        splice(&raw.body, p.name, &clean)
                    }
                    Field::Value if !p.file && !text.contains(&format!("--{b}")) => {
                        splice(&raw.body, p.content, text)
                    }
                    Field::Value => raw.body.clone(),
                };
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

fn form_body(params: &[(String, String)]) -> String {
    params
        .iter()
        .map(|(n, v)| format!("{}={}", form_encode(n), form_encode(v)))
        .collect::<Vec<_>>()
        .join("&")
}

/// A boundary that appears nowhere in `content`.
fn fresh_boundary(content: &str) -> String {
    let mut n: u64 = content.bytes().fold(0xcbf2_9ce4_8422_2325, |h, b| {
        (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3)
    });
    loop {
        let b = format!("----PentaBoundary{n:016x}");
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
            out.body = form_body(&params);
            out.set_header(
                "Content-Type",
                "application/x-www-form-urlencoded".to_string(),
            );
        }
        BodyKind::Json => {
            let fields = params
                .iter()
                .map(|(n, v)| format!("{}:{}", json_string(n), json_string(v)))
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
                let name: String = n
                    .chars()
                    .filter(|c| !matches!(c, '"' | '\r' | '\n'))
                    .collect();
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
    let (path, query) = split_target(target);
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
        Some(_) => form_body(&param_list(raw)),
        None => String::new(),
    };
    let moved: String = moved.trim().chars().filter(|c| !c.is_control()).collect();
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
    fn an_untouched_message_round_trips_exactly() {
        assert_eq!(Raw::parse(POST).to_text(), POST);
        let lf = "GET / HTTP/1.1\nHost: a\n\n";
        assert_eq!(Raw::parse(lf).to_text(), lf);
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
        let out = set_query_param(&raw, 0, Field::Value, "1&z=2").to_text();
        assert!(
            out.starts_with("POST /cart?x=1%26z%3d2&y=a%20b HTTP/1.1\r\n"),
            "{out}"
        );
    }

    #[test]
    fn a_form_body_edit_keeps_content_length_right() {
        let raw = Raw::parse(POST);
        let out = set_body_param(&raw, 1, Field::Value, "Alice Smith").to_text();
        assert_eq!(body(&out), "q=1&name=Alice%20Smith");
        assert_eq!(cl(&out), body(&out).len());
    }

    #[test]
    fn cookies_edit_back_into_one_header_without_injection() {
        let raw = Raw::parse(POST);
        assert_eq!(cookies(&raw)[1], ("theme".to_string(), "dark".to_string()));
        let out = set_cookie(&raw, 1, Field::Value, "light; admin=1\r\nX: y");
        assert_eq!(
            out.header("cookie"),
            Some("sid=abc; theme=light admin=1X: y")
        );
        assert_eq!(out.headers().len(), raw.headers().len());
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
        let out = set_header(&raw, 4, Field::Value, "w").to_text();
        assert_eq!(out, text.replace("X-Last:v", "X-Last: w"));
        let out = set_header(&raw, 1, Field::Name, "X-Renamed").to_text();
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
    fn header_edits_cannot_add_lines() {
        let out = set_header(
            &Raw::parse(POST),
            0,
            Field::Value,
            "evil.test\r\nX-Injected: 1",
        );
        assert_eq!(out.header("host"), Some("evil.testX-Injected: 1"));
        assert!(!out.to_text().contains("\r\nX-Injected"));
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
        let out = set_body_param(&raw, 0, Field::Value, "true");
        assert_eq!(
            out.body,
            "{\"b\": true, \"a\": \"x\\\"y\", \"o\": {\"k\": [1,2]}}"
        );
        let out = set_body_param(&raw, 1, Field::Value, "q\"");
        assert!(out.body.contains("\"a\": \"q\\\"\""), "{}", out.body);
        let out = set_body_param(&raw, 2, Field::Name, "renamed");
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
        let out = set_body_param(&raw, 0, Field::Name, "login\"x");
        assert!(out.body.contains("name=\"loginx\""), "{}", out.body);
        let out = set_body_param(&raw, 0, Field::Value, "alice");
        assert!(out.body.contains("\r\n\r\nalice\r\n--XyZ"), "{}", out.body);
        assert_eq!(set_body_param(&raw, 1, Field::Value, "x").body, raw.body);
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
            ct.starts_with("multipart/form-data; boundary=----PentaBoundary"),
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
}

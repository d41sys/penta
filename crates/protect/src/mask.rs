//! Where the secrets of a text are, and how they are taken out.
//!
//! Two duties, two modes, and a caller chooses one by name on
//! [`SecretScanner`](crate::SecretScanner):
//!
//! - Readable ([`redact_readable`](crate::SecretScanner::redact_readable)): a person or a
//!   reviewer has to read the text as it is, so only recognised tokens go, by their exact spans.
//! - Safe ([`redact_safe`](crate::SecretScanner::redact_safe)): the text goes to a model or
//!   leaves the workspace, so what is written where a credential belongs goes too, and hiding
//!   too much is not a defect. This module finds those places: header lines, JSON members and
//!   header pairs (also escaped inside another string), `name=value` fields, bearer tokens and
//!   database URIs.
//!
//! Masking keeps what holds the text together. The markers Penta frames untrusted text with are
//! never touched, and what stands between them is masked on its own ([`frame_markers`]). A text
//! that is JSON as a whole stays JSON of the same shape ([`keep_shape`]), and a quote that ends
//! a string opens no value.
//!
//! Every search here runs forward once: what ends a value is looked up through [`Seek`], which
//! never scans the same bytes twice.

use std::collections::HashMap;
use std::ops::Range;
use std::sync::LazyLock;

use regex::Regex;

const MASK: &str = "[REDACTED]";

/// The tag [`domain::redact_private_keys`] writes, and how far after it key data is looked for.
const KEY_TAG: &str = "[REDACTED:SEC-PRIVATE-KEY]";
const KEY_WINDOW: usize = 64 * 1024;

/// A stretch of text to take out.
#[derive(Debug, Clone)]
pub(crate) struct Span {
    pub range: Range<usize>,
    /// The detector that found it, named in the tag that replaces it.
    pub rule: Option<&'static str>,
    /// The tag is written in quotes, so that JSON stays JSON where a number stood; set by
    /// [`keep_shape`].
    pub quoted: bool,
}

impl Span {
    pub fn new(range: Range<usize>) -> Self {
        Self {
            range,
            rule: None,
            quoted: false,
        }
    }

    pub fn of(rule: &'static str, range: Range<usize>) -> Self {
        Self {
            rule: Some(rule),
            ..Self::new(range)
        }
    }
}

/// What stands for a secret instead of being one: a vault handle or a redaction tag.
static STAND_IN: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r#"\{\{vault:[^{}\s"'\\]{1,128}\}\}|\[REDACTED(?::[A-Z0-9-]+)?\]"#).ok()
});

const SCHEMES: [&str; 12] = [
    "bearer",
    "basic",
    "token",
    "apikey",
    "digest",
    "negotiate",
    "ntlm",
    "oauth",
    "hawk",
    "aws4-hmac-sha256",
    "jwt",
    "dpop",
];

fn is_scheme(word: &str) -> bool {
    SCHEMES
        .iter()
        .any(|scheme| word.eq_ignore_ascii_case(scheme))
}

/// `text` with every span taken out, and how many tags that wrote. Spans that overlap are one.
/// A vault handle or a tag inside a span stays, so that masking twice changes nothing.
pub(crate) fn apply(
    text: &str,
    mut spans: Vec<Span>,
    label: Option<&dyn Fn(&str) -> String>,
) -> (String, usize) {
    let Some(stand_in) = STAND_IN.as_ref() else {
        return (MASK.to_string(), 1);
    };
    spans.retain(|span| !span.range.is_empty());
    if spans.is_empty() {
        return (text.to_string(), 0);
    }
    spans.sort_by_key(|span| (span.range.start, usize::MAX - span.range.end));
    let kept: Vec<Range<usize>> = stand_in.find_iter(text).map(|m| m.range()).collect();
    let mut out = String::with_capacity(text.len());
    let (mut done, mut count, mut i) = (0, 0, 0);
    while i < spans.len() {
        let first = &spans[i];
        let (start, mut end) = (first.range.start, first.range.end);
        // The tag names a detector when one found all of it.
        let (mut rule, mut quoted) = (first.rule, first.quoted);
        let mut inner_rule = first.rule;
        let mut plain = first.rule.is_none();
        i += 1;
        while let Some(next) = spans.get(i).filter(|next| next.range.start < end) {
            if next.range == (start..end) {
                rule = rule.or(next.rule);
            }
            if next.range.end > end {
                end = next.range.end;
                (rule, quoted) = (None, false);
            }
            inner_rule = inner_rule.or(next.rule);
            plain |= next.rule.is_none();
            i += 1;
        }
        let rule = rule.or(if plain { None } else { inner_rule });
        let mut tag = match (label, rule) {
            (Some(label), _) => label(&text[start..end]),
            (None, Some(rule)) => format!("[REDACTED:{rule}]"),
            (None, None) => MASK.to_string(),
        };
        if quoted {
            tag = format!("\"{tag}\"");
        }
        let from = kept.partition_point(|k| k.end <= start);
        let inside = kept[from..].iter().take_while(|k| k.start < end);
        let mut at = start.max(done);
        out.push_str(&text[done..at]);
        let mut any = false;
        let mut segment = |out: &mut String, part: &str, whole: bool| {
            let word = part.trim();
            // Beside a stand-in only what could be a secret of its own is taken.
            if whole || (word.chars().any(char::is_alphanumeric) && !is_scheme(word)) {
                out.push_str(&tag);
                count += 1;
            } else {
                out.push_str(part);
            }
        };
        for stand in inside {
            any = true;
            if stand.start > at {
                segment(&mut out, &text[at..stand.start], false);
                at = stand.start;
            }
            if stand.end > at {
                out.push_str(&text[at..stand.end]);
                at = stand.end;
            }
        }
        if end > at {
            segment(&mut out, &text[at..end], !any);
            at = end;
        }
        done = at;
    }
    out.push_str(&text[done..]);
    (out, count)
}

/// The tags that open and close a frame of untrusted text, as written or inside a string.
static MARKER: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r#"<(?P<end>/)?(?:untrusted_data nonce=\\*"(?P<data>[A-Za-z0-9_-]{1,128})\\*"(?: source=\\*"[^"<>\r\n]{0,256}")?|untrusted_mcp_output_(?P<mcp>[A-Za-z0-9_-]{1,128}))>"#,
    )
    .ok()
});

/// Where the markers of the frames in `text` stand; `None` when the pattern did not compile.
///
/// Only a pair counts: an opening tag with a line break after it and, further on, the closing tag
/// of the same kind and nonce with one before it, as a frame is written. A page can write a
/// lone tag, or a pair on one line, and neither divides a mask.
pub(crate) fn frame_markers(text: &str) -> Option<Vec<Range<usize>>> {
    let mut open: HashMap<(bool, &str), Vec<Range<usize>>> = HashMap::new();
    let mut markers = Vec::new();
    for found in MARKER.as_ref()?.captures_iter(text) {
        let Some(tag) = found.get(0) else { continue };
        let (data, nonce) = match (found.name("data"), found.name("mcp")) {
            (Some(nonce), _) => (true, nonce),
            (None, Some(nonce)) => (false, nonce),
            (None, None) => continue,
        };
        let key = (data, nonce.as_str());
        let (before, after) = (&text[..tag.start()], &text[tag.end()..]);
        if found.name("end").is_none() {
            // As written, or inside a JSON string.
            if after.starts_with(['\n', '\r']) || after.starts_with("\\n") {
                open.entry(key).or_default().push(tag.range());
            }
        } else if (before.ends_with('\n') || before.ends_with("\\n"))
            && let Some(opening) = open.get_mut(&key).and_then(Vec::pop)
        {
            markers.extend([opening, tag.range()]);
        }
    }
    markers.sort_by_key(|marker| marker.start);
    Some(markers)
}

/// The next place something ends, remembered: asked in any order of growing positions, the
/// text is read once.
#[derive(Default)]
struct Seek {
    /// Where the last search began and what it found.
    last: Option<(usize, usize, usize)>,
}

impl Seek {
    /// The first hit at or after `from`, as its start and end; the end of the text when none.
    fn at(
        &mut self,
        from: usize,
        len: usize,
        find: impl FnOnce() -> Option<(usize, usize)>,
    ) -> (usize, usize) {
        if let Some((began, start, end)) = self.last
            && began <= from
            && from <= start
        {
            return (start, end);
        }
        let (start, end) = find().unwrap_or((len, len));
        self.last = Some((from, start, end));
        (start, end)
    }
}

/// How a quote is written: the character and the backslashes before it, one set for each level
/// of JSON string it is escaped in.
#[derive(Clone, Copy)]
struct Quote {
    mark: u8,
    escapes: usize,
}

/// Deeper escaping than this is not followed; such a string is masked to the end of its line.
const MAX_ESCAPES: usize = 15;

impl Quote {
    fn written(delimiter: &str) -> Option<Self> {
        let mark = *delimiter.as_bytes().last()?;
        Some(Self {
            mark,
            escapes: (delimiter.len() - 1).min(MAX_ESCAPES),
        })
    }

    fn slot(self) -> usize {
        let mark = match self.mark {
            b'"' => 0,
            b'\'' => 1,
            _ => 2,
        };
        mark * (MAX_ESCAPES + 1) + self.escapes
    }

    /// Whether a quote after `run` backslashes ends the string this one opened, or the string
    /// that holds it.
    fn closed_by(self, run: usize) -> bool {
        run % (2 * self.escapes + 2) == self.escapes || run < self.escapes
    }
}

/// The text being masked and what has been looked up in it.
struct Doc<'t> {
    text: &'t str,
    spans: Vec<Span>,
    quotes: Vec<Seek>,
    space: Seek,
    newline: Seek,
    escaped_newline: Seek,
    ampersand: Seek,
    next_field: Seek,
    scalar: Seek,
    /// Of a text that is JSON as a whole: no value leaves a string.
    json: Option<Json>,
    /// How far a header value has been masked, for cookies and for the others.
    covered: [usize; 2],
}

fn find_from(text: &str, from: usize, hit: impl Fn(usize, u8) -> bool) -> Option<(usize, usize)> {
    text.as_bytes()[from..]
        .iter()
        .enumerate()
        .find(|&(i, &b)| hit(from + i, b))
        .map(|(i, _)| (from + i, from + i + 1))
}

/// The strings of a text that is JSON as a whole.
pub(crate) struct Json {
    /// What each string holds, between its quotes.
    strings: Vec<Range<usize>>,
    /// The escapes in them, each of which is one character.
    escapes: Vec<Range<usize>>,
}

/// `text` read as JSON, when the whole of it is an object or an array.
pub(crate) fn json(text: &str) -> Option<Json> {
    let trimmed = text.trim_start();
    if !(trimmed.starts_with('{') || trimmed.starts_with('['))
        || serde_json::from_str::<serde::de::IgnoredAny>(text).is_err()
    {
        return None;
    }
    let (mut strings, mut escapes) = (Vec::new(), Vec::new());
    let mut open = None;
    let mut bytes = text.bytes().enumerate();
    while let Some((i, b)) = bytes.next() {
        match (b, open) {
            (b'\\', Some(_)) => {
                let long = bytes.next().is_some_and(|(_, b)| b == b'u');
                if long {
                    bytes.nth(3);
                }
                escapes.push(i..i + if long { 6 } else { 2 });
            }
            (b'"', Some(start)) => {
                strings.push(start..i);
                open = None;
            }
            (b'"', None) => open = Some(i + 1),
            _ => {}
        }
    }
    Some(Json { strings, escapes })
}

/// The number that holds `at`, outside every string of a JSON text.
fn number_at(text: &str, at: usize) -> Option<Range<usize>> {
    let part = |b: &u8| b.is_ascii_digit() || b"+-.eE".contains(b);
    let bytes = text.as_bytes();
    let start = at - bytes[..at].iter().rev().take_while(|b| part(b)).count();
    let end = at + bytes[at..].iter().take_while(|b| part(b)).count();
    matches!(bytes.get(start), Some(b'0'..=b'9' | b'-')).then_some(start..end)
}

/// Cut `spans` down to what may be replaced in a JSON text without changing its shape: the
/// inside of a string, short of any frame marker and of half an escape, or a whole number,
/// which the tag replaces in quotes.
pub(crate) fn keep_shape(text: &str, json: &Json, spans: &mut Vec<Span>) {
    let markers = frame_markers(text).unwrap_or_default();
    let escape_over = |at: usize| {
        let after = json.escapes.partition_point(|e| e.end <= at);
        json.escapes.get(after).filter(|e| e.start < at)
    };
    spans.retain_mut(|span| {
        let Range { mut start, mut end } = span.range;
        let after = json.strings.partition_point(|s| s.end <= start);
        let Some(string) = json.strings.get(after).filter(|s| s.start <= start) else {
            // A number; anything else out there is what holds the JSON together.
            let Some(number) = number_at(text, start) else {
                return false;
            };
            (span.range, span.quoted) = (number, true);
            return true;
        };
        end = end.min(string.end);
        let marker = markers.partition_point(|m| m.end <= start);
        if let Some(marker) = markers.get(marker) {
            if marker.start <= start {
                start = marker.end;
            } else {
                end = end.min(marker.start);
            }
        }
        start = escape_over(start).map_or(start, |e| e.start);
        end = escape_over(end).map_or(end, |e| e.end);
        span.range = start..end.max(start);
        true
    });
}

/// What a credential's name says about how its value is written.
#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Cookie,
    SetCookie,
    /// A credential header: a scheme and a token.
    Auth,
    Secret,
}

impl Kind {
    fn of(name: &str) -> Self {
        match name.to_ascii_lowercase().as_str() {
            "cookie" => Self::Cookie,
            "set-cookie" => Self::SetCookie,
            "authorization"
            | "proxy-authorization"
            | "x-api-key"
            | "apikey"
            | "api-key"
            | "api_key"
            | "x-auth-token"
            | "x-access-token" => Self::Auth,
            _ => Self::Secret,
        }
    }

    fn is_cookie(self) -> bool {
        matches!(self, Self::Cookie | Self::SetCookie)
    }
}

/// The names `Set-Cookie` gives its own attributes; their values are not secrets.
const COOKIE_ATTRIBUTES: [&str; 10] = [
    "path",
    "domain",
    "expires",
    "max-age",
    "samesite",
    "secure",
    "httponly",
    "partitioned",
    "priority",
    "version",
];

/// Whether `name` is the name of a cookie pair and not some other text holding a `=`. A tag
/// written there by an earlier mask does not change that.
fn is_cookie_name(name: &str) -> bool {
    let plain = match STAND_IN.as_ref() {
        Some(stand_in) => stand_in.replace_all(name, ""),
        None => return false,
    };
    !name.is_empty()
        && plain
            .bytes()
            .all(|b| b.is_ascii_graphic() && !b"()<>@,;:\\\"/[]?={}".contains(&b))
}

/// The spans of the secrets in `value`, the value of a credential of `kind` at `at` in the text.
/// Cookie names, cookie attributes and the authentication scheme stay, since they are what an
/// analyst reasons about.
fn value_spans(kind: Kind, value: &str, at: usize, spans: &mut Vec<Span>) {
    let trimmed = value.trim_start();
    let at = at + value.len() - trimmed.len();
    let value = trimmed.trim_end();
    let mut push = |from: usize, part: &str| spans.push(Span::new(from..from + part.len()));
    match kind {
        Kind::Cookie | Kind::SetCookie => {
            let mut from = at;
            for (i, piece) in value.split(';').enumerate() {
                let body = piece.trim_start();
                let start = from + piece.len() - body.len();
                let body = body.trim_end();
                from += piece.len() + 1;
                let attribute = |name: &str| {
                    kind == Kind::SetCookie
                        && i > 0
                        && COOKIE_ATTRIBUTES
                            .iter()
                            .any(|known| name.eq_ignore_ascii_case(known))
                };
                let pair = body
                    .split_once('=')
                    .filter(|(name, _)| is_cookie_name(name.trim_end()));
                match pair {
                    Some((name, _)) if domain::is_csrf_name(name.trim_end()) => {}
                    Some((name, v)) => {
                        // A value with `=` in it can be further cookies joined to an attribute.
                        if !attribute(name.trim_end()) || v.contains('=') {
                            let secret = v.trim_start();
                            push(start + body.len() - secret.len(), secret);
                        }
                    }
                    None => {
                        if !attribute(body) {
                            push(start, body);
                        }
                    }
                }
            }
        }
        Kind::Auth => match value.split_once([' ', '\t']) {
            Some((scheme, rest)) if is_scheme(scheme) => {
                let rest = rest.trim_start();
                push(at + value.len() - rest.len(), rest);
            }
            // A scheme with nothing after it names how to authenticate and holds no secret.
            None if is_scheme(value) => {}
            _ => push(at, value),
        },
        Kind::Secret => push(at, value),
    }
}

/// The value of a credential header named `lower`, with its secrets masked.
pub(crate) fn mask_header_value(lower: &str, value: &str) -> String {
    let mut spans = Vec::new();
    value_spans(Kind::of(lower), value, 0, &mut spans);
    apply(value, spans, None).0
}

impl<'t> Doc<'t> {
    fn new(text: &'t str) -> Self {
        Self {
            text,
            spans: Vec::new(),
            quotes: std::iter::repeat_with(Seek::default)
                .take(3 * (MAX_ESCAPES + 1))
                .collect(),
            space: Seek::default(),
            newline: Seek::default(),
            escaped_newline: Seek::default(),
            ampersand: Seek::default(),
            next_field: Seek::default(),
            scalar: Seek::default(),
            json: json(text),
            covered: [0; 2],
        }
    }

    /// Where the string that `quote` opened before `from` ends: its closing delimiter, or, when
    /// it has none, the end of its line, so that what follows stays, a frame's end among it.
    fn close(&mut self, quote: Quote, from: usize) -> (usize, usize) {
        let text = self.text;
        let found = self.quotes[quote.slot()].at(from, text.len(), || {
            let mut run = 0;
            for (i, &b) in text.as_bytes()[from..].iter().enumerate() {
                if b == b'\\' {
                    run += 1;
                    continue;
                }
                if b == quote.mark && quote.closed_by(run) {
                    let at = from + i;
                    return Some((at - run.min(quote.escapes), at + 1));
                }
                run = 0;
            }
            None
        });
        let end = if found.0 < text.len() {
            found.0
        } else {
            self.line_end(from)
        };
        // A value written inside a JSON string does not leave it.
        let bound = self.within_string(from, end);
        if bound < end || found.0 == text.len() {
            return (bound, bound);
        }
        found
    }

    /// Whether the quote written at `delimiter` is the one that ends a string of a JSON text,
    /// as the last one of `"password="` is, and so opens no value. Only a text that is JSON
    /// says so; anywhere else a quote there is taken to open one, and what follows is masked.
    fn ends_string(&self, delimiter: &Range<usize>) -> bool {
        self.json.as_ref().is_some_and(|json| {
            json.strings
                .binary_search_by_key(&(delimiter.end - 1), |s| s.end)
                .is_ok()
        })
    }

    fn space_end(&mut self, from: usize) -> usize {
        let text = self.text;
        self.space
            .at(from, text.len(), || {
                find_from(text, from, |_, b| b.is_ascii_whitespace())
            })
            .0
    }

    fn line_end(&mut self, from: usize) -> usize {
        let text = self.text;
        self.newline
            .at(from, text.len(), || {
                find_from(text, from, |_, b| b == b'\r' || b == b'\n')
            })
            .0
    }

    /// The next line break written as `\n` or `\r`, for a line inside a string.
    fn escaped_line_end(&mut self, from: usize) -> usize {
        let text = self.text;
        self.escaped_newline
            .at(from, text.len(), || {
                find_from(text, from, |i, b| {
                    b == b'\\' && matches!(text.as_bytes().get(i + 1), Some(b'n' | b'r'))
                })
            })
            .0
    }

    /// `end`, or the end of the JSON string that holds `from` when that comes first.
    fn within_string(&self, from: usize, end: usize) -> usize {
        let strings = self.json.as_ref().map_or(&[][..], |json| &json.strings);
        let after = strings.partition_point(|s| s.end < from);
        match strings.get(after) {
            Some(string) if string.start <= from => end.min(string.end),
            _ => end,
        }
    }

    fn mask(&mut self, kind: Kind, range: Range<usize>) {
        if range.is_empty() {
            return;
        }
        // Each cookie list and scheme is read once, however many names stand before it.
        if kind != Kind::Secret {
            let slot = usize::from(kind.is_cookie());
            if range.end <= self.covered[slot] {
                return;
            }
            self.covered[slot] = range.end;
        }
        value_spans(
            kind,
            &self.text[range.clone()],
            range.start,
            &mut self.spans,
        );
    }

    /// Mask from `from` up to white space, or the end of the string that holds it.
    fn mask_word(&mut self, from: usize) {
        let end = self.space_end(from);
        let end = self.within_string(from, end);
        self.spans.push(Span::new(from..end));
    }

    /// Mask the member value that starts at `at`, written after a quoted name: a string, an
    /// array of strings or a number. Objects are left to the names inside them.
    fn member(&mut self, kind: Kind, at: usize) {
        let text = self.text;
        let bytes = text.as_bytes();
        let quote_at = |i: usize| {
            let mark = i + bytes[i..].iter().take_while(|&&b| b == b'\\').count();
            matches!(bytes.get(mark), Some(b'"' | b'\'')).then(|| mark + 1)
        };
        if let Some(open) = quote_at(at) {
            if let Some(quote) = Quote::written(&text[at..open])
                && !self.ends_string(&(at..open))
            {
                let (end, after) = self.close(quote, open);
                self.mask(kind, open..end);
                // `""x` is a value that starts with a quote, not an empty one.
                if bytes.get(after).is_some_and(u8::is_ascii_alphanumeric) {
                    self.mask_word(after);
                }
            }
            return;
        }
        match bytes.get(at) {
            Some(b'[') => {
                let mut next = at + 1;
                loop {
                    next += bytes[next..]
                        .iter()
                        .take_while(|&&b| b.is_ascii_whitespace() || b == b',')
                        .count();
                    let Some(open) = (next < bytes.len()).then(|| quote_at(next)).flatten() else {
                        break;
                    };
                    let Some(quote) = Quote::written(&text[next..open]) else {
                        break;
                    };
                    // An array written inside a string ends with that string at the latest.
                    if self.within_string(at, next) < next || self.ends_string(&(next..open)) {
                        break;
                    }
                    let (end, after) = self.close(quote, open);
                    value_spans(kind, &text[open..end], open, &mut self.spans);
                    next = after;
                }
            }
            Some(b'{') | None => {}
            Some(_) => {
                let end = self
                    .scalar
                    .at(at, text.len(), || {
                        find_from(text, at, |_, b| {
                            b.is_ascii_whitespace() || b",}]".contains(&b)
                        })
                    })
                    .0;
                if !matches!(&text[at..end], "" | "null" | "true" | "false") {
                    self.spans.push(Span::new(at..end));
                }
            }
        }
    }

    /// `{"value":"…","name":"Cookie"}`: mask the value written before the name at `name_at`.
    fn value_before_name(&mut self, kind: Kind, name_at: usize, floor: usize) {
        static NAME_KEY: LazyLock<Option<Regex>> = LazyLock::new(|| {
            Regex::new(r#"(["'])\s*,\s*(\\*)["'](?:name|key|header)\\*["']\s*:\s*\\*["']$"#).ok()
        });
        static VALUE_KEY: LazyLock<Option<Regex>> =
            LazyLock::new(|| Regex::new(r#"\\*["']value\\*["']\s*:\s*\\*["']$"#).ok());
        let text = self.text;
        let tail = |end: usize| {
            let start = text.floor_char_boundary(end.saturating_sub(64).max(floor.min(end)));
            (start, &text[start..end])
        };
        let (start, before) = tail(name_at);
        let Some(caps) = NAME_KEY.as_ref().and_then(|re| re.captures(before)) else {
            return;
        };
        let (Some(mark), Some(escapes)) = (caps.get(1), caps.get(2)) else {
            return;
        };
        // The value's closing quote is escaped as the quotes of the name's key are; any
        // further backslashes before it are the value's own.
        let quote = Quote {
            mark: text.as_bytes()[start + mark.start()],
            escapes: escapes.len().min(MAX_ESCAPES),
        };
        let value_end = (start + mark.start()).saturating_sub(quote.escapes);
        // Back to the quote that opened the value, no further than the name before.
        let bytes = text.as_bytes();
        let open = (floor..value_end).rev().find(|&i| {
            bytes[i] == quote.mark && {
                let run = bytes[floor..i].iter().rev().take_while(|&&b| b == b'\\');
                quote.closed_by(run.count())
            }
        });
        let Some(open) = open else {
            return;
        };
        let (_, key) = tail(open + 1);
        if VALUE_KEY.as_ref().is_some_and(|re| re.is_match(key)) {
            self.mask(kind, open + 1..value_end);
        }
    }
}

/// A credential's name and what follows it.
static NAME: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)(?P<name>set-cookie|cookie|proxy-authorization|authorization|x-api-key|api[_-]?key|x-auth-token|x-access-token|access[_-]?token|refresh[_-]?token|id[_-]?token|client[_-]?secret|passw(?:or)?d|token|secret)(?:(?P<close>\\*["'])(?:\s*(?P<qsep>=>|:|,|={1,3})\s*)?|(?P<sep>\\*[ \t]*(?::=|=>|={1,3}|:)[ \t]*)(?P<open>\\*["'`])?)"#,
    )
    .ok()
});

/// Mask what follows every credential name in the text.
fn named(doc: &mut Doc<'_>, names: &Regex) {
    let text = doc.text;
    let bytes = text.as_bytes();
    // Where the last name ended, and where the last name and the word holding it began.
    let (mut floor, mut last_name, mut last_word) = (0, 0, 0);
    for caps in names.captures_iter(text) {
        let Some(name) = caps.name("name") else {
            continue;
        };
        // `token` and `secret` are ordinary words: only a JSON member of that very name counts.
        if (name.as_str().eq_ignore_ascii_case("token")
            || name.as_str().eq_ignore_ascii_case("secret"))
            && (caps.name("close").is_none()
                || !matches!(bytes[..name.start()].last(), Some(b'"' | b'\'')))
        {
            continue;
        }
        let kind = Kind::of(name.as_str());
        let mut word = name.start();
        while word > last_name
            && (bytes[word - 1].is_ascii_alphanumeric() || matches!(bytes[word - 1], b'_' | b'-'))
        {
            word -= 1;
        }
        if word == last_name && last_name > 0 {
            word = last_word;
        }
        // An anti-forgery token is read and sent back, as `csrf_access_token` is.
        if domain::is_csrf_name(&text[word..name.end()]) {
            continue;
        }
        let at = caps.get(0).map_or(name.end(), |m| m.end());
        let before = floor;
        (floor, last_name, last_word) = (at, name.start(), word);

        if caps.name("close").is_some() {
            // A quoted name: a JSON member, a header pair, or an object naming the header.
            doc.value_before_name(kind, name.start(), before);
            let Some(sep) = caps.name("qsep").map(|m| m.as_str()) else {
                continue;
            };
            if sep == "," {
                let pair = |i: usize| {
                    let mark = i + bytes[i..].iter().take_while(|&&b| b == b'\\').count();
                    matches!(bytes.get(mark), Some(b'"' | b'\'')).then(|| mark + 1)
                };
                let Some(open) = pair(at) else { continue };
                let Some(quote) = Quote::written(&text[at..open]) else {
                    continue;
                };
                if doc.ends_string(&(at..open)) {
                    continue;
                }
                let (end, after) = doc.close(quote, open);
                let member = text[after..].trim_start().strip_prefix(':');
                match member {
                    // `{"name":"Cookie","value":…}`; any other key is no value.
                    Some(value) if &text[open..end] == "value" => {
                        doc.member(kind, text.len() - value.trim_start().len());
                    }
                    Some(_) => {}
                    None => doc.mask(kind, open..end),
                }
            } else {
                doc.member(kind, at);
            }
            continue;
        }

        let Some(sep) = caps.name("sep") else {
            continue;
        };
        // The separator itself, without the backslashes and spaces around it.
        let written = sep.as_str().trim_start_matches('\\').trim();
        // `password::new` is a path.
        if sep.as_str() == ":" && caps.name("open").is_none() && bytes.get(at) == Some(&b':') {
            continue;
        }
        // `Authorization` carries a scheme and a token however it is written, so all of what
        // follows it goes; an API key in `name=value` is a field.
        let header = kind.is_cookie()
            || (kind == Kind::Auth
                && (written == ":"
                    || name
                        .as_str()
                        .to_ascii_lowercase()
                        .ends_with("authorization")));
        // The quote the name is written in, as in `-H 'Cookie: …'`.
        let around = (word > 0 && matches!(bytes[word - 1], b'"' | b'\'' | b'`')).then(|| {
            let run = bytes[..word - 1].iter().rev().take_while(|&&b| b == b'\\');
            Quote {
                mark: bytes[word - 1],
                escapes: run.take(MAX_ESCAPES).count(),
            }
        });

        // A header line goes to its end, whatever its value starts with, also one in quotes as
        // in `-H 'Cookie: …'`: a quote in it may open a value as well as close the line.
        let line_value = header && written == ":";
        // The quote after `password=` may be the one that ends the string the name is in.
        if caps
            .name("open")
            .is_some_and(|mark| doc.ends_string(&mark.range()))
        {
            continue;
        }
        // In `password=>x`, written tight, the `>` may as well be the value's first character:
        // what a quote there opens goes, and so does the field from the `>` on.
        let tight = sep.as_str() == "=>";
        if tight
            && let Some(mark) = caps.name("open")
            && let Some(quote) = Quote::written(mark.as_str())
        {
            let end = doc.close(quote, at).0;
            doc.mask(kind, at..end);
        }
        let open = caps.name("open").filter(|_| !line_value && !tight);
        let at = match caps.name("open") {
            _ if tight => sep.start() + 1,
            Some(open) if line_value => open.start(),
            _ => at,
        };
        if let Some(open) = open {
            let Some(quote) = Quote::written(open.as_str()) else {
                continue;
            };
            let (end, after) = doc.close(quote, at);
            doc.mask(kind, at..end);
            // What is written against the closing quote, as in `"two"words`, is the value too.
            // Inside the quotes the name is written in, only what touches the quote counts.
            let touches = bytes.get(after).is_some_and(u8::is_ascii_alphanumeric);
            let rest = doc.space_end(after);
            if touches || (around.is_none() && text[after..rest].chars().any(char::is_alphanumeric))
            {
                doc.mask_word(after);
            }
            continue;
        }

        if header {
            let mut end = doc.line_end(at);
            let lead = &text[..word];
            // The line may be indented. The name, as read back from its end, takes in the letter of
            // an escape written against it, as the `n` of `\ncookie`.
            let escape = usize::from(lead.ends_with('\\') && word < bytes.len());
            let mut before = text[..word + escape].trim_end_matches([' ', '\t']);
            while let Some(rest) = before.strip_suffix("\\t") {
                before = rest.trim_end_matches(' ');
            }
            if (before.ends_with("\\n") || before.ends_with("\\r")) && doc.json.is_some() {
                end = end.min(doc.escaped_line_end(at));
            }
            let end = doc.within_string(at, end);
            doc.mask(kind, at..end);
            continue;
        }

        // A field: it ends at white space, and in a form body at the next field.
        let mut start = at;
        let mut end = doc.space_end(at);
        let in_query = word > 0 && matches!(bytes[word - 1], b'&' | b'?');
        if in_query {
            let next = doc
                .ampersand
                .at(at, text.len(), || find_from(text, at, |_, b| b == b'&'));
            end = end.min(next.0);
        } else if written == "=" {
            let next = doc.next_field.at(at, text.len(), || {
                static NEXT: LazyLock<Option<Regex>> =
                    LazyLock::new(|| Regex::new(r"&[A-Za-z0-9_.\[\]%+-]{1,64}=").ok());
                let found = NEXT.as_ref()?.find_at(text, at)?;
                Some((found.start(), found.end()))
            });
            end = end.min(next.0);
        }
        if kind == Kind::Auth && is_scheme(&text[start..end]) {
            let rest = &text[end..];
            start = end + rest.len() - rest.trim_start_matches([' ', '\t']).len();
            end = doc.space_end(start);
        }
        // In quotes, as in `-d 'password=two words'`, the value is also what the quotes hold.
        if let Some(quote) = around {
            end = end.max(doc.close(quote, start).0);
        }
        let end = doc.within_string(start, end);
        doc.mask(Kind::Secret, start..end.max(start));
    }
}

/// Every password of every database URI, whatever its characters. The whole URI goes.
fn database_uris(doc: &mut Doc<'_>, scheme: &Regex) {
    let text = doc.text;
    let mut schemes = scheme.find_iter(text).peekable();
    while let Some(found) = schemes.next() {
        let next = schemes.peek().map_or(text.len(), regex::Match::start);
        let end = doc.space_end(found.end()).min(next);
        let end = doc.within_string(found.end(), end);
        let authority = &text[found.end()..end];
        let Some(at) = authority.rfind('@') else {
            continue;
        };
        let Some((_, password)) = authority[..at].split_once(':') else {
            continue;
        };
        // A handle or a tag there is no password.
        if STAND_IN
            .as_ref()
            .and_then(|re| re.find(password))
            .is_some_and(|m| m.len() == password.len())
        {
            continue;
        }
        let after = &authority[at + 1..];
        let host = after.find(['\'', '"', '<', '>']).unwrap_or(after.len());
        doc.spans.push(Span::of(
            "SEC-DATABASE-URI",
            found.start()..found.end() + at + 1 + host,
        ));
    }
}

/// The patterns [`oauth_codes`] reads codes with.
struct CodeShapes {
    /// A run of text that can be one URL or form body.
    word: Regex,
    /// What parts its pairs, also as HTML, JSON and a URL inside a URL write it.
    pairs: Regex,
    assign: Regex,
    /// A URL under a header or member name that says it is where a browser was or goes.
    address: Regex,
    grant: Regex,
    json_code: Regex,
}

impl CodeShapes {
    fn new() -> Option<Self> {
        Some(Self {
            word: Regex::new(r#"(?:\\+u0026|\\+/|[^\s"'<>\\`])+"#).ok()?,
            pairs: Regex::new(r"(?i)&amp;|\\+u0026|%3F|%26|%23|[?&#]").ok()?,
            assign: Regex::new(r"(?i)=|%3D").ok()?,
            address: Regex::new(
                r#"(?i)\b(?:location|refresh|referr?er)(?:\\*["'])?\s*[:,]\s*(?:\\*["']value\\*["']\s*:\s*)?(?:\\*["'])?(?:\d+\s*;\s*)?(?:url\s*=\s*)?(?P<url>[^\s"'<>\\`]+)"#,
            )
            .ok()?,
            grant: Regex::new(r#"\\*["']grant_type\\*["']\s*:"#).ok()?,
            json_code: Regex::new(r#"\\*["']code\\*["']\s*:\s*\\*["'](?P<value>(?:\\+/|[^\s"'\\])+)"#)
                .ok()?,
        })
    }

    fn pair<'t>(&self, pair: &'t str) -> Option<(&'t str, &'t str)> {
        let at = self.assign.find(pair)?;
        Some((&pair[..at.start()], &pair[at.end()..]))
    }
}

/// Whether `value` looks like a code and not like a word, a number or a piece of program sent
/// in a parameter of that name. In an OAuth exchange a shorter one does.
fn is_code(value: &str, oauth: bool) -> bool {
    let has = |wanted: fn(&u8) -> bool| value.bytes().any(|b| wanted(&b));
    let long = value.len() >= 16;
    // The characters of a token, some also percent-encoded; `\\` is how JSON may write a `/`.
    // Those only some servers put in codes need the context: elsewhere `+` is a space.
    let (more, encoded): (&[u8], &[&str]) = if oauth {
        (b"+!*$", &["2F", "2B", "3D", "21", "2A", "24"])
    } else {
        (b"", &["2F", "2B", "3D"])
    };
    let token = |part: &str| {
        part.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~/=\\".contains(&b) || more.contains(&b))
    };
    let mut parts = value.split('%');
    parts.next().is_some_and(token)
        && parts.all(|part| {
            token(part)
                && part
                    .get(..2)
                    .is_some_and(|hex| encoded.iter().any(|known| hex.eq_ignore_ascii_case(known)))
        })
        // A path; in an OAuth exchange an encrypted token with an empty part.
        && (oauth || !value.contains(".."))
        && ((has(u8::is_ascii_alphabetic)
            && has(u8::is_ascii_digit)
            && (long || (oauth && value.len() >= 8)))
            || (long
                && has(u8::is_ascii_lowercase)
                && has(u8::is_ascii_uppercase)
                && value.contains(['-', '_', '.', '/'])))
}

/// The OAuth codes: a `code` in a query, a fragment or a form body whose value looks like one
/// (see [`is_code`]), and a JSON `code` beside a `grant_type`.
fn oauth_codes(doc: &mut Doc<'_>, shapes: &CodeShapes) {
    let text = doc.text;
    let offset = |part: &str| part.as_ptr() as usize - text.as_ptr() as usize;
    let span = |part: &str| Span::new(offset(part)..offset(part) + part.len());
    let addresses: Vec<usize> = shapes
        .address
        .captures_iter(text)
        .filter_map(|found| Some(found.name("url")?.start()))
        .collect();
    for word in shapes.word.find_iter(text) {
        let pairs = || shapes.pairs.split(word.as_str());
        // What a JSON text or a header line writes after the URL is no part of the code.
        let codes = || {
            pairs().filter_map(|pair| {
                let (name, value) = shapes.pair(pair)?;
                let value = value.split([',', ';', ']', '}']).next()?;
                name.eq_ignore_ascii_case("code").then_some(value)
            })
        };
        if codes().next().is_none() {
            continue;
        }
        let oauth = addresses
            .get(addresses.partition_point(|&at| at < word.start()))
            .is_some_and(|&at| at < word.end())
            || pairs().any(|pair| {
                shapes.pair(pair).is_some_and(|(name, _)| {
                    matches!(
                        name,
                        "state" | "session_state" | "redirect_uri" | "grant_type"
                    )
                })
            })
            || word.as_str().split_once('?').is_some_and(|(path, _)| {
                let path = path.to_ascii_lowercase();
                ["callback", "oauth", "oidc", "/cb"]
                    .iter()
                    .any(|shape| path.contains(shape))
            });
        doc.spans
            .extend(codes().filter(|code| is_code(code, oauth)).map(span));
    }
    if shapes.grant.is_match(text) {
        doc.spans.extend(
            shapes
                .json_code
                .captures_iter(text)
                .filter_map(|found| Some(found.name("value")?.as_str()))
                .filter(|code| is_code(code, true))
                .map(span),
        );
    }
}

/// The names a one-time code is sent under.
const ONE_TIME_NAMES: &str = "[th]?otp(?:[_-]?code)?|one[_-]?time[_-]?(?:code|password|passcode|pin)|\
    (?:mfa|2fa|two[_-]?factor|verification|sms|email|security|auth(?:orization)?)[_-]?(?:code|otp)|\
    passcode";

/// One-time codes, as a JSON member (also in a list) or a query or form field of one of
/// [`ONE_TIME_NAMES`]. A value without a digit says something about codes and is none, and a
/// JSON number under six digits is taken for an error number.
fn one_time_codes(doc: &mut Doc<'_>, codes: &Regex, item: &Regex) {
    let text = doc.text;
    let mut check = |at: std::ops::Range<usize>| {
        let value = &text[at.clone()];
        let digits = value.bytes().filter(u8::is_ascii_digit).count();
        let bare_number = digits == value.len() && !text[..at.start].ends_with(['"', '\'', '=']);
        if digits > 0 && (!bare_number || digits >= 6) {
            doc.spans.push(Span::new(at));
        }
    };
    for found in codes.captures_iter(text) {
        if let Some(value) = found.name("value").or_else(|| found.name("field")) {
            check(value.range());
        } else if let Some(list) = found.name("list") {
            for value in item.find_iter(list.as_str()) {
                check(list.start() + value.start()..list.start() + value.end());
            }
        }
    }
}

/// Where safe mode finds credentials in `text` by how it is written, added to `spans`. `false`
/// when a pattern did not compile, and nothing may be shown.
#[must_use]
pub(crate) fn written_secrets(text: &str, spans: &mut Vec<Span>) -> bool {
    static BEARER: LazyLock<Option<Regex>> =
        LazyLock::new(|| Regex::new(r"(?i)\bbearer[ \t]+").ok());
    // The token is read after the match, so that one `Bearer` in it is still found.
    static TOKEN: LazyLock<Option<Regex>> =
        LazyLock::new(|| Regex::new(r#"^[^\s"'<>\\,;\[\]]{8,}"#).ok());
    // Key data beside the tag of a private key, with other text written against it.
    static KEY_DATA: LazyLock<Option<Regex>> =
        LazyLock::new(|| Regex::new(r"(?:[A-Za-z0-9+/=]|\\/){40,}").ok());
    static DATABASE: LazyLock<Option<Regex>> = LazyLock::new(|| {
        Regex::new(r"(?i)\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?)://")
            .ok()
    });
    static CODES: LazyLock<Option<CodeShapes>> = LazyLock::new(CodeShapes::new);
    static ONE_TIME: LazyLock<Option<Regex>> = LazyLock::new(|| {
        Regex::new(&format!(
            r#"(?i)(?:\\*["'](?:{ONE_TIME_NAMES})\\*["']\s*:\s*(?:\[(?P<list>[^\[\]{{}}]{{0,2000}})|(?:\\*["'])?(?P<value>[A-Za-z0-9-]{{4,64}}))|(?:^|[?&\s"'])(?:{ONE_TIME_NAMES})=(?P<field>[A-Za-z0-9-]{{4,64}}))"#
        ))
        .ok()
    });
    static ITEM: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new(r"[A-Za-z0-9-]{4,64}").ok());
    let (Some(codes), Some(one_time), Some(item)) =
        (CODES.as_ref(), ONE_TIME.as_ref(), ITEM.as_ref())
    else {
        return false;
    };
    let (Some(names), Some(bearer), Some(token), Some(database), Some(key_data)) = (
        NAME.as_ref(),
        BEARER.as_ref(),
        TOKEN.as_ref(),
        DATABASE.as_ref(),
        KEY_DATA.as_ref(),
    ) else {
        return false;
    };
    let mut doc = Doc::new(text);
    named(&mut doc, names);
    database_uris(&mut doc, database);
    oauth_codes(&mut doc, codes);
    one_time_codes(&mut doc, one_time, item);
    for found in bearer.find_iter(text) {
        if let Some(value) = token.find(&text[found.end()..])
            // "Bearer authentication" is prose.
            && !value.as_str().bytes().all(|b| b.is_ascii_alphabetic())
        {
            let at = found.end();
            doc.spans.push(Span::new(at..at + value.end()));
        }
    }
    let mut keys = text.match_indices(KEY_TAG).peekable();
    while let Some((at, _)) = keys.next() {
        let from = at + KEY_TAG.len();
        let next = keys.peek().map_or(text.len(), |&(next, _)| next);
        let to = text.floor_char_boundary(next.min(from + KEY_WINDOW));
        for data in key_data.find_iter(&text[from..to]) {
            doc.spans
                .push(Span::new(from + data.start()..from + data.end()));
        }
    }
    spans.append(&mut doc.spans);
    true
}

#[cfg(test)]
mod code_tests {
    use crate::SecretScanner;

    #[test]
    fn oauth_and_one_time_codes_go_and_ordinary_codes_stay() {
        let scanner = SecretScanner::new();
        for text in [
            "GET /callback?code=Xy7Qm2Lx9aa",
            "/cb2?code=Xy7Qm2Lx9aa&state=s1",
            r#"{"path":"/app?state=s1&code=Xy7Qm2Lx9aa"}"#,
            "Location: https://a.example/done?code=Xy7Qm2Lx9aa",
            r#"[["location","https://a.example/done?code=Xy7Qm2Lx9aa"]]"#,
            r#""response_headers_json":"{\"Location\":\"/done#code=Xy7Qm2Lx9aa\"}""#,
            "code=Xy7Qm2Lx9aa&grant_type=authorization_code",
            r#"{"otp":"Xy7Qm2Lx9aa"}"#,
            r#"{"totp": "Xy7Qm2Lx9aa"}"#,
            r#"{"oneTimeCode":"Xy7Qm2Lx9aa"}"#,
            r#"{"one_time_code":"Xy7Qm2Lx9aa"}"#,
            r#"{\"verification_code\":\"Xy7Qm2Lx9aa\"}"#,
            "user=a&mfa_code=Xy7Qm2Lx9aa",
            "Refresh: 0;url=/done?code=Xy7Qm2Lx9aa",
            "Refresh: 0; url=/done?code=Xy7Qm2Lx9aa",
            "Referer: https://a.example/done?code=Xy7Qm2Lx9aa",
            r#"{"name":"Location","value":"https://a.example/done?code=Xy7Qm2Lx9aa"}"#,
            r#"<a href="/done?x=1&amp;code=Xy7Qm2Lx9aa&amp;state=abc">"#,
            r#"{"url":"/done?code=Xy7Qm2Lx9aa\u0026state=abc"}"#,
            "/go?to=%2Fdone%3Fcode%3DXy7Qm2Lx9aa%26state%3Dz",
            r#"{"grant_type":"authorization_code","code":"Xy7Qm2Lx9aa"}"#,
            r#"{"data":{"otp":["Xy7Qm2Lx9aa"]}}"#,
            r#"{"email_code":"Xy7Qm2Lx9aa"}"#,
            r#"{"security_code":"Xy7Qm2Lx9aa"}"#,
            "/callback?code=M.C5_BAY.2.U.!Xy7Qm2Lx9aa*Ab$$&state=s1",
            "/callback?code=M.C5%21Xy7Qm2Lx9aa%2aAb%24&state=s1",
            r#"{"url":"https:\/\/a.example\/callback?code=4\/0Xy7Qm2Lx9aa&state=s1"}"#,
            r#"{"grant_type":"authorization_code","code":"4\/0Xy7Qm2Lx9aa"}"#,
            "/callback?code=eyJhbGciOiJkaXIifQ..Xy7Qm2Lx9aa.c2VjcmV0.dGFn&state=s1",
        ] {
            let out = scanner.redact_safe(text).0;
            assert!(!out.contains("Xy7Qm2Lx9aa"), "{text} -> {out}");
            assert_eq!(scanner.redact_safe(&out).0, out, "{text}");
        }
        for text in [
            r#"{"code":"US"}"#,
            r#"{"code":404,"error_code":"E_NOT_FOUND"}"#,
            r#"{"code":"invalid_grant"}"#,
            "GET /products?code=SKU123456",
            "Location: /list?code=US",
            "if code=timeout then retry",
            r#"{"otp":"required","verification_code":"sent"}"#,
            "response_type=code&state=abcdef123",
            "/shop/apply?code=SUMMER",
            "/eval?code=__import__%28%27os%27%29.popen%28%27id%27%29.read%28%29",
            "/run?code=console.log%281%29%3Balert%282%29",
            "code=print%28sum%28range%2810%29%29%29&lang=py",
            "/render?code=%7B%7B7*7%7D%7Dabcdefgh",
            "/items?code=1+UNION+SELECT+null,null",
            "/file?code=../../../proc/1/environ",
            "/callback?code=1%27%20OR%201=1--abc&state=s1",
            "/api/geo?state=NY&code=100234",
            "/oauth/error?code=invalid_request",
            "Location: /error?code=ACCOUNT_LOCKED",
            "/callback/payment?code=DECLINED",
            r#"{"sms_code":10001}"#,
            r#"{"grant_type":"authorization_code","code":"invalid_request"}"#,
            r#"{"code":"E1234567890"}"#,
            "Your verification code is 481516",
            r#"{"pin":"481516"}"#,
        ] {
            assert_eq!(scanner.redact_safe(text).0, text);
        }
        // Without a context a code has to be long; a number masked in a list leaves JSON.
        for (text, secret) in [
            (
                "https://a.example/done?code=4f9Qm2Lx9aaTz7Kp",
                "4f9Qm2Lx9aaTz7Kp",
            ),
            ("/x?code=ab-CdEfGh.IjKlMnOp", "ab-CdEfGh.IjKlMnOp"),
            ("/x?code=4%2F0AdQt8qhXy7Qm2Lx9", "4%2F0AdQt8qhXy7Qm2Lx9"),
            (r#"{"otp":[481516,"135790"],"mfa_code":246802}"#, "481516"),
        ] {
            let out = scanner.redact_safe(text).0;
            assert!(!out.contains(secret), "{text} -> {out}");
            if text.starts_with('{') {
                assert!(!out.contains("135790") && !out.contains("246802"), "{out}");
                assert!(
                    serde_json::from_str::<serde_json::Value>(&out).is_ok(),
                    "{out}"
                );
            }
        }
    }
}

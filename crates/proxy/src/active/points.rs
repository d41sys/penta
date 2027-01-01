//! Where a probe value can be put in a request. One parser finds each value and the bytes it
//! stands in, so writing a value leaves every other byte as it was. The audit probes these
//! places and Intruder's Auto § marks them.

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap};
use std::ops::Range;

use serde::de::IgnoredAny;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use url::{Position, Url};

use super::AuditRequest;
use crate::xml::{self, Token, Tokens};

/// Places of one request that are told apart; those past it are only counted.
const MAX_POINTS: usize = 2_048;
/// A body longer than this is not read for places; it counts as one place left out.
const MAX_PARSED_BODY: usize = 8 * 1024 * 1024;
/// Items of one JSON array that are inputs of their own.
const MAX_JSON_ARRAY_ITEMS: usize = 8;
/// Arrays and objects of a JSON document that are read one inside another.
const MAX_JSON_DEPTH: usize = 128;
const MAX_XML_DEPTH: usize = 64;
/// Bytes of a place's name.
const MAX_NAME: usize = 200;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InsertionKind {
    Query,
    Form,
    Json,
    Xml,
    Cookie,
    Header,
    PathSegment,
    Multipart,
}

/// One place a probe value can be put.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InsertionPoint {
    pub kind: InsertionKind,
    pub name: String,
    pub base_value: String,
    /// Occurrence among same-kind points: query or form pair, cookie pair, path segment or
    /// multipart part. A JSON or XML place is known by `name` alone.
    pub position: usize,
}

/// How a value is written into the bytes it replaces.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Codec {
    /// A query or form value.
    Param,
    /// Puts the `=` a name without a value lacks.
    Assign,
    Path,
    Cookie,
    /// Inside the quotes of a JSON string.
    Json,
    /// A JSON number or boolean: stays one when the value is one, else becomes a string.
    JsonLiteral,
    XmlText,
    XmlAttr(u8),
    Cdata,
    /// The quoted file name of a multipart part.
    FileName,
    /// A file name written without quotes: quoted once a value needs them.
    FileToken,
}

impl Codec {
    fn write(self, value: String) -> String {
        match self {
            Self::Param => url::form_urlencoded::byte_serialize(value.as_bytes()).collect(),
            Self::Assign => format!("={value}"),
            Self::Path => encode_path_segment(&value),
            Self::Cookie => encode_cookie_value(&value),
            Self::Json => {
                let quoted = Value::String(value).to_string();
                quoted[1..quoted.len() - 1].to_string()
            }
            Self::JsonLiteral => match serde_json::from_str::<Value>(&value) {
                Ok(Value::Number(_) | Value::Bool(_) | Value::Null) => value,
                _ => Value::String(value).to_string(),
            },
            Self::XmlText => xml::escape_text(&value),
            Self::XmlAttr(quote) => xml::escape_attr(&value, quote),
            Self::Cdata => value.replace("]]>", "]]]]><![CDATA[>"),
            Self::FileName => {
                // As a browser writes it, so that the quotes and the part's head stay whole.
                let mut out = value
                    .replace('"', "%22")
                    .replace('\r', "%0D")
                    .replace('\n', "%0A")
                    .replace('\0', "%00");
                // An odd run of backslashes at the end would take the closing quote with it.
                if (out.len() - out.trim_end_matches('\\').len()) % 2 == 1 {
                    out.push('\\');
                }
                out
            }
            Self::FileToken => {
                let plain = !value.is_empty()
                    && !value.contains([' ', ';', '"', '\\', '\t', '\r', '\n', '\0']);
                if plain {
                    value
                } else {
                    format!("\"{}\"", Self::FileName.write(value))
                }
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Buffer {
    Url,
    Cookie,
    Body,
}

#[derive(Debug, Clone)]
struct Slot {
    point: InsertionPoint,
    /// `None` for a header, which is set whole.
    place: Option<(Buffer, Range<usize>)>,
    /// Applied in order: the value's own form first, then that of what holds it.
    codecs: [Option<Codec>; 2],
}

#[derive(Default)]
struct Slots {
    list: Vec<Slot>,
    /// Items past the array limit.
    over: Vec<InsertionPoint>,
    /// Places past [`MAX_POINTS`], not told apart.
    uncounted: usize,
    /// What could not be read for places: each piece counts as one.
    unreadable: usize,
    /// Items of a JSON array read past [`MAX_JSON_ARRAY_ITEMS`].
    more_items: usize,
    /// Bytes of JSON read and of names copied: what the tests hold to the length of the input.
    work: usize,
}

impl Slots {
    /// Whether there is room for one more; without it the place is counted.
    fn room(&mut self) -> bool {
        let room = self.list.len() < MAX_POINTS;
        self.uncounted += usize::from(!room);
        room
    }

    /// The name `parts` make together, cut to [`MAX_NAME`] bytes with `ordinal` to keep it its
    /// own. No more than that is copied, however long the parts are.
    fn name(&mut self, parts: &[&str], ordinal: usize) -> String {
        let total: usize = parts.iter().map(|part| part.len()).sum();
        if total <= MAX_NAME {
            self.work += total;
            return parts.concat();
        }
        let mut wanted = MAX_NAME;
        let mut tails = Vec::with_capacity(parts.len());
        for part in parts.iter().rev() {
            let from = part.ceil_char_boundary(part.len().saturating_sub(wanted));
            tails.push(&part[from..]);
            wanted = wanted.saturating_sub(part.len());
            if wanted == 0 {
                break;
            }
        }
        tails.reverse();
        self.work += MAX_NAME;
        format!("…{}#{ordinal}", tails.concat())
    }

    #[allow(clippy::too_many_arguments)]
    fn push(
        &mut self,
        kind: InsertionKind,
        name: &[&str],
        base_value: String,
        position: usize,
        buffer: Buffer,
        span: Range<usize>,
        codecs: [Option<Codec>; 2],
    ) {
        if self.room() {
            let name = self.name(name, self.list.len());
            self.list.push(Slot {
                point: InsertionPoint {
                    kind,
                    name,
                    base_value,
                    position,
                },
                place: Some((buffer, span)),
                codecs,
            });
        }
    }
}

/// The `key=value` pieces of `text`, which starts `offset` bytes into `buffer`.
fn pairs(slots: &mut Slots, kind: InsertionKind, buffer: Buffer, text: &[u8], offset: usize) {
    let mut from = offset;
    let mut position = 0;
    for piece in text.split(|&c| c == b'&') {
        let start = from;
        from += piece.len() + 1;
        if piece.is_empty() {
            continue;
        }
        let index = position;
        position += 1;
        if !slots.room() {
            continue;
        }
        let Some((name, value)) = url::form_urlencoded::parse(piece).next() else {
            continue;
        };
        let end = start + piece.len();
        let (span, codecs) = match piece.iter().position(|&c| c == b'=') {
            Some(eq) => (start + eq + 1..end, [Some(Codec::Param), None]),
            None => (end..end, [Some(Codec::Param), Some(Codec::Assign)]),
        };
        let nested = looks_json(value.as_bytes()).then(|| span.clone());
        slots.push(
            kind,
            &[&name],
            value.into_owned(),
            index,
            buffer,
            span,
            codecs,
        );
        if let Some(span) = nested {
            let raw = &text[span.start - offset..span.end - offset];
            encoded_json(slots, kind, buffer, raw, span.start, &name, index);
        }
    }
}

fn looks_json(text: &[u8]) -> bool {
    matches!(text.trim_ascii_start().first(), Some(b'{' | b'['))
}

/// The values of a JSON document written percent-encoded in the parameter `name`.
fn encoded_json(
    slots: &mut Slots,
    kind: InsertionKind,
    buffer: Buffer,
    raw: &[u8],
    offset: usize,
    name: &str,
    position: usize,
) {
    // Each decoded byte, and where it starts in `raw`.
    let (mut decoded, mut starts) = (Vec::new(), Vec::new());
    let mut at = 0;
    while at < raw.len() {
        starts.push(at);
        let escaped = (raw[at] == b'%')
            .then(|| raw.get(at + 1..at + 3))
            .flatten()
            .and_then(|hex| hex::decode(hex).ok());
        match escaped {
            Some(byte) => {
                decoded.extend(byte);
                at += 3;
            }
            None => {
                decoded.push(if raw[at] == b'+' { b' ' } else { raw[at] });
                at += 1;
            }
        }
    }
    starts.push(raw.len());
    if serde_json::from_slice::<IgnoredAny>(&decoded).is_err() {
        return;
    }
    walk_json(slots, &decoded, |slots, found| {
        let span = offset + starts[found.span.start]..offset + starts[found.span.end];
        let named = [name, ":", found.pointer];
        if found.past_array_limit {
            over(slots, kind, &named, found.value, position);
        } else {
            slots.push(
                kind,
                &named,
                found.value,
                position,
                buffer,
                span,
                [Some(found.codec), Some(Codec::Param)],
            );
        }
    });
}

fn over(slots: &mut Slots, kind: InsertionKind, name: &[&str], value: String, position: usize) {
    if slots.over.len() < MAX_POINTS {
        let name = slots.name(name, slots.over.len());
        slots.over.push(InsertionPoint {
            kind,
            name,
            base_value: value,
            position,
        });
    } else {
        slots.uncounted += 1;
    }
}

struct JsonValue<'a> {
    pointer: &'a str,
    value: String,
    span: Range<usize>,
    codec: Codec,
    past_array_limit: bool,
}

/// The string, number and boolean values of the valid JSON document `b`, members by key, down
/// to [`MAX_JSON_DEPTH`]; an array or object below that is counted as one place left out. Read
/// in one pass over the bytes, however deep they nest.
fn walk_json(slots: &mut Slots, b: &[u8], sink: impl FnMut(&mut Slots, JsonValue<'_>)) {
    let mut walk = JsonWalk {
        b,
        ends: container_ends(b),
        slots,
        pointer: String::new(),
        sink,
    };
    walk.slots.work += b.len();
    walk.value(skip_space(b, 0), 0, false);
}

/// Where each array and object of `b`, down to the depth limit, starts and ends, by its start.
fn container_ends(b: &[u8]) -> Vec<(usize, usize)> {
    let mut ends: Vec<(usize, usize)> = Vec::new();
    let mut open = Vec::new();
    let mut depth = 0_usize;
    let mut at = 0;
    while let Some(&c) = b.get(at) {
        match c {
            b'"' => {
                at = string_end(b, at);
                continue;
            }
            b'{' | b'[' => {
                depth += 1;
                if depth <= MAX_JSON_DEPTH + 1 {
                    open.push(ends.len());
                    ends.push((at, b.len()));
                }
            }
            b'}' | b']' => {
                if depth <= MAX_JSON_DEPTH + 1
                    && let Some(index) = open.pop()
                {
                    ends[index].1 = at + 1;
                }
                depth = depth.saturating_sub(1);
            }
            _ => {}
        }
        at += 1;
    }
    ends
}

fn skip_space(b: &[u8], mut at: usize) -> usize {
    while b.get(at).is_some_and(u8::is_ascii_whitespace) {
        at += 1;
    }
    at
}

/// The index just past the string that opens at `at`.
fn string_end(b: &[u8], mut at: usize) -> usize {
    at += 1;
    while let Some(&c) = b.get(at) {
        at += match c {
            b'\\' => 2,
            b'"' => return at + 1,
            _ => 1,
        };
    }
    b.len()
}

struct JsonWalk<'a, F> {
    b: &'a [u8],
    ends: Vec<(usize, usize)>,
    slots: &'a mut Slots,
    pointer: String,
    sink: F,
}

impl<F: FnMut(&mut Slots, JsonValue<'_>)> JsonWalk<'_, F> {
    /// The index just past the value that starts at `at`, `depth` containers in.
    fn end(&mut self, at: usize) -> usize {
        match self.b.get(at) {
            Some(b'"') => string_end(self.b, at),
            Some(b'{' | b'[') => self
                .ends
                .binary_search_by_key(&at, |&(start, _)| start)
                .map_or(self.b.len(), |index| self.ends[index].1),
            _ => {
                let end = self.b[at..]
                    .iter()
                    .position(|c| matches!(c, b',' | b'}' | b']') || c.is_ascii_whitespace())
                    .map_or(self.b.len(), |length| at + length);
                self.slots.work += end - at;
                end
            }
        }
    }

    /// The next member or item after the one that starts at `at`.
    fn after(&mut self, at: usize) -> usize {
        let end = self.end(at);
        let next = skip_space(self.b, end);
        if self.b.get(next) == Some(&b',') {
            skip_space(self.b, next + 1)
        } else {
            next
        }
    }

    fn value(&mut self, at: usize, depth: usize, past: bool) {
        let b = self.b;
        let length = self.pointer.len();
        match b.get(at) {
            Some(b'{' | b'[') if depth >= MAX_JSON_DEPTH => self.slots.unreadable += 1,
            Some(b'{') => {
                // A key given twice means its last value, as a parser reads it.
                let mut members = BTreeMap::new();
                let mut next = skip_space(b, at + 1);
                while b.get(next) == Some(&b'"') {
                    let key_end = string_end(b, next);
                    // Past the `:`.
                    let start = skip_space(b, skip_space(b, key_end) + 1);
                    match serde_json::from_slice::<String>(&b[next..key_end]) {
                        Ok(key) => {
                            members.insert(key, start);
                        }
                        // A key that is not text: what is under it has no name to test it by.
                        Err(_) => self.slots.unreadable += 1,
                    }
                    next = self.after(start);
                }
                for (key, start) in members {
                    self.pointer.push('/');
                    self.pointer
                        .push_str(&key.replace('~', "~0").replace('/', "~1"));
                    self.slots.work += key.len();
                    self.value(start, depth + 1, past);
                    self.pointer.truncate(length);
                }
            }
            Some(b'[') => {
                let mut next = skip_space(b, at + 1);
                let mut index = 0;
                while b.get(next).is_some_and(|&c| c != b']') {
                    self.pointer.push('/');
                    self.pointer.push_str(&index.to_string());
                    let limit = MAX_JSON_ARRAY_ITEMS.saturating_add(self.slots.more_items);
                    self.value(next, depth + 1, past || index >= limit);
                    self.pointer.truncate(length);
                    index += 1;
                    next = self.after(next);
                }
            }
            Some(b'"') => {
                let end = string_end(b, at);
                match serde_json::from_slice::<String>(&b[at..end]) {
                    Ok(value) => {
                        let found = JsonValue {
                            pointer: &self.pointer,
                            value,
                            span: at + 1..end - 1,
                            codec: Codec::Json,
                            past_array_limit: past,
                        };
                        (self.sink)(self.slots, found);
                    }
                    Err(_) => self.slots.unreadable += 1,
                }
            }
            Some(b't' | b'f' | b'n' | b'-' | b'0'..=b'9') => {
                let end = self.end(at);
                let found = JsonValue {
                    pointer: &self.pointer,
                    value: String::from_utf8_lossy(&b[at..end]).into_owned(),
                    span: at..end,
                    codec: Codec::JsonLiteral,
                    past_array_limit: past,
                };
                (self.sink)(self.slots, found);
            }
            _ => {}
        }
    }
}

fn json_body(slots: &mut Slots, body: &[u8]) {
    walk_json(slots, body, |slots, found| {
        let position = slots.list.len();
        if found.past_array_limit {
            let name = [found.pointer];
            over(slots, InsertionKind::Json, &name, found.value, position);
        } else {
            slots.push(
                InsertionKind::Json,
                &[found.pointer],
                found.value,
                position,
                Buffer::Body,
                found.span,
                [Some(found.codec), None],
            );
        }
    });
}

/// Every text node, CDATA section and attribute value. A namespace declaration is not an
/// input: a changed one only makes the document mean nothing.
fn xml_body(slots: &mut Slots, body: &[u8]) {
    struct Open {
        path: String,
        children: HashMap<String, usize>,
        texts: usize,
    }
    let text_of = |range: Range<usize>| String::from_utf8_lossy(&body[range]).into_owned();
    let mut open = vec![Open {
        path: String::new(),
        children: HashMap::new(),
        texts: 0,
    }];
    // Elements open below the depth limit.
    let mut deeper = 0_usize;
    let mut tokens = Tokens::new(body);
    for token in &mut tokens {
        match token {
            Token::Start { name, attrs, empty } => {
                if deeper > 0 || open.len() > MAX_XML_DEPTH {
                    slots.unreadable += attrs.len();
                    deeper += usize::from(!empty);
                    continue;
                }
                let name = text_of(name);
                let Some(parent) = open.last_mut() else {
                    break;
                };
                let nth = parent.children.entry(name.clone()).or_insert(0);
                *nth += 1;
                let nth = if *nth > 1 {
                    format!("[{nth}]")
                } else {
                    String::new()
                };
                // With no room left nothing more is named.
                let path = if slots.list.len() < MAX_POINTS {
                    slots.name(&[&parent.path, "/", &name, &nth], slots.list.len())
                } else {
                    String::new()
                };
                for attr in attrs {
                    let namespace = &body[attr.name.clone()];
                    if namespace == b"xmlns" || namespace.starts_with(b"xmlns:") || !slots.room() {
                        continue;
                    }
                    let attr_name = text_of(attr.name);
                    let position = slots.list.len();
                    slots.push(
                        InsertionKind::Xml,
                        &[&path, "/@", &attr_name],
                        xml::decode_entities(&text_of(attr.value.clone())),
                        position,
                        Buffer::Body,
                        attr.value,
                        [Some(Codec::XmlAttr(attr.quote)), None],
                    );
                }
                if !empty {
                    open.push(Open {
                        path,
                        children: HashMap::new(),
                        texts: 0,
                    });
                }
            }
            Token::End => {
                if deeper > 0 {
                    deeper -= 1;
                } else if open.len() > 1 {
                    open.pop();
                }
            }
            Token::Text(span) => {
                let inside = open.len() > 1;
                text_node(slots, body, open.last_mut(), inside, span, deeper, false);
            }
            Token::Cdata(span) => {
                let inside = open.len() > 1;
                text_node(slots, body, open.last_mut(), inside, span, deeper, true);
            }
            Token::Doctype => {}
        }
    }
    // What follows the first thing that is not XML is not read.
    slots.unreadable += usize::from(!tokens.finished());

    fn text_node(
        slots: &mut Slots,
        body: &[u8],
        element: Option<&mut Open>,
        inside: bool,
        span: Range<usize>,
        deeper: usize,
        cdata: bool,
    ) {
        if deeper > 0 {
            slots.unreadable += 1;
            return;
        }
        // Text outside the document's element is no value of it.
        let Some(element) = element.filter(|_| inside) else {
            return;
        };
        element.texts += 1;
        if !slots.room() {
            return;
        }
        // `#` starts no element's name, so this is never the path of a `<text>` beside it.
        let nth = if element.texts > 1 {
            format!("/#text[{}]", element.texts)
        } else {
            String::new()
        };
        let raw = String::from_utf8_lossy(&body[span.clone()]);
        let (value, codec) = if cdata {
            (raw.into_owned(), Codec::Cdata)
        } else {
            (xml::decode_entities(&raw), Codec::XmlText)
        };
        let position = slots.list.len();
        slots.push(
            InsertionKind::Xml,
            &[&element.path, &nth],
            value,
            position,
            Buffer::Body,
            span,
            [Some(codec), None],
        );
    }
}

/// The boundary a `multipart/form-data` content type names.
fn boundary(content_type: &str) -> Option<&str> {
    content_type.split(';').skip(1).find_map(|param| {
        let (key, value) = param.split_once('=')?;
        let value = value.trim().trim_matches('"');
        (key.trim().eq_ignore_ascii_case("boundary") && (1..=200).contains(&value.len()))
            .then_some(value)
    })
}

/// A parameter's value, and whether it stands in quotes.
type Param = (Range<usize>, bool);

/// The `name` and `filename` of the disposition line `head[line]`, as ranges of `head`; each
/// quoted or a bare word.
fn disposition(head: &[u8], line: Range<usize>) -> [Option<Param>; 2] {
    let mut found = [None, None];
    let end = line.end;
    let until = |mut at: usize, stop: &[u8]| {
        while at < end && !stop.contains(&head[at]) {
            at += 1;
        }
        at
    };
    let mut at = until(line.start, b";");
    while at < end {
        let key_start = skip_space(&head[..end], at + 1);
        let eq = until(key_start, b"=;");
        if eq >= end || head[eq] == b';' {
            at = eq;
            continue;
        }
        let start = skip_space(&head[..end], eq + 1);
        let (value, quoted, after) = if head.get(start) == Some(&b'"') && start < end {
            let mut close = start + 1;
            while close < end && head[close] != b'"' {
                close += if head[close] == b'\\' { 2 } else { 1 };
            }
            if close >= end {
                break;
            }
            (start + 1..close, true, close + 1)
        } else {
            let close = until(start, b";");
            let value = start..start + head[start..close].trim_ascii_end().len();
            (value, false, close)
        };
        let key = head[key_start..eq].trim_ascii_end();
        if key.eq_ignore_ascii_case(b"name") {
            found[0] = Some((value, quoted));
        } else if key.eq_ignore_ascii_case(b"filename") {
            found[1] = Some((value, quoted));
        }
        at = until(after, b";");
    }
    found
}

/// One part of a multipart body, as ranges of it.
struct Part {
    /// Its head has no end: it has a name at most, and no content.
    cut: bool,
    name: Option<Param>,
    file: Option<Param>,
    content: Range<usize>,
}

/// The parts of `body`, and whether all of it was read: not one part, or a head without its
/// end, is not. Line ends may be CR LF or LF alone.
fn multipart_parts(body: &[u8], boundary: &str) -> (Vec<Part>, bool) {
    let mut parts = Vec::new();
    let dashed = format!("--{boundary}").into_bytes();
    let line_start = [b"\n".as_slice(), &dashed].concat();
    let mut delimiter = if body.starts_with(&dashed) {
        Some(0)
    } else {
        xml::find(body, 0, &line_start).map(|at| at + 1)
    };
    let mut whole = delimiter.is_some();
    while let Some(at) = delimiter {
        let after = at + dashed.len();
        if body[after..].starts_with(b"--") {
            break;
        }
        let Some(mut line) = xml::find(body, after, b"\n").map(|end| end + 1) else {
            break;
        };
        let mut named = [None, None];
        // The head ends at an empty line.
        let content = loop {
            let found = xml::find(body, line, b"\n");
            let end = found.unwrap_or(body.len());
            let header = body[line..end].trim_ascii_end();
            // The next part begins before this head ended.
            if header.starts_with(&dashed) {
                break None;
            }
            if header.is_empty() && found.is_some() {
                break Some(end + 1);
            }
            if header
                .get(..20)
                .is_some_and(|name| name.eq_ignore_ascii_case(b"content-disposition:"))
            {
                named = disposition(body, line..line + header.len());
            }
            if found.is_none() {
                let [name, file] = named;
                parts.push(Part {
                    cut: true,
                    name,
                    file,
                    content: body.len()..body.len(),
                });
                return (parts, false);
            }
            line = end + 1;
        };
        let Some(content) = content else {
            let [name, file] = named;
            parts.push(Part {
                cut: true,
                name,
                file,
                content: line..line,
            });
            whole = false;
            delimiter = Some(line);
            continue;
        };
        // An empty part's delimiter starts right where its content would.
        let next = xml::find(body, content.saturating_sub(1), &line_start);
        let end = next.map_or(body.len(), |next| {
            let end = if body[..next].ends_with(b"\r") {
                next - 1
            } else {
                next
            };
            end.max(content)
        });
        delimiter = next.map(|next| next + 1);
        let [name, file] = named;
        parts.push(Part {
            cut: false,
            name,
            file,
            content: content..end,
        });
    }
    (parts, whole)
}

/// Each part's content and file name.
fn multipart_body(slots: &mut Slots, body: &[u8], boundary: &str) {
    let (parts, whole) = multipart_parts(body, boundary);
    slots.unreadable += usize::from(!whole);
    let mut index = 0;
    for part in parts.into_iter().filter(|part| !part.cut) {
        // A part without a name is no parameter, and so is not tested.
        let Some((name, _)) = part.name else {
            slots.unreadable += 1;
            continue;
        };
        let position = index * 2;
        index += 1;
        let name = String::from_utf8_lossy(&body[name]);
        if slots.room() {
            // Bytes that are not text are replaced, never built upon.
            let text = std::str::from_utf8(&body[part.content.clone()])
                .ok()
                .filter(|text| !text.contains('\0'))
                .unwrap_or_default();
            slots.push(
                InsertionKind::Multipart,
                &[&name],
                text.to_string(),
                position,
                Buffer::Body,
                part.content,
                [None, None],
            );
        }
        if let Some((file, quoted)) = part.file
            && slots.room()
        {
            let codec = if quoted {
                Codec::FileName
            } else {
                Codec::FileToken
            };
            slots.push(
                InsertionKind::Multipart,
                &[&name, " (filename)"],
                String::from_utf8_lossy(&body[file.clone()]).into_owned(),
                position + 1,
                Buffer::Body,
                file,
                [Some(codec), None],
            );
        }
    }
}

/// Multipart bodies inside parts that [`multipart_fields`] still reads.
const MAX_PART_NESTING: usize = 4;

/// The name and first line of each named part of a multipart body, parts inside parts and a
/// part whose head has no end among them. The boundary is the one the content type names, and
/// where that finds no part, the one the body itself is written with. For deciding what a
/// request may do, so it reads more than is tested.
pub(crate) fn multipart_fields<'a>(
    content_type: &str,
    body: &'a [u8],
) -> Vec<(Cow<'a, str>, Cow<'a, str>)> {
    let mut fields = Vec::new();
    fields_of(body, boundary(content_type), 0, &mut fields);
    fields
}

fn fields_of<'a>(
    body: &'a [u8],
    named: Option<&str>,
    depth: usize,
    fields: &mut Vec<(Cow<'a, str>, Cow<'a, str>)>,
) {
    let mut parts = named
        .map(|boundary| multipart_parts(body, boundary).0)
        .unwrap_or_default();
    if parts.is_empty() {
        let written = body
            .split(|&c| c == b'\n')
            .find_map(|line| line.strip_prefix(b"--"))
            .map(<[u8]>::trim_ascii_end)
            .filter(|line| (1..=200).contains(&line.len()))
            .and_then(|line| std::str::from_utf8(line).ok());
        if let Some(boundary) = written {
            parts = multipart_parts(body, boundary).0;
        }
    }
    for part in parts {
        let value = &body[part.content];
        if let Some((name, _)) = part.name {
            let line = value.split(|&c| matches!(c, b'\r' | b'\n')).next();
            fields.push((
                String::from_utf8_lossy(&body[name]),
                String::from_utf8_lossy(line.unwrap_or_default()),
            ));
        }
        // Each level reads its parts once, so the depth bounds the work.
        if depth < MAX_PART_NESTING {
            fields_of(value, None, depth + 1, fields);
        }
    }
}

enum BodyKind<'a> {
    Form,
    Json,
    Xml,
    Multipart(&'a str),
}

fn body_kind<'a>(content_type: &'a str, body: &[u8]) -> Option<BodyKind<'a>> {
    let start = body.trim_ascii_start();
    if start.is_empty() {
        return None;
    }
    let lower = content_type.to_ascii_lowercase();
    if lower.contains("multipart/form-data") {
        return boundary(content_type).map(BodyKind::Multipart);
    }
    // No other multipart body is read, whatever types its parts or parameters name.
    if lower.trim_start().starts_with("multipart/") {
        return None;
    }
    if lower.contains("json")
        || (matches!(start.first(), Some(b'{' | b'[')) && !lower.contains("form"))
    {
        return serde_json::from_slice::<IgnoredAny>(body)
            .is_ok()
            .then_some(BodyKind::Json);
    }
    if lower.contains("xml") || start.starts_with(b"<?xml") {
        return Some(BodyKind::Xml);
    }
    if lower.contains("x-www-form-urlencoded") || (lower.is_empty() && body.contains(&b'=')) {
        return Some(BodyKind::Form);
    }
    None
}

/// Whether `request`'s body is one that carries parameters as `kind` does.
pub(super) fn body_is(request: &AuditRequest, kind: InsertionKind) -> bool {
    let content_type = request.headers.get("content-type").unwrap_or("");
    !is_encoded(request.headers.get_joined("content-encoding").as_deref())
        && matches!(
            (body_kind(content_type, &request.body), kind),
            (Some(BodyKind::Form), InsertionKind::Form)
                | (Some(BodyKind::Json), InsertionKind::Json)
        )
}

/// Whether a `Content-Encoding` leaves the body as other than the bytes an application reads.
pub fn is_encoded(coding: Option<&str>) -> bool {
    coding.is_some_and(|coding| {
        coding
            .split(',')
            .any(|one| !one.trim().is_empty() && !one.trim().eq_ignore_ascii_case("identity"))
    })
}

/// The index just past the `://` of `url`, when it starts with a scheme: one written in a path
/// or query is not the address's own.
pub(crate) fn after_scheme(url: &str) -> Option<usize> {
    let at = url.find("://")?;
    (!url[..at].contains(['/', '?', '#'])).then_some(at + 3)
}

fn body_slots(slots: &mut Slots, content_type: &str, body: &[u8]) {
    if body.len() > MAX_PARSED_BODY {
        slots.unreadable += 1;
        return;
    }
    match body_kind(content_type, body) {
        Some(BodyKind::Form) => {
            // A closing line break is not part of the last value.
            let end = body
                .iter()
                .rposition(|&c| !matches!(c, b'\r' | b'\n'))
                .map_or(0, |at| at + 1);
            pairs(slots, InsertionKind::Form, Buffer::Body, &body[..end], 0);
        }
        Some(BodyKind::Json) => json_body(slots, body),
        Some(BodyKind::Xml) => xml_body(slots, body),
        Some(BodyKind::Multipart(boundary)) => multipart_body(slots, body, boundary),
        None => {
            // What says it is one of these kinds and cannot be read as it is not tested.
            let lower = content_type.to_ascii_lowercase();
            let claims = lower.contains("json") || lower.trim_start().starts_with("multipart/");
            slots.unreadable += usize::from(claims && !body.trim_ascii().is_empty());
        }
    }
}

fn cookie_slots(slots: &mut Slots, cookie: &str) {
    let mut from = 0;
    for (position, pair) in cookie.split(';').enumerate() {
        let start = from;
        from += pair.len() + 1;
        let trimmed = pair.trim();
        let Some((name, value)) = trimmed.split_once('=') else {
            continue;
        };
        let at = start + (pair.len() - pair.trim_start().len()) + name.len() + 1;
        slots.push(
            InsertionKind::Cookie,
            &[name],
            value.to_string(),
            position,
            Buffer::Cookie,
            at..at + value.len(),
            [Some(Codec::Cookie), None],
        );
    }
}

/// The segments of `path`, which starts `offset` bytes into the URL.
fn path_slots(slots: &mut Slots, path: &str, offset: usize) {
    let mut from = offset;
    for (position, segment) in path.split('/').enumerate() {
        let start = from;
        from += segment.len() + 1;
        if segment.is_empty() {
            continue;
        }
        slots.push(
            InsertionKind::PathSegment,
            &[&format!("path[{position}]")],
            percent_decode(segment),
            position,
            Buffer::Url,
            start..start + segment.len(),
            [Some(Codec::Path), None],
        );
    }
}

fn slots(req: &AuditRequest, test_headers: &[String]) -> (Slots, Option<Url>) {
    slots_with(req, test_headers, 0)
}

fn slots_with(
    req: &AuditRequest,
    test_headers: &[String],
    more_items: usize,
) -> (Slots, Option<Url>) {
    let mut slots = Slots {
        more_items,
        ..Slots::default()
    };
    let Ok(url) = Url::parse(&req.url) else {
        return (slots, None);
    };
    if let Some(query) = url.query() {
        let at = url[..Position::BeforeQuery].len();
        pairs(
            &mut slots,
            InsertionKind::Query,
            Buffer::Url,
            query.as_bytes(),
            at,
        );
    }
    let content_type = req.headers.get("content-type").unwrap_or("");
    // Written into the bytes of a coding, a value would only break them.
    if is_encoded(req.headers.get_joined("content-encoding").as_deref()) {
        slots.unreadable += usize::from(!req.body.is_empty());
    } else {
        body_slots(&mut slots, content_type, &req.body);
    }
    if let Some(cookie) = req.headers.get("cookie") {
        cookie_slots(&mut slots, cookie);
    }
    for name in test_headers {
        if slots.room() {
            slots.list.push(Slot {
                point: InsertionPoint {
                    kind: InsertionKind::Header,
                    name: name.clone(),
                    base_value: req.headers.get(name).unwrap_or("").to_string(),
                    position: 0,
                },
                place: None,
                codecs: [None, None],
            });
        }
    }
    path_slots(&mut slots, url.path(), url[..Position::BeforePath].len());
    (slots, Some(url))
}

/// Every place in `req` a probe can be inserted, in a stable order, capped at `max`.
#[must_use]
pub fn insertion_points(
    req: &AuditRequest,
    test_headers: &[String],
    max: usize,
) -> Vec<InsertionPoint> {
    slots(req, test_headers)
        .0
        .list
        .into_iter()
        .take(max)
        .map(|slot| slot.point)
        .collect()
}

impl InsertionPoint {
    /// Every place in `req`, those in the items a long JSON array has past the audit's limit
    /// among them: the last message of a long chat is one.
    pub(crate) fn all(req: &AuditRequest, test_headers: &[String]) -> Vec<Self> {
        slots_with(req, test_headers, usize::MAX)
            .0
            .list
            .into_iter()
            .map(|slot| slot.point)
            .collect()
    }
}

/// The places of one request, and those that are only counted.
pub(super) struct Places {
    pub(super) points: Vec<InsertionPoint>,
    /// Those a long JSON array leaves out.
    pub(super) over_limit: Vec<InsertionPoint>,
    /// How many more there are than are told apart.
    pub(super) uncounted: usize,
    /// How much could not be read for places.
    pub(super) unreadable: usize,
}

/// [`insertion_points`] without a cap, and what it leaves out.
pub(super) fn limited_points(req: &AuditRequest, test_headers: &[String]) -> Places {
    let found = slots(req, test_headers).0;
    Places {
        points: found.list.into_iter().map(|slot| slot.point).collect(),
        over_limit: found.over,
        uncounted: found.uncounted,
        unreadable: found.unreadable,
    }
}

/// The slot of `point` in `req`.
fn slot_of(req: &AuditRequest, point: &InsertionPoint) -> Option<(Slot, Url)> {
    let by_name = matches!(point.kind, InsertionKind::Json | InsertionKind::Xml);
    // Past the array limit only for a place that is not within it: a name cut short counts the
    // places before it.
    [0, usize::MAX].into_iter().find_map(|more_items| {
        let (found, url) = slots_with(req, &[], more_items);
        let slot = found.list.into_iter().find(|slot| {
            slot.point.kind == point.kind
                && slot.point.name == point.name
                && (by_name || slot.point.position == point.position)
        })?;
        Some((slot, url?))
    })
}

/// Whether `point` is a value inside a JSON document that a parameter holds.
pub(super) fn is_nested(req: &AuditRequest, point: &InsertionPoint) -> bool {
    matches!(point.kind, InsertionKind::Query | InsertionKind::Form)
        && slot_of(req, point).is_some_and(|(slot, _)| {
            matches!(slot.codecs[0], Some(Codec::Json | Codec::JsonLiteral))
        })
}

/// `req` with `body`, and a `Content-Length` it carries brought up to date.
fn with_body(req: &AuditRequest, body: Vec<u8>) -> AuditRequest {
    let mut headers = req.headers.clone();
    if headers.get("content-length").is_some() {
        headers.set("content-length", body.len().to_string());
    }
    AuditRequest {
        method: req.method.clone(),
        url: req.url.clone(),
        headers,
        body,
    }
}

fn splice(whole: &[u8], span: &Range<usize>, with: &[u8]) -> Vec<u8> {
    [&whole[..span.start], with, &whole[span.end..]].concat()
}

/// `req` with `value` placed at `point`. `None` when the value cannot be carried there: a line
/// break in a header, or the multipart boundary in a part.
#[must_use]
pub fn inject(req: &AuditRequest, point: &InsertionPoint, value: &str) -> Option<AuditRequest> {
    if point.kind == InsertionKind::Header {
        if value.contains(['\r', '\n', '\0']) {
            return None;
        }
        let mut out = req.clone();
        out.headers.set(&point.name, value);
        return Some(out);
    }
    let (slot, url) = slot_of(req, point)?;
    let (buffer, span) = slot.place?;
    let written = slot
        .codecs
        .into_iter()
        .flatten()
        .fold(value.to_string(), |value, codec| codec.write(value));
    Some(match buffer {
        Buffer::Url => {
            let mut out = req.clone();
            let url = url.as_str();
            out.url = format!("{}{written}{}", &url[..span.start], &url[span.end..]);
            out
        }
        Buffer::Cookie => {
            let mut out = req.clone();
            let cookie = req.headers.get("cookie")?;
            out.headers.set(
                "cookie",
                format!("{}{written}{}", &cookie[..span.start], &cookie[span.end..]),
            );
            out
        }
        Buffer::Body => {
            if slot.point.kind == InsertionKind::Multipart {
                let content_type = req.headers.get("content-type").unwrap_or("");
                let dashed = format!("--{}", boundary(content_type)?);
                if written.contains(&dashed) {
                    return None;
                }
            }
            with_body(req, splice(&req.body, &span, written.as_bytes()))
        }
    })
}

/// `req`, an XML request, with an external entity naming `system_id` declared and referenced
/// in place of the text node `point`. `None` for an attribute or a CDATA section, where a
/// parser reads no external entity.
pub(super) fn with_external_entity(
    req: &AuditRequest,
    point: &InsertionPoint,
    system_id: &str,
) -> Option<AuditRequest> {
    let (slot, _) = slot_of(req, point)?;
    let (Some((Buffer::Body, span)), Some(Codec::XmlText)) = (slot.place, slot.codecs[0]) else {
        return None;
    };
    let with_ref = splice(&req.body, &span, b"&x;");
    let decl = format!("<!DOCTYPE x [<!ENTITY x SYSTEM \"{system_id}\">]>");
    let prolog = with_ref
        .trim_ascii_start()
        .starts_with(b"<?xml")
        .then(|| xml::find(&with_ref, 0, b"?>"))
        .flatten()
        .map_or(0, |at| at + 2);
    let body = splice(&with_ref, &(prolog..prolog), decl.as_bytes());
    Some(with_body(req, body))
}

fn percent_decode(text: &str) -> String {
    url::form_urlencoded::parse(format!("v={}", text.replace('+', "%2B")).as_bytes())
        .next()
        .map(|(_, v)| v.into_owned())
        .unwrap_or_default()
}

/// Characters a path segment probe keeps literal; everything else is percent-encoded.
fn encode_path_segment(value: &str) -> String {
    let mut out = String::new();
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:@".contains(&byte) {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

fn encode_cookie_value(value: &str) -> String {
    let mut out = String::new();
    for c in value.chars() {
        match c {
            ';' | ',' | ' ' | '\r' | '\n' | '%' => {
                let mut buf = [0u8; 4];
                for byte in c.encode_utf8(&mut buf).bytes() {
                    out.push_str(&format!("%{byte:02X}"));
                }
            }
            _ => out.push(c),
        }
    }
    out
}

/// The values of one part of a request written as text, for marking them.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ValueSpans {
    /// Byte ranges in the given text, in order, none overlapping.
    pub spans: Vec<Range<usize>>,
    /// Values there are beyond those in `spans`: items past the array limit, and those past the
    /// limit of one request.
    pub left_out: usize,
}

fn value_spans(found: Slots) -> ValueSpans {
    let mut spans: Vec<Range<usize>> = found
        .list
        .into_iter()
        // A name without a value has nothing to mark.
        .filter(|slot| !slot.codecs.contains(&Some(Codec::Assign)))
        .filter_map(|slot| slot.place.map(|(_, span)| span))
        .collect();
    // A value holding values of its own is marked by them.
    spans.sort_by_key(|span| (span.start, span.end));
    let mut inner: Vec<Range<usize>> = Vec::with_capacity(spans.len());
    for span in spans {
        if inner
            .last()
            .is_some_and(|last| span.start >= last.start && span.end <= last.end && *last != span)
        {
            inner.pop();
        }
        inner.push(span);
    }
    ValueSpans {
        spans: inner,
        left_out: found.over.len() + found.uncounted + found.unreadable,
    }
}

/// The path segments and query values of a request target, origin or absolute form.
#[must_use]
pub fn target_value_spans(target: &str) -> ValueSpans {
    let origin = after_scheme(target).map_or(0, |authority| {
        target[authority..]
            .find('/')
            .map_or(target.len(), |slash| authority + slash)
    });
    let query = target.find('?');
    let path_end = query.unwrap_or(target.len()).max(origin);
    let mut found = Slots::default();
    path_slots(&mut found, &target[origin..path_end], origin);
    if let Some(query) = query {
        pairs(
            &mut found,
            InsertionKind::Query,
            Buffer::Url,
            &target.as_bytes()[query + 1..],
            query + 1,
        );
    }
    value_spans(found)
}

/// The values of a `Cookie` header.
#[must_use]
pub fn cookie_value_spans(cookie: &str) -> ValueSpans {
    let mut found = Slots::default();
    cookie_slots(&mut found, cookie);
    value_spans(found)
}

/// The values a body carries, by its content type or, without one, its look.
#[must_use]
pub fn body_value_spans(content_type: &str, body: &str) -> ValueSpans {
    let mut found = Slots::default();
    body_slots(&mut found, content_type, body.as_bytes());
    value_spans(found)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(content_type: &str, body: &[u8]) -> Slots {
        let mut slots = Slots::default();
        body_slots(&mut slots, content_type, body);
        slots
    }

    /// Reading and naming take work in step with the length of the input.
    fn assert_linear(slots: &Slots, length: usize) {
        assert!(
            slots.work <= 4 * length + MAX_POINTS * 2 * MAX_NAME,
            "{} bytes of work for {length} bytes",
            slots.work
        );
    }

    #[test]
    fn a_multipart_body_of_another_kind_is_counted_as_not_read() {
        let body = b"--b\r\nContent-Type: text/plain\r\n\r\nv\r\n--b--\r\n";
        for content_type in [
            "multipart/mixed; boundary=b",
            "multipart/related; boundary=b; type=\"text/xml\"",
        ] {
            let slots = read(content_type, body);
            assert_eq!(
                (slots.list.len(), slots.unreadable),
                (0, 1),
                "{content_type}"
            );
        }
    }

    #[test]
    fn a_json_null_is_a_test_point_and_is_marked() {
        let req = AuditRequest {
            method: "GET".into(),
            url: "http://h/".into(),
            headers: [("Content-Type", "application/json")].into_iter().collect(),
            body: br#"{"_method":null}"#.to_vec(),
        };
        let points = insertion_points(&req, &[], 10);
        let point = points.iter().find(|p| p.name == "/_method");
        assert_eq!(point.map(|p| p.base_value.as_str()), Some("null"));
        let put = |value| point.and_then(|p| inject(&req, p, value)).map(|r| r.body);
        assert_eq!(put("null'"), Some(br#"{"_method":"null'"}"#.to_vec()));
        assert_eq!(put("5"), Some(br#"{"_method":5}"#.to_vec()));
        assert_eq!(
            body_value_spans("application/json", r#"{"a":null}"#).spans,
            std::iter::once(5..9).collect::<Vec<_>>()
        );
        // A method override that is null still names nothing.
        assert!(!crate::api_scan::changes_state(&req));
    }

    #[test]
    fn deeply_nested_json_is_read_to_the_limit_and_the_rest_counted() {
        for body in [
            format!("{}1{}", "[".repeat(100_000), "]".repeat(100_000)),
            format!("{}1{}", "{\"a\":".repeat(100_000), "}".repeat(100_000)),
        ] {
            let slots = read("application/json", body.as_bytes());
            assert_eq!((slots.list.len(), slots.unreadable), (0, 1));
            assert_linear(&slots, body.len());
        }
        // A query parameter holding such a document is no different.
        let value = format!("{}{}", "[".repeat(100_000), "]".repeat(100_000));
        let mut slots = Slots::default();
        let query = format!("q={value}");
        pairs(
            &mut slots,
            InsertionKind::Query,
            Buffer::Url,
            query.as_bytes(),
            0,
        );
        assert_eq!((slots.list.len(), slots.unreadable), (1, 1));
    }

    #[test]
    fn nesting_below_the_limit_is_not_read_again_at_each_level() {
        let one = format!("{}1{}", "[".repeat(100), "]".repeat(100));
        let body = format!("[{}]", vec![one; 500].join(","));
        let slots = read("application/json", body.as_bytes());
        assert_eq!(slots.list.len() + slots.over.len() + slots.uncounted, 500);
        assert_linear(&slots, body.len());
    }

    #[test]
    fn a_long_key_is_not_copied_for_every_value_under_it() {
        let body = format!("{{\"{}\":[{}0]}}", "k".repeat(1 << 20), "0,".repeat(20_000));
        let slots = read("application/json", body.as_bytes());
        assert_eq!(
            slots.list.len() + slots.over.len() + slots.uncounted,
            20_001
        );
        assert!(
            slots
                .list
                .iter()
                .all(|s| s.point.name.len() < MAX_NAME + 32)
        );
        assert_linear(&slots, body.len());
        // Nor the name of the parameter that holds it.
        let body = format!("{}=[{}0]", "n".repeat(1 << 20), "0,".repeat(20_000));
        let slots = read("application/x-www-form-urlencoded", body.as_bytes());
        assert_linear(&slots, body.len());
    }

    #[test]
    fn long_names_of_xml_and_multipart_are_not_copied_for_every_value() {
        let name = "e".repeat(1 << 20);
        let body = format!("<{name}>{}</{name}>", "<a b=\"1\">t</a>".repeat(20_000));
        let slots = read("text/xml", body.as_bytes());
        assert_eq!(slots.list.len() + slots.uncounted, 40_000);
        assert_linear(&slots, body.len());

        let part = format!("--b\r\nContent-Disposition: form-data; name={name}\r\n\r\nv\r\n");
        let body = format!("{part}--b--\r\n");
        let slots = read("multipart/form-data; boundary=b", body.as_bytes());
        assert_eq!(slots.list.len(), 1);
        assert_linear(&slots, body.len());
    }
}

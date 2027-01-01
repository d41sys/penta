//! Conversion tags in a request a person writes: `<@base64_encode>admin:1</@base64_encode>`
//! stays readable in the editor and becomes its conversion when the request is sent.
//!
//! - A tag converts what it holds and tags nest, the innermost first. The conversions are the
//!   Decoder's ([`DecoderStep`]) under the Decoder's own names; a digest is written as lower-case
//!   hex, so `<@base64_encode><@hex_decode><@hmac_sha256('key')>…` is a signature in Base64.
//! - `<@uuid/>` and the other [`BUILTIN_VARIABLES`] are made at the send.
//! - `<@@` and `</@@` stand for `<@` and `</@` themselves ([`escape`]). `<@` with no letter after
//!   it is text.
//! - What a tag makes is never read for tags again, and neither is [`Piece::Data`]: a payload may
//!   hold anything.
//!
//! A tag is a function of its text and its key: nothing is read, run or asked for. Anything that
//! is not a whole, known tag over text it can convert is an error, never text that goes out as
//! it stands.

use std::borrow::Cow;
use std::fmt;

use protect::extract_vault_handles;

use crate::decoder::{DecoderStep, MAX_DECODER_OUTPUT_BYTES, apply_step};
use crate::decoder_crypto::HmacAlgorithm;
use crate::rewrite::{BUILTIN_VARIABLES, builtin_value};

/// How deep tags may nest.
pub const MAX_TAG_DEPTH: usize = 16;
/// How many tags one part of a request may hold.
pub const MAX_TAGS: usize = 1_000;
/// How many bytes the tags of one part may make in all, the inner ones included. One tag makes at
/// most [`MAX_DECODER_OUTPUT_BYTES`].
pub const MAX_TAG_OUTPUT_BYTES: usize = 8 * 1024 * 1024;

const OPEN: &str = "<@";
const CLOSE: &str = "</@";
/// What starts a handle the vault or a login fills in as the request leaves.
const HANDLES: [&str; 2] = ["{{vault:", "{{secret:"];

/// What kind of thing a tag does, in the order a menu lists them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TagKind {
    Encode,
    Decode,
    Hash,
    /// Takes a key: `<@hmac_sha256('key')>…</@hmac_sha256>`.
    Hmac(HmacAlgorithm),
    /// Holds no text: `<@uuid/>`.
    Value,
}

/// A tag there is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tag {
    pub name: &'static str,
    pub kind: TagKind,
}

const fn tag(name: &'static str, kind: TagKind) -> Tag {
    Tag { name, kind }
}

/// Every tag.
pub const TAGS: [Tag; 28] = [
    tag("url_encode", TagKind::Encode),
    tag("url_encode_all", TagKind::Encode),
    tag("base64_encode", TagKind::Encode),
    tag("base64_url_encode", TagKind::Encode),
    tag("hex_encode", TagKind::Encode),
    tag("html_encode", TagKind::Encode),
    tag("json_encode", TagKind::Encode),
    tag("gzip_compress", TagKind::Encode),
    tag("url_decode", TagKind::Decode),
    tag("base64_decode", TagKind::Decode),
    tag("base64_url_decode", TagKind::Decode),
    tag("hex_decode", TagKind::Decode),
    tag("html_decode", TagKind::Decode),
    tag("json_decode", TagKind::Decode),
    tag("gzip_decompress", TagKind::Decode),
    tag("md5", TagKind::Hash),
    tag("sha1", TagKind::Hash),
    tag("sha256", TagKind::Hash),
    tag("sha384", TagKind::Hash),
    tag("sha512", TagKind::Hash),
    tag("hmac_sha1", TagKind::Hmac(HmacAlgorithm::Sha1)),
    tag("hmac_sha256", TagKind::Hmac(HmacAlgorithm::Sha256)),
    tag("hmac_sha384", TagKind::Hmac(HmacAlgorithm::Sha384)),
    tag("hmac_sha512", TagKind::Hmac(HmacAlgorithm::Sha512)),
    tag(BUILTIN_VARIABLES[0], TagKind::Value),
    tag(BUILTIN_VARIABLES[1], TagKind::Value),
    tag(BUILTIN_VARIABLES[2], TagKind::Value),
    tag(BUILTIN_VARIABLES[3], TagKind::Value),
];

impl Tag {
    /// What to write before and after the text to convert. A value holds none, so it is all in
    /// the first part; a key is left for the person to fill in.
    #[must_use]
    pub fn written(self) -> (String, String) {
        match self.kind {
            TagKind::Value => (format!("{OPEN}{}/>", self.name), String::new()),
            TagKind::Hmac(_) => (
                format!("{OPEN}{}('')>", self.name),
                format!("{CLOSE}{}>", self.name),
            ),
            _ => (
                format!("{OPEN}{}>", self.name),
                format!("{CLOSE}{}>", self.name),
            ),
        }
    }

    /// The step this tag runs; `None` for a value.
    fn step(self, key: String) -> Option<DecoderStep> {
        let op = match self.kind {
            TagKind::Hmac(algorithm) => {
                return Some(DecoderStep::Hmac {
                    algorithm,
                    secret: key,
                });
            }
            TagKind::Value => return None,
            TagKind::Encode | TagKind::Decode | TagKind::Hash => self.name,
        };
        // The Decoder's steps are saved under these names, so they are read by them.
        serde_json::from_value(serde_json::json!({ "op": op })).ok()
    }

    /// `input` converted.
    fn run(self, input: &[u8], key: String) -> Result<Vec<u8>, Why> {
        if self.kind == TagKind::Value {
            return builtin_value(self.name)
                .map(String::into_bytes)
                .ok_or(Why::Unknown);
        }
        if input.len() > MAX_DECODER_OUTPUT_BYTES {
            return Err(Why::TooLarge);
        }
        let step = self.step(key).ok_or(Why::Unknown)?;
        let made = apply_step(input, &step).map_err(Why::Failed)?;
        Ok(match self.kind {
            TagKind::Hash | TagKind::Hmac(_) => hex::encode(made).into_bytes(),
            _ => made,
        })
    }
}

fn find(name: &str) -> Option<Tag> {
    TAGS.into_iter().find(|tag| tag.name == name)
}

/// A piece of the text tags are read in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Piece<'a> {
    /// Text a person wrote: its tags run.
    Text(&'a str),
    /// A payload: tags around it run on it, and nothing in it is a tag.
    Data(&'a str),
}

/// Where the text stands in a request, which decides what a tag may put there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Place {
    /// The request line and the headers: text without line breaks, and no white space in the
    /// request line.
    Head,
    /// A part of the request line.
    RequestLine,
    /// A header's name or value.
    Header,
    /// Any bytes.
    Body,
}

/// Why a tag did not run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Why {
    /// It has no end, or none before the end of the head.
    Unclosed,
    /// It ends and was not started.
    Unopened,
    /// It ends while the tag named here, started after it, is still open.
    Crossed(String),
    Unknown,
    /// It starts like a tag and is not written as one.
    Malformed,
    /// It needs a key that is not empty: `('key')`.
    NoKey,
    /// It takes no key.
    Key,
    /// It is written over text and holds none, or the other way round.
    Form,
    TooDeep,
    TooMany,
    /// It, or the tags of this part together, would make too much.
    TooLarge,
    /// A handle the vault fills in as the request leaves is in it or comes out of it.
    Handle,
    /// A line break or a NUL for a header or the request line.
    LineBreak,
    /// White space for the request line.
    Space,
    /// Bytes that are not text for a header or the request line.
    NotText,
    /// What the conversion said.
    Failed(String),
}

/// A tag that did not run, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TagError {
    /// The tag's name as written.
    pub tag: String,
    /// The line it is on, from 1, in the text given.
    pub line: usize,
    pub why: Why,
}

impl TagError {
    /// Whether it is how the tags are written, which no payload mends.
    #[must_use]
    pub fn is_written_wrong(&self) -> bool {
        matches!(
            self.why,
            Why::Unclosed
                | Why::Unopened
                | Why::Crossed(_)
                | Why::Unknown
                | Why::Malformed
                | Why::Key
                | Why::Form
                | Why::TooDeep
                | Why::TooMany
        )
    }
}

impl fmt::Display for TagError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let tag = &self.tag;
        write!(f, "not sent: tag <@{tag}> ")?;
        match &self.why {
            Why::Unclosed => write!(f, "has no </@{tag}> after it"),
            Why::Unopened => write!(f, "is closed but never opened"),
            Why::Crossed(inner) => write!(f, "is closed before <@{inner}> inside it"),
            Why::Unknown => write!(f, "does not exist; write <@@{tag} to send the text itself"),
            Why::Malformed => write!(f, "is not written as a tag"),
            Why::NoKey => write!(f, "needs a key: <@{tag}('key')>"),
            Why::Key => write!(f, "takes no key"),
            Why::Form => match find(tag).map(|tag| tag.kind) {
                Some(TagKind::Value) => write!(f, "holds no text: write <@{tag}/>"),
                _ => write!(f, "needs the text to convert and </@{tag}>"),
            },
            Why::TooDeep => write!(f, "is more than {MAX_TAG_DEPTH} tags deep"),
            Why::TooMany => write!(f, "is one of more than {MAX_TAGS}"),
            Why::TooLarge => write!(
                f,
                "makes too much: the limit is 2 MiB a tag and 8 MiB in all"
            ),
            Why::Handle => write!(
                f,
                "holds or makes a {{{{vault:…}}}} handle, whose value is only filled in as the request leaves"
            ),
            Why::LineBreak => write!(
                f,
                "puts a line break or NUL in the request line or a header"
            ),
            Why::Space => write!(f, "puts a space in the request line"),
            Why::NotText => write!(
                f,
                "puts bytes that are not text in the request line or a header"
            ),
            Why::Failed(why) => write!(f, "failed: {why}"),
        }
    }
}

impl std::error::Error for TagError {}

/// Text with its tags run.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Expanded {
    pub bytes: Vec<u8>,
    /// How many tags ran.
    pub tags: usize,
    /// Another run gives something else: a time, a UUID or a random value is in it.
    pub varies: bool,
}

/// A tag that is open: what it holds so far, with the tags in it run.
struct Frame {
    tag: Tag,
    key: String,
    line: usize,
    held: Vec<u8>,
}

/// A tag's start whose key is being read: a payload can be part of it.
struct Keyed {
    tag: Tag,
    line: usize,
    quote: char,
    key: String,
}

struct Run {
    place: Place,
    open: Vec<Frame>,
    out: Expanded,
    /// `out` with a NUL for what each tag made: the text a person wrote outside tags.
    outside: Vec<u8>,
    /// Each tag that is in no other: what it is, its line, and where it starts in `out` and in
    /// `outside`.
    outer: Vec<(Tag, usize, usize, usize)>,
    made: usize,
    line: usize,
}

/// The name that starts `text`: a letter, then letters, digits and `_`. Empty when there is none.
fn name_at(text: &str) -> &str {
    if !text.starts_with(|c: char| c.is_ascii_alphabetic()) {
        return "";
    }
    let end = text
        .find(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .unwrap_or(text.len());
    &text[..end]
}

fn holds_handle(bytes: &[u8]) -> bool {
    bytes.windows(2).enumerate().any(|(at, two)| {
        two == b"{{"
            && HANDLES.iter().any(|handle| {
                bytes[at..]
                    .get(..handle.len())
                    .is_some_and(|start| start.eq_ignore_ascii_case(handle.as_bytes()))
            })
    })
}

/// The handles in `bytes`, whole or only started.
fn handles_in(bytes: &[u8]) -> (usize, Vec<String>) {
    if !bytes.windows(2).any(|at| at == b"{{") {
        return (0, Vec::new());
    }
    let text = String::from_utf8_lossy(bytes).to_ascii_lowercase();
    let starts = HANDLES.iter().map(|h| text.matches(h).count()).sum();
    (starts, extract_vault_handles(&text))
}

impl Run {
    fn fail(&self, tag: &str, line: usize, why: Why) -> TagError {
        TagError {
            tag: tag.to_string(),
            line,
            why,
        }
    }

    /// Text that is not a tag.
    fn text(&mut self, text: &str) {
        self.line += text.bytes().filter(|&b| b == b'\n').count();
        match self.open.last_mut() {
            Some(frame) => frame.held.extend_from_slice(text.as_bytes()),
            None => {
                self.out.bytes.extend_from_slice(text.as_bytes());
                self.outside.extend_from_slice(text.as_bytes());
            }
        }
    }

    fn start(&mut self, tag: Tag, key: String, line: usize) -> Result<(), TagError> {
        if self.open.len() == MAX_TAG_DEPTH {
            return Err(self.fail(tag.name, line, Why::TooDeep));
        }
        self.out.tags += 1;
        if self.out.tags > MAX_TAGS {
            return Err(self.fail(tag.name, line, Why::TooMany));
        }
        self.open.push(Frame {
            tag,
            key,
            line,
            held: Vec::new(),
        });
        Ok(())
    }

    /// Run the innermost open tag over what it holds.
    fn finish(&mut self) -> Result<(), TagError> {
        let Some(Frame {
            tag,
            key,
            line,
            held,
        }) = self.open.pop()
        else {
            return Ok(());
        };
        let fail = |why| {
            Err(TagError {
                tag: tag.name.to_string(),
                line,
                why,
            })
        };
        if holds_handle(&held) || holds_handle(key.as_bytes()) {
            return fail(Why::Handle);
        }
        if matches!(tag.kind, TagKind::Hmac(_)) && key.is_empty() {
            return fail(Why::NoKey);
        }
        let made = match tag.run(&held, key) {
            Ok(made) => made,
            Err(why) => return fail(why),
        };
        self.made += made.len();
        if self.made > MAX_TAG_OUTPUT_BYTES {
            return fail(Why::TooLarge);
        }
        self.out.varies |= tag.kind == TagKind::Value;
        if let Some(outer) = self.open.last_mut() {
            outer.held.extend_from_slice(&made);
            return Ok(());
        }
        if holds_handle(&made) {
            return fail(Why::Handle);
        }
        if let Some(why) = self.refused(&made) {
            return fail(why);
        }
        self.outer
            .push((tag, line, self.out.bytes.len(), self.outside.len()));
        self.out.bytes.extend_from_slice(&made);
        self.outside.push(0);
        Ok(())
    }

    /// Why `made` cannot stand where the output is now.
    fn refused(&self, made: &[u8]) -> Option<Why> {
        if self.place == Place::Body {
            return None;
        }
        if made.iter().any(|b| matches!(b, b'\r' | b'\n' | 0)) {
            return Some(Why::LineBreak);
        }
        let request_line = match self.place {
            Place::RequestLine => true,
            Place::Head => !self.out.bytes.contains(&b'\n'),
            Place::Header | Place::Body => false,
        };
        if request_line && made.iter().any(u8::is_ascii_whitespace) {
            return Some(Why::Space);
        }
        std::str::from_utf8(made).is_err().then_some(Why::NotText)
    }

    /// The first tag that makes a handle together with the text round it.
    fn handle_made(&self) -> Option<TagError> {
        let made = |upto: (usize, usize)| {
            handles_in(&self.out.bytes[..upto.0]) != handles_in(&self.outside[..upto.1])
        };
        let whole = (self.out.bytes.len(), self.outside.len());
        if self.outer.is_empty() || !made(whole) {
            return None;
        }
        // Up to where the tag after it starts, the output holds the handle.
        let at = self
            .outer
            .partition_point(|&(_, _, out, outside)| !made((out, outside)));
        let &(tag, line, ..) = self.outer.get(at.saturating_sub(1))?;
        Some(self.fail(tag.name, line, Why::Handle))
    }

    /// Read `text`, whose start is not inside a tag's start. A key it opens and does not close is
    /// given back.
    fn read(&mut self, mut text: &str) -> Result<Option<Keyed>, TagError> {
        while let Some(at) = text.find('<') {
            let (before, rest) = text.split_at(at);
            self.text(before);
            let (close, rest) = match (rest.strip_prefix(CLOSE), rest.strip_prefix(OPEN)) {
                (Some(rest), _) => (true, rest),
                (_, Some(rest)) => (false, rest),
                _ => {
                    self.text("<");
                    text = &rest[1..];
                    continue;
                }
            };
            let name = name_at(rest);
            if name.is_empty() {
                self.text(if close { CLOSE } else { OPEN });
                text = rest.strip_prefix('@').unwrap_or(rest);
                continue;
            }
            let line = self.line;
            let rest = &rest[name.len()..];
            if close {
                text = rest
                    .strip_prefix('>')
                    .ok_or_else(|| self.fail(name, line, Why::Malformed))?;
                self.close(name)?;
                continue;
            }
            let tag = find(name).ok_or_else(|| self.fail(name, line, Why::Unknown))?;
            let value = tag.kind == TagKind::Value;
            if let Some(rest) = rest.strip_prefix("/>") {
                if !value {
                    return Err(self.fail(name, line, Why::Form));
                }
                self.start(tag, String::new(), line)?;
                self.finish()?;
                text = rest;
            } else if let Some(rest) = rest.strip_prefix('>') {
                match tag.kind {
                    TagKind::Value => return Err(self.fail(name, line, Why::Form)),
                    TagKind::Hmac(_) => return Err(self.fail(name, line, Why::NoKey)),
                    _ => self.start(tag, String::new(), line)?,
                }
                text = rest;
            } else if let Some(rest) = rest.strip_prefix('(') {
                if !matches!(tag.kind, TagKind::Hmac(_)) {
                    return Err(self.fail(name, line, Why::Key));
                }
                let quote = rest
                    .chars()
                    .next()
                    .filter(|q| matches!(q, '\'' | '"'))
                    .ok_or_else(|| self.fail(name, line, Why::NoKey))?;
                let keyed = Keyed {
                    tag,
                    line,
                    quote,
                    key: String::new(),
                };
                match self.read_key(keyed, &rest[1..])? {
                    Ok(rest) => text = rest,
                    Err(keyed) => return Ok(Some(keyed)),
                }
            } else {
                return Err(self.fail(name, line, Why::Malformed));
            }
        }
        self.text(text);
        Ok(None)
    }

    /// Read a key on from `text`: what follows the tag's start, or the key so far when `text`
    /// ends first. `\` keeps the quote and itself in the key.
    fn read_key<'a>(
        &mut self,
        mut keyed: Keyed,
        text: &'a str,
    ) -> Result<Result<&'a str, Keyed>, TagError> {
        let mut chars = text.char_indices().peekable();
        while let Some((at, c)) = chars.next() {
            if c == keyed.quote {
                let rest = text[at + 1..]
                    .strip_prefix(")>")
                    .ok_or_else(|| self.fail(keyed.tag.name, keyed.line, Why::Malformed))?;
                self.start(keyed.tag, keyed.key, keyed.line)?;
                return Ok(Ok(rest));
            }
            let kept = (c == '\\')
                .then(|| chars.next_if(|&(_, next)| next == keyed.quote || next == '\\'))
                .flatten();
            let c = kept.map_or(c, |(_, next)| next);
            self.line += usize::from(c == '\n');
            keyed.key.push(c);
        }
        Ok(Err(keyed))
    }

    fn close(&mut self, name: &str) -> Result<(), TagError> {
        let Some(frame) = self.open.last() else {
            return Err(self.fail(name, self.line, Why::Unopened));
        };
        if frame.tag.name == name {
            return self.finish();
        }
        match self.open.iter().rev().find(|open| open.tag.name == name) {
            Some(open) => {
                let inner = frame.tag.name.to_string();
                Err(self.fail(name, open.line, Why::Crossed(inner)))
            }
            None => Err(self.fail(name, self.line, Why::Unopened)),
        }
    }
}

/// `pieces`, one after the other, with their tags run.
pub fn expand(pieces: &[Piece<'_>], place: Place) -> Result<Expanded, TagError> {
    let mut run = Run {
        place,
        open: Vec::new(),
        out: Expanded::default(),
        outside: Vec::new(),
        outer: Vec::new(),
        made: 0,
        line: 1,
    };
    let mut keyed: Option<Keyed> = None;
    for &piece in pieces {
        keyed = match (piece, keyed.take()) {
            (Piece::Data(data), Some(mut keyed)) => {
                keyed.key.push_str(data);
                Some(keyed)
            }
            (Piece::Data(data), None) => {
                run.text(data);
                None
            }
            (Piece::Text(text), Some(keyed)) => match run.read_key(keyed, text)? {
                Ok(rest) => run.read(rest)?,
                Err(keyed) => Some(keyed),
            },
            (Piece::Text(text), None) => run.read(text)?,
        };
    }
    if let Some(keyed) = keyed {
        return Err(run.fail(keyed.tag.name, keyed.line, Why::Malformed));
    }
    if let Some(open) = run.open.last() {
        return Err(run.fail(open.tag.name, open.line, Why::Unclosed));
    }
    if let Some(error) = run.handle_made() {
        return Err(error);
    }
    Ok(run.out)
}

/// `text` written so that, with tags on, it is sent as it stands.
#[must_use]
pub fn escape(text: &str) -> Cow<'_, str> {
    if !text.contains(OPEN) && !text.contains(CLOSE) {
        return Cow::Borrowed(text);
    }
    Cow::Owned(text.replace(OPEN, "<@@").replace(CLOSE, "</@@"))
}

/// Whether `text` holds the start of a tag there is.
#[must_use]
pub fn names_tag(text: &str) -> bool {
    text.match_indices(OPEN)
        .any(|(at, _)| find(name_at(&text[at + OPEN.len()..])).is_some())
}

/// The words of a request line, parted by the white space outside its tags: what a tag holds may
/// have spaces.
#[must_use]
pub fn words(line: &str) -> Vec<&str> {
    let mut words = Vec::new();
    let mut from = None;
    let mut depth = 0_usize;
    let mut at = 0;
    while let Some(c) = line[at..].chars().next() {
        let rest = &line[at..];
        if depth == 0 && c.is_ascii_whitespace() {
            words.extend(from.take().map(|from| &line[from..at]));
            at += c.len_utf8();
            continue;
        }
        from.get_or_insert(at);
        let opened = rest.strip_prefix(OPEN).map(|rest| (OPEN, rest));
        let closed = rest.strip_prefix(CLOSE).map(|rest| (CLOSE, rest));
        let Some((mark, rest)) = opened.or(closed) else {
            at += c.len_utf8();
            continue;
        };
        at += mark.len();
        let name = name_at(rest);
        if name.is_empty() {
            at += usize::from(rest.starts_with('@'));
            continue;
        }
        at += name.len();
        let rest = &line[at..];
        if mark == CLOSE {
            depth = depth.saturating_sub(1);
        } else if rest.starts_with("/>") {
            at += 2;
        } else {
            depth += 1;
            at += key_len(rest);
        }
    }
    words.extend(from.map(|from| &line[from..]));
    words
}

/// How long the `('key')` that starts `text` is; 0 when there is none.
fn key_len(text: &str) -> usize {
    let Some(quote) = text
        .strip_prefix('(')
        .and_then(|rest| rest.chars().next())
        .filter(|q| matches!(q, '\'' | '"'))
    else {
        return 0;
    };
    let mut skip = false;
    for (at, c) in text.char_indices().skip(2) {
        if skip {
            skip = false;
        } else if c == '\\' {
            skip = true;
        } else if c == quote {
            return at + 1;
        }
    }
    text.len()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn body(text: &str) -> Result<Vec<u8>, Why> {
        expand(&[Piece::Text(text)], Place::Body)
            .map(|e| e.bytes)
            .map_err(|e| e.why)
    }

    fn said(text: &str) -> String {
        String::from_utf8(body(text).unwrap()).unwrap()
    }

    fn head(text: &str) -> Result<Vec<u8>, Why> {
        expand(&[Piece::Text(text)], Place::Head)
            .map(|e| e.bytes)
            .map_err(|e| e.why)
    }

    #[test]
    fn every_tag_runs_under_its_own_name() {
        for tag in TAGS {
            let (open, close) = tag.written();
            let open = open.replace("('')", "('k')");
            let text = match tag.name {
                "gzip_decompress" => "<@gzip_compress>616263</@gzip_compress>",
                _ => "616263",
            };
            let text = if tag.kind == TagKind::Value { "" } else { text };
            let made = body(&format!("{open}{text}{close}"));
            assert!(
                made.as_ref().is_ok_and(|m| !m.is_empty()),
                "{tag:?}: {made:?}"
            );
        }
    }

    #[test]
    fn tags_convert_what_they_hold_the_innermost_first() {
        assert_eq!(said("<@base64_encode>a:b</@base64_encode>"), "YTpi");
        assert_eq!(
            said("<@url_encode_all>a/é</@url_encode_all>"),
            "%61%2F%C3%A9"
        );
        assert_eq!(said("<@json_encode>a\"\n</@json_encode>"), "a\\\"\\n");
        assert_eq!(said("<@json_decode>\\u0041\\n</@json_decode>"), "A\n");
        assert_eq!(
            said("x=<@url_encode><@base64_encode>\u{3ff}</@base64_encode></@url_encode>&y"),
            "x=z78%3D&y"
        );
        assert_eq!(
            said("<@sha256>abc</@sha256>"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        // RFC 4231, test case 2, as hex and as the Base64 of its bytes.
        let signed = "<@hmac_sha256('Jefe')>what do ya want for nothing?</@hmac_sha256>";
        assert_eq!(
            said(signed),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        assert_eq!(
            said(&format!(
                "<@base64_encode><@hex_decode>{signed}</@hex_decode></@base64_encode>"
            )),
            "W9zBRr9gdU5qBCQmCJV1x1oAPwidJzmDnexYuWTsOEM="
        );
        // A key with both quotes and a backslash.
        assert_eq!(
            said(r#"<@hmac_sha1('a\'b"\\')>x</@hmac_sha1>"#),
            said(r#"<@hmac_sha1("a'b\"\\")>x</@hmac_sha1>"#)
        );
        assert_eq!(
            body("<@hex_decode>ff00</@hex_decode>").unwrap(),
            [0xff, 0x00]
        );
    }

    #[test]
    fn what_a_tag_makes_is_not_read_for_tags() {
        // `<@uuid/>`, encoded.
        assert_eq!(
            said("<@hex_decode>3c40757569642f3e</@hex_decode>"),
            "<@uuid/>"
        );
    }

    #[test]
    fn escaped_text_is_sent_as_it_stands() {
        for text in [
            "<@base64_encode>x</@base64_encode>",
            "<@@uuid/></@@x>",
            "a < b <@ c </@ d <<@x",
        ] {
            assert_eq!(said(&escape(text)), text);
        }
        assert_eq!(said("1 < 2 <@ 3 <@1> </@>"), "1 < 2 <@ 3 <@1> </@>");
        assert!(names_tag("a<@uuid/>") && !names_tag("<@U123> <@@uuid/>"));
    }

    #[test]
    fn values_are_made_at_each_run() {
        let run = || expand(&[Piece::Text("<@uuid/>-<@random/>")], Place::Head).unwrap();
        let (one, two) = (run(), run());
        assert!(one.varies && one.tags == 2 && one.bytes != two.bytes);
        let now = said("<@timestamp/>").parse::<u64>().unwrap();
        let ms = said("<@timestamp_ms/>").parse::<u64>().unwrap();
        assert!((now * 1000..now * 1000 + 3_000).contains(&ms));
        assert!(
            !expand(&[Piece::Text("<@md5>a</@md5>")], Place::Head)
                .unwrap()
                .varies
        );
    }

    #[test]
    fn a_tag_that_is_not_written_right_is_named() {
        let why = |text: &str| expand(&[Piece::Text(text)], Place::Body).unwrap_err();
        let at = |tag: &str, line, why| TagError {
            tag: tag.to_string(),
            line,
            why,
        };
        assert_eq!(why("a\n<@md5>b"), at("md5", 2, Why::Unclosed));
        assert_eq!(why("</@md5>"), at("md5", 1, Why::Unopened));
        assert_eq!(why("<@rot13>a</@rot13>"), at("rot13", 1, Why::Unknown));
        assert_eq!(
            why("<@md5><@sha1>a</@md5></@sha1>"),
            at("md5", 1, Why::Crossed("sha1".into()))
        );
        assert_eq!(why("<@md5 >a</@md5>"), at("md5", 1, Why::Malformed));
        assert_eq!(why("<@md5>a</@md5"), at("md5", 1, Why::Malformed));
        assert_eq!(why("<@md5('k')>a</@md5>"), at("md5", 1, Why::Key));
        assert_eq!(why("<@md5/>"), at("md5", 1, Why::Form));
        assert_eq!(why("<@uuid></@uuid>"), at("uuid", 1, Why::Form));
        for keyless in [
            "<@hmac_sha1>a",
            "<@hmac_sha1(k)>a",
            "<@hmac_sha1('')>a</@hmac_sha1>",
        ] {
            assert_eq!(why(keyless), at("hmac_sha1", 1, Why::NoKey), "{keyless}");
        }
        assert_eq!(why("<@hmac_sha1('k>a"), at("hmac_sha1", 1, Why::Malformed));
        for (tag, text) in [
            ("base64_decode", "!!"),
            ("hex_decode", "zz"),
            ("json_decode", "a\"b"),
            ("gzip_decompress", "a"),
        ] {
            let error = why(&format!("<@{tag}>{text}</@{tag}>"));
            assert!(matches!(error.why, Why::Failed(_)), "{error:?}");
            assert!(error.to_string().contains(tag));
            assert!(!error.is_written_wrong());
        }
    }

    #[test]
    fn a_tag_cannot_put_a_line_break_or_bytes_in_the_head() {
        for (made, why) in [
            ("0d0a", Why::LineBreak),
            ("0a", Why::LineBreak),
            ("00", Why::LineBreak),
            ("20", Why::Space),
            ("ff", Why::NotText),
        ] {
            let tag = format!("<@hex_decode>{made}</@hex_decode>");
            assert_eq!(
                head(&format!("GET /{tag} HTTP/1.1")),
                Err(why.clone()),
                "{made}"
            );
            let header = head(&format!("GET / HTTP/1.1\nX: a{tag}b"));
            if why == Why::Space {
                assert!(header.is_ok());
            } else {
                assert_eq!(header, Err(why), "{made}");
            }
            // Inside another tag it is only what that one converts.
            assert!(head(&format!("GET /<@md5>{tag}</@md5> HTTP/1.1")).is_ok());
            assert!(body(&tag).is_ok());
        }
    }

    #[test]
    fn a_handle_is_neither_converted_nor_made() {
        for text in [
            "<@base64_encode>a {{vault:prod/key}}</@base64_encode>",
            "<@md5>{{VAULT:prod/key}}</@md5>",
            "<@md5>{{secret:login/1}}</@md5>",
            "<@hmac_sha256('{{vault:prod/key}}')>a</@hmac_sha256>",
            "<@base64_decode>e3t2YXVsdDpwcm9kL2tleX19</@base64_decode>",
            "{{<@url_decode>vaul%74</@url_decode>:prod/key}}",
            "{{vault:prod<@url_decode>%2F</@url_decode>key}}",
            "<@base64_encode>{{<@url_decode>vaul%74</@url_decode>:prod/key}}</@base64_encode>",
        ] {
            assert_eq!(body(text), Err(Why::Handle), "{text}");
        }
        let apart = "{{vault:prod/key}} <@base64_encode>a</@base64_encode>";
        assert_eq!(said(apart), "{{vault:prod/key}} YQ==");
    }

    #[test]
    fn depth_count_and_output_have_limits() {
        let nested = |n: usize| {
            format!(
                "{}a{}",
                "<@html_encode>".repeat(n),
                "</@html_encode>".repeat(n)
            )
        };
        assert!(body(&nested(MAX_TAG_DEPTH)).is_ok());
        assert_eq!(body(&nested(MAX_TAG_DEPTH + 1)), Err(Why::TooDeep));
        assert!(body(&"<@random/>".repeat(MAX_TAGS)).is_ok());
        assert_eq!(body(&"<@random/>".repeat(MAX_TAGS + 1)), Err(Why::TooMany));

        // 2 MiB of zeros in some 2 KiB: one is fine, five are not, and neither is a longer one.
        let packed = |n: usize| {
            let gzip = apply_step(
                &vec![0; MAX_DECODER_OUTPUT_BYTES],
                &DecoderStep::GzipCompress,
            );
            let bytes = gzip.unwrap().repeat(n);
            format!(
                "<@gzip_decompress><@hex_decode>{}</@hex_decode></@gzip_decompress>",
                hex::encode(bytes)
            )
        };
        assert_eq!(body(&packed(1)).unwrap().len(), MAX_DECODER_OUTPUT_BYTES);
        assert_eq!(body(&packed(1).repeat(5)), Err(Why::TooLarge));
        assert!(matches!(body(&packed(2)), Err(Why::Failed(_))));
    }

    #[test]
    fn a_payload_is_converted_and_never_read() {
        let run = |pieces: &[Piece]| {
            expand(pieces, Place::Body)
                .map(|e| String::from_utf8(e.bytes).unwrap())
                .map_err(|e| e.why)
        };
        let (open, close) = ("<@base64_encode>", "</@base64_encode>");
        for payload in ["</@base64_encode><@uuid/>", "a", ""] {
            assert_eq!(
                run(&[Piece::Text(open), Piece::Data(payload), Piece::Text(close)]),
                Ok(said(&format!("{open}{}{close}", escape(payload))))
            );
        }
        // Nor is a tag put together from text and a payload.
        let halves = [Piece::Text("<"), Piece::Data("@uuid/>")];
        assert_eq!(run(&halves), Ok("<@uuid/>".into()));
        // A key can be a payload, whatever is in it.
        assert_eq!(
            run(&[
                Piece::Text("<@hmac_sha1('"),
                Piece::Data("a'b"),
                Piece::Text("')>x</@hmac_sha1>"),
            ]),
            Ok(said(r"<@hmac_sha1('a\'b')>x</@hmac_sha1>"))
        );
    }

    #[test]
    fn a_request_line_is_parted_outside_its_tags() {
        assert_eq!(
            words(
                "GET  /a?q=<@base64_encode>a <@md5>b c</@md5></@base64_encode>&t=<@uuid/> HTTP/1.1"
            ),
            [
                "GET",
                "/a?q=<@base64_encode>a <@md5>b c</@md5></@base64_encode>&t=<@uuid/>",
                "HTTP/1.1"
            ]
        );
        assert_eq!(
            words("GET /<@hmac_sha1('a b\\' c')>x y</@hmac_sha1> HTTP/1.1").len(),
            3
        );
        assert_eq!(words("GET /<@@md5> a HTTP/1.1").len(), 4);
        assert_eq!(words(""), Vec::<&str>::new());
    }
}

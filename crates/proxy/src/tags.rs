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
use std::ops::Range;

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
/// How a handle the vault fills in, and a marker of a login's session, start and end. Their value
/// is put in as the request leaves.
const HANDLES: [(&[u8], &[u8]); 4] = [
    (b"{{vault:", b"}}"),
    (b"{{secret:", b"}}"),
    (b"[SESSION:", b"]"),
    (b"%5BSESSION:", b"%5D"),
];
/// How far after its start a handle can end.
const MAX_HANDLE_BYTES: usize = 1024;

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
    /// On its own, as the text a payload is made from.
    Text,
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
    /// The payload that is its key is empty.
    EmptyKey,
    /// It takes no key.
    Key,
    /// It is written over text and holds none, or the other way round.
    Form,
    TooDeep,
    TooMany,
    /// It, or the tags of this part together, would make too much.
    TooLarge,
    /// A handle or a session marker, filled in as the request leaves, is in it or comes out of it.
    Handle,
    /// It makes nothing and leaves an empty line, which would end the head there.
    EmptyLine,
    /// A line break or a NUL for a header or the request line.
    LineBreak,
    /// White space for the request line.
    Space,
    /// Bytes that are not text for a header or the request line.
    NotText,
    /// Bytes that are not text for a value a payload is made from.
    BaseNotText,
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
            Why::NoKey | Why::EmptyKey => write!(f, "needs a key: <@{tag}('key')>"),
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
                "holds or makes a {{{{vault:…}}}} handle or a [SESSION:…] marker, whose value is only filled in as the request leaves"
            ),
            Why::EmptyLine => write!(f, "leaves an empty line among the headers"),
            Why::LineBreak => write!(
                f,
                "puts a line break or NUL in the request line or a header"
            ),
            Why::Space => write!(f, "puts a space in the request line"),
            Why::NotText => write!(
                f,
                "puts bytes that are not text in the request line or a header"
            ),
            Why::BaseNotText => write!(
                f,
                "makes bytes that are not text, so no payload can be made from it"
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
    /// The first tag that makes a new value each time: a time, a UUID or a random value.
    pub varies: Option<&'static str>,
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
    /// A payload is part of it.
    filled: bool,
}

struct Run {
    place: Place,
    /// Only whether the tags are written right: nothing is converted.
    dry: bool,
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

/// What follows each handle's start in `bytes`, and how that handle ends.
fn handle_starts(bytes: &[u8]) -> impl Iterator<Item = (&[u8], &'static [u8])> {
    bytes
        .iter()
        .enumerate()
        .filter(|(_, b)| matches!(b, b'{' | b'[' | b'%'))
        .filter_map(|(at, _)| {
            HANDLES.iter().find_map(|&(open, close)| {
                let (start, rest) = bytes[at..].split_at_checked(open.len())?;
                start.eq_ignore_ascii_case(open).then_some((rest, close))
            })
        })
}

fn holds_handle(bytes: &[u8]) -> bool {
    handle_starts(bytes).next().is_some()
}

/// How many handles start in `bytes`, and how many are whole with no tag in them.
fn handles_in(bytes: &[u8]) -> (usize, usize) {
    handle_starts(bytes).fold((0, 0), |(starts, whole), (rest, close)| {
        let rest = &rest[..rest.len().min(MAX_HANDLE_BYTES)];
        let end = rest
            .windows(close.len())
            .position(|at| at.eq_ignore_ascii_case(close));
        let ends = end.is_some_and(|end| !rest[..end].contains(&0));
        (starts + 1, whole + usize::from(ends))
    })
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
        if self.dry {
            return;
        }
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
        if tag.kind == TagKind::Value {
            self.out.varies.get_or_insert(tag.name);
        }
        if self.dry {
            return Ok(());
        }
        if holds_handle(&held) || holds_handle(key.as_bytes()) {
            return fail(Why::Handle);
        }
        if matches!(tag.kind, TagKind::Hmac(_)) && key.is_empty() {
            return fail(Why::EmptyKey);
        }
        let made = match tag.run(&held, key) {
            Ok(made) => made,
            Err(why) => return fail(why),
        };
        self.made += made.len();
        if self.made > MAX_TAG_OUTPUT_BYTES {
            return fail(Why::TooLarge);
        }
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
        let not_text = std::str::from_utf8(made).is_err();
        let request_line = match self.place {
            Place::Body => return None,
            Place::Text => return not_text.then_some(Why::BaseNotText),
            Place::RequestLine => true,
            Place::Head => !self.out.bytes.contains(&b'\n'),
            Place::Header => false,
        };
        if made.iter().any(|b| matches!(b, b'\r' | b'\n' | 0)) {
            return Some(Why::LineBreak);
        }
        if request_line && made.iter().any(u8::is_ascii_whitespace) {
            return Some(Why::Space);
        }
        not_text.then_some(Why::NotText)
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

    /// The first tag of a head that leaves an empty line there.
    fn empty_line(&self) -> Option<TagError> {
        if self.place != Place::Head {
            return None;
        }
        let out = &self.out.bytes;
        let &(tag, line, ..) = self.outer.iter().find(|&&(_, _, at, _)| {
            let (before, after) = out.split_at(at);
            before.last().is_none_or(|&b| b == b'\n')
                && (after.is_empty() || after.starts_with(b"\n") || after.starts_with(b"\r\n"))
        })?;
        Some(self.fail(tag.name, line, Why::EmptyLine))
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
                    filled: false,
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
                if keyed.key.is_empty() && !keyed.filled {
                    return Err(self.fail(keyed.tag.name, keyed.line, Why::NoKey));
                }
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
    let run = read(pieces, place, false)?;
    match run.handle_made().or_else(|| run.empty_line()) {
        Some(error) => Err(error),
        None => Ok(run.out),
    }
}

/// Whether the tags of `pieces` are written right, which no payload mends: nothing is converted.
/// Gives the first tag that makes a new value each time.
pub fn check(pieces: &[Piece<'_>]) -> Result<Option<&'static str>, TagError> {
    Ok(read(pieces, Place::Body, true)?.out.varies)
}

fn read(pieces: &[Piece<'_>], place: Place, dry: bool) -> Result<Run, TagError> {
    let mut run = Run {
        place,
        dry,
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
                keyed.filled = true;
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
    Ok(run)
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

/// `text` with each tag that is in no other, from its start through its end, written over with as
/// many `1`s: what is found in it is outside the tags, and is at the same place in `text`.
#[must_use]
pub fn masked(text: &str) -> Cow<'_, str> {
    let (tags, _) = spans(text);
    if tags.is_empty() {
        return Cow::Borrowed(text);
    }
    let mut out = String::with_capacity(text.len());
    let mut from = 0;
    for tag in tags {
        out.push_str(&text[from..tag.start]);
        out.extend(std::iter::repeat_n('1', tag.len()));
        from = tag.end;
    }
    out.push_str(&text[from..]);
    Cow::Owned(out)
}

/// `text` in order as plain text (`false`) and what is written for the tags (`true`): a tag
/// through its end, the `<@` or `</@` of one that is not whole, or the `<@@` of a plain `<@`.
#[must_use]
pub fn pieces(text: &str) -> Vec<(bool, &str)> {
    let mut out = Vec::new();
    let mut from = 0;
    let (tags, _) = spans(text);
    let end = std::iter::once(text.len()..text.len());
    for tag in tags.into_iter().chain(end) {
        let mut plain = &text[from..tag.start];
        while let Some(at) = plain.find(OPEN).into_iter().chain(plain.find(CLOSE)).min() {
            let mark = if plain[at..].starts_with(CLOSE) {
                CLOSE
            } else {
                OPEN
            };
            let end = at + mark.len();
            let end = end + usize::from(plain[end..].starts_with('@'));
            out.push((false, &plain[..at]));
            out.push((true, &plain[at..end]));
            plain = &plain[end..];
        }
        out.push((false, plain));
        from = tag.end;
        out.push((true, &text[tag]));
    }
    out.retain(|(_, piece)| !piece.is_empty());
    out
}

/// Where the tags of `text` that are in no other are, in order, each through its end; and where
/// the first starts that has none. A start that is not written right is no tag, and one without
/// an end keeps no later tag from being found.
fn spans(text: &str) -> (Vec<Range<usize>>, Option<usize>) {
    let mut found: Vec<Range<usize>> = Vec::new();
    let mut open: Vec<(&str, usize)> = Vec::new();
    let mut at = 0;
    while let Some(next) = text[at..].find('<') {
        let start = at + next;
        let close = text[start..].starts_with(CLOSE);
        if !close && !text[start..].starts_with(OPEN) {
            at = start + 1;
            continue;
        }
        at = start + if close { CLOSE.len() } else { OPEN.len() };
        let name = name_at(&text[at..]);
        if name.is_empty() {
            at += usize::from(text[at..].starts_with('@'));
            continue;
        }
        at += name.len();
        let from = if close {
            at += usize::from(text[at..].starts_with('>'));
            // One further out than tags may nest is refused when it is sent.
            let mut inner = open.iter().rev().take(MAX_TAG_DEPTH);
            let Some(above) = inner.position(|(opened, _)| *opened == name) else {
                continue;
            };
            let closed = open.len() - 1 - above;
            let from = open[closed].1;
            open.truncate(closed);
            from
        } else if text[at..].starts_with("/>") {
            at += 2;
            start
        } else {
            let end = at + key_len(&text[at..]);
            if text[end..].starts_with('>') {
                at = end;
                open.push((name, start));
            }
            continue;
        };
        while found.pop_if(|inner| inner.start > from).is_some() {}
        found.push(from..at);
    }
    (found, open.first().map(|&(_, from)| from))
}

/// The places in `text` where `is` holds of a character that is in none of `spans`.
fn outside<'a>(
    text: &'a str,
    spans: &'a [Range<usize>],
    is: fn(char) -> bool,
) -> impl Iterator<Item = usize> + 'a {
    let mut spans = spans.iter().peekable();
    text.char_indices()
        .filter(move |&(_, c)| is(c))
        .map(|(at, _)| at)
        .filter(move |&at| {
            while spans.next_if(|span| span.end <= at).is_some() {}
            spans.peek().is_none_or(|span| at < span.start)
        })
}

/// The words of a request line, parted by the white space outside its tags: what a tag holds may
/// have spaces.
#[must_use]
pub fn words(line: &str) -> Vec<&str> {
    let (mut tags, open) = spans(line);
    if let Some(from) = open {
        tags.retain(|tag| tag.start < from);
        tags.push(from..line.len());
    }
    let mut words = Vec::new();
    let mut from = 0;
    for at in outside(line, &tags, |c| c.is_ascii_whitespace()) {
        words.push(&line[from..at]);
        from = at + 1;
    }
    words.push(&line[from..]);
    words.retain(|word| !word.is_empty());
    words
}

/// The lines of a head, each with its line break: one inside a tag is text the tag converts.
#[must_use]
pub fn lines(head: &str) -> Vec<&str> {
    let (tags, _) = spans(head);
    let mut lines = Vec::new();
    let mut from = 0;
    for at in outside(head, &tags, |c| c == '\n') {
        lines.push(&head[from..=at]);
        from = at + 1;
    }
    if from < head.len() {
        lines.push(&head[from..]);
    }
    lines
}

/// How long the `('key')` that starts `text` is; 0 when there is none that is whole.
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
            let end = at + c.len_utf8();
            return match text[end..].starts_with(')') {
                true => end + 1,
                false => 0,
            };
        }
    }
    0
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

    /// Each tag over a text, and what it makes of it. The digests are those of `abc`, the signed
    /// ones with the key `k`.
    const MADE: [(&str, &str, &str); 22] = [
        ("url_encode", "a b/é", "a%20b%2F%C3%A9"),
        ("url_encode_all", "a b", "%61%20%62"),
        ("base64_encode", "\u{3ff}", "z78="),
        ("base64_url_encode", "\u{3ff}", "z78"),
        ("hex_encode", "aé", "61c3a9"),
        ("html_encode", "<b>&", "&lt;b&gt;&amp;"),
        ("json_encode", "a\"\n", "a\\\"\\n"),
        ("url_decode", "a%20b", "a b"),
        ("base64_decode", "z78=", "\u{3ff}"),
        ("base64_url_decode", "z78", "\u{3ff}"),
        ("hex_decode", "61c3a9", "aé"),
        ("html_decode", "&lt;b&gt;&amp;", "<b>&"),
        ("json_decode", "a\\\"\\n", "a\"\n"),
        ("md5", "abc", "900150983cd24fb0d6963f7d28e17f72"),
        ("sha1", "abc", "a9993e364706816aba3e25717850c26c9cd0d89d"),
        (
            "sha256",
            "abc",
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        ),
        (
            "sha384",
            "abc",
            "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed\
             8086072ba1e7cc2358baeca134c825a7",
        ),
        (
            "sha512",
            "abc",
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
             2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
        ),
        (
            "hmac_sha1",
            "abc",
            "f9bef091fe00d9f5128593836dba99e193f08174",
        ),
        (
            "hmac_sha256",
            "abc",
            "342e519ce0ad6c03a36b98eeb3f1d130db4813b9df4d1160eda488d712dc78ee",
        ),
        (
            "hmac_sha384",
            "abc",
            "d9a50eb061a93559f2f6be2b1ad341829beae2cc8ee6984e652f0433c40864c8\
             a2fbed044bcbbb98d4b43e4925ece2b5",
        ),
        (
            "hmac_sha512",
            "abc",
            "bb9ec7701f7de8a362d775b9bfcb61a474bf8bf69d5dbee0689a4b284bc59a54\
             ffd1cfdc05151759afd97ffd1a255b3849ce775ea4be799a65e6a19ac97e2ade",
        ),
    ];

    #[test]
    fn every_tag_makes_what_its_name_says() {
        for (name, text, want) in MADE {
            let (open, close) = find(name).unwrap().written();
            let open = open.replace("('')", "('k')");
            assert_eq!(said(&format!("{open}{text}{close}")), want, "{name}");
        }
        let packed = body("<@gzip_compress>abc</@gzip_compress>").unwrap();
        assert!(packed.starts_with(&[0x1f, 0x8b]), "{packed:?}");
        let round = "<@gzip_decompress><@gzip_compress>abc</@gzip_compress></@gzip_decompress>";
        assert_eq!(said(round), "abc");
        // The four values are in `values_are_made_at_each_run`.
        assert_eq!(MADE.len() + 2 + BUILTIN_VARIABLES.len(), TAGS.len());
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
        assert!(one.tags == 2 && one.bytes != two.bytes);
        assert_eq!(one.varies, Some("uuid"));
        let text = said("<@uuid/>-<@random/>");
        assert_eq!(text.as_bytes()[36], b'-', "{text}");
        assert!(text.len() > 37, "{text}");
        let now = said("<@timestamp/>").parse::<u64>().unwrap();
        let ms = said("<@timestamp_ms/>").parse::<u64>().unwrap();
        assert!((now * 1000..now * 1000 + 3_000).contains(&ms));
        let fixed = expand(&[Piece::Text("<@md5>a</@md5>")], Place::Head).unwrap();
        assert_eq!(fixed.varies, None);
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
            assert!(check(&[Piece::Text(keyless)]).is_err(), "{keyless}");
        }
        // A key that is a payload is only known to be empty once the payload is in.
        let key = [
            Piece::Text("<@hmac_sha1('"),
            Piece::Data(""),
            Piece::Text("')>a</@hmac_sha1>"),
        ];
        assert_eq!(check(&key), Ok(None));
        assert_eq!(expand(&key, Place::Body).unwrap_err().why, Why::EmptyKey);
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
            assert_eq!(
                check(&[Piece::Text(&format!("<@{tag}>x</@{tag}>"))]),
                Ok(None)
            );
        }
    }

    #[test]
    fn a_tag_that_makes_nothing_cannot_end_the_head() {
        let text = "GET / HTTP/1.1\nA: b\n<@url_decode></@url_decode>\nAuthorization: x\n\n";
        for text in [text.to_string(), text.replace('\n', "\r\n")] {
            let error = expand(&[Piece::Text(&text)], Place::Head).unwrap_err();
            assert_eq!((error.line, error.why), (3, Why::EmptyLine));
        }
        // With something else on the line there is no empty line.
        assert!(head("GET / HTTP/1.1\nA:<@url_decode></@url_decode>\n\n").is_ok());
        assert!(head("GET / HTTP/1.1\n<@url_decode></@url_decode>A: b\n\n").is_ok());
        assert!(body("a\n<@url_decode></@url_decode>\nb").is_ok());
    }

    #[test]
    fn a_line_break_inside_a_tag_ends_no_line() {
        let head = "GET /<@md5>a\nb</@md5> HTTP/1.1\nX: <@uuid/>\nHost: a\n\n";
        assert_eq!(
            lines(head),
            [
                "GET /<@md5>a\nb</@md5> HTTP/1.1\n",
                "X: <@uuid/>\n",
                "Host: a\n",
                "\n"
            ]
        );
        assert_eq!(lines("<@@md5>a\nb"), ["<@@md5>a\n", "b"]);
        // One that is never closed holds no line.
        assert_eq!(lines("<@md5>a\nb"), ["<@md5>a\n", "b"]);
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
            // The one a tag completes stands beside the same handle, written out.
            "{{vault:prod/key}}\n{{vault:<@url_decode>prod%2Fkey</@url_decode>}}",
            "<@base64_encode>a=[SESSION:alice]</@base64_encode>",
            "<@hmac_sha1('k')>%5bsession:alice%5d</@hmac_sha1>",
            "<@hex_decode>5b53455353494f4e3a615d</@hex_decode>",
            "[SESSION:al<@url_decode>%69</@url_decode>ce]",
        ] {
            assert_eq!(body(text), Err(Why::Handle), "{text}");
        }
        let apart = "{{vault:prod/key}} <@base64_encode>a</@base64_encode>";
        assert_eq!(said(apart), "{{vault:prod/key}} YQ==");
        let apart = "[SESSION:alice] <@base64_encode>a</@base64_encode>";
        assert_eq!(said(apart), "[SESSION:alice] YQ==");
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
    fn a_masked_text_has_its_tags_covered_and_its_places_kept() {
        let text = "a=<@hmac_sha1('&=')>é;<@md5>&</@md5></@hmac_sha1>&b=<@uuid/>&c=<@@md5>&d";
        let masked = masked(text);
        assert_eq!(masked.len(), text.len());
        let at = |text: &str| -> Vec<usize> { text.match_indices("&").map(|(at, _)| at).collect() };
        let all = at(text);
        assert_eq!(at(&masked), all[all.len() - 3..]);
        // A tag that is not whole covers nothing of what follows it, and hides no tag after it.
        let after = super::masked("<@md5>x&<@hmac_sha1('k&<@md5>&</@md5>&");
        assert_eq!(after, "<@md5>x&<@hmac_sha1('k&11111111111111&");
        for text in [
            "a=<@md5>x&b=1",
            "a=<@md5%3Ex&b=</@md5>",
            "a=<@hmac_sha1('k&b",
            "a=<@hmac_sha1('k'>x&b</@hmac_sha1>",
        ] {
            assert_eq!(super::masked(text), text);
        }
    }

    #[test]
    fn pieces_part_what_is_written_for_the_tags_from_plain_text() {
        assert_eq!(
            pieces("a <@md5>b <@uuid/></@md5>&<@@c</@@d<@sha1>e"),
            [
                (false, "a "),
                (true, "<@md5>b <@uuid/></@md5>"),
                (false, "&"),
                (true, "<@@"),
                (false, "c"),
                (true, "</@@"),
                (false, "d"),
                (true, "<@"),
                (false, "sha1>e"),
            ]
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

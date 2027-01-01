//! Read-only views of a message body beyond its text: GraphQL, Protobuf without a schema and
//! ASP.NET ViewState. No UI here: a view is lines of text and [`Note`]s about how far to trust
//! them, which the caller words.
//!
//! The body is whatever a server or a client sent. Every reader is bounded in input
//! ([`MAX_INPUT_BYTES`]), depth and output ([`MAX_LINES`]), stops where the bytes stop making
//! sense, says so, and keeps what it read.

mod graphql;
mod protobuf;
mod viewstate;

use std::borrow::Cow;

use domain::HeaderList;

use crate::encoding::{EncodingError, decode_prefix};

/// Body bytes a built-in view reads at most.
pub const MAX_INPUT_BYTES: usize = 1024 * 1024;
/// Lines a view holds at most.
pub const MAX_LINES: usize = 5_000;
/// Characters of one line at most.
const MAX_LINE_CHARS: usize = 500;

/// The start line and headers of a message.
#[derive(Debug, Default, Clone)]
pub struct Head {
    pub response: bool,
    pub method: String,
    /// The request target (`/path?query`); empty for a response.
    pub target: String,
    /// The status code; 0 for a request.
    pub status: u16,
    pub headers: HeaderList,
}

impl Head {
    /// Read the head of a message held as text: the start line, then `Name: value` lines.
    #[must_use]
    pub fn parse(text: &str) -> Head {
        let mut lines = text.lines();
        let start = lines.next().unwrap_or_default();
        let mut parts = start.split_whitespace();
        let first = parts.next().unwrap_or_default();
        let response = first.starts_with("HTTP/");
        let second = parts.next().unwrap_or_default();
        let mut headers = HeaderList::default();
        for line in lines.take_while(|l| !l.is_empty()) {
            if let Some((name, value)) = line.split_once(':').filter(|(n, _)| !n.is_empty()) {
                headers.push(name.trim(), value.trim());
            }
        }
        Head {
            response,
            method: if response {
                String::new()
            } else {
                first.to_string()
            },
            target: if response {
                String::new()
            } else {
                second.to_string()
            },
            status: if response {
                second.parse().unwrap_or(0)
            } else {
                0
            },
            headers,
        }
    }

    /// The media type, lowercase, without its parameters.
    #[must_use]
    pub fn media_type(&self) -> String {
        self.headers
            .get_joined("content-type")
            .unwrap_or_default()
            .split(';')
            .next()
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase()
    }
}

/// A body with its `Content-Encoding` undone, as far as it can be.
#[derive(Debug, Clone)]
pub struct Plain<'a> {
    /// The body itself, or when it could not be unpacked, the bytes as they were.
    pub bytes: Cow<'a, [u8]>,
    pub unpacked: Unpacked,
}

/// What [`plain_body`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unpacked {
    /// No coding to undo: none is named, or the bytes are already text.
    AsIs,
    /// Unpacked whole.
    Whole,
    /// Only the first [`MAX_INPUT_BYTES`] unpacked bytes are held; there are more.
    First,
    /// Not unpacked: the bytes are still coded.
    Failed {
        coding: String,
        /// The coding is not one Penta undoes; otherwise the data is broken.
        unsupported: bool,
    },
}

/// Undo the `Content-Encoding` of `body`, up to [`MAX_INPUT_BYTES`].
#[must_use]
pub fn plain_body<'a>(headers: &HeaderList, body: &'a [u8]) -> Plain<'a> {
    let as_is = Plain {
        bytes: Cow::Borrowed(body),
        unpacked: Unpacked::AsIs,
    };
    let Some(coding) = headers.get_joined("content-encoding") else {
        return as_is;
    };
    let plain = coding
        .split(',')
        .all(|c| matches!(c.trim().to_ascii_lowercase().as_str(), "" | "identity"));
    if plain || body.is_empty() {
        return as_is;
    }
    match decode_prefix(&coding, body, MAX_INPUT_BYTES) {
        Ok((bytes, cut)) => Plain {
            bytes: Cow::Owned(bytes),
            unpacked: if cut {
                Unpacked::First
            } else {
                Unpacked::Whole
            },
        },
        // A header left on a body already unpacked: compressed data is never readable text.
        Err(_) if starts_as_text(body) => as_is,
        Err((why, _)) => Plain {
            unpacked: Unpacked::Failed {
                coding: coding.chars().take(40).collect(),
                unsupported: matches!(why, EncodingError::UnsupportedEncoding(_)),
            },
            ..as_is
        },
    }
}

/// Which built-in view this is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Graphql,
    Protobuf,
    ViewState,
}

impl Kind {
    /// The name on its tab: a protocol's own name, the same in every language.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Kind::Graphql => "GraphQL",
            Kind::Protobuf => "Protobuf",
            Kind::ViewState => "ViewState",
        }
    }
}

/// Why reading stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stop {
    /// The bytes end inside a value.
    Truncated,
    /// A number that does not end, or is too long.
    BadNumber,
    /// A field tag, frame flag or value marker that means nothing.
    BadTag,
    /// Nested deeper than a view follows.
    TooDeep,
    /// Base64 that does not decode.
    BadBase64,
}

/// Something to know before trusting a view's lines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Note {
    /// Only the first `read` of `total` bytes were looked at.
    InputCut { read: usize, total: usize },
    /// Only the first `read` bytes the body unpacks to were looked at.
    UnpackedCut { read: usize },
    /// The body could not be unpacked, so it was not read.
    NotUnpacked { coding: String, unsupported: bool },
    /// The message has more than one of this member, parameter or field; each is shown.
    Repeated { name: &'static str },
    /// The batch holds `total` requests; the first `shown` are shown.
    BatchCut { shown: usize, total: usize },
    /// The view holds [`MAX_LINES`] lines; the rest is left out.
    OutputCut,
    /// Reading stopped at byte `at`.
    Stopped { at: usize, why: Stop },
    /// Protobuf read without a schema: the readings are possibilities.
    NoSchema,
    /// A JSON body that does not parse.
    BadJson { line: usize, column: usize },
    /// The GraphQL document ends with this many selection sets or brackets open.
    Unclosed { open: usize },
    /// The GraphQL document closes more than it opens.
    ExtraClose,
    /// The text is not a whole GraphQL document.
    NotADocument,
    /// The request names a query by its hash.
    Persisted,
    /// The ViewState has this many bytes after its object tree, as long as a MAC of `digest`.
    Mac { bytes: usize, digest: &'static str },
    /// Nothing follows the object tree: no MAC.
    NoMac,
    /// This many bytes follow the tree, which no MAC is long.
    Trailing { bytes: usize },
    /// The value does not start with the ViewState marker: encrypted, or not ViewState.
    Encrypted,
    /// The page says its ViewState is encrypted.
    DeclaredEncrypted,
    /// The text format of ASP.NET 1.x, shown as it is.
    OldViewState,
    /// The value is split over several fields, joined here.
    Split { fields: usize },
}

/// One view of a body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct View {
    pub kind: Kind,
    pub notes: Vec<Note>,
    pub lines: Vec<String>,
}

/// The built-in views that have something to show for a message. `body` is what
/// [`plain_body`] made of it: a body still coded is not read, and the view that the head
/// says it has says why.
#[must_use]
pub fn views(head: &Head, body: &Plain) -> Vec<View> {
    if let Unpacked::Failed {
        coding,
        unsupported,
    } = &body.unpacked
    {
        let expected = [
            protobuf::expects(head).then_some(Kind::Protobuf),
            graphql::expects(head).then_some(Kind::Graphql),
        ];
        return expected
            .into_iter()
            .flatten()
            .map(|kind| View {
                kind,
                notes: vec![Note::NotUnpacked {
                    coding: coding.clone(),
                    unsupported: *unsupported,
                }],
                lines: Vec::new(),
            })
            .collect();
    }
    let total = body.bytes.len();
    let cut = if body.unpacked == Unpacked::First {
        Some(Note::UnpackedCut { read: total })
    } else {
        (total > MAX_INPUT_BYTES).then_some(Note::InputCut {
            read: MAX_INPUT_BYTES,
            total,
        })
    };
    let body = &body.bytes[..total.min(MAX_INPUT_BYTES)];
    [
        graphql::view(head, body),
        protobuf::view(head, body),
        viewstate::view(head, body),
    ]
    .into_iter()
    .flatten()
    .map(|(kind, out)| {
        let mut notes = out.notes;
        notes.extend(cut.clone());
        if out.full {
            notes.push(Note::OutputCut);
        }
        View {
            kind,
            notes,
            lines: out.lines,
        }
    })
    .collect()
}

/// The lines a reader writes: at most [`MAX_LINES`], each cut to a width and free of control
/// characters.
#[derive(Debug, Default)]
struct Out {
    notes: Vec<Note>,
    lines: Vec<String>,
    full: bool,
}

impl Out {
    fn note(&mut self, note: Note) {
        if !self.notes.contains(&note) {
            self.notes.push(note);
        }
    }

    fn line(&mut self, depth: usize, text: &str) {
        if self.lines.len() >= MAX_LINES {
            self.full = true;
            return;
        }
        let mut line = "  ".repeat(depth.min(40));
        for (n, c) in text.chars().enumerate() {
            if n >= MAX_LINE_CHARS {
                line.push('…');
                break;
            }
            match c {
                '\n' => line.push_str("\\n"),
                '\r' => line.push_str("\\r"),
                '\t' => line.push_str("\\t"),
                c if c.is_control() => line.push('�'),
                c => line.push(c),
            }
        }
        self.lines.push(line);
    }
}

/// `bytes` as text when they are UTF-8 with no control characters but tabs and line ends.
fn printable(bytes: &[u8]) -> Option<&str> {
    let text = std::str::from_utf8(bytes).ok()?;
    text.chars()
        .all(|c| !c.is_control() || matches!(c, '\t' | '\n' | '\r'))
        .then_some(text)
}

/// Whether the first 4 KiB of `body` are text; a character the 4 KiB cut in two is left out.
fn starts_as_text(body: &[u8]) -> bool {
    let head = &body[..body.len().min(4096)];
    let whole = match std::str::from_utf8(head) {
        Err(e) if e.error_len().is_none() && head.len() < body.len() => e.valid_up_to(),
        _ => head.len(),
    };
    printable(&head[..whole]).is_some()
}

/// The first bytes of `bytes` in hex, and how many are left out.
fn hex_preview(bytes: &[u8]) -> String {
    const SHOWN: usize = 64;
    let mut text = hex::encode(&bytes[..bytes.len().min(SHOWN)]);
    if bytes.len() > SHOWN {
        text.push_str(&format!("… (+{})", bytes.len() - SHOWN));
    }
    text
}

#[cfg(test)]
mod tests;

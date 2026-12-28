//! What a loaded capture is once analysed: its messages by a framing, a row of words for each,
//! the fields guessed per direction, and the framing form's choices.
//!
//! [`analyse`] does all of it and runs off the UI thread; the view only reads the result.

use std::sync::Arc;

use domain::protocols::capture::{Capture, Dir, Message};
use domain::protocols::fields::{self, Field, Sample, Schema};
use domain::protocols::framing::{self, Framing, LengthPrefix};
use domain::protocols::{CaptureFormat, ProtocolCaptureReport, dissect_capture};

use super::Say;

/// The framing the user asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Choice {
    /// Whichever of the inferred ones fits; as captured when none does.
    Auto,
    AsCaptured,
    Set(Framing),
}

/// What [`analyse`] reads.
pub enum Input {
    /// The bytes of a file or a paste; `format` picks the findings dissector.
    Bytes {
        bytes: Vec<u8>,
        name: String,
        format: Option<CaptureFormat>,
    },
    /// Text only the findings dissector reads (CAN candump, BLE GATT): no messages.
    Findings {
        bytes: Vec<u8>,
        name: String,
        format: CaptureFormat,
    },
    /// A capture already built (WebSocket frames).
    Capture(Capture, String),
    /// The loaded capture cut by another framing.
    Reframe(Arc<Capture>, String),
}

/// One row of the message list, in words.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    pub time: String,
    pub dir: Dir,
    pub flow: String,
    pub len: usize,
    /// What the message was decoded as, or how it was framed.
    pub guess: Guess,
}

/// What a message was decoded as, or how it was framed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Guess {
    /// A known protocol's name.
    Known(&'static str),
    Segment,
    LengthPrefix,
    Delimited,
    Fixed,
}

/// A capture analysed.
pub struct Analysis {
    pub source: String,
    pub capture: Arc<Capture>,
    pub choice: Choice,
    pub framing: Framing,
    /// Why the inferred framing fits, when one was inferred.
    pub why: Option<String>,
    pub messages: Vec<Message>,
    pub rows: Vec<Row>,
    pub notes: Vec<String>,
    /// The fields guessed from the messages going each way ([`dir_index`]).
    pub schemas: [Schema; 2],
    pub report: Option<ProtocolCaptureReport>,
    /// The packets of a capture file, as read (for a pasted stream, one).
    pub packets: usize,
}

impl Analysis {
    /// What the framing is and why it was chosen.
    pub fn framing_note(&self, say: &Say<'_>) -> String {
        match (&self.choice, &self.why) {
            (Choice::AsCaptured, _) => say("dynamic_re.protocols.framing_captured", &[]),
            (Choice::Set(f), _) => say(
                "dynamic_re.protocols.framing_set",
                &[("framing", &f.describe())],
            ),
            (Choice::Auto, Some(why)) => say(
                "dynamic_re.protocols.framing_guessed",
                &[("framing", &self.framing.describe()), ("why", why)],
            ),
            (Choice::Auto, None) => say("dynamic_re.protocols.framing_none", &[]),
        }
    }
}

#[must_use]
pub fn dir_index(dir: Dir) -> usize {
    usize::from(dir == Dir::Reverse)
}

/// Reads, frames and guesses everything the panes shows for `input`. `choice` is the framing
/// asked for; a reframe keeps the findings of the first load.
pub fn analyse(
    input: Input,
    choice: &Choice,
    keep: Option<ProtocolCaptureReport>,
) -> Result<Analysis, String> {
    let (capture, source, report) = match input {
        Input::Bytes {
            bytes,
            name,
            format,
        } => {
            let report = format.and_then(|f| dissect_capture(f, &bytes).ok());
            let capture = Capture::from_bytes(&bytes).map_err(|e| e.to_string())?;
            (Arc::new(capture), name, report)
        }
        Input::Findings {
            bytes,
            name,
            format,
        } => {
            let report = dissect_capture(format, &bytes).map_err(|e| e.to_string())?;
            (Arc::new(Capture::default()), name, Some(report))
        }
        Input::Capture(capture, name) => (Arc::new(capture), name, None),
        Input::Reframe(capture, name) => (capture, name, keep),
    };
    let streams = capture.streams();
    let (framing, why) = match choice {
        Choice::AsCaptured => (Framing::AsCaptured, None),
        Choice::Set(f) => (f.clone(), None),
        Choice::Auto => {
            let data: Vec<&[u8]> = streams.iter().map(|s| s.data.as_slice()).collect();
            let sizes: Vec<usize> = capture
                .segments
                .iter()
                .filter(|s| {
                    capture
                        .flows
                        .get(s.flow as usize)
                        .is_some_and(|f| f.transport.is_stream())
                })
                .map(|s| s.data.len())
                .collect();
            match framing::infer(&data, &sizes) {
                Some(found) => (found.framing.clone(), Some(found.why.to_string())),
                None => (Framing::AsCaptured, None),
            }
        }
    };
    let cut = capture.messages(&framing);
    let mut notes = capture.notes.clone();
    notes.extend(cut.notes);
    let messages = cut.list;
    let schemas = [Dir::Forward, Dir::Reverse].map(|dir| {
        let samples: Vec<Sample<'_>> = messages
            .iter()
            .filter(|m| m.dir == dir)
            .map(|m| Sample {
                flow: m.flow,
                bytes: &m.data,
            })
            .collect();
        fields::infer_schema(&samples, &framing)
    });
    let first = messages.iter().map(|m| m.ts_us).min().unwrap_or(0);
    let timed = messages.iter().any(|m| m.ts_us != first);
    let rows = messages
        .iter()
        .map(|m| {
            let flow = capture.flows.get(m.flow as usize);
            let (from, to) = flow.map_or((String::new(), String::new()), |f| match m.dir {
                Dir::Forward => (f.a.clone(), f.b.clone()),
                Dir::Reverse => (f.b.clone(), f.a.clone()),
            });
            let guess = match fields::decode_known(&m.data) {
                Some((name, _)) => Guess::Known(name),
                None => match &framing {
                    Framing::AsCaptured => Guess::Segment,
                    Framing::LengthPrefix(_) => Guess::LengthPrefix,
                    Framing::Delimiter(_) => Guess::Delimited,
                    Framing::Fixed(_) => Guess::Fixed,
                },
            };
            Row {
                time: if timed {
                    format!("+{:.3} s", (m.ts_us - first) as f64 / 1e6)
                } else {
                    "-".to_string()
                },
                dir: m.dir,
                flow: if to.is_empty() {
                    from
                } else {
                    format!("{from} \u{2192} {to}")
                },
                len: m.data.len(),
                guess,
            }
        })
        .collect();
    Ok(Analysis {
        source,
        packets: capture.packet_count,
        capture,
        choice: choice.clone(),
        framing,
        why,
        messages,
        rows,
        notes,
        schemas,
        report,
    })
}

/// The fields of the message `at`: a known protocol's, else the guessed ones.
#[must_use]
pub fn message_fields(a: &Analysis, at: usize) -> (Option<&'static str>, Vec<Field>) {
    let Some(m) = a.messages.get(at) else {
        return (None, Vec::new());
    };
    match fields::decode_known(&m.data) {
        Some((name, fields)) => (Some(name), fields),
        None => (
            None,
            fields::read_fields(&m.data, &a.schemas[dir_index(m.dir)]),
        ),
    }
}

/// The schema used to fix up an edit of the message `at`: the guessed one, with the length
/// field of a length-prefix framing known even when the guess found none.
#[must_use]
pub fn edit_schema(a: &Analysis, at: usize) -> Schema {
    let Some(m) = a.messages.get(at) else {
        return Schema::default();
    };
    let mut schema = a.schemas[dir_index(m.dir)].clone();
    if let Framing::LengthPrefix(l) = &a.framing
        && !schema
            .specs
            .iter()
            .any(|s| matches!(s.kind, fields::Kind::Length { .. }))
    {
        schema.specs.push(fields::length_prefix_spec(l));
    }
    schema
}

/// The form the framing panel edits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FramingForm {
    /// 0 length prefix, 1 TLV, 2 delimiter, 3 fixed size.
    pub kind: usize,
    pub offset: String,
    /// Index into [`WIDTHS`].
    pub width: usize,
    pub big: bool,
    /// The length counts the whole message, not what follows the field.
    pub whole: bool,
    pub type_width: String,
    pub delimiter: String,
    pub size: String,
}

pub const WIDTHS: [u8; 3] = [1, 2, 4];

impl Default for FramingForm {
    fn default() -> Self {
        FramingForm {
            kind: 0,
            offset: "0".into(),
            width: 1,
            big: true,
            whole: false,
            type_width: "1".into(),
            delimiter: "0d 0a".into(),
            size: "16".into(),
        }
    }
}

impl FramingForm {
    /// The framing the form describes, or what is wrong with it.
    pub fn framing(&self, say: &Say<'_>) -> Result<Framing, String> {
        let number = |s: &str, key: &str| s.trim().parse::<usize>().map_err(|_| say(key, &[]));
        let width = WIDTHS[self.width.min(WIDTHS.len() - 1)];
        match self.kind {
            0 => {
                let offset = number(&self.offset, "dynamic_re.protocols.offset_whole")?;
                if offset > 64 {
                    return Err(say("dynamic_re.protocols.offset_max", &[]));
                }
                let header = (offset + usize::from(width)) as i64;
                Ok(Framing::LengthPrefix(LengthPrefix {
                    offset,
                    width,
                    big: self.big,
                    adjust: if self.whole { 0 } else { header },
                }))
            }
            1 => {
                let type_width = number(&self.type_width, "dynamic_re.protocols.type_width_whole")?;
                if !(1..=8).contains(&type_width) {
                    return Err(say("dynamic_re.protocols.type_width_range", &[]));
                }
                Ok(Framing::tlv(type_width as u8, width, self.big))
            }
            2 => {
                let bytes = domain::protocols::text_to_bytes(&self.delimiter)
                    .map_err(|_| say("dynamic_re.protocols.delimiter_hex", &[]))?;
                if bytes.is_empty() || bytes.len() > 8 {
                    return Err(say("dynamic_re.protocols.delimiter_len", &[]));
                }
                Ok(Framing::Delimiter(bytes))
            }
            _ => {
                let size = number(&self.size, "dynamic_re.protocols.size_whole")?;
                if !(1..=65_536).contains(&size) {
                    return Err(say("dynamic_re.protocols.size_range", &[]));
                }
                Ok(Framing::Fixed(size))
            }
        }
    }
}

/// Where the byte at `offset` of a message is: the field holding it (the narrowest).
#[must_use]
pub fn field_at(fields: &[Field], offset: usize) -> Option<usize> {
    fields
        .iter()
        .enumerate()
        .filter(|(_, f)| f.range().contains(&offset))
        .min_by_key(|(_, f)| f.len)
        .map(|(i, _)| i)
}

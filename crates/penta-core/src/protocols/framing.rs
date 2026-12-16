//! Cutting a byte stream into messages: by a length field, a delimiter, or a fixed size, and
//! guessing which of them a set of streams uses.
//!
//! A TLV protocol is a length prefix whose length field sits after the type
//! ([`Framing::tlv`]); a datagram needs no framing.

use std::ops::Range;

/// Most messages one capture lists; the rest of a stream is left uncut.
pub const MAX_MESSAGES: usize = 100_000;
/// The longest message a length field may announce.
const MAX_MESSAGE_BYTES: u64 = 16 * 1024 * 1024;

/// How a stream is cut into messages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Framing {
    /// Each TCP segment is a message, as the capture has it.
    AsCaptured,
    LengthPrefix(LengthPrefix),
    /// A message ends with these bytes (they belong to it).
    Delimiter(Vec<u8>),
    /// Every message is this many bytes.
    Fixed(usize),
}

/// A length field inside each message: its value plus `adjust` is the message's whole length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LengthPrefix {
    pub offset: usize,
    /// 1, 2 or 4.
    pub width: u8,
    pub big: bool,
    pub adjust: i64,
}

impl LengthPrefix {
    /// The length field's value in `msg`.
    #[must_use]
    pub fn read(&self, msg: &[u8]) -> Option<u64> {
        read_uint(msg, self.offset, self.width, self.big)
    }

    /// The bytes of the whole message when its length field says `value`.
    fn total(&self, value: u64) -> Option<u64> {
        let total = i64::try_from(value).ok()?.checked_add(self.adjust)?;
        u64::try_from(total).ok()
    }

    /// Bytes through the end of the length field; `usize::MAX` when that does not fit, so no
    /// message is long enough for it.
    fn header(&self) -> usize {
        self.offset.saturating_add(usize::from(self.width))
    }
}

/// A big or little endian unsigned integer of `width` bytes (1, 2 or 4) at `offset`.
#[must_use]
pub fn read_uint(bytes: &[u8], offset: usize, width: u8, big: bool) -> Option<u64> {
    let raw = bytes.get(offset..offset.checked_add(usize::from(width))?)?;
    let mut v = 0u64;
    if big {
        for &b in raw {
            v = (v << 8) | u64::from(b);
        }
    } else {
        for &b in raw.iter().rev() {
            v = (v << 8) | u64::from(b);
        }
    }
    Some(v)
}

/// `value` as `width` bytes, or `None` when it does not fit.
#[must_use]
pub fn write_uint(value: u64, width: u8, big: bool) -> Option<Vec<u8>> {
    if width < 8 && value >> (8 * u32::from(width)) != 0 {
        return None;
    }
    let all = value.to_be_bytes();
    let mut out = all[8 - usize::from(width)..].to_vec();
    if !big {
        out.reverse();
    }
    Some(out)
}

impl Framing {
    /// TLV: a `type_width`-byte type, then a `len_width`-byte length of the value that follows.
    #[must_use]
    pub fn tlv(type_width: u8, len_width: u8, big: bool) -> Framing {
        Framing::LengthPrefix(LengthPrefix {
            offset: usize::from(type_width),
            width: len_width,
            big,
            adjust: i64::from(type_width) + i64::from(len_width),
        })
    }

    /// One line saying what the framing is.
    #[must_use]
    pub fn describe(&self) -> String {
        match self {
            Framing::AsCaptured => "as captured: one message per segment".to_string(),
            Framing::LengthPrefix(l) => {
                let endian = if l.big { "big" } else { "little" };
                let counts = if l.adjust == 0 {
                    "the whole message".to_string()
                } else if l.adjust == l.header() as i64 {
                    "the bytes after the length field".to_string()
                } else {
                    format!("the message minus {}", l.adjust)
                };
                format!(
                    "length prefix: {} {} at byte {}, {endian} endian, counts {counts}",
                    l.width,
                    if l.width == 1 { "byte" } else { "bytes" },
                    l.offset
                )
            }
            Framing::Delimiter(d) => format!("delimiter {}", show_delimiter(d)),
            Framing::Fixed(n) => format!("fixed: {n} bytes each"),
        }
    }

    /// The ranges of `stream` that are messages. Where the framing cannot go on (a length
    /// that cannot be right) it stops and says why; a last message cut short is still listed.
    #[must_use]
    pub fn split(&self, stream: &[u8]) -> Split {
        let mut out = Split::default();
        let mut at = 0usize;
        while at < stream.len() {
            if out.ranges.len() >= MAX_MESSAGES {
                out.problem = Some(format!("more than {MAX_MESSAGES} messages; stopped"));
                return out;
            }
            let rest = &stream[at..];
            let len = match self {
                Framing::AsCaptured => rest.len(),
                Framing::Fixed(n) => (*n).max(1),
                Framing::Delimiter(d) => match find(rest, d) {
                    Some(i) => i + d.len(),
                    None => rest.len(),
                },
                Framing::LengthPrefix(l) => {
                    let Some(value) = l.read(rest) else {
                        out.problem = Some("the last message ends inside its length field".into());
                        out.ranges.push(at..stream.len());
                        return out;
                    };
                    match l.total(value) {
                        Some(t) if t >= l.header() as u64 && t <= MAX_MESSAGE_BYTES => t as usize,
                        _ => {
                            out.problem = Some(format!(
                                "the length field at byte {} of a message says {value}, which cannot be a length; the rest ({} bytes) is not cut",
                                at.saturating_add(l.offset),
                                rest.len()
                            ));
                            out.ranges.push(at..stream.len());
                            return out;
                        }
                    }
                }
            };
            let end = at.saturating_add(len);
            if end > stream.len() {
                out.problem = Some(format!(
                    "the last message is cut short: {} of {len} bytes",
                    stream.len() - at
                ));
                out.ranges.push(at..stream.len());
                return out;
            }
            out.ranges.push(at..end);
            at = end;
        }
        out
    }
}

/// What [`Framing::split`] found.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Split {
    pub ranges: Vec<Range<usize>>,
    pub problem: Option<String>,
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > hay.len() {
        return None;
    }
    hay.windows(needle.len()).position(|w| w == needle)
}

fn show_delimiter(d: &[u8]) -> String {
    match d {
        b"\r\n" => "CR LF".to_string(),
        b"\n" => "LF".to_string(),
        [0] => "NUL".to_string(),
        other => other
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<Vec<_>>()
            .join(" "),
    }
}

/// A framing guessed from the data, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Inference {
    pub framing: Framing,
    pub why: String,
}

/// Guesses the framing of `streams` (the bytes of each flow direction) and, for a fixed size,
/// of the `segment_sizes` as captured. A guess must cut every stream exactly, with no
/// leftover, into at least three messages in all; the first of the length-prefix, delimiter
/// and fixed-size tries that does is the answer.
#[must_use]
pub fn infer(streams: &[&[u8]], segment_sizes: &[usize]) -> Option<Inference> {
    let streams: Vec<&[u8]> = streams.iter().copied().filter(|s| !s.is_empty()).collect();
    if streams.is_empty() {
        return None;
    }
    for offset in 0..=6usize {
        for width in [4u8, 2, 1] {
            if offset + usize::from(width) > 8 {
                continue;
            }
            for big in [true, false] {
                let header = (offset + usize::from(width)) as i64;
                for adjust in [header, 0] {
                    let prefix = LengthPrefix {
                        offset,
                        width,
                        big,
                        adjust,
                    };
                    if let Some(count) = cuts_exactly(&streams, &Framing::LengthPrefix(prefix)) {
                        let framing = Framing::LengthPrefix(prefix);
                        let why = format!(
                            "{} cut{} exactly into messages ({count} in all) when bytes {}..{} are read as a {}-byte {} endian length of {}.",
                            if streams.len() == 1 {
                                "The stream".to_string()
                            } else {
                                format!("Every one of the {} streams", streams.len())
                            },
                            if streams.len() == 1 { "s" } else { "" },
                            offset,
                            offset + usize::from(width),
                            width,
                            if big { "big" } else { "little" },
                            if adjust == 0 {
                                "the whole message"
                            } else {
                                "the bytes after the field"
                            }
                        );
                        return Some(Inference { framing, why });
                    }
                }
            }
        }
    }
    for delimiter in [&b"\r\n"[..], b"\n", b"\0"] {
        let framing = Framing::Delimiter(delimiter.to_vec());
        let ends = streams.iter().all(|s| s.ends_with(delimiter));
        if ends && let Some(count) = cuts_exactly(&streams, &framing) {
            let why = format!(
                "Every stream ends with {} and splits at it into {count} messages.",
                show_delimiter(delimiter)
            );
            return Some(Inference { framing, why });
        }
    }
    if let Some(&size) = segment_sizes.first()
        && size >= 2
        && segment_sizes.len() >= 3
        && segment_sizes.iter().all(|&s| s == size)
        && streams.iter().all(|s| s.len() % size == 0)
    {
        return Some(Inference {
            framing: Framing::Fixed(size),
            why: format!(
                "All {} segments are {size} bytes long and every stream is a whole number of them.",
                segment_sizes.len()
            ),
        });
    }
    None
}

/// The messages in all `streams` when `framing` cuts each exactly, with at least three in all
/// and some message longer than its header.
fn cuts_exactly(streams: &[&[u8]], framing: &Framing) -> Option<usize> {
    let mut total = 0usize;
    let mut roomy = false;
    for s in streams {
        let split = framing.split(s);
        if split.problem.is_some() {
            return None;
        }
        if let Framing::LengthPrefix(l) = framing {
            roomy |= split.ranges.iter().any(|r| r.len() > l.header());
        }
        total += split.ranges.len();
    }
    let fine = match framing {
        Framing::LengthPrefix(_) => roomy,
        _ => true,
    };
    (total >= 3 && fine).then_some(total)
}

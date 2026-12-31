//! Protobuf read without a schema, alone or in gRPC and gRPC-Web frames. The wire format names a
//! field's number and size class and nothing else, so each value is shown with the readings that
//! class allows.

use std::fmt::Write as _;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;

use super::{Head, Kind, MAX_INPUT_BYTES, Note, Out, Stop, hex_preview, printable};
use crate::encoding::decode_prefix;

/// Messages and groups nested at most.
const MAX_DEPTH: usize = 32;
/// The highest field number the format allows.
const MAX_FIELD: u64 = (1 << 29) - 1;

const MEDIA: [&str; 3] = [
    "application/x-protobuf",
    "application/protobuf",
    "application/vnd.google.protobuf",
];

/// Whether the head says the body is Protobuf.
pub(super) fn expects(head: &Head) -> bool {
    let media = head.media_type();
    media.starts_with("application/grpc") || MEDIA.contains(&media.as_str())
}

pub(super) fn view(head: &Head, body: &[u8]) -> Option<(Kind, Out)> {
    if body.is_empty() || !expects(head) {
        return None;
    }
    let media = head.media_type();
    let framed = media.starts_with("application/grpc");
    let mut out = Out::default();
    out.note(Note::NoSchema);
    if !framed {
        if let Err((at, why)) = message(body, 0, &mut out) {
            out.note(Note::Stopped { at, why });
        }
        return Some((Kind::Protobuf, out));
    }
    let json = media.ends_with("+json");
    if json {
        // The frames hold JSON: there is nothing to guess at.
        out.notes.clear();
    }
    let decoded;
    let mut frames_of = body;
    if media.starts_with("application/grpc-web-text") {
        let (bytes, bad) = base64_runs(body);
        decoded = bytes;
        frames_of = &decoded;
        if let Some(at) = bad {
            out.note(Note::Stopped {
                at,
                why: Stop::BadBase64,
            });
        }
    }
    let encoding = head.headers.get_joined("grpc-encoding").unwrap_or_default();
    if let Err((at, why)) = frames(frames_of, encoding.trim(), json, &mut out) {
        out.note(Note::Stopped { at, why });
    }
    Some((Kind::Protobuf, out))
}

/// The bytes of a gRPC-Web text body, which is base64 written in pieces that each end in their
/// own padding, and where in the text it stopped decoding.
fn base64_runs(text: &[u8]) -> (Vec<u8>, Option<usize>) {
    let mut out = Vec::new();
    let mut start = 0;
    while start < text.len() {
        let rest = &text[start..];
        let end = match rest.iter().position(|&b| b == b'=') {
            Some(pad) => pad + rest[pad..].iter().take_while(|&&b| b == b'=').count(),
            None => rest.len(),
        };
        let run: Vec<u8> = rest[..end]
            .iter()
            .copied()
            .filter(|b| !b.is_ascii_whitespace())
            .collect();
        // A body cut short keeps its whole groups.
        let whole = run.len() - run.len() % 4;
        match STANDARD.decode(&run[..whole]) {
            Ok(bytes) => out.extend(bytes),
            Err(_) => return (out, Some(start)),
        }
        if whole != run.len() {
            return (out, Some(start + end));
        }
        start += end;
    }
    (out, None)
}

/// What an inflation costs of the frames' shared budget at least.
const MIN_CHARGE: usize = 4096;

/// Each length-prefixed frame: a flag byte (1 compressed, 0x80 trailers), four bytes of length.
fn frames(bytes: &[u8], encoding: &str, json: bool, out: &mut Out) -> Result<(), (usize, Stop)> {
    let mut at = 0;
    let mut number = 0;
    // Shared by every compressed frame, so that many small ones cannot add up past it.
    let mut room = MAX_INPUT_BYTES;
    while at < bytes.len() && !out.full {
        let Some(prefix) = bytes.get(at..at + 5) else {
            return Err((at, Stop::Truncated));
        };
        let flags = prefix[0];
        if flags & !0x81 != 0 {
            return Err((at, Stop::BadTag));
        }
        let length = u32::from_be_bytes([prefix[1], prefix[2], prefix[3], prefix[4]]) as usize;
        let start = at + 5;
        let end = start.saturating_add(length).min(bytes.len());
        let short = end - start < length;
        let mut payload = &bytes[start..end];
        number += 1;
        let trailers = flags & 0x80 != 0;
        let mut title = if trailers {
            format!("trailers, {length} bytes")
        } else {
            format!("frame {number}, {length} bytes")
        };
        let unpacked;
        let mut cut_short = false;
        if flags & 1 != 0 {
            let known = matches!(encoding, "gzip" | "deflate") && room > 0;
            // What an inflation reads is spent whether or not it succeeds, and even a failed
            // one costs something: the frames together cannot inflate more than the budget.
            let inflated = known.then(|| match decode_prefix(encoding, payload, room) {
                Ok((bytes, cut)) => {
                    room = room.saturating_sub(bytes.len().max(MIN_CHARGE));
                    Some((bytes, cut))
                }
                Err((_, read)) => {
                    room = room.saturating_sub(read.max(MIN_CHARGE));
                    None
                }
            });
            match inflated.flatten() {
                Some((bytes, cut)) => {
                    unpacked = bytes;
                    payload = &unpacked;
                    cut_short = cut;
                    let _ = write!(title, ", {encoding}: {} bytes unpacked", payload.len());
                    if cut {
                        title.push_str(", the rest left out");
                    }
                }
                None => {
                    let named = if encoding.is_empty() {
                        "no grpc-encoding"
                    } else {
                        encoding
                    };
                    let over = if room == 0 { ", over the limit" } else { "" };
                    out.line(
                        0,
                        &format!("{title}, compressed ({named}), not unpacked{over}"),
                    );
                    out.line(1, &hex_preview(payload));
                    at = end;
                    if short {
                        return Err((end, Stop::Truncated));
                    }
                    continue;
                }
            }
        }
        out.line(0, &title);
        if trailers || json {
            match std::str::from_utf8(payload) {
                Ok(text) => text.lines().for_each(|line| out.line(1, line)),
                Err(_) => out.line(1, &hex_preview(payload)),
            }
        } else if let Err((inner, why)) = message(payload, 1, out) {
            // Unpacked bytes have no offset in the body: the frame's own is given.
            let offset = if flags & 1 != 0 { at } else { start + inner };
            // A cut payload ends inside a value: that says nothing about the frame.
            if !short && !cut_short {
                return Err((offset, why));
            }
        }
        if short {
            return Err((end, Stop::Truncated));
        }
        at = end;
    }
    Ok(())
}

/// A varint at `at`, moving past it.
fn varint(bytes: &[u8], at: &mut usize) -> Result<u64, Stop> {
    let mut value = 0u64;
    for shift in (0..64).step_by(7) {
        let &byte = bytes.get(*at).ok_or(Stop::Truncated)?;
        *at += 1;
        // The tenth byte has one bit left.
        if shift == 63 && byte > 1 {
            break;
        }
        value |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Ok(value);
        }
    }
    Err(Stop::BadNumber)
}

enum Field<'a> {
    Varint(u64),
    Fixed64(u64),
    Bytes(&'a [u8]),
    Start,
    End,
    Fixed32(u32),
}

/// The field at `at`, moving past it.
fn field<'a>(bytes: &'a [u8], at: &mut usize) -> Result<(u64, Field<'a>), Stop> {
    let tag = varint(bytes, at)?;
    let number = tag >> 3;
    if number == 0 || number > MAX_FIELD {
        return Err(Stop::BadTag);
    }
    let fixed = |at: &mut usize, n: usize| {
        let raw = bytes.get(*at..*at + n).ok_or(Stop::Truncated)?;
        *at += n;
        let mut le = [0; 8];
        le[..n].copy_from_slice(raw);
        Ok::<u64, Stop>(u64::from_le_bytes(le))
    };
    let value = match tag & 7 {
        0 => Field::Varint(varint(bytes, at)?),
        1 => Field::Fixed64(fixed(at, 8)?),
        2 => {
            let length = usize::try_from(varint(bytes, at)?).map_err(|_| Stop::Truncated)?;
            let end = at.checked_add(length).ok_or(Stop::Truncated)?;
            let value = bytes.get(*at..end).ok_or(Stop::Truncated)?;
            *at = end;
            Field::Bytes(value)
        }
        3 => Field::Start,
        4 => Field::End,
        5 => Field::Fixed32(u32::try_from(fixed(at, 4)?).map_err(|_| Stop::BadNumber)?),
        _ => return Err(Stop::BadTag),
    };
    Ok((number, value))
}

/// Whether `bytes` read whole as a message: what makes a nested message a possible reading.
fn reads_as_message(bytes: &[u8]) -> bool {
    let mut at = 0;
    let mut groups = Vec::new();
    while at < bytes.len() {
        match field(bytes, &mut at) {
            Ok((number, Field::Start)) if groups.len() < MAX_DEPTH => groups.push(number),
            Ok((number, Field::End)) if groups.pop() == Some(number) => {}
            Ok((_, Field::Start | Field::End)) | Err(_) => return false,
            Ok(_) => {}
        }
    }
    !bytes.is_empty() && groups.is_empty()
}

/// Write the fields of `bytes`, `depth` deep. An error names the byte it stopped at.
fn message(bytes: &[u8], depth: usize, out: &mut Out) -> Result<(), (usize, Stop)> {
    let mut at = 0;
    let mut groups: Vec<u64> = Vec::new();
    while at < bytes.len() {
        if out.full {
            return Ok(());
        }
        let start = at;
        let (number, value) = field(bytes, &mut at).map_err(|why| (start, why))?;
        let level = depth + groups.len();
        // Inside a group past the limit only the group tags are followed.
        if level > MAX_DEPTH && !matches!(value, Field::Start | Field::End) {
            continue;
        }
        match value {
            Field::Varint(v) => {
                let mut line = format!("{number}: varint {v}");
                if v > i64::MAX as u64 {
                    let _ = write!(line, " · int {}", v as i64);
                }
                let _ = write!(line, " · sint {}", (v >> 1) as i64 ^ -((v & 1) as i64));
                out.line(level, &line);
            }
            Field::Fixed64(v) => {
                let mut line = format!("{number}: fixed64 {v}");
                if v > i64::MAX as u64 {
                    let _ = write!(line, " · int {}", v as i64);
                }
                float(&mut line, "double", f64::from_bits(v));
                out.line(level, &line);
            }
            Field::Fixed32(v) => {
                let mut line = format!("{number}: fixed32 {v}");
                if v > i32::MAX as u32 {
                    let _ = write!(line, " · int {}", v as i32);
                }
                float(&mut line, "float", f64::from(f32::from_bits(v)));
                out.line(level, &line);
            }
            Field::Bytes(v) => {
                let may_nest = reads_as_message(v);
                let nests = may_nest && level + 1 < MAX_DEPTH;
                match printable(v) {
                    Some(text) if nests => {
                        out.line(
                            level,
                            &format!("{number}: string \"{text}\" · or a message:"),
                        );
                        message(v, level + 1, out).map_err(|(i, why)| (at - v.len() + i, why))?;
                    }
                    Some(text) => out.line(level, &format!("{number}: string \"{text}\"")),
                    None => {
                        let mut line = format!("{number}: bytes[{}] {}", v.len(), hex_preview(v));
                        if let Some(values) = packed(v) {
                            let _ = write!(line, " · or packed {values}");
                        }
                        if nests {
                            line.push_str(" · or a message:");
                        } else if may_nest {
                            line.push_str(" · or a message, nested too deep to follow");
                        }
                        out.line(level, &line);
                        if nests {
                            message(v, level + 1, out)
                                .map_err(|(i, why)| (at - v.len() + i, why))?;
                        }
                    }
                }
            }
            Field::Start => {
                if level < MAX_DEPTH {
                    out.line(level, &format!("{number}: group"));
                } else if level == MAX_DEPTH {
                    out.line(
                        level,
                        &format!("{number}: group, nested too deep to follow"),
                    );
                }
                groups.push(number);
            }
            Field::End => {
                if groups.pop() != Some(number) {
                    return Err((start, Stop::BadTag));
                }
            }
        }
    }
    if groups.is_empty() {
        Ok(())
    } else {
        Err((bytes.len(), Stop::Truncated))
    }
}

/// `bytes` read as packed varints, when they are two or more of them and nothing else.
fn packed(bytes: &[u8]) -> Option<String> {
    const SHOWN: usize = 16;
    let mut at = 0;
    let mut count = 0;
    let mut text = String::new();
    while at < bytes.len() {
        let value = varint(bytes, &mut at).ok()?;
        if count < SHOWN {
            let comma = if count == 0 { "" } else { ", " };
            let _ = write!(text, "{comma}{value}");
        }
        count += 1;
    }
    if count > SHOWN {
        text.push_str(", …");
    }
    (count > 1).then_some(text)
}

/// Adds the float reading when it is a number a program would plausibly send.
fn float(line: &mut String, name: &str, value: f64) {
    if value == 0.0 || (value.is_finite() && (1e-9..1e15).contains(&value.abs())) {
        let _ = write!(line, " · {name} {value}");
    }
}

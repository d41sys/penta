//! The fields of a message: guessed from many messages of one direction, or read by a decoder
//! the crate already has (Modbus TCP, HTTP/1), and edited with the length and checksum fields
//! put right again.
//!
//! The inference is column statistics, not a dissector. Each guess carries the sentence that
//! says what it saw (`why`), so a reader can check it. A field is one of:
//!
//! - **length**: its value is the message length minus a constant in nearly every message,
//!   and the message lengths differ;
//! - **counter**: within one flow it goes up by the same step from one message to the next;
//! - **checksum**: the last 1, 2 or 4 bytes equal a sum, xor, CRC-16 or CRC-32 of the bytes
//!   before them;
//! - **constant**: the same bytes in every message;
//! - **enum**: one byte with few distinct values over many messages;
//! - **text**: printable ASCII in nearly every message;
//! - otherwise **variable**.

use std::ops::Range;

use super::framing::{Framing, LengthPrefix, read_uint, write_uint};

/// Header bytes looked at; the rest of a longer message is one variable tail.
const SCAN: usize = 64;
/// A guess must hold for this share of the messages (in percent).
const AGREE: usize = 90;
/// Most messages the inference reads.
pub const MAX_SAMPLES: usize = 5_000;

/// What a field is, as far as anyone can tell.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Constant,
    Counter {
        step: u64,
    },
    /// The value is the message length minus `minus`.
    Length {
        minus: i64,
    },
    Checksum(Algo),
    Enum,
    Text,
    Variable,
    /// A field a decoder named (Modbus, HTTP): not a guess.
    Known,
}

impl Kind {
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Kind::Constant => "constant",
            Kind::Counter { .. } => "counter",
            Kind::Length { .. } => "length",
            Kind::Checksum(_) => "checksum",
            Kind::Enum => "enum",
            Kind::Text => "text",
            Kind::Variable => "variable",
            Kind::Known => "decoded",
        }
    }
}

/// A checksum the inference knows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Algo {
    Sum8,
    Xor8,
    Crc16Modbus,
    Crc16Ccitt,
    Crc32,
}

impl Algo {
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Algo::Sum8 => "sum of bytes (8 bit)",
            Algo::Xor8 => "xor of bytes",
            Algo::Crc16Modbus => "CRC-16/Modbus",
            Algo::Crc16Ccitt => "CRC-16/CCITT-FALSE",
            Algo::Crc32 => "CRC-32",
        }
    }

    fn width(self) -> u8 {
        match self {
            Algo::Sum8 | Algo::Xor8 => 1,
            Algo::Crc16Modbus | Algo::Crc16Ccitt => 2,
            Algo::Crc32 => 4,
        }
    }

    /// Whether the checksum is usually sent most significant byte first.
    fn big(self) -> bool {
        !matches!(self, Algo::Crc16Modbus)
    }

    /// The checksum of `bytes`.
    #[must_use]
    pub fn compute(self, bytes: &[u8]) -> u64 {
        match self {
            Algo::Sum8 => u64::from(bytes.iter().fold(0u8, |a, &b| a.wrapping_add(b))),
            Algo::Xor8 => u64::from(bytes.iter().fold(0u8, |a, &b| a ^ b)),
            Algo::Crc16Modbus => {
                let mut crc = 0xffffu16;
                for &b in bytes {
                    crc ^= u16::from(b);
                    for _ in 0..8 {
                        crc = if crc & 1 != 0 {
                            (crc >> 1) ^ 0xa001
                        } else {
                            crc >> 1
                        };
                    }
                }
                u64::from(crc)
            }
            Algo::Crc16Ccitt => {
                let mut crc = 0xffffu16;
                for &b in bytes {
                    crc ^= u16::from(b) << 8;
                    for _ in 0..8 {
                        crc = if crc & 0x8000 != 0 {
                            (crc << 1) ^ 0x1021
                        } else {
                            crc << 1
                        };
                    }
                }
                u64::from(crc)
            }
            Algo::Crc32 => {
                let mut crc = 0xffff_ffffu32;
                for &b in bytes {
                    crc ^= u32::from(b);
                    for _ in 0..8 {
                        crc = if crc & 1 != 0 {
                            (crc >> 1) ^ 0xedb8_8320
                        } else {
                            crc >> 1
                        };
                    }
                }
                u64::from(!crc)
            }
        }
    }
}

/// Where a field sits in a message of any length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Anchor {
    /// `offset` bytes from the start.
    Start(usize),
    /// Ends `offset` bytes before the end of the message.
    End(usize),
}

/// A guessed field, valid for every message of the group it was guessed from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Spec {
    pub name: String,
    pub anchor: Anchor,
    pub len: usize,
    pub kind: Kind,
    pub big: bool,
    /// What the guess is based on, in a sentence.
    pub why: String,
}

impl Spec {
    /// The bytes of a message of `msg_len` bytes that this field covers.
    #[must_use]
    pub fn range(&self, msg_len: usize) -> Option<Range<usize>> {
        let start = match self.anchor {
            Anchor::Start(o) => o,
            Anchor::End(o) => msg_len.checked_sub(o)?,
        };
        let end = start.checked_add(self.len)?;
        (end <= msg_len).then_some(start..end)
    }
}

/// The fields guessed for a group of messages.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Schema {
    pub specs: Vec<Spec>,
    /// How many messages it was guessed from.
    pub sample: usize,
    /// A sentence on what the guess is based on, or why there is none.
    pub summary: String,
}

/// A message sample: its bytes and the flow it belongs to.
#[derive(Debug, Clone, Copy)]
pub struct Sample<'a> {
    pub flow: u32,
    pub bytes: &'a [u8],
}

/// Guesses the fields from `samples` (messages of one direction, in time order). When the
/// capture is cut by a length prefix, that length field is known, not guessed.
#[must_use]
pub fn infer_schema(samples: &[Sample<'_>], framing: &Framing) -> Schema {
    let samples = &samples[..samples.len().min(MAX_SAMPLES)];
    let n = samples.len();
    if n < 2 {
        return Schema {
            specs: Vec::new(),
            sample: n,
            summary:
                "Fields are guessed by comparing messages; there are fewer than two to compare."
                    .into(),
        };
    }
    let min_len = samples.iter().map(|s| s.bytes.len()).min().unwrap_or(0);
    let checksum = find_checksum(samples);
    let trailer = checksum.as_ref().map_or(0, |c| c.len);
    let scan = min_len.saturating_sub(trailer).min(SCAN);
    let mut taken = vec![false; scan];
    let mut specs: Vec<Spec> = Vec::new();
    fn claim(specs: &mut Vec<Spec>, taken: &mut [bool], spec: Spec) {
        if let Anchor::Start(o) = spec.anchor {
            for t in taken.iter_mut().skip(o).take(spec.len) {
                *t = true;
            }
        }
        specs.push(spec);
    }
    specs.extend(checksum);

    if let Framing::LengthPrefix(l) = framing
        && l.offset + usize::from(l.width) <= scan
    {
        let spec = length_spec(
            l.offset,
            l.width,
            l.big,
            l.adjust,
            "The capture is cut by this field.".into(),
        );
        claim(&mut specs, &mut taken, spec);
    } else if let Some(spec) = find_length(samples, scan) {
        claim(&mut specs, &mut taken, spec);
    }
    // Counters: only where a message is not already a length.
    for (offset, width, big) in counter_candidates(scan) {
        if taken[offset..offset + usize::from(width)]
            .iter()
            .any(|&t| t)
        {
            continue;
        }
        if let Some(spec) = counter(samples, offset, width, big) {
            claim(&mut specs, &mut taken, spec);
        }
    }
    // Constants: runs of columns equal in every message.
    let first = samples[0].bytes;
    let mut i = 0;
    while i < scan {
        if taken[i] || !samples.iter().all(|s| s.bytes[i] == first[i]) {
            i += 1;
            continue;
        }
        let mut j = i;
        while j < scan && !taken[j] && samples.iter().all(|s| s.bytes[j] == first[j]) {
            j += 1;
        }
        claim(
            &mut specs,
            &mut taken,
            Spec {
                name: String::new(),
                anchor: Anchor::Start(i),
                len: j - i,
                kind: Kind::Constant,
                big: true,
                why: format!("The same {} byte(s) in all {n} messages.", j - i),
            },
        );
        i = j;
    }
    // Enums: one byte with few values.
    for i in 0..scan {
        if taken[i] {
            continue;
        }
        let mut seen: Vec<u8> = Vec::new();
        for s in samples {
            if !seen.contains(&s.bytes[i]) {
                seen.push(s.bytes[i]);
                if seen.len() > 8 {
                    break;
                }
            }
        }
        if n >= 4 && seen.len() >= 2 && seen.len() <= 8 && seen.len() * 2 <= n {
            claim(
                &mut specs,
                &mut taken,
                Spec {
                    name: String::new(),
                    anchor: Anchor::Start(i),
                    len: 1,
                    kind: Kind::Enum,
                    big: true,
                    why: format!("Only {} different values over {n} messages.", seen.len()),
                },
            );
        }
    }
    // Text: runs of three or more printable columns.
    let mut i = 0;
    while i < scan {
        let printable = |c: usize| {
            samples
                .iter()
                .filter(|s| (0x20..0x7f).contains(&s.bytes[c]))
                .count()
                * 100
                >= n * AGREE
        };
        if taken[i] || !printable(i) {
            i += 1;
            continue;
        }
        let mut j = i;
        while j < scan && !taken[j] && printable(j) {
            j += 1;
        }
        if j - i >= 3 {
            claim(
                &mut specs,
                &mut taken,
                Spec {
                    name: String::new(),
                    anchor: Anchor::Start(i),
                    len: j - i,
                    kind: Kind::Text,
                    big: true,
                    why: format!("Printable ASCII in at least {AGREE}% of the {n} messages."),
                },
            );
        }
        i = j;
    }
    // What is left of the header is variable; a longer message has a tail after it.
    let mut i = 0;
    while i < scan {
        if taken[i] {
            i += 1;
            continue;
        }
        let mut j = i;
        while j < scan && !taken[j] {
            j += 1;
        }
        specs.push(Spec {
            name: String::new(),
            anchor: Anchor::Start(i),
            len: j - i,
            kind: Kind::Variable,
            big: true,
            why: format!("Differs from message to message ({n} compared)."),
        });
        i = j;
    }
    specs.sort_by_key(|s| match s.anchor {
        Anchor::Start(o) => (0, o),
        Anchor::End(o) => (1, usize::MAX - o),
    });
    let mut counts = std::collections::HashMap::<&'static str, usize>::new();
    for spec in &mut specs {
        let c = counts.entry(spec.kind.label()).or_insert(0);
        *c += 1;
        spec.name = if *c == 1 {
            spec.kind.label().to_string()
        } else {
            format!("{} {}", spec.kind.label(), c)
        };
    }
    Schema {
        specs,
        sample: n,
        summary: format!(
            "Guessed by comparing {n} messages going the same way; the first {scan} bytes are compared byte by byte, what follows is one tail."
        ),
    }
}

fn length_spec(offset: usize, width: u8, big: bool, minus: i64, why: String) -> Spec {
    Spec {
        name: String::new(),
        anchor: Anchor::Start(offset),
        len: usize::from(width),
        kind: Kind::Length { minus },
        big,
        why,
    }
}

fn find_length(samples: &[Sample<'_>], scan: usize) -> Option<Spec> {
    let n = samples.len();
    let distinct_lengths = samples
        .iter()
        .map(|s| s.bytes.len())
        .collect::<std::collections::BTreeSet<_>>()
        .len();
    if distinct_lengths < 2 {
        return None;
    }
    for offset in 0..scan {
        for width in [2u8, 1, 4] {
            if offset + usize::from(width) > scan {
                continue;
            }
            for big in [true, false] {
                let mut diffs: std::collections::HashMap<i64, usize> =
                    std::collections::HashMap::new();
                let mut values = std::collections::BTreeSet::new();
                for s in samples {
                    if let Some(v) = read_uint(s.bytes, offset, width, big) {
                        values.insert(v);
                        *diffs.entry(s.bytes.len() as i64 - v as i64).or_insert(0) += 1;
                    }
                }
                let Some((&minus, &hits)) = diffs.iter().max_by_key(|&(m, c)| (*c, -m)) else {
                    continue;
                };
                if values.len() >= 2 && (0..=64).contains(&minus) && hits * 100 >= n * AGREE {
                    return Some(length_spec(
                        offset,
                        width,
                        big,
                        minus,
                        format!(
                            "Its value is the message length minus {minus} in {hits} of {n} messages, and the lengths differ."
                        ),
                    ));
                }
            }
        }
    }
    None
}

fn counter_candidates(scan: usize) -> Vec<(usize, u8, bool)> {
    let mut out = Vec::new();
    for offset in 0..scan {
        for width in [2u8, 4, 1] {
            if offset + usize::from(width) <= scan {
                for big in [true, false] {
                    out.push((offset, width, big));
                }
            }
        }
    }
    out
}

fn counter(samples: &[Sample<'_>], offset: usize, width: u8, big: bool) -> Option<Spec> {
    // Previous value per flow, and how often each step was seen.
    let mut last: std::collections::HashMap<u32, u64> = std::collections::HashMap::new();
    let mut steps: std::collections::HashMap<u64, usize> = std::collections::HashMap::new();
    let mut pairs = 0usize;
    let modulus = if width >= 8 {
        u64::MAX
    } else {
        1u64 << (8 * u32::from(width))
    };
    for s in samples {
        let v = read_uint(s.bytes, offset, width, big)?;
        if let Some(prev) = last.insert(s.flow, v) {
            pairs += 1;
            let step = (v + modulus - prev % modulus) % modulus;
            *steps.entry(step).or_insert(0) += 1;
        }
    }
    let (&step, &hits) = steps
        .iter()
        .filter(|&(&st, _)| (1..=16).contains(&st))
        .max_by_key(|&(_, c)| *c)?;
    (pairs >= 2 && hits * 100 >= pairs * AGREE).then(|| Spec {
        name: String::new(),
        anchor: Anchor::Start(offset),
        len: usize::from(width),
        kind: Kind::Counter { step },
        big,
        why: format!("Within a flow it goes up by {step} in {hits} of {pairs} consecutive pairs."),
    })
}

fn find_checksum(samples: &[Sample<'_>]) -> Option<Spec> {
    let n = samples.len();
    for algo in [
        Algo::Crc32,
        Algo::Crc16Modbus,
        Algo::Crc16Ccitt,
        Algo::Sum8,
        Algo::Xor8,
    ] {
        let w = algo.width();
        for big in if w == 1 {
            vec![true]
        } else {
            vec![algo.big(), !algo.big()]
        } {
            let mut hits = 0usize;
            for s in samples {
                let len = s.bytes.len();
                let Some(body_end) = len.checked_sub(usize::from(w)) else {
                    continue;
                };
                if body_end == 0 {
                    continue;
                }
                if read_uint(s.bytes, body_end, w, big) == Some(algo.compute(&s.bytes[..body_end]))
                {
                    hits += 1;
                }
            }
            // A 1-byte checksum matches 1 in 256 by chance: ask for more evidence.
            let needed = if w == 1 { 4 } else { 2 };
            if hits >= needed && hits * 100 >= n * AGREE {
                return Some(Spec {
                    name: String::new(),
                    anchor: Anchor::End(usize::from(w)),
                    len: usize::from(w),
                    kind: Kind::Checksum(algo),
                    big,
                    why: format!(
                        "The last {w} byte(s) equal the {} of the bytes before them in {hits} of {n} messages.",
                        algo.label()
                    ),
                });
            }
        }
    }
    None
}

// ---- Reading a message by a schema or a decoder -----------------------------------------

/// A field of one message: where it is and what it holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Field {
    pub name: String,
    pub offset: usize,
    pub len: usize,
    pub kind: Kind,
    /// A short, plain type guess ("u16 big endian", "ascii", "bytes").
    pub type_guess: String,
    pub value: String,
    /// What the guess is based on; empty for a decoded field.
    pub why: String,
    /// Guessed, not decoded.
    pub inferred: bool,
}

impl Field {
    #[must_use]
    pub fn range(&self) -> Range<usize> {
        self.offset..self.offset + self.len
    }
}

/// The fields of `msg` by `schema`, with the bytes between and after them as variable
/// fields, so the whole message is covered.
#[must_use]
pub fn read_fields(msg: &[u8], schema: &Schema) -> Vec<Field> {
    let mut ranged: Vec<(Range<usize>, &Spec)> = schema
        .specs
        .iter()
        .filter_map(|s| s.range(msg.len()).map(|r| (r, s)))
        .collect();
    ranged.sort_by_key(|(r, _)| r.start);
    let mut out = Vec::new();
    let mut at = 0usize;
    let fill = |out: &mut Vec<Field>, from: usize, to: usize| {
        if to > from {
            out.push(variable(msg, from..to, "payload".to_string()));
        }
    };
    for (range, spec) in ranged {
        if range.start < at {
            continue;
        }
        fill(&mut out, at, range.start);
        out.push(Field {
            name: spec.name.clone(),
            offset: range.start,
            len: range.len(),
            kind: spec.kind,
            type_guess: type_guess(spec, &msg[range.clone()]),
            value: show_value(spec, msg, &range),
            why: spec.why.clone(),
            inferred: true,
        });
        at = range.end;
    }
    fill(&mut out, at, msg.len());
    out
}

fn variable(msg: &[u8], range: Range<usize>, name: String) -> Field {
    let bytes = &msg[range.clone()];
    Field {
        name,
        offset: range.start,
        len: range.len(),
        kind: Kind::Variable,
        type_guess: match bytes.len() {
            1 => "u8".into(),
            2 => "u16".into(),
            4 => "u32".into(),
            _ => "bytes".into(),
        },
        value: preview(bytes),
        why: String::new(),
        inferred: true,
    }
}

fn type_guess(spec: &Spec, bytes: &[u8]) -> String {
    let endian = if spec.big { "big" } else { "little" };
    match spec.kind {
        Kind::Text => "ascii".to_string(),
        Kind::Constant | Kind::Known | Kind::Variable => match bytes.len() {
            1 => "u8".to_string(),
            2 | 4 => format!("u{} {endian} endian", bytes.len() * 8),
            _ => "bytes".to_string(),
        },
        _ => match bytes.len() {
            1 => "u8".to_string(),
            n => format!("u{} {endian} endian", n * 8),
        },
    }
}

fn show_value(spec: &Spec, msg: &[u8], range: &Range<usize>) -> String {
    let bytes = &msg[range.clone()];
    let number =
        |bytes: &[u8]| read_uint(bytes, 0, bytes.len() as u8, spec.big).map(|v| v.to_string());
    match spec.kind {
        Kind::Text => ascii(bytes),
        Kind::Counter { .. } | Kind::Length { .. } | Kind::Enum => {
            number(bytes).unwrap_or_else(|| preview(bytes))
        }
        Kind::Checksum(algo) => {
            let got = read_uint(bytes, 0, bytes.len() as u8, spec.big).unwrap_or(0);
            let body = &msg[..range.start];
            let want = algo.compute(body);
            if got == want {
                format!("{} (matches)", hex(bytes))
            } else {
                format!("{} (expected {want:#x})", hex(bytes))
            }
        }
        _ => match bytes.len() {
            1 | 2 | 4 => {
                number(bytes).map_or_else(|| preview(bytes), |v| format!("{v} ({})", hex(bytes)))
            }
            _ => preview(bytes),
        },
    }
}

/// `bytes` as lowercase hex with a space between bytes.
#[must_use]
pub fn hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(" ")
}

fn preview(bytes: &[u8]) -> String {
    if bytes.len() <= 12 {
        hex(bytes)
    } else {
        format!("{} … ({} bytes)", hex(&bytes[..12]), bytes.len())
    }
}

fn ascii(bytes: &[u8]) -> String {
    let s: String = bytes
        .iter()
        .take(48)
        .map(|&b| {
            if (0x20..0x7f).contains(&b) {
                b as char
            } else {
                '.'
            }
        })
        .collect();
    format!("\"{s}\"")
}

// ---- Decoders the crate has ------------------------------------------------------------

/// Fields read by a known-protocol decoder, with the protocol's name; `None` when `msg` is
/// not that protocol. Modbus TCP (MBAP header and function) and HTTP/1 lines.
#[must_use]
pub fn decode_known(msg: &[u8]) -> Option<(&'static str, Vec<Field>)> {
    modbus(msg).or_else(|| http1(msg))
}

fn known(name: &str, offset: usize, len: usize, type_guess: &str, value: String) -> Field {
    Field {
        name: name.to_string(),
        offset,
        len,
        kind: Kind::Known,
        type_guess: type_guess.to_string(),
        value,
        why: String::new(),
        inferred: false,
    }
}

fn modbus(msg: &[u8]) -> Option<(&'static str, Vec<Field>)> {
    if msg.len() < 8 || read_uint(msg, 2, 2, true)? != 0 {
        return None;
    }
    let length = read_uint(msg, 4, 2, true)? as usize;
    if length != msg.len() - 6 {
        return None;
    }
    let function = msg[7];
    let mut fields = vec![
        known(
            "transaction id",
            0,
            2,
            "u16 big endian",
            read_uint(msg, 0, 2, true)?.to_string(),
        ),
        known("protocol id", 2, 2, "u16 big endian", "0".into()),
        known("length", 4, 2, "u16 big endian", length.to_string()),
        known("unit id", 6, 1, "u8", msg[6].to_string()),
        known(
            "function",
            7,
            1,
            "u8",
            format!("{function} ({})", modbus_function(function)),
        ),
    ];
    if msg.len() > 8 {
        fields.push(known("data", 8, msg.len() - 8, "bytes", preview(&msg[8..])));
    }
    Some(("Modbus TCP", fields))
}

fn modbus_function(f: u8) -> String {
    let name = match f & 0x7f {
        1 => "read coils",
        2 => "read discrete inputs",
        3 => "read holding registers",
        4 => "read input registers",
        5 => "write single coil",
        6 => "write single register",
        15 => "write multiple coils",
        16 => "write multiple registers",
        23 => "read/write registers",
        43 => "encapsulated interface",
        _ => "other",
    };
    if f & 0x80 != 0 {
        format!("exception for {name}")
    } else {
        name.to_string()
    }
}

fn http1(msg: &[u8]) -> Option<(&'static str, Vec<Field>)> {
    let head_end = msg.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = std::str::from_utf8(&msg[..head_end]).ok()?;
    let first = head.lines().next()?;
    let is_request = [
        "GET ", "POST ", "PUT ", "DELETE ", "HEAD ", "OPTIONS ", "PATCH ",
    ]
    .iter()
    .any(|m| first.starts_with(m))
        && first.contains(" HTTP/1.");
    if !is_request && !first.starts_with("HTTP/1.") {
        return None;
    }
    let mut fields = Vec::new();
    let mut at = 0usize;
    for (i, line) in head.split("\r\n").enumerate() {
        let name = if i == 0 {
            if is_request {
                "request line".to_string()
            } else {
                "status line".to_string()
            }
        } else {
            line.split(':')
                .next()
                .unwrap_or("header")
                .trim()
                .to_string()
        };
        fields.push(known(
            &name,
            at,
            line.len(),
            "ascii",
            format!("\"{}\"", line.chars().take(80).collect::<String>()),
        ));
        at += line.len() + 2;
    }
    let body = head_end + 4;
    if body < msg.len() {
        fields.push(known(
            "body",
            body,
            msg.len() - body,
            "bytes",
            preview(&msg[body..]),
        ));
    }
    Some(("HTTP/1", fields))
}

// ---- Editing ---------------------------------------------------------------------------

/// Replace `len` bytes at `offset` of the original message by `with`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Edit {
    pub offset: usize,
    pub len: usize,
    pub with: Vec<u8>,
}

/// `msg` with `edits` applied (they must not overlap or run past the end), then each length
/// field of `schema` that no edit touched set to the new length, and each checksum that no
/// edit touched recomputed. `fix_up` false leaves them as they are (a fuzzer that changes
/// the length field on purpose).
pub fn apply_edits(
    msg: &[u8],
    edits: &[Edit],
    schema: &Schema,
    fix_up: bool,
) -> Result<Vec<u8>, String> {
    let mut sorted: Vec<&Edit> = edits.iter().collect();
    sorted.sort_by_key(|e| e.offset);
    let mut out = Vec::with_capacity(msg.len());
    let mut at = 0usize;
    for e in &sorted {
        let end = e.offset.checked_add(e.len).filter(|&end| end <= msg.len());
        let Some(end) = end else {
            return Err(format!(
                "an edit at byte {} runs past the end of the message",
                e.offset
            ));
        };
        if e.offset < at {
            return Err("two edits overlap".to_string());
        }
        out.extend_from_slice(&msg[at..e.offset]);
        out.extend_from_slice(&e.with);
        at = end;
    }
    out.extend_from_slice(&msg[at..]);
    if !fix_up {
        return Ok(out);
    }
    let touched = |range: &Range<usize>| {
        edits
            .iter()
            .any(|e| e.offset < range.end && range.start < e.offset + e.len.max(1))
    };
    // Where a byte of the original message is in the edited one.
    let moved = |pos: usize| {
        let mut p = pos as i64;
        for e in &sorted {
            if e.offset + e.len <= pos {
                p += e.with.len() as i64 - e.len as i64;
            }
        }
        p as usize
    };
    for spec in &schema.specs {
        let Kind::Length { minus } = spec.kind else {
            continue;
        };
        let Some(old) = spec.range(msg.len()) else {
            continue;
        };
        if touched(&old) {
            continue;
        }
        let new_start = moved(old.start);
        let value = i64::try_from(out.len()).map_err(|e| e.to_string())? - minus;
        let bytes = u64::try_from(value)
            .ok()
            .and_then(|v| write_uint(v, spec.len as u8, spec.big))
            .ok_or_else(|| {
                format!(
                    "the new length {value} does not fit the {}-byte length field",
                    spec.len
                )
            })?;
        let Some(slot) = out.get_mut(new_start..new_start + spec.len) else {
            continue;
        };
        slot.copy_from_slice(&bytes);
    }
    for spec in &schema.specs {
        let Kind::Checksum(algo) = spec.kind else {
            continue;
        };
        let Some(old) = spec.range(msg.len()) else {
            continue;
        };
        if touched(&old) {
            continue;
        }
        let start = moved(old.start);
        let Some(body) = out.get(..start) else {
            continue;
        };
        let Some(bytes) = write_uint(algo.compute(body), spec.len as u8, spec.big) else {
            continue;
        };
        if let Some(slot) = out.get_mut(start..start + spec.len) {
            slot.copy_from_slice(&bytes);
        }
    }
    Ok(out)
}

/// The length prefix of `framing` as a schema spec, for messages whose schema is unknown.
#[must_use]
pub fn length_prefix_spec(l: &LengthPrefix) -> Spec {
    length_spec(
        l.offset,
        l.width,
        l.big,
        l.adjust,
        "The capture is cut by this field.".into(),
    )
}

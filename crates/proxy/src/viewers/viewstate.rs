//! ASP.NET ViewState: the `__VIEWSTATE` of a form request or of a page, read as the object tree
//! `ObjectStateFormatter` wrote (its value markers are public in Microsoft's reference source).
//! Nothing is deserialised into a type, and embedded `BinaryFormatter` data is only measured.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;

use super::{Head, Kind, MAX_LINE_CHARS, Note, Out, Stop, hex_preview, printable};

/// Values nested at most.
const MAX_DEPTH: usize = 64;
/// Fields a split value is joined from at most.
const MAX_PARTS: usize = 64;
/// Values of a repeated `__VIEWSTATE` shown at most.
const MAX_REPEATS: usize = 4;

pub(super) fn view(head: &Head, body: &[u8]) -> Option<(Kind, Out)> {
    let media = head.media_type();
    let found = if head.response {
        if !(media.is_empty() || media.contains("html")) {
            return None;
        }
        in_page(body)
    } else {
        if media != "application/x-www-form-urlencoded" {
            return None;
        }
        in_form(body)
    }?;
    let mut out = Out::default();
    if found.parts > 1 {
        out.note(Note::Split {
            fields: found.parts,
        });
    }
    let total = found.values.len();
    if total > 1 {
        out.note(Note::Repeated {
            name: "__VIEWSTATE",
        });
    }
    for (i, value) in found.values.iter().enumerate() {
        if total > 1 {
            out.line(0, &format!("--- {} of {total}", i + 1));
        }
        read(value, found.encrypted, &mut out);
    }
    Some((Kind::ViewState, out))
}

/// The base64 of a message's ViewState.
struct Found {
    /// One, or each of those a message that repeats the field has.
    values: Vec<Vec<u8>>,
    parts: usize,
    /// The message carries `__VIEWSTATEENCRYPTED`.
    encrypted: bool,
}

/// `__VIEWSTATE`, then `__VIEWSTATE1`, `__VIEWSTATE2`… as ASP.NET splits a long value.
fn join(fields: &[(&str, &str)], encrypted: bool) -> Option<Found> {
    let named = |name: &str| fields.iter().find(|(n, _)| *n == name).map(|(_, v)| *v);
    let mut rest = String::new();
    let mut parts = 1;
    while parts < MAX_PARTS
        && let Some(next) = named(&format!("__VIEWSTATE{parts}"))
    {
        rest.push_str(next);
        parts += 1;
    }
    let values: Vec<Vec<u8>> = fields
        .iter()
        .filter(|(n, _)| *n == "__VIEWSTATE")
        .take(MAX_REPEATS)
        .map(|(_, v)| format!("{v}{rest}").into_bytes())
        .filter(|v| !v.is_empty())
        .collect();
    (!values.is_empty()).then_some(Found {
        values,
        parts,
        encrypted,
    })
}

fn in_form(body: &[u8]) -> Option<Found> {
    let fields: Vec<(_, _)> = url::form_urlencoded::parse(body)
        .filter(|(name, _)| name.starts_with("__VIEWSTATE"))
        .take(MAX_PARTS + MAX_REPEATS)
        .collect();
    let encrypted = fields.iter().any(|(n, _)| n == "__VIEWSTATEENCRYPTED");
    let fields: Vec<(&str, &str)> = fields.iter().map(|(n, v)| (&**n, &**v)).collect();
    join(&fields, encrypted)
}

/// The `value` of the `<input>` elements whose name starts `__VIEWSTATE`.
fn in_page(body: &[u8]) -> Option<Found> {
    let text = String::from_utf8_lossy(body);
    let mut fields: Vec<(&str, &str)> = Vec::new();
    let mut at = 0;
    while fields.len() < MAX_PARTS + MAX_REPEATS
        && let Some(found) = text[at..].find("<input")
    {
        let start = at + found;
        // A value is base64, so the first `>` closes the tag.
        let end = text[start..].find('>').map_or(text.len(), |e| start + e);
        let tag = &text[start..end];
        at = end;
        if !tag.contains("__VIEWSTATE") {
            continue;
        }
        if let Some(name) = attribute(tag, "name").filter(|n| n.starts_with("__VIEWSTATE")) {
            let value = attribute(tag, "value").unwrap_or_default();
            fields.push((name, value));
        }
    }
    let encrypted = fields.iter().any(|(n, _)| *n == "__VIEWSTATEENCRYPTED");
    join(&fields, encrypted)
}

/// The quoted value of attribute `name` of a tag.
fn attribute<'a>(tag: &'a str, name: &str) -> Option<&'a str> {
    let mut at = 0;
    while let Some(found) = tag[at..].find(name) {
        let start = at + found;
        at = start + name.len();
        if !tag[..start].ends_with(|c: char| c.is_ascii_whitespace()) {
            continue;
        }
        let Some(rest) = tag[at..].trim_start().strip_prefix('=') else {
            continue;
        };
        let rest = rest.trim_start();
        let quote = rest.chars().next().filter(|c| matches!(c, '"' | '\''))?;
        return rest[1..].split(quote).next();
    }
    None
}

fn read(value: &[u8], encrypted: bool, out: &mut Out) {
    let text: Vec<u8> = value
        .iter()
        .copied()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    let whole = text.len() - text.len() % 4;
    let Ok(bytes) = STANDARD.decode(&text[..whole]) else {
        out.note(Note::Stopped {
            at: 0,
            why: Stop::BadBase64,
        });
        return;
    };
    if whole != text.len() {
        out.note(Note::Stopped {
            at: whole,
            why: Stop::BadBase64,
        });
    }
    if encrypted {
        out.note(Note::DeclaredEncrypted);
    }
    if bytes.starts_with(b"t<") || bytes.starts_with(b"b<") {
        out.note(Note::OldViewState);
        if let Some(text) = printable(&bytes) {
            out.line(0, text);
        }
        return;
    }
    if !bytes.starts_with(&[0xff, 0x01]) {
        out.note(Note::Encrypted);
        out.line(
            0,
            &format!("{} bytes: {}", bytes.len(), hex_preview(&bytes)),
        );
        return;
    }
    let mut reader = Reader {
        bytes: &bytes,
        at: 2,
        types: [
            "System.Object",
            "System.Int32",
            "System.String",
            "System.Boolean",
        ]
        .map(str::to_string)
        .to_vec(),
        strings: vec![String::new(); 255],
        next_string: 0,
    };
    if let Err((at, why)) = reader.value(0, "", out) {
        out.note(Note::Stopped { at, why });
        return;
    }
    let after = bytes.len() - reader.at;
    let digest = match after {
        0 => {
            out.note(Note::NoMac);
            return;
        }
        16 => "MD5",
        20 => "SHA-1",
        32 => "SHA-256",
        48 => "SHA-384",
        64 => "SHA-512",
        _ => {
            out.note(Note::Trailing { bytes: after });
            return;
        }
    };
    out.note(Note::Mac {
        bytes: after,
        digest,
    });
}

struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
    types: Vec<String>,
    /// The 255 strings a value may refer back to, written round.
    strings: Vec<String>,
    next_string: usize,
}

type Read<T> = Result<T, (usize, Stop)>;

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Read<&'a [u8]> {
        let end = self.at.saturating_add(n);
        let taken = self
            .bytes
            .get(self.at..end)
            .ok_or((self.at, Stop::Truncated))?;
        self.at = end;
        Ok(taken)
    }

    fn byte(&mut self) -> Read<u8> {
        Ok(self.take(1)?[0])
    }

    fn array<const N: usize>(&mut self) -> Read<[u8; N]> {
        let mut out = [0; N];
        out.copy_from_slice(self.take(N)?);
        Ok(out)
    }

    /// .NET's seven-bits-a-byte `Int32`.
    fn int(&mut self) -> Read<i32> {
        let start = self.at;
        let mut value = 0u32;
        for shift in (0..35).step_by(7) {
            let byte = self.byte()?;
            value |= u32::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                return Ok(value as i32);
            }
        }
        Err((start, Stop::BadNumber))
    }

    /// A count of things that each take at least a byte.
    fn count(&mut self) -> Read<usize> {
        let start = self.at;
        usize::try_from(self.int()?)
            .ok()
            .filter(|&n| n <= self.bytes.len() - self.at)
            .ok_or((start, Stop::Truncated))
    }

    fn string(&mut self) -> Read<String> {
        let length = self.count()?;
        Ok(String::from_utf8_lossy(self.take(length)?).into_owned())
    }

    fn type_name(&mut self) -> Read<String> {
        let start = self.at;
        match self.byte()? {
            43 => {
                let index = self.int()?;
                usize::try_from(index)
                    .ok()
                    .and_then(|i| self.types.get(i).cloned())
                    .ok_or((start, Stop::BadTag))
            }
            41 | 42 => {
                let name = remembered(self.string()?);
                self.types.push(name.clone());
                Ok(name)
            }
            _ => Err((start, Stop::BadTag)),
        }
    }

    /// Read one value and write it, `label` before it.
    fn value(&mut self, depth: usize, label: &str, out: &mut Out) -> Read<()> {
        let start = self.at;
        if depth > MAX_DEPTH {
            return Err((start, Stop::TooDeep));
        }
        let token = self.byte()?;
        let say = |out: &mut Out, what: &str| out.line(depth, &format!("{label}{what}"));
        match token {
            1 => say(out, &format!("{}", i16::from_le_bytes(self.array()?))),
            2 => say(out, &format!("{}", self.int()?)),
            3 => say(out, &format!("byte {}", self.byte()?)),
            4 => {
                // `BinaryWriter` writes a char as its UTF-8 bytes.
                let first = self.byte()?;
                let width = match first {
                    0xc0..=0xdf => 2,
                    0xe0..=0xef => 3,
                    0xf0..=0xf7 => 4,
                    _ => 1,
                };
                let mut utf8 = vec![first];
                utf8.extend_from_slice(self.take(width - 1)?);
                say(out, &format!("char '{}'", String::from_utf8_lossy(&utf8)));
            }
            5 => {
                let text = self.string()?;
                say(out, &format!("\"{text}\""));
            }
            6 => {
                let raw = i64::from_le_bytes(self.array()?);
                say(out, &date_time(raw));
            }
            7 => say(
                out,
                &format!("double {}", f64::from_le_bytes(self.array()?)),
            ),
            8 => say(out, &format!("float {}", f32::from_le_bytes(self.array()?))),
            9 => say(
                out,
                &format!("color #{:08X}", u32::from_le_bytes(self.array()?)),
            ),
            10 => say(out, &format!("known color {}", self.int()?)),
            11 => {
                let kind = self.type_name()?;
                say(out, &format!("enum {kind} = {}", self.int()?));
            }
            12 => say(out, "color (empty)"),
            15 | 16 => {
                let (name, n) = if token == 15 {
                    ("Pair", 2)
                } else {
                    ("Triplet", 3)
                };
                say(out, name);
                for _ in 0..n {
                    self.value(depth + 1, "", out)?;
                }
            }
            20 => {
                let kind = self.type_name()?;
                let n = self.count()?;
                say(out, &format!("{kind}[{n}]"));
                for _ in 0..n {
                    self.value(depth + 1, "", out)?;
                }
            }
            21 => {
                let n = self.count()?;
                say(out, &format!("string[{n}]"));
                for _ in 0..n {
                    let text = self.string()?;
                    out.line(depth + 1, &format!("\"{text}\""));
                }
            }
            22 => {
                let n = self.count()?;
                say(out, &format!("ArrayList[{n}]"));
                for _ in 0..n {
                    self.value(depth + 1, "", out)?;
                }
            }
            23 | 24 => {
                let n = self.count()?;
                let name = if token == 23 {
                    "Hashtable"
                } else {
                    "HybridDictionary"
                };
                say(out, &format!("{name}[{n}]"));
                for _ in 0..n {
                    self.value(depth + 1, "key: ", out)?;
                    self.value(depth + 1, "value: ", out)?;
                }
            }
            25 => {
                let kind = self.type_name()?;
                say(out, &format!("type {kind}"));
            }
            27 => {
                let size = f64::from_le_bytes(self.array()?);
                let unit = i32::from_le_bytes(self.array()?);
                let unit = match unit {
                    1 => "px",
                    2 => "pt",
                    3 => "pc",
                    4 => "in",
                    5 => "mm",
                    6 => "cm",
                    7 => "%",
                    8 => "em",
                    9 => "ex",
                    _ => "?",
                };
                say(out, &format!("unit {size}{unit}"));
            }
            28 => say(out, "unit (empty)"),
            30 => {
                let text = self.string()?;
                say(out, &format!("\"{text}\""));
                let index = self.next_string;
                self.strings[index] = remembered(text);
                self.next_string = (index + 1) % self.strings.len();
            }
            31 => {
                let index = usize::from(self.byte()?);
                let text = self.strings.get(index).ok_or((start, Stop::BadTag))?;
                say(out, &format!("\"{text}\" (string #{index})"));
            }
            40 => {
                let kind = self.type_name()?;
                let text = self.string()?;
                say(out, &format!("{kind} \"{text}\""));
            }
            50 => {
                let n = self.count()?;
                let data = self.take(n)?;
                say(
                    out,
                    &format!("BinaryFormatter data, {n} bytes: {}", hex_preview(data)),
                );
            }
            60 => {
                let kind = self.type_name()?;
                let length = self.int()?;
                let n = self.count()?;
                say(out, &format!("sparse {kind}[{length}], {n} set"));
                for _ in 0..n {
                    let index = self.int()?;
                    self.value(depth + 1, &format!("[{index}] "), out)?;
                }
            }
            100 => say(out, "null"),
            101 => say(out, "\"\""),
            102 => say(out, "0"),
            103 => say(out, "true"),
            104 => say(out, "false"),
            _ => return Err((start, Stop::BadTag)),
        }
        Ok(())
    }
}

/// A name a later value may repeat any number of times, so kept no longer than a line shows:
/// what each repeat costs stays small.
fn remembered(mut text: String) -> String {
    if let Some((end, _)) = text.char_indices().nth(MAX_LINE_CHARS) {
        text.truncate(end);
        text.push('…');
    }
    text
}

/// `DateTime.ToBinary`: 100 ns ticks since year 1 under two bits that name the time zone kind.
fn date_time(raw: i64) -> String {
    const UNIX_EPOCH_TICKS: i64 = 621_355_968_000_000_000;
    let ticks = raw & 0x3fff_ffff_ffff_ffff;
    let seconds = (ticks - UNIX_EPOCH_TICKS).div_euclid(10_000_000);
    match time::OffsetDateTime::from_unix_timestamp(seconds) {
        Ok(at) => format!("DateTime {} {}", at.date(), at.time()),
        Err(_) => format!("DateTime, {ticks} ticks"),
    }
}

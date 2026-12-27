//! Text the attack itself sent is not proof: a page that only repeats its input would hold it
//! too. What repeats it is left out of an answer before the oracle is asked again.

use std::collections::{HashMap, HashSet};
use std::ops::Range;

use aho_corasick::AhoCorasick;
use regex::Regex;
use regex_automata::{Input, meta};
use url::{Position, Url};

use super::{CompiledOracle, Observation, PocRequest, is_success};
use crate::proof_gate::ACCESS_CONTROL;

/// A stretch this long of what the attack sent is left out even when only part of a value came
/// back.
const PART: usize = 8;
/// A value shorter than this is left out only where it stands as a word of its own, so that
/// `id=2` does not blank half a page.
const WORD: usize = 4;
/// Encodings undone one inside the other.
const DECODE_PASSES: usize = 3;

/// Whether `oracle` still holds on `obs`, the answer to `attack`, once every place that repeats
/// what `attack` sent is left out of it. A text is excused only when `control` sent it in the same
/// field and the control's answer holds it too: then the page shows it whatever is attacked. For
/// access control the answer of a refused control is not asked: a refusal shows nothing, and such
/// a finding is verified by the two statuses alone until it has a proof of its own.
///
/// A pattern has to match between two places left out. `control_obs` is the control's answer. For
/// an open redirect and a header injection, where the flaw is that sent text arrives in one
/// special place, that header is judged as it came. A `Location` of an open redirect that did not
/// arrive there does not count at all.
pub(super) fn holds_beyond_echo(
    cwe: &str,
    oracle: &CompiledOracle,
    attack: &PocRequest,
    control: &PocRequest,
    obs: &Observation,
    control_obs: &Observation,
) -> bool {
    let shown_by =
        (!ACCESS_CONTROL.contains(&cwe) || is_success(control_obs.status)).then_some(control_obs);
    let sent = Sent::new(attack, control, shown_by);
    let headers: Vec<(&str, Kept)> = obs
        .headers
        .iter()
        .filter_map(|(name, value)| {
            let arrived = match cwe {
                "CWE-601" if name.eq_ignore_ascii_case("location") => {
                    if !sent.redirects_away(attack, obs.status, value) {
                        return None;
                    }
                    true
                }
                "CWE-93" | "CWE-113" => {
                    sent.injected(name, value)
                        && !control_obs.headers.iter().any(|(of_control, its)| {
                            of_control.eq_ignore_ascii_case(name) && its == value
                        })
                }
                _ => false,
            };
            let kept = if arrived {
                Kept::whole(value.clone())
            } else {
                sent.leave_out(value.clone())
            };
            Some((name.as_str(), kept))
        })
        .collect();
    let body = sent.leave_out(String::from_utf8_lossy(&obs.body).into_owned());
    holds_between(oracle, obs, &headers, &body)
}

/// A text of an answer and the stretches of it that repeat nothing that was sent.
struct Kept {
    text: String,
    pieces: Vec<Range<usize>>,
}

impl Kept {
    fn whole(text: String) -> Self {
        let pieces = std::iter::once(0..text.len()).collect();
        Self { text, pieces }
    }

    /// Whether `pattern` matches inside one of the pieces. The search is bounded by the piece
    /// and still sees the whole text around it, so `^`, `$` and `\b` hold only where they held
    /// before anything was left out, and no match, greedy or not, reaches into repeated text.
    fn matches(&self, pattern: &Regex) -> bool {
        // The same syntax the oracle was compiled with, so this builds whenever that did.
        meta::Regex::new(pattern.as_str()).is_ok_and(|bounded| {
            self.pieces
                .iter()
                .any(|piece| bounded.is_match(Input::new(&self.text).span(piece.clone())))
        })
    }
}

fn holds_between(
    oracle: &CompiledOracle,
    obs: &Observation,
    headers: &[(&str, Kept)],
    body: &Kept,
) -> bool {
    match oracle {
        CompiledOracle::Body(pattern) => body.matches(pattern),
        CompiledOracle::Header(name, pattern) => headers
            .iter()
            .any(|(of, value)| of.eq_ignore_ascii_case(name) && value.matches(pattern)),
        CompiledOracle::All(all) => all.iter().all(|o| holds_between(o, obs, headers, body)),
        other => other.holds(obs),
    }
}

/// What one attack sent that its control did not, decoded.
struct Sent {
    /// Whole values.
    values: Option<AhoCorasick>,
    /// Every stretch of [`PART`] bytes.
    parts: HashSet<[u8; PART]>,
    attack: Vec<Vec<u8>>,
    control: Vec<Vec<u8>>,
    /// The attack's values, those the control sent too included.
    attack_values: Vec<Vec<u8>>,
    /// The bodies as sent, their lines whole.
    body: Vec<u8>,
    control_body: Vec<u8>,
}

/// Decoded texts of a request, by the field each was sent in.
type Places = HashMap<String, Vec<Vec<u8>>>;

fn places(texts: Vec<(String, String)>) -> Places {
    let mut all = Places::new();
    for (place, text) in texts {
        let text = decoded(&text);
        if !text.is_empty() {
            all.entry(place).or_default().push(text);
        }
    }
    all
}

/// The values of `req` by field. A value with line ends is there line by line as well, since it
/// can come back that way, as a header injection does.
fn folded_fields(req: &PocRequest) -> Places {
    let mut all = places(fields(req));
    for values in all.values_mut() {
        let lines: Vec<Vec<u8>> = values
            .iter()
            .filter(|value| value.iter().any(|b| matches!(b, b'\r' | b'\n')))
            .flat_map(|value| value.split(|b| matches!(b, b'\r' | b'\n' | b':')))
            .map(|piece| piece.trim_ascii().to_vec())
            .filter(|piece| !piece.is_empty())
            .collect();
        values.extend(lines);
    }
    all
}

fn grams<'a>(texts: impl IntoIterator<Item = &'a Vec<u8>>) -> HashSet<[u8; PART]> {
    texts
        .into_iter()
        .flat_map(|text| text.windows(PART))
        .filter_map(|window| window.try_into().ok())
        .collect()
}

impl Sent {
    /// `shown_by` is the control's answer, when what the control sent is excused only if it is
    /// there too.
    fn new(attack: &PocRequest, control: &PocRequest, shown_by: Option<&Observation>) -> Self {
        let (attack_fields, control_fields) = (folded_fields(attack), folded_fields(control));
        let (attack_whole, control_whole) =
            (places(whole_texts(attack)), places(whole_texts(control)));
        let answer: Vec<Vec<u8>> = shown_by
            .iter()
            .flat_map(|seen| {
                std::iter::once(seen.body.as_slice())
                    .chain(seen.headers.iter().map(|(_, v)| v.as_bytes()))
            })
            .map(|text| Decoded::new(text).bytes)
            .collect();
        let any_answer = shown_by.is_none();
        let groups = [
            (&attack_fields, &control_fields),
            (&attack_whole, &control_whole),
        ];
        // The stretches the control sent that its answer holds too.
        let sent_by_control = grams(
            control_whole
                .values()
                .chain(control_fields.values())
                .flatten(),
        );
        let shown: HashSet<[u8; PART]> = answer
            .iter()
            .flat_map(|text| text.windows(PART))
            .filter_map(|window| <[u8; PART]>::try_from(window).ok())
            .filter(|gram| sent_by_control.contains(gram))
            .collect();
        let mut parts = HashSet::new();
        for (ours, theirs) in groups {
            for (place, texts) in ours {
                let mut new = grams(texts);
                let same_field = grams(theirs.get(place).map_or(&[][..], Vec::as_slice));
                new.retain(|gram| {
                    !(same_field.contains(gram) && (any_answer || shown.contains(gram)))
                });
                parts.extend(new);
            }
        }
        let mut values: Vec<Vec<u8>> = Vec::new();
        // Those the control sent in the same field, to be looked for in its answer.
        let mut also_sent: Vec<&Vec<u8>> = Vec::new();
        for (place, texts) in &attack_fields {
            let same_field = control_fields.get(place).map_or(&[][..], Vec::as_slice);
            for value in texts {
                let by_control = if value.len() < WORD {
                    if !value.iter().any(u8::is_ascii_alphanumeric) {
                        continue;
                    }
                    same_field.contains(value)
                } else {
                    same_field.iter().any(|theirs| contains(theirs, value))
                };
                if by_control {
                    also_sent.push(value);
                } else {
                    values.push(value.clone());
                }
            }
        }
        // Only what the control did not send is joined below.
        let differing: HashSet<Vec<u8>> = values.iter().cloned().collect();
        if let Some(finder) = shown_by.and_then(|_| AhoCorasick::new(&also_sent).ok()) {
            let mut held = vec![false; also_sent.len()];
            for text in &answer {
                for found in finder.find_overlapping_iter(text) {
                    held[found.pattern().as_usize()] = true;
                }
            }
            values.extend(
                also_sent
                    .into_iter()
                    .zip(held)
                    .filter(|(_, held)| !held)
                    .map(|(value, _)| value.clone()),
            );
        } else if !any_answer {
            values.extend(also_sent.into_iter().cloned());
        }
        // Sorted, so that what is sent a thousand times is looked for once.
        values.sort_unstable();
        values.dedup();
        // A server may join what was split over several fields, in the order sent.
        let split: Vec<Vec<u8>> = fields(attack)
            .iter()
            .map(|(_, value)| decoded(value))
            .filter(|value| differing.contains(value))
            .collect();
        if split.len() > 1 {
            let joined = split.concat();
            // Only the stretches that span two values: those inside one are settled above.
            let mut end = 0;
            for value in &split[..split.len() - 1] {
                end += value.len();
                let from = end.saturating_sub(PART - 1);
                let to = (end + PART - 1).min(joined.len());
                parts.extend(grams([&joined[from..to].to_vec()]));
            }
            values.push(joined);
        }
        // Building fails only past billions of bytes of patterns; then no answer is trusted.
        let values = (!values.is_empty())
            .then(|| AhoCorasick::new(&values).ok())
            .flatten();
        let all = |places: Places| places.into_values().flatten().collect();
        let body = |req: &PocRequest| req.body.as_deref().map(decoded).unwrap_or_default();
        Self {
            values,
            parts,
            attack: all(attack_whole),
            control: all(control_whole),
            attack_values: all(attack_fields),
            body: body(attack),
            control_body: body(control),
        }
    }

    /// `text` with what repeats the sent text marked off. Its cost grows with the length of
    /// `text`, not with the number of values.
    fn leave_out(&self, text: String) -> Kept {
        let decoded = Decoded::new(text.as_bytes());
        let hay = &decoded.bytes;
        // The longest repeat that ends at each byte: one pass then marks them all, however
        // much they overlap.
        let mut ending = vec![0_u32; hay.len()];
        let mut mark = |from: usize, to: usize| {
            let length = u32::try_from(to - from).unwrap_or(u32::MAX);
            ending[to - 1] = ending[to - 1].max(length);
        };
        if let Some(values) = &self.values {
            for found in values.find_overlapping_iter(hay) {
                let (from, to) = (found.start(), found.end());
                let inside_word = found.len() < WORD
                    && (from.checked_sub(1).is_some_and(|i| is_word(hay[i]))
                        || hay.get(to).copied().is_some_and(is_word));
                if !inside_word {
                    mark(from, to);
                }
            }
        }
        for (at, window) in hay.windows(PART).enumerate() {
            if <[u8; PART]>::try_from(window).is_ok_and(|part| self.parts.contains(&part)) {
                mark(at, at + PART);
            }
        }
        let mut out = vec![false; text.len()];
        let mut left = 0;
        for (&length, &(start, end)) in ending.iter().zip(&decoded.spans).rev() {
            left = left.max(length);
            if left > 0 {
                out[start as usize..end as usize].fill(true);
                left -= 1;
            }
        }
        if !out.contains(&true) {
            return Kept::whole(text);
        }
        let mut pieces = Vec::new();
        let mut from = 0;
        for (at, &gone) in out.iter().enumerate() {
            if gone {
                if from < at {
                    pieces.push(from..at);
                }
                from = at + 1;
            }
        }
        if from < text.len() {
            pieces.push(from..text.len());
        }
        Kept { text, pieces }
    }

    /// Whether the attack sent `name: …` as a header line of its own, right after a CR or LF,
    /// and `value` begins with what it wrote there.
    fn injected(&self, name: &str, value: &str) -> bool {
        let line = [name.to_ascii_lowercase().as_bytes(), b":"].concat();
        let value = decoded(value);
        // What each line of `text` that starts with `name:` goes on with.
        let written = |text: &[u8], wrote: &dyn Fn(&[u8]) -> bool| {
            text.split(|b| matches!(b, b'\r' | b'\n'))
                .skip(1)
                .filter_map(|after| after.strip_prefix(line.as_slice()))
                .map(<[u8]>::trim_ascii)
                .any(|rest| !rest.is_empty() && value.trim_ascii().starts_with(rest) && wrote(rest))
        };
        // A body that is not taken apart into fields is read whole; the lines the control's
        // has too, such as those of a multipart form, are its own.
        self.attack_values
            .iter()
            .any(|sent| written(sent, &|_| true))
            || written(&self.body, &|rest| !contains(&self.control_body, rest))
    }

    /// Whether this is a redirect to another host, one the attack named and the control did not.
    fn redirects_away(&self, attack: &PocRequest, status: u16, location: &str) -> bool {
        if !(300..400).contains(&status) {
            return false;
        }
        let Ok(from) = Url::parse(&attack.url) else {
            return false;
        };
        let Ok(to) = from.join(location) else {
            return false;
        };
        let Some(host) = to.host_str().filter(|host| Some(*host) != from.host_str()) else {
            return false;
        };
        let host = host.to_ascii_lowercase();
        let named = |texts: &[Vec<u8>]| texts.iter().any(|t| names_host(t, host.as_bytes()));
        named(&self.attack) && !named(&self.control)
    }
}

/// Whether `text` holds `host` as a whole host name, not as part of a longer one.
fn names_host(text: &[u8], host: &[u8]) -> bool {
    let part_of_host =
        |byte: u8| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_');
    text.windows(host.len()).enumerate().any(|(at, window)| {
        window == host
            && !at.checked_sub(1).is_some_and(|i| part_of_host(text[i]))
            && !text.get(at + host.len()).copied().is_some_and(part_of_host)
    })
}

fn contains(text: &[u8], part: &[u8]) -> bool {
    !part.is_empty() && text.windows(part.len()).any(|window| window == part)
}

fn is_word(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || !byte.is_ascii()
}

/// The texts of `req` as sent, by where: path and query, each header value and the body.
fn whole_texts(req: &PocRequest) -> Vec<(String, String)> {
    let target = Url::parse(&req.url).map_or_else(
        |_| req.url.clone(),
        |url| url[Position::BeforePath..Position::AfterQuery].to_string(),
    );
    let mut all = vec![("url".to_string(), target)];
    all.extend(
        req.headers
            .iter()
            .map(|(name, value)| (format!("h:{}", name.to_ascii_lowercase()), value.clone())),
    );
    all.extend(
        req.body
            .iter()
            .map(|body| ("body".to_string(), body.clone())),
    );
    all
}

/// The values `req` sends, each with the field it is in: path segments, names and values of the
/// query and of a form, names, strings and numbers of a JSON body, the pieces between the tags
/// and lines of another, header values and the pieces they are made of.
pub(super) fn fields(req: &PocRequest) -> Vec<(String, String)> {
    fn pairs(of: &str, text: &str, out: &mut Vec<(String, String)>) {
        for pair in text.split('&') {
            let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
            out.push((format!("{of}n"), name.to_string()));
            out.push((format!("{of}:{name}"), value.to_string()));
        }
    }
    fn leaves(path: &str, value: &serde_json::Value, out: &mut Vec<(String, String)>) {
        match value {
            serde_json::Value::String(text) => out.push((format!("b:{path}"), text.clone())),
            serde_json::Value::Number(number) => {
                out.push((format!("b:{path}"), number.to_string()));
            }
            serde_json::Value::Array(items) => {
                for (at, item) in items.iter().enumerate() {
                    leaves(&format!("{path}/{at}"), item, out);
                }
            }
            serde_json::Value::Object(map) => {
                for (key, value) in map {
                    out.push((format!("bn:{path}"), key.clone()));
                    leaves(&format!("{path}/{key}"), value, out);
                }
            }
            _ => {}
        }
    }
    let mut out = Vec::new();
    for (name, value) in &req.headers {
        let of = format!("h:{}", name.to_ascii_lowercase());
        // A cookie or an address is several values, and one of them alone can come back.
        if value.contains([';', '&', '?', '=']) {
            for piece in value.split([';', '&', '?']) {
                match piece.split_once('=') {
                    Some((key, value)) => {
                        out.push((format!("{of}n"), key.trim().to_string()));
                        out.push((format!("{of}:{}", key.trim()), value.trim().to_string()));
                    }
                    None => out.push((format!("{of}n"), piece.trim().to_string())),
                }
            }
        }
        out.push((of, value.clone()));
    }
    if let Ok(url) = Url::parse(&req.url) {
        out.extend(
            url.path()
                .split('/')
                .enumerate()
                .map(|(at, segment)| (format!("p{at}"), segment.to_string())),
        );
        if let Some(query) = url.query() {
            pairs("q", query, &mut out);
        }
    }
    if let Some(body) = &req.body {
        if let Ok(json) = serde_json::from_str::<serde_json::Value>(body) {
            leaves("", &json, &mut out);
        } else if body.starts_with('<') || body.contains('\n') {
            out.extend(
                body.split(['<', '>', '"', '\r', '\n'])
                    .enumerate()
                    .map(|(at, piece)| (format!("b#{at}"), piece.trim().to_string())),
            );
        } else {
            pairs("b", body, &mut out);
        }
    }
    out
}

/// `text` as [`Decoded`] reads it.
pub(super) fn decoded(text: &str) -> Vec<u8> {
    Decoded::new(text.as_bytes()).bytes
}

/// A text with percent-encoding, HTML entities and JSON escapes undone, `+` read as a space and
/// letters in lower case.
struct Decoded {
    bytes: Vec<u8>,
    /// For each byte, the bytes of the original it stands for.
    spans: Vec<(u32, u32)>,
}

impl Decoded {
    fn new(text: &[u8]) -> Self {
        // Both sides are capped far below 4 GiB.
        let mut bytes = text.to_vec();
        let mut spans: Vec<(u32, u32)> = (0..u32::try_from(text.len()).unwrap_or(u32::MAX))
            .map(|i| (i, i + 1))
            .collect();
        bytes.truncate(spans.len());
        for _ in 0..DECODE_PASSES {
            if !bytes.iter().any(|b| matches!(b, b'%' | b'&' | b'\\')) {
                break;
            }
            let mut next = Self {
                bytes: Vec::with_capacity(bytes.len()),
                spans: Vec::with_capacity(spans.len()),
            };
            let mut changed = false;
            let mut at = 0;
            while at < bytes.len() {
                let (took, decoded) = escape(&bytes[at..]).unwrap_or((1, None));
                let span = (spans[at].0, spans[at + took - 1].1);
                if let Some(decoded) = decoded {
                    changed = true;
                    let mut utf8 = [0; 4];
                    let written = match decoded {
                        Unit::Byte(byte) => {
                            utf8[0] = byte;
                            1
                        }
                        Unit::Char(c) => c.encode_utf8(&mut utf8).len(),
                    };
                    for &byte in &utf8[..written] {
                        next.bytes.push(byte);
                        next.spans.push(span);
                    }
                } else {
                    next.bytes.push(bytes[at]);
                    next.spans.push(span);
                }
                at += took;
            }
            bytes = next.bytes;
            spans = next.spans;
            if !changed {
                break;
            }
        }
        Self { bytes, spans }.lowercased()
    }

    fn lowercased(mut self) -> Self {
        if self.bytes.is_ascii() {
            self.bytes.make_ascii_lowercase();
            for byte in &mut self.bytes {
                if *byte == b'+' {
                    *byte = b' ';
                }
            }
            return self;
        }
        let mut out = Self {
            bytes: Vec::with_capacity(self.bytes.len()),
            spans: Vec::with_capacity(self.spans.len()),
        };
        let mut at = 0;
        for chunk in self.bytes.utf8_chunks() {
            for c in chunk.valid().chars() {
                let span = (self.spans[at].0, self.spans[at + c.len_utf8() - 1].1);
                for lower in c.to_lowercase() {
                    let lower = if lower == '+' { ' ' } else { lower };
                    let mut utf8 = [0; 4];
                    for &byte in lower.encode_utf8(&mut utf8).as_bytes() {
                        out.bytes.push(byte);
                        out.spans.push(span);
                    }
                }
                at += c.len_utf8();
            }
            for &byte in chunk.invalid() {
                out.bytes.push(byte);
                out.spans.push(self.spans[at]);
                at += 1;
            }
        }
        out
    }
}

enum Unit {
    Byte(u8),
    Char(char),
}

/// The escape `text` starts with: how many bytes it takes and what they stand for.
fn escape(text: &[u8]) -> Option<(usize, Option<Unit>)> {
    let number = |digits: &[u8], radix: u32| {
        std::str::from_utf8(digits)
            .ok()
            .and_then(|digits| u32::from_str_radix(digits, radix).ok())
    };
    let hex = |from: usize, count: usize| {
        text.get(from..from + count)
            .filter(|digits| digits.iter().all(u8::is_ascii_hexdigit))
            .and_then(|digits| number(digits, 16))
    };
    let (took, unit) = match (text.first()?, text.get(1)?) {
        (b'%', _) => (3, Unit::Byte(u8::try_from(hex(1, 2)?).ok()?)),
        (b'&', b'#') => {
            let (from, radix) = match text.get(2)? {
                b'x' | b'X' => (3, 16),
                _ => (2, 10),
            };
            let digits = text[from..]
                .iter()
                .take(8)
                .take_while(|b| char::from(**b).is_digit(radix))
                .count();
            let c = char::from_u32(number(&text[from..from + digits], radix)?)?;
            let end = from + digits;
            (
                end + usize::from(text.get(end) == Some(&b';')),
                Unit::Char(c),
            )
        }
        (b'&', _) => {
            let end = text.iter().take(10).position(|b| *b == b';')?;
            let c = match &text[1..end] {
                b"amp" => '&',
                b"lt" => '<',
                b"gt" => '>',
                b"quot" => '"',
                b"apos" => '\'',
                b"nbsp" => ' ',
                b"sol" => '/',
                b"bsol" => '\\',
                b"colon" => ':',
                b"semi" => ';',
                b"period" => '.',
                b"comma" => ',',
                b"equals" => '=',
                b"quest" => '?',
                b"excl" => '!',
                b"lpar" => '(',
                b"rpar" => ')',
                b"plus" => '+',
                b"num" => '#',
                b"percnt" => '%',
                b"lowbar" => '_',
                b"dollar" => '$',
                b"ast" => '*',
                b"lcub" | b"lbrace" => '{',
                b"rcub" | b"rbrace" => '}',
                _ => return None,
            };
            (end + 1, Unit::Char(c))
        }
        (b'\\', b'u') => {
            let first = hex(2, 4)?;
            let low = (0xD800..0xDC00)
                .contains(&first)
                .then(|| hex(8, 4).filter(|_| text.get(6..8) == Some(b"\\u")))
                .flatten()
                .filter(|low| (0xDC00..0xE000).contains(low));
            match low {
                Some(low) => (
                    12,
                    Unit::Char(char::from_u32(
                        0x10000 + ((first - 0xD800) << 10) + (low - 0xDC00),
                    )?),
                ),
                None => (6, Unit::Char(char::from_u32(first)?)),
            }
        }
        (b'\\', b'x') => (4, Unit::Byte(u8::try_from(hex(2, 2)?).ok()?)),
        (b'\\', &c) => {
            let byte = match c {
                b'n' => b'\n',
                b'r' => b'\r',
                b't' => b'\t',
                b'b' => 8,
                b'f' => 12,
                b'/' | b'\\' | b'"' | b'\'' => c,
                _ => return None,
            };
            (2, Unit::Byte(byte))
        }
        _ => return None,
    };
    Some((took, Some(unit)))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::time::Duration;

    use super::*;
    use crate::verifier::{Filled, Oracle, PageScripts};

    fn get(path: &str) -> PocRequest {
        PocRequest {
            method: "GET".to_string(),
            url: format!("http://127.0.0.1:3000{path}"),
            headers: BTreeMap::new(),
            body: None,
        }
    }

    fn answer(status: u16, headers: &[(&str, &str)], body: &[u8]) -> Observation {
        Observation {
            status,
            headers: headers
                .iter()
                .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
                .collect(),
            body: body.to_vec(),
            elapsed: Duration::ZERO,
            script_ran: None,
            scripts: PageScripts::default(),
            filled: Filled::default(),
        }
    }

    fn body_has(pattern: &str) -> Oracle {
        Oracle::BodyRegex {
            pattern: pattern.to_string(),
        }
    }

    fn header_has(name: &str, pattern: &str) -> Oracle {
        Oracle::HeaderRegex {
            name: name.to_string(),
            pattern: pattern.to_string(),
        }
    }

    fn shown(
        cwe: &str,
        (attack, control): (&str, &str),
        oracle: &Oracle,
        seen: &Observation,
        control_seen: &Observation,
    ) -> bool {
        let Ok(oracle) = oracle.compile(0) else {
            panic!("{oracle:?} does not compile");
        };
        holds_beyond_echo(
            cwe,
            &oracle,
            &get(attack),
            &get(control),
            seen,
            control_seen,
        )
    }

    #[test]
    fn repeated_input_is_not_proof_however_it_is_written_back() {
        let cases: [(&str, &str, &[u8], &str, bool); 13] = [
            // Split over two fields and joined by the server.
            (
                "/j?a=zqx&b=ran",
                "/j?a=x&b=y",
                b"joined: zqxran",
                "zqxran",
                false,
            ),
            (
                "/s?q=alpha+bravo",
                "/s?q=x",
                b"for alpha bravo",
                "alpha bravo",
                false,
            ),
            (
                "/s?q=%253Cmarker%253E",
                "/s?q=x",
                b"<marker>",
                "<marker>",
                false,
            ),
            (
                "/s?q=%3Cmarker%2F%3E",
                "/s?q=x",
                br#"{"q":"\u003cMARKER\/\u003e"}"#,
                "(?i)marker",
                false,
            ),
            // Only part of the value came back.
            (
                "/s?q=1'%20AND%20'zqzq'='zqzq",
                "/s?q=1",
                b"error near 'zqzq'='zqzq'",
                "near .*zqzq",
                false,
            ),
            // What is left does not join into a match.
            ("/s?q=-mid-", "/s?q=x", b"sec-mid-ret", "secret", false),
            // A short value goes only as a word of its own.
            (
                "/i?id=2",
                "/i?id=1",
                b"Item 2 of 20, owner: bob",
                "Item 2 ",
                false,
            ),
            (
                "/i?id=2",
                "/i?id=1",
                b"Item 2 of 20, owner: bob",
                "of 20, owner: bob",
                true,
            ),
            // Bytes that are no text.
            (
                "/s?q=zq_marker",
                "/s?q=x",
                b"\xff\xfe zq_marker \x00",
                "zq_marker",
                false,
            ),
            (
                "/s?q=zq_marker",
                "/s?q=x",
                b"\xff\xfe zq_marker\nroot:x:0",
                "(?m)^root:x:0",
                true,
            ),
            // What the control sent too is not the attack's.
            (
                "/f?url=http://evil.example/p",
                "/f?url=http://example.com/",
                b"see http://docs.test/ : admin panel",
                "http://docs",
                true,
            ),
            (
                "/s?q=%C3%89COLE",
                "/s?q=x",
                "vu : école".as_bytes(),
                "cole",
                false,
            ),
            ("/s?q=&zz=", "/s?q=x", b"plain answer", "plain answer", true),
        ];
        let control_seen = answer(200, &[], b"");
        for (attack, control, body, pattern, expected) in cases {
            let held = shown(
                "CWE-918",
                (attack, control),
                &body_has(pattern),
                &answer(200, &[], body),
                &control_seen,
            );
            assert_eq!(held, expected, "{attack} {pattern}");
        }
    }

    #[test]
    fn a_redirect_is_open_only_to_another_host_that_the_attack_named() {
        let sent = ("/go?next=https://evil.example/x", "/go?next=/home");
        let location = header_has("Location", "evil\\.example");
        let none = answer(200, &[], b"");
        for (status, to, expected) in [
            (302, "https://evil.example/x", true),
            (302, "//evil.example/x", true),
            (200, "https://evil.example/x", false),
            (302, "http://127.0.0.1:3000/evil.example", false),
            (302, "/login?next=https://evil.example/x", false),
            (
                302,
                "https://sso.other.test/?next=https://evil.example/x",
                false,
            ),
            (302, "https://evil.example.attacker.test/", false),
        ] {
            let seen = answer(status, &[("location", to)], b"");
            assert_eq!(
                shown("CWE-601", sent, &location, &seen, &none),
                expected,
                "{status} {to}"
            );
        }
        // The target naming itself is no other host.
        let own = ("/go?next=http://127.0.0.1:3000/x", "/go?next=/home");
        let back = answer(302, &[("location", "http://127.0.0.1:3000/x")], b"");
        let to_x = header_has("Location", "/x$");
        assert!(!shown("CWE-601", own, &to_x, &back, &none));
        // Only for an open redirect, and only for that header.
        let away = answer(
            302,
            &[("location", "https://evil.example/x")],
            b"to https://evil.example/x",
        );
        assert!(!shown("CWE-918", sent, &location, &away, &none));
        let both = Oracle::All {
            oracles: vec![location, body_has("evil\\.example")],
        };
        assert!(!shown("CWE-601", sent, &both, &away, &none));
    }

    #[test]
    fn an_injected_header_is_one_the_attack_named_after_a_line_end() {
        let sent = ("/l?lang=en%0d%0aX-Added:%20yes", "/l?lang=en");
        let added = header_has("X-Added", "yes");
        let seen = answer(200, &[("x-added", "yes")], b"yes");
        let none = answer(200, &[], b"");
        for cwe in ["CWE-93", "CWE-113"] {
            assert!(shown(cwe, sent, &added, &seen, &none), "{cwe}");
            // The control's answer has the header as well.
            assert!(!shown(cwe, sent, &added, &seen, &seen), "{cwe}");
            // A header the attack did not name that way only repeats it.
            let debug = answer(200, &[("x-debug", "en\r\nX-Added: yes")], b"");
            assert!(!shown(
                cwe,
                sent,
                &header_has("X-Debug", "yes"),
                &debug,
                &none
            ));
            assert!(!shown(cwe, sent, &body_has("yes"), &seen, &none), "{cwe}");
        }
        assert!(!shown("CWE-918", sent, &added, &seen, &none));
    }

    /// A request for `path` with these headers as well.
    fn with_headers(path: &str, headers: &[(&str, &str)]) -> PocRequest {
        let mut req = get(path);
        req.headers = headers
            .iter()
            .map(|(name, value)| (name.to_string(), value.to_string()))
            .collect();
        req
    }

    fn holds(attack: &PocRequest, control: &PocRequest, oracle: &Oracle, page: &str) -> bool {
        let none = answer(200, &[], b"");
        let page = answer(200, &[], page.as_bytes());
        let Ok(oracle) = oracle.compile(0) else {
            return false;
        };
        holds_beyond_echo("CWE-200", &oracle, attack, control, &page, &none)
    }

    #[test]
    fn a_value_is_the_controls_too_only_in_the_same_field() {
        // One too short to be found by its stretches, one that comes back cut.
        for (sent, shown) in [
            ("zqmark", "zqmark"),
            ("zq_root_marker_tail", "zq_root_marker"),
        ] {
            let attack = get(&format!("/s?q={sent}"));
            let elsewhere = with_headers("/s?q=x", &[("X-Unused", sent)]);
            let unused = get(&format!("/s?q=x&unused={sent}"));
            for control in [elsewhere, unused] {
                let page = format!("results for {shown}");
                assert!(
                    !holds(&attack, &control, &body_has(shown), &page),
                    "{control:?}"
                );
            }
        }
    }

    #[test]
    fn a_match_does_not_reach_into_what_was_left_out() {
        let attack = get("/s?q=zzzzmarker");
        let control = get("/s");
        let page = "<p>results for zzzzmarker</p>\nstored: 42";
        for (pattern, expected) in [
            ("results for .+", false),
            ("results for [^<]+<", false),
            ("results for .+?</p>", false),
            ("(?s)results.*stored", false),
            // The echo ends no line and starts none.
            ("results for $", false),
            ("(?m)^</p>", false),
            (r"\A</p>", false),
            // Beside it the page is as it was, greedy patterns included.
            (r"stored: \d+", true),
            ("(?s)</p>.*", true),
            ("(?m)^stored.+$", true),
        ] {
            assert_eq!(
                holds(&attack, &control, &body_has(pattern), page),
                expected,
                "{pattern}"
            );
        }
    }

    #[test]
    fn a_control_that_does_not_show_a_value_does_not_excuse_it() {
        let oracle = body_has("zq_root_marker");
        let page = "results for zq_root_marker";
        let part = |name: &str, value: &str| {
            format!(
                "--b\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n{value}\r\n--b--\r\n"
            )
        };
        let mut upload = get("/s");
        upload.body = Some(part("q", "zq_root_marker"));
        let mut ignored = get("/s");
        ignored.body = Some(part("other", "zq_root_marker"));
        for (attack, control) in [
            // The control goes to a page that ignores the query.
            (get("/s?q=zq_root_marker"), get("/?q=zq_root_marker")),
            // The server reads only the first `q`.
            (get("/s?q=zq_root_marker"), get("/s?q=x&q=zq_root_marker")),
            // The same piece of a multipart body, under a name the server ignores.
            (upload, ignored),
        ] {
            assert!(!holds(&attack, &control, &oracle, page), "{control:?}");
        }
        // For access control only a refused control excuses without showing the value.
        let elsewhere = ("/s?q=zq_root_marker", "/?q=zq_root_marker");
        let seen = answer(200, &[], page.as_bytes());
        for (status, excused) in [(200, false), (401, true)] {
            let control = answer(status, &[], b"home");
            let verified = shown("CWE-639", elsewhere, &oracle, &seen, &control);
            assert_eq!(verified, excused, "{status}");
        }
        // A value the control's page shows too is the page's to show.
        let both = answer(200, &[], b"zq_root_marker");
        let same = ("/s?q=zq_root_marker", "/s?q=zq_root_marker&n=1");
        assert!(shown("CWE-200", same, &oracle, &both, &both));
    }

    #[test]
    fn a_header_injected_through_a_raw_body_is_shown() {
        let form = |value: &str| {
            let mut req = get("/l");
            req.body = Some(format!("<a>\n<lang>{value}</lang>\n</a>"));
            req
        };
        let oracle = header_has("X-Added", "planted-value").compile(0);
        let Ok(oracle) = oracle else {
            panic!("the oracle compiles");
        };
        let added = answer(200, &[("x-added", "planted-value")], b"");
        let none = answer(200, &[], b"");
        let (attack, control) = (form("en\r\nX-Added: planted-value\r\n"), form("en"));
        assert!(holds_beyond_echo(
            "CWE-113", &oracle, &attack, &control, &added, &none
        ));
    }

    #[test]
    fn one_value_of_a_cookie_is_sent_text_too() {
        let attack = with_headers("/", &[("Cookie", "id=1; theme=zqzqz")]);
        let control = with_headers("/", &[("Cookie", "id=1; theme=light")]);
        let oracle = body_has("zqzqz");
        assert!(!holds(&attack, &control, &oracle, "theme zqzqz not found"));
    }

    #[test]
    fn an_injected_cookie_beside_the_sites_own_is_shown() {
        let sent = ("/l?lang=en%0d%0aSet-Cookie:%20evil=1", "/l?lang=en");
        let oracle = header_has("Set-Cookie", "evil=1");
        let control = answer(200, &[("set-cookie", "session=abc")], b"");
        let split = answer(
            200,
            &[("set-cookie", "session=def"), ("set-cookie", "evil=1")],
            b"",
        );
        assert!(shown("CWE-113", sent, &oracle, &split, &control));
        // The page's own cookie that repeats the input, line ends dropped.
        let echoed = answer(200, &[("set-cookie", "lang=enSet-Cookie: evil=1")], b"");
        assert!(!shown("CWE-113", sent, &oracle, &echoed, &control));
    }

    #[test]
    fn what_is_sent_over_and_over_is_looked_for_once() {
        let mut attack = get("/");
        attack.body = Some(format!("[{}]", vec!["\"a1\""; 1_000].join(",")));
        let sent = Sent::new(&attack, &get("/"), None);
        // The value, and all of them joined.
        assert_eq!(sent.values.map(|v| v.patterns_len()), Some(2));
    }
}

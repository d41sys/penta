//! Intruder payload sets: bounded generators plus an ordered processing chain.
//!
//! Every generator is lazy and capped at [`MAX_PAYLOADS_PER_SET`] so a brute-force or numeric
//! range cannot exhaust memory before the attack-level request cap applies.

use std::io::{BufRead, BufReader};
use std::path::PathBuf;

use md5::Md5;
use regex::Regex;
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha512};

use crate::decoder::{DecoderStep, run_decoder_pipeline};

/// Hard ceiling on payloads produced by one set, before processing.
pub const MAX_PAYLOADS_PER_SET: usize = 100_000;
const MAX_GENERATED_PAYLOAD_LEN: usize = 64;
const MAX_REGEX_BYTES: usize = 64 * 1024;

/// Characters a set percent-encodes in its final payloads unless the operator overrides them.
pub const DEFAULT_URL_ENCODE_CHARS: &str = "./\\=<>?+&*;:\"{}|^` ";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum PayloadSource {
    /// Literal values, one per entry.
    List { items: Vec<String> },
    /// One payload per line of a local file, read when the attack starts.
    File { path: PathBuf },
    /// Arithmetic sequence from `from` to `to` inclusive.
    Numbers {
        from: i64,
        to: i64,
        #[serde(default = "one")]
        step: i64,
        #[serde(default)]
        format: NumberFormat,
        /// Left-pad with zeros to at least this many digits.
        #[serde(default)]
        min_digits: usize,
    },
    /// Every string over `charset` with a length in `min_len..=max_len`.
    BruteForce {
        charset: String,
        min_len: usize,
        max_len: usize,
    },
    /// Calendar dates from `from` to `to` inclusive (`YYYY-MM-DD`), rendered with `format`
    /// (`yyyy`, `yy`, `MM`, `dd` tokens).
    Dates {
        from: String,
        to: String,
        #[serde(default = "one")]
        step_days: i64,
        format: String,
    },
    /// Each item followed by the selected case variants (duplicates removed).
    CaseVariants {
        items: Vec<String>,
        variants: Vec<CaseRule>,
    },
    /// Each item plus every combination of the substitutions applied at matching characters.
    Substitutions {
        items: Vec<String>,
        rules: Vec<CharSubstitution>,
    },
    /// `count` empty payloads: repeats the base request unchanged.
    Null { count: usize },
    /// `fill` repeated to each length from `min_len` to `max_len` by `step`.
    Blocks {
        fill: String,
        min_len: usize,
        max_len: usize,
        #[serde(default = "one_usize")]
        step: usize,
    },
    /// `base` with one character at a time replaced by its successor code point.
    Frobber { base: String },
    /// `base` with one bit at a time flipped in each ASCII character.
    BitFlip { base: String },
}

fn one() -> i64 {
    1
}

fn one_usize() -> usize {
    1
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NumberFormat {
    #[default]
    Decimal,
    Hex,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaseRule {
    Original,
    Lower,
    Upper,
    Capitalize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CharSubstitution {
    pub from: char,
    pub to: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PayloadCodec {
    Url,
    Html,
    Base64,
    Base64Url,
    Hex,
    Unicode,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PayloadHash {
    Md5,
    Sha1,
    Sha256,
    Sha512,
}

/// One step of a set's processing chain, applied in order to every generated payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "rule", rename_all = "snake_case")]
pub enum ProcessingRule {
    Prefix {
        value: String,
    },
    Suffix {
        value: String,
    },
    MatchReplace {
        pattern: String,
        replacement: String,
    },
    /// Characters `start..end` (end exclusive, open-ended when absent).
    Substring {
        start: usize,
        end: Option<usize>,
    },
    /// Same as `Substring` but counted from the end.
    ReverseSubstring {
        start: usize,
        end: Option<usize>,
    },
    Case {
        case: CaseRule,
    },
    Encode {
        codec: PayloadCodec,
    },
    Decode {
        codec: PayloadCodec,
    },
    Hash {
        algorithm: PayloadHash,
    },
    /// Drop the payload entirely when it matches.
    SkipIfMatches {
        pattern: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PayloadSet {
    pub source: PayloadSource,
    #[serde(default)]
    pub processing: Vec<ProcessingRule>,
    /// Characters percent-encoded after processing; `None` uses [`DEFAULT_URL_ENCODE_CHARS`].
    #[serde(default)]
    pub url_encode_chars: Option<String>,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum PayloadError {
    #[error("invalid payload set: {0}")]
    Invalid(String),
    #[error("could not read payload file {path}: {reason}")]
    File { path: String, reason: String },
}

/// Generate and process every payload of `set`, capped at `limit` (and [`MAX_PAYLOADS_PER_SET`]).
pub fn build_payloads(set: &PayloadSet, limit: usize) -> Result<Vec<String>, PayloadError> {
    let limit = limit.min(MAX_PAYLOADS_PER_SET);
    let chain = CompiledChain::compile(&set.processing)?;
    let encode_chars = set
        .url_encode_chars
        .as_deref()
        .unwrap_or(DEFAULT_URL_ENCODE_CHARS);
    let mut out = Vec::new();
    let mut push = |raw: String| -> bool {
        if let Some(processed) = chain.apply(raw) {
            out.push(percent_encode_chars(&processed, encode_chars));
        }
        out.len() < limit
    };
    generate(&set.source, &mut push)?;
    Ok(out)
}

/// Feed raw payloads to `emit` until the source is exhausted or `emit` returns `false`.
fn generate(
    source: &PayloadSource,
    emit: &mut dyn FnMut(String) -> bool,
) -> Result<(), PayloadError> {
    match source {
        PayloadSource::List { items } => {
            for item in items {
                if !emit(item.clone()) {
                    break;
                }
            }
        }
        PayloadSource::File { path } => {
            let file = std::fs::File::open(path).map_err(|e| PayloadError::File {
                path: path.display().to_string(),
                reason: e.to_string(),
            })?;
            for line in BufReader::new(file).lines() {
                let line = line.map_err(|e| PayloadError::File {
                    path: path.display().to_string(),
                    reason: e.to_string(),
                })?;
                if !emit(line.trim_end_matches('\r').to_string()) {
                    break;
                }
            }
        }
        PayloadSource::Numbers {
            from,
            to,
            step,
            format,
            min_digits,
        } => {
            if *step == 0 || (*step > 0) != (to >= from) && from != to {
                return Err(PayloadError::Invalid(
                    "number step must be non-zero and move from `from` towards `to`".into(),
                ));
            }
            let mut n = *from;
            loop {
                let digits = match format {
                    NumberFormat::Decimal => n.unsigned_abs().to_string(),
                    NumberFormat::Hex => format!("{:x}", n.unsigned_abs()),
                };
                let sign = if n < 0 { "-" } else { "" };
                if !emit(format!("{sign}{digits:0>min_digits$}")) {
                    break;
                }
                let Some(next) = n.checked_add(*step) else {
                    break;
                };
                if (*step > 0 && next > *to) || (*step < 0 && next < *to) {
                    break;
                }
                n = next;
            }
        }
        PayloadSource::BruteForce {
            charset,
            min_len,
            max_len,
        } => {
            let chars: Vec<char> = charset.chars().collect();
            if chars.is_empty() || min_len > max_len || *max_len > MAX_GENERATED_PAYLOAD_LEN {
                return Err(PayloadError::Invalid(format!(
                    "brute force needs a charset and 0 <= min_len <= max_len <= {MAX_GENERATED_PAYLOAD_LEN}"
                )));
            }
            'lengths: for len in *min_len..=*max_len {
                let mut odometer = vec![0usize; len];
                loop {
                    if !emit(odometer.iter().map(|&i| chars[i]).collect()) {
                        break 'lengths;
                    }
                    let mut pos = len;
                    loop {
                        if pos == 0 {
                            continue 'lengths;
                        }
                        pos -= 1;
                        odometer[pos] += 1;
                        if odometer[pos] < chars.len() {
                            break;
                        }
                        odometer[pos] = 0;
                    }
                }
            }
        }
        PayloadSource::Dates {
            from,
            to,
            step_days,
            format,
        } => {
            let start = parse_iso_date(from)?;
            let end = parse_iso_date(to)?;
            if *step_days == 0 || (*step_days > 0) != (end >= start) && start != end {
                return Err(PayloadError::Invalid(
                    "date step must be non-zero and move from `from` towards `to`".into(),
                ));
            }
            let mut day = start;
            loop {
                if !emit(format_date(day, format)) {
                    break;
                }
                let Some(next) = day.checked_add(time::Duration::days(*step_days)) else {
                    break;
                };
                if (*step_days > 0 && next > end) || (*step_days < 0 && next < end) {
                    break;
                }
                day = next;
            }
        }
        PayloadSource::CaseVariants { items, variants } => {
            for item in items {
                let mut seen: Vec<String> = Vec::with_capacity(variants.len());
                for rule in variants {
                    let variant = apply_case(item, *rule);
                    if !seen.contains(&variant) {
                        seen.push(variant.clone());
                        if !emit(variant) {
                            return Ok(());
                        }
                    }
                }
            }
        }
        PayloadSource::Substitutions { items, rules } => {
            for item in items {
                let chars: Vec<char> = item.chars().collect();
                let sites: Vec<(usize, &str)> = chars
                    .iter()
                    .enumerate()
                    .flat_map(|(i, c)| {
                        rules
                            .iter()
                            .filter(move |r| r.from == *c)
                            .map(move |r| (i, r.to.as_str()))
                    })
                    .collect();
                // Each subset of substitution sites, smallest index bit first; capped to 2^16 subsets.
                let combos = 1usize << sites.len().min(16);
                for mask in 0..combos {
                    let mut replaced: Vec<Option<&str>> = vec![None; chars.len()];
                    let mut clash = false;
                    for (bit, (pos, to)) in sites.iter().enumerate().take(16) {
                        if mask & (1 << bit) != 0 {
                            clash |= replaced[*pos].replace(to).is_some();
                        }
                    }
                    if clash {
                        continue;
                    }
                    let rendered: String = chars
                        .iter()
                        .zip(&replaced)
                        .map(|(c, r)| r.map_or_else(|| c.to_string(), ToString::to_string))
                        .collect();
                    if !emit(rendered) {
                        return Ok(());
                    }
                }
            }
        }
        PayloadSource::Null { count } => {
            for _ in 0..*count {
                if !emit(String::new()) {
                    break;
                }
            }
        }
        PayloadSource::Blocks {
            fill,
            min_len,
            max_len,
            step,
        } => {
            if fill.is_empty() || *step == 0 || min_len > max_len {
                return Err(PayloadError::Invalid(
                    "blocks need a fill string, a positive step and min_len <= max_len".into(),
                ));
            }
            let mut len = *min_len;
            while len <= *max_len {
                if !emit(fill.chars().cycle().take(len).collect()) {
                    break;
                }
                len += step;
            }
        }
        PayloadSource::Frobber { base } => {
            let chars: Vec<char> = base.chars().collect();
            for i in 0..chars.len() {
                let mut variant = chars.clone();
                variant[i] = char::from_u32(u32::from(chars[i]) + 1).unwrap_or(chars[i]);
                if !emit(variant.into_iter().collect()) {
                    break;
                }
            }
        }
        PayloadSource::BitFlip { base } => {
            let chars: Vec<char> = base.chars().collect();
            'outer: for i in 0..chars.len() {
                let Ok(byte) = u8::try_from(u32::from(chars[i])) else {
                    continue;
                };
                if !byte.is_ascii() {
                    continue;
                }
                for bit in 0..7 {
                    let mut variant = chars.clone();
                    variant[i] = char::from(byte ^ (1 << bit));
                    if !emit(variant.into_iter().collect()) {
                        break 'outer;
                    }
                }
            }
        }
    }
    Ok(())
}

fn parse_iso_date(text: &str) -> Result<time::Date, PayloadError> {
    let format = time::macros::format_description!("[year]-[month]-[day]");
    time::Date::parse(text.trim(), &format)
        .map_err(|e| PayloadError::Invalid(format!("date `{text}` is not YYYY-MM-DD: {e}")))
}

fn format_date(date: time::Date, pattern: &str) -> String {
    pattern
        .replace("yyyy", &format!("{:04}", date.year()))
        .replace("yy", &format!("{:02}", date.year().rem_euclid(100)))
        .replace("MM", &format!("{:02}", u8::from(date.month())))
        .replace("dd", &format!("{:02}", date.day()))
}

fn apply_case(text: &str, rule: CaseRule) -> String {
    match rule {
        CaseRule::Original => text.to_string(),
        CaseRule::Lower => text.to_lowercase(),
        CaseRule::Upper => text.to_uppercase(),
        CaseRule::Capitalize => {
            let mut chars = text.chars();
            chars.next().map_or_else(String::new, |first| {
                first
                    .to_uppercase()
                    .chain(chars.flat_map(char::to_lowercase))
                    .collect()
            })
        }
    }
}

fn percent_encode_chars(text: &str, chars: &str) -> String {
    if chars.is_empty() {
        return text.to_string();
    }
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if chars.contains(c) {
            let mut buf = [0u8; 4];
            for byte in c.encode_utf8(&mut buf).bytes() {
                out.push_str(&format!("%{byte:02X}"));
            }
        } else {
            out.push(c);
        }
    }
    out
}

enum CompiledRule {
    Prefix(String),
    Suffix(String),
    MatchReplace(Regex, String),
    Substring(usize, Option<usize>),
    ReverseSubstring(usize, Option<usize>),
    Case(CaseRule),
    Encode(DecoderStep),
    Decode(DecoderStep),
    Hash(PayloadHash),
    SkipIfMatches(Regex),
}

struct CompiledChain(Vec<CompiledRule>);

impl CompiledChain {
    fn compile(rules: &[ProcessingRule]) -> Result<Self, PayloadError> {
        let regex = |pattern: &str| {
            regex::RegexBuilder::new(pattern)
                .size_limit(MAX_REGEX_BYTES)
                .build()
                .map_err(|e| PayloadError::Invalid(format!("bad regex `{pattern}`: {e}")))
        };
        rules
            .iter()
            .map(|rule| {
                Ok(match rule {
                    ProcessingRule::Prefix { value } => CompiledRule::Prefix(value.clone()),
                    ProcessingRule::Suffix { value } => CompiledRule::Suffix(value.clone()),
                    ProcessingRule::MatchReplace {
                        pattern,
                        replacement,
                    } => CompiledRule::MatchReplace(regex(pattern)?, replacement.clone()),
                    ProcessingRule::Substring { start, end } => {
                        CompiledRule::Substring(*start, *end)
                    }
                    ProcessingRule::ReverseSubstring { start, end } => {
                        CompiledRule::ReverseSubstring(*start, *end)
                    }
                    ProcessingRule::Case { case } => CompiledRule::Case(*case),
                    ProcessingRule::Encode { codec } => {
                        CompiledRule::Encode(codec_step(*codec, true))
                    }
                    ProcessingRule::Decode { codec } => {
                        CompiledRule::Decode(codec_step(*codec, false))
                    }
                    ProcessingRule::Hash { algorithm } => CompiledRule::Hash(*algorithm),
                    ProcessingRule::SkipIfMatches { pattern } => {
                        CompiledRule::SkipIfMatches(regex(pattern)?)
                    }
                })
            })
            .collect::<Result<_, _>>()
            .map(Self)
    }

    /// Run the chain; `None` means a skip rule dropped the payload.
    fn apply(&self, mut value: String) -> Option<String> {
        for rule in &self.0 {
            value = match rule {
                CompiledRule::Prefix(p) => format!("{p}{value}"),
                CompiledRule::Suffix(s) => format!("{value}{s}"),
                CompiledRule::MatchReplace(re, to) => {
                    re.replace_all(&value, to.as_str()).into_owned()
                }
                CompiledRule::Substring(start, end) => char_slice(&value, *start, *end),
                CompiledRule::ReverseSubstring(start, end) => {
                    let reversed: String = value.chars().rev().collect();
                    char_slice(&reversed, *start, *end).chars().rev().collect()
                }
                CompiledRule::Case(rule) => apply_case(&value, *rule),
                CompiledRule::Encode(step) | CompiledRule::Decode(step) => {
                    run_decoder_pipeline(value.as_bytes(), std::slice::from_ref(step))
                        .final_output
                        .into_text_lossy()
                }
                CompiledRule::Hash(algorithm) => hash_hex(*algorithm, value.as_bytes()),
                CompiledRule::SkipIfMatches(re) => {
                    if re.is_match(&value) {
                        return None;
                    }
                    value
                }
            };
        }
        Some(value)
    }
}

fn char_slice(text: &str, start: usize, end: Option<usize>) -> String {
    let len = end.map_or(usize::MAX, |e| e.saturating_sub(start));
    text.chars().skip(start).take(len).collect()
}

fn codec_step(codec: PayloadCodec, encode: bool) -> DecoderStep {
    match (codec, encode) {
        (PayloadCodec::Url, true) => DecoderStep::UrlEncode,
        (PayloadCodec::Url, false) => DecoderStep::UrlDecode,
        (PayloadCodec::Html, true) => DecoderStep::HtmlEncode,
        (PayloadCodec::Html, false) => DecoderStep::HtmlDecode,
        (PayloadCodec::Base64, true) => DecoderStep::Base64Encode,
        (PayloadCodec::Base64, false) => DecoderStep::Base64Decode,
        (PayloadCodec::Base64Url, true) => DecoderStep::Base64UrlEncode,
        (PayloadCodec::Base64Url, false) => DecoderStep::Base64UrlDecode,
        (PayloadCodec::Hex, true) => DecoderStep::HexEncode,
        (PayloadCodec::Hex, false) => DecoderStep::HexDecode,
        (PayloadCodec::Unicode, true) => DecoderStep::UnicodeEscape,
        (PayloadCodec::Unicode, false) => DecoderStep::UnicodeUnescape,
    }
}

/// Lowercase hex digest of `bytes`.
#[must_use]
pub fn hash_hex(algorithm: PayloadHash, bytes: &[u8]) -> String {
    match algorithm {
        PayloadHash::Md5 => hex::encode(Md5::digest(bytes)),
        PayloadHash::Sha1 => hex::encode(Sha1::digest(bytes)),
        PayloadHash::Sha256 => hex::encode(Sha256::digest(bytes)),
        PayloadHash::Sha512 => hex::encode(Sha512::digest(bytes)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(source: PayloadSource) -> PayloadSet {
        PayloadSet {
            source,
            processing: Vec::new(),
            url_encode_chars: Some(String::new()),
        }
    }

    #[test]
    fn numbers_are_padded_formatted_and_bounded() -> Result<(), Box<dyn std::error::Error>> {
        let decimal = set(PayloadSource::Numbers {
            from: 8,
            to: 12,
            step: 2,
            format: NumberFormat::Decimal,
            min_digits: 3,
        });
        assert_eq!(build_payloads(&decimal, 100)?, ["008", "010", "012"]);
        let hex = set(PayloadSource::Numbers {
            from: 255,
            to: 253,
            step: -1,
            format: NumberFormat::Hex,
            min_digits: 0,
        });
        assert_eq!(build_payloads(&hex, 100)?, ["ff", "fe", "fd"]);
        let wrong_direction = set(PayloadSource::Numbers {
            from: 1,
            to: 5,
            step: -1,
            format: NumberFormat::Decimal,
            min_digits: 0,
        });
        assert!(build_payloads(&wrong_direction, 100).is_err());
        Ok(())
    }

    #[test]
    fn brute_force_enumerates_every_length_in_order_and_stops_at_the_limit()
    -> Result<(), Box<dyn std::error::Error>> {
        let source = set(PayloadSource::BruteForce {
            charset: "ab".into(),
            min_len: 1,
            max_len: 2,
        });
        assert_eq!(
            build_payloads(&source, 100)?,
            ["a", "b", "aa", "ab", "ba", "bb"]
        );
        assert_eq!(build_payloads(&source, 3)?, ["a", "b", "aa"]);
        Ok(())
    }

    #[test]
    fn dates_render_tokens_and_cross_month_boundaries() -> Result<(), Box<dyn std::error::Error>> {
        let source = set(PayloadSource::Dates {
            from: "2024-02-28".into(),
            to: "2024-03-01".into(),
            step_days: 1,
            format: "dd/MM/yy".into(),
        });
        assert_eq!(
            build_payloads(&source, 100)?,
            ["28/02/24", "29/02/24", "01/03/24"]
        );
        Ok(())
    }

    #[test]
    fn substitutions_case_variants_blocks_and_null_payloads()
    -> Result<(), Box<dyn std::error::Error>> {
        let subs = set(PayloadSource::Substitutions {
            items: vec!["pass".into()],
            rules: vec![CharSubstitution {
                from: 'a',
                to: "@".into(),
            }],
        });
        assert_eq!(build_payloads(&subs, 100)?, ["pass", "p@ss"]);
        let cases = set(PayloadSource::CaseVariants {
            items: vec!["Admin".into()],
            variants: vec![CaseRule::Original, CaseRule::Lower, CaseRule::Capitalize],
        });
        assert_eq!(build_payloads(&cases, 100)?, ["Admin", "admin"]);
        let blocks = set(PayloadSource::Blocks {
            fill: "AB".into(),
            min_len: 1,
            max_len: 5,
            step: 2,
        });
        assert_eq!(build_payloads(&blocks, 100)?, ["A", "ABA", "ABABA"]);
        assert_eq!(
            build_payloads(&set(PayloadSource::Null { count: 2 }), 100)?,
            ["", ""]
        );
        Ok(())
    }

    #[test]
    fn processing_chain_runs_in_order_skips_and_url_encodes()
    -> Result<(), Box<dyn std::error::Error>> {
        let chained = PayloadSet {
            source: PayloadSource::List {
                items: vec!["secret".into(), "skip-me".into(), "a b".into()],
            },
            processing: vec![
                ProcessingRule::SkipIfMatches {
                    pattern: "^skip".into(),
                },
                ProcessingRule::Prefix { value: "x=".into() },
                ProcessingRule::Case {
                    case: CaseRule::Upper,
                },
            ],
            url_encode_chars: None,
        };
        assert_eq!(build_payloads(&chained, 100)?, ["X%3DSECRET", "X%3DA%20B"]);

        let hashed = PayloadSet {
            source: PayloadSource::List {
                items: vec!["abc".into()],
            },
            processing: vec![ProcessingRule::Hash {
                algorithm: PayloadHash::Md5,
            }],
            url_encode_chars: Some(String::new()),
        };
        assert_eq!(
            build_payloads(&hashed, 100)?,
            ["900150983cd24fb0d6963f7d28e17f72"]
        );
        assert_eq!(
            hash_hex(PayloadHash::Sha1, b"abc"),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        let encoded = PayloadSet {
            source: PayloadSource::List {
                items: vec!["<a>".into()],
            },
            processing: vec![
                ProcessingRule::Encode {
                    codec: PayloadCodec::Base64,
                },
                ProcessingRule::ReverseSubstring {
                    start: 0,
                    end: Some(2),
                },
            ],
            url_encode_chars: Some(String::new()),
        };
        // base64("<a>") is "PGE+"; the last two characters remain.
        assert_eq!(build_payloads(&encoded, 100)?, ["E+"]);
        Ok(())
    }

    #[test]
    fn file_source_reads_lines_and_reports_missing_files() -> Result<(), Box<dyn std::error::Error>>
    {
        let path = std::env::temp_dir().join(format!("penta-payloads-{}.txt", std::process::id()));
        std::fs::write(&path, "one\r\ntwo\n")?;
        let from_file = set(PayloadSource::File { path: path.clone() });
        assert_eq!(build_payloads(&from_file, 100)?, ["one", "two"]);
        std::fs::remove_file(&path)?;
        assert!(matches!(
            build_payloads(&from_file, 100),
            Err(PayloadError::File { .. })
        ));
        Ok(())
    }

    #[test]
    fn frobber_and_bit_flip_vary_one_position_at_a_time() -> Result<(), Box<dyn std::error::Error>>
    {
        assert_eq!(
            build_payloads(&set(PayloadSource::Frobber { base: "ab".into() }), 100)?,
            ["bb", "ac"]
        );
        let flips = build_payloads(&set(PayloadSource::BitFlip { base: "A".into() }), 100)?;
        assert_eq!(flips.len(), 7);
        assert_eq!(flips[0], "@");
        Ok(())
    }
}

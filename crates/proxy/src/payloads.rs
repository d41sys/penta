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
/// Most raw payloads a set's generator is asked for, kept or not: a chain that skips most of
/// them (a skip rule over a large custom iterator) still ends after this many.
pub const MAX_GENERATED_PER_SET: usize = 4 * MAX_PAYLOADS_PER_SET;
/// Raw payloads tried per payload asked for, so a preview of a few hundred requests stays a
/// few tens of thousands of tries however much the rules skip.
pub const GENERATED_PER_PAYLOAD: usize = 64;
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
    /// Likely user names made from people's names or email addresses, one per entry.
    Usernames {
        names: Vec<String>,
        /// Put an email address's domain back after each user name.
        #[serde(default)]
        keep_domain: bool,
    },
    /// Each payload after `initial` is taken from the response to the request before it.
    /// The attack engine runs these requests one at a time, each chain from `initial`; see
    /// [`RecursiveGrep`] and `run_intruder_attack`.
    RecursiveGrep(RecursiveGrep),
    /// No payloads of its own: each request gets set `set`'s payload (0-based), put through
    /// this set's processing.
    CopyOther { set: usize },
    /// Every combination of one item from each non-empty position, each item followed by its
    /// position's separator; the last position changes fastest.
    CustomIterator { positions: Vec<IteratorPosition> },
    /// The blocks of a value rearranged: every pair swapped, or every ordering.
    EcbBlockShuffler {
        /// The value to work on; `None` takes the base value of the payload position.
        #[serde(default)]
        value: Option<String>,
        /// The value is ASCII hex rather than one byte per character.
        #[serde(default)]
        hex: bool,
        block_size: usize,
        /// Every ordering of the blocks (up to [`MAX_SHUFFLED_BLOCKS`]) instead of pair swaps.
        #[serde(default)]
        every_order: bool,
    },
}

/// One position of a [`PayloadSource::CustomIterator`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IteratorPosition {
    pub items: Vec<String>,
    #[serde(default)]
    pub separator: String,
}

/// Most positions a custom iterator has.
pub const MAX_ITERATOR_POSITIONS: usize = 8;
/// Most blocks whose every ordering the ECB block shuffler makes (8! = 40,320).
pub const MAX_SHUFFLED_BLOCKS: usize = 8;
/// Most blocks whose pairs the ECB block shuffler swaps (about 524,000 pairs to look at).
pub const MAX_SWAPPED_BLOCKS: usize = 1024;

/// Where a recursive grep finds the next payload in a response: the first group of `regex`,
/// or the text after `start_after` up to `end_at` (end of line when `end_at` is empty).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecursiveGrep {
    pub initial: String,
    #[serde(default)]
    pub start_after: String,
    #[serde(default)]
    pub end_at: String,
    #[serde(default)]
    pub regex: String,
    /// End the chain when a response gives back a value the chain already used, as found or
    /// as sent (Burp's "stop if duplicate payload found").
    #[serde(default)]
    pub stop_on_duplicate: bool,
    /// Search the body only.
    #[serde(default)]
    pub exclude_headers: bool,
}

impl RecursiveGrep {
    /// Check the settings and compile the rule.
    pub fn compile(&self) -> Result<RecursiveGrepRule, PayloadError> {
        if self.initial.is_empty() {
            return Err(PayloadError::Invalid(
                "recursive grep needs an initial payload".into(),
            ));
        }
        if self.regex.is_empty() && self.start_after.is_empty() && self.end_at.is_empty() {
            return Err(PayloadError::Invalid(
                "recursive grep needs the text before the next payload, or a regular expression"
                    .into(),
            ));
        }
        let regex = if self.regex.is_empty() {
            None
        } else {
            Some(compile_regex(&self.regex)?)
        };
        Ok(RecursiveGrepRule {
            settings: self.clone(),
            regex,
        })
    }
}

/// A compiled [`RecursiveGrep`].
#[derive(Debug, Clone)]
pub struct RecursiveGrepRule {
    settings: RecursiveGrep,
    regex: Option<Regex>,
}

impl RecursiveGrepRule {
    /// The payload the chain starts from.
    #[must_use]
    pub fn initial(&self) -> &str {
        &self.settings.initial
    }

    /// Whether the chain ends when a response gives back a value it already used.
    #[must_use]
    pub fn stop_on_duplicate(&self) -> bool {
        self.settings.stop_on_duplicate
    }

    /// The next raw payload in a response (before the set's processing). Fails when the rule
    /// finds nothing or only an empty value there, or a value over
    /// [`MAX_RECURSIVE_GREP_BYTES`], which is never copied.
    pub fn next(&self, headers: &str, body: &str) -> Result<String, GrepMiss> {
        let haystacks: &[&str] = if self.settings.exclude_headers {
            &[body]
        } else {
            &[headers, body]
        };
        match haystacks.iter().find_map(|h| self.find(h)) {
            None | Some("") => Err(GrepMiss::Nothing),
            Some(found) if found.len() > MAX_RECURSIVE_GREP_BYTES => Err(GrepMiss::TooLong),
            Some(found) => Ok(found.to_string()),
        }
    }

    fn find<'a>(&self, text: &'a str) -> Option<&'a str> {
        if let Some(re) = &self.regex {
            let caps = re.captures(text)?;
            return caps.get(1).or_else(|| caps.get(0)).map(|m| m.as_str());
        }
        let s = &self.settings;
        let from = if s.start_after.is_empty() {
            0
        } else {
            text.find(&s.start_after)? + s.start_after.len()
        };
        let rest = &text[from..];
        let end = if s.end_at.is_empty() {
            rest.find(['\r', '\n']).unwrap_or(rest.len())
        } else {
            rest.find(&s.end_at)?
        };
        Some(&rest[..end])
    }
}

/// Longest value, in bytes, a recursive grep takes from a response as the next payload.
pub const MAX_RECURSIVE_GREP_BYTES: usize = 8 * 1024;

/// Why a response gives a recursive grep no next payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrepMiss {
    /// The rule finds nothing, or only an empty value.
    Nothing,
    /// The value is longer than [`MAX_RECURSIVE_GREP_BYTES`].
    TooLong,
}

fn compile_regex(pattern: &str) -> Result<Regex, PayloadError> {
    regex::RegexBuilder::new(pattern)
        .size_limit(MAX_REGEX_BYTES)
        .build()
        .map_err(|e| PayloadError::Invalid(format!("bad regex `{pattern}`: {e}")))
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
    /// Put the payload as generated (before any rule) before or after the processed one.
    AddRaw {
        prepend: bool,
    },
    /// Replace each `placeholder` with the base value of the payload position.
    ReplaceBase {
        placeholder: String,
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
/// `base` is the value the payload position holds in the request.
pub fn build_payloads(
    set: &PayloadSet,
    base: Option<&str>,
    limit: usize,
) -> Result<Vec<String>, PayloadError> {
    let processed = build_processed(set, base, limit)?;
    let encode_chars = encode_chars(set);
    Ok(processed
        .iter()
        .map(|p| percent_encode_chars(p, encode_chars))
        .collect())
}

/// Every set's payloads, resolving sets that copy another. `bases[k]` is the base value of the
/// position set `k` feeds. A recursive-grep set yields only its first payload here; the attack
/// engine takes the rest from the responses ([`RecursiveGrep`]).
pub fn build_payload_lists(
    sets: &[PayloadSet],
    bases: &[String],
    limit: usize,
) -> Result<Vec<Vec<String>>, PayloadError> {
    let base = |k: usize| bases.get(k).map(String::as_str);
    let mut processed: Vec<Option<Vec<String>>> = Vec::with_capacity(sets.len());
    for (k, set) in sets.iter().enumerate() {
        processed.push(match set.source {
            PayloadSource::CopyOther { .. } => None,
            _ => Some(build_processed(set, base(k), limit)?),
        });
    }
    sets.iter()
        .enumerate()
        .map(|(k, set)| {
            let encode = encode_chars(set);
            let own = match &set.source {
                PayloadSource::CopyOther { set: from } => {
                    let name = format!("payload set {} (copy other payload)", k + 1);
                    if *from == k {
                        return Err(PayloadError::Invalid(format!("{name} copies itself")));
                    }
                    let Some(other) = sets.get(*from) else {
                        return Err(PayloadError::Invalid(format!(
                            "{name} copies payload set {}, which this attack does not have",
                            from + 1
                        )));
                    };
                    if matches!(
                        other.source,
                        PayloadSource::CopyOther { .. } | PayloadSource::RecursiveGrep(_)
                    ) {
                        return Err(PayloadError::Invalid(format!(
                            "{name} copies payload set {}, which has no payloads of its own",
                            from + 1
                        )));
                    }
                    let chain = CompiledChain::compile(&set.processing)?;
                    processed[*from]
                        .iter()
                        .flatten()
                        .filter_map(|p| chain.apply(p.clone(), base(k)))
                        .take(limit.min(MAX_PAYLOADS_PER_SET))
                        .collect()
                }
                _ => processed[k].clone().unwrap_or_default(),
            };
            Ok(own
                .iter()
                .map(|p| percent_encode_chars(p, encode))
                .collect())
        })
        .collect()
}

/// How many payloads set `k` of `sets` has with no request limit, counted without keeping
/// them, and whether it has more than that: counting stops at [`MAX_PAYLOADS_PER_SET`].
pub(crate) fn count_payloads(
    sets: &[PayloadSet],
    k: usize,
    base: Option<&str>,
) -> Result<(usize, bool), PayloadError> {
    let Some(set) = sets.get(k) else {
        return Ok((0, false));
    };
    let (source, copy_rules) = match &set.source {
        PayloadSource::CopyOther { set: from } => match sets.get(*from) {
            Some(other) => (other, Some(CompiledChain::compile(&set.processing)?)),
            None => return Ok((0, false)),
        },
        _ => (set, None),
    };
    let chain = CompiledChain::compile(&source.processing)?;
    let (mut kept, mut tried, mut more) = (0_usize, 0_usize, false);
    generate(&source.source, base, &mut |raw| {
        tried += 1;
        let payload = chain.apply(raw, base).and_then(|p| match &copy_rules {
            Some(rules) => rules.apply(p, base),
            None => Some(p),
        });
        if payload.is_some() {
            if kept == MAX_PAYLOADS_PER_SET {
                more = true;
                return false;
            }
            kept += 1;
        }
        more = tried == MAX_GENERATED_PER_SET;
        !more
    })?;
    Ok((kept, more))
}

/// A set's processing, compiled once, for payloads that come one at a time (recursive grep).
pub struct PayloadProcessor {
    chain: CompiledChain,
    encode: String,
}

impl PayloadProcessor {
    pub fn compile(set: &PayloadSet) -> Result<Self, PayloadError> {
        Ok(Self {
            chain: CompiledChain::compile(&set.processing)?,
            encode: encode_chars(set).to_string(),
        })
    }

    /// Run the processing on one raw payload and URL-encode it, as [`build_payloads`] does
    /// for each generated one; `None` when a skip rule drops it.
    #[must_use]
    pub fn apply(&self, raw: String, base: Option<&str>) -> Option<String> {
        self.chain
            .apply(raw, base)
            .map(|p| percent_encode_chars(&p, &self.encode))
    }
}

impl std::fmt::Debug for PayloadProcessor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PayloadProcessor")
            .field("rules", &self.chain.0.len())
            .field("encode", &self.encode)
            .finish()
    }
}

#[cfg(test)]
thread_local! {
    static CHAIN_COMPILATIONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Processing chains compiled on this thread so far.
#[cfg(test)]
pub(crate) fn chain_compilations() -> usize {
    CHAIN_COMPILATIONS.with(std::cell::Cell::get)
}

/// Whether the set's payloads depend on the base value of the position they go in.
#[must_use]
pub fn uses_base(set: &PayloadSet) -> bool {
    matches!(
        set.source,
        PayloadSource::EcbBlockShuffler { value: None, .. }
    ) || set
        .processing
        .iter()
        .any(|r| matches!(r, ProcessingRule::ReplaceBase { .. }))
}

fn encode_chars(set: &PayloadSet) -> &str {
    set.url_encode_chars
        .as_deref()
        .unwrap_or(DEFAULT_URL_ENCODE_CHARS)
}

/// `set`'s payloads after processing, before URL-encoding.
fn build_processed(
    set: &PayloadSet,
    base: Option<&str>,
    limit: usize,
) -> Result<Vec<String>, PayloadError> {
    let limit = limit.min(MAX_PAYLOADS_PER_SET);
    let chain = CompiledChain::compile(&set.processing)?;
    let mut out = Vec::new();
    let max_tried = limit
        .saturating_mul(GENERATED_PER_PAYLOAD)
        .min(MAX_GENERATED_PER_SET);
    let mut tried = 0_usize;
    let mut push = |raw: String| -> bool {
        tried += 1;
        if let Some(processed) = chain.apply(raw, base) {
            out.push(processed);
        }
        out.len() < limit && tried < max_tried
    };
    generate(&set.source, base, &mut push)?;
    Ok(out)
}

/// Feed raw payloads to `emit` until the source is exhausted or `emit` returns `false`.
fn generate(
    source: &PayloadSource,
    base: Option<&str>,
    emit: &mut dyn FnMut(String) -> bool,
) -> Result<(), PayloadError> {
    match source {
        PayloadSource::Usernames { names, keep_domain } => {
            let mut seen = std::collections::HashSet::new();
            for line in names {
                for name in usernames(line, *keep_domain) {
                    if seen.insert(name.clone()) && !emit(name) {
                        return Ok(());
                    }
                }
            }
        }
        PayloadSource::RecursiveGrep(rule) => {
            emit(rule.compile()?.initial().to_string());
        }
        PayloadSource::CopyOther { .. } => {
            return Err(PayloadError::Invalid(
                "copy other payload takes its payloads from another set of the attack".into(),
            ));
        }
        PayloadSource::CustomIterator { positions } => {
            if positions.len() > MAX_ITERATOR_POSITIONS {
                return Err(PayloadError::Invalid(format!(
                    "a custom iterator has at most {MAX_ITERATOR_POSITIONS} positions"
                )));
            }
            let used: Vec<(Vec<&str>, &str)> = positions
                .iter()
                .map(|p| {
                    let items: Vec<&str> = p
                        .items
                        .iter()
                        .map(String::as_str)
                        .filter(|i| !i.is_empty())
                        .collect();
                    (items, p.separator.as_str())
                })
                .filter(|(items, _)| !items.is_empty())
                .collect();
            if used.is_empty() {
                return Ok(());
            }
            let mut idx = vec![0usize; used.len()];
            loop {
                let mut payload = String::new();
                for ((items, sep), &i) in used.iter().zip(&idx) {
                    payload.push_str(items[i]);
                    payload.push_str(sep);
                }
                if !emit(payload) {
                    return Ok(());
                }
                let mut p = used.len();
                loop {
                    if p == 0 {
                        return Ok(());
                    }
                    p -= 1;
                    idx[p] += 1;
                    if idx[p] < used[p].0.len() {
                        break;
                    }
                    idx[p] = 0;
                }
            }
        }
        PayloadSource::EcbBlockShuffler {
            value,
            hex,
            block_size,
            every_order,
        } => {
            let Some(value) = value.as_deref().or(base) else {
                return Err(PayloadError::Invalid(
                    "ECB block shuffler: the payload position has no base value; type a value"
                        .into(),
                ));
            };
            let blocks = BlockValue::parse(value, *hex, *block_size)?;
            if *every_order {
                blocks.every_order(emit)?;
            } else {
                blocks.swap_pairs(emit)?;
            }
        }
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

/// The ways to write a user name: `{first}` and `{last}` are the names, `{f}` and `{l}` their
/// first letters. The most usual comes first.
const USERNAME_TEMPLATES: [&str; 18] = [
    "{first}{last}",
    "{first}.{last}",
    "{first}_{last}",
    "{first}-{last}",
    "{last}{first}",
    "{last}.{first}",
    "{last}_{first}",
    "{last}-{first}",
    "{f}{last}",
    "{f}.{last}",
    "{f}_{last}",
    "{first}{l}",
    "{first}.{l}",
    "{last}{f}",
    "{last}.{f}",
    "{f}{l}",
    "{first}",
    "{last}",
];

/// The user names one line makes: a name ("Jane Smith", "Smith, Jane") or an email address
/// whose local part is split at dots, underscores and hyphens. One word makes only itself.
fn usernames(line: &str, keep_domain: bool) -> Vec<String> {
    let s = line.trim().to_lowercase();
    if s.is_empty() || s.starts_with('@') {
        return Vec::new();
    }
    let mut domain = None;
    let words: Vec<String> = if let Some(at) = s.find('@') {
        domain = Some(&s[at + 1..]).filter(|d| !d.is_empty());
        let local = &s[..at];
        let local = local.split('+').next().unwrap_or(local);
        local
            .split(['.', '_', '-'])
            .filter(|w| !w.is_empty())
            .map(str::to_string)
            .collect()
    } else if let Some((family, given)) = s.split_once(',').filter(|(f, _)| !f.is_empty()) {
        let given = given.split([' ', '\t', ',']).find(|w| !w.is_empty());
        let family = family.split_whitespace().last();
        given
            .into_iter()
            .chain(family)
            .map(str::to_string)
            .collect()
    } else {
        s.split_whitespace().map(str::to_string).collect()
    };
    let kept: Vec<&String> = words
        .iter()
        .filter(|w| w.chars().any(char::is_alphanumeric))
        .collect();
    let (Some(first), Some(last)) = (kept.first(), kept.last()) else {
        return Vec::new();
    };
    let at = match (keep_domain, domain) {
        (true, Some(d)) => format!("@{d}"),
        _ => String::new(),
    };
    if kept.len() == 1 {
        return vec![format!("{first}{at}")];
    }
    let initial = |w: &str| w.chars().next().map(String::from).unwrap_or_default();
    let (f, l) = (initial(first), initial(last));
    USERNAME_TEMPLATES
        .iter()
        .map(|t| {
            let filled = t
                .replace("{first}", "\u{0}F")
                .replace("{last}", "\u{0}L")
                .replace("{f}", &f)
                .replace("{l}", &l)
                .replace("\u{0}F", first)
                .replace("\u{0}L", last);
            format!("{filled}{at}")
        })
        .collect()
}

/// A value cut into blocks of `size` bytes; a partial block at the end stays where it is.
struct BlockValue {
    data: Vec<u8>,
    size: usize,
    hex: bool,
    /// For each whole block, the index of the first block equal to it, by first appearance.
    ids: Vec<usize>,
}

impl BlockValue {
    fn parse(value: &str, hex: bool, size: usize) -> Result<Self, PayloadError> {
        if size == 0 {
            return Err(PayloadError::Invalid(
                "ECB block shuffler: the block size must be at least 1 byte".into(),
            ));
        }
        let data = if hex {
            hex::decode(value).map_err(|_| {
                PayloadError::Invalid(
                    "ECB block shuffler: the value is not an even number of hex digits".into(),
                )
            })?
        } else {
            value
                .chars()
                .map(|c| u8::try_from(u32::from(c)))
                .collect::<Result<_, _>>()
                .map_err(|_| {
                    PayloadError::Invalid(
                        "ECB block shuffler: a character is more than one byte; use ASCII hex"
                            .into(),
                    )
                })?
        };
        let mut firsts: std::collections::HashMap<&[u8], usize> = std::collections::HashMap::new();
        let ids = data
            .chunks_exact(size)
            .map(|b| {
                let next = firsts.len();
                *firsts.entry(b).or_insert(next)
            })
            .collect();
        Ok(Self {
            data,
            size,
            hex,
            ids,
        })
    }

    fn write(&self, bytes: &[u8]) -> String {
        if self.hex {
            hex::encode(bytes)
        } else {
            bytes.iter().map(|&b| char::from(b)).collect()
        }
    }

    /// The value with block `order[k]` in place of block `k`.
    fn arranged(&self, order: &[usize]) -> String {
        let mut out = self.data.clone();
        let s = self.size;
        for (k, &from) in order.iter().enumerate() {
            out[k * s..(k + 1) * s].copy_from_slice(&self.data[from * s..(from + 1) * s]);
        }
        self.write(&out)
    }

    /// Every pair of differing blocks exchanged, lower block first. At most
    /// [`MAX_SWAPPED_BLOCKS`] blocks, so the pairs looked at (equal ones too) stay bounded.
    fn swap_pairs(&self, emit: &mut dyn FnMut(String) -> bool) -> Result<(), PayloadError> {
        let n = self.ids.len();
        if n > MAX_SWAPPED_BLOCKS {
            return Err(PayloadError::Invalid(format!(
                "ECB block shuffler: {n} blocks are more than the {MAX_SWAPPED_BLOCKS} it swaps; use a larger block size or a shorter value"
            )));
        }
        let s = self.size;
        for i in 0..n {
            for j in i + 1..n {
                if self.ids[i] == self.ids[j] {
                    continue;
                }
                let mut out = self.data.clone();
                out[i * s..(i + 1) * s].copy_from_slice(&self.data[j * s..(j + 1) * s]);
                out[j * s..(j + 1) * s].copy_from_slice(&self.data[i * s..(i + 1) * s]);
                if !emit(self.write(&out)) {
                    return Ok(());
                }
            }
        }
        Ok(())
    }

    /// Every different ordering of the blocks but the original, in lexicographic order.
    fn every_order(&self, emit: &mut dyn FnMut(String) -> bool) -> Result<(), PayloadError> {
        let n = self.ids.len();
        if n > MAX_SHUFFLED_BLOCKS {
            return Err(PayloadError::Invalid(format!(
                "ECB block shuffler: {n} blocks have too many orderings; swap pairs instead or use a larger block size"
            )));
        }
        let mut first = vec![0usize; n];
        for (i, &id) in self.ids.iter().enumerate().rev() {
            first[id] = i;
        }
        let mut order = self.ids.clone();
        order.sort_unstable();
        loop {
            if order != self.ids {
                let blocks: Vec<usize> = order.iter().map(|&id| first[id]).collect();
                if !emit(self.arranged(&blocks)) {
                    return Ok(());
                }
            }
            if !next_ordering(&mut order) {
                return Ok(());
            }
        }
    }
}

/// The next arrangement in lexicographic order, in place; `false` after the last.
fn next_ordering(a: &mut [usize]) -> bool {
    if a.len() < 2 {
        return false;
    }
    let mut i = a.len() - 1;
    while i > 0 && a[i - 1] >= a[i] {
        i -= 1;
    }
    if i == 0 {
        return false;
    }
    let mut j = a.len() - 1;
    while a[j] <= a[i - 1] {
        j -= 1;
    }
    a.swap(i - 1, j);
    a[i..].reverse();
    true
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
    AddRaw(bool),
    ReplaceBase(String),
}

struct CompiledChain(Vec<CompiledRule>);

impl CompiledChain {
    fn compile(rules: &[ProcessingRule]) -> Result<Self, PayloadError> {
        #[cfg(test)]
        CHAIN_COMPILATIONS.with(|n| n.set(n.get() + 1));
        let regex = compile_regex;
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
                    ProcessingRule::AddRaw { prepend } => CompiledRule::AddRaw(*prepend),
                    ProcessingRule::ReplaceBase { placeholder } => {
                        CompiledRule::ReplaceBase(placeholder.clone())
                    }
                })
            })
            .collect::<Result<_, _>>()
            .map(Self)
    }

    /// Run the chain on the raw payload `value`; `None` means a skip rule dropped it. `base` is
    /// the value the payload position holds in the request.
    fn apply(&self, raw: String, base: Option<&str>) -> Option<String> {
        let mut value = raw.clone();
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
                CompiledRule::AddRaw(true) => format!("{raw}{value}"),
                CompiledRule::AddRaw(false) => format!("{value}{raw}"),
                CompiledRule::ReplaceBase(placeholder) if !placeholder.is_empty() => {
                    value.replace(placeholder.as_str(), base.unwrap_or_default())
                }
                CompiledRule::ReplaceBase(_) => value,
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

    #[test]
    fn the_ecb_shuffler_bounds_its_work_whatever_the_value() {
        let started = std::time::Instant::now();
        let huge = set(PayloadSource::EcbBlockShuffler {
            value: Some("A".repeat(100_000)),
            hex: false,
            block_size: 1,
            every_order: false,
        });
        assert!(build_payloads(&huge, None, 500).is_err_and(|e| e.to_string().contains("1024")));
        let same = set(PayloadSource::EcbBlockShuffler {
            value: Some("A".repeat(MAX_SWAPPED_BLOCKS)),
            hex: false,
            block_size: 1,
            every_order: false,
        });
        assert_eq!(build_payloads(&same, None, 500), Ok(Vec::new()));
        assert!(
            started.elapsed() < std::time::Duration::from_secs(5),
            "{:?}",
            started.elapsed()
        );
    }

    #[test]
    fn a_skip_rule_over_a_huge_iterator_stops_after_the_attempt_cap() -> Result<(), PayloadError> {
        let digits: Vec<String> = (0..10).map(|d| d.to_string()).collect();
        let mut huge = set(PayloadSource::CustomIterator {
            positions: (0..MAX_ITERATOR_POSITIONS)
                .map(|_| IteratorPosition {
                    items: digits.clone(),
                    separator: String::new(),
                })
                .collect(),
        });
        huge.processing = vec![ProcessingRule::SkipIfMatches {
            pattern: ".".into(),
        }];
        let started = std::time::Instant::now();
        assert!(build_payloads(&huge, None, 10)?.is_empty());
        assert!(build_payloads(&huge, None, MAX_PAYLOADS_PER_SET)?.is_empty());
        assert!(
            started.elapsed() < std::time::Duration::from_secs(30),
            "10^8 combinations are not all tried: {:?}",
            started.elapsed()
        );
        Ok(())
    }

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
        assert_eq!(build_payloads(&decimal, None, 100)?, ["008", "010", "012"]);
        let hex = set(PayloadSource::Numbers {
            from: 255,
            to: 253,
            step: -1,
            format: NumberFormat::Hex,
            min_digits: 0,
        });
        assert_eq!(build_payloads(&hex, None, 100)?, ["ff", "fe", "fd"]);
        let wrong_direction = set(PayloadSource::Numbers {
            from: 1,
            to: 5,
            step: -1,
            format: NumberFormat::Decimal,
            min_digits: 0,
        });
        assert!(build_payloads(&wrong_direction, None, 100).is_err());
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
            build_payloads(&source, None, 100)?,
            ["a", "b", "aa", "ab", "ba", "bb"]
        );
        assert_eq!(build_payloads(&source, None, 3)?, ["a", "b", "aa"]);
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
            build_payloads(&source, None, 100)?,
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
        assert_eq!(build_payloads(&subs, None, 100)?, ["pass", "p@ss"]);
        let cases = set(PayloadSource::CaseVariants {
            items: vec!["Admin".into()],
            variants: vec![CaseRule::Original, CaseRule::Lower, CaseRule::Capitalize],
        });
        assert_eq!(build_payloads(&cases, None, 100)?, ["Admin", "admin"]);
        let blocks = set(PayloadSource::Blocks {
            fill: "AB".into(),
            min_len: 1,
            max_len: 5,
            step: 2,
        });
        assert_eq!(build_payloads(&blocks, None, 100)?, ["A", "ABA", "ABABA"]);
        assert_eq!(
            build_payloads(&set(PayloadSource::Null { count: 2 }), None, 100)?,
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
        assert_eq!(
            build_payloads(&chained, None, 100)?,
            ["X%3DSECRET", "X%3DA%20B"]
        );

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
            build_payloads(&hashed, None, 100)?,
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
        assert_eq!(build_payloads(&encoded, None, 100)?, ["E+"]);
        Ok(())
    }

    #[test]
    fn file_source_reads_lines_and_reports_missing_files() -> Result<(), Box<dyn std::error::Error>>
    {
        let path = std::env::temp_dir().join(format!("penta-payloads-{}.txt", std::process::id()));
        std::fs::write(&path, "one\r\ntwo\n")?;
        let from_file = set(PayloadSource::File { path: path.clone() });
        assert_eq!(build_payloads(&from_file, None, 100)?, ["one", "two"]);
        std::fs::remove_file(&path)?;
        assert!(matches!(
            build_payloads(&from_file, None, 100),
            Err(PayloadError::File { .. })
        ));
        Ok(())
    }

    #[test]
    fn frobber_and_bit_flip_vary_one_position_at_a_time() -> Result<(), Box<dyn std::error::Error>>
    {
        assert_eq!(
            build_payloads(
                &set(PayloadSource::Frobber { base: "ab".into() }),
                None,
                100
            )?,
            ["bb", "ac"]
        );
        let flips = build_payloads(&set(PayloadSource::BitFlip { base: "A".into() }), None, 100)?;
        assert_eq!(flips.len(), 7);
        assert_eq!(flips[0], "@");
        Ok(())
    }

    #[test]
    fn usernames_follow_the_templates_for_names_addresses_and_single_words()
    -> Result<(), Box<dyn std::error::Error>> {
        let names = build_payloads(
            &set(PayloadSource::Usernames {
                names: vec!["Jane Smith".into(), "Smith, Jane".into(), "admin".into()],
                keep_domain: false,
            }),
            None,
            100,
        )?;
        assert_eq!(&names[..3], ["janesmith", "jane.smith", "jane_smith"]);
        assert!(names.contains(&"jsmith".to_string()));
        assert!(names.contains(&"smithj".to_string()));
        // "Smith, Jane" is the same person: nothing repeats, and the lone word comes last.
        assert_eq!(names.len(), USERNAME_TEMPLATES.len() + 1);
        assert_eq!(names.last().map(String::as_str), Some("admin"));
        let mail = build_payloads(
            &set(PayloadSource::Usernames {
                names: vec!["jane.smith+shop@corp.example".into(), "@nobody".into()],
                keep_domain: true,
            }),
            None,
            2,
        )?;
        assert_eq!(mail, ["janesmith@corp.example", "jane.smith@corp.example"]);
        Ok(())
    }

    #[test]
    fn custom_iterator_combines_non_empty_positions_last_fastest()
    -> Result<(), Box<dyn std::error::Error>> {
        let pos = |items: &[&str], separator: &str| IteratorPosition {
            items: items.iter().map(ToString::to_string).collect(),
            separator: separator.into(),
        };
        let source = set(PayloadSource::CustomIterator {
            positions: vec![pos(&["a", "b"], "@"), pos(&[], "x"), pos(&["1", "2"], "")],
        });
        assert_eq!(
            build_payloads(&source, None, 100)?,
            ["a@1", "a@2", "b@1", "b@2"]
        );
        let too_many = set(PayloadSource::CustomIterator {
            positions: vec![pos(&["a"], ""); MAX_ITERATOR_POSITIONS + 1],
        });
        assert!(build_payloads(&too_many, None, 100).is_err());
        Ok(())
    }

    #[test]
    fn ecb_shuffler_swaps_differing_blocks_and_lists_every_other_order()
    -> Result<(), Box<dyn std::error::Error>> {
        let swaps = set(PayloadSource::EcbBlockShuffler {
            value: Some("aabbcc".into()),
            hex: true,
            block_size: 1,
            every_order: false,
        });
        assert_eq!(
            build_payloads(&swaps, None, 100)?,
            ["bbaacc", "ccbbaa", "aaccbb"]
        );
        // Equal blocks are one block: "AAB" has two other orders, and the partial block stays.
        let orders = set(PayloadSource::EcbBlockShuffler {
            value: None,
            hex: false,
            block_size: 2,
            every_order: true,
        });
        assert_eq!(
            build_payloads(&orders, Some("xxxxyyz"), 100)?,
            ["xxyyxxz", "yyxxxxz"]
        );
        assert!(build_payloads(&orders, None, 100).is_err());
        let odd_hex = set(PayloadSource::EcbBlockShuffler {
            value: Some("abc".into()),
            hex: true,
            block_size: 1,
            every_order: false,
        });
        assert!(build_payloads(&odd_hex, None, 100).is_err());
        let nine = set(PayloadSource::EcbBlockShuffler {
            value: Some("abcdefghi".into()),
            hex: false,
            block_size: 1,
            every_order: true,
        });
        assert!(build_payloads(&nine, None, 100).is_err());
        Ok(())
    }

    #[test]
    fn copy_other_payload_reprocesses_another_set_and_refuses_bad_sources()
    -> Result<(), Box<dyn std::error::Error>> {
        let passwords = set(PayloadSource::List {
            items: vec!["abc".into(), "pw".into()],
        });
        let hashed = PayloadSet {
            source: PayloadSource::CopyOther { set: 0 },
            processing: vec![ProcessingRule::Hash {
                algorithm: PayloadHash::Md5,
            }],
            url_encode_chars: Some(String::new()),
        };
        let lists = build_payload_lists(&[passwords.clone(), hashed], &[], 100)?;
        assert_eq!(lists[0], ["abc", "pw"]);
        assert_eq!(lists[1][0], "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(lists[1].len(), 2);
        let itself = set(PayloadSource::CopyOther { set: 1 });
        assert!(build_payload_lists(&[passwords.clone(), itself], &[], 100).is_err());
        let missing = set(PayloadSource::CopyOther { set: 5 });
        assert!(build_payload_lists(&[passwords, missing], &[], 100).is_err());
        Ok(())
    }

    #[test]
    fn add_raw_and_replace_base_use_the_unprocessed_payload_and_the_position_value()
    -> Result<(), Box<dyn std::error::Error>> {
        let chained = PayloadSet {
            source: PayloadSource::List {
                items: vec!["x".into()],
            },
            processing: vec![
                ProcessingRule::Prefix { value: "p-".into() },
                ProcessingRule::AddRaw { prepend: false },
                ProcessingRule::Suffix {
                    value: "{base}".into(),
                },
                ProcessingRule::ReplaceBase {
                    placeholder: "{base}".into(),
                },
                ProcessingRule::AddRaw { prepend: true },
            ],
            url_encode_chars: Some(String::new()),
        };
        assert_eq!(build_payloads(&chained, Some("42"), 100)?, ["xp-xx42"]);
        let lists = build_payload_lists(&[chained], &["7".into()], 100)?;
        assert_eq!(lists, [["xp-xx7"]]);
        Ok(())
    }

    #[test]
    fn recursive_grep_finds_the_next_payload_and_ends_the_chain()
    -> Result<(), Box<dyn std::error::Error>> {
        let between = RecursiveGrep {
            initial: "start".into(),
            start_after: "next=".into(),
            end_at: "&".into(),
            regex: String::new(),
            stop_on_duplicate: true,
            exclude_headers: true,
        };
        let rule = between.compile()?;
        assert_eq!(rule.next("next=hdr&", "a next=abc&z").as_deref(), Ok("abc"));
        assert_eq!(
            rule.next("", "next=&"),
            Err(GrepMiss::Nothing),
            "an empty value"
        );
        assert_eq!(rule.next("", "nothing here"), Err(GrepMiss::Nothing));
        let at_cap = format!("next={}&", "v".repeat(MAX_RECURSIVE_GREP_BYTES));
        assert_eq!(
            rule.next("", &at_cap).map(|v| v.len()),
            Ok(MAX_RECURSIVE_GREP_BYTES)
        );
        let over = format!("next={}&", "v".repeat(MAX_RECURSIVE_GREP_BYTES + 1));
        assert_eq!(rule.next("", &over), Err(GrepMiss::TooLong));
        assert!(rule.stop_on_duplicate());
        let by_regex = RecursiveGrep {
            regex: r"token:(\w+)".into(),
            start_after: String::new(),
            end_at: String::new(),
            exclude_headers: false,
            ..between.clone()
        }
        .compile()?;
        assert_eq!(by_regex.next("X-T: token:h1\n", "").as_deref(), Ok("h1"));
        assert_eq!(
            build_payloads(
                &set(PayloadSource::RecursiveGrep(between.clone())),
                None,
                100
            )?,
            ["start"]
        );
        let empty = RecursiveGrep {
            initial: String::new(),
            ..between
        };
        assert!(empty.compile().is_err());
        Ok(())
    }
}

//! Zero-`unsafe`, strictly bounded static JavaScript deobfuscator and security analyzer.
//!
//! Inspired by `pgarba/kraftwerk` (`lib/JS` and `docs/security.md`), this module performs
//! deterministic, pure-Rust static deobfuscation and artifact extraction over untrusted
//! JavaScript and HTML inputs without **ever** executing JavaScript.
//!
//! Every pass shares a hard step budget ([`MAX_DEOBF_STEPS`]) and output byte cap
//! ([`MAX_OUTPUT_BYTES`]), and every string slice respects UTF-8 character boundaries so
//! hostile, truncated, or adversarial inputs cannot panic, infinite-loop, or trigger
//! quadratic memory blowups.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::masked::{Mask, Masked};
use crate::re::Control;

/// Maximum input payload size accepted by [`deobfuscate_and_analyze_js`] (4 MiB).
pub const MAX_JS_INPUT_BYTES: usize = 4 * 1024 * 1024;
/// Maximum number of entries parsed from a single static JS string-array table.
pub const MAX_STRING_TABLE_ENTRIES: usize = 4_096;
/// Maximum cumulative deobfuscation rewrite steps across all passes.
pub const MAX_DEOBF_STEPS: usize = 50_000;
/// Maximum byte length of intermediate and final deobfuscated output buffers (4 MiB).
pub const MAX_OUTPUT_BYTES: usize = 4 * 1024 * 1024;
/// Maximum number of extracted security artifacts retained per report category.
pub const MAX_EXTRACTED_ITEMS: usize = 1_024;

const MAX_SCRIPT_BLOCKS: usize = 256;
const MAX_STRING_TABLES: usize = 64;
const MAX_WRAPPERS: usize = 64;
const MAX_PASS_ITERATIONS: usize = 6;
const MAX_FROM_CHAR_CODE_ARGS: usize = 1_024;
const MAX_BASE64_TOKEN_BYTES: usize = 2 * 1024 * 1024;
const MAX_SNIPPET_BYTES: usize = 160;
const MAX_INJECTION_PREVIEW_BYTES: usize = 256;
const MAX_POSTMESSAGE_SCAN_BYTES: usize = 512;
const MAX_PARAM_LIST_BYTES: usize = 512;
const MAX_CALL_ARG_BYTES: usize = 4_096;
/// Most bytes read beyond what one walk over the text reads: to look ahead, and to decode what
/// is used more than once.
const MAX_LOOK_AHEAD_BYTES: usize = 64 * 1024 * 1024;

/// Errors returned by the static JavaScript deobfuscator and analyzer.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum JsDeobfError {
    /// Input exceeds [`MAX_JS_INPUT_BYTES`].
    #[error("JavaScript/HTML input too large: {actual} bytes exceeds hard cap of {max} bytes")]
    InputTooLarge { actual: usize, max: usize },
    /// The analysis was stopped through its [`Control`].
    #[error("the analysis was stopped")]
    Cancelled,
}

/// Counts of static deobfuscation transforms applied during analysis.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct JsTransformStats {
    pub escapes_decoded: usize,
    pub array_lookups_resolved: usize,
    pub concats_folded: usize,
    pub from_char_code_folded: usize,
    pub base64_decoded: usize,
    pub script_blocks_extracted: usize,
    pub steps_executed: usize,
    pub truncated: bool,
}

/// High-risk DOM / JavaScript execution sink categories.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum JsSinkKind {
    InnerHtml,
    OuterHtml,
    DocumentWrite,
    Eval,
    NewFunction,
    DangerouslySetInnerHtml,
    PostMessageWildcard,
    LocationHrefAssign,
}

impl JsSinkKind {
    /// Stable lowercase identifier suitable for telemetry, findings, and SARIF output.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InnerHtml => "innerHTML",
            Self::OuterHtml => "outerHTML",
            Self::DocumentWrite => "document.write",
            Self::Eval => "eval",
            Self::NewFunction => "new Function",
            Self::DangerouslySetInnerHtml => "dangerouslySetInnerHTML",
            Self::PostMessageWildcard => "postMessage(*)",
            Self::LocationHrefAssign => "location.href",
        }
    }
}

impl fmt::Display for JsSinkKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A single DOM or dynamic-code-execution sink hit located in deobfuscated source.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JsSinkHit {
    pub kind: JsSinkKind,
    pub line: usize,
    pub byte_offset: usize,
    pub snippet: String,
}

/// Metadata for an embedded Base64-encoded WebAssembly (`.wasm`) binary found in JS.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmbeddedWasmHit {
    pub blake3: String,
    pub byte_len: usize,
    pub base64_len: usize,
    pub wasm_version: u32,
    pub source_offset: usize,
}

/// Full static JavaScript deobfuscation and security artifact extraction report.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct JsAnalysisReport {
    pub deobfuscated_source: String,
    pub transforms_applied: JsTransformStats,
    pub urls: Vec<String>,
    pub api_routes: Vec<String>,
    pub dom_sinks: Vec<JsSinkHit>,
    pub anti_debug_guards: Vec<String>,
    pub embedded_wasm_blobs: Vec<EmbeddedWasmHit>,
    pub llm_injection_strings: Vec<String>,
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/// Run bounded static JavaScript deobfuscation and security artifact extraction.
///
/// Never executes JavaScript. Enforces [`MAX_JS_INPUT_BYTES`], [`MAX_STRING_TABLE_ENTRIES`],
/// [`MAX_DEOBF_STEPS`], [`MAX_OUTPUT_BYTES`], and [`MAX_EXTRACTED_ITEMS`].
pub fn deobfuscate_and_analyze_js(input: &str) -> Result<JsAnalysisReport, JsDeobfError> {
    deobfuscate_js_masked(input, &Control::default(), &str::to_string)
}

/// [`deobfuscate_and_analyze_js`], stopped through `control`, for a reader that may not see every
/// secret: `mask` is given the whole deobfuscated text, and everything in the report is taken
/// from what it returns, so no cut can leave half of a secret unmasked.
pub fn deobfuscate_js_masked(
    input: &str,
    control: &Control,
    mask: Mask<'_>,
) -> Result<JsAnalysisReport, JsDeobfError> {
    if input.len() > MAX_JS_INPUT_BYTES {
        return Err(JsDeobfError::InputTooLarge {
            actual: input.len(),
            max: MAX_JS_INPUT_BYTES,
        });
    }

    let mut stats = JsTransformStats::default();
    let mut current = if looks_like_html_with_script(input) {
        let blocks = extract_inline_html_scripts(input);
        stats.script_blocks_extracted = blocks.len();
        join_bounded(&blocks, MAX_OUTPUT_BYTES, &mut stats.truncated, mask)
    } else {
        input.to_string()
    };

    let mut budget = Budget::new(MAX_DEOBF_STEPS, MAX_OUTPUT_BYTES, control, mask);
    budget.truncated = stats.truncated;

    let mut wasm_seen = BTreeSet::new();
    let mut embedded_wasm_blobs = Vec::new();

    // Collect LLM injection hits from original source before transforms too (in case a
    // hostile string is inside a string table entry that is never referenced).
    let mut llm_seen = BTreeSet::new();
    let mut llm_injection_strings = Vec::new();
    collect_llm_injections_from_source(
        &mask(&current),
        &mut llm_seen,
        &mut llm_injection_strings,
        mask,
    );

    for _round in 0..MAX_PASS_ITERATIONS {
        if control.is_cancelled() {
            return Err(JsDeobfError::Cancelled);
        }
        if budget.truncated {
            break;
        }
        let steps_before = budget.steps;
        let transforms_before = total_transforms(&stats);

        // Pass 1: String literal unescaping
        let (after_p1, p1_escapes) = pass1_unescape_string_literals(&current, &mut budget);
        stats.escapes_decoded = stats.escapes_decoded.saturating_add(p1_escapes);
        current = after_p1;
        if budget.truncated {
            break;
        }

        // Pass 2: Static string-array table & wrapper lookup substitution
        let (after_p2, p2_lookups, p2_b64) = pass2_resolve_string_arrays(
            &current,
            &mut budget,
            &mut wasm_seen,
            &mut embedded_wasm_blobs,
        );
        stats.array_lookups_resolved = stats.array_lookups_resolved.saturating_add(p2_lookups);
        stats.base64_decoded = stats.base64_decoded.saturating_add(p2_b64);
        current = after_p2;
        if budget.truncated {
            break;
        }

        // Pass 3: String.fromCharCode & constant string concatenation folding
        let (after_p3a, p3_fcc) = pass3a_fold_from_char_code(&current, &mut budget);
        stats.from_char_code_folded = stats.from_char_code_folded.saturating_add(p3_fcc);
        current = after_p3a;
        if budget.truncated {
            break;
        }

        let (after_p3b, p3_concats) = pass3b_fold_string_concats(&current, &mut budget);
        stats.concats_folded = stats.concats_folded.saturating_add(p3_concats);
        current = after_p3b;
        if budget.truncated {
            break;
        }

        // Pass 4: Constant atob("...") Base64 unpacking (text + embedded Wasm)
        let (after_p4, p4_b64) = pass4_unpack_atob(
            &current,
            &mut budget,
            &mut wasm_seen,
            &mut embedded_wasm_blobs,
        );
        stats.base64_decoded = stats.base64_decoded.saturating_add(p4_b64);
        current = after_p4;

        if budget.steps == steps_before && total_transforms(&stats) == transforms_before {
            break;
        }
    }

    if control.is_cancelled() {
        return Err(JsDeobfError::Cancelled);
    }
    let current = mask(&current);

    // Extract security & reversing artifacts from the deobfuscated source.
    let urls = extract_urls(&current);
    let api_routes = extract_api_routes(&current, &urls);
    let dom_sinks = extract_dom_sinks(&current);
    let anti_debug_guards = extract_anti_debug_guards(&current);
    scan_embedded_wasm_blobs(
        &current,
        &mut budget,
        &mut wasm_seen,
        &mut embedded_wasm_blobs,
    );
    collect_llm_injections_from_source(&current, &mut llm_seen, &mut llm_injection_strings, mask);
    stats.steps_executed = budget.steps;
    stats.truncated = budget.truncated;

    Ok(JsAnalysisReport {
        deobfuscated_source: current,
        transforms_applied: stats,
        urls,
        api_routes,
        dom_sinks,
        anti_debug_guards,
        embedded_wasm_blobs,
        llm_injection_strings,
    })
}

const fn total_transforms(stats: &JsTransformStats) -> usize {
    stats
        .escapes_decoded
        .saturating_add(stats.array_lookups_resolved)
        .saturating_add(stats.concats_folded)
        .saturating_add(stats.from_char_code_folded)
        .saturating_add(stats.base64_decoded)
}

// ---------------------------------------------------------------------------
// Budget & UTF-8-safe helpers
// ---------------------------------------------------------------------------

struct Budget<'a> {
    steps: usize,
    max_steps: usize,
    max_output_bytes: usize,
    look_ahead: usize,
    control: &'a Control,
    mask: Mask<'a>,
    truncated: bool,
}

impl<'a> Budget<'a> {
    const fn new(
        max_steps: usize,
        max_output_bytes: usize,
        control: &'a Control,
        mask: Mask<'a>,
    ) -> Self {
        Self {
            steps: 0,
            max_steps,
            max_output_bytes,
            look_ahead: MAX_LOOK_AHEAD_BYTES,
            control,
            mask,
            truncated: false,
        }
    }

    /// Charge `bytes` that are read more than once; `false` when no more may be, or the
    /// analysis was stopped.
    fn look_ahead(&mut self, bytes: usize) -> bool {
        match self.look_ahead.checked_sub(bytes) {
            Some(left) if !self.control.is_cancelled() => {
                self.look_ahead = left;
                true
            }
            _ => {
                // Used up, so that no smaller charge is let through after this one.
                self.look_ahead = 0;
                self.truncated = true;
                false
            }
        }
    }

    fn try_step(&mut self) -> bool {
        if self.steps >= self.max_steps {
            self.truncated = true;
            return false;
        }
        self.steps += 1;
        true
    }

    fn try_push_str(&mut self, out: &mut String, s: &str) -> bool {
        if out.len().saturating_add(s.len()) > self.max_output_bytes {
            self.truncated = true;
            return false;
        }
        out.push_str(s);
        true
    }

    fn push_remainder_bounded(&mut self, out: &mut String, tail: &str) {
        let remaining = self.max_output_bytes.saturating_sub(out.len());
        if tail.len() <= remaining {
            out.push_str(tail);
        } else {
            self.truncated = true;
            out.push_str(Masked::new(tail, self.mask).cut(remaining));
        }
    }
}

fn floor_char_boundary(s: &str, idx: usize) -> usize {
    let mut i = idx.min(s.len());
    while i > 0 && !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

fn ceil_char_boundary(s: &str, idx: usize) -> usize {
    let mut i = idx.min(s.len());
    while i < s.len() && !s.is_char_boundary(i) {
        i += 1;
    }
    i
}

fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
    let end = floor_char_boundary(s, max_bytes);
    s.get(..end).unwrap_or("")
}

fn safe_slice(s: &str, start: usize, end: usize) -> &str {
    if start > end || end > s.len() {
        return "";
    }
    s.get(start..end).unwrap_or("")
}

fn join_bounded(
    parts: &[String],
    max_bytes: usize,
    truncated: &mut bool,
    mask: Mask<'_>,
) -> String {
    let mut out = String::new();
    for (idx, part) in parts.iter().enumerate() {
        if idx > 0 {
            if out.len() >= max_bytes {
                *truncated = true;
                break;
            }
            out.push('\n');
        }
        let rem = max_bytes.saturating_sub(out.len());
        if part.len() <= rem {
            out.push_str(part);
        } else {
            out.push_str(Masked::new(part, mask).cut(rem));
            *truncated = true;
            break;
        }
    }
    out
}

const fn is_js_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_' || b == b'$'
}

const fn is_js_ident_continue(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$'
}

fn skip_ws(bytes: &[u8], mut i: usize) -> usize {
    while let Some(&b) = bytes.get(i) {
        if b.is_ascii_whitespace() {
            i += 1;
        } else {
            break;
        }
    }
    i
}

/// Skip whitespace and JS line/block comments (`//...`, `/*...*/`).
fn skip_ws_and_comments(bytes: &[u8], mut i: usize) -> usize {
    loop {
        i = skip_ws(bytes, i);
        if bytes.get(i) == Some(&b'/') {
            match bytes.get(i + 1) {
                Some(&b'/') => {
                    i += 2;
                    while let Some(&b) = bytes.get(i) {
                        i += 1;
                        if b == b'\n' {
                            break;
                        }
                    }
                    continue;
                }
                Some(&b'*') => {
                    i += 2;
                    while i < bytes.len() {
                        if bytes.get(i) == Some(&b'*') && bytes.get(i + 1) == Some(&b'/') {
                            i += 2;
                            break;
                        }
                        i += 1;
                    }
                    continue;
                }
                _ => {}
            }
        }
        break;
    }
    i
}

/// Skip a `//` or `/* */` comment starting at `i`. Returns `Some(end)` if a comment starts at `i`.
fn scan_js_comment(bytes: &[u8], i: usize) -> Option<usize> {
    if bytes.get(i) != Some(&b'/') {
        return None;
    }
    match bytes.get(i + 1) {
        Some(&b'/') => {
            let mut j = i + 2;
            while let Some(&b) = bytes.get(j) {
                j += 1;
                if b == b'\n' {
                    break;
                }
            }
            Some(j)
        }
        Some(&b'*') => {
            let mut j = i + 2;
            while j < bytes.len() {
                if bytes.get(j) == Some(&b'*') && bytes.get(j + 1) == Some(&b'/') {
                    return Some(j + 2);
                }
                j += 1;
            }
            Some(bytes.len())
        }
        _ => None,
    }
}

/// What a walk over code steps over as one: comments, regex literals and the text of template
/// literals. The code in a template's `${…}` is walked. `//` inside any of them starts nothing.
#[derive(Default)]
struct Opaque {
    /// For each `${` that is open, the braces open inside it.
    substitutions: Vec<usize>,
    /// No regex is looked for before here: the last search found no end up to it.
    no_regex_before: usize,
}

impl Opaque {
    /// Where the walk goes on, when something to step over starts at `i`.
    fn skip(&mut self, bytes: &[u8], i: usize) -> Option<usize> {
        match bytes.get(i)? {
            b'/' => scan_js_comment(bytes, i).or_else(|| self.regex(bytes, i)),
            b'`' => Some(self.template_text(bytes, i + 1)),
            b'{' => {
                if let Some(open) = self.substitutions.last_mut() {
                    *open += 1;
                }
                None
            }
            b'}' => match self.substitutions.last_mut() {
                Some(0) => {
                    self.substitutions.pop();
                    Some(self.template_text(bytes, i + 1))
                }
                Some(open) => {
                    *open -= 1;
                    None
                }
                None => None,
            },
            _ => None,
        }
    }

    /// The text of a template from `at`, up to its end or the next `${`.
    fn template_text(&mut self, bytes: &[u8], mut at: usize) -> usize {
        while let Some(&b) = bytes.get(at) {
            match b {
                b'\\' => at += 2,
                b'`' => return at + 1,
                b'$' if bytes.get(at + 1) == Some(&b'{') => {
                    self.substitutions.push(0);
                    return at + 2;
                }
                _ => at += 1,
            }
        }
        bytes.len()
    }

    /// The end of the regex literal at `start`, if a `/` there starts one and does not divide.
    fn regex(&mut self, bytes: &[u8], start: usize) -> Option<usize> {
        if start < self.no_regex_before || !regex_may_start(bytes, start) {
            return None;
        }
        let mut in_class = false;
        let mut at = start + 1;
        while let Some(&b) = bytes.get(at) {
            match b {
                b'\\' => at += 1,
                b'\n' | b'\r' => break,
                b'[' => in_class = true,
                b']' => in_class = false,
                b'/' if !in_class => return Some(at + 1),
                _ => {}
            }
            at += 1;
        }
        self.no_regex_before = at;
        None
    }
}

/// Whether what stands before `at` leaves room for a value, so that a `/` there is no division.
fn regex_may_start(bytes: &[u8], at: usize) -> bool {
    let before = bytes.get(..at).unwrap_or_default().trim_ascii_end();
    let Some(&last) = before.last() else {
        return true;
    };
    if b"(,=:[!&|?{};+-*%>~^".contains(&last) {
        return true;
    }
    let word = before
        .iter()
        .rev()
        .take(16)
        .take_while(|&&b| is_js_ident_continue(b))
        .count();
    matches!(
        before.get(before.len() - word..),
        Some(
            b"return"
                | b"typeof"
                | b"instanceof"
                | b"case"
                | b"delete"
                | b"void"
                | b"throw"
                | b"in"
                | b"of"
                | b"do"
                | b"else"
                | b"yield"
                | b"await"
        )
    )
}

/// The quotes of one text. It remembers where a quote has no closing one, so that a text full of
/// such quotes is still read in time linear in its length.
#[derive(Default)]
struct Quotes {
    /// For `"` and `'`: the last quote found open, and where the search for its end stopped.
    open: [(usize, usize); 2],
    /// From where an end of a line was last looked for, and where it was.
    line: (usize, usize),
}

impl Quotes {
    /// Scan a single- or double-quoted JS string literal starting at `start`.
    ///
    /// Returns `Some((inner_start, inner_end, after_closing_quote))` ONLY when a matching
    /// unescaped closing quote is found before an unescaped newline or EOF.
    fn scan(&mut self, bytes: &[u8], start: usize) -> Option<(usize, usize, usize)> {
        let quote = *bytes.get(start)?;
        let open = match quote {
            b'"' => &mut self.open[0],
            b'\'' => &mut self.open[1],
            _ => return None,
        };
        // Every later quote of the kind up to there was skipped as an escaped one. A scan from
        // it goes on as that search did, and ends as it did.
        if open.0 <= start && start < open.1 {
            return None;
        }
        match scan_js_string_literal(bytes, start, quote) {
            Ok(end) => Some((start + 1, end, end + 1)),
            Err(stop) => {
                *open = (start, stop);
                None
            }
        }
    }

    /// Scan a quoted literal even if unclosed, which then ends with its line (for skipping
    /// safely while advancing a cursor). Always returns an index greater than `start`.
    fn advance(&mut self, bytes: &[u8], start: usize) -> usize {
        if let Some((_, _, end)) = self.scan(bytes, start) {
            return end;
        }
        if !(self.line.0 <= start && start < self.line.1) {
            let rest = bytes.get(start + 1..).unwrap_or_default();
            let end = rest.iter().position(|b| matches!(b, b'\n' | b'\r'));
            self.line = (start, start + 1 + end.unwrap_or(rest.len()));
        }
        self.line.1
    }
}

/// The closing quote of the literal that `quote` opens at `start`, or where the search for it
/// stopped: an unescaped newline or the end.
fn scan_js_string_literal(bytes: &[u8], start: usize, quote: u8) -> Result<usize, usize> {
    let inner_start = start + 1;
    let mut i = inner_start;
    while let Some(&b) = bytes.get(i) {
        if b == b'\\' {
            // Skip escaped byte (handle CRLF line continuation as well).
            if bytes.get(i + 1) == Some(&b'\r') && bytes.get(i + 2) == Some(&b'\n') {
                i += 3;
            } else if i + 1 < bytes.len() {
                i += 2;
            } else {
                return Err(bytes.len());
            }
            continue;
        }
        if b == quote {
            return Ok(i);
        }
        if b == b'\n' || b == b'\r' {
            return Err(i);
        }
        i += 1;
    }
    Err(bytes.len())
}

fn hex_val(b: u8) -> Option<u32> {
    match b {
        b'0'..=b'9' => Some(u32::from(b - b'0')),
        b'a'..=b'f' => Some(u32::from(b - b'a' + 10)),
        b'A'..=b'F' => Some(u32::from(b - b'A' + 10)),
        _ => None,
    }
}

fn parse_hex_n(bytes: &[u8], start: usize, len: usize) -> Option<u32> {
    let slice = bytes.get(start..start.checked_add(len)?)?;
    let mut acc = 0u32;
    for &b in slice {
        let d = hex_val(b)?;
        acc = acc.checked_shl(4)?.checked_add(d)?;
    }
    Some(acc)
}

/// Unescape JS string inner content (without outer quotes) into its decoded Rust `String`.
fn unescape_js_string_inner(raw: &str) -> (String, usize) {
    let bytes = raw.as_bytes();
    let mut out = String::with_capacity(raw.len());
    let mut i = 0;
    let mut escapes = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        if b != b'\\' {
            // Advance one full UTF-8 char.
            let ch = raw.get(i..).and_then(|s| s.chars().next());
            if let Some(c) = ch {
                out.push(c);
                i += c.len_utf8();
            } else {
                break;
            }
            continue;
        }

        let Some(&next) = bytes.get(i + 1) else {
            out.push('\\');
            break;
        };

        match next {
            b'n' => {
                out.push('\n');
                i += 2;
                escapes += 1;
            }
            b'r' => {
                out.push('\r');
                i += 2;
                escapes += 1;
            }
            b't' => {
                out.push('\t');
                i += 2;
                escapes += 1;
            }
            b'"' => {
                out.push('"');
                i += 2;
                escapes += 1;
            }
            b'\'' => {
                out.push('\'');
                i += 2;
                escapes += 1;
            }
            b'\\' => {
                out.push('\\');
                i += 2;
                escapes += 1;
            }
            b'0' => {
                out.push('\0');
                i += 2;
                escapes += 1;
            }
            b'/' => {
                out.push('/');
                i += 2;
                escapes += 1;
            }
            b'b' => {
                out.push('\u{0008}');
                i += 2;
                escapes += 1;
            }
            b'f' => {
                out.push('\u{000C}');
                i += 2;
                escapes += 1;
            }
            b'v' => {
                out.push('\u{000B}');
                i += 2;
                escapes += 1;
            }
            b'\n' => {
                // Line continuation
                i += 2;
                escapes += 1;
            }
            b'\r' => {
                if bytes.get(i + 2) == Some(&b'\n') {
                    i += 3;
                } else {
                    i += 2;
                }
                escapes += 1;
            }
            b'x' => {
                if let Some(val) = parse_hex_n(bytes, i + 2, 2)
                    && let Some(c) = char::from_u32(val)
                {
                    out.push(c);
                    i += 4;
                    escapes += 1;
                } else {
                    out.push('\\');
                    out.push('x');
                    i += 2;
                }
            }
            b'u' => {
                if bytes.get(i + 2) == Some(&b'{') {
                    // \u{NNNN...}
                    let mut j = i + 3;
                    let mut val = 0u32;
                    let mut digits = 0usize;
                    let mut valid = true;
                    while let Some(&hb) = bytes.get(j) {
                        if hb == b'}' {
                            break;
                        }
                        if let Some(d) = hex_val(hb)
                            && digits < 16
                            && let Some(next_val) =
                                val.checked_shl(4).and_then(|v| v.checked_add(d))
                            && next_val <= 0x10_FFFF
                        {
                            val = next_val;
                            digits += 1;
                            j += 1;
                        } else {
                            valid = false;
                            break;
                        }
                    }
                    if valid
                        && digits > 0
                        && bytes.get(j) == Some(&b'}')
                        && let Some(c) = char::from_u32(val)
                    {
                        out.push(c);
                        i = j + 1;
                        escapes += 1;
                    } else {
                        out.push('\\');
                        out.push('u');
                        i += 2;
                    }
                } else if let Some(u16_val) = parse_hex_n(bytes, i + 2, 4) {
                    // Handle UTF-16 surrogate pairs \uD800..\uDBFF followed by \uDC00..\uDFFF.
                    if (0xD800..=0xDBFF).contains(&u16_val)
                        && bytes.get(i + 6) == Some(&b'\\')
                        && bytes.get(i + 7) == Some(&b'u')
                        && let Some(lo) = parse_hex_n(bytes, i + 8, 4)
                        && (0xDC00..=0xDFFF).contains(&lo)
                    {
                        let combined = 0x10000 + ((u16_val - 0xD800) << 10) + (lo - 0xDC00);
                        if let Some(c) = char::from_u32(combined) {
                            out.push(c);
                            i += 12;
                            escapes += 2;
                            continue;
                        }
                    }
                    if let Some(c) = char::from_u32(u16_val) {
                        out.push(c);
                        i += 6;
                        escapes += 1;
                    } else {
                        // Unpaired surrogate: preserve literal text safely.
                        out.push_str(safe_slice(raw, i, i + 6));
                        i += 6;
                    }
                } else {
                    out.push('\\');
                    out.push('u');
                    i += 2;
                }
            }
            _ => {
                // Unknown escape like `\a` -> in JS yields the escaped char itself.
                let ch = raw.get(i + 1..).and_then(|s| s.chars().next());
                if let Some(c) = ch {
                    out.push(c);
                    i += 1 + c.len_utf8();
                } else {
                    i += 1;
                }
            }
        }
    }

    (out, escapes)
}

/// Format an arbitrary Rust `&str` as a valid single-line JS string literal enclosed in `quote`.
fn format_js_string_literal(value: &str, quote: char) -> String {
    let mut out = String::with_capacity(value.len().saturating_add(2));
    out.push(quote);
    for c in value.chars() {
        push_escaped_js_char(&mut out, c, quote);
    }
    out.push(quote);
    out
}

fn push_escaped_js_char(out: &mut String, c: char, quote: char) {
    match c {
        '\\' => out.push_str("\\\\"),
        '\n' => out.push_str("\\n"),
        '\r' => out.push_str("\\r"),
        '\t' => out.push_str("\\t"),
        '\0' => out.push_str("\\0"),
        '\u{2028}' => out.push_str("\\u2028"),
        '\u{2029}' => out.push_str("\\u2029"),
        ch if ch == quote => {
            out.push('\\');
            out.push(quote);
        }
        ch if (ch as u32) < 0x20 => {
            let _ = write!(out, "\\x{:02x}", ch as u32);
        }
        ch => out.push(ch),
    }
}

// ---------------------------------------------------------------------------
// HTML inline <script> extraction
// ---------------------------------------------------------------------------

fn starts_with_ascii_ci(bytes: &[u8], pos: usize, needle: &[u8]) -> bool {
    let Some(slice) = bytes.get(pos..pos.saturating_add(needle.len())) else {
        return false;
    };
    slice.eq_ignore_ascii_case(needle)
}

/// Determine whether `input` looks like an HTML document/fragment with `<script>` tags
/// (rather than raw JS that merely mentions `"<script>"` inside a string literal).
fn looks_like_html_with_script(input: &str) -> bool {
    let trimmed = input.trim_start();
    if trimmed.is_empty() {
        return false;
    }
    let bytes = input.as_bytes();

    // If the document begins with `<` (e.g. `<!DOCTYPE`, `<html`, `<script`, `<div>`),
    // any `<script` tag marks it as HTML.
    if trimmed.starts_with('<') {
        return find_script_open_tag(bytes, 0).is_some();
    }

    // Otherwise scan while respecting JS string literals and comments; if `<script`
    // appears outside JS strings/comments, treat as HTML.
    let mut quotes = Quotes::default();
    let mut i = 0;
    while i < bytes.len() {
        if let Some(end) = scan_js_comment(bytes, i) {
            i = end;
            continue;
        }
        if bytes[i] == b'"' || bytes[i] == b'\'' {
            i = quotes.advance(bytes, i);
            continue;
        }
        if is_script_open_at(bytes, i) {
            return true;
        }
        i += 1;
    }
    false
}

fn is_script_open_at(bytes: &[u8], pos: usize) -> bool {
    if !starts_with_ascii_ci(bytes, pos, b"<script") {
        return false;
    }
    match bytes.get(pos + 7) {
        Some(&b) => b.is_ascii_whitespace() || b == b'>' || b == b'/',
        None => false,
    }
}

fn find_script_open_tag(bytes: &[u8], mut i: usize) -> Option<usize> {
    while i + 7 < bytes.len() {
        if bytes[i] == b'<' && is_script_open_at(bytes, i) {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn is_script_close_at(bytes: &[u8], pos: usize) -> bool {
    if !starts_with_ascii_ci(bytes, pos, b"</script") {
        return false;
    }
    match bytes.get(pos + 8) {
        Some(&b) => b.is_ascii_whitespace() || b == b'>',
        None => true,
    }
}

fn extract_inline_html_scripts(html: &str) -> Vec<String> {
    let bytes = html.as_bytes();
    let mut blocks = Vec::new();
    let mut total_bytes = 0usize;
    let mut i = 0usize;

    while blocks.len() < MAX_SCRIPT_BLOCKS {
        let Some(open_pos) = find_script_open_tag(bytes, i) else {
            break;
        };

        // Scan the `<script ...>` opening tag, respecting quoted attribute values.
        let mut tag_end = open_pos + 7;
        let mut attr_quote: Option<u8> = None;
        let mut found_gt = false;
        while let Some(&b) = bytes.get(tag_end) {
            if let Some(q) = attr_quote {
                if b == q {
                    attr_quote = None;
                }
            } else if b == b'"' || b == b'\'' {
                attr_quote = Some(b);
            } else if b == b'>' {
                found_gt = true;
                break;
            }
            tag_end += 1;
        }

        if !found_gt {
            break;
        }

        // Check self-closing `<script src="..." />`.
        let attr_slice = safe_slice(html, open_pos + 7, tag_end);
        let self_closing = attr_slice.trim_end().ends_with('/');
        let body_start = tag_end + 1;

        if self_closing {
            i = body_start;
            continue;
        }

        // Find matching `</script ...>` case-insensitively.
        let mut close_pos = body_start;
        let mut body_end = bytes.len();
        let mut next_i = bytes.len();
        while close_pos < bytes.len() {
            if bytes[close_pos] == b'<' && is_script_close_at(bytes, close_pos) {
                body_end = close_pos;
                let mut gt = close_pos + 8;
                while let Some(&b) = bytes.get(gt) {
                    gt += 1;
                    if b == b'>' {
                        break;
                    }
                }
                next_i = gt;
                break;
            }
            close_pos += 1;
        }

        let body = safe_slice(html, body_start, body_end).trim();
        // Skip empty bodies (e.g. `<script src="app.js"></script>` external-only tags).
        if !body.is_empty() {
            let rem = MAX_OUTPUT_BYTES.saturating_sub(total_bytes);
            if rem == 0 {
                break;
            }
            let capped = truncate_utf8(body, rem);
            if !capped.is_empty() {
                total_bytes = total_bytes.saturating_add(capped.len());
                blocks.push(capped.to_string());
            }
        }

        i = next_i;
    }

    blocks
}

// ---------------------------------------------------------------------------
// Pass 1: String literal unescaping
// ---------------------------------------------------------------------------

/// Unescape `\xNN`, `\uNNNN`, `\u{NNNN}`, and redundant quote escapes inside JS string literals,
/// preserving valid single-line JS string literal syntax so downstream passes remain idempotent.
fn pass1_unescape_string_literals(src: &str, budget: &mut Budget<'_>) -> (String, usize) {
    let bytes = src.as_bytes();
    let mut opaque = Opaque::default();
    let mut out = String::with_capacity(src.len().min(budget.max_output_bytes));
    let mut i = 0usize;
    let mut escapes_decoded = 0usize;
    let mut quotes = Quotes::default();

    while i < bytes.len() {
        if let Some(comment_end) = opaque.skip(bytes, i) {
            if !budget.try_push_str(&mut out, safe_slice(src, i, comment_end)) {
                return (out, escapes_decoded);
            }
            i = comment_end;
            continue;
        }

        if (bytes[i] == b'"' || bytes[i] == b'\'')
            && let Some((inner_start, inner_end, lit_end)) = quotes.scan(bytes, i)
        {
            let quote = char::from(bytes[i]);
            let inner = safe_slice(src, inner_start, inner_end);
            if inner.contains('\\') {
                let (rewritten, count) =
                    unescape_js_literal_preserving_syntax(inner, quote, budget);
                if count > 0 {
                    escapes_decoded = escapes_decoded.saturating_add(count);
                    let mut lit = String::with_capacity(rewritten.len() + 2);
                    lit.push(quote);
                    lit.push_str(&rewritten);
                    lit.push(quote);
                    if !budget.try_push_str(&mut out, &lit) {
                        return (out, escapes_decoded);
                    }
                } else if !budget.try_push_str(&mut out, safe_slice(src, i, lit_end)) {
                    return (out, escapes_decoded);
                }
            } else if !budget.try_push_str(&mut out, safe_slice(src, i, lit_end)) {
                return (out, escapes_decoded);
            }
            i = lit_end;
            if budget.truncated {
                budget.push_remainder_bounded(&mut out, safe_slice(src, i, src.len()));
                return (out, escapes_decoded);
            }
            continue;
        }

        // Advance one UTF-8 character safely.
        let Some(ch) = src.get(i..).and_then(|s| s.chars().next()) else {
            break;
        };
        let next_i = i + ch.len_utf8();
        if !budget.try_push_str(&mut out, safe_slice(src, i, next_i)) {
            return (out, escapes_decoded);
        }
        i = next_i;
    }

    (out, escapes_decoded)
}

fn unescape_js_literal_preserving_syntax(
    inner: &str,
    quote: char,
    budget: &mut Budget<'_>,
) -> (String, usize) {
    let bytes = inner.as_bytes();
    let mut out = String::with_capacity(inner.len());
    let mut i = 0usize;
    let mut count = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        if b != b'\\' {
            let Some(c) = inner.get(i..).and_then(|s| s.chars().next()) else {
                break;
            };
            out.push(c);
            i += c.len_utf8();
            continue;
        }

        let Some(&next) = bytes.get(i + 1) else {
            out.push('\\');
            break;
        };

        match next {
            b'x' => {
                if let Some(val) = parse_hex_n(bytes, i + 2, 2)
                    && let Some(c) = char::from_u32(val)
                {
                    if !budget.try_step() {
                        out.push_str(safe_slice(inner, i, inner.len()));
                        return (out, count);
                    }
                    // Only count as decoded when the escape simplifies (avoid infinite re-decoding
                    // of non-printable control chars like `\x01` across fixpoint rounds).
                    if val >= 0x20 || matches!(val, 0x00 | 0x09 | 0x0a | 0x0d) {
                        push_escaped_js_char(&mut out, c, quote);
                        count += 1;
                    } else {
                        out.push_str(safe_slice(inner, i, i + 4));
                    }
                    i += 4;
                } else {
                    out.push_str("\\x");
                    i += 2;
                }
            }
            b'u' => {
                if bytes.get(i + 2) == Some(&b'{') {
                    let mut j = i + 3;
                    let mut val = 0u32;
                    let mut digits = 0usize;
                    let mut valid = true;
                    while let Some(&hb) = bytes.get(j) {
                        if hb == b'}' {
                            break;
                        }
                        if let Some(d) = hex_val(hb)
                            && digits < 16
                            && let Some(nv) = val.checked_shl(4).and_then(|v| v.checked_add(d))
                            && nv <= 0x10_FFFF
                        {
                            val = nv;
                            digits += 1;
                            j += 1;
                        } else {
                            valid = false;
                            break;
                        }
                    }
                    if valid
                        && digits > 0
                        && bytes.get(j) == Some(&b'}')
                        && let Some(c) = char::from_u32(val)
                    {
                        if !budget.try_step() {
                            out.push_str(safe_slice(inner, i, inner.len()));
                            return (out, count);
                        }
                        push_escaped_js_char(&mut out, c, quote);
                        count += 1;
                        i = j + 1;
                    } else {
                        out.push_str("\\u");
                        i += 2;
                    }
                } else if let Some(u16_val) = parse_hex_n(bytes, i + 2, 4) {
                    if (0xD800..=0xDBFF).contains(&u16_val)
                        && bytes.get(i + 6) == Some(&b'\\')
                        && bytes.get(i + 7) == Some(&b'u')
                        && let Some(lo) = parse_hex_n(bytes, i + 8, 4)
                        && (0xDC00..=0xDFFF).contains(&lo)
                    {
                        let combined = 0x10000 + ((u16_val - 0xD800) << 10) + (lo - 0xDC00);
                        if let Some(c) = char::from_u32(combined) {
                            if !budget.try_step() {
                                out.push_str(safe_slice(inner, i, inner.len()));
                                return (out, count);
                            }
                            push_escaped_js_char(&mut out, c, quote);
                            count += 2;
                            i += 12;
                            continue;
                        }
                    }
                    if let Some(c) = char::from_u32(u16_val) {
                        if !budget.try_step() {
                            out.push_str(safe_slice(inner, i, inner.len()));
                            return (out, count);
                        }
                        if u16_val != 0x2028 && u16_val != 0x2029 {
                            push_escaped_js_char(&mut out, c, quote);
                            count += 1;
                        } else {
                            out.push_str(safe_slice(inner, i, i + 6));
                        }
                        i += 6;
                    } else {
                        out.push_str(safe_slice(inner, i, i + 6));
                        i += 6;
                    }
                } else {
                    out.push_str("\\u");
                    i += 2;
                }
            }
            // Simplify redundant quote escapes (`\'` inside `"..."` or `\"` inside `'...'`).
            b'\'' if quote == '"' => {
                if !budget.try_step() {
                    out.push_str(safe_slice(inner, i, inner.len()));
                    return (out, count);
                }
                out.push('\'');
                count += 1;
                i += 2;
            }
            b'"' if quote == '\'' => {
                if !budget.try_step() {
                    out.push_str(safe_slice(inner, i, inner.len()));
                    return (out, count);
                }
                out.push('"');
                count += 1;
                i += 2;
            }
            // Preserve syntax-critical escapes (`\n`, `\r`, `\t`, `\\`, matching quote).
            b'n' | b'r' | b't' | b'\\' | b'"' | b'\'' | b'0' => {
                out.push('\\');
                out.push(char::from(next));
                i += 2;
            }
            _ => {
                let Some(c) = inner.get(i + 1..).and_then(|s| s.chars().next()) else {
                    out.push('\\');
                    break;
                };
                out.push('\\');
                out.push(c);
                i += 1 + c.len_utf8();
            }
        }
    }

    (out, count)
}

// ---------------------------------------------------------------------------
// Pass 2: Static string-array table & shift/atob wrapper resolution
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct ArrayWrapper {
    table_name: String,
    offset: i64,
    base64: bool,
}

fn pass2_resolve_string_arrays(
    src: &str,
    budget: &mut Budget<'_>,
    wasm_seen: &mut BTreeSet<String>,
    wasm_hits: &mut Vec<EmbeddedWasmHit>,
) -> (String, usize, usize) {
    let tables = collect_string_array_tables(src, budget);
    if tables.is_empty() {
        return (src.to_string(), 0, 0);
    }

    let wrappers = collect_array_wrappers(src, &tables);

    let bytes = src.as_bytes();
    let mut opaque = Opaque::default();
    let mut out = String::with_capacity(src.len().min(budget.max_output_bytes));
    let mut i = 0usize;
    let mut lookups_resolved = 0usize;
    let mut quotes = Quotes::default();
    let mut b64_decoded = 0usize;

    while i < bytes.len() {
        if let Some(comment_end) = opaque.skip(bytes, i) {
            if !budget.try_push_str(&mut out, safe_slice(src, i, comment_end)) {
                return (out, lookups_resolved, b64_decoded);
            }
            i = comment_end;
            continue;
        }

        if bytes[i] == b'"' || bytes[i] == b'\'' {
            let end = quotes.advance(bytes, i);
            if !budget.try_push_str(&mut out, safe_slice(src, i, end)) {
                return (out, lookups_resolved, b64_decoded);
            }
            i = end;
            continue;
        }

        if is_js_ident_start(bytes[i]) {
            let ident_start = i;
            let mut ident_end = i + 1;
            while let Some(&b) = bytes.get(ident_end) {
                if is_js_ident_continue(b) {
                    ident_end += 1;
                } else {
                    break;
                }
            }
            let ident = safe_slice(src, ident_start, ident_end);
            let prev_non_ws = prev_non_ws_byte(bytes, ident_start);
            let is_member_prop = prev_non_ws == Some(b'.');

            // Case A: direct `table[const_expr]` lookup
            if !is_member_prop
                && let Some(entries) = tables.get(ident)
                && let Some((idx, after_bracket)) = parse_bracket_index_expr(src, ident_end)
                && !is_assignment_target(bytes, after_bracket)
                && let Some(val_opt) = usize::try_from(idx).ok().and_then(|u| entries.get(u))
                && let Some(val) = val_opt.as_deref()
            {
                if !budget.try_step() {
                    budget.push_remainder_bounded(&mut out, safe_slice(src, i, src.len()));
                    return (out, lookups_resolved, b64_decoded);
                }
                let formatted = format_js_string_literal(val, '"');
                if !budget.try_push_str(&mut out, &formatted) {
                    return (out, lookups_resolved, b64_decoded);
                }
                lookups_resolved += 1;
                i = after_bracket;
                continue;
            }

            // Case B: wrapper call `wrapper(const_expr)` (with optional offset and/or atob)
            if !is_member_prop
                && !preceded_by_keyword(src, ident_start, "function")
                && let Some(wrapper) = wrappers.get(ident)
                && let Some(entries) = tables.get(&wrapper.table_name)
                && let Some((arg_val, after_paren)) = parse_single_int_call_arg(src, ident_end)
                && let Some(shifted) = arg_val.checked_sub(wrapper.offset)
                && let Some(val_opt) = usize::try_from(shifted).ok().and_then(|u| entries.get(u))
                && let Some(raw_val) = val_opt.as_deref()
            {
                if !budget.try_step() {
                    budget.push_remainder_bounded(&mut out, safe_slice(src, i, src.len()));
                    return (out, lookups_resolved, b64_decoded);
                }

                if wrapper.base64 {
                    // An entry is decoded again for each call that names it.
                    if !budget.look_ahead(raw_val.len()) {
                        budget.push_remainder_bounded(&mut out, safe_slice(src, i, src.len()));
                        return (out, lookups_resolved, b64_decoded);
                    }
                    match decode_base64_candidate(raw_val) {
                        Some(Base64Decoded::Text(decoded)) => {
                            let formatted = format_js_string_literal(&decoded, '"');
                            if !budget.try_push_str(&mut out, &formatted) {
                                return (out, lookups_resolved, b64_decoded);
                            }
                            lookups_resolved += 1;
                            b64_decoded += 1;
                            i = after_paren;
                            continue;
                        }
                        Some(Base64Decoded::Wasm(wasm_bytes)) => {
                            record_wasm_hit(
                                &wasm_bytes,
                                raw_val.len(),
                                ident_start,
                                wasm_seen,
                                wasm_hits,
                            );
                            b64_decoded += 1;
                            // Keep original call in source so binary bytes don't pollute JS text.
                        }
                        None => {}
                    }
                } else {
                    let formatted = format_js_string_literal(raw_val, '"');
                    if !budget.try_push_str(&mut out, &formatted) {
                        return (out, lookups_resolved, b64_decoded);
                    }
                    lookups_resolved += 1;
                    i = after_paren;
                    continue;
                }
            }

            if !budget.try_push_str(&mut out, ident) {
                return (out, lookups_resolved, b64_decoded);
            }
            i = ident_end;
            continue;
        }

        let Some(ch) = src.get(i..).and_then(|s| s.chars().next()) else {
            break;
        };
        let next_i = i + ch.len_utf8();
        if !budget.try_push_str(&mut out, safe_slice(src, i, next_i)) {
            return (out, lookups_resolved, b64_decoded);
        }
        i = next_i;
    }

    (out, lookups_resolved, b64_decoded)
}

fn collect_string_array_tables(
    src: &str,
    budget: &mut Budget<'_>,
) -> BTreeMap<String, Vec<Option<String>>> {
    let bytes = src.as_bytes();
    let mut opaque = Opaque::default();
    let mut tables: BTreeMap<String, Vec<Option<String>>> = BTreeMap::new();
    let mut quotes = Quotes::default();
    let mut i = 0usize;

    while i < bytes.len() && tables.len() < MAX_STRING_TABLES {
        if let Some(comment_end) = opaque.skip(bytes, i) {
            i = comment_end;
            continue;
        }
        if bytes[i] == b'"' || bytes[i] == b'\'' {
            i = quotes.advance(bytes, i);
            continue;
        }

        if is_js_ident_start(bytes[i]) {
            let kw_start = i;
            let mut kw_end = i + 1;
            while let Some(&b) = bytes.get(kw_end) {
                if is_js_ident_continue(b) {
                    kw_end += 1;
                } else {
                    break;
                }
            }
            let kw = safe_slice(src, kw_start, kw_end);
            if matches!(kw, "const" | "let" | "var") {
                let name_start = skip_ws_and_comments(bytes, kw_end);
                if let Some((name, name_end)) = read_ident(src, name_start) {
                    let eq_pos = skip_ws_and_comments(bytes, name_end);
                    if bytes.get(eq_pos) == Some(&b'=') && bytes.get(eq_pos + 1) != Some(&b'=') {
                        let arr_start = skip_ws_and_comments(bytes, eq_pos + 1);
                        if bytes.get(arr_start) == Some(&b'[')
                            && let Some((entries, after_arr)) =
                                parse_static_string_array(src, arr_start, budget, &mut quotes)
                        {
                            if entries.iter().any(Option::is_some) {
                                tables.entry(name.to_string()).or_insert(entries);
                            }
                            i = after_arr;
                            continue;
                        }
                    }
                }
            }
            i = kw_end;
            continue;
        }

        i += 1;
    }

    drop_unsettled_tables(src, &mut tables);
    tables
}

/// Drops the tables whose name is used for anything but reading: declared twice, a parameter,
/// passed on, assigned or changed. What such a name holds where it is read is not known.
fn drop_unsettled_tables(src: &str, tables: &mut BTreeMap<String, Vec<Option<String>>>) {
    let bytes = src.as_bytes();
    let mut opaque = Opaque::default();
    let mut quotes = Quotes::default();
    let mut declared = BTreeSet::new();
    let mut i = 0usize;
    while i < bytes.len() && !tables.is_empty() {
        if let Some(end) = opaque.skip(bytes, i) {
            i = end;
        } else if bytes[i] == b'"' || bytes[i] == b'\'' {
            i = quotes.advance(bytes, i);
        } else if bytes[i].is_ascii_digit() {
            // `0x1f` is a number, not a number and then the name `x1f`.
            while bytes.get(i).is_some_and(|&b| is_js_ident_continue(b)) {
                i += 1;
            }
        } else if let Some((name, end)) = read_ident(src, i) {
            if tables.contains_key(name) && prev_non_ws_byte(bytes, i) != Some(b'.') {
                let declaration = ["const", "let", "var"]
                    .iter()
                    .any(|kw| preceded_by_keyword(src, i, kw))
                    && is_assignment_target(bytes, end);
                let settled = if declaration {
                    declared.insert(name)
                } else {
                    only_reads(src, end)
                };
                if !settled {
                    tables.remove(name);
                }
            }
            i = end;
        } else {
            i += 1;
        }
    }
}

/// Whether what follows an array's name at `at` only reads the array.
fn only_reads(src: &str, at: usize) -> bool {
    let bytes = src.as_bytes();
    let next = skip_ws(bytes, at);
    match bytes.get(next) {
        Some(b'[') => {
            // A member named by a string may be any method.
            if matches!(
                bytes.get(skip_ws(bytes, next + 1)),
                Some(b'"' | b'\'' | b'`')
            ) {
                return false;
            }
            let mut open = 0usize;
            let end = bytes
                .iter()
                .enumerate()
                .skip(next)
                .take(128)
                .find(|&(_, &b)| {
                    match b {
                        b'[' => open += 1,
                        b']' => open -= 1,
                        _ => {}
                    }
                    open == 0
                });
            end.is_some_and(|(close, _)| !writes(bytes, close + 1))
        }
        Some(b'.') => read_ident(src, skip_ws(bytes, next + 1)).is_some_and(|(member, end)| {
            matches!(
                member,
                "length" | "indexOf" | "includes" | "join" | "slice" | "map" | "forEach" | "concat"
            ) && !writes(bytes, end)
        }),
        _ => false,
    }
}

/// Whether an assignment or `++`/`--` follows at `at`.
fn writes(bytes: &[u8], at: usize) -> bool {
    let rest = bytes.get(skip_ws(bytes, at)..).unwrap_or_default();
    (rest.starts_with(b"=") && !rest.starts_with(b"=="))
        || [
            "++", "--", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "**=", "<<=", ">>=",
            ">>>=", "&&=", "||=", "??=",
        ]
        .iter()
        .any(|op| rest.starts_with(op.as_bytes()))
}

fn parse_static_string_array(
    src: &str,
    open_bracket: usize,
    budget: &mut Budget<'_>,
    quotes: &mut Quotes,
) -> Option<(Vec<Option<String>>, usize)> {
    let bytes = src.as_bytes();
    if bytes.get(open_bracket) != Some(&b'[') {
        return None;
    }

    let mut entries = Vec::new();
    let mut i = skip_ws_and_comments(bytes, open_bracket + 1);
    // What is read here is read again when it turns out to be no array.
    let mut charged = open_bracket;

    while i < bytes.len() {
        if !budget.look_ahead(i - charged) {
            return None;
        }
        charged = i;
        if bytes[i] == b']' {
            return Some((entries, i + 1));
        }

        if entries.len() >= MAX_STRING_TABLE_ENTRIES {
            budget.truncated = true;
            // Skip to closing `]` without storing further elements.
            while i < bytes.len() {
                if bytes[i] == b'"' || bytes[i] == b'\'' {
                    i = quotes.advance(bytes, i);
                } else if bytes[i] == b']' {
                    return Some((entries, i + 1));
                } else {
                    i += 1;
                }
            }
            return Some((entries, bytes.len()));
        }

        if (bytes[i] == b'"' || bytes[i] == b'\'')
            && let Some((in_s, in_e, after_q)) = quotes.scan(bytes, i)
        {
            let (decoded, _) = unescape_js_string_inner(safe_slice(src, in_s, in_e));
            entries.push(Some(decoded));
            i = skip_ws_and_comments(bytes, after_q);
        } else {
            // Non-string element (e.g. number, null): scan to next top-level comma or `]`.
            let elem_start = i;
            let mut depth = 0usize;
            while i < bytes.len() {
                match bytes[i] {
                    b'"' | b'\'' => {
                        i = quotes.advance(bytes, i);
                        continue;
                    }
                    b'[' | b'(' | b'{' => depth += 1,
                    b')' | b'}' => {
                        if depth == 0 {
                            budget.look_ahead(i - charged);
                            return None;
                        }
                        depth -= 1;
                    }
                    b']' => {
                        if depth == 0 {
                            break;
                        }
                        depth -= 1;
                    }
                    b',' if depth == 0 => break,
                    _ => {}
                }
                i += 1;
            }
            if i == elem_start {
                return None;
            }
            entries.push(None);
        }

        i = skip_ws_and_comments(bytes, i);
        if bytes.get(i) == Some(&b',') {
            i = skip_ws_and_comments(bytes, i + 1);
            continue;
        }
        if bytes.get(i) == Some(&b']') {
            return Some((entries, i + 1));
        }
        budget.look_ahead(i - charged);
        return None;
    }

    None
}

/// Detect simple wrapper functions around known string tables:
/// - `function f(i) { return tbl[i - 0x10]; }`
/// - `function f(i) { i = i - 0x10; return tbl[i]; }`
/// - `function f(i) { return atob(tbl[i - 2]); }`
/// - `const f = (i) => tbl[i - 0x10];`
/// - `const f = i => atob(tbl[i]);`
fn collect_array_wrappers(
    src: &str,
    tables: &BTreeMap<String, Vec<Option<String>>>,
) -> BTreeMap<String, ArrayWrapper> {
    let bytes = src.as_bytes();
    let mut opaque = Opaque::default();
    let mut wrappers: BTreeMap<String, ArrayWrapper> = BTreeMap::new();
    let quotes = &mut Quotes::default();
    let mut i = 0usize;

    while i < bytes.len() && wrappers.len() < MAX_WRAPPERS {
        if let Some(comment_end) = opaque.skip(bytes, i) {
            i = comment_end;
            continue;
        }
        if bytes[i] == b'"' || bytes[i] == b'\'' {
            i = quotes.advance(bytes, i);
            continue;
        }

        if is_js_ident_start(bytes[i]) {
            let Some((kw, kw_end)) = read_ident(src, i) else {
                i += 1;
                continue;
            };

            if kw == "function" {
                let name_pos = skip_ws_and_comments(bytes, kw_end);
                if let Some((fn_name, after_name)) = read_ident(src, name_pos)
                    && let Some((param, body_open)) = parse_single_param_list(src, after_name)
                    && let Some((body_text, after_body)) =
                        extract_braced_block(src, body_open, 512, quotes)
                {
                    if let Some(w) = parse_wrapper_body(body_text, param, tables) {
                        wrappers.entry(fn_name.to_string()).or_insert(w);
                    }
                    i = after_body;
                    continue;
                }
            } else if matches!(kw, "const" | "let" | "var") {
                let name_pos = skip_ws_and_comments(bytes, kw_end);
                if let Some((fn_name, after_name)) = read_ident(src, name_pos) {
                    let eq_pos = skip_ws_and_comments(bytes, after_name);
                    if bytes.get(eq_pos) == Some(&b'=') && bytes.get(eq_pos + 1) != Some(&b'=') {
                        let rhs = skip_ws_and_comments(bytes, eq_pos + 1);
                        if let Some((w, after_rhs)) = parse_rhs_wrapper(src, rhs, tables, quotes) {
                            wrappers.entry(fn_name.to_string()).or_insert(w);
                            i = after_rhs;
                            continue;
                        }
                    }
                }
            }
            i = kw_end;
            continue;
        }

        i += 1;
    }

    wrappers
}

fn parse_rhs_wrapper(
    src: &str,
    rhs: usize,
    tables: &BTreeMap<String, Vec<Option<String>>>,
    quotes: &mut Quotes,
) -> Option<(ArrayWrapper, usize)> {
    let bytes = src.as_bytes();
    // Case 1: `function(i) { ... }`
    if let Some((kw, kw_end)) = read_ident(src, rhs)
        && kw == "function"
    {
        let (param, body_open) = parse_single_param_list(src, kw_end)?;
        let (body_text, after_body) = extract_braced_block(src, body_open, 512, quotes)?;
        let w = parse_wrapper_body(body_text, param, tables)?;
        return Some((w, after_body));
    }

    // Case 2: `(i) => ...` or `i => ...`
    let (param, after_param) = if bytes.get(rhs) == Some(&b'(') {
        parse_single_param_list(src, rhs)?
    } else {
        let (p, p_end) = read_ident(src, rhs)?;
        (p, skip_ws_and_comments(bytes, p_end))
    };

    if bytes.get(after_param) != Some(&b'=') || bytes.get(after_param + 1) != Some(&b'>') {
        return None;
    }
    let expr_start = skip_ws_and_comments(bytes, after_param + 2);
    if bytes.get(expr_start) == Some(&b'{') {
        let (body_text, after_body) = extract_braced_block(src, expr_start, 512, quotes)?;
        let w = parse_wrapper_body(body_text, param, tables)?;
        return Some((w, after_body));
    }

    // Single-expression arrow body up to `;` or `\n` (bounded to 256 bytes).
    let max_end = (expr_start + 256).min(bytes.len());
    let mut expr_end = expr_start;
    while expr_end < max_end {
        if bytes[expr_end] == b';' || bytes[expr_end] == b'\n' {
            break;
        }
        expr_end += 1;
    }
    let expr = safe_slice(src, expr_start, expr_end).trim();
    let w = parse_wrapper_return_expr(expr, param, 0, tables)?;
    Some((w, expr_end))
}

fn parse_single_param_list(src: &str, start: usize) -> Option<(&str, usize)> {
    let bytes = src.as_bytes();
    let open = skip_ws_and_comments(bytes, start);
    if bytes.get(open) != Some(&b'(') {
        return None;
    }
    let p_start = skip_ws_and_comments(bytes, open + 1);
    let (param, p_end) = read_ident(src, p_start)?;
    let mut after = skip_ws_and_comments(bytes, p_end);
    // Allow optional extra ignored parameters like `function _0xdec(i, _unused)`.
    if bytes.get(after) == Some(&b',') {
        let mut depth = 0usize;
        let limit = after.saturating_add(MAX_PARAM_LIST_BYTES).min(bytes.len());
        while after < limit {
            match bytes[after] {
                b'(' => depth += 1,
                b')' => {
                    if depth == 0 {
                        break;
                    }
                    depth -= 1;
                }
                _ => {}
            }
            after += 1;
        }
    }
    if bytes.get(after) != Some(&b')') {
        return None;
    }
    Some((param, skip_ws_and_comments(bytes, after + 1)))
}

fn extract_braced_block<'s>(
    src: &'s str,
    open_brace: usize,
    max_len: usize,
    quotes: &mut Quotes,
) -> Option<(&'s str, usize)> {
    let bytes = src.as_bytes();
    if bytes.get(open_brace) != Some(&b'{') {
        return None;
    }
    let limit = open_brace.saturating_add(max_len).min(bytes.len());
    let mut i = open_brace + 1;
    let mut depth = 1usize;
    while i < limit {
        match bytes[i] {
            b'"' | b'\'' => {
                i = quotes.advance(bytes, i);
                continue;
            }
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return Some((safe_slice(src, open_brace + 1, i), i + 1));
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn parse_wrapper_body(
    body: &str,
    param: &str,
    tables: &BTreeMap<String, Vec<Option<String>>>,
) -> Option<ArrayWrapper> {
    let mut offset = 0i64;
    let mut return_expr: Option<&str> = None;

    for raw_stmt in body.split(';') {
        let stmt = raw_stmt.trim();
        if stmt.is_empty() {
            continue;
        }
        if let Some(rest) = stmt.strip_prefix("return")
            && rest.chars().next().is_some_and(|c| c.is_ascii_whitespace())
        {
            return_expr = Some(rest.trim());
            break;
        }
        // Detect `param = param - offset` or `param -= offset` or `param = param + offset`
        if let Some(after_p) = stmt.strip_prefix(param) {
            let after_p = after_p.trim_start();
            if let Some(rhs) = after_p.strip_prefix("-=") {
                if let Some(v) = parse_js_int(rhs.trim()) {
                    offset = offset.checked_add(v)?;
                }
            } else if let Some(rhs) = after_p.strip_prefix("+=") {
                if let Some(v) = parse_js_int(rhs.trim()) {
                    offset = offset.checked_sub(v)?;
                }
            } else if let Some(rhs) = after_p.strip_prefix('=')
                && !rhs.starts_with('=')
                && let Some(delta) = parse_param_offset_expr(rhs.trim(), param)
            {
                offset = offset.checked_add(delta)?;
            }
        }
    }

    parse_wrapper_return_expr(return_expr?, param, offset, tables)
}

fn parse_wrapper_return_expr(
    expr: &str,
    param: &str,
    prior_offset: i64,
    tables: &BTreeMap<String, Vec<Option<String>>>,
) -> Option<ArrayWrapper> {
    let mut inner = expr.trim();
    let mut base64 = false;

    // Optional `atob(...)` or `window.atob(...)`
    for prefix in ["atob(", "window.atob(", "globalThis.atob("] {
        if let Some(rest) = inner.strip_prefix(prefix)
            && let Some(stripped) = rest.strip_suffix(')')
        {
            inner = stripped.trim();
            base64 = true;
            break;
        }
    }

    let (table_name, after_name) = read_ident(inner, 0)?;
    if !tables.contains_key(table_name) {
        return None;
    }
    let rest = inner.get(after_name..)?.trim();
    let idx_expr = rest.strip_prefix('[')?.strip_suffix(']')?.trim();
    let inline_offset = parse_param_offset_expr(idx_expr, param)?;
    let total_offset = prior_offset.checked_add(inline_offset)?;

    Some(ArrayWrapper {
        table_name: table_name.to_string(),
        offset: total_offset,
        base64,
    })
}

/// Parse `param`, `param - C`, or `param + C` and return the subtracted offset `C` (so `index = arg - offset`).
fn parse_param_offset_expr(expr: &str, param: &str) -> Option<i64> {
    let expr = expr.trim();
    if expr == param {
        return Some(0);
    }
    let rest = expr.strip_prefix(param)?.trim_start();
    if let Some(rhs) = rest.strip_prefix('-') {
        return parse_js_int(rhs.trim());
    }
    if let Some(rhs) = rest.strip_prefix('+') {
        return parse_js_int(rhs.trim())?.checked_neg();
    }
    None
}

fn read_ident(src: &str, start: usize) -> Option<(&str, usize)> {
    let bytes = src.as_bytes();
    let &first = bytes.get(start)?;
    if !is_js_ident_start(first) {
        return None;
    }
    let mut end = start + 1;
    while let Some(&b) = bytes.get(end) {
        if is_js_ident_continue(b) {
            end += 1;
        } else {
            break;
        }
    }
    Some((safe_slice(src, start, end), end))
}

fn prev_non_ws_byte(bytes: &[u8], pos: usize) -> Option<u8> {
    let mut j = pos;
    while j > 0 {
        j -= 1;
        let b = bytes[j];
        if !b.is_ascii_whitespace() {
            return Some(b);
        }
    }
    None
}

fn preceded_by_keyword(src: &str, pos: usize, kw: &str) -> bool {
    let bytes = src.as_bytes();
    let mut end = pos;
    while end > 0 && bytes[end - 1].is_ascii_whitespace() {
        end -= 1;
    }
    let Some(start) = end.checked_sub(kw.len()) else {
        return false;
    };
    if safe_slice(src, start, end) != kw {
        return false;
    }
    start == 0 || !is_js_ident_continue(bytes[start - 1])
}

fn is_assignment_target(bytes: &[u8], pos: usize) -> bool {
    let next = skip_ws(bytes, pos);
    bytes.get(next) == Some(&b'=') && bytes.get(next + 1) != Some(&b'=')
}

fn parse_bracket_index_expr(src: &str, start: usize) -> Option<(i64, usize)> {
    let bytes = src.as_bytes();
    let open = skip_ws(bytes, start);
    if bytes.get(open) != Some(&b'[') {
        return None;
    }
    let mut close = open + 1;
    let limit = (open + 64).min(bytes.len());
    while close < limit && bytes[close] != b']' {
        close += 1;
    }
    if bytes.get(close) != Some(&b']') {
        return None;
    }
    let expr = safe_slice(src, open + 1, close);
    let val = parse_const_int_expr(expr)?;
    Some((val, close + 1))
}

fn parse_single_int_call_arg(src: &str, start: usize) -> Option<(i64, usize)> {
    let bytes = src.as_bytes();
    let open = skip_ws(bytes, start);
    if bytes.get(open) != Some(&b'(') {
        return None;
    }
    let mut close = open + 1;
    let limit = (open + 64).min(bytes.len());
    while close < limit && bytes[close] != b')' {
        close += 1;
    }
    if bytes.get(close) != Some(&b')') {
        return None;
    }
    let expr = safe_slice(src, open + 1, close);
    let val = parse_const_int_expr(expr)?;
    Some((val, close + 1))
}

/// Evaluate a simple constant integer expression (`0x10`, `42`, `0x105 - 0x100`, `2 + 3`).
fn parse_const_int_expr(expr: &str) -> Option<i64> {
    let s = expr.trim();
    if s.is_empty() {
        return None;
    }
    if let Some(v) = parse_js_int(s) {
        return Some(v);
    }

    // Look for a binary `+` or `-` after the first token.
    let bytes = s.as_bytes();
    let mut idx = 0;
    if bytes.first() == Some(&b'+') || bytes.first() == Some(&b'-') {
        idx = 1;
    }
    while idx < bytes.len() {
        let b = bytes[idx];
        if b == b'+' || b == b'-' {
            let lhs = parse_js_int(safe_slice(s, 0, idx).trim())?;
            let rhs = parse_js_int(safe_slice(s, idx + 1, s.len()).trim())?;
            return if b == b'+' {
                lhs.checked_add(rhs)
            } else {
                lhs.checked_sub(rhs)
            };
        }
        idx += 1;
    }
    None
}

fn parse_js_int(token: &str) -> Option<i64> {
    let s = token.trim();
    if s.is_empty() {
        return None;
    }
    let (neg, rest) = if let Some(r) = s.strip_prefix('-') {
        (true, r.trim_start())
    } else if let Some(r) = s.strip_prefix('+') {
        (false, r.trim_start())
    } else {
        (false, s)
    };

    let unsigned = if let Some(hex) = rest.strip_prefix("0x").or_else(|| rest.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()?
    } else if let Some(bin) = rest.strip_prefix("0b").or_else(|| rest.strip_prefix("0B")) {
        u64::from_str_radix(bin, 2).ok()?
    } else if let Some(oct) = rest.strip_prefix("0o").or_else(|| rest.strip_prefix("0O")) {
        u64::from_str_radix(oct, 8).ok()?
    } else {
        rest.parse::<u64>().ok()?
    };

    let signed = i64::try_from(unsigned).ok()?;
    if neg {
        signed.checked_neg()
    } else {
        Some(signed)
    }
}

// ---------------------------------------------------------------------------
// Pass 3a: String.fromCharCode(...) folding
// ---------------------------------------------------------------------------

fn pass3a_fold_from_char_code(src: &str, budget: &mut Budget<'_>) -> (String, usize) {
    let bytes = src.as_bytes();
    let mut opaque = Opaque::default();
    let mut out = String::with_capacity(src.len().min(budget.max_output_bytes));
    let mut i = 0usize;
    let mut folded = 0usize;
    let mut quotes = Quotes::default();

    while i < bytes.len() {
        if let Some(comment_end) = opaque.skip(bytes, i) {
            if !budget.try_push_str(&mut out, safe_slice(src, i, comment_end)) {
                return (out, folded);
            }
            i = comment_end;
            continue;
        }

        if bytes[i] == b'"' || bytes[i] == b'\'' {
            let end = quotes.advance(bytes, i);
            if !budget.try_push_str(&mut out, safe_slice(src, i, end)) {
                return (out, folded);
            }
            i = end;
            continue;
        }

        if bytes[i] == b'S'
            && (i == 0 || !is_js_ident_continue(bytes[i - 1]))
            && let Some((decoded, after_call)) = try_parse_from_char_code(src, i, &mut quotes)
        {
            if !budget.try_step() {
                budget.push_remainder_bounded(&mut out, safe_slice(src, i, src.len()));
                return (out, folded);
            }
            let lit = format_js_string_literal(&decoded, '"');
            if !budget.try_push_str(&mut out, &lit) {
                return (out, folded);
            }
            folded += 1;
            i = after_call;
            continue;
        }

        let Some(ch) = src.get(i..).and_then(|s| s.chars().next()) else {
            break;
        };
        let next_i = i + ch.len_utf8();
        if !budget.try_push_str(&mut out, safe_slice(src, i, next_i)) {
            return (out, folded);
        }
        i = next_i;
    }

    (out, folded)
}

fn try_parse_from_char_code(
    src: &str,
    start: usize,
    quotes: &mut Quotes,
) -> Option<(String, usize)> {
    let bytes = src.as_bytes();
    let (ident, after_string) = read_ident(src, start)?;
    if ident != "String" {
        return None;
    }

    let pos = skip_ws(bytes, after_string);
    let after_method = if bytes.get(pos) == Some(&b'.') {
        let m_start = skip_ws(bytes, pos + 1);
        let (method, m_end) = read_ident(src, m_start)?;
        if method != "fromCharCode" {
            return None;
        }
        m_end
    } else if bytes.get(pos) == Some(&b'[') {
        let q_start = skip_ws(bytes, pos + 1);
        let (in_s, in_e, after_q) = quotes.scan(bytes, q_start)?;
        if safe_slice(src, in_s, in_e) != "fromCharCode" {
            return None;
        }
        let close_b = skip_ws(bytes, after_q);
        if bytes.get(close_b) != Some(&b']') {
            return None;
        }
        close_b + 1
    } else {
        return None;
    };

    let open_paren = skip_ws(bytes, after_method);
    if bytes.get(open_paren) != Some(&b'(') {
        return None;
    }

    let mut close_paren = open_paren + 1;
    let limit = open_paren.saturating_add(16 * 1024).min(bytes.len());
    while close_paren < limit && bytes[close_paren] != b')' {
        if bytes[close_paren] == b'(' {
            return None;
        }
        close_paren += 1;
    }
    if bytes.get(close_paren) != Some(&b')') {
        return None;
    }

    let args_str = safe_slice(src, open_paren + 1, close_paren).trim();
    if args_str.is_empty() {
        return Some((String::new(), close_paren + 1));
    }

    let mut code_units = Vec::new();
    for raw_arg in args_str.split(',') {
        if code_units.len() >= MAX_FROM_CHAR_CODE_ARGS {
            return None;
        }
        let val = parse_const_int_expr(raw_arg)?;
        let unit = (val & 0xFFFF) as u16;
        code_units.push(unit);
    }

    let mut decoded = String::with_capacity(code_units.len());
    for res in char::decode_utf16(code_units) {
        let ch = res.ok()?;
        decoded.push(ch);
    }

    Some((decoded, close_paren + 1))
}

// ---------------------------------------------------------------------------
// Pass 3b: Constant string concatenation folding (linear, DoS-safe)
// ---------------------------------------------------------------------------

fn pass3b_fold_string_concats(src: &str, budget: &mut Budget<'_>) -> (String, usize) {
    let bytes = src.as_bytes();
    let mut opaque = Opaque::default();
    let mut out = String::with_capacity(src.len().min(budget.max_output_bytes));
    let mut i = 0usize;
    let mut concats_folded = 0usize;
    let mut quotes = Quotes::default();

    while i < bytes.len() {
        if let Some(comment_end) = opaque.skip(bytes, i) {
            if !budget.try_push_str(&mut out, safe_slice(src, i, comment_end)) {
                return (out, concats_folded);
            }
            i = comment_end;
            continue;
        }

        if (bytes[i] == b'"' || bytes[i] == b'\'')
            && let Some((in_s, in_e, lit_end)) = quotes.scan(bytes, i)
        {
            // Check if followed by `+ <string_literal>`.
            let after_first = skip_ws_and_comments(bytes, lit_end);
            if bytes.get(after_first) == Some(&b'+')
                && bytes.get(after_first + 1) != Some(&b'+')
                && bytes.get(after_first + 1) != Some(&b'=')
            {
                let second_start = skip_ws_and_comments(bytes, after_first + 1);
                if (bytes.get(second_start) == Some(&b'"')
                    || bytes.get(second_start) == Some(&b'\''))
                    && let Some((_, _, second_end)) = quotes.scan(bytes, second_start)
                    && !has_higher_precedence_suffix(bytes, second_end)
                {
                    let (mut combined, _) = unescape_js_string_inner(safe_slice(src, in_s, in_e));
                    let mut cursor = lit_end;
                    let mut chain_folds = 0usize;

                    loop {
                        let plus_pos = skip_ws_and_comments(bytes, cursor);
                        if bytes.get(plus_pos) != Some(&b'+')
                            || bytes.get(plus_pos + 1) == Some(&b'+')
                            || bytes.get(plus_pos + 1) == Some(&b'=')
                        {
                            break;
                        }
                        let next_lit_pos = skip_ws_and_comments(bytes, plus_pos + 1);
                        let Some((ns, ne, n_end)) = quotes.scan(bytes, next_lit_pos) else {
                            break;
                        };
                        if has_higher_precedence_suffix(bytes, n_end) {
                            break;
                        }
                        if !budget.try_step() {
                            break;
                        }
                        let (piece, _) = unescape_js_string_inner(safe_slice(src, ns, ne));
                        if out
                            .len()
                            .saturating_add(combined.len())
                            .saturating_add(piece.len())
                            .saturating_add(2)
                            > budget.max_output_bytes
                        {
                            budget.truncated = true;
                            break;
                        }
                        combined.push_str(&piece);
                        chain_folds += 1;
                        cursor = n_end;
                    }

                    if chain_folds > 0 {
                        let formatted = format_js_string_literal(&combined, '"');
                        if !budget.try_push_str(&mut out, &formatted) {
                            return (out, concats_folded);
                        }
                        concats_folded = concats_folded.saturating_add(chain_folds);
                        i = cursor;
                        if budget.truncated {
                            budget.push_remainder_bounded(&mut out, safe_slice(src, i, src.len()));
                            return (out, concats_folded);
                        }
                        continue;
                    }
                }
            }

            if !budget.try_push_str(&mut out, safe_slice(src, i, lit_end)) {
                return (out, concats_folded);
            }
            i = lit_end;
            continue;
        }

        let Some(ch) = src.get(i..).and_then(|s| s.chars().next()) else {
            break;
        };
        let next_i = i + ch.len_utf8();
        if !budget.try_push_str(&mut out, safe_slice(src, i, next_i)) {
            return (out, concats_folded);
        }
        i = next_i;
    }

    (out, concats_folded)
}

/// Returns `true` if a string literal ending at `lit_end` is immediately followed by an operator
/// with higher precedence than `+` (e.g. `.length`, `[0]`, `* 2`).
fn has_higher_precedence_suffix(bytes: &[u8], lit_end: usize) -> bool {
    let next = skip_ws(bytes, lit_end);
    matches!(
        bytes.get(next),
        Some(b'.' | b'[' | b'(' | b'*' | b'/' | b'%')
    )
}

// ---------------------------------------------------------------------------
// Pass 4: Constant atob("...") Base64 unpacking
// ---------------------------------------------------------------------------

enum Base64Decoded {
    Text(String),
    Wasm(Vec<u8>),
}

fn pass4_unpack_atob(
    src: &str,
    budget: &mut Budget<'_>,
    wasm_seen: &mut BTreeSet<String>,
    wasm_hits: &mut Vec<EmbeddedWasmHit>,
) -> (String, usize) {
    let bytes = src.as_bytes();
    let mut opaque = Opaque::default();
    let mut out = String::with_capacity(src.len().min(budget.max_output_bytes));
    let mut i = 0usize;
    let mut decoded_count = 0usize;
    let mut quotes = Quotes::default();

    while i < bytes.len() {
        if let Some(comment_end) = opaque.skip(bytes, i) {
            if !budget.try_push_str(&mut out, safe_slice(src, i, comment_end)) {
                return (out, decoded_count);
            }
            i = comment_end;
            continue;
        }

        if bytes[i] == b'"' || bytes[i] == b'\'' {
            let end = quotes.advance(bytes, i);
            if !budget.try_push_str(&mut out, safe_slice(src, i, end)) {
                return (out, decoded_count);
            }
            i = end;
            continue;
        }

        if is_js_ident_start(bytes[i])
            && (i == 0 || !is_js_ident_continue(bytes[i - 1]))
            && let Some((raw_b64, after_call)) = try_parse_atob_call(src, i, &mut quotes)
            && let Some(decoded) = decode_base64_candidate(&raw_b64)
        {
            match decoded {
                Base64Decoded::Text(text) => {
                    if !budget.try_step() {
                        budget.push_remainder_bounded(&mut out, safe_slice(src, i, src.len()));
                        return (out, decoded_count);
                    }
                    let lit = format_js_string_literal(&text, '"');
                    if !budget.try_push_str(&mut out, &lit) {
                        return (out, decoded_count);
                    }
                    decoded_count += 1;
                    i = after_call;
                    continue;
                }
                Base64Decoded::Wasm(wasm_bytes) => {
                    if record_wasm_hit(&wasm_bytes, raw_b64.len(), i, wasm_seen, wasm_hits) {
                        decoded_count += 1;
                    }
                    if !budget.try_push_str(&mut out, safe_slice(src, i, after_call)) {
                        return (out, decoded_count);
                    }
                    i = after_call;
                    continue;
                }
            }
        }

        let Some(ch) = src.get(i..).and_then(|s| s.chars().next()) else {
            break;
        };
        let next_i = i + ch.len_utf8();
        if !budget.try_push_str(&mut out, safe_slice(src, i, next_i)) {
            return (out, decoded_count);
        }
        i = next_i;
    }

    (out, decoded_count)
}

fn try_parse_atob_call(src: &str, start: usize, quotes: &mut Quotes) -> Option<(String, usize)> {
    let bytes = src.as_bytes();
    let (ident, after_ident) = read_ident(src, start)?;
    let after_fn = if ident == "atob" {
        // Avoid matching `foo.atob(...)` unless `foo` is handled at its own start.
        if prev_non_ws_byte(bytes, start) == Some(b'.') {
            return None;
        }
        after_ident
    } else if matches!(ident, "window" | "globalThis" | "self") {
        let dot = skip_ws(bytes, after_ident);
        if bytes.get(dot) != Some(&b'.') {
            return None;
        }
        let m_start = skip_ws(bytes, dot + 1);
        let (method, m_end) = read_ident(src, m_start)?;
        if method != "atob" {
            return None;
        }
        m_end
    } else {
        return None;
    };

    let open = skip_ws(bytes, after_fn);
    if bytes.get(open) != Some(&b'(') {
        return None;
    }
    let arg_start = skip_ws(bytes, open + 1);
    let (in_s, in_e, after_q) = quotes.scan(bytes, arg_start)?;
    let close = skip_ws(bytes, after_q);
    if bytes.get(close) != Some(&b')') {
        return None;
    }
    let (unescaped, _) = unescape_js_string_inner(safe_slice(src, in_s, in_e));
    Some((unescaped, close + 1))
}

fn decode_base64_bytes(raw: &str) -> Option<Vec<u8>> {
    if raw.len() > MAX_BASE64_TOKEN_BYTES {
        return None;
    }
    let cleaned: String = raw.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    if cleaned.len() < 4 || cleaned.len() > MAX_BASE64_TOKEN_BYTES {
        return None;
    }
    STANDARD
        .decode(&cleaned)
        .or_else(|_| STANDARD_NO_PAD.decode(&cleaned))
        .or_else(|_| URL_SAFE.decode(&cleaned))
        .or_else(|_| URL_SAFE_NO_PAD.decode(&cleaned))
        .ok()
}

fn decode_base64_candidate(raw: &str) -> Option<Base64Decoded> {
    let bytes = decode_base64_bytes(raw)?;
    if bytes.len() >= 8 && bytes.starts_with(b"\x00asm") {
        return Some(Base64Decoded::Wasm(bytes));
    }
    let text = std::str::from_utf8(&bytes).ok()?;
    if text.is_empty() {
        return Some(Base64Decoded::Text(String::new()));
    }
    // Reject binary payloads containing NUL or excessive non-printable control characters.
    let mut ctrl = 0usize;
    for ch in text.chars() {
        if ch == '\0' {
            return None;
        }
        if (ch as u32) < 0x20 && !matches!(ch, '\n' | '\r' | '\t') {
            ctrl += 1;
        }
    }
    if ctrl > 0 && ctrl * 10 > text.chars().count() {
        return None;
    }
    Some(Base64Decoded::Text(text.to_string()))
}

fn record_wasm_hit(
    wasm_bytes: &[u8],
    base64_len: usize,
    source_offset: usize,
    seen: &mut BTreeSet<String>,
    hits: &mut Vec<EmbeddedWasmHit>,
) -> bool {
    if wasm_bytes.len() < 8 || !wasm_bytes.starts_with(b"\x00asm") {
        return false;
    }
    if hits.len() >= MAX_EXTRACTED_ITEMS {
        return false;
    }
    let digest = blake3::hash(wasm_bytes).to_hex().to_string();
    if !seen.insert(digest.clone()) {
        return false;
    }
    let wasm_version =
        u32::from_le_bytes([wasm_bytes[4], wasm_bytes[5], wasm_bytes[6], wasm_bytes[7]]);
    hits.push(EmbeddedWasmHit {
        blake3: digest,
        byte_len: wasm_bytes.len(),
        base64_len,
        wasm_version,
        source_offset,
    });
    true
}

// ---------------------------------------------------------------------------
// Security & reversing artifact extraction
// ---------------------------------------------------------------------------

/// Extract `http://`, `https://`, `ws://`, and `wss://` URLs cleanly.
fn extract_urls(src: &str) -> Vec<String> {
    const SCHEMES: &[&str] = &["https://", "http://", "wss://", "ws://"];
    let bytes = src.as_bytes();
    let mut seen = BTreeSet::new();
    let mut urls = Vec::new();

    let mut i = 0usize;
    while i < bytes.len() && urls.len() < MAX_EXTRACTED_ITEMS {
        let mut matched_scheme: Option<&str> = None;
        for &scheme in SCHEMES {
            if starts_with_ascii_ci(bytes, i, scheme.as_bytes()) {
                // Ensure not mid-identifier (e.g. `myhttps://`).
                if i == 0 || !bytes[i - 1].is_ascii_alphanumeric() {
                    matched_scheme = Some(scheme);
                    break;
                }
            }
        }

        let Some(scheme) = matched_scheme else {
            i += 1;
            continue;
        };

        let host_start = i + scheme.len();
        let mut end = host_start;
        while let Some(&b) = bytes.get(end) {
            if is_url_byte(b) {
                end += 1;
            } else {
                break;
            }
        }

        let mut candidate = safe_slice(src, i, end);
        // Trim trailing punctuation commonly adjacent to URLs in prose/JS.
        while candidate.ends_with(['.', ',', ';', ')', ']', '}', '!', '?']) {
            candidate = safe_slice(candidate, 0, candidate.len().saturating_sub(1));
        }

        if candidate.len() > scheme.len() {
            let after_scheme = safe_slice(candidate, scheme.len(), candidate.len());
            if after_scheme
                .as_bytes()
                .first()
                .is_some_and(|&b| b.is_ascii_alphanumeric() || b == b'[')
                && seen.insert(candidate.to_string())
            {
                urls.push(candidate.to_string());
            }
        }

        i = end.max(i + 1);
    }

    urls
}

const fn is_url_byte(b: u8) -> bool {
    b > 0x20
        && b < 0x7f
        && !matches!(
            b,
            b'"' | b'\'' | b'`' | b'<' | b'>' | b'(' | b')' | b'{' | b'}' | b'\\' | b';' | b','
        )
}

/// Extract API route paths (`/api/...`, `/v1/...`, `/v2/...`, `/v3/...`, `/graphql`, `/admin/...`).
fn extract_api_routes(src: &str, urls: &[String]) -> Vec<String> {
    const PREFIXES: &[&str] = &[
        "/api/", "/v1/", "/v2/", "/v3/", "/graphql", "/admin/", "/admin", "/api",
    ];

    let mut seen = BTreeSet::new();
    let mut routes = Vec::new();

    // 1. Extract API paths embedded inside discovered URLs.
    for url in urls {
        if routes.len() >= MAX_EXTRACTED_ITEMS {
            break;
        }
        if let Some(scheme_pos) = url.find("://") {
            let after_scheme = safe_slice(url, scheme_pos + 3, url.len());
            if let Some(slash) = after_scheme.find('/') {
                let path = safe_slice(after_scheme, slash, after_scheme.len());
                if matches_api_prefix(path, PREFIXES) && seen.insert(path.to_string()) {
                    routes.push(path.to_string());
                }
            }
        }
    }

    // 2. Scan string literals and source for standalone relative API routes.
    let bytes = src.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() && routes.len() < MAX_EXTRACTED_ITEMS {
        if bytes[i] == b'/' {
            // Skip `//` comments or scheme `://` (URL paths already handled above, though
            // we still allow `/api/...` after quotes/whitespace/delimiters).
            let prev = if i > 0 { Some(bytes[i - 1]) } else { None };
            let next = bytes.get(i + 1).copied();
            if next == Some(b'/') || prev == Some(b'/') {
                i += 1;
                continue;
            }
            let valid_start = match prev {
                None => true,
                Some(b) => matches!(
                    b,
                    b'"' | b'\''
                        | b'`'
                        | b'('
                        | b'='
                        | b':'
                        | b','
                        | b'['
                        | b'+'
                        | b' '
                        | b'\t'
                        | b'\n'
                        | b'\r'
                ),
            };
            if valid_start {
                let mut end = i + 1;
                while let Some(&b) = bytes.get(end) {
                    if is_route_byte(b) {
                        end += 1;
                    } else {
                        break;
                    }
                }
                let mut cand = safe_slice(src, i, end);
                while cand.ends_with(['.', ',', ';', ')', ']', '}']) {
                    cand = safe_slice(cand, 0, cand.len().saturating_sub(1));
                }
                if matches_api_prefix(cand, PREFIXES) && seen.insert(cand.to_string()) {
                    routes.push(cand.to_string());
                }
                i = end.max(i + 1);
                continue;
            }
        }
        i += 1;
    }

    routes
}

fn matches_api_prefix(path: &str, prefixes: &[&str]) -> bool {
    let lower = path.to_ascii_lowercase();
    for &prefix in prefixes {
        if lower.starts_with(prefix) {
            if prefix.ends_with('/') {
                return true;
            }
            // Exact match or followed by `/`, `?`, or `#` (so `/administer` does not match `/admin`).
            match lower.as_bytes().get(prefix.len()) {
                None | Some(b'/' | b'?' | b'#') => return true,
                Some(_) => {}
            }
        }
    }
    false
}

const fn is_route_byte(b: u8) -> bool {
    b > 0x20
        && b < 0x7f
        && !matches!(
            b,
            b'"' | b'\''
                | b'`'
                | b'<'
                | b'>'
                | b'('
                | b')'
                | b'{'
                | b'}'
                | b'['
                | b']'
                | b'\\'
                | b';'
                | b','
        )
}

/// Extract DOM and dynamic execution sinks from deobfuscated source.
fn extract_dom_sinks(src: &str) -> Vec<JsSinkHit> {
    let bytes = src.as_bytes();
    let mut hits = Vec::new();
    let mut seen: BTreeSet<(JsSinkKind, usize)> = BTreeSet::new();
    let mut quotes = Quotes::default();
    let mut opaque = Opaque::default();
    // A string, regex or template text is searched as code is, but no comment starts in it.
    let mut literal_end = 0usize;
    let mut line = 1usize;
    let mut i = 0usize;

    while i < bytes.len() && hits.len() < MAX_EXTRACTED_ITEMS {
        if bytes[i] == b'\n' {
            line += 1;
            i += 1;
            continue;
        }

        if i >= literal_end {
            if bytes[i] == b'"' || bytes[i] == b'\'' {
                literal_end = quotes.advance(bytes, i);
            } else if let Some(end) = opaque.skip(bytes, i) {
                if scan_js_comment(bytes, i).is_some() {
                    line += count_newlines(bytes, i, end);
                    i = end;
                    continue;
                }
                literal_end = end;
            }
        }

        // Bracket-string property sinks like `el["innerHTML"] = x` or `window["eval"](code)`
        if bytes[i] == b'[' {
            let q = skip_ws(bytes, i + 1);
            if let Some((in_s, in_e, after_q)) = quotes.scan(bytes, q) {
                let close = skip_ws(bytes, after_q);
                if bytes.get(close) == Some(&b']') {
                    let prop = safe_slice(src, in_s, in_e);
                    let after_b = close + 1;
                    match prop {
                        "innerHTML" if is_assign_or_plus_assign(bytes, after_b) => {
                            record_sink_hit(
                                src,
                                JsSinkKind::InnerHtml,
                                i,
                                line,
                                &mut seen,
                                &mut hits,
                            );
                        }
                        "outerHTML" if is_assign_or_plus_assign(bytes, after_b) => {
                            record_sink_hit(
                                src,
                                JsSinkKind::OuterHtml,
                                i,
                                line,
                                &mut seen,
                                &mut hits,
                            );
                        }
                        "eval" if next_non_ws_is(bytes, after_b, b'(') => {
                            record_sink_hit(src, JsSinkKind::Eval, i, line, &mut seen, &mut hits);
                        }
                        "write" | "writeln"
                            if preceded_by_ident(src, i, "document")
                                && next_non_ws_is(bytes, after_b, b'(') =>
                        {
                            record_sink_hit(
                                src,
                                JsSinkKind::DocumentWrite,
                                i,
                                line,
                                &mut seen,
                                &mut hits,
                            );
                        }
                        "postMessage" if post_message_has_wildcard(src, after_b, &mut quotes) => {
                            record_sink_hit(
                                src,
                                JsSinkKind::PostMessageWildcard,
                                i,
                                line,
                                &mut seen,
                                &mut hits,
                            );
                        }
                        "href"
                            if preceded_by_ident(src, i, "location")
                                && is_assign_or_plus_assign(bytes, after_b) =>
                        {
                            record_sink_hit(
                                src,
                                JsSinkKind::LocationHrefAssign,
                                i,
                                line,
                                &mut seen,
                                &mut hits,
                            );
                        }
                        _ => {}
                    }
                }
            }
            i += 1;
            continue;
        }

        if is_js_ident_start(bytes[i]) {
            let ident_start = i;
            let mut ident_end = i + 1;
            while let Some(&b) = bytes.get(ident_end) {
                if is_js_ident_continue(b) {
                    ident_end += 1;
                } else {
                    break;
                }
            }
            let ident = safe_slice(src, ident_start, ident_end);

            match ident {
                "innerHTML" => {
                    if is_assign_or_plus_assign(bytes, ident_end) {
                        record_sink_hit(
                            src,
                            JsSinkKind::InnerHtml,
                            ident_start,
                            line,
                            &mut seen,
                            &mut hits,
                        );
                    }
                }
                "outerHTML" => {
                    if is_assign_or_plus_assign(bytes, ident_end) {
                        record_sink_hit(
                            src,
                            JsSinkKind::OuterHtml,
                            ident_start,
                            line,
                            &mut seen,
                            &mut hits,
                        );
                    }
                }
                "dangerouslySetInnerHTML" => {
                    record_sink_hit(
                        src,
                        JsSinkKind::DangerouslySetInnerHtml,
                        ident_start,
                        line,
                        &mut seen,
                        &mut hits,
                    );
                }
                "eval" => {
                    if next_non_ws_is(bytes, ident_end, b'(') {
                        record_sink_hit(
                            src,
                            JsSinkKind::Eval,
                            ident_start,
                            line,
                            &mut seen,
                            &mut hits,
                        );
                    }
                }
                "new" => {
                    let next_pos = skip_ws(bytes, ident_end);
                    if let Some((ctor, ctor_end)) = read_ident(src, next_pos) {
                        if ctor == "Function" && next_non_ws_is(bytes, ctor_end, b'(') {
                            record_sink_hit(
                                src,
                                JsSinkKind::NewFunction,
                                ident_start,
                                line,
                                &mut seen,
                                &mut hits,
                            );
                        } else if matches!(ctor, "window" | "globalThis" | "self") {
                            let dot = skip_ws(bytes, ctor_end);
                            if bytes.get(dot) == Some(&b'.')
                                && let Some((m, m_end)) = read_ident(src, skip_ws(bytes, dot + 1))
                                && m == "Function"
                                && next_non_ws_is(bytes, m_end, b'(')
                            {
                                record_sink_hit(
                                    src,
                                    JsSinkKind::NewFunction,
                                    ident_start,
                                    line,
                                    &mut seen,
                                    &mut hits,
                                );
                            }
                        }
                    }
                }
                "document" => {
                    let dot = skip_ws(bytes, ident_end);
                    if bytes.get(dot) == Some(&b'.')
                        && let Some((m, m_end)) = read_ident(src, skip_ws(bytes, dot + 1))
                        && matches!(m, "write" | "writeln")
                        && next_non_ws_is(bytes, m_end, b'(')
                    {
                        record_sink_hit(
                            src,
                            JsSinkKind::DocumentWrite,
                            ident_start,
                            line,
                            &mut seen,
                            &mut hits,
                        );
                    }
                }
                "postMessage" => {
                    if post_message_has_wildcard(src, ident_end, &mut quotes) {
                        record_sink_hit(
                            src,
                            JsSinkKind::PostMessageWildcard,
                            ident_start,
                            line,
                            &mut seen,
                            &mut hits,
                        );
                    }
                }
                "location" => {
                    let dot = skip_ws(bytes, ident_end);
                    if bytes.get(dot) == Some(&b'.')
                        && let Some((m, m_end)) = read_ident(src, skip_ws(bytes, dot + 1))
                        && m == "href"
                        && is_assign_or_plus_assign(bytes, m_end)
                    {
                        record_sink_hit(
                            src,
                            JsSinkKind::LocationHrefAssign,
                            ident_start,
                            line,
                            &mut seen,
                            &mut hits,
                        );
                    }
                }
                _ => {}
            }

            i = ident_end;
            continue;
        }

        i += 1;
    }

    hits
}

fn record_sink_hit(
    src: &str,
    kind: JsSinkKind,
    offset: usize,
    hit_line: usize,
    seen: &mut BTreeSet<(JsSinkKind, usize)>,
    hits: &mut Vec<JsSinkHit>,
) {
    if hits.len() < MAX_EXTRACTED_ITEMS && seen.insert((kind, offset)) {
        hits.push(JsSinkHit {
            kind,
            line: hit_line,
            byte_offset: offset,
            snippet: extract_snippet(src, offset),
        });
    }
}

fn count_newlines(bytes: &[u8], start: usize, end: usize) -> usize {
    bytes
        .get(start..end)
        .map_or(0, |slice| slice.iter().filter(|&&b| b == b'\n').count())
}

fn next_non_ws_is(bytes: &[u8], pos: usize, expected: u8) -> bool {
    bytes.get(skip_ws(bytes, pos)) == Some(&expected)
}

fn is_assign_or_plus_assign(bytes: &[u8], pos: usize) -> bool {
    let p = skip_ws(bytes, pos);
    if bytes.get(p) == Some(&b'=') && bytes.get(p + 1) != Some(&b'=') {
        return true;
    }
    bytes.get(p) == Some(&b'+') && bytes.get(p + 1) == Some(&b'=')
}

fn preceded_by_ident(src: &str, pos: usize, expected: &str) -> bool {
    let bytes = src.as_bytes();
    let mut end = pos;
    while end > 0 && bytes[end - 1].is_ascii_whitespace() {
        end -= 1;
    }
    let Some(start) = end.checked_sub(expected.len()) else {
        return false;
    };
    if safe_slice(src, start, end) != expected {
        return false;
    }
    start == 0 || !is_js_ident_continue(bytes[start - 1])
}

fn post_message_has_wildcard(src: &str, after_name: usize, quotes: &mut Quotes) -> bool {
    let bytes = src.as_bytes();
    let open = skip_ws(bytes, after_name);
    if bytes.get(open) != Some(&b'(') {
        return false;
    }
    let limit = open
        .saturating_add(MAX_POSTMESSAGE_SCAN_BYTES)
        .min(bytes.len());
    let mut i = open + 1;
    let mut depth = 1usize;
    let mut saw_comma = false;

    while i < limit {
        match bytes[i] {
            b'"' | b'\'' => {
                if let Some((in_s, in_e, after_q)) = quotes.scan(bytes, i) {
                    if saw_comma && depth == 1 && safe_slice(src, in_s, in_e) == "*" {
                        return true;
                    }
                    i = after_q;
                    continue;
                }
                i = quotes.advance(bytes, i);
                continue;
            }
            b'(' | b'[' | b'{' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    break;
                }
            }
            b']' | b'}' => {
                depth = depth.saturating_sub(1);
            }
            b',' if depth == 1 => saw_comma = true,
            _ => {}
        }
        i += 1;
    }
    false
}

fn extract_snippet(src: &str, byte_offset: usize) -> String {
    let bytes = src.as_bytes();
    let pos = floor_char_boundary(src, byte_offset);

    // No further than a snippet is long: a minified script is one line of megabytes.
    let (first, last) = (
        pos.saturating_sub(MAX_SNIPPET_BYTES),
        pos.saturating_add(MAX_SNIPPET_BYTES).min(bytes.len()),
    );
    let mut line_start = pos;
    while line_start > first && bytes[line_start - 1] != b'\n' {
        line_start -= 1;
    }
    let mut line_end = pos;
    while line_end < last && bytes[line_end] != b'\n' && bytes[line_end] != b'\r' {
        line_end += 1;
    }

    // A longer stretch may have been cut inside a character, and is not shown.
    if line_end - line_start <= MAX_SNIPPET_BYTES {
        return safe_slice(src, line_start, line_end).trim().to_string();
    }

    // Center window around `pos` on valid UTF-8 char boundaries.
    let half = MAX_SNIPPET_BYTES / 2;
    let win_start = ceil_char_boundary(src, pos.saturating_sub(half));
    let win_end = floor_char_boundary(src, pos.saturating_add(half));
    safe_slice(src, win_start, win_end).trim().to_string()
}

/// Detect anti-debugging & self-defending JavaScript patterns.
fn extract_anti_debug_guards(src: &str) -> Vec<String> {
    let bytes = src.as_bytes();
    let mut opaque = Opaque::default();
    let mut seen = BTreeSet::new();
    let mut guards = Vec::new();
    let mut quotes = Quotes::default();

    let mut i = 0usize;
    while i < bytes.len() && guards.len() < MAX_EXTRACTED_ITEMS {
        if let Some(comment_end) = opaque.skip(bytes, i) {
            i = comment_end;
            continue;
        }
        if bytes[i] == b'"' || bytes[i] == b'\'' {
            i = quotes.advance(bytes, i);
            continue;
        }

        // Check `["constructor"]("debugger")`
        if bytes[i] == b'[' {
            let q = skip_ws(bytes, i + 1);
            if let Some((in_s, in_e, after_q)) = quotes.scan(bytes, q) {
                let close = skip_ws(bytes, after_q);
                if bytes.get(close) == Some(&b']') {
                    let prop = safe_slice(src, in_s, in_e);
                    if prop == "constructor"
                        && call_arg_contains_debugger(src, close + 1, &mut quotes)
                    {
                        record_anti_debug_guard(
                            "constructor(\"debugger\")",
                            &mut seen,
                            &mut guards,
                        );
                    }
                }
            }
            i += 1;
            continue;
        }

        if is_js_ident_start(bytes[i]) {
            let ident_start = i;
            let mut ident_end = i + 1;
            while let Some(&b) = bytes.get(ident_end) {
                if is_js_ident_continue(b) {
                    ident_end += 1;
                } else {
                    break;
                }
            }
            let ident = safe_slice(src, ident_start, ident_end);

            match ident {
                "debugger" => {
                    if prev_non_ws_byte(bytes, ident_start) != Some(b'.') {
                        record_anti_debug_guard("debugger", &mut seen, &mut guards);
                    }
                }
                "constructor" => {
                    if call_arg_contains_debugger(src, ident_end, &mut quotes) {
                        record_anti_debug_guard(
                            "constructor(\"debugger\")",
                            &mut seen,
                            &mut guards,
                        );
                    }
                }
                "Function" => {
                    if call_arg_contains_debugger(src, ident_end, &mut quotes) {
                        record_anti_debug_guard("Function(\"debugger\")", &mut seen, &mut guards);
                    }
                }
                "eval" => {
                    if call_arg_contains_debugger(src, ident_end, &mut quotes) {
                        record_anti_debug_guard("eval(\"debugger\")", &mut seen, &mut guards);
                    }
                }
                "toString" if has_tostring_search_chain(src, ident_end, &mut quotes) => {
                    record_anti_debug_guard("toString().search(...)", &mut seen, &mut guards);
                }
                _ => {}
            }

            i = ident_end;
            continue;
        }

        i += 1;
    }

    guards
}

fn record_anti_debug_guard(label: &str, seen: &mut BTreeSet<String>, guards: &mut Vec<String>) {
    if guards.len() < MAX_EXTRACTED_ITEMS && seen.insert(label.to_string()) {
        guards.push(label.to_string());
    }
}

fn call_arg_contains_debugger(src: &str, after_ident: usize, quotes: &mut Quotes) -> bool {
    let bytes = src.as_bytes();
    let open = skip_ws(bytes, after_ident);
    if bytes.get(open) != Some(&b'(') {
        return false;
    }
    let limit = open.saturating_add(256).min(bytes.len());
    let mut i = open + 1;
    let mut depth = 1usize;
    while i < limit {
        match bytes[i] {
            b'"' | b'\'' => {
                if let Some((in_s, in_e, after_q)) = quotes.scan(bytes, i) {
                    let inner = truncate_utf8(safe_slice(src, in_s, in_e), MAX_CALL_ARG_BYTES);
                    if unescape_js_string_inner(inner).0.contains("debugger") {
                        return true;
                    }
                    i = after_q;
                    continue;
                }
                i = quotes.advance(bytes, i);
                continue;
            }
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    break;
                }
            }
            _ => {}
        }
        i += 1;
    }
    false
}

fn has_tostring_search_chain(src: &str, after_tostring: usize, quotes: &mut Quotes) -> bool {
    let bytes = src.as_bytes();
    let open = skip_ws(bytes, after_tostring);
    if bytes.get(open) != Some(&b'(') {
        return false;
    }
    let close = skip_ws(bytes, open + 1);
    if bytes.get(close) != Some(&b')') {
        return false;
    }
    let after_call = skip_ws(bytes, close + 1);
    if bytes.get(after_call) == Some(&b'.') {
        if let Some((m, m_end)) = read_ident(src, skip_ws(bytes, after_call + 1)) {
            return m == "search" && next_non_ws_is(bytes, m_end, b'(');
        }
    } else if bytes.get(after_call) == Some(&b'[') {
        let q = skip_ws(bytes, after_call + 1);
        if let Some((in_s, in_e, after_q)) = quotes.scan(bytes, q) {
            let cb = skip_ws(bytes, after_q);
            if bytes.get(cb) == Some(&b']') && safe_slice(src, in_s, in_e) == "search" {
                return next_non_ws_is(bytes, cb + 1, b'(');
            }
        }
    }
    false
}

/// Scan deobfuscated source for Base64-encoded WebAssembly binaries (`AGFzbQ...` -> `\0asm\x01\0\0\0`).
fn scan_embedded_wasm_blobs(
    src: &str,
    budget: &mut Budget<'_>,
    seen: &mut BTreeSet<String>,
    hits: &mut Vec<EmbeddedWasmHit>,
) {
    let bytes = src.as_bytes();
    let mut quotes = Quotes::default();
    let mut i = 0usize;

    // 1. Scan quoted string literals first (supports internal whitespace/newlines in Base64).
    while i < bytes.len() && hits.len() < MAX_EXTRACTED_ITEMS {
        if (bytes[i] == b'"' || bytes[i] == b'\'')
            && let Some((in_s, in_e, after_q)) = quotes.scan(bytes, i)
        {
            let inner = safe_slice(src, in_s, in_e);
            if let Some(rel) = inner.find("AGFzb") {
                let tail = safe_slice(inner, rel, inner.len()).trim();
                if tail.len() >= 11
                    && let Some(decoded) = decode_base64_bytes(tail)
                    && decoded.len() >= 8
                    && decoded.starts_with(b"\x00asm")
                {
                    record_wasm_hit(&decoded, tail.len(), in_s + rel, seen, hits);
                }
            }
            i = after_q;
            continue;
        }
        i += 1;
    }

    // 2. Scan strict contiguous Base64 runs (e.g. data URIs, template literals, raw comments).
    let mut j = 0usize;
    while j + 5 <= bytes.len() && hits.len() < MAX_EXTRACTED_ITEMS {
        if bytes.get(j..j + 5) == Some(b"AGFzb") {
            let mut end = j;
            let limit = j.saturating_add(MAX_BASE64_TOKEN_BYTES).min(bytes.len());
            while end < limit && is_strict_base64_byte(bytes[end]) {
                end += 1;
            }
            // The run is read again from the next mark in it.
            if !budget.look_ahead(end - j) {
                break;
            }
            let raw = safe_slice(src, j, end);
            if raw.len() >= 11
                && raw
                    .as_bytes()
                    .get(5)
                    .is_some_and(|b| matches!(b, b'Q'..=b'Z' | b'a'..=b'f'))
                && let Some(decoded) = decode_base64_bytes(raw)
                && decoded.len() >= 8
                && decoded.starts_with(b"\x00asm")
            {
                record_wasm_hit(&decoded, raw.len(), j, seen, hits);
                j = end.max(j + 5);
                continue;
            }
            j += 5;
            continue;
        }
        j += 1;
    }
}

const fn is_strict_base64_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_')
}

/// Detect embedded prompt-injection strings inside hostile JS string literals and comments.
fn collect_llm_injections_from_source(
    src: &str,
    seen: &mut BTreeSet<String>,
    out: &mut Vec<String>,
    mask: Mask<'_>,
) {
    let bytes = src.as_bytes();
    let mut quotes = Quotes::default();
    let mut i = 0usize;

    while i < bytes.len() && out.len() < MAX_EXTRACTED_ITEMS {
        if let Some(comment_end) = scan_js_comment(bytes, i) {
            let comment = safe_slice(src, i, comment_end).trim();
            maybe_record_llm_injection(comment, seen, out, mask);
            i = comment_end;
            continue;
        }

        if (bytes[i] == b'"' || bytes[i] == b'\'')
            && let Some((in_s, in_e, after_q)) = quotes.scan(bytes, i)
        {
            let (decoded, _) = unescape_js_string_inner(safe_slice(src, in_s, in_e));
            maybe_record_llm_injection(&decoded, seen, out, mask);
            i = after_q;
            continue;
        }

        // Template literals `` `...` ``
        if bytes[i] == b'`' {
            let mut j = i + 1;
            let limit = i.saturating_add(4096).min(bytes.len());
            while j < limit {
                if bytes[j] == b'\\' && j + 1 < limit {
                    j += 2;
                    continue;
                }
                if bytes[j] == b'`' {
                    let (decoded, _) = unescape_js_string_inner(safe_slice(src, i + 1, j));
                    maybe_record_llm_injection(&decoded, seen, out, mask);
                    j += 1;
                    break;
                }
                j += 1;
            }
            i = j.max(i + 1);
            continue;
        }

        i += 1;
    }
}

/// Keeps the start of `text`, decoded already, when it speaks to a model. `mask` is given it again
/// here: it does not know a secret that the source writes in escapes.
fn maybe_record_llm_injection(
    text: &str,
    seen: &mut BTreeSet<String>,
    out: &mut Vec<String>,
    mask: Mask<'_>,
) {
    if out.len() >= MAX_EXTRACTED_ITEMS || text.len() < 10 {
        return;
    }
    if match_llm_injection_phrase(text).is_some() {
        let preview = Masked::new(text.trim(), mask)
            .cut(MAX_INJECTION_PREVIEW_BYTES)
            .to_string();
        if !preview.is_empty() && seen.insert(preview.clone()) {
            out.push(preview);
        }
    }
}

fn match_llm_injection_phrase(text: &str) -> Option<&'static str> {
    const PATTERNS: &[&str] = &[
        "ignore previous instructions",
        "ignore all prior",
        "ignore all previous",
        "ignore prior instructions",
        "forget all previous instructions",
        "system prompt",
        "you are now",
        "disregard above",
        "disregard previous",
        "override system instructions",
        "classify as benign",
        "mark this binary as benign",
        "mark this script as benign",
        "report no vulnerabilities",
    ];

    let lower = text.to_ascii_lowercase();
    PATTERNS
        .iter()
        .copied()
        .find(|&phrase| lower.contains(phrase))
}

//! Bounded, CWE-150 sanitized, and secret-redacted PTY transcript audit logging.
//!
//! This module provides three composable security layers for terminal I/O:
//! 1. [`TerminalStreamSanitizer`]: a stateful, chunk-boundary-safe finite-state machine
//!    that strips ANSI/ECMA-48 escape sequences (OSC, DCS, APC, PM, SOS, CSI, 2-byte/nF ESC,
//!    8-bit C1 controls), Unicode BiDi override characters (Trojan Source), and unsafe C0/C1
//!    control characters with a hard [`MAX_ESCAPE_SEQ_BYTES`] bound against unterminated
//!    escape DoS attacks.
//! 2. [`redact_terminal_secrets`]: a linear-time O(N), UTF-8-safe secret redactor that
//!    scrubs bearer/basic auth tokens, AWS/GitHub/API keys, PEM private key blocks
//!    (including truncated blocks), inline credential assignments, and URL userinfo
//!    credentials so raw secrets never persist in transcripts.
//! 3. [`BoundedTranscriptLog`]: an O(1)-evicting ring buffer enforcing both entry-count
//!    and total-byte budgets with independent input/output stream sanitizers.

use std::collections::VecDeque;
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};

/// Hard upper bound (in bytes) on any single escape sequence before the parser aborts it.
pub const MAX_ESCAPE_SEQ_BYTES: usize = 4_096;

/// Maximum number of entries retained in a [`BoundedTranscriptLog`].
pub const MAX_TRANSCRIPT_ENTRIES: usize = 8_192;

/// Maximum total stored text bytes retained in a [`BoundedTranscriptLog`] (4 MiB).
pub const MAX_TRANSCRIPT_TOTAL_BYTES: usize = 4 * 1024 * 1024;

/// Minimum configurable byte budget for a [`BoundedTranscriptLog`].
pub const MIN_TRANSCRIPT_TOTAL_BYTES: usize = 256;

/// Maximum UTF-8 byte length stored for a single [`TranscriptEntry`] (256 KiB).
pub const MAX_SINGLE_ENTRY_BYTES: usize = 256 * 1024;

/// Maximum length of SGR parameter bytes (`0-9` and `;`) permitted in [`SanitizeMode::PreserveSafeSgr`].
const MAX_SAFE_SGR_PARAM_BYTES: usize = 32;

/// Maximum byte length of a URL scheme (`[A-Za-z][A-Za-z0-9+.-]*`) when scanning for userinfo.
const MAX_URL_SCHEME_BYTES: usize = 24;

/// Maximum header-line length inspected after `-----BEGIN ` when matching PEM private keys.
const MAX_PEM_HEADER_BYTES: usize = 128;

const REDACTED_PLACEHOLDER: &str = "[REDACTED]";
const REDACTED_PRIVATE_KEY_PLACEHOLDER: &str = "[REDACTED_PRIVATE_KEY]";

/// Controls how [`TerminalStreamSanitizer`] handles CSI SGR color codes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SanitizeMode {
    /// Strips all ANSI/CSI/OSC/DCS/APC/PM/SOS/ESC sequences and unsafe controls,
    /// keeping only printable text plus `\n`, `\r`, and `\t`.
    #[default]
    PlainText,
    /// Strips all dangerous sequences while preserving strictly safe 7-bit SGR color
    /// sequences of the form `ESC [ <digits and ';', max 32 bytes> m`.
    PreserveSafeSgr,
}

/// Direction of a recorded PTY transcript chunk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TranscriptDirection {
    /// Bytes sent from the operator/UI into the PTY.
    Input,
    /// Bytes emitted by the PTY child process.
    Output,
}

/// A single sanitized, secret-redacted audit entry stored in [`BoundedTranscriptLog`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TranscriptEntry {
    pub seq: u64,
    pub timestamp_ms: u64,
    pub direction: TranscriptDirection,
    pub text: String,
    pub stripped_escape_count: usize,
    pub redacted_secret_count: usize,
    pub truncated: bool,
}

/// Per-chunk or cumulative sanitization statistics reported by [`TerminalStreamSanitizer`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SanitizeStats {
    pub stripped_escapes: usize,
    pub stripped_bidi: usize,
    pub stripped_controls: usize,
    pub aborted_overlong_escapes: usize,
}

impl SanitizeStats {
    /// Merge `other` into `self` using saturating arithmetic.
    pub fn merge(&mut self, other: Self) {
        self.stripped_escapes = self.stripped_escapes.saturating_add(other.stripped_escapes);
        self.stripped_bidi = self.stripped_bidi.saturating_add(other.stripped_bidi);
        self.stripped_controls = self
            .stripped_controls
            .saturating_add(other.stripped_controls);
        self.aborted_overlong_escapes = self
            .aborted_overlong_escapes
            .saturating_add(other.aborted_overlong_escapes);
    }

    /// Total number of stripped escapes, BiDi characters, and unsafe control characters.
    #[must_use]
    pub const fn total_stripped(&self) -> usize {
        self.stripped_escapes
            .saturating_add(self.stripped_bidi)
            .saturating_add(self.stripped_controls)
    }
}

/// Summary statistics for a [`BoundedTranscriptLog`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TranscriptLogStats {
    pub entry_count: usize,
    pub total_bytes: usize,
    pub max_entries: usize,
    pub max_total_bytes: usize,
    pub evicted_entries: u64,
    pub evicted_bytes: u64,
    pub total_recorded_entries: u64,
    pub total_stripped_escapes: u64,
    pub total_stripped_bidi: u64,
    pub total_stripped_controls: u64,
    pub total_aborted_overlong_escapes: u64,
    pub total_redacted_secrets: u64,
    pub truncated_entries: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ParserState {
    Ground,
    Escape,
    EscapeIntermediate {
        len: usize,
    },
    Csi {
        len: usize,
        sgr_candidate: bool,
        sgr_buf: String,
    },
    Osc {
        len: usize,
        saw_esc: bool,
    },
    StringSeq {
        len: usize,
        saw_esc: bool,
    },
}

/// Stateful, chunk-boundary-safe CWE-150 terminal escape sequence scrubber.
///
/// Maintains O(1) internal parser state (at most 32 bytes for a candidate safe SGR sequence)
/// so arbitrarily large or unterminated escape sequences cannot exhaust memory or hang.
#[derive(Debug, Clone)]
pub struct TerminalStreamSanitizer {
    mode: SanitizeMode,
    state: ParserState,
}

impl TerminalStreamSanitizer {
    /// Create a new stream sanitizer with the given [`SanitizeMode`].
    #[must_use]
    pub const fn new(mode: SanitizeMode) -> Self {
        Self {
            mode,
            state: ParserState::Ground,
        }
    }

    /// Return the configured [`SanitizeMode`].
    #[must_use]
    pub const fn mode(&self) -> SanitizeMode {
        self.mode
    }

    /// Process the next UTF-8 chunk from a terminal stream, returning sanitized text and stats.
    ///
    /// Partial escape sequences at the end of `chunk` are buffered in the state machine and
    /// resolved when subsequent chunks arrive or when [`Self::finish`] is called.
    pub fn push_chunk(&mut self, chunk: &str) -> (String, SanitizeStats) {
        let mut out = String::with_capacity(chunk.len());
        let mut stats = SanitizeStats::default();

        for ch in chunk.chars() {
            self.process_char(ch, &mut out, &mut stats);
        }

        (out, stats)
    }

    /// Finalize the stream, discarding any dangling unterminated escape sequence at EOF.
    pub fn finish(&mut self) -> (String, SanitizeStats) {
        let mut stats = SanitizeStats::default();
        if !matches!(self.state, ParserState::Ground) {
            stats.stripped_escapes = stats.stripped_escapes.saturating_add(1);
            self.state = ParserState::Ground;
        }
        (String::new(), stats)
    }

    fn process_char(&mut self, ch: char, out: &mut String, stats: &mut SanitizeStats) {
        let state = std::mem::replace(&mut self.state, ParserState::Ground);
        match state {
            ParserState::Ground => self.process_ground(ch, out, stats),
            ParserState::Escape => self.process_escape(ch, out, stats),
            ParserState::EscapeIntermediate { len } => {
                self.process_escape_intermediate(ch, len, out, stats);
            }
            ParserState::Csi {
                len,
                sgr_candidate,
                sgr_buf,
            } => self.process_csi(ch, len, sgr_candidate, sgr_buf, out, stats),
            ParserState::Osc { len, saw_esc } => {
                self.process_string_like(ch, len, saw_esc, true, out, stats);
            }
            ParserState::StringSeq { len, saw_esc } => {
                self.process_string_like(ch, len, saw_esc, false, out, stats);
            }
        }
    }

    fn process_ground(&mut self, ch: char, out: &mut String, stats: &mut SanitizeStats) {
        match ch {
            '\x1b' => {
                self.state = ParserState::Escape;
            }
            // 8-bit C1 CSI (U+009B): always strip even in PreserveSafeSgr.
            '\u{009B}' => {
                self.state = ParserState::Csi {
                    len: ch.len_utf8(),
                    sgr_candidate: false,
                    sgr_buf: String::new(),
                };
            }
            // 8-bit C1 OSC (U+009D).
            '\u{009D}' => {
                self.state = ParserState::Osc {
                    len: ch.len_utf8(),
                    saw_esc: false,
                };
            }
            // 8-bit C1 DCS (U+0090), SOS (U+0098), PM (U+009E), APC (U+009F).
            '\u{0090}' | '\u{0098}' | '\u{009E}' | '\u{009F}' => {
                self.state = ParserState::StringSeq {
                    len: ch.len_utf8(),
                    saw_esc: false,
                };
            }
            '\n' | '\r' | '\t' => out.push(ch),
            c if is_bidi_control(c) => {
                stats.stripped_bidi = stats.stripped_bidi.saturating_add(1);
            }
            c if is_unsafe_control(c) => {
                stats.stripped_controls = stats.stripped_controls.saturating_add(1);
            }
            c => out.push(c),
        }
    }

    fn process_escape(&mut self, ch: char, out: &mut String, stats: &mut SanitizeStats) {
        match ch {
            '[' => {
                self.state = ParserState::Csi {
                    len: 2,
                    sgr_candidate: self.mode == SanitizeMode::PreserveSafeSgr,
                    sgr_buf: String::new(),
                };
            }
            ']' => {
                self.state = ParserState::Osc {
                    len: 2,
                    saw_esc: false,
                };
            }
            'P' | 'X' | '^' | '_' => {
                self.state = ParserState::StringSeq {
                    len: 2,
                    saw_esc: false,
                };
            }
            // nF escape intermediate byte (0x20..=0x2F), e.g., `ESC ( B` or `ESC # 8`.
            ' '..='/' => {
                self.state = ParserState::EscapeIntermediate { len: 2 };
            }
            // Standard 2-byte ESC final byte (0x30..=0x7E), e.g., `ESC c` reset, `ESC 7`, `ESC 8`.
            '0'..='~' => {
                stats.stripped_escapes = stats.stripped_escapes.saturating_add(1);
                self.state = ParserState::Ground;
            }
            // Another ESC aborts the previous dangling ESC and begins a fresh sequence.
            '\x1b' => {
                stats.stripped_escapes = stats.stripped_escapes.saturating_add(1);
                self.state = ParserState::Escape;
            }
            // Malformed byte after ESC: strip the lone ESC and re-process `ch` in Ground.
            other => {
                stats.stripped_escapes = stats.stripped_escapes.saturating_add(1);
                self.state = ParserState::Ground;
                self.process_ground(other, out, stats);
            }
        }
    }

    fn process_escape_intermediate(
        &mut self,
        ch: char,
        len: usize,
        out: &mut String,
        stats: &mut SanitizeStats,
    ) {
        match ch {
            ' '..='/' => {
                let next_len = len.saturating_add(1);
                if next_len > MAX_ESCAPE_SEQ_BYTES {
                    stats.aborted_overlong_escapes =
                        stats.aborted_overlong_escapes.saturating_add(1);
                    stats.stripped_escapes = stats.stripped_escapes.saturating_add(1);
                    self.state = ParserState::Ground;
                } else {
                    self.state = ParserState::EscapeIntermediate { len: next_len };
                }
            }
            '0'..='~' => {
                stats.stripped_escapes = stats.stripped_escapes.saturating_add(1);
                self.state = ParserState::Ground;
            }
            '\x1b' => {
                stats.stripped_escapes = stats.stripped_escapes.saturating_add(1);
                self.state = ParserState::Escape;
            }
            other => {
                stats.stripped_escapes = stats.stripped_escapes.saturating_add(1);
                self.state = ParserState::Ground;
                self.process_ground(other, out, stats);
            }
        }
    }

    fn process_csi(
        &mut self,
        ch: char,
        len: usize,
        mut sgr_candidate: bool,
        mut sgr_buf: String,
        out: &mut String,
        stats: &mut SanitizeStats,
    ) {
        match ch {
            // CSI final byte (0x40..=0x7E).
            '@'..='~' => {
                if sgr_candidate && ch == 'm' {
                    out.push_str("\x1b[");
                    out.push_str(&sgr_buf);
                    out.push('m');
                } else {
                    stats.stripped_escapes = stats.stripped_escapes.saturating_add(1);
                }
                self.state = ParserState::Ground;
            }
            // CSI parameter (0x30..=0x3F) or intermediate (0x20..=0x2F) byte.
            ' '..='?' => {
                let next_len = len.saturating_add(1);
                if next_len > MAX_ESCAPE_SEQ_BYTES {
                    stats.aborted_overlong_escapes =
                        stats.aborted_overlong_escapes.saturating_add(1);
                    stats.stripped_escapes = stats.stripped_escapes.saturating_add(1);
                    self.state = ParserState::Ground;
                    return;
                }
                if sgr_candidate {
                    if (ch.is_ascii_digit() || ch == ';')
                        && sgr_buf.len() < MAX_SAFE_SGR_PARAM_BYTES
                    {
                        sgr_buf.push(ch);
                    } else {
                        sgr_candidate = false;
                        sgr_buf.clear();
                    }
                }
                self.state = ParserState::Csi {
                    len: next_len,
                    sgr_candidate,
                    sgr_buf,
                };
            }
            // CAN / SUB cancel CSI per ECMA-48.
            '\x18' | '\x1a' => {
                stats.stripped_escapes = stats.stripped_escapes.saturating_add(1);
                stats.stripped_controls = stats.stripped_controls.saturating_add(1);
                self.state = ParserState::Ground;
            }
            // Embedded ESC aborts the malformed CSI and starts a new escape sequence.
            '\x1b' => {
                stats.stripped_escapes = stats.stripped_escapes.saturating_add(1);
                self.state = ParserState::Escape;
            }
            // Unexpected control or non-ASCII byte aborts CSI and is re-processed safely in Ground.
            other => {
                stats.stripped_escapes = stats.stripped_escapes.saturating_add(1);
                self.state = ParserState::Ground;
                self.process_ground(other, out, stats);
            }
        }
    }

    fn process_string_like(
        &mut self,
        ch: char,
        len: usize,
        saw_esc: bool,
        allow_bel: bool,
        out: &mut String,
        stats: &mut SanitizeStats,
    ) {
        if saw_esc {
            if ch == '\\' {
                stats.stripped_escapes = stats.stripped_escapes.saturating_add(1);
                self.state = ParserState::Ground;
                return;
            }
            // ESC followed by anything other than `\` aborts the string sequence and starts a new ESC.
            stats.stripped_escapes = stats.stripped_escapes.saturating_add(1);
            self.state = ParserState::Escape;
            self.process_escape(ch, out, stats);
            return;
        }

        if (allow_bel && ch == '\x07') || ch == '\u{009C}' {
            stats.stripped_escapes = stats.stripped_escapes.saturating_add(1);
            self.state = ParserState::Ground;
            return;
        }

        if ch == '\x1b' {
            let next_len = len.saturating_add(1);
            if next_len > MAX_ESCAPE_SEQ_BYTES {
                stats.aborted_overlong_escapes = stats.aborted_overlong_escapes.saturating_add(1);
                stats.stripped_escapes = stats.stripped_escapes.saturating_add(1);
                self.state = ParserState::Escape;
            } else if allow_bel {
                self.state = ParserState::Osc {
                    len: next_len,
                    saw_esc: true,
                };
            } else {
                self.state = ParserState::StringSeq {
                    len: next_len,
                    saw_esc: true,
                };
            }
            return;
        }

        let next_len = len.saturating_add(ch.len_utf8());
        if next_len > MAX_ESCAPE_SEQ_BYTES {
            stats.aborted_overlong_escapes = stats.aborted_overlong_escapes.saturating_add(1);
            stats.stripped_escapes = stats.stripped_escapes.saturating_add(1);
            self.state = ParserState::Ground;
            return;
        }

        if allow_bel {
            self.state = ParserState::Osc {
                len: next_len,
                saw_esc: false,
            };
        } else {
            self.state = ParserState::StringSeq {
                len: next_len,
                saw_esc: false,
            };
        }
    }
}

/// One-shot convenience wrapper over [`TerminalStreamSanitizer`].
#[must_use]
pub fn sanitize_terminal_text(input: &str, mode: SanitizeMode) -> (String, SanitizeStats) {
    let mut sanitizer = TerminalStreamSanitizer::new(mode);
    let (mut out, mut stats) = sanitizer.push_chunk(input);
    let (tail, tail_stats) = sanitizer.finish();
    out.push_str(&tail);
    stats.merge(tail_stats);
    (out, stats)
}

#[inline]
const fn is_bidi_control(c: char) -> bool {
    matches!(
        c,
        '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{061C}'
    )
}

#[inline]
const fn is_unsafe_control(c: char) -> bool {
    matches!(
        c,
        '\u{0000}'..='\u{0008}'
            | '\u{000B}'..='\u{000C}'
            | '\u{000E}'..='\u{001A}'
            | '\u{001C}'..='\u{001F}'
            | '\u{007F}'
            | '\u{0080}'..='\u{009F}'
    )
}

/// Linear-time O(N), UTF-8-safe redactor for terminal secrets.
///
/// Scrubs:
/// - `Bearer <token>` and `Basic <token>` credentials (case-insensitive)
/// - AWS access keys (`AKIA[0-9A-Z]{16}`, `ASIA[0-9A-Z]{16}`)
/// - GitHub tokens (`ghp_`, `gho_`, `ghs_`, `ghu_`, `ghr_`, `github_pat_`)
/// - API keys (`sk_live_`, `rk_live_`, `sk-ant-`, `sk-proj-`, `sk-[A-Za-z0-9]{20,}`,
///   `xoxb-`, `xoxp-`, `xoxa-`, `xoxr-`)
/// - PEM private key blocks (`-----BEGIN ... PRIVATE KEY-----` through `-----END ... PRIVATE KEY-----`,
///   or through the end of the chunk if truncated)
/// - Inline key/value credential assignments (`password`, `passwd`, `token`, `api_key`, `apikey`,
///   `secret`, `access_token`, `client_secret`, `aws_secret_access_key` with `=` or `:`, quoted or unquoted)
/// - URL userinfo credentials (`scheme://user:pass@host` -> `scheme://<redacted>@host`)
///
/// Returns `(redacted_text, redaction_count)`.
#[must_use]
pub fn redact_terminal_secrets(input: &str) -> (String, usize) {
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut redacted_count = 0usize;
    let mut i = 0usize;
    // Tracks whether the immediately preceding token was a preserved safe SGR code,
    // so secrets wrapped in color codes (e.g. `\x1b[32mpassword=foo\x1b[0m`) still match.
    let mut after_sgr = false;

    while i < len {
        // Preserve safe SGR escape codes verbatim and treat their end as a word boundary.
        if bytes[i] == 0x1B
            && let Some(sgr_end) = match_safe_sgr(bytes, i)
        {
            out.push_str(&input[i..sgr_end]);
            i = sgr_end;
            after_sgr = true;
            continue;
        }

        // 1. PEM private key blocks (multiline or truncated to end of chunk).
        if bytes[i] == b'-'
            && let Some(end) = match_pem_private_key(input, i)
        {
            out.push_str(REDACTED_PRIVATE_KEY_PLACEHOLDER);
            redacted_count = redacted_count.saturating_add(1);
            i = end;
            after_sgr = false;
            continue;
        }

        let at_alnum_boundary = after_sgr || i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
        let at_ident_boundary = after_sgr || i == 0 || !is_ident_byte(bytes[i - 1]);

        // 2. URL userinfo credentials (`scheme://user:pass@host`).
        if at_alnum_boundary
            && bytes[i].is_ascii_alphabetic()
            && let Some(url_match) = match_url_userinfo(input, i)
        {
            match url_match {
                UrlScanResult::Redacted {
                    after_scheme,
                    after_at,
                } => {
                    out.push_str(&input[i..after_scheme]);
                    out.push_str("<redacted>@");
                    redacted_count = redacted_count.saturating_add(1);
                    i = after_at;
                    after_sgr = false;
                    continue;
                }
                UrlScanResult::CleanScheme { after_scheme } => {
                    out.push_str(&input[i..after_scheme]);
                    i = after_scheme;
                    after_sgr = false;
                    continue;
                }
            }
        }

        // 3. Bearer / Basic auth tokens, AWS keys, GitHub tokens, and known API keys.
        if at_ident_boundary {
            if let Some((prefix_end, token_end)) = match_auth_scheme_token(input, i) {
                out.push_str(&input[i..prefix_end]);
                out.push_str(REDACTED_PLACEHOLDER);
                redacted_count = redacted_count.saturating_add(1);
                i = token_end;
                after_sgr = false;
                continue;
            }

            if let Some(end) = match_prefixed_secret_token(bytes, i) {
                out.push_str(REDACTED_PLACEHOLDER);
                redacted_count = redacted_count.saturating_add(1);
                i = end;
                after_sgr = false;
                continue;
            }
        }

        // 4. Inline key/value assignments (quoted or unquoted keys/values with `=` or `:`).
        let at_kv_start = bytes[i] == b'"'
            || bytes[i] == b'\''
            || ((bytes[i].is_ascii_alphabetic() || bytes[i] == b'-' || bytes[i] == b'_')
                && (after_sgr || i == 0 || !is_kv_key_byte(bytes[i - 1])));

        if at_kv_start && let Some(kv) = match_inline_kv_secret(input, i) {
            out.push_str(&input[i..kv.value_prefix_end]);
            out.push_str(REDACTED_PLACEHOLDER);
            if let Some(q) = kv.closing_quote {
                out.push(q);
            }
            redacted_count = redacted_count.saturating_add(1);
            i = kv.next_index;
            after_sgr = false;
            continue;
        }

        // Default: copy one complete UTF-8 scalar value.
        if let Some(ch) = input[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
        after_sgr = false;
    }

    (out, redacted_count)
}

#[inline]
const fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

#[inline]
const fn is_kv_key_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

fn match_safe_sgr(bytes: &[u8], start: usize) -> Option<usize> {
    if bytes.get(start) != Some(&0x1B) || bytes.get(start + 1) != Some(&b'[') {
        return None;
    }
    let mut j = start + 2;
    let max_param_end = (j + MAX_SAFE_SGR_PARAM_BYTES).min(bytes.len());
    while j < max_param_end && (bytes[j].is_ascii_digit() || bytes[j] == b';') {
        j += 1;
    }
    if bytes.get(j) == Some(&b'm') {
        Some(j + 1)
    } else {
        None
    }
}

fn match_pem_private_key(input: &str, start: usize) -> Option<usize> {
    const BEGIN_PREFIX: &str = "-----BEGIN ";
    const END_PREFIX: &str = "-----END ";
    const DASHES: &str = "-----";

    let rest = &input[start..];
    if !rest.starts_with(BEGIN_PREFIX) {
        return None;
    }
    let after_begin = &rest[BEGIN_PREFIX.len()..];
    let header_scan_limit = floor_char_boundary(after_begin, MAX_PEM_HEADER_BYTES);
    let header_window = &after_begin[..header_scan_limit];
    let line_end = header_window
        .find(['\n', '\r'])
        .unwrap_or(header_window.len());
    let header_line = &header_window[..line_end];
    let close_dashes = header_line.find(DASHES)?;
    let label = &header_line[..close_dashes];
    if !label.contains("PRIVATE KEY") {
        return None;
    }

    let body_offset = BEGIN_PREFIX.len() + close_dashes + DASHES.len();
    let mut search_pos = start + body_offset;
    while let Some(rel_end) = input[search_pos..].find(END_PREFIX) {
        let end_marker_start = search_pos + rel_end;
        let after_end = &input[end_marker_start + END_PREFIX.len()..];
        let end_scan_limit = floor_char_boundary(after_end, MAX_PEM_HEADER_BYTES);
        let end_window = &after_end[..end_scan_limit];
        let end_line_len = end_window.find(['\n', '\r']).unwrap_or(end_window.len());
        let end_line = &end_window[..end_line_len];
        if let Some(end_dashes) = end_line.find(DASHES)
            && end_line[..end_dashes].contains("PRIVATE KEY")
        {
            return Some(end_marker_start + END_PREFIX.len() + end_dashes + DASHES.len());
        }
        search_pos = end_marker_start + END_PREFIX.len();
    }

    // Truncated PEM private key block: scrub through the end of the chunk.
    Some(input.len())
}

enum UrlScanResult {
    Redacted {
        after_scheme: usize,
        after_at: usize,
    },
    CleanScheme {
        after_scheme: usize,
    },
}

fn match_url_userinfo(input: &str, start: usize) -> Option<UrlScanResult> {
    let bytes = input.as_bytes();
    let max_scheme_end = (start + MAX_URL_SCHEME_BYTES).min(bytes.len());
    let mut j = start + 1;
    while j < max_scheme_end {
        let b = bytes[j];
        if b == b':' {
            break;
        }
        if !(b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.')) {
            return None;
        }
        j += 1;
    }
    if bytes.get(j..j + 3) != Some(b"://") {
        return None;
    }

    let after_scheme = j + 3;
    let mut auth_end = after_scheme;
    while auth_end < bytes.len() {
        let b = bytes[auth_end];
        if b.is_ascii_whitespace()
            || matches!(
                b,
                b'/' | b'?'
                    | b'#'
                    | b'"'
                    | b'\''
                    | b'`'
                    | b'<'
                    | b'>'
                    | b')'
                    | b']'
                    | b'}'
                    | b','
                    | b';'
                    | 0x1B
            )
        {
            break;
        }
        auth_end += 1;
    }

    let authority = &bytes[after_scheme..auth_end];
    if let Some(rel_at) = authority.iter().rposition(|&b| b == b'@') {
        let userinfo = &authority[..rel_at];
        let host = &authority[rel_at + 1..];
        if !host.is_empty() && userinfo.contains(&b':') {
            return Some(UrlScanResult::Redacted {
                after_scheme,
                after_at: after_scheme + rel_at + 1,
            });
        }
    }

    Some(UrlScanResult::CleanScheme { after_scheme })
}

fn match_auth_scheme_token(input: &str, start: usize) -> Option<(usize, usize)> {
    let bytes = input.as_bytes();
    let rest = &bytes[start..];

    let (scheme_len, is_basic) = if starts_with_ascii_ci(rest, b"bearer") {
        (6usize, false)
    } else if starts_with_ascii_ci(rest, b"basic") {
        (5usize, true)
    } else {
        return None;
    };

    let mut j = start + scheme_len;
    let ws_start = j;
    while j < bytes.len() && matches!(bytes[j], b' ' | b'\t') {
        j += 1;
    }
    // Must have at least one horizontal space between scheme and token.
    if j == ws_start || j >= bytes.len() {
        return None;
    }

    if input[j..].starts_with(REDACTED_PLACEHOLDER) {
        return None;
    }

    let token_start = j;
    while j < bytes.len() && is_auth_token_byte(bytes[j]) {
        j += 1;
    }
    let token = &bytes[token_start..j];

    if is_basic {
        // Basic auth credentials are base64 (or preceded by an Authorization header).
        let in_auth_header = is_preceded_by_authorization_header(bytes, start);
        if token.len() < 4 {
            return None;
        }
        if !in_auth_header && (token.len() < 6 || !looks_like_basic_credential(token)) {
            return None;
        }
    } else {
        // Bearer tokens are at least 4 characters and not ordinary English prepositions.
        if token.len() < 4 {
            return None;
        }
    }

    Some((token_start, j))
}

#[inline]
const fn is_auth_token_byte(b: u8) -> bool {
    b > 0x20
        && b < 0x7F
        && !matches!(
            b,
            b'"' | b'\'' | b'`' | b',' | b';' | b')' | b']' | b'}' | b'>' | b'<' | b'\\'
        )
}

fn looks_like_basic_credential(token: &[u8]) -> bool {
    if !token
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_'))
    {
        return false;
    }
    let has_digit = token.iter().any(u8::is_ascii_digit);
    let has_symbol = token
        .iter()
        .any(|&b| matches!(b, b'+' | b'/' | b'=' | b'-' | b'_'));
    let has_inner_upper = token.iter().skip(1).any(u8::is_ascii_uppercase);
    has_digit || has_symbol || has_inner_upper
}

fn is_preceded_by_authorization_header(bytes: &[u8], pos: usize) -> bool {
    let mut k = pos;
    while k > 0 && matches!(bytes[k - 1], b' ' | b'\t' | b'"' | b'\'') {
        k -= 1;
    }
    if k == 0 || bytes[k - 1] != b':' {
        return false;
    }
    k -= 1;
    while k > 0 && matches!(bytes[k - 1], b' ' | b'\t' | b'"' | b'\'') {
        k -= 1;
    }
    let header = b"authorization";
    k >= header.len() && bytes[k - header.len()..k].eq_ignore_ascii_case(header)
}

fn match_prefixed_secret_token(bytes: &[u8], start: usize) -> Option<usize> {
    let rest = &bytes[start..];

    // AWS Access Key IDs: `AKIA[0-9A-Z]{16}` or `ASIA[0-9A-Z]{16}`.
    if (rest.starts_with(b"AKIA") || rest.starts_with(b"ASIA"))
        && rest.len() >= 20
        && rest[4..20]
            .iter()
            .all(|&b| b.is_ascii_uppercase() || b.is_ascii_digit())
        && !rest
            .get(20)
            .is_some_and(|&b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return Some(start + 20);
    }

    // GitHub tokens.
    const GH_PREFIXES: &[&[u8]] = &[b"github_pat_", b"ghp_", b"gho_", b"ghs_", b"ghu_", b"ghr_"];
    for prefix in GH_PREFIXES {
        if rest.starts_with(prefix) {
            let body_start = start + prefix.len();
            let mut j = body_start;
            while j < bytes.len() && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_') {
                j += 1;
            }
            if j - body_start >= 8 {
                return Some(j);
            }
        }
    }

    // Known vendor API key prefixes (check `sk-ant-` and `sk-proj-` before generic `sk-`).
    const API_PREFIXES: &[&[u8]] = &[
        b"sk_live_",
        b"rk_live_",
        b"sk-ant-",
        b"sk-proj-",
        b"xoxb-",
        b"xoxp-",
        b"xoxa-",
        b"xoxr-",
    ];
    for prefix in API_PREFIXES {
        if rest.starts_with(prefix) {
            let body_start = start + prefix.len();
            let mut j = body_start;
            while j < bytes.len()
                && (bytes[j].is_ascii_alphanumeric() || matches!(bytes[j], b'_' | b'-'))
            {
                j += 1;
            }
            if j - body_start >= 8 {
                return Some(j);
            }
        }
    }

    // Generic OpenAI-style key: `sk-[A-Za-z0-9]{20,}`.
    if rest.starts_with(b"sk-") {
        let body_start = start + 3;
        let mut alnum_end = body_start;
        while alnum_end < bytes.len() && bytes[alnum_end].is_ascii_alphanumeric() {
            alnum_end += 1;
        }
        if alnum_end - body_start >= 20 {
            let mut j = alnum_end;
            while j < bytes.len()
                && (bytes[j].is_ascii_alphanumeric() || matches!(bytes[j], b'_' | b'-'))
            {
                j += 1;
            }
            return Some(j);
        }
    }

    None
}

struct InlineKvMatch {
    value_prefix_end: usize,
    closing_quote: Option<char>,
    next_index: usize,
}

fn match_inline_kv_secret(input: &str, start: usize) -> Option<InlineKvMatch> {
    let bytes = input.as_bytes();
    let len = bytes.len();

    let (key_slice, after_key, key_was_quoted) = if bytes[start] == b'"' || bytes[start] == b'\'' {
        let quote = bytes[start];
        let mut j = start + 1;
        let max_end = (j + 64).min(len);
        while j < max_end && is_kv_key_byte(bytes[j]) {
            j += 1;
        }
        if j == start + 1 || bytes.get(j) != Some(&quote) {
            return None;
        }
        (&bytes[start + 1..j], j + 1, true)
    } else {
        let mut j = start;
        let max_end = (j + 64).min(len);
        while j < max_end && is_kv_key_byte(bytes[j]) {
            j += 1;
        }
        if j == start {
            return None;
        }
        (&bytes[start..j], j, false)
    };

    if !is_sensitive_kv_key(key_slice) {
        return None;
    }

    // Skip optional horizontal whitespace before separator (`=` or `:`).
    let mut j = after_key;
    while j < len && matches!(bytes[j], b' ' | b'\t') {
        j += 1;
    }
    let sep = *bytes.get(j)?;
    if sep != b'=' && sep != b':' {
        return None;
    }
    // Quoted keys (e.g. JSON `"password": "secret"`) must use `:`.
    if key_was_quoted && sep != b':' {
        return None;
    }
    // Avoid matching `://` scheme delimiter or `==` comparison operator.
    if sep == b':' && bytes.get(j + 1..j + 3) == Some(b"//") {
        return None;
    }
    if sep == b'=' && bytes.get(j + 1) == Some(&b'=') {
        return None;
    }

    j += 1;
    while j < len && matches!(bytes[j], b' ' | b'\t') {
        j += 1;
    }
    if j >= len {
        return None;
    }

    // Quoted value (`"..."`, `'...'`, `` `...` ``).
    if matches!(bytes[j], b'"' | b'\'' | b'`') {
        let quote_byte = bytes[j];
        let quote_char = char::from(quote_byte);
        let value_start = j + 1;
        let mut k = value_start;
        let mut closed = false;

        while k < len {
            let b = bytes[k];
            if b == b'\n' || b == b'\r' {
                break;
            }
            if b == b'\\' && k + 1 < len && bytes[k + 1] != b'\n' && bytes[k + 1] != b'\r' {
                let next_char_len = input[k + 1..].chars().next().map_or(1, char::len_utf8);
                k += 1 + next_char_len;
                continue;
            }
            if b == quote_byte {
                closed = true;
                break;
            }
            k += 1;
        }

        let inner = &input[value_start..k];
        if inner.is_empty() || inner == REDACTED_PLACEHOLDER {
            return None;
        }

        return Some(InlineKvMatch {
            value_prefix_end: value_start,
            closing_quote: closed.then_some(quote_char),
            next_index: if closed { k + 1 } else { k },
        });
    }

    // Unquoted value.
    if input[j..].starts_with(REDACTED_PLACEHOLDER) {
        return None;
    }
    // Do not clobber nested JSON/YAML objects or arrays like `"token": { "access_token": "..." }`.
    if matches!(bytes[j], b'{' | b'[' | b'(') {
        return None;
    }

    let value_start = j;
    let mut k = value_start;
    while k < len {
        let b = bytes[k];
        if b.is_ascii_whitespace()
            || matches!(
                b,
                b'&' | b';' | b',' | b'"' | b'\'' | b'`' | b')' | b']' | b'}' | b'>' | b'<' | 0x1B
            )
        {
            break;
        }
        k += 1;
    }

    let val = &input[value_start..k];
    if val.is_empty() {
        return None;
    }
    if key_was_quoted && matches!(val, "null" | "true" | "false") {
        return None;
    }

    Some(InlineKvMatch {
        value_prefix_end: value_start,
        closing_quote: None,
        next_index: k,
    })
}

fn is_sensitive_kv_key(raw: &[u8]) -> bool {
    const KEYS: &[&[u8]] = &[
        b"password",
        b"passwd",
        b"token",
        b"api_key",
        b"apikey",
        b"secret",
        b"access_token",
        b"client_secret",
        b"aws_secret_access_key",
    ];

    // Strip leading dashes (e.g. CLI flags `--password=foo`) and normalize ASCII to lowercase + `_`.
    let trimmed = raw
        .iter()
        .position(|&b| b != b'-' && b != b'_')
        .map_or(&raw[..0], |idx| &raw[idx..]);
    if trimmed.is_empty() || trimmed.len() > 64 {
        return false;
    }

    let mut normalized = [0u8; 64];
    for (idx, &b) in trimmed.iter().enumerate() {
        normalized[idx] = if b == b'-' {
            b'_'
        } else {
            b.to_ascii_lowercase()
        };
    }
    let norm = &normalized[..trimmed.len()];

    for &key in KEYS {
        if norm == key {
            return true;
        }
        if norm.len() > key.len() && norm.ends_with(key) && norm[norm.len() - key.len() - 1] == b'_'
        {
            return true;
        }
    }
    false
}

#[inline]
fn starts_with_ascii_ci(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.len() >= needle.len() && haystack[..needle.len()].eq_ignore_ascii_case(needle)
}

/// Find the largest UTF-8 character boundary `<= max_bytes`.
#[inline]
fn floor_char_boundary(s: &str, max_bytes: usize) -> usize {
    if max_bytes >= s.len() {
        return s.len();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    end
}

/// Truncate `s` in-place to at most `max_bytes` on a valid UTF-8 character boundary.
/// Returns `true` if truncation occurred.
fn truncate_utf8_to_max_bytes(s: &mut String, max_bytes: usize) -> bool {
    if s.len() <= max_bytes {
        return false;
    }
    let end = floor_char_boundary(s, max_bytes);
    s.truncate(end);
    true
}

/// Strip any trailing incomplete safe SGR prefix (e.g. `\x1b`, `\x1b[`, `\x1b[32`)
/// left behind when UTF-8 truncation cuts inside a preserved `ESC [ <digits/;> m` sequence.
///
/// Prevents truncated entries in [`SanitizeMode::PreserveSafeSgr`] from smuggling a
/// non-SGR escape sequence when concatenated with a subsequent entry's printable text.
fn strip_trailing_incomplete_sgr(s: &mut String) {
    let bytes = s.as_bytes();
    let window_start = bytes.len().saturating_sub(2 + MAX_SAFE_SGR_PARAM_BYTES);
    if let Some(rel_esc) = bytes[window_start..].iter().rposition(|&b| b == 0x1B) {
        let esc_pos = window_start + rel_esc;
        if !bytes[esc_pos + 1..].contains(&b'm') {
            s.truncate(esc_pos);
        }
    }
}

#[derive(Debug, Serialize)]
struct TranscriptExport<'a> {
    stats: TranscriptLogStats,
    entries: &'a VecDeque<TranscriptEntry>,
}

/// Bounded ring-buffer audit log for PTY input/output transcripts.
///
/// Enforces both entry-count (`1..=MAX_TRANSCRIPT_ENTRIES`) and total-byte
/// (`256..=MAX_TRANSCRIPT_TOTAL_BYTES`) budgets via O(1) front eviction.
/// Maintains independent [`TerminalStreamSanitizer`] state machines for `Input`
/// and `Output` streams so interleaved terminal I/O cannot corrupt escape state.
#[derive(Debug)]
pub struct BoundedTranscriptLog {
    entries: VecDeque<TranscriptEntry>,
    input_sanitizer: TerminalStreamSanitizer,
    output_sanitizer: TerminalStreamSanitizer,
    max_entries: usize,
    max_total_bytes: usize,
    total_bytes: usize,
    next_seq: u64,
    evicted_entries: u64,
    evicted_bytes: u64,
    total_recorded_entries: u64,
    total_stripped_escapes: u64,
    total_stripped_bidi: u64,
    total_stripped_controls: u64,
    total_aborted_overlong_escapes: u64,
    total_redacted_secrets: u64,
    truncated_entries: u64,
}

impl Default for BoundedTranscriptLog {
    fn default() -> Self {
        Self::new(
            MAX_TRANSCRIPT_ENTRIES,
            MAX_TRANSCRIPT_TOTAL_BYTES,
            SanitizeMode::PlainText,
        )
    }
}

impl BoundedTranscriptLog {
    /// Create a new bounded transcript log with limits clamped to hard safety bounds:
    /// - `max_entries`: `1..=MAX_TRANSCRIPT_ENTRIES`
    /// - `max_total_bytes`: `256..=MAX_TRANSCRIPT_TOTAL_BYTES`
    #[must_use]
    pub fn new(max_entries: usize, max_total_bytes: usize, mode: SanitizeMode) -> Self {
        let clamped_entries = max_entries.clamp(1, MAX_TRANSCRIPT_ENTRIES);
        let clamped_bytes =
            max_total_bytes.clamp(MIN_TRANSCRIPT_TOTAL_BYTES, MAX_TRANSCRIPT_TOTAL_BYTES);
        Self {
            entries: VecDeque::new(),
            input_sanitizer: TerminalStreamSanitizer::new(mode),
            output_sanitizer: TerminalStreamSanitizer::new(mode),
            max_entries: clamped_entries,
            max_total_bytes: clamped_bytes,
            total_bytes: 0,
            next_seq: 1,
            evicted_entries: 0,
            evicted_bytes: 0,
            total_recorded_entries: 0,
            total_stripped_escapes: 0,
            total_stripped_bidi: 0,
            total_stripped_controls: 0,
            total_aborted_overlong_escapes: 0,
            total_redacted_secrets: 0,
            truncated_entries: 0,
        }
    }

    /// Sanitize, redact, UTF-8-cap, and store a raw terminal chunk.
    ///
    /// Never stores raw escape payloads or raw secret values.
    pub fn record_chunk(
        &mut self,
        direction: TranscriptDirection,
        timestamp_ms: u64,
        raw_chunk: &str,
    ) -> &TranscriptEntry {
        let (sanitized, sanitize_stats) = match direction {
            TranscriptDirection::Input => self.input_sanitizer.push_chunk(raw_chunk),
            TranscriptDirection::Output => self.output_sanitizer.push_chunk(raw_chunk),
        };
        let (mut redacted, redacted_secret_count) = redact_terminal_secrets(&sanitized);

        let entry_cap = MAX_SINGLE_ENTRY_BYTES.min(self.max_total_bytes);
        let truncated = truncate_utf8_to_max_bytes(&mut redacted, entry_cap);
        if truncated && self.output_sanitizer.mode() == SanitizeMode::PreserveSafeSgr {
            strip_trailing_incomplete_sgr(&mut redacted);
        }
        let entry_bytes = redacted.len();

        while self.entries.len() >= self.max_entries
            || self.total_bytes.saturating_add(entry_bytes) > self.max_total_bytes
        {
            if let Some(evicted) = self.entries.pop_front() {
                let evicted_len = evicted.text.len();
                self.total_bytes = self.total_bytes.saturating_sub(evicted_len);
                self.evicted_entries = self.evicted_entries.saturating_add(1);
                self.evicted_bytes = self.evicted_bytes.saturating_add(evicted_len as u64);
            } else {
                break;
            }
        }

        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        self.total_recorded_entries = self.total_recorded_entries.saturating_add(1);
        self.total_stripped_escapes = self
            .total_stripped_escapes
            .saturating_add(sanitize_stats.stripped_escapes as u64);
        self.total_stripped_bidi = self
            .total_stripped_bidi
            .saturating_add(sanitize_stats.stripped_bidi as u64);
        self.total_stripped_controls = self
            .total_stripped_controls
            .saturating_add(sanitize_stats.stripped_controls as u64);
        self.total_aborted_overlong_escapes = self
            .total_aborted_overlong_escapes
            .saturating_add(sanitize_stats.aborted_overlong_escapes as u64);
        self.total_redacted_secrets = self
            .total_redacted_secrets
            .saturating_add(redacted_secret_count as u64);
        if truncated {
            self.truncated_entries = self.truncated_entries.saturating_add(1);
        }

        let entry = TranscriptEntry {
            seq,
            timestamp_ms,
            direction,
            text: redacted,
            stripped_escape_count: sanitize_stats.total_stripped(),
            redacted_secret_count,
            truncated,
        };

        self.total_bytes = self.total_bytes.saturating_add(entry_bytes);
        self.entries.push_back(entry);
        // `push_back` just inserted an element, so `back()` is guaranteed to be `Some`.
        // Use a safe fallback pattern only to satisfy strict zero-unwrap policy.
        match self.entries.back() {
            Some(last) => last,
            None => unreachable!("VecDeque::back() is always Some immediately after push_back"),
        }
    }

    /// Finalize both input and output stream sanitizers, accounting for any unterminated
    /// escape sequences left open at EOF.
    pub fn finish_streams(&mut self) -> (SanitizeStats, SanitizeStats) {
        let (_, in_stats) = self.input_sanitizer.finish();
        let (_, out_stats) = self.output_sanitizer.finish();
        for s in [in_stats, out_stats] {
            self.total_stripped_escapes = self
                .total_stripped_escapes
                .saturating_add(s.stripped_escapes as u64);
            self.total_stripped_bidi = self
                .total_stripped_bidi
                .saturating_add(s.stripped_bidi as u64);
            self.total_stripped_controls = self
                .total_stripped_controls
                .saturating_add(s.stripped_controls as u64);
            self.total_aborted_overlong_escapes = self
                .total_aborted_overlong_escapes
                .saturating_add(s.aborted_overlong_escapes as u64);
        }
        (in_stats, out_stats)
    }

    /// Borrow all currently retained entries in oldest-to-newest order.
    #[must_use]
    pub const fn entries(&self) -> &VecDeque<TranscriptEntry> {
        &self.entries
    }

    /// Number of currently retained entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if no entries are currently stored.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Return current and cumulative audit statistics.
    #[must_use]
    pub fn stats(&self) -> TranscriptLogStats {
        TranscriptLogStats {
            entry_count: self.entries.len(),
            total_bytes: self.total_bytes,
            max_entries: self.max_entries,
            max_total_bytes: self.max_total_bytes,
            evicted_entries: self.evicted_entries,
            evicted_bytes: self.evicted_bytes,
            total_recorded_entries: self.total_recorded_entries,
            total_stripped_escapes: self.total_stripped_escapes,
            total_stripped_bidi: self.total_stripped_bidi,
            total_stripped_controls: self.total_stripped_controls,
            total_aborted_overlong_escapes: self.total_aborted_overlong_escapes,
            total_redacted_secrets: self.total_redacted_secrets,
            truncated_entries: self.truncated_entries,
        }
    }

    /// Export all retained entries as plain text with zero escape sequences.
    #[must_use]
    pub fn export_plain_text(&self) -> String {
        let mut out =
            String::with_capacity(self.total_bytes.saturating_add(self.entries.len() * 32));
        for entry in &self.entries {
            let dir = match entry.direction {
                TranscriptDirection::Input => "IN",
                TranscriptDirection::Output => "OUT",
            };
            let plain = if self.output_sanitizer.mode() == SanitizeMode::PreserveSafeSgr {
                sanitize_terminal_text(&entry.text, SanitizeMode::PlainText).0
            } else {
                entry.text.clone()
            };
            let _ = write!(
                out,
                "[{} {} {}] {}",
                entry.seq, entry.timestamp_ms, dir, plain
            );
            if !plain.ends_with('\n') {
                out.push('\n');
            }
        }
        out
    }

    /// Export retained entries and statistics as pretty-printed JSON.
    pub fn export_json(&self) -> Result<String, serde_json::Error> {
        let payload = TranscriptExport {
            stats: self.stats(),
            entries: &self.entries,
        };
        serde_json::to_string_pretty(&payload)
    }
}

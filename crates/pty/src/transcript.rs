//! Cleaning of what a terminal transcript file holds.
//!
//! A transcript is read from the terminal's screen, where the emulator has already carried out
//! every escape sequence. [`clean_transcript`] makes sure that nothing in the file can act on
//! the terminal it is printed in, or read in another order than it is stored, and masks what
//! looks like a credential.

/// Maximum byte length of a URL scheme (`[A-Za-z][A-Za-z0-9+.-]*`) when scanning for userinfo.
const MAX_URL_SCHEME_BYTES: usize = 24;

/// Maximum header-line length inspected after `-----BEGIN ` when matching PEM private keys.
const MAX_PEM_HEADER_BYTES: usize = 128;

/// How far from its first line the last line of a private key is looked for. An RSA key of
/// 16,384 bits takes about 13 KiB.
const MAX_PEM_BYTES: usize = 32 * 1024;

const PEM_BEGIN: &str = "-----BEGIN ";
const PEM_END: &str = "-----END ";

const REDACTED_PLACEHOLDER: &str = "[REDACTED]";
const REDACTED_PRIVATE_KEY_PLACEHOLDER: &str = "[REDACTED_PRIVATE_KEY]";

/// `text` as a transcript keeps it: without control characters (ESC and the 8-bit ones among
/// them; line ends and tabs stay) and direction overrides, and with what looks like a
/// credential masked. Give it the whole text, not pieces: a credential cut in two is not seen.
#[must_use]
pub fn clean_transcript(text: &str) -> String {
    let plain: String = text
        .chars()
        .filter(|&c| !(c.is_control() && !matches!(c, '\n' | '\t') || is_bidi_control(c)))
        .collect();
    redact_secrets(&plain)
}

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

/// Masks credentials in `input`, in one pass:
/// - `Bearer <token>` and `Basic <token>` credentials (case-insensitive)
/// - AWS access keys (`AKIA[0-9A-Z]{16}`, `ASIA[0-9A-Z]{16}`)
/// - GitHub tokens (`ghp_`, `gho_`, `ghs_`, `ghu_`, `ghr_`, `github_pat_`)
/// - API keys (`sk_live_`, `rk_live_`, `sk-ant-`, `sk-proj-`, `sk-[A-Za-z0-9]{20,}`,
///   `xoxb-`, `xoxp-`, `xoxa-`, `xoxr-`)
/// - PEM private keys, also one whose first or last line is missing
/// - Inline key/value credential assignments (`password`, `passwd`, `token`, `api_key`, `apikey`,
///   `secret`, `access_token`, `client_secret`, `aws_secret_access_key` with `=` or `:`, quoted or unquoted)
/// - URL userinfo credentials (`scheme://user:pass@host` -> `scheme://<redacted>@host`)
fn redact_secrets(input: &str) -> String {
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0usize;

    while i < len {
        if bytes[i] == b'-' {
            if let Some(end) = match_pem_private_key(input, i) {
                out.push_str(REDACTED_PRIVATE_KEY_PLACEHOLDER);
                i = end;
                continue;
            }
            // The last line of a key whose first one is not there (it left the scrollback, or
            // only the end was printed): its lines are in `out` already.
            if let Some(end) = match_pem_marker(input, i, PEM_END) {
                out.truncate(key_lines_start(&out));
                out.push_str(REDACTED_PRIVATE_KEY_PLACEHOLDER);
                i = end;
                continue;
            }
        }

        let at_alnum_boundary = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
        let at_ident_boundary = i == 0 || !is_ident_byte(bytes[i - 1]);

        // URL userinfo credentials (`scheme://user:pass@host`).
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
                    i = after_at;
                }
                UrlScanResult::CleanScheme { after_scheme } => {
                    out.push_str(&input[i..after_scheme]);
                    i = after_scheme;
                }
            }
            continue;
        }

        // Bearer and Basic tokens, AWS keys, GitHub tokens, and known API keys.
        if at_ident_boundary {
            if let Some((prefix_end, token_end)) = match_auth_scheme_token(input, i) {
                out.push_str(&input[i..prefix_end]);
                out.push_str(REDACTED_PLACEHOLDER);
                i = token_end;
                continue;
            }

            if let Some(end) = match_prefixed_secret_token(bytes, i) {
                out.push_str(REDACTED_PLACEHOLDER);
                i = end;
                continue;
            }
        }

        // Inline key/value assignments (quoted or unquoted keys/values with `=` or `:`).
        let at_kv_start = bytes[i] == b'"'
            || bytes[i] == b'\''
            || ((bytes[i].is_ascii_alphabetic() || bytes[i] == b'-' || bytes[i] == b'_')
                && (i == 0 || !is_kv_key_byte(bytes[i - 1])));

        if at_kv_start && let Some(kv) = match_inline_kv_secret(input, i) {
            out.push_str(&input[i..kv.value_prefix_end]);
            out.push_str(REDACTED_PLACEHOLDER);
            if let Some(q) = kv.closing_quote {
                out.push(q);
            }
            i = kv.next_index;
            continue;
        }

        let Some(ch) = input[i..].chars().next() else {
            break;
        };
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

const fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

const fn is_kv_key_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

/// Where the `-----BEGIN … PRIVATE KEY-----` (or `END`) at `start` ends, if one is there.
fn match_pem_marker(input: &str, start: usize, prefix: &str) -> Option<usize> {
    let rest = input[start..].strip_prefix(prefix)?;
    let window = &rest[..floor_char_boundary(rest, MAX_PEM_HEADER_BYTES)];
    let line = window.split(['\n', '\r']).next()?;
    let dashes = line.find("-----")?;
    line[..dashes]
        .contains("PRIVATE KEY")
        .then_some(start + prefix.len() + dashes + "-----".len())
}

/// Where the private key that begins at `start` ends: after its last line, or, when that is
/// not there (`head key.pem`), after the lines under it that can be a part of it.
fn match_pem_private_key(input: &str, start: usize) -> Option<usize> {
    let body = match_pem_marker(input, start, PEM_BEGIN)?;
    let window = &input[body..];
    let window = &window[..floor_char_boundary(window, MAX_PEM_BYTES)];
    // The last line of another key is not this one's.
    let own = window
        .find(PEM_BEGIN)
        .map_or(window, |next| &window[..next]);
    let closed = own
        .match_indices(PEM_END)
        .find_map(|(at, _)| match_pem_marker(input, body + at, PEM_END));
    if closed.is_some() {
        return closed;
    }
    let mut lines = window.split_inclusive('\n');
    let rest = lines.next().unwrap_or_default();
    let mut end = body + rest.trim_end().len();
    let mut at = body + rest.len();
    for line in lines {
        if !(line.trim().is_empty() || is_key_line(line) || is_key_header(line)) {
            break;
        }
        at += line.len();
        if !line.trim().is_empty() {
            end = at - (line.len() - line.trim_end().len());
        }
    }
    Some(end)
}

/// Where the lines at the end of `text` that can be the body of a private key start.
fn key_lines_start(text: &str) -> usize {
    let mut start = text.rfind('\n').map_or(0, |nl| nl + 1);
    while start > 0 {
        let above = text[..start - 1].rfind('\n').map_or(0, |nl| nl + 1);
        if !is_key_line(&text[above..start]) {
            break;
        }
        start = above;
    }
    start
}

/// Whether `line` can be a line of a key's body: one word of base64, after a line number or a
/// mark at most.
fn is_key_line(line: &str) -> bool {
    let mut words = line.split_whitespace();
    let (Some(first), second, None) = (words.next(), words.next(), words.next()) else {
        return false;
    };
    let base64 = |word: &str| {
        word.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_'))
    };
    match second {
        None => base64(first),
        Some(word) => !first.contains(char::is_alphabetic) && base64(word),
    }
}

/// Whether `line` is one of the headers an encrypted key has above its body.
fn is_key_header(line: &str) -> bool {
    line.contains("Proc-Type:") || line.contains("DEK-Info:")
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
                b'&' | b';' | b',' | b'"' | b'\'' | b'`' | b')' | b']' | b'}' | b'>' | b'<'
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

fn starts_with_ascii_ci(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.len() >= needle.len() && haystack[..needle.len()].eq_ignore_ascii_case(needle)
}

/// Find the largest UTF-8 character boundary `<= max_bytes`.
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

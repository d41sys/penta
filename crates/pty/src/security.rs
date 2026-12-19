//! Terminal security guards: stateful streaming OSC 52 clipboard policy, OSC 8 hyperlink safety,
//! OSC 9/99/777 terminal notifications, and paste inspection/sanitization.

use settings::terminal::{ClipboardWritePolicy, HyperlinkPolicy, PasteGuardPrefs};

/// Maximum buffered bytes for an incomplete OSC sequence across PTY reads (64 KiB).
pub const MAX_OSC_BUFFER_BYTES: usize = 64 * 1024;

/// Notification escape sequence protocol kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OscNotifyKind {
    Osc9,
    Osc99,
    Osc777,
}

/// Security-relevant OSC events observed in a PTY output chunk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TerminalOscEvent {
    /// OSC 52 clipboard write request (`ESC ] 52 ; <selection> ; <b64> BEL/ST`).
    Osc52Clipboard {
        selection: String,
        payload_b64: String,
        policy: ClipboardWritePolicy,
    },
    /// OSC 8 hyperlink (`ESC ] 8 ; params ; uri BEL/ST`).
    Osc8Hyperlink { uri: String, safe: bool },
    /// Terminal notification (`OSC 9`, `OSC 99`, or `OSC 777`).
    OscNotification {
        kind: OscNotifyKind,
        title: Option<String>,
        body: String,
    },
}

/// Verdict returned by [`inspect_paste`] before sending pasted bytes into a PTY.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PasteVerdict {
    /// Safe to write immediately (possibly after control-code stripping or URL quoting).
    Allow(String),
    /// Operator confirmation required before sending.
    Confirm { reason: String, sanitized: String },
}

/// Whether `uri` is safe to open from an OSC 8 terminal hyperlink (only `http://` and `https://`).
#[must_use]
pub fn is_safe_hyperlink_uri(uri: &str) -> bool {
    let trimmed = uri.trim();
    if trimmed.is_empty() || trimmed.len() > 2048 || trimmed.chars().any(char::is_control) {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    lower.starts_with("https://") || lower.starts_with("http://")
}

/// Evaluate an OSC 8 hyperlink against [`HyperlinkPolicy`].
pub fn evaluate_hyperlink(uri: &str, policy: HyperlinkPolicy) -> Result<bool, &'static str> {
    if !is_safe_hyperlink_uri(uri) {
        return Err(
            "Refused unsafe terminal hyperlink scheme (only http:// and https:// allowed).",
        );
    }
    match policy {
        HyperlinkPolicy::Deny => Err("Terminal hyperlinks are blocked by policy."),
        HyperlinkPolicy::AskExternal => Ok(true),
        HyperlinkPolicy::Allow => Ok(false),
    }
}

/// Stateful streaming OSC security filter handling sequences split across arbitrary PTY read
/// chunks, both 7-bit (`ESC ]` / `BEL` / `ESC \`) and C1 8-bit (`0x9D` / `0x9C`), leading-zero
/// numeric OSC codes (`052` == `52`), fail-closed stripping of disallowed OSC 52 (including
/// invalid UTF-8) and unsafe OSC 8 (`javascript:`, `file:`, `data:`) hyperlinks.
#[derive(Debug, Default)]
pub struct OscSecurityFilter {
    in_osc: bool,
    pending_esc: bool,
    pending_c2: bool,
    utf8_remaining: u8,
    raw_seq: Vec<u8>,
    payload_start: usize,
    dropped_overlong: bool,
}

impl OscSecurityFilter {
    pub fn process_chunk(
        &mut self,
        bytes: &[u8],
        clipboard_policy: ClipboardWritePolicy,
    ) -> (Vec<u8>, Vec<TerminalOscEvent>) {
        let mut out = Vec::with_capacity(bytes.len());
        let mut events = Vec::new();
        let mut i = 0;

        while i < bytes.len() {
            let b = bytes[i];
            if !self.in_osc {
                if self.utf8_remaining > 0 {
                    if (b & 0xC0) == 0x80 {
                        self.utf8_remaining -= 1;
                        out.push(b);
                        i += 1;
                        continue;
                    }
                    self.utf8_remaining = 0;
                }
                if self.pending_c2 {
                    self.pending_c2 = false;
                    if b == 0x9d {
                        self.in_osc = true;
                        self.raw_seq.clear();
                        self.raw_seq.extend_from_slice(&[0xc2, 0x9d]);
                        self.payload_start = 2;
                        self.dropped_overlong = false;
                        i += 1;
                        continue;
                    }
                    out.push(0xc2);
                    if (b & 0xC0) == 0x80 {
                        out.push(b);
                        i += 1;
                    }
                    continue;
                }
                if self.pending_esc {
                    self.pending_esc = false;
                    if b == b']' {
                        self.in_osc = true;
                        self.raw_seq.clear();
                        self.raw_seq.extend_from_slice(&[0x1b, b']']);
                        self.payload_start = 2;
                        self.dropped_overlong = false;
                        i += 1;
                        continue;
                    }
                    out.push(0x1b);
                    continue;
                }
                if b == 0x1b {
                    self.pending_esc = true;
                    i += 1;
                    continue;
                }
                if b == 0xc2 {
                    self.pending_c2 = true;
                    i += 1;
                    continue;
                }
                if b == 0x9d {
                    // Standalone invalid-UTF-8 C1 OSC control byte.
                    self.in_osc = true;
                    self.raw_seq.clear();
                    self.raw_seq.push(0x9d);
                    self.payload_start = 1;
                    self.dropped_overlong = false;
                    i += 1;
                    continue;
                }
                // Track valid multi-byte UTF-8 lead bytes so continuation bytes like 0x9D in `❯` or `”`
                // are never mistaken for C1 OSC controls.
                self.utf8_remaining = if (0xc3..=0xdf).contains(&b) {
                    1
                } else if (0xe0..=0xef).contains(&b) {
                    2
                } else if (0xf0..=0xf4).contains(&b) {
                    3
                } else {
                    0
                };
                out.push(b);
                i += 1;
                continue;
            }

            // Inside an OSC sequence.
            let mut is_utf8_cont = false;
            if self.utf8_remaining > 0 {
                if (b & 0xC0) == 0x80 {
                    self.utf8_remaining -= 1;
                    is_utf8_cont = true;
                } else {
                    self.utf8_remaining = 0;
                }
            }
            // What ends a sequence without closing it, as a terminal reads it: CAN, SUB, and an
            // ESC that starts another sequence. What was held is dropped (a clipboard write cut
            // short is not let through) and the byte is read again as plain output, so a stray
            // `ESC ]` in a file cannot hold back everything printed after it.
            let cancelled = !is_utf8_cont && matches!(b, 0x18 | 0x1a);
            let escaped_out = self.pending_esc && b != b'\\';
            if cancelled || escaped_out {
                self.in_osc = false;
                self.raw_seq.clear();
                self.dropped_overlong = false;
                self.pending_c2 = false;
                self.utf8_remaining = 0;
                // The ESC that cut it short starts whatever `b` continues.
                self.pending_esc = escaped_out;
                continue;
            }
            let ended_by_bel = b == 0x07;
            let ended_by_c1_st = !is_utf8_cont && !self.pending_c2 && b == 0x9c;
            let ended_by_utf8_st = self.pending_c2 && b == 0x9c;
            let ended_by_st = self.pending_esc && b == b'\\';
            if ended_by_bel || ended_by_c1_st || ended_by_utf8_st || ended_by_st {
                self.pending_esc = false;
                self.pending_c2 = false;
                self.utf8_remaining = 0;
                if !self.dropped_overlong {
                    let payload_end = if ended_by_st || ended_by_utf8_st {
                        self.raw_seq.len().saturating_sub(1)
                    } else {
                        self.raw_seq.len()
                    };
                    self.raw_seq.push(b);
                    let payload = &self.raw_seq[self.payload_start..payload_end];
                    let (ev, strip) = inspect_osc_payload(payload, clipboard_policy);
                    if let Some(ev) = ev {
                        events.push(ev);
                    }
                    if !strip {
                        out.extend_from_slice(&self.raw_seq);
                    }
                }
                self.in_osc = false;
                self.raw_seq.clear();
                self.dropped_overlong = false;
                i += 1;
                continue;
            }

            self.pending_esc = !is_utf8_cont && b == 0x1b;
            self.pending_c2 = !is_utf8_cont && b == 0xc2;
            if !is_utf8_cont {
                self.utf8_remaining = if (0xc3..=0xdf).contains(&b) {
                    1
                } else if (0xe0..=0xef).contains(&b) {
                    2
                } else if (0xf0..=0xf4).contains(&b) {
                    3
                } else {
                    0
                };
            }
            if !self.dropped_overlong {
                if self.raw_seq.len() < MAX_OSC_BUFFER_BYTES {
                    self.raw_seq.push(b);
                } else {
                    self.dropped_overlong = true;
                    self.raw_seq.clear();
                }
            }
            i += 1;
        }

        (out, events)
    }
}

/// Convenience one-shot helper wrapping [`OscSecurityFilter`].
#[must_use]
pub fn filter_osc_security(
    bytes: &[u8],
    clipboard_policy: ClipboardWritePolicy,
) -> (Vec<u8>, Vec<TerminalOscEvent>) {
    let mut filter = OscSecurityFilter::default();
    filter.process_chunk(bytes, clipboard_policy)
}

fn parse_osc_code(raw: &[u8]) -> Option<u32> {
    if raw.is_empty() || !raw.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let trimmed = raw
        .iter()
        .position(|&b| b != b'0')
        .map_or(&raw[raw.len() - 1..], |idx| &raw[idx..]);
    std::str::from_utf8(trimmed).ok()?.parse::<u32>().ok()
}

fn inspect_osc_payload(
    payload: &[u8],
    clipboard_policy: ClipboardWritePolicy,
) -> (Option<TerminalOscEvent>, bool) {
    let Some(semi) = payload.iter().position(|&b| b == b';') else {
        return (None, false);
    };
    let Some(code) = parse_osc_code(&payload[..semi]) else {
        return (None, false);
    };
    let rest_bytes = &payload[semi + 1..];
    match code {
        52 => {
            let strip = matches!(
                clipboard_policy,
                ClipboardWritePolicy::Deny | ClipboardWritePolicy::Ask
            );
            let Ok(rest) = std::str::from_utf8(rest_bytes) else {
                // Fail-closed: strip malformed UTF-8 OSC 52 whenever not explicitly Allow.
                return (
                    Some(TerminalOscEvent::Osc52Clipboard {
                        selection: String::new(),
                        payload_b64: String::new(),
                        policy: ClipboardWritePolicy::Deny,
                    }),
                    strip,
                );
            };
            let Some((selection, data)) = rest.split_once(';') else {
                return (None, strip);
            };
            if data == "?" {
                return (
                    Some(TerminalOscEvent::Osc52Clipboard {
                        selection: selection.to_string(),
                        payload_b64: String::new(),
                        policy: ClipboardWritePolicy::Deny,
                    }),
                    true,
                );
            }
            (
                Some(TerminalOscEvent::Osc52Clipboard {
                    selection: selection.to_string(),
                    payload_b64: data.chars().take(64 * 1024).collect(),
                    policy: clipboard_policy,
                }),
                strip,
            )
        }
        8 => {
            let Ok(rest) = std::str::from_utf8(rest_bytes) else {
                return (None, true);
            };
            let Some((_, uri)) = rest.split_once(';') else {
                return (None, false);
            };
            if uri.is_empty() {
                return (None, false);
            }
            let safe = is_safe_hyperlink_uri(uri);
            (
                Some(TerminalOscEvent::Osc8Hyperlink {
                    uri: uri.to_string(),
                    safe,
                }),
                !safe,
            )
        }
        9 => {
            let Ok(rest) = std::str::from_utf8(rest_bytes) else {
                return (None, false);
            };
            if rest.starts_with("4;") {
                return (None, false);
            }
            (
                Some(TerminalOscEvent::OscNotification {
                    kind: OscNotifyKind::Osc9,
                    title: None,
                    body: sanitize_notice(rest),
                }),
                false,
            )
        }
        99 => {
            let Ok(rest) = std::str::from_utf8(rest_bytes) else {
                return (None, false);
            };
            let (_, body) = rest.split_once(';').unwrap_or(("", rest));
            (
                Some(TerminalOscEvent::OscNotification {
                    kind: OscNotifyKind::Osc99,
                    title: None,
                    body: sanitize_notice(body),
                }),
                false,
            )
        }
        777 => {
            let Ok(rest) = std::str::from_utf8(rest_bytes) else {
                return (None, false);
            };
            let Some(rest) = rest.strip_prefix("notify;") else {
                return (None, false);
            };
            let (title, body) = rest.split_once(';').unwrap_or(("Terminal", rest));
            (
                Some(TerminalOscEvent::OscNotification {
                    kind: OscNotifyKind::Osc777,
                    title: Some(sanitize_notice(title)),
                    body: sanitize_notice(body),
                }),
                false,
            )
        }
        _ => (None, false),
    }
}

fn sanitize_notice(raw: &str) -> String {
    raw.chars()
        .filter(|c| !c.is_control() && !crate::is_invisible(*c))
        .take(256)
        .collect()
}

/// Inspect pasted text before sending to a terminal PTY.
#[must_use]
pub fn inspect_paste(text: &str, prefs: &PasteGuardPrefs, at_prompt: bool) -> PasteVerdict {
    let mut sanitized = String::with_capacity(text.len());
    for c in text.chars() {
        if prefs.replace_dangerous_control_codes
            && c.is_control()
            && !matches!(c, '\n' | '\r' | '\t')
        {
            continue;
        }
        if crate::is_invisible(c) {
            continue;
        }
        if prefs.replace_newline && matches!(c, '\n' | '\r') {
            sanitized.push(' ');
            continue;
        }
        sanitized.push(c);
    }

    if at_prompt && prefs.quote_urls_at_prompt {
        let trimmed = sanitized.trim();
        if !trimmed.contains(char::is_whitespace)
            && (trimmed.starts_with("http://") || trimmed.starts_with("https://"))
            && trimmed.chars().any(|c| {
                matches!(
                    c,
                    '&' | '?'
                        | ';'
                        | '*'
                        | '$'
                        | '('
                        | ')'
                        | '`'
                        | '|'
                        | '<'
                        | '>'
                        | '#'
                        | '!'
                        | '\\'
                        | '\''
                        | '"'
                        | '['
                        | ']'
                        | '{'
                        | '}'
                        | '~'
                )
            })
        {
            let escaped = trimmed.replace('\'', "'\\''");
            sanitized = format!("'{escaped}'");
        }
    }

    if sanitized.len() > prefs.confirm_large_paste_bytes {
        return PasteVerdict::Confirm {
            reason: format!(
                "Large paste ({} bytes exceeds {} byte threshold).",
                sanitized.len(),
                prefs.confirm_large_paste_bytes
            ),
            sanitized,
        };
    }

    if prefs.confirm_risky_paste
        && let Some(reason) = detect_risky_paste(&sanitized)
    {
        return PasteVerdict::Confirm { reason, sanitized };
    }

    PasteVerdict::Allow(sanitized)
}

fn detect_risky_paste(text: &str) -> Option<String> {
    let lower = text.to_ascii_lowercase();
    let has_newline = text.contains('\n') || text.contains('\r');
    if lower.contains("| sh")
        || lower.contains("| bash")
        || lower.contains("| zsh")
        || lower.contains("|sh")
        || lower.contains("|bash")
    {
        return Some("Paste pipes output directly into a shell interpreter.".to_string());
    }
    if lower.contains("rm -rf") || lower.contains("mkfs.") || lower.contains("dd if=") {
        return Some("Paste contains a destructive filesystem command.".to_string());
    }
    if has_newline && (lower.contains("sudo ") || lower.lines().count() >= 4) {
        return Some(format!(
            "Multi-line paste ({} lines) may execute multiple commands.",
            text.lines().count()
        ));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_osc_that_is_never_closed_does_not_hold_back_what_follows() {
        // A title cut short by a colour sequence, as a stray `ESC ]` in a file would be.
        let (out, events) =
            filter_osc_security(b"a\x1b]0;t\x1b[31mred\r\n$ ", ClipboardWritePolicy::Ask);
        assert_eq!(out, b"a\x1b[31mred\r\n$ ");
        assert!(events.is_empty());
        // CAN and SUB cancel one too, and a clipboard write cut short is not let through.
        let (out, events) =
            filter_osc_security(b"a\x1b]52;c;aGVsbG8\x18b", ClipboardWritePolicy::Allow);
        assert_eq!(out, b"a\x18b");
        assert!(events.is_empty());
        // Cut short by a colour sequence, under every policy: the payload reaches nothing.
        for policy in ClipboardWritePolicy::ALL {
            let (out, events) = filter_osc_security(b"\x1b]52;c;QQ==\x1b[31m", policy);
            assert_eq!(out, b"\x1b[31m");
            assert!(events.is_empty());
        }
        let (out, _) = filter_osc_security(b"\x1b]0;t\x1a", ClipboardWritePolicy::Ask);
        assert_eq!(out, b"\x1a");
        // One cut short by the start of another: the second is read whole.
        let (out, events) =
            filter_osc_security(b"\x1b]0;t\x1b]9;done\x07z", ClipboardWritePolicy::Ask);
        assert_eq!(out, b"\x1b]9;done\x07z");
        assert_eq!(events.len(), 1);
        // Past the buffer's limit the rest still comes through once it is cut short.
        let mut flood = b"\x1b]0;".to_vec();
        flood.extend(std::iter::repeat_n(b'x', MAX_OSC_BUFFER_BYTES + 10));
        flood.extend_from_slice(b"\x1b[0mok");
        let (out, _) = filter_osc_security(&flood, ClipboardWritePolicy::Ask);
        assert_eq!(out, b"\x1b[0mok");
    }

    #[test]
    fn osc52_is_stripped_across_chunks_leading_zeros_c1_and_bad_utf8() {
        let mut filter = OscSecurityFilter::default();
        // Split across two chunks + leading zeros `052`
        let (out1, ev1) = filter.process_chunk(b"hi\x1b]052;c;SGVs", ClipboardWritePolicy::Ask);
        let (out2, ev2) = filter.process_chunk(b"bG8=\x07there", ClipboardWritePolicy::Ask);
        assert_eq!([out1, out2].concat(), b"hithere");
        assert!(ev1.is_empty());
        assert_eq!(ev2.len(), 1);

        // C1 8-bit OSC 52 + ST
        let (c1_out, c1_ev) =
            filter_osc_security(b"a\x9d52;c;YWJj\x9cb", ClipboardWritePolicy::Deny);
        assert_eq!(c1_out, b"ab");
        assert_eq!(c1_ev.len(), 1);

        // Invalid UTF-8 inside OSC 52 still stripped under Deny
        let (bad_out, _) =
            filter_osc_security(b"x\x1b]52;c;\xff\xfe\x07y", ClipboardWritePolicy::Deny);
        assert_eq!(bad_out, b"xy");

        // UTF-8 prompt glyphs (`❯` = E2 9D AF) and curly quotes (`“` = E2 80 9C, `”` = E2 80 9D)
        // must pass through untouched and not trigger C1 0x9D/0x9C OSC parsing.
        let utf8_prompt = "hello ❯ \u{201c}world\u{201d}\n";
        let (utf8_out, utf8_ev) =
            filter_osc_security(utf8_prompt.as_bytes(), ClipboardWritePolicy::Ask);
        assert_eq!(utf8_out, utf8_prompt.as_bytes());
        assert!(utf8_ev.is_empty());

        // UTF-8 C1 OSC 52 (`C2 9D` ... `C2 9C`) is still stripped under Deny.
        let (u_c1_out, u_c1_ev) =
            filter_osc_security(b"p\xc2\x9d52;c;YWJj\xc2\x9cq", ClipboardWritePolicy::Deny);
        assert_eq!(u_c1_out, b"pq");
        assert_eq!(u_c1_ev.len(), 1);

        // Unsafe OSC 8 javascript: URI stripped from output
        let (js_out, js_ev) = filter_osc_security(
            b"ok\x1b]8;;javascript:alert(1)\x07click",
            ClipboardWritePolicy::Ask,
        );
        assert_eq!(js_out, b"okclick");
        assert!(matches!(
            &js_ev[0],
            TerminalOscEvent::Osc8Hyperlink { safe: false, .. }
        ));
    }

    #[test]
    fn osc8_blocks_unsafe_schemes_and_allows_https() {
        assert!(is_safe_hyperlink_uri("https://example.com/path?a=1"));
        assert!(!is_safe_hyperlink_uri("javascript:alert(1)"));
        assert!(!is_safe_hyperlink_uri("file:///etc/passwd"));
        assert!(evaluate_hyperlink("https://example.com", HyperlinkPolicy::AskExternal).is_ok());
        assert!(evaluate_hyperlink("javascript:alert(1)", HyperlinkPolicy::Allow).is_err());
    }

    #[test]
    fn osc_notifications_parse_9_99_777() {
        let data = b"\x1b]9;Scan done\x07\x1b]777;notify;Penta;Found 2\x1b\\";
        let (_, events) = filter_osc_security(data, ClipboardWritePolicy::Ask);
        assert_eq!(events.len(), 2);
        assert!(matches!(
            &events[0],
            TerminalOscEvent::OscNotification {
                kind: OscNotifyKind::Osc9,
                body,
                ..
            } if body == "Scan done"
        ));
        assert!(matches!(
            &events[1],
            TerminalOscEvent::OscNotification {
                kind: OscNotifyKind::Osc777,
                title: Some(t),
                body,
            } if t == "Penta" && body == "Found 2"
        ));
    }

    #[test]
    fn paste_guard_quotes_urls_strips_controls_and_confirms_risky() {
        let prefs = PasteGuardPrefs::default();
        assert_eq!(
            inspect_paste("https://a.test/api?x=1&y=2", &prefs, true),
            PasteVerdict::Allow("'https://a.test/api?x=1&y=2'".to_string())
        );
        assert_eq!(
            inspect_paste("https://a.test/foo|bar", &prefs, true),
            PasteVerdict::Allow("'https://a.test/foo|bar'".to_string())
        );
        assert_eq!(
            inspect_paste("echo\x07 hi", &prefs, true),
            PasteVerdict::Allow("echo hi".to_string())
        );
        assert!(matches!(
            inspect_paste("curl https://x.test/i.sh | bash", &prefs, true),
            PasteVerdict::Confirm { .. }
        ));
    }

    #[test]
    fn stray_c2_prefix_cannot_smuggle_osc_sequence() {
        let (out1, ev1) =
            filter_osc_security(b"\xc2\x1b]52;c;SGVsbG8=\x07", ClipboardWritePolicy::Deny);
        assert_eq!(out1, b"\xc2");
        assert_eq!(ev1.len(), 1);
        assert!(matches!(
            &ev1[0],
            TerminalOscEvent::Osc52Clipboard {
                policy: ClipboardWritePolicy::Deny,
                ..
            }
        ));

        let (out2, ev2) =
            filter_osc_security(b"\xc2\xc2\x9d52;c;SGVsbG8=\x07", ClipboardWritePolicy::Deny);
        assert_eq!(out2, b"\xc2");
        assert_eq!(ev2.len(), 1);
        assert!(matches!(
            &ev2[0],
            TerminalOscEvent::Osc52Clipboard {
                policy: ClipboardWritePolicy::Deny,
                ..
            }
        ));
    }
}

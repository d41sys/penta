//! What a program asked of the app through the terminal: a clipboard write (OSC 52) and a
//! notification (OSC 9, 99, 777). Settings › Terminal decides each; a link (OSC 8) is only
//! filtered, since the screen draws no links of its own.

use std::time::{Duration, Instant};

use base64::Engine;
use pty::{OscNotifyKind, TerminalOscEvent};
use settings::terminal::{ClipboardWritePolicy, TerminalNotificationPrefs};
use weft::Act;
use weft::kit::Tone;

use crate::App;

/// The most a notification says: a program cannot fill the window with one.
const NOTICE_CHARS: usize = 200;

/// `bytes` less what the filter takes out, with what it found. Each mark (a byte offset in
/// `bytes`, ascending) is moved to the same place in what is left.
pub(super) fn guard<T>(
    filter: &mut pty::OscSecurityFilter,
    bytes: &[u8],
    marks: &mut [(usize, T)],
    policy: ClipboardWritePolicy,
) -> (Vec<u8>, Vec<TerminalOscEvent>) {
    let mut kept = Vec::with_capacity(bytes.len());
    let mut events = Vec::new();
    let mut at = 0;
    for (offset, _) in marks {
        let end = (*offset).clamp(at, bytes.len());
        let (part, found) = filter.process_chunk(&bytes[at..end], policy);
        kept.extend_from_slice(&part);
        events.extend(found);
        at = end;
        *offset = kept.len();
    }
    let (part, found) = filter.process_chunk(&bytes[at..], policy);
    kept.extend_from_slice(&part);
    events.extend(found);
    (kept, events)
}

/// How often one terminal may say a clipboard write was refused.
const REFUSAL_EVERY: Duration = Duration::from_secs(10);
/// How often one terminal may show a notification.
const NOTICE_EVERY: Duration = Duration::from_secs(1);

/// Keeps a program that prints requests in a loop from filling the window and the log with
/// toasts: each terminal says each kind of thing only so often.
#[derive(Debug, Default)]
pub(super) struct Quiet {
    refused: Option<Instant>,
    noticed: Option<Instant>,
}

impl Quiet {
    fn refusal(&mut self, now: Instant) -> bool {
        due(&mut self.refused, REFUSAL_EVERY, now)
    }

    fn notice(&mut self, now: Instant) -> bool {
        due(&mut self.noticed, NOTICE_EVERY, now)
    }
}

fn due(last: &mut Option<Instant>, every: Duration, now: Instant) -> bool {
    if last.is_some_and(|at| now.duration_since(at) < every) {
        return false;
    }
    *last = Some(now);
    true
}

/// What a clipboard request comes to under its policy.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Clipboard {
    /// Write this text.
    Write(String),
    /// Not written; the person is told why.
    Refused(&'static str),
    /// Not written, and nothing is said.
    Dropped,
}

/// Decides a clipboard write: only `Allow` writes, and only text. A read (an empty payload)
/// is never answered.
pub(super) fn clipboard(payload_b64: &str, policy: ClipboardWritePolicy) -> Clipboard {
    match policy {
        ClipboardWritePolicy::Deny => Clipboard::Dropped,
        ClipboardWritePolicy::Ask => Clipboard::Refused(
            "A program in the terminal asked to write the clipboard. It was not written: \
             Settings \u{203a} Terminal \u{203a} Clipboard writes is on Ask.",
        ),
        ClipboardWritePolicy::Allow => {
            if payload_b64.is_empty() {
                return Clipboard::Dropped;
            }
            let text = base64::engine::general_purpose::STANDARD
                .decode(payload_b64.trim())
                .ok()
                .and_then(|bytes| String::from_utf8(bytes).ok());
            match text {
                Some(text) => Clipboard::Write(text),
                None => Clipboard::Refused(
                    "A program in the terminal sent the clipboard something that is not text. \
                     It was not written.",
                ),
            }
        }
    }
}

/// The words of a notification, when its kind is let through.
pub(super) fn notice(
    kind: OscNotifyKind,
    title: Option<&str>,
    body: &str,
    prefs: &TerminalNotificationPrefs,
) -> Option<String> {
    let on = match kind {
        OscNotifyKind::Osc9 => prefs.osc9,
        OscNotifyKind::Osc99 => prefs.osc99,
        OscNotifyKind::Osc777 => prefs.osc777,
    };
    if !prefs.enabled || !on {
        return None;
    }
    let words = match title.map(str::trim).filter(|t| !t.is_empty()) {
        Some(title) => format!("{title}: {}", body.trim()),
        None => body.trim().to_string(),
    };
    let words: String = words.chars().take(NOTICE_CHARS).collect();
    (!words.is_empty()).then_some(words)
}

pub(super) fn apply(app: &mut App, act: &mut Act, sid: &str, event: TerminalOscEvent) {
    let now = Instant::now();
    match event {
        TerminalOscEvent::Osc52Clipboard {
            payload_b64,
            policy,
            ..
        } => match clipboard(&payload_b64, policy) {
            Clipboard::Write(text) => act.copy(text),
            Clipboard::Refused(why) => {
                let due = app
                    .terminal
                    .tab_by_id_mut(sid)
                    .is_some_and(|tab| tab.quiet.refusal(now));
                if due {
                    app.toast(Tone::Warning, why);
                }
            }
            Clipboard::Dropped => {}
        },
        TerminalOscEvent::OscNotification { kind, title, body } => {
            let prefs = app.shell.terminal_security_prefs.notifications.clone();
            if prefs.background_only && super::in_view(app, sid) {
                return;
            }
            if let Some(words) = notice(kind, title.as_deref(), &body, &prefs)
                && app
                    .terminal
                    .tab_by_id_mut(sid)
                    .is_some_and(|tab| tab.quiet.notice(now))
            {
                app.toast(Tone::Neutral, format!("Terminal: {words}"));
            }
        }
        TerminalOscEvent::Osc8Hyperlink { .. } => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_refused_clipboard_write_leaves_the_output_and_the_marks_follow() {
        let mut filter = pty::OscSecurityFilter::default();
        let bytes = b"ab\x1b]52;c;aGVsbG8=\x07cd";
        let mut marks = [(1, 'x'), (bytes.len() - 1, 'y')];
        let (kept, events) = guard(&mut filter, bytes, &mut marks, ClipboardWritePolicy::Ask);
        assert_eq!(kept, b"abcd");
        assert_eq!(
            marks,
            [(1, 'x'), (3, 'y')],
            "the second mark is still before `d`"
        );
        assert!(matches!(
            events.as_slice(),
            [TerminalOscEvent::Osc52Clipboard { payload_b64, .. }] if payload_b64 == "aGVsbG8="
        ));
    }

    #[test]
    fn a_sequence_cut_by_the_end_of_a_batch_is_read_whole_with_the_next() {
        let mut filter = pty::OscSecurityFilter::default();
        let mut none: [(usize, ()); 0] = [];
        let (first, found) = guard(
            &mut filter,
            b"a\x1b]9;bui",
            &mut none,
            ClipboardWritePolicy::Deny,
        );
        assert_eq!(first, b"a");
        assert!(found.is_empty());
        let (_, found) = guard(
            &mut filter,
            b"ld done\x07b",
            &mut none,
            ClipboardWritePolicy::Deny,
        );
        assert!(matches!(
            found.as_slice(),
            [TerminalOscEvent::OscNotification { body, .. }] if body == "build done"
        ));
    }

    #[test]
    fn a_terminal_says_each_kind_of_thing_only_so_often() {
        let mut quiet = Quiet::default();
        let start = Instant::now();
        assert!(quiet.refusal(start));
        assert!(!quiet.refusal(start + REFUSAL_EVERY / 2));
        assert!(
            quiet.notice(start),
            "a refusal does not silence a notification"
        );
        assert!(!quiet.notice(start));
        assert!(quiet.notice(start + NOTICE_EVERY));
        assert!(quiet.refusal(start + REFUSAL_EVERY));
    }

    #[test]
    fn only_allow_writes_the_clipboard_and_only_text() {
        let hello = "aGVsbG8=";
        assert_eq!(
            clipboard(hello, ClipboardWritePolicy::Allow),
            Clipboard::Write("hello".into())
        );
        assert_eq!(
            clipboard(hello, ClipboardWritePolicy::Deny),
            Clipboard::Dropped
        );
        assert!(matches!(
            clipboard(hello, ClipboardWritePolicy::Ask),
            Clipboard::Refused(_)
        ));
        // A read, bytes that are not text, and what is not base64 write nothing.
        assert_eq!(
            clipboard("", ClipboardWritePolicy::Allow),
            Clipboard::Dropped
        );
        assert!(matches!(
            clipboard("//79", ClipboardWritePolicy::Allow),
            Clipboard::Refused(_)
        ));
        assert!(matches!(
            clipboard("not base64!", ClipboardWritePolicy::Allow),
            Clipboard::Refused(_)
        ));
    }

    #[test]
    fn a_notification_is_let_through_by_its_kind_and_cut_short() {
        let mut prefs = TerminalNotificationPrefs {
            enabled: true,
            osc9: true,
            osc99: false,
            osc777: true,
            background_only: false,
        };
        assert_eq!(
            notice(OscNotifyKind::Osc777, Some("build"), "done", &prefs).as_deref(),
            Some("build: done")
        );
        assert_eq!(
            notice(OscNotifyKind::Osc9, None, " done ", &prefs).as_deref(),
            Some("done")
        );
        assert_eq!(notice(OscNotifyKind::Osc99, None, "done", &prefs), None);
        assert_eq!(notice(OscNotifyKind::Osc9, None, "  ", &prefs), None);
        let long = "x".repeat(5_000);
        assert_eq!(
            notice(OscNotifyKind::Osc9, None, &long, &prefs).map(|w| w.chars().count()),
            Some(NOTICE_CHARS)
        );
        prefs.enabled = false;
        assert_eq!(notice(OscNotifyKind::Osc9, None, "done", &prefs), None);
    }
}

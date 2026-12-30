//! Turns a PTY's byte stream into what the screen shows plus typed [`Mark`]s.
//!
//! The shell integration reports its prompt, commands and directory with OSC sequences
//! (`133;A/B/C/D`, `7`, and Penta's `6973;...`). [`MarkParser`] removes those sequences from
//! the bytes meant for the emulator and returns them as marks, each placed at the byte offset of
//! the screen bytes where it happened. Every other sequence passes through untouched.
//!
//! Sequences that carry the session's secret (`hello`, `gate`, `drain`, ...) are parsed into
//! crate-private events: the session acts on them and the pane never sees them.

use serde::Deserialize;

/// Longest OSC the parser holds back to decide on. Longer ones that start like Penta's are
/// dropped up to their end; a gate request carries a command line, so the bound is generous.
pub(crate) const MAX_OSC_BYTES: usize = 128 * 1024;

/// How the session's shell was started, as far as checking goes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Integration {
    /// The hook is installed and answered: Enter at its prompt is checked.
    Present {
        shell: ShellKind,
        /// The line editor takes pastes in bracketed-paste mode, so a pasted newline is text,
        /// not Enter.
        bracketed_paste: bool,
    },
    /// No hook: nothing typed here is checked. `reason` says why, for the pane header.
    Absent { reason: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShellKind {
    Zsh,
    Bash,
}

/// What the shell reported before a prompt (`OSC 6973;prompt`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PromptInfo {
    pub cwd: String,
    /// Exit status of the last command.
    pub status: i32,
    pub duration_ms: u64,
    pub jobs: u32,
    pub venv: Option<String>,
    pub user: String,
    pub host: String,
    pub branch: Option<String>,
    pub dirty: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Mark {
    /// First mark of a session.
    Integration(Integration),
    /// A prompt is being drawn (`133;A`).
    PromptStart,
    /// The prompt is drawn; typing starts here (`133;B`).
    PromptEnd,
    /// The gate allowed `line`, which is exactly what the shell runs (after history expansion).
    /// Emitted by the session, never by the shell.
    CommandStart {
        id: u64,
        line: String,
    },
    /// The gate refused `line`, or did not answer in time: the shell did not run it.
    CommandRefused {
        id: u64,
        line: String,
        reason: String,
    },
    /// The shell ran a line that did not pass the gate (its hook was bypassed).
    CommandUnchecked {
        line: String,
    },
    /// The shell's Penta hook is not what it was: a line changed or removed part of it, or the
    /// prompt came back without the hook running. Lines are not checked from here until the
    /// next one passes the gate again.
    HookChanged {
        reason: String,
    },
    /// The command's output starts (`133;C`).
    OutputStart,
    /// The command ended (`133;D`).
    CommandEnd {
        exit: Option<i32>,
        duration_ms: Option<u64>,
    },
    /// The shell's working directory (`OSC 7`), percent-decoded.
    Directory(String),
    Prompt(PromptInfo),
    /// Penta's native prompt data (`6973;nprompt`).
    NativePrompt {
        home: Option<String>,
        node: Option<String>,
    },
    /// Tab-completion candidates (`6973;complete`), raw JSON; the pane checks its token.
    Complete(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlacedMark {
    /// Offset into [`Marked::screen`] where the mark happened; ascending within a [`Marked`].
    pub at: usize,
    pub mark: Mark,
}

/// A piece of output: what to feed the emulator and the marks inside it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Marked {
    pub screen: Vec<u8>,
    pub marks: Vec<PlacedMark>,
}

/// A request or report that carries the session's secret; the session acts on these.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Event {
    Mark(Mark),
    Hello {
        secret: String,
        shell: ShellKind,
        bracketed_paste: bool,
    },
    Gate {
        secret: String,
        id: u64,
        nonce: String,
        payload: String,
    },
    Drain {
        secret: String,
        nonce: String,
    },
    /// The shell ran a line without asking.
    Unchecked {
        secret: String,
        line: String,
    },
    /// The hook ran for this prompt (sent before the prompt is drawn).
    Ready {
        secret: String,
        /// The shell's own count of lines it took (zsh `$HISTCMD`), when it reports one.
        lines: Option<u64>,
    },
    /// The hook found itself changed by the previous line.
    Tamper {
        secret: String,
        reason: String,
    },
    /// The shell asked and got no answer in time, and did not run the line.
    NoAnswer {
        secret: String,
        id: u64,
        line: String,
    },
    /// The command ended (`133;D`). Any program can print one; only the hook knows the secret.
    CommandEnd {
        secret: Option<String>,
        exit: Option<i32>,
        duration_ms: Option<u64>,
    },
    /// The hook could not start, so it has no secret to prove it with.
    NoHook {
        reason: String,
    },
}

impl Event {
    /// The mark in it for a shell that has no secret.
    pub(crate) fn into_mark(self) -> Option<Mark> {
        match self {
            Self::Mark(mark) => Some(mark),
            Self::CommandEnd {
                exit, duration_ms, ..
            } => Some(Mark::CommandEnd { exit, duration_ms }),
            _ => None,
        }
    }
}

/// Incremental parser of a PTY's output. Feed it each read as it comes; it keeps what a split
/// sequence needs between calls.
#[derive(Debug, Default)]
pub struct MarkParser {
    /// Bytes of an escape sequence not yet decided on: empty, `ESC`, or `ESC ] body...`.
    held: Vec<u8>,
    /// The held OSC outgrew [`MAX_OSC_BYTES`]; its bytes are dropped up to its end.
    overflow: bool,
}

impl MarkParser {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The screen bytes and marks in `input`. Marks the session itself makes (command start,
    /// refusal, integration) only appear in a session's output, not here.
    pub fn feed(&mut self, input: &[u8]) -> Marked {
        let mut screen = Vec::with_capacity(input.len());
        let mut events = Vec::new();
        self.feed_events(input, &mut screen, &mut events);
        Marked {
            screen,
            marks: events
                .into_iter()
                .filter_map(|(at, event)| {
                    Some(PlacedMark {
                        at,
                        mark: event.into_mark()?,
                    })
                })
                .collect(),
        }
    }

    pub(crate) fn feed_events(
        &mut self,
        input: &[u8],
        screen: &mut Vec<u8>,
        events: &mut Vec<(usize, Event)>,
    ) {
        const ESC: u8 = 0x1b;
        let mut i = 0;
        while i < input.len() {
            if self.overflow {
                match input[i] {
                    0x07 => {
                        i += 1;
                        self.discard();
                    }
                    // Its terminator, or the start of something else: either way it ends.
                    ESC if input.get(i + 1) == Some(&b'\\') => {
                        i += 2;
                        self.discard();
                    }
                    ESC => self.discard(),
                    _ => i += 1,
                }
                continue;
            }
            if self.held.is_empty() {
                match input[i..].iter().position(|&b| b == ESC) {
                    None => {
                        screen.extend_from_slice(&input[i..]);
                        return;
                    }
                    Some(p) => {
                        screen.extend_from_slice(&input[i..i + p]);
                        self.held.push(ESC);
                        i += p + 1;
                    }
                }
                continue;
            }
            let b = input[i];
            if self.held.len() == 1 {
                if b == b']' {
                    self.held.push(b);
                    i += 1;
                } else {
                    // Not an OSC: the ESC is the screen's, and `b` is read again from the top.
                    screen.append(&mut self.held);
                }
                continue;
            }
            // Inside `ESC ] body`.
            if self.held.last() == Some(&ESC) {
                if b == b'\\' {
                    self.held.pop();
                    i += 1;
                    self.finish(screen, events, b"\x1b\\");
                } else {
                    // An ESC that does not end the sequence ends it as aborted: what was held
                    // goes to the screen unless it was Penta's, and the new ESC starts afresh.
                    self.held.pop();
                    self.abort(screen);
                }
                continue;
            }
            match b {
                0x07 => {
                    i += 1;
                    self.finish(screen, events, b"\x07");
                }
                ESC => {
                    self.held.push(ESC);
                    i += 1;
                }
                _ => {
                    self.held.push(b);
                    i += 1;
                    if !self.is_pentas_so_far() {
                        screen.append(&mut self.held);
                    } else if self.held.len() > MAX_OSC_BYTES {
                        self.held.clear();
                        self.overflow = true;
                    }
                }
            }
        }
    }

    /// Whether the held `ESC ] ...` can still be one of the sequences the parser takes: it
    /// starts with `133;`, `7;` or `6973;` (or is a prefix of one).
    fn is_pentas_so_far(&self) -> bool {
        let body = &self.held[2..];
        PREFIXES
            .iter()
            .any(|p| p.starts_with(body) || body.starts_with(p))
    }

    fn discard(&mut self) {
        self.held.clear();
        self.overflow = false;
    }

    /// The held sequence ended without a terminator. Penta's own sequences are dropped, any
    /// other goes to the screen. The ESC that ended it starts the next one.
    fn abort(&mut self, screen: &mut Vec<u8>) {
        if !self.is_pentas_complete_prefix() {
            screen.append(&mut self.held);
        } else {
            self.held.clear();
        }
        self.held.push(0x1b);
    }

    fn is_pentas_complete_prefix(&self) -> bool {
        self.held.len() >= 2 && PREFIXES.iter().any(|p| self.held[2..].starts_with(p))
    }

    /// The held `ESC ] body` was terminated.
    fn finish(&mut self, screen: &mut Vec<u8>, events: &mut Vec<(usize, Event)>, end: &[u8]) {
        let held = std::mem::take(&mut self.held);
        let body = &held[2..];
        let at = screen.len();
        let parsed = std::str::from_utf8(body).ok().and_then(parse_body);
        match parsed {
            Some(Some(event)) => events.push((at, event)),
            // One of Penta's, but malformed or not to be shown: dropped.
            Some(None) => {}
            None => {
                // Not Penta's: the screen gets it as it came (BEL or ST, as it was ended).
                screen.extend_from_slice(&held);
                screen.extend_from_slice(end);
            }
        }
    }
}

const PREFIXES: [&[u8]; 3] = [b"133;", b"7;", b"6973;"];

/// `None`: not one of Penta's sequences. `Some(None)`: Penta's, with nothing to report.
fn parse_body(body: &str) -> Option<Option<Event>> {
    if let Some(rest) = body.strip_prefix("133;") {
        return Some(parse_133(rest));
    }
    if let Some(rest) = body.strip_prefix("7;") {
        return Some(parse_directory(rest).map(|d| Event::Mark(Mark::Directory(d))));
    }
    let rest = body.strip_prefix("6973;")?;
    Some(parse_6973(rest))
}

fn parse_133(rest: &str) -> Option<Event> {
    let mut parts = rest.split(';');
    match parts.next()? {
        "A" => Some(Event::Mark(Mark::PromptStart)),
        "B" => Some(Event::Mark(Mark::PromptEnd)),
        "C" => Some(Event::Mark(Mark::OutputStart)),
        "D" => {
            let mut exit = None;
            let mut duration_ms = None;
            let mut secret = None;
            for part in parts {
                if let Some(ms) = part.strip_prefix("dur=") {
                    duration_ms = ms.parse().ok();
                } else if let Some(s) = part.strip_prefix("penta=") {
                    secret = is_secret(s).then(|| s.to_string());
                } else if exit.is_none() && !part.contains('=') {
                    exit = part.parse().ok();
                }
            }
            Some(Event::CommandEnd {
                secret,
                exit,
                duration_ms,
            })
        }
        _ => None,
    }
}

/// The path of an OSC 7 `file://host/path` URL, percent-decoded; `None` unless absolute.
fn parse_directory(url: &str) -> Option<String> {
    let path = url.strip_prefix("file://")?;
    let path = &path[path.find('/')?..];
    let mut out = Vec::with_capacity(path.len());
    let bytes = path.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && let Some(hex) = path.get(i + 1..i + 3)
            && let Ok(b) = u8::from_str_radix(hex, 16)
        {
            out.push(b);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

#[derive(Deserialize, Default)]
struct RawPrompt {
    #[serde(default)]
    cwd: String,
    #[serde(default)]
    status: i32,
    #[serde(default)]
    duration_ms: u64,
    #[serde(default)]
    jobs: u32,
    #[serde(default)]
    venv: Option<String>,
    #[serde(default)]
    user: String,
    #[serde(default)]
    host: String,
    #[serde(default)]
    git: Option<RawGit>,
}

#[derive(Deserialize)]
struct RawGit {
    branch: String,
    #[serde(default)]
    dirty: Option<bool>,
}

#[derive(Deserialize)]
struct RawNativePrompt {
    #[serde(default)]
    home: Option<String>,
    #[serde(default)]
    node: Option<String>,
}

fn parse_6973(rest: &str) -> Option<Event> {
    let (kind, args) = rest.split_once(';').unwrap_or((rest, ""));
    match kind {
        "prompt" => {
            let raw: RawPrompt = serde_json::from_str(args).ok()?;
            let (branch, dirty) = raw.git.map_or((None, None), |g| (Some(g.branch), g.dirty));
            Some(Event::Mark(Mark::Prompt(PromptInfo {
                cwd: raw.cwd,
                status: raw.status,
                duration_ms: raw.duration_ms,
                jobs: raw.jobs,
                venv: raw.venv,
                user: raw.user,
                host: raw.host,
                branch,
                dirty,
            })))
        }
        "nprompt" => {
            let raw: RawNativePrompt = serde_json::from_str(args).ok()?;
            Some(Event::Mark(Mark::NativePrompt {
                home: raw.home,
                node: raw.node,
            }))
        }
        "complete" => Some(Event::Mark(Mark::Complete(args.to_string()))),
        "hello" => {
            let mut p = args.split(';');
            let secret = p.next().filter(|s| is_secret(s))?.to_string();
            let mut shell = None;
            let mut bracketed_paste = false;
            for kv in p {
                match kv.split_once('=')? {
                    ("shell", "zsh") => shell = Some(ShellKind::Zsh),
                    ("shell", "bash") => shell = Some(ShellKind::Bash),
                    ("bp", v) => bracketed_paste = v == "1",
                    _ => {}
                }
            }
            Some(Event::Hello {
                secret,
                shell: shell?,
                bracketed_paste,
            })
        }
        "gate" => {
            let mut p = args.splitn(4, ';');
            let secret = p.next().filter(|s| is_secret(s))?.to_string();
            let id = p.next()?.parse().ok()?;
            let nonce = p.next().filter(|s| is_secret(s))?.to_string();
            Some(Event::Gate {
                secret,
                id,
                nonce,
                payload: p.next()?.to_string(),
            })
        }
        "drain" => {
            let (secret, nonce) = args.split_once(';')?;
            Some(Event::Drain {
                secret: secret.to_string(),
                nonce: nonce.to_string(),
            })
        }
        "ready" => {
            let (secret, lines) = match args.split_once(';') {
                Some((s, n)) => (s, n.parse().ok()),
                None => (args, None),
            };
            Some(Event::Ready {
                secret: secret.to_string(),
                lines,
            })
        }
        "tamper" => {
            let (secret, reason) = args.split_once(';')?;
            Some(Event::Tamper {
                secret: secret.to_string(),
                reason: serde_json::from_str(reason).ok()?,
            })
        }
        "unchecked" => {
            let (secret, line) = args.split_once(';')?;
            Some(Event::Unchecked {
                secret: secret.to_string(),
                line: serde_json::from_str(line).ok()?,
            })
        }
        "timeout" => {
            let mut p = args.splitn(3, ';');
            Some(Event::NoAnswer {
                secret: p.next()?.to_string(),
                id: p.next()?.parse().ok()?,
                line: serde_json::from_str(p.next()?).ok()?,
            })
        }
        "nohook" => Some(Event::NoHook {
            reason: args.chars().filter(|c| !c.is_control()).take(200).collect(),
        }),
        _ => None,
    }
}

/// A secret or nonce as the hooks print it: lowercase hex, 16 to 64 digits.
pub(crate) fn is_secret(s: &str) -> bool {
    (16..=64).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(chunks: &[&[u8]]) -> Marked {
        let mut p = MarkParser::new();
        let mut all = Marked::default();
        for c in chunks {
            let m = p.feed(c);
            let base = all.screen.len();
            all.screen.extend(m.screen);
            all.marks.extend(m.marks.into_iter().map(|pm| PlacedMark {
                at: pm.at + base,
                mark: pm.mark,
            }));
        }
        all
    }

    #[test]
    fn marks_leave_the_screen_bytes_and_sit_where_they_happened() {
        let m = parse(&[b"ab\x1b]133;A\x1b\\cd\x1b]133;B\x07ef\x1b]133;D;3;dur=42\x1b\\"]);
        assert_eq!(m.screen, b"abcdef");
        assert_eq!(
            m.marks,
            [
                PlacedMark {
                    at: 2,
                    mark: Mark::PromptStart
                },
                PlacedMark {
                    at: 4,
                    mark: Mark::PromptEnd
                },
                PlacedMark {
                    at: 6,
                    mark: Mark::CommandEnd {
                        exit: Some(3),
                        duration_ms: Some(42)
                    }
                },
            ]
        );
    }

    #[test]
    fn a_sequence_split_anywhere_gives_the_same_result() {
        let whole: &[u8] =
            b"x\x1b]133;C\x1b\\y\x1b]7;file://h/a%20b\x1b\\\x1b[31mz\x1b]0;title\x07";
        let want = parse(&[whole]);
        assert_eq!(want.screen, b"xy\x1b[31mz\x1b]0;title\x07");
        for cut in 1..whole.len() {
            let got = parse(&[&whole[..cut], &whole[cut..]]);
            assert_eq!(got.screen, want.screen, "cut at {cut}");
            assert_eq!(got.marks, want.marks, "cut at {cut}");
        }
        assert_eq!(
            want.marks[1].mark,
            Mark::Directory("/a b".to_string()),
            "{:?}",
            want.marks
        );
    }

    #[test]
    fn prompt_data_becomes_a_typed_mark() {
        let m = parse(&[
            b"\x1b]6973;prompt;{\"cwd\":\"/tmp\",\"status\":2,\"duration_ms\":15,\"jobs\":1,\"venv\":null,\"user\":\"u\",\"host\":\"h\",\"git\":{\"branch\":\"main\",\"dirty\":false}}\x1b\\",
        ]);
        assert!(m.screen.is_empty());
        assert_eq!(
            m.marks[0].mark,
            Mark::Prompt(PromptInfo {
                cwd: "/tmp".into(),
                status: 2,
                duration_ms: 15,
                jobs: 1,
                venv: None,
                user: "u".into(),
                host: "h".into(),
                branch: Some("main".into()),
                dirty: Some(false),
            })
        );
    }

    #[test]
    fn other_sequences_and_lone_escapes_pass_through_unchanged() {
        let input: &[u8] = b"\x1b[1mbold\x1b[0m \x1b]8;;http://x\x1b\\link\x1b]8;;\x1b\\ \x1b";
        let mut p = MarkParser::new();
        let m = p.feed(input);
        // The trailing ESC is held until the next byte says what it starts.
        assert_eq!(m.screen, &input[..input.len() - 1]);
        let m2 = p.feed(b"[2J");
        assert_eq!(m2.screen, b"\x1b[2J");
        assert!(m.marks.is_empty() && m2.marks.is_empty());
    }

    #[test]
    fn requests_with_the_secret_are_events_not_screen_bytes() {
        let mut p = MarkParser::new();
        let mut screen = Vec::new();
        let mut events = Vec::new();
        p.feed_events(
            b"a\x1b]6973;gate;0123456789abcdef;7;fedcba9876543210;{\"line\":\"ls\"}\x1b\\b",
            &mut screen,
            &mut events,
        );
        assert_eq!(screen, b"ab");
        assert_eq!(
            events,
            [(
                1,
                Event::Gate {
                    secret: "0123456789abcdef".into(),
                    id: 7,
                    nonce: "fedcba9876543210".into(),
                    payload: "{\"line\":\"ls\"}".into()
                }
            )]
        );
    }

    #[test]
    fn an_aborted_or_endless_penta_sequence_cannot_swallow_later_output() {
        // An ESC that is not a terminator ends it; the output after it shows.
        let m = parse(&[b"\x1b]133;A rest\x1b[31mred\x1b[0m"]);
        assert_eq!(m.screen, b"\x1b[31mred\x1b[0m");
        // One that never ends is bounded.
        let mut p = MarkParser::new();
        let big = vec![b'x'; MAX_OSC_BYTES + 10];
        let mut shown = p.feed(b"\x1b]6973;gate;");
        shown.screen.extend(p.feed(&big).screen);
        shown.screen.extend(p.feed(b"\x1b\\after").screen);
        assert_eq!(shown.screen, b"after");
    }

    #[test]
    fn malformed_marks_are_dropped_not_shown() {
        let m = parse(&[b"1\x1b]133;Z\x1b\\2\x1b]6973;prompt;{nope\x1b\\3\x1b]7;notaurl\x1b\\4"]);
        assert_eq!(m.screen, b"1234");
        assert!(m.marks.is_empty());
    }
}

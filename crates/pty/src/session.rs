//! The exchange between the shell's hook and Penta, on the session's reader thread, and what the
//! pane can ask about it ([`Checking`], [`PtyIo::paste`], [`PtyIo::type_command`]).
//!
//! The exchange, per Enter at the prompt (zsh: the `accept-line` widget; bash: the DEBUG trap
//! of the first command of the line):
//!
//! 1. At its first prompt the hook makes a secret `S` (128 bits from the OS, never exported,
//!    never in the environment or on disk) and reports it once: `OSC 6973;hello;S;shell=..`.
//!    Penta keeps the first `S` it sees.
//! 2. The hook prints `OSC 6973;gate;S;id;nonce;{json}`: the line, as the shell will run it,
//!    and the aliases it uses. `id` rises by one per request, `nonce` is fresh and random.
//! 3. Penta checks `S` and `id`, throws away the input typed ahead, asks the [`CommandGate`]
//!    about the line and its alias expansions, and writes `: PENTA-GATE-<id>-<nonce>-A` (or
//!    `-R <reason>`) into the terminal's input.
//! 4. The hook reads lines until that exact one, for at most the wait Penta announced. Any
//!    other answer, or none, and the line is not run.
//!
//! When the line is over the hook prints `OSC 133;D;exit;dur=..;penta=S`; one without `S` ends
//! nothing.
//!
//! A program cannot answer for Penta: it would need the nonce, which only travels in the
//! output stream. It cannot ask either: it would need `S`.

use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, mpsc};
use std::time::Duration;

use crate::gate::{
    CheckedLine, CommandGate, Verdict, opens_here_document, sources_a_file, validate_line,
};
use crate::marks::{Event, Integration, Mark, ShellKind, is_secret};
use crate::{PtyError, PtyIo};

/// Where the hooked shell is in its cycle. Written by the reader thread from the marks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum Phase {
    /// Hook installed, first prompt not reached.
    Starting = 0,
    AtPrompt = 1,
    Running = 2,
    /// A line ran without passing the gate.
    Bypassed = 3,
    /// No hook, or it reported it could not start.
    NoHook = 4,
    /// The hook was changed or removed by a line, or the prompt came back without it.
    Changed = 5,
}

impl Phase {
    fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::AtPrompt,
            2 => Self::Running,
            3 => Self::Bypassed,
            4 => Self::NoHook,
            5 => Self::Changed,
            _ => Self::Starting,
        }
    }
}

/// What the reader thread knows that the pane may ask for.
#[derive(Debug)]
pub(crate) struct GateShared {
    phase: AtomicU8,
    bracketed_paste: AtomicBool,
    /// A file was read into the shell by an allowed line: what it defined runs unseen.
    sourced: AtomicBool,
    /// The hook ran for a prompt since the last command started.
    ready_since_command: AtomicBool,
    /// The allowed line's command started (its output-start mark came).
    output_started: AtomicBool,
    /// An allowed line runs. Only what carries the secret changes it: any program can print the
    /// marks that move the phase.
    line_runs: AtomicBool,
}

impl GateShared {
    pub(crate) fn new(hooked: bool) -> Self {
        Self {
            phase: AtomicU8::new(if hooked {
                Phase::Starting
            } else {
                Phase::NoHook
            } as u8),
            bracketed_paste: AtomicBool::new(false),
            sourced: AtomicBool::new(false),
            ready_since_command: AtomicBool::new(false),
            output_started: AtomicBool::new(false),
            line_runs: AtomicBool::new(false),
        }
    }

    /// Whether no line of the user's runs, the shell being at its prompt or on its way. `None`
    /// when there is no hook to say so. A hook lost with a line leaves that line running.
    #[cfg(unix)]
    pub(crate) fn between_lines(&self) -> Option<bool> {
        if self.line_runs.load(Ordering::Acquire) {
            return Some(false);
        }
        (!self.lost()).then_some(true)
    }

    /// Whether the hook may be at work: no line that Penta allowed has started. So also at the
    /// prompt, and before the first one.
    pub(crate) fn no_line_started(&self) -> bool {
        !self.lost()
            && !(self.line_runs.load(Ordering::Acquire)
                && self.output_started.load(Ordering::Acquire))
    }

    fn phase(&self) -> Phase {
        Phase::from_u8(self.phase.load(Ordering::Acquire))
    }

    /// The check was lost: that holds for the rest of the session.
    fn lost(&self) -> bool {
        matches!(
            self.phase(),
            Phase::Bypassed | Phase::Changed | Phase::NoHook
        )
    }

    /// Moves to `phase`, unless the check was lost.
    fn set(&self, phase: Phase) {
        if !self.lost() {
            self.phase.store(phase as u8, Ordering::Release);
        }
    }
}

/// Is a shell's next Enter checked? See the module docs of the contract: only a hooked shell at
/// its prompt is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Checking {
    /// Hooked shell, first prompt not yet reached.
    Starting,
    /// The hooked shell is at its prompt: the next Enter is checked.
    Checked,
    /// A checked command is running and typing goes to it. `program` is the foreground
    /// process; `None` while the shell itself runs a builtin or function.
    Running {
        program: Option<String>,
    },
    Unchecked(Unchecked),
}

/// Why what is typed is not checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unchecked {
    /// A shell without Penta's hook (fish, nu, sh, no integration folder, or the hook failed).
    NoHook,
    /// The shell ran a line that skipped the gate.
    HookBypassed,
    /// A line changed or removed the shell's Penta hook (or the prompt came back without it).
    HookChanged,
    /// A file was read into the shell (`source`): what it defined runs without being checked.
    SourcedCode,
    /// A shell (bash, zsh, ...) inside this one.
    NestedShell(String),
    /// ssh, mosh, telnet, su, tmux, a container shell, ...
    Remote(String),
    /// A read-eval loop (python, node, psql, ...).
    Repl(String),
    /// A program that took raw keys (vim, less, htop); it can run commands itself.
    FullScreen(String),
}

impl Checking {
    /// Not checked: the pane header says so.
    #[must_use]
    pub const fn is_unchecked(&self) -> bool {
        matches!(self, Self::Unchecked(_))
    }
}

impl std::fmt::Display for Unchecked {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoHook => f.write_str("this shell has no Penta hook"),
            Self::HookBypassed => f.write_str("a command skipped the check"),
            Self::HookChanged => f.write_str("a command changed the shell's Penta hook"),
            Self::SourcedCode => {
                f.write_str("a sourced file's functions and aliases run without being checked")
            }
            Self::NestedShell(n) => write!(f, "a nested shell ({n}) is running"),
            Self::Remote(n) => write!(f, "{n} is running; its commands are not checked"),
            Self::Repl(n) => write!(f, "{n} is running; what you type there is not checked"),
            Self::FullScreen(n) => write!(f, "{n} has the keyboard and can run commands"),
        }
    }
}

/// Why a paste or a typed command did not go to the terminal.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PasteRefused {
    #[error("the text holds a control character (U+{0:04X})")]
    ControlCharacter(u32),
    #[error(
        "this shell takes a pasted newline as Enter; paste one line at a time (bash 3.2 has no bracketed paste)"
    )]
    NewlinesWithoutBracketedPaste,
    #[error("the shell is not at a checked prompt")]
    NotAtPrompt,
    #[error("this cannot be typed as a command: {0}")]
    Invalid(String),
    #[error("the terminal did not take the text: {0}")]
    Write(String),
}

const SHELLS: &[&str] = &[
    "sh", "bash", "zsh", "fish", "dash", "ksh", "mksh", "ash", "tcsh", "csh", "nu", "nushell",
    "xonsh", "pwsh", "elvish", "rbash", "busybox",
];
const REMOTE: &[&str] = &[
    "ssh",
    "mosh",
    "mosh-client",
    "telnet",
    "su",
    "login",
    "tmux",
    "screen",
];
/// Remote only while they hold the keyboard (`docker exec -it`); `docker ps` is a plain program.
const REMOTE_WHEN_RAW: &[&str] = &["docker", "podman", "kubectl", "sudo", "doas", "nsenter"];
const REPLS: &[&str] = &[
    "python",
    "python2",
    "python3",
    "ipython",
    "node",
    "nodejs",
    "deno",
    "bun",
    "irb",
    "pry",
    "lua",
    "luajit",
    "psql",
    "mysql",
    "mariadb",
    "sqlite3",
    "redis-cli",
    "mongosh",
    "mongo",
    "ghci",
    "sbcl",
    "julia",
    "R",
    "php",
    "perl",
    "lldb",
    "gdb",
    "swift",
    "scala",
    "clojure",
    "iex",
    "erl",
    "sqlcipher",
    "bc",
    "dc",
];

/// `-zsh` -> `zsh`, `python3.12` -> `python3`.
fn base_name(name: &str) -> &str {
    let name = name.trim_start_matches('-');
    let name = name.rsplit('/').next().unwrap_or(name);
    match name.find('.').filter(|_| !name.starts_with('.')) {
        Some(dot)
            if name[..dot]
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-') =>
        {
            &name[..dot]
        }
        _ => name,
    }
}

/// What a foreground program that is not the hooked shell means for checking. `raw` is whether
/// it reads keys one by one (its terminal is out of line mode).
pub(crate) fn classify_foreground(name: &str, raw: bool) -> Checking {
    let lower = base_name(name).to_ascii_lowercase();
    let base = lower.as_str();
    let shown = name.trim_start_matches('-').to_string();
    if SHELLS.contains(&base) {
        Checking::Unchecked(Unchecked::NestedShell(shown))
    } else if REMOTE.contains(&base) || (raw && REMOTE_WHEN_RAW.contains(&base)) {
        Checking::Unchecked(Unchecked::Remote(shown))
    } else if REPLS.contains(&base) {
        Checking::Unchecked(Unchecked::Repl(shown))
    } else if raw {
        Checking::Unchecked(Unchecked::FullScreen(shown))
    } else {
        Checking::Running {
            program: Some(shown),
        }
    }
}

impl PtyIo {
    /// Whether the next Enter here is checked; see [`Checking`]. Looks up the foreground
    /// process, so poll it a few times a second and when a mark arrives, not per frame.
    #[must_use]
    pub fn checking(&self) -> Checking {
        match self.gate.phase() {
            Phase::NoHook => return Checking::Unchecked(Unchecked::NoHook),
            Phase::Bypassed => return Checking::Unchecked(Unchecked::HookBypassed),
            Phase::Changed => return Checking::Unchecked(Unchecked::HookChanged),
            _ => {}
        }
        if self.gate.sourced.load(Ordering::Acquire) {
            return Checking::Unchecked(Unchecked::SourcedCode);
        }
        if self.shell_in_foreground() == Some(false) {
            if let Some(name) = self.foreground_process() {
                let raw = self.foreground_in_line_mode() == Some(false);
                return classify_foreground(&name, raw);
            }
            return Checking::Running { program: None };
        }
        match self.gate.phase() {
            Phase::AtPrompt => Checking::Checked,
            Phase::Running => {
                // The shell itself reads keys (its line editor) but its hook has not run since
                // the line that was allowed: the hook is gone (`exec`, a removed prompt command).
                // Never "checked" from silence.
                let waiting = self.gate.output_started.load(Ordering::Acquire)
                    && self.foreground_in_line_mode() == Some(false);
                // With the hook run, the prompt's end mark makes it `Checked`; keys sent before the
                // prompt is drawn could be lost, so it is not claimed earlier.
                if waiting && !self.gate.ready_since_command.load(Ordering::Acquire) {
                    Checking::Unchecked(Unchecked::HookChanged)
                } else {
                    Checking::Running { program: None }
                }
            }
            _ => Checking::Starting,
        }
    }

    /// Sends pasted text. `bracketed` is whether the terminal emulator is in bracketed-paste
    /// mode (the program asked for it).
    ///
    /// Control characters other than tab, newline and carriage return are refused, so a paste
    /// cannot carry an escape sequence (a bracketed paste's end marker, a key binding). Newlines
    /// are written as `\r`, which is what Enter sends.
    ///
    /// At a hooked prompt a bracketed paste lands in the line editor as text and never runs by
    /// itself: Enter then checks the whole buffer. Without bracketed paste a pasted newline
    /// would be an Enter for each line, so text with a newline is refused there (one trailing
    /// newline is dropped, so a copied command still pastes).
    pub fn paste(&self, text: &str, bracketed: bool) -> Result<(), PasteRefused> {
        if let Some(c) = text
            .chars()
            .find(|c| c.is_control() && !matches!(c, '\t' | '\n' | '\r'))
        {
            return Err(PasteRefused::ControlCharacter(u32::from(c)));
        }
        let text = text.replace("\r\n", "\n").replace('\r', "\n");
        let at_hooked_prompt =
            self.gate.phase() != Phase::NoHook && self.shell_in_foreground() != Some(false);
        let body: String;
        let bytes: Vec<u8> = if bracketed {
            body = text.replace('\n', "\r");
            let mut b = b"\x1b[200~".to_vec();
            b.extend_from_slice(body.as_bytes());
            b.extend_from_slice(b"\x1b[201~");
            b
        } else {
            let single = text.strip_suffix('\n').unwrap_or(&text);
            if at_hooked_prompt && single.contains('\n') {
                return Err(PasteRefused::NewlinesWithoutBracketedPaste);
            }
            // The trailing newline is not sent: a paste never presses Enter at a prompt.
            let sent = if at_hooked_prompt { single } else { &text };
            sent.replace('\n', "\r").into_bytes()
        };
        self.write_input(&bytes)
            .map_err(|e| PasteRefused::Write(e.to_string()))
    }

    /// Types `line` at the prompt and presses Enter (rerun a command). The shell's hook checks
    /// it as it would any typed line. Only at a checked prompt.
    pub fn type_command(&self, line: &str, bracketed: bool) -> Result<(), PasteRefused> {
        if self.checking() != Checking::Checked {
            return Err(PasteRefused::NotAtPrompt);
        }
        validate_line(line).map_err(PasteRefused::Invalid)?;
        let line = line.trim_end_matches('\n');
        // Refused before anything is written, so what the user had typed is still there.
        if !bracketed && line.contains('\n') {
            return Err(PasteRefused::NewlinesWithoutBracketedPaste);
        }
        // What the user had typed is cleared first (end of line, then kill the line), so the
        // command is not appended to it.
        self.write_input(b"\x05\x15")
            .map_err(|e| PasteRefused::Write(e.to_string()))?;
        if bracketed {
            self.paste(line, true)?;
        } else {
            self.write_input(line.as_bytes())
                .map_err(|e| PasteRefused::Write(e.to_string()))?;
        }
        self.write_input(b"\r")
            .map_err(|e| PasteRefused::Write(e.to_string()))
    }
}

/// Removes the echo of Penta's own answers from the output: a line the terminal echoes before the
/// hook has turned echo off. Each answer carries a one-time nonce, so only that exact line goes.
#[derive(Debug, Default)]
pub(crate) struct EchoFilter {
    patterns: Vec<Vec<u8>>,
    carry: Vec<u8>,
}

const MAX_ECHO_PATTERNS: usize = 4;

impl EchoFilter {
    /// Expects the echo of `answer` (a line ending in `\n`, echoed with `\r\n` or `\n`).
    pub(crate) fn expect(&mut self, answer: &[u8]) {
        if self.patterns.len() + 2 > MAX_ECHO_PATTERNS {
            self.patterns.drain(..2);
        }
        let mut crlf = Vec::with_capacity(answer.len() + 1);
        for &b in answer {
            if b == b'\n' {
                crlf.push(b'\r');
            }
            crlf.push(b);
        }
        self.patterns.push(crlf);
        self.patterns.push(answer.to_vec());
    }

    /// Echo that did not come before the next prompt is not coming.
    pub(crate) fn clear(&mut self) {
        self.patterns.clear();
    }

    pub(crate) fn filter(&mut self, input: &[u8]) -> Vec<u8> {
        if self.patterns.is_empty() && self.carry.is_empty() {
            return input.to_vec();
        }
        let mut data = std::mem::take(&mut self.carry);
        data.extend_from_slice(input);
        let mut out = Vec::with_capacity(data.len());
        let mut i = 0;
        'scan: while i < data.len() {
            for (n, p) in self.patterns.iter().enumerate() {
                if data[i..].starts_with(p) {
                    i += p.len();
                    // One echo per answer: its other spelling is not coming either.
                    let twin = n ^ 1;
                    let (a, b) = (n.min(twin), n.max(twin));
                    self.patterns.remove(b);
                    self.patterns.remove(a);
                    continue 'scan;
                }
                // The rest of the data may be the start of a pattern: hold it for the next read.
                if p.starts_with(&data[i..]) {
                    self.carry = data[i..].to_vec();
                    return out;
                }
            }
            out.push(data[i]);
            i += 1;
        }
        out
    }
}

/// The reader thread's side of the exchange.
pub(crate) struct GateSession {
    gate: Arc<dyn CommandGate>,
    wait: Duration,
    shared: Arc<GateShared>,
    secret: Option<String>,
    last_id: u64,
    /// The line the last request carried and what was decided about it.
    cached: Option<(String, Verdict)>,
    /// When the running command's output started, as seen here: the duration of a command is
    /// what Penta measured, since bash 3.2 has no clock finer than a second.
    started: Option<std::time::Instant>,
    /// The hook said it ran for the prompt being drawn (consumed by the prompt's end mark).
    ready: bool,
    /// Lines the gate allowed since the hook last said it was ready.
    allowed_since_ready: u64,
    /// The shell's line count at the last `ready`.
    lines_at_ready: Option<u64>,
    /// The shell that said hello is bash, whose history cannot hold a typed here-document body.
    bash: bool,
    pub(crate) echo: EchoFilter,
}

impl GateSession {
    pub(crate) fn new(gate: Arc<dyn CommandGate>, wait: Duration, shared: Arc<GateShared>) -> Self {
        Self {
            gate,
            wait,
            shared,
            secret: None,
            last_id: 0,
            cached: None,
            started: None,
            bash: false,
            ready: false,
            allowed_since_ready: 0,
            lines_at_ready: None,
            echo: EchoFilter::default(),
        }
    }

    fn is_secret(&self, given: &str) -> bool {
        self.secret
            .as_deref()
            .is_some_and(|s| constant_time_eq(s, given))
    }

    /// Reacts to an event from the shell; the marks it makes are appended to `marks`. A gate
    /// request blocks until the gate has decided (at most the session's wait).
    pub(crate) fn handle(&mut self, io: &PtyIo, event: Event, marks: &mut Vec<Mark>) {
        match event {
            Event::Mark(mark) => {
                let after = self.on_mark(&mark);
                marks.push(mark);
                marks.extend(after);
            }
            Event::Ready { secret, lines } => {
                if self.is_secret(&secret) {
                    // The shell took more lines than Penta allowed: some ran without the check.
                    if let (Some(now), Some(before)) = (lines, self.lines_at_ready) {
                        let ran = now.saturating_sub(before);
                        if ran > self.allowed_since_ready {
                            self.shared.set(Phase::Bypassed);
                            marks.push(Mark::CommandUnchecked {
                                line: format!(
                                    "{} line(s) ran without Penta's check",
                                    ran - self.allowed_since_ready
                                ),
                            });
                        }
                    }
                    if lines.is_some() {
                        self.lines_at_ready = lines;
                    }
                    self.allowed_since_ready = 0;
                    self.ready = true;
                    self.shared.line_runs.store(false, Ordering::Release);
                    self.shared
                        .ready_since_command
                        .store(true, Ordering::Release);
                }
            }
            Event::Tamper { secret, reason } => {
                if self.is_secret(&secret) {
                    self.shared.set(Phase::Changed);
                    marks.push(Mark::HookChanged { reason });
                }
            }
            Event::Hello {
                secret,
                shell,
                bracketed_paste,
            } => {
                // Only the first hello counts: the shell that started the session makes it, and
                // nothing running later can replace the secret.
                if self.secret.is_none() && self.shared.phase() == Phase::Starting {
                    self.secret = Some(secret);
                    self.bash = shell == ShellKind::Bash;
                    self.shared
                        .bracketed_paste
                        .store(bracketed_paste, Ordering::Release);
                    marks.push(Mark::Integration(Integration::Present {
                        shell,
                        bracketed_paste,
                    }));
                }
            }
            Event::Drain { secret, nonce } => {
                // The acknowledgement carries a one-time nonce, never the secret: it can end up
                // typed into a prompt.
                if self.is_secret(&secret)
                    && is_secret(&nonce)
                    && io.shell_in_foreground() != Some(false)
                {
                    io.discard_pending_input();
                    let answer = format!(": PENTA-DRAIN-ACK-{nonce}\n").into_bytes();
                    self.echo.expect(&answer);
                    let _ = io.write_input(&answer);
                }
            }
            Event::Gate {
                secret,
                id,
                nonce,
                payload,
            } => {
                if !self.is_secret(&secret) || io.shell_or_its_fork_in_foreground() == Some(false) {
                    return;
                }
                // A forked child of the line (a subshell, a pipeline stage) asks again with the
                // same id and the same line: it gets the same verdict, a new nonce for it.
                if id == self.last_id
                    && let Some((cached_payload, verdict)) = &self.cached
                    && *cached_payload == payload
                {
                    let verdict = verdict.clone();
                    self.write_answer(io, id, &nonce, &verdict);
                    return;
                }
                if id <= self.last_id {
                    return;
                }
                self.last_id = id;
                self.answer_gate(io, id, &nonce, &payload, marks);
            }
            Event::Unchecked { secret, line } => {
                if self.is_secret(&secret) {
                    self.shared.set(Phase::Bypassed);
                    marks.push(Mark::CommandUnchecked { line });
                }
            }
            Event::NoAnswer { secret, id, line } => {
                if self.is_secret(&secret) {
                    // The shell gave up before the answer: that line did not run.
                    self.shared.line_runs.store(false, Ordering::Release);
                    if self.shared.phase() == Phase::Running {
                        self.shared.set(Phase::AtPrompt);
                    }
                    marks.push(Mark::CommandRefused {
                        id,
                        line,
                        reason: "Penta did not answer in time, so the command was not run"
                            .to_string(),
                    });
                }
            }
            Event::CommandEnd {
                secret,
                exit,
                mut duration_ms,
            } => {
                if secret.is_some_and(|s| self.is_secret(&s)) {
                    self.shared.line_runs.store(false, Ordering::Release);
                    if let Some(started) = self.started.take() {
                        duration_ms =
                            Some(u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX));
                    }
                } else if self.secret.is_some() && !self.shared.lost() {
                    // A program's, or that of a shell inside this one: the line goes on.
                    return;
                }
                marks.push(Mark::CommandEnd { exit, duration_ms });
            }
            Event::NoHook { reason } => {
                // The hook says this instead of its hello: later it is a program's.
                if self.secret.is_none() {
                    self.shared.set(Phase::NoHook);
                    marks.push(Mark::Integration(Integration::Absent { reason }));
                }
            }
        }
    }

    /// Notes a mark of the shell's own; returns a mark to follow it, if the mark shows the hook
    /// is gone.
    fn on_mark(&mut self, mark: &Mark) -> Option<Mark> {
        self.secret.as_ref()?;
        match mark {
            Mark::PromptEnd => {
                let ready = std::mem::take(&mut self.ready);
                match self.shared.phase() {
                    // A command ran and the prompt is back, but the hook did not run for it: the
                    // line removed the hook (or its prompt command).
                    Phase::Running
                        if !ready && self.shared.output_started.load(Ordering::Acquire) =>
                    {
                        self.shared.set(Phase::Changed);
                        self.echo.clear();
                        return Some(Mark::HookChanged {
                            reason: "the prompt came back without the Penta hook running"
                                .to_string(),
                        });
                    }
                    // A redraw of the prompt before the allowed line started: nothing ran.
                    Phase::Running
                        if !ready && !self.shared.output_started.load(Ordering::Acquire) => {}
                    Phase::Starting | Phase::Running | Phase::AtPrompt => {
                        self.shared.output_started.store(false, Ordering::Release);
                        self.shared.set(Phase::AtPrompt);
                        self.echo.clear();
                    }
                    _ => {}
                }
            }
            Mark::OutputStart => {
                self.started = Some(std::time::Instant::now());
                if self.shared.phase() == Phase::AtPrompt {
                    // A command starts and Penta allowed none: whatever the hook did or did not
                    // ask, the line ran unchecked.
                    self.shared.set(Phase::Bypassed);
                    self.echo.clear();
                    return Some(Mark::CommandUnchecked {
                        line: "a command started that Penta did not allow".to_string(),
                    });
                }
                self.shared.output_started.store(true, Ordering::Release);
                self.echo.clear();
            }
            _ => {}
        }
        None
    }

    /// Types the answer to request `id` into the terminal, for the hook to read.
    fn write_answer(&mut self, io: &PtyIo, id: u64, nonce: &str, verdict: &Verdict) -> bool {
        let answer = match verdict {
            Verdict::Allow => format!(": PENTA-GATE-{id}-{nonce}-A\n"),
            Verdict::Refuse(reason) => {
                format!(": PENTA-GATE-{id}-{nonce}-R {}\n", inert(&one_line(reason)))
            }
        }
        .into_bytes();
        self.echo.expect(&answer);
        io.write_input(&answer).is_ok()
    }

    fn answer_gate(
        &mut self,
        io: &PtyIo,
        id: u64,
        nonce: &str,
        payload: &str,
        marks: &mut Vec<Mark>,
    ) {
        // What was typed ahead of the answer is not part of this line: drop it.
        io.discard_pending_input();
        let request: Result<CheckedLine, String> = serde_json::from_str(payload)
            .map_err(|_| "Penta could not read the request".to_string());
        let line = request.as_ref().map(|r| r.line.clone()).unwrap_or_default();
        let here_doc = self.bash && opens_here_document(&line);
        let mut sources = false;
        let verdict = if here_doc {
            Verdict::Refuse(
                "bash keeps only the first line of a typed here-document, so its text cannot be checked; use zsh, or put it in a file"
                    .to_string(),
            )
        } else {
            request
                .and_then(|r| r.texts())
                .map_or_else(Verdict::Refuse, |texts| {
                    sources = texts.iter().any(|t| sources_a_file(t));
                    decide_all(&self.gate, texts, self.wait)
                })
        };
        self.cached = Some((payload.to_string(), verdict.clone()));
        let wrote = self.write_answer(io, id, nonce, &verdict);
        match verdict {
            Verdict::Allow if wrote => {
                self.allowed_since_ready += 1;
                self.shared.line_runs.store(true, Ordering::Release);
                self.shared.set(Phase::Running);
                self.shared
                    .ready_since_command
                    .store(false, Ordering::Release);
                self.shared.output_started.store(false, Ordering::Release);
                if sources {
                    self.shared.sourced.store(true, Ordering::Release);
                    marks.push(Mark::CommandUnchecked { line: line.clone() });
                }
                marks.push(Mark::CommandStart { id, line });
            }
            Verdict::Allow => {}
            Verdict::Refuse(reason) => marks.push(Mark::CommandRefused {
                id,
                line,
                reason: one_line(&reason),
            }),
        }
    }
}

/// Asks the gate about each text until one is refused; a gate that takes longer than `wait` in
/// all refuses.
fn decide_all(gate: &Arc<dyn CommandGate>, texts: Vec<String>, wait: Duration) -> Verdict {
    let (tx, rx) = mpsc::channel();
    let gate = Arc::clone(gate);
    std::thread::spawn(move || {
        let verdict = texts
            .iter()
            .map(|t| gate.decide(t))
            .find(|v| matches!(v, Verdict::Refuse(_)))
            .unwrap_or(Verdict::Allow);
        let _ = tx.send(verdict);
    });
    rx.recv_timeout(wait).unwrap_or_else(|_| {
        Verdict::Refuse("no decision in time, so the command was not run".to_string())
    })
}

/// The reason as one printable line, short enough for the answer and the screen.
fn one_line(reason: &str) -> String {
    let flat: String = reason
        .chars()
        .map(|c| if c.is_control() || is_bidi(c) { ' ' } else { c })
        .collect();
    flat.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(300)
        .collect()
}

/// `reason` written so that a shell reading it as a command line, which is what a late answer
/// becomes at a prompt, runs nothing but `:` and cannot start a quote, a substitution or a
/// history expansion: only letters, digits, space and `_ . , : / @ % + = - [ ]` stay; quotes
/// become typographic ones, brackets of any kind become `[` `]`, the rest `?`.
pub(crate) fn inert(reason: &str) -> String {
    reason
        .chars()
        .map(|c| match c {
            c if c.is_alphanumeric()
                || matches!(
                    c,
                    ' ' | '_' | '.' | ',' | ':' | '/' | '@' | '%' | '+' | '=' | '-' | '[' | ']'
                ) =>
            {
                c
            }
            '\'' => '\u{2019}',
            '"' => '\u{201D}',
            '(' | '{' => '[',
            ')' | '}' => ']',
            _ => '?',
        })
        .collect()
}

fn is_bidi(c: char) -> bool {
    policy::is_invisible_format_char(c)
}

fn constant_time_eq(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0, |d, (x, y)| d | (x ^ y)) == 0
}

impl From<PtyError> for PasteRefused {
    fn from(e: PtyError) -> Self {
        Self::Write(e.to_string())
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn an_answers_reason_holds_nothing_a_shell_would_act_on() {
        let hostile =
            "x; touch A && touch B | touch C `touch D` $(touch E) ${F} 'q \"q \\ ! # ~ * < > &";
        let safe = super::inert(hostile);
        for bad in [
            ';', '&', '|', '`', '$', '\'', '"', '\\', '!', '#', '~', '<', '>', '(', ')', '{', '}',
        ] {
            assert!(!safe.contains(bad), "{bad} in {safe}");
        }
        assert!(safe.starts_with("x? touch A"));
    }

    use super::*;

    #[test]
    fn the_echo_of_an_answer_is_removed_even_when_split_and_nothing_else_is() {
        let mut f = EchoFilter::default();
        f.expect(b": PENTA-GATE-1-abc-A\n");
        let mut out = f.filter(b"before ");
        out.extend(f.filter(b": PENTA-GA"));
        out.extend(f.filter(b"TE-1-abc-A\r\nafter"));
        assert_eq!(out, b"before after");
        // Another colon-prefixed line passes, and so does everything once the echo came.
        f.expect(b": PENTA-GATE-2-def-A\n");
        let mut out = f.filter(b"name: value\r\n");
        out.extend(f.filter(b": PENTA-GATE-2-def-A\n"));
        assert_eq!(out, b"name: value\r\n");
        assert!(f.patterns.is_empty());
    }

    #[test]
    fn programs_are_told_apart_by_what_they_can_do_with_a_command() {
        use Unchecked::*;
        let u = |c: Checking| match c {
            Checking::Unchecked(x) => Some(x),
            _ => None,
        };
        assert_eq!(
            u(classify_foreground("-zsh", false)),
            Some(NestedShell("zsh".into()))
        );
        assert_eq!(
            u(classify_foreground("bash", true)),
            Some(NestedShell("bash".into()))
        );
        assert_eq!(
            u(classify_foreground("ssh", false)),
            Some(Remote("ssh".into()))
        );
        assert_eq!(
            u(classify_foreground("python3.12", false)),
            Some(Repl("python3.12".into()))
        );
        assert_eq!(
            u(classify_foreground("vim", true)),
            Some(FullScreen("vim".into()))
        );
        assert_eq!(
            u(classify_foreground("docker", true)),
            Some(Remote("docker".into()))
        );
        assert_eq!(u(classify_foreground("docker", false)), None);
        assert_eq!(
            classify_foreground("sleep", false),
            Checking::Running {
                program: Some("sleep".into())
            }
        );
    }
}

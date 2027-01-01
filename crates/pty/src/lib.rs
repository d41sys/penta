//! Cross-OS PTY terminal session bridge powered by `portable-pty` (Unix PTY + Windows ConPTY).

mod gate;
mod marks;
pub mod security;
mod session;
pub mod shell_integration;
pub mod transcript;
mod utf8;

pub use gate::{CommandGate, DEFAULT_GATE_WAIT, MAX_LINE_BYTES, PolicyGate, Verdict};
pub use marks::{Integration, Mark, MarkParser, Marked, PlacedMark, PromptInfo, ShellKind};
pub use security::{
    OscNotifyKind, OscSecurityFilter, PasteVerdict, TerminalOscEvent, evaluate_hyperlink,
    filter_osc_security, inspect_paste, is_safe_hyperlink_uri,
};
pub use session::{Checking, PasteRefused, Unchecked};

pub use policy::{ShellLaunch, ShellLaunchError};
pub use shell_integration::install_shell_integration;

pub use utf8::Utf8Stream;

pub use transcript::{
    BoundedTranscriptLog, MAX_ESCAPE_SEQ_BYTES, MAX_SINGLE_ENTRY_BYTES, MAX_TRANSCRIPT_ENTRIES,
    MAX_TRANSCRIPT_TOTAL_BYTES, MIN_TRANSCRIPT_TOTAL_BYTES, SanitizeMode, SanitizeStats,
    TerminalStreamSanitizer, TranscriptDirection, TranscriptEntry, TranscriptLogStats,
    redact_terminal_secrets, sanitize_terminal_text,
};

use std::ffi::{OsStr, OsString};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, LazyLock, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use domain::{Actor, EventBus, EventKind};
use portable_pty::{ChildKiller, CommandBuilder, MasterPty, PtySize, native_pty_system};
use serde_json::json;
use thiserror::Error;
use tokio::sync::mpsc;

#[derive(Debug, Error)]
pub enum PtyError {
    #[error("failed to open PTY: {0}")]
    Open(String),
    #[error("failed to spawn shell: {0}")]
    Spawn(String),
    #[error("invalid PTY dimensions: cols={cols}, rows={rows}")]
    InvalidSize { cols: u16, rows: u16 },
    #[error("unsafe command rejected for review paste: {0}")]
    UnsafeCommand(String),
    #[error("{0}")]
    Shell(#[from] ShellLaunchError),
    #[error("could not install shell integration: {0}")]
    Integration(String),
    #[error("PTY I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Code points that are default-ignorable or otherwise draw nothing, so a command containing
/// one reads differently from what the shell receives. Default_Ignorable_Code_Point from
/// Unicode 16.0 `DerivedCoreProperties.txt` (soft hyphen, combining grapheme joiner, Arabic
/// letter mark, Hangul fillers, Khmer vowel inherent, Mongolian free variation selectors,
/// zero-width and bidi controls, invisible operators, variation selectors, BOM, interlinear
/// and shorthand format controls, musical formatting, tag characters and the variation
/// selectors supplement), plus the blank Braille pattern U+2800, the object replacement
/// character, and the noncharacters and private use areas (no font promise what they show).
const HIDDEN_RANGES: &[(u32, u32)] = &[
    (0x00AD, 0x00AD),
    (0x034F, 0x034F),
    (0x061C, 0x061C),
    (0x115F, 0x1160),
    (0x17B4, 0x17B5),
    (0x180B, 0x180F),
    (0x200B, 0x200F),
    (0x202A, 0x202E),
    (0x2060, 0x206F),
    (0x2800, 0x2800),
    (0x3164, 0x3164),
    (0xE000, 0xF8FF),
    (0xFDD0, 0xFDEF),
    (0xFE00, 0xFE0F),
    (0xFEFF, 0xFEFF),
    (0xFFA0, 0xFFA0),
    (0xFFF0, 0xFFFC),
    (0x1BCA0, 0x1BCA3),
    (0x1D173, 0x1D17A),
    (0xE0000, 0xE0FFF),
    (0xF0000, 0x10FFFF),
];

/// Whether `c` draws nothing, or nothing a reader can tell from another character: a
/// character of [`HIDDEN_RANGES`] or a noncharacter. The one definition of "invisible" that
/// what is shown for review and what the app shows from outside text share.
#[must_use]
pub fn is_invisible(c: char) -> bool {
    let code = u32::from(c);
    (code & 0xFFFE) == 0xFFFE
        || HIDDEN_RANGES
            .iter()
            .any(|&(lo, hi)| (lo..=hi).contains(&code))
}

/// One line of text from outside that names a thing an attacker controls (a host, a
/// certificate's subject, a file or tool or header name): every control, line break and
/// invisible character ([`is_invisible`]) replaced with U+FFFD, cut at `max` characters with
/// an ellipsis.
#[must_use]
pub fn sanitize_identifier(s: &str, max: usize) -> String {
    let mut out: String = s
        .chars()
        .take(max)
        .map(|c| {
            if c.is_control() || is_invisible(c) {
                '\u{fffd}'
            } else {
                c
            }
        })
        .collect();
    if s.chars().nth(max).is_some() {
        out.push('…');
    }
    out
}

/// The first character of `command` that may not be pasted for review, with its 1-based
/// position (in characters). A pasted command may hold printable ASCII, the space, and
/// non-ASCII letters, digits, punctuation and symbols; control characters, tab, line breaks,
/// every kind of space but the ASCII one, and the invisible characters of [`HIDDEN_RANGES`]
/// are refused. Emoji are allowed without a variation selector (U+FE0F is refused, and so
/// is the zero-width joiner that builds sequences): what is shown is then what is sent.
#[must_use]
pub fn first_unreviewable_char(command: &str) -> Option<(usize, char)> {
    command.chars().enumerate().find_map(|(at, c)| {
        let code = u32::from(c);
        let allowed = if c.is_ascii() {
            (0x20..0x7F).contains(&code)
        } else {
            !c.is_control() && !c.is_whitespace() && !is_invisible(c)
        };
        (!allowed).then_some((at + 1, c))
    })
}

/// Validate a command before pasting into a live PTY for human review (never auto-executed).
/// Strips trailing `\r`/`\n`, then fails closed on the first character
/// [`first_unreviewable_char`] names, with its code point and position in the error.
pub fn validate_command_for_review(command: &str) -> Result<&str, PtyError> {
    let trimmed = command.trim_end_matches(['\r', '\n']);
    if let Some((at, c)) = first_unreviewable_char(trimmed) {
        return Err(PtyError::UnsafeCommand(format!(
            "U+{:04X} at position {at} cannot be shown as it is sent (control, line break, tab, \
             space other than the ASCII space, or an invisible character)",
            u32::from(c)
        )));
    }
    Ok(trimmed)
}

/// Configuration for spawning a workspace-scoped terminal session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PtyConfig {
    pub working_dir: PathBuf,
    pub proxy_url: Option<String>,
    pub ca_cert_path: Option<PathBuf>,
    pub cols: u16,
    pub rows: u16,
    /// The Shell setting, resolved ([`resolve_shell_setting`]); `None` runs the login shell.
    pub shell: Option<ShellLaunch>,
    /// Installed integration scripts ([`install_shell_integration`]); `None` starts the shell
    /// without integration.
    pub integration_dir: Option<PathBuf>,
    /// Penta draws the prompt (`PENTA_NATIVE_PROMPT=1`).
    pub native_prompt: bool,
    /// Penta shows Tab completions (`PENTA_NATIVE_COMPLETION=1`).
    pub native_completion: bool,
    /// Per-session secret the completion script echoes in its payloads
    /// (`PENTA_COMPLETE_TOKEN`, set only with native completion), so output that merely looks
    /// like a completion payload is not taken for one.
    pub completion_token: Option<String>,
    /// Native prompt options (`PENTA_PROMPT_BLANK_LINE=1`, `PENTA_PROMPT_COLLAPSE=1`).
    pub prompt_blank_line: bool,
    pub prompt_collapse: bool,
    /// Run the shell on scratch startup files: `HOME` and `HISTFILE` (`<dir>/.history`) point
    /// into this directory and the user's `ZDOTDIR` is not passed on, so no plugin, theme or
    /// history of the developer is read (tests).
    pub scratch_home: Option<PathBuf>,
    /// Decides each command line the shell's hook asks about (Enter at the prompt). `None`
    /// checks with [`PolicyGate`].
    pub gate: Option<GateHandle>,
    /// How long the gate may take to decide, the operator's answer included; after it the
    /// line is refused. At least one second.
    pub gate_wait: Duration,
}

/// A [`CommandGate`] a [`PtyConfig`] holds; two handles are equal when they are the same gate.
#[derive(Clone)]
pub struct GateHandle(Arc<dyn CommandGate>);

impl GateHandle {
    #[must_use]
    pub fn new(gate: impl CommandGate + 'static) -> Self {
        Self(Arc::new(gate))
    }
}

impl std::fmt::Debug for GateHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("GateHandle(..)")
    }
}

impl PartialEq for GateHandle {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for GateHandle {}

impl PtyConfig {
    #[must_use]
    pub fn for_workspace(working_dir: PathBuf, proxy_url: Option<String>) -> Self {
        Self {
            working_dir,
            proxy_url,
            ca_cert_path: None,
            cols: 120,
            rows: 36,
            shell: None,
            integration_dir: None,
            native_prompt: false,
            native_completion: false,
            completion_token: None,
            prompt_blank_line: false,
            prompt_collapse: false,
            scratch_home: None,
            gate: None,
            gate_wait: DEFAULT_GATE_WAIT,
        }
    }

    /// Environment variables injected into every workspace shell so manual runs inherit
    /// Penta's recording proxy automatically.
    #[must_use]
    pub fn injected_env(&self) -> Vec<(String, String)> {
        let mut env = vec![
            ("TERM".to_string(), "xterm-256color".to_string()),
            ("COLORTERM".to_string(), "truecolor".to_string()),
            ("TERM_PROGRAM".to_string(), "Penta".to_string()),
            (
                "TERM_PROGRAM_VERSION".to_string(),
                env!("CARGO_PKG_VERSION").to_string(),
            ),
        ];
        for (on, key) in [
            (self.native_prompt, "PENTA_NATIVE_PROMPT"),
            (self.native_completion, "PENTA_NATIVE_COMPLETION"),
            (self.prompt_blank_line, "PENTA_PROMPT_BLANK_LINE"),
            (self.prompt_collapse, "PENTA_PROMPT_COLLAPSE"),
        ] {
            if on {
                env.push((key.to_string(), "1".to_string()));
            }
        }
        if self.native_completion
            && let Some(token) = &self.completion_token
        {
            env.push(("PENTA_COMPLETE_TOKEN".to_string(), token.clone()));
        }
        if let Some(proxy) = &self.proxy_url {
            env.push(("HTTP_PROXY".to_string(), proxy.clone()));
            env.push(("HTTPS_PROXY".to_string(), proxy.clone()));
            env.push(("http_proxy".to_string(), proxy.clone()));
            env.push(("https_proxy".to_string(), proxy.clone()));
        }
        if let Some(ca) = &self.ca_cert_path {
            let ca_str = ca.display().to_string();
            env.push(("SSL_CERT_FILE".to_string(), ca_str.clone()));
            env.push(("NODE_EXTRA_CA_CERTS".to_string(), ca_str));
        }
        env
    }
}

/// Live cross-OS PTY terminal handle connected to `EventBus`.
/// Terminates the spawned child shell cleanly on `Drop` so closing a terminal never leaks orphans.
pub struct PtySession {
    /// Ends the foreground job at a Global Stop.
    _stop: policy::stop::HookGuard,
    io: PtyIo,
    killer: Mutex<Option<Box<dyn ChildKiller + Send + Sync>>>,
}

/// A session's terminal, shared: its input, its size and who holds its foreground. Clones go to
/// whoever writes or asks (a writer thread, the output reader), so a write the program does not
/// read blocks only its writer, never the owner of the session. The shell ends when its
/// [`PtySession`] is dropped, whatever clones remain; a write then fails.
#[derive(Clone)]
pub struct PtyIo {
    master: Arc<Mutex<Box<dyn MasterPty + Send>>>,
    writer: Arc<Mutex<Box<dyn Write + Send>>>,
    child_pid: Option<u32>,
    /// The shell runs Penta's prompt hook (see [`PtyIo::has_prompt_hook`]).
    hooked: bool,
    /// The terminal's output, when the shell is a bash that an interrupt can break (see
    /// [`PtyIo::wait_for_bash`]).
    bash: Option<Arc<std::fs::File>>,
    /// Where the hook's exchange with Penta stands (see [`PtyIo::checking`]).
    gate: Arc<session::GateShared>,
}

impl std::fmt::Debug for PtySession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PtySession")
            .field("child_pid", &self.io.child_pid)
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for PtyIo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PtyIo")
            .field("child_pid", &self.child_pid)
            .finish_non_exhaustive()
    }
}

impl Drop for PtySession {
    fn drop(&mut self) {
        let mut guard = self
            .killer
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(mut killer) = guard.take() {
            let _ = killer.kill();
        }
    }
}

impl PtySession {
    /// The session's terminal, to write to, resize and ask from anywhere.
    #[must_use]
    pub const fn io(&self) -> &PtyIo {
        &self.io
    }

    /// Spawn a real interactive shell inside `config.working_dir` and return the session + output stream.
    pub fn spawn(config: &PtyConfig, bus: EventBus) -> Result<(Self, PtyOutput), PtyError> {
        let start = shell_command(config);
        Self::spawn_command(config, bus, start)
    }

    fn spawn_command(
        config: &PtyConfig,
        bus: EventBus,
        start: ShellStart,
    ) -> Result<(Self, PtyOutput), PtyError> {
        let ShellStart {
            cmd,
            shell,
            args,
            hooked,
        } = start;
        let pty_system = native_pty_system();
        let pair = pty_system
            .openpty(PtySize {
                rows: config.rows.max(1),
                cols: config.cols.max(1),
                pixel_width: 0,
                pixel_height: 0,
            })
            .map_err(|e| PtyError::Open(e.to_string()))?;

        let mut child = pair
            .slave
            .spawn_command(cmd)
            .map_err(|e| PtyError::Spawn(e.to_string()))?;
        let child_pid = child.process_id();
        let killer = child.clone_killer();
        drop(pair.slave);

        let mut reader = pair
            .master
            .try_clone_reader()
            .map_err(|e| PtyError::Open(e.to_string()))?;
        let writer = pair
            .master
            .take_writer()
            .map_err(|e| PtyError::Open(e.to_string()))?;

        let (tx, rx) = output_pipe(MAX_PENDING_OUTPUT);
        let gate_shared = Arc::new(session::GateShared::new(hooked));
        let bash = bash_output(&shell, pair.master.as_ref());
        let io = PtyIo {
            master: Arc::new(Mutex::new(pair.master)),
            writer: Arc::new(Mutex::new(writer)),
            child_pid,
            hooked,
            bash,
            gate: Arc::clone(&gate_shared),
        };
        let stopping = io.clone();
        let stop = policy::stop::on_stop(move || {
            stopping.end_foreground_job();
            if cfg!(unix) {
                Vec::new()
            } else {
                vec![policy::stop::NOTE_WINDOWS_TERMINALS.to_string()]
            }
        });
        let reader_io = io.clone();
        let mut gate_session = hooked.then(|| {
            session::GateSession::new(
                config
                    .gate
                    .as_ref()
                    .map_or_else(gate::default_gate, |g| Arc::clone(&g.0)),
                config.gate_wait.max(Duration::from_secs(1)),
                gate_shared,
            )
        });
        let no_hook = Mark::Integration(Integration::Absent {
            reason: format!(
                "{} runs without Penta's hook, so nothing typed in it is checked",
                shell.rsplit('/').next().unwrap_or(&shell)
            ),
        });
        let bus_for_exit = bus.clone();
        bus.publish_with_payload(
            Actor::Operator,
            EventKind::TerminalCommandStarted,
            format!("Started workspace shell ({shell})"),
            json!({ "shell": shell, "args": args, "cwd": config.working_dir.display().to_string() }),
        );

        std::thread::spawn(move || {
            let mut buf = [0_u8; 4096];
            let mut parser = MarkParser::new();
            let mut screen = Vec::new();
            let mut events = Vec::new();
            if gate_session.is_none()
                && !tx.push_marked(
                    &[],
                    vec![PlacedMark {
                        at: 0,
                        mark: no_hook,
                    }],
                )
            {
                return;
            }
            'read: loop {
                let n = match reader.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => n,
                };
                let chunk = match gate_session.as_mut() {
                    Some(s) => std::borrow::Cow::Owned(s.echo.filter(&buf[..n])),
                    None => std::borrow::Cow::Borrowed(&buf[..n]),
                };
                screen.clear();
                events.clear();
                parser.feed_events(&chunk, &mut screen, &mut events);
                let mut from = 0;
                let mut placed: Vec<PlacedMark> = Vec::new();
                for (at, event) in events.drain(..) {
                    // The shell waits for the gate's answer, which can take a while: what was
                    // printed before the request (the prompt, the typed line) is shown first.
                    if matches!(event, marks::Event::Gate { .. })
                        && (from < at || !placed.is_empty())
                    {
                        if !tx.push_marked(&screen[from..at], std::mem::take(&mut placed)) {
                            break 'read;
                        }
                        from = at;
                    }
                    let mut made = Vec::new();
                    match gate_session.as_mut() {
                        Some(s) => s.handle(&reader_io, event, &mut made),
                        None => made.extend(event.into_mark()),
                    }
                    placed.extend(made.into_iter().map(|mark| PlacedMark {
                        at: at - from,
                        mark,
                    }));
                }
                if !tx.push_marked(&screen[from..], placed) {
                    break;
                }
            }
            drop(reader_io);
            drop(tx);
            let exit_code = child.wait().map(|s| s.exit_code()).unwrap_or(0);
            bus_for_exit.publish_with_payload(
                Actor::Operator,
                EventKind::TerminalCommandFinished,
                format!("Workspace shell exited with code {exit_code}"),
                json!({ "exit_code": exit_code }),
            );
        });

        Ok((
            Self {
                _stop: stop,
                io,
                killer: Mutex::new(Some(killer)),
            },
            rx,
        ))
    }
}

/// Output a shell has printed and nobody has read yet, at most this many bytes. A PTY hands
/// a fast program's output over a few bytes per read, so the bound is in bytes, not reads:
/// past it the reader stops reading and the program blocks on its next write.
pub const MAX_PENDING_OUTPUT: usize = 256 * 1024;

#[derive(Debug)]
struct Pending {
    bytes: Vec<u8>,
    /// Marks inside `bytes`, `at` counted from its start.
    marks: Vec<PlacedMark>,
    /// The writer has finished (the shell's output ended).
    ended: bool,
    /// The [`PtyOutput`] was dropped, so nothing will read again.
    unread: bool,
}

#[derive(Debug)]
struct Shared {
    pending: Mutex<Pending>,
    /// Signalled when the reader takes bytes or goes away.
    room: Condvar,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, Pending> {
        self.pending.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The output of a shell: everything printed since the last [`PtyOutput::recv`], in one piece.
#[derive(Debug)]
pub struct PtyOutput {
    shared: Arc<Shared>,
    wake: mpsc::Receiver<()>,
}

/// The writing end of a [`PtyOutput`]. Dropping it ends the output.
#[derive(Debug)]
pub struct OutputWriter {
    shared: Arc<Shared>,
    wake: mpsc::Sender<()>,
    cap: usize,
}

/// A pipe of output that holds at most `cap` unread bytes plus the piece that crossed it.
#[must_use]
pub fn output_pipe(cap: usize) -> (OutputWriter, PtyOutput) {
    let shared = Arc::new(Shared {
        pending: Mutex::new(Pending {
            bytes: Vec::new(),
            marks: Vec::new(),
            ended: false,
            unread: false,
        }),
        room: Condvar::new(),
    });
    let (tx, rx) = mpsc::channel(1);
    (
        OutputWriter {
            shared: Arc::clone(&shared),
            wake: tx,
            cap,
        },
        PtyOutput { shared, wake: rx },
    )
}

impl OutputWriter {
    /// Adds `bytes`, blocking the thread while `cap` bytes are unread. False once the reading
    /// end is gone.
    pub fn push(&self, bytes: &[u8]) -> bool {
        self.push_marked(bytes, Vec::new())
    }

    /// [`OutputWriter::push`] with marks inside `bytes` (`at` counted from its start).
    pub fn push_marked(&self, bytes: &[u8], marks: Vec<PlacedMark>) -> bool {
        if bytes.is_empty() && marks.is_empty() {
            return !self.shared.lock().unread;
        }
        let mut pending = self.shared.lock();
        while pending.bytes.len() >= self.cap && !pending.unread {
            pending = self
                .shared
                .room
                .wait(pending)
                .unwrap_or_else(PoisonError::into_inner);
        }
        if pending.unread {
            return false;
        }
        let was_empty = pending.bytes.is_empty() && pending.marks.is_empty();
        let base = pending.bytes.len();
        pending.marks.extend(marks.into_iter().map(|m| PlacedMark {
            at: m.at + base,
            mark: m.mark,
        }));
        pending.bytes.extend_from_slice(bytes);
        drop(pending);
        if was_empty {
            // A full wake channel already holds a wake-up the reader has not used.
            let _ = self.wake.try_send(());
        }
        true
    }
}

impl Drop for OutputWriter {
    fn drop(&mut self) {
        self.shared.lock().ended = true;
        let _ = self.wake.try_send(());
    }
}

impl PtyOutput {
    /// Waits for output and returns the bytes of it (up to the pipe's bound), without the
    /// marks; `None` once the output has ended and everything was read. Use
    /// [`PtyOutput::recv_marked`] to get the marks.
    pub async fn recv(&mut self) -> Option<Vec<u8>> {
        self.recv_marked().await.map(|m| m.screen)
    }

    /// Waits for output and returns all of it (up to the pipe's bound): the bytes for the
    /// terminal emulator and the marks inside them. `None` once the output has ended and
    /// everything was read.
    pub async fn recv_marked(&mut self) -> Option<Marked> {
        loop {
            {
                let mut pending = self.shared.lock();
                if !pending.bytes.is_empty() || !pending.marks.is_empty() {
                    let screen = std::mem::replace(&mut pending.bytes, Vec::with_capacity(4096));
                    let marks = std::mem::take(&mut pending.marks);
                    drop(pending);
                    self.shared.room.notify_all();
                    return Some(Marked { screen, marks });
                }
                if pending.ended {
                    return None;
                }
            }
            // Once the writer is gone this returns at once, and the next pass sees `ended`.
            let _ = self.wake.recv().await;
        }
    }
}

impl Drop for PtyOutput {
    fn drop(&mut self) {
        self.shared.lock().unread = true;
        self.shared.room.notify_all();
    }
}

/// The interrupt key, Ctrl-C.
const INTERRUPT: u8 = 3;

/// The longest an interrupt waits for bash: the user's own prompt command or completion may be
/// what it is meant for.
const BASH_READY: Duration = Duration::from_secs(1);

/// The output of a terminal whose `shell` is macOS's bash 3.2 or may be (see
/// [`PtyIo::wait_for_bash`]): `sh` is one too.
#[cfg(target_os = "macos")]
fn bash_output(shell: &str, master: &(dyn MasterPty + Send)) -> Option<Arc<std::fs::File>> {
    use nix::fcntl::{FcntlArg, FdFlag, fcntl};
    use std::os::fd::AsRawFd;
    if !matches!(shell.rsplit('/').next(), Some("bash" | "sh")) {
        return None;
    }
    let output = std::fs::File::open(format!("/dev/fd/{}", master.as_raw_fd()?)).ok()?;
    // No other shell may inherit it: this one would outlive its tab.
    fcntl(output.as_raw_fd(), FcntlArg::F_SETFD(FdFlag::FD_CLOEXEC)).ok()?;
    Some(Arc::new(output))
}

#[cfg(not(target_os = "macos"))]
fn bash_output(_: &str, _: &(dyn MasterPty + Send)) -> Option<Arc<std::fs::File>> {
    None
}

/// Whether the terminal printed something that Penta has not read.
#[cfg(unix)]
fn has_unread(output: &std::fs::File) -> bool {
    use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
    use std::os::fd::AsFd;
    let mut fds = [PollFd::new(output.as_fd(), PollFlags::POLLIN)];
    poll(&mut fds, PollTimeout::ZERO).is_ok_and(|ready| ready > 0)
}

#[cfg(not(unix))]
const fn has_unread(_: &std::fs::File) -> bool {
    false
}

/// How long no job comes before a stop takes the shell as working on the line by itself.
#[cfg(unix)]
const BETWEEN_JOBS: std::time::Duration = std::time::Duration::from_millis(100);

/// The same once something was ended: a prompt that is slow to come is not the line.
#[cfg(unix)]
const PROMPT_COMES: std::time::Duration = std::time::Duration::from_secs(2);

/// How long commands go on coming before a stop takes them for the line's and not the prompt's.
#[cfg(unix)]
const LINE_GOES_ON: std::time::Duration = std::time::Duration::from_millis(150);

/// The same right after the first job was ended. That nearly always ends the line too, so what
/// follows is most likely the prompt's: a zsh `precmd` runs before the mark that says so.
#[cfg(unix)]
const LINE_GOES_ON_AFTER_THE_FIRST: std::time::Duration = std::time::Duration::from_secs(1);

/// `read` of the process `pid`, when it is there.
#[cfg(unix)]
fn process<T>(pid: sysinfo::Pid, read: impl FnOnce(&sysinfo::Process) -> T) -> Option<T> {
    let mut system = sysinfo::System::new();
    system.refresh_processes_specifics(
        sysinfo::ProcessesToUpdate::Some(&[pid]),
        false,
        sysinfo::ProcessRefreshKind::nothing(),
    );
    system.process(pid).map(read)
}

#[cfg(unix)]
fn leader_of(job: nix::unistd::Pid) -> Option<sysinfo::Pid> {
    u32::try_from(job.as_raw()).ok().map(sysinfo::Pid::from_u32)
}

/// Whether `job` is still a copy of what started it: a shell's child that has not become its
/// program yet, or a subshell.
#[cfg(unix)]
fn is_copy_of_its_parent(job: nix::unistd::Pid) -> bool {
    let of = |pid| process(pid, |p| (p.name().to_os_string(), p.parent()));
    leader_of(job)
        .and_then(of)
        .and_then(|(name, parent)| Some(name == of(parent?)?.0))
        .unwrap_or(false)
}

impl PtyIo {
    /// Whether the shell itself holds the terminal's foreground, i.e. no job runs in it (the shell
    /// is a session leader, so its pid is its process group). `None` where the OS cannot say.
    #[must_use]
    pub fn shell_in_foreground(&self) -> Option<bool> {
        #[cfg(unix)]
        {
            let shell = i32::try_from(self.child_pid?).ok()?;
            let leader = self
                .master
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .process_group_leader()?;
            Some(leader == shell)
        }
        #[cfg(not(unix))]
        {
            None
        }
    }

    /// Like [`PtyIo::shell_in_foreground`], but a fork of the shell itself counts: a subshell or a
    /// stage of a pipeline holds the foreground as its own process group while it runs the
    /// line's commands, and its hook asks about the line. Such a process is a child of the shell
    /// with the shell's own name; it holds the session secret, which a program does not.
    pub(crate) fn shell_or_its_fork_in_foreground(&self) -> Option<bool> {
        if self.shell_in_foreground()? {
            return Some(true);
        }
        #[cfg(unix)]
        {
            let shell = sysinfo::Pid::from_u32(self.child_pid?);
            let leader = sysinfo::Pid::from_u32(
                u32::try_from(
                    self.master
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .process_group_leader()?,
                )
                .ok()?,
            );
            let mut system = sysinfo::System::new();
            system.refresh_processes_specifics(
                sysinfo::ProcessesToUpdate::Some(&[shell, leader]),
                false,
                sysinfo::ProcessRefreshKind::nothing(),
            );
            let (shell_proc, fork) = (system.process(shell)?, system.process(leader));
            Some(fork.is_some_and(|f| f.parent() == Some(shell) && f.name() == shell_proc.name()))
        }
        #[cfg(not(unix))]
        {
            Some(false)
        }
    }

    /// The command name of the job holding the terminal's foreground (`vim`, `cargo`), or `None`
    /// while the shell itself does or where the OS cannot say.
    #[must_use]
    pub fn foreground_process(&self) -> Option<String> {
        #[cfg(unix)]
        {
            let shell = i32::try_from(self.child_pid?).ok()?;
            let leader = self
                .master
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .process_group_leader()?;
            if leader == shell {
                return None;
            }
            let pid = sysinfo::Pid::from_u32(u32::try_from(leader).ok()?);
            let mut system = sysinfo::System::new();
            system.refresh_processes_specifics(
                sysinfo::ProcessesToUpdate::Some(&[pid]),
                false,
                sysinfo::ProcessRefreshKind::nothing(),
            );
            let name = system.process(pid)?.name().to_string_lossy().into_owned();
            (!name.is_empty()).then_some(name)
        }
        #[cfg(not(unix))]
        {
            None
        }
    }

    /// Whether the shell runs Penta's prompt hook (zsh and bash started with the integration),
    /// which throws away input typed ahead before each prompt. A shell without it (`sh`, fish, nu,
    /// anything the integration does not cover) never does.
    #[must_use]
    pub const fn has_prompt_hook(&self) -> bool {
        self.hooked
    }

    /// Whether the terminal is in line mode (`ICANON`): the kernel holds what is typed until
    /// Enter, so a program is not reading it key by key (`sleep`, `cat`, a password prompt), as
    /// opposed to one that took the keys raw (`vi`, `less`, a REPL with a line editor). `None`
    /// where the OS cannot say.
    #[must_use]
    pub fn foreground_in_line_mode(&self) -> Option<bool> {
        #[cfg(unix)]
        {
            let termios = self
                .master
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get_termios()?;
            Some(
                termios
                    .local_flags
                    .contains(nix::sys::termios::LocalFlags::ICANON),
            )
        }
        #[cfg(not(unix))]
        {
            None
        }
    }

    /// Throws away input the terminal holds that no process has read yet (`tcflush(TCIFLUSH)` on
    /// the slave side). Used when the shell is back at its prompt, so keys typed or pasted while
    /// a program ran cannot become a command the shell runs unchecked.
    ///
    /// This is one layer and not a seal: a shell that already read the bytes (it reads them the
    /// moment it regains the foreground) keeps them, which is why the shell integration drains
    /// input before every prompt as well. Returns whether the OS accepted the flush.
    pub fn discard_pending_input(&self) -> bool {
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            let Some(path) = self
                .master
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .tty_name()
            else {
                return false;
            };
            let Ok(tty) = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .custom_flags(nix::libc::O_NOCTTY)
                .open(path)
            else {
                return false;
            };
            nix::sys::termios::tcflush(&tty, nix::sys::termios::FlushArg::TCIFLUSH).is_ok()
        }
        #[cfg(not(unix))]
        {
            false
        }
    }

    /// Sends SIGINT to the foreground job's process group, as the terminal's interrupt key would
    /// if the program were reading its input. For a program that is not (its input queue full),
    /// where a Ctrl+C byte would wait behind the keys already queued. False when the shell holds
    /// the foreground, there is no job, or the OS refused.
    pub fn interrupt_foreground(&self) -> bool {
        #[cfg(unix)]
        {
            self.foreground_job().is_some_and(|job| {
                nix::sys::signal::killpg(job, nix::sys::signal::Signal::SIGINT).is_ok()
            })
        }
        #[cfg(not(unix))]
        {
            false
        }
    }

    /// The shell's own process group: it leads its session.
    #[cfg(unix)]
    fn shell_group(&self) -> Option<nix::unistd::Pid> {
        let shell = i32::try_from(self.child_pid?).ok()?;
        (shell > 1).then(|| nix::unistd::Pid::from_raw(shell))
    }

    /// The process group in the foreground, a job or the shell.
    #[cfg(unix)]
    fn foreground_group(&self) -> Option<nix::unistd::Pid> {
        let leader = self
            .master
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .process_group_leader()?;
        (leader > 1).then(|| nix::unistd::Pid::from_raw(leader))
    }

    /// The process group in the foreground, when it is a job and not the shell.
    #[cfg(unix)]
    fn foreground_job(&self) -> Option<nix::unistd::Pid> {
        let shell = self.shell_group()?;
        self.foreground_group().filter(|group| *group != shell)
    }

    /// Whether no line of the user's runs: the hook knows, and without one the shell reads keys.
    /// One without a line editor (`dash`) does not show that, and is taken to run a line.
    #[cfg(unix)]
    fn line_is_over(&self) -> bool {
        self.gate.between_lines().unwrap_or_else(|| {
            self.shell_in_foreground() == Some(true)
                && self.foreground_in_line_mode() == Some(false)
        })
    }

    /// The process group a stop has to end next, or `None` once the line is over: a job, when
    /// jobs come for as long as `watch`, or the shell, when it works on the line by itself for
    /// as long as `alone`. What started before `stop` is no such job but a shell inside this one,
    /// back in front, which is left alone.
    #[cfg(unix)]
    fn next_group(
        &self,
        stop: std::time::SystemTime,
        watch: std::time::Duration,
        alone: std::time::Duration,
    ) -> Option<nix::unistd::Pid> {
        // Linux adds up two rounded times for the start of a process: up to a second too early.
        let stop = stop
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |t| t.as_secs())
            .saturating_sub(u64::from(cfg!(target_os = "linux")));
        let shell = self.shell_group()?;
        let (mut first_seen, mut idle_since) = (None, std::time::Instant::now());
        while !self.line_is_over() {
            let front = self.foreground_group();
            let job = front.filter(|group| {
                *group != shell
                    && leader_of(*group)
                        .and_then(|pid| process(pid, |p| p.start_time()))
                        .is_none_or(|at| at >= stop)
            });
            let now = std::time::Instant::now();
            let idle = now - idle_since;
            if job.is_some() {
                idle_since = now;
                if now - *first_seen.get_or_insert(now) >= watch {
                    return job;
                }
            } else if front == Some(shell) {
                if idle >= alone {
                    return front;
                }
            } else if idle >= BETWEEN_JOBS {
                return None;
            }
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        None
    }

    /// What a Global Stop does to a terminal: end the line that runs and keep the shell and its
    /// background jobs. An interrupt can be lost, so as long as the line goes on, with another
    /// command or in the shell itself, that is ended too.
    #[cfg(unix)]
    fn end_foreground_job(&self) {
        let stop = std::time::SystemTime::now();
        let Some(mut group) = self
            .foreground_job()
            .or_else(|| self.next_group(stop, LINE_GOES_ON, BETWEEN_JOBS))
        else {
            return;
        };
        let work = policy::stop::begin(policy::stop::WorkKind::Terminal);
        let io = self.clone();
        std::thread::spawn(move || {
            let give_up = std::time::Instant::now() + policy::stop::STOP_WAIT;
            let mut watch = LINE_GOES_ON_AFTER_THE_FIRST;
            loop {
                if io.shell_group() == Some(group) {
                    io.wait_for_bash();
                    if io.line_is_over() {
                        break;
                    }
                    // As Ctrl-C would. An interactive shell drops its line and lives on.
                    let _ = nix::sys::signal::killpg(group, nix::sys::signal::Signal::SIGINT);
                } else {
                    io.end_job(group);
                }
                match io.next_group(stop, watch, PROMPT_COMES) {
                    Some(next) if std::time::Instant::now() < give_up => group = next,
                    _ => break,
                }
                watch = LINE_GOES_ON;
            }
            // A job that left at once waits for the stop to list it. Bounded: work begun after
            // the list was taken is never told.
            let give_up = std::time::Instant::now() + policy::stop::STOP_WAIT;
            while !work.is_stopped() && std::time::Instant::now() < give_up {
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            drop(work);
        });
    }

    /// Interrupts `job`, which also breaks a shell loop around it, then sends `TERM`, then `KILL`,
    /// and returns once it has left the foreground.
    #[cfg(unix)]
    fn end_job(&self, job: nix::unistd::Pid) {
        use nix::sys::signal::{Signal, killpg};
        // Only ever a group the terminal said is in front, or one that still has members:
        // neither can be a reused id.
        let left_within = |wait: std::time::Duration| {
            let since = std::time::Instant::now();
            while killpg(job, None).is_ok() {
                if since.elapsed() >= wait {
                    return false;
                }
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            true
        };
        let starting = is_copy_of_its_parent(job);
        let half = std::time::Duration::from_millis(50);
        let _ = killpg(job, Signal::SIGINT);
        let mut left = left_within(half);
        if !left {
            // The shell's copy of itself loses an interrupt before it has become the program.
            // A program that runs gets one only: many take a second as "leave at once".
            if starting {
                let _ = killpg(job, Signal::SIGINT);
            }
            left = left_within(half);
        }
        if !left {
            let _ = killpg(job, Signal::SIGTERM);
            if !left_within(policy::stop::TERM_GRACE) {
                let _ = killpg(job, Signal::SIGKILL);
            }
        }
        while self.foreground_job() == Some(job) {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    }

    #[cfg(not(unix))]
    fn end_foreground_job(&self) {}

    /// Writes keys to the terminal. A Ctrl-C may wait a moment for bash, so this is for a thread
    /// that may wait.
    pub fn write_input(&self, data: &[u8]) -> Result<(), PtyError> {
        let mut rest = data;
        while self.bash.is_some()
            && let Some(at) = rest.iter().position(|b| *b == INTERRUPT)
        {
            self.write_now(&rest[..at])?;
            self.wait_for_bash();
            self.write_now(&[INTERRUPT])?;
            rest = &rest[at + 1..];
        }
        self.write_now(rest)
    }

    /// Waits until bash can take an interrupt: it waits for a key, or a line of the user's runs.
    ///
    /// One that hits macOS's bash 3.2 while it draws the line leaves the lock of its output held
    /// for good. The next `$(…)`, often the prompt's own, waits for that lock in a child that the
    /// shell waits for, deaf to any interrupt: the terminal hangs. That the terminal is silent does
    /// not tell that the line is drawn, as a busy machine stops bash in the middle.
    ///
    /// One that hits Penta's hook can end its `DEBUG` trap for good, and with it the check.
    fn wait_for_bash(&self) {
        let Some(output) = &self.bash else {
            return;
        };
        let give_up = std::time::Instant::now() + BASH_READY;
        let (mut hook_ran, mut waits) = (false, 0);
        // An interrupt for a program in front of the shell does not reach the shell.
        while std::time::Instant::now() < give_up && self.shell_in_foreground() == Some(true) {
            match self.foreground_in_line_mode() {
                Some(true) if self.gate.no_line_started() => hook_ran = true,
                // With output unread, it may wait for room to draw the rest.
                Some(false) if self.shell_is_running() || has_unread(output) => waits = 0,
                // It also waits for an instant while it draws, for the terminal's own lock.
                Some(false) if waits < 5 => waits += 1,
                _ => break,
            }
            std::thread::sleep(Duration::from_micros(500));
        }
        if hook_ran {
            // It says that the line starts just before it returns.
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// Whether the shell has something to do, also while the system lets it wait for its turn.
    fn shell_is_running(&self) -> bool {
        #[cfg(target_os = "macos")]
        {
            use proc_pidinfo::{Pid, ProcTaskInfo, proc_pidinfo};
            self.child_pid
                .and_then(|pid| proc_pidinfo::<ProcTaskInfo>(Pid(pid)).ok().flatten())
                .is_some_and(|task| task.pti_numrunning > 0)
        }
        #[cfg(not(target_os = "macos"))]
        {
            false
        }
    }

    fn write_now(&self, data: &[u8]) -> Result<(), PtyError> {
        let mut w = self
            .writer
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        w.write_all(data)?;
        w.flush()?;
        Ok(())
    }

    /// Resize the PTY grid when the user drags a split pane. Rejects zero-width or zero-height sizes.
    pub fn resize(&self, cols: u16, rows: u16) -> Result<(), PtyError> {
        if cols == 0 || rows == 0 {
            return Err(PtyError::InvalidSize { cols, rows });
        }
        let master = self
            .master
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        master
            .resize(PtySize {
                rows,
                cols,
                pixel_width: 0,
                pixel_height: 0,
            })
            .map_err(|e| PtyError::Open(e.to_string()))
    }
}

/// The command that starts the session's shell: the Shell setting or the login shell, as a
/// login shell, with the integration injected and Penta's environment. Returns it with the
/// shell's path and arguments.
fn shell_command(config: &PtyConfig) -> ShellStart {
    let (shell, user_args) = config.shell.as_ref().map_or_else(
        || (default_shell(), Vec::new()),
        |launch| (launch.program.display().to_string(), launch.args.clone()),
    );
    // A login shell reads /etc/zprofile and ~/.zprofile (PATH via path_helper), as
    // Terminal.app does; apps opened from Finder start with a minimal environment.
    let mut args = Vec::new();
    if let Some(flag) = login_flag(&shell)
        && !user_args.iter().any(|a| is_login_arg(a))
    {
        args.push(flag.to_string());
    }
    args.extend(user_args);
    let injection = match &config.integration_dir {
        Some(dir) => shell_integration::inject(
            &shell,
            args,
            dir,
            std::env::var("ZDOTDIR")
                .ok()
                .filter(|_| config.scratch_home.is_none()),
        ),
        None => shell_integration::Injection {
            args,
            env: Vec::new(),
        },
    };
    let mut cmd = CommandBuilder::new(&shell);
    cmd.args(&injection.args);
    cmd.cwd(&config.working_dir);
    for (key, _) in std::env::vars_os() {
        if let Some(key) = key.to_str()
            && is_foreign_terminal_env(key)
        {
            cmd.env_remove(key);
        }
    }
    cmd.env("SHELL", &shell);
    for (key, value) in utf8_locale_env(|k| std::env::var(k).ok()) {
        cmd.env(key, value);
    }
    let hooked = !injection.env.is_empty();
    // How long the hook waits for Penta's answer to a command line: a second more than the
    // gate may take, so the gate's own refusal arrives before the hook gives up. Not a secret.
    let wait_env = hooked.then(|| {
        (
            "PENTA_GATE_WAIT".to_string(),
            (config.gate_wait.as_secs().max(1) + 1).to_string(),
        )
    });
    for (k, v) in config
        .injected_env()
        .into_iter()
        .chain(injection.env)
        .chain(wait_env)
    {
        cmd.env(k, v);
    }
    if let Some(home) = &config.scratch_home {
        let _ = std::fs::create_dir_all(home);
        cmd.env("HOME", home);
        cmd.env("HISTFILE", home.join(".history"));
    }
    ShellStart {
        cmd,
        shell,
        args: injection.args,
        hooked,
    }
}

/// A shell ready to spawn.
struct ShellStart {
    cmd: CommandBuilder,
    shell: String,
    args: Vec<String>,
    /// Penta's prompt hook is injected.
    hooked: bool,
}

/// What the shell's character set must be set to. The checks on a command line (a control
/// character is refused) read it as Unicode text; the shell must read the same bytes the same
/// way, and in a single-byte locale (`LC_ALL=en_US.ISO8859-1`) a continuation byte of a UTF-8
/// character can be a C1 control to its line editor. So when the locale that decides the shell's
/// character set (`LC_ALL`, else `LC_CTYPE`, else `LANG`) is not UTF-8, `LC_CTYPE` is set to
/// `en_US.UTF-8`, and `LC_ALL` too if it was what decided (it would override `LC_CTYPE`).
/// `LANG=C` therefore gets a UTF-8 `LC_CTYPE`; the user's other categories (sorting, messages)
/// are left alone. A locale named `C`, `POSIX` or unset counts as not UTF-8.
fn utf8_locale_env(get: impl Fn(&str) -> Option<String>) -> Vec<(&'static str, &'static str)> {
    const UTF8: &str = "en_US.UTF-8";
    let set = |k: &str| get(k).filter(|v| !v.is_empty());
    let deciding = ["LC_ALL", "LC_CTYPE", "LANG"]
        .into_iter()
        .find(|k| set(k).is_some());
    let is_utf8 = |v: &str| {
        let v = v.to_ascii_lowercase();
        v.contains("utf-8") || v.contains("utf8")
    };
    match deciding {
        Some(k) if set(k).is_some_and(|v| is_utf8(&v)) => Vec::new(),
        Some("LC_ALL") => vec![("LC_ALL", UTF8), ("LC_CTYPE", UTF8)],
        Some(_) => vec![("LC_CTYPE", UTF8)],
        None => vec![("LANG", UTF8)],
    }
}

/// Resolve the Shell setting (`/opt/homebrew/bin/fish -l`, `nu`): `None` when empty (the login
/// shell runs), else the executable it names, `~/`-expanded or looked up on the login `PATH`.
pub fn resolve_shell_setting(line: &str) -> Result<Option<ShellLaunch>, PtyError> {
    if line.trim().is_empty() {
        return Ok(None);
    }
    let home = std::env::var_os("HOME").map(PathBuf::from);
    Ok(policy::resolve_shell_launch(
        line,
        home.as_deref(),
        login_path(),
    )?)
}

/// The `PATH` the account's login shell sets up (Homebrew, `~/.cargo/bin`, ... live there, not in
/// the minimal environment of an app opened from Finder), asked once and kept; Penta's own `PATH`
/// where the login shell cannot say. Returns `None` only when neither is known. Other launchers
/// (ACP agents) use it to look up bare program names the way the Terminal does.
pub fn login_path() -> Option<&'static OsStr> {
    static LOGIN_PATH: LazyLock<Option<OsString>> = LazyLock::new(|| {
        ask_login_path(&default_shell(), None, std::time::Duration::from_secs(5))
            .or_else(|| std::env::var_os("PATH"))
    });
    LOGIN_PATH.as_deref()
}

/// Run `shell` as a login shell printing its `PATH`, giving up after `timeout`. `home` replaces
/// `HOME` (and drops `ZDOTDIR`) so the shell reads another set of startup files.
///
/// A job the startup files leave in the background may hold the output pipe open long after the
/// shell exits, so the output is collected on a detached thread and read only until the shell has
/// exited and its output has gone quiet.
#[cfg(unix)]
fn ask_login_path(
    shell: &str,
    home: Option<&Path>,
    timeout: std::time::Duration,
) -> Option<OsString> {
    use std::os::unix::ffi::OsStringExt;
    use std::process::{Command, Stdio};
    use std::sync::mpsc::{RecvTimeoutError, channel};
    use std::time::{Duration, Instant};
    const START: &[u8] = b"__PENTA_LOGIN_PATH__";
    const END: &[u8] = b"__PENTA_LOGIN_PATH_END__";
    const POLL: Duration = Duration::from_millis(20);
    const QUIET: Duration = Duration::from_millis(200);

    let flag = login_flag(shell)?;
    let mut command = Command::new(shell);
    command
        .args([
            flag,
            "-c",
            "printf '__PENTA_LOGIN_PATH__%s__PENTA_LOGIN_PATH_END__' \"$PATH\"",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    if let Some(home) = home {
        command.env("HOME", home).env_remove("ZDOTDIR");
    }
    let cwd = home.map_or_else(
        || std::env::var_os("HOME").map_or_else(std::env::temp_dir, PathBuf::from),
        Path::to_path_buf,
    );
    let mut child = command.current_dir(cwd).spawn().ok()?;
    let mut stdout = child.stdout.take()?;
    let (tx, rx) = channel::<Vec<u8>>();
    std::thread::spawn(move || {
        let mut buf = [0_u8; 4096];
        while let Ok(n @ 1..) = stdout.read(&mut buf) {
            if tx.send(buf[..n].to_vec()).is_err() {
                break;
            }
        }
    });

    let deadline = Instant::now() + timeout;
    let mut out = Vec::new();
    let mut exited = false;
    while let Some(left) = deadline.checked_duration_since(Instant::now()) {
        match rx.recv_timeout(left.min(if exited { QUIET } else { POLL })) {
            Ok(chunk) => out.extend_from_slice(&chunk),
            Err(RecvTimeoutError::Disconnected) => break,
            Err(RecvTimeoutError::Timeout) if exited => break,
            Err(RecvTimeoutError::Timeout) => {}
        }
        exited = exited || matches!(child.try_wait(), Ok(Some(_)));
    }
    if !exited {
        let _ = child.kill();
        let _ = child.wait();
    }
    let start = out.windows(START.len()).rposition(|w| w == START)? + START.len();
    let len = out[start..].windows(END.len()).position(|w| w == END)?;
    (len > 0).then(|| OsString::from_vec(out[start..start + len].to_vec()))
}

#[cfg(not(unix))]
fn ask_login_path(
    _shell: &str,
    _home: Option<&Path>,
    _timeout: std::time::Duration,
) -> Option<OsString> {
    None
}

fn default_shell() -> String {
    #[cfg(windows)]
    {
        std::env::var("COMSPEC").unwrap_or_else(|_| "cmd.exe".to_string())
    }
    #[cfg(not(windows))]
    {
        let account_shell = nix::unistd::User::from_uid(nix::unistd::Uid::current())
            .ok()
            .flatten()
            .map(|user| user.shell);
        resolve_shell(std::env::var_os("SHELL"), account_shell)
    }
}

/// `$SHELL` when it is an absolute path, else the account's login shell (macOS does not set
/// `$SHELL` for apps opened from Finder or the Dock), else `/bin/sh`.
#[cfg(not(windows))]
fn resolve_shell(env_shell: Option<std::ffi::OsString>, account_shell: Option<PathBuf>) -> String {
    env_shell
        .map(PathBuf::from)
        .into_iter()
        .chain(account_shell)
        .find(|p| p.is_absolute())
        .map_or_else(|| "/bin/sh".to_string(), |p| p.display().to_string())
}

/// Variables naming the terminal Penta was started from (Tern, iTerm, kitty, tmux, an omp agent
/// shell, ...) or that shell's state. Passed on, they make programs in Penta's Terminal address
/// that other terminal: omp would speak Tern's UI protocol. The login shell re-sets anything the
/// user's dotfiles define. Penta's own `PENTA_*` flags, inherited when Penta itself was started
/// from a Penta terminal, would override this session's settings.
fn is_foreign_terminal_env(key: &str) -> bool {
    const PREFIXES: &[&str] = &[
        "PENTA_",
        "TERN_",
        "OMP_",
        "ITERM_",
        "KITTY_",
        "WEZTERM_",
        "VSCODE_",
        "ALACRITTY_",
        "GHOSTTY_",
        "WARP_",
        "KONSOLE_",
        "VTE_",
        "TMUX_",
    ];
    matches!(
        key,
        "TERM_PROGRAM"
            | "TERM_PROGRAM_VERSION"
            | "TERM_SESSION_ID"
            | "TERMINFO"
            | "TERMINFO_DIRS"
            | "LC_TERMINAL"
            | "LC_TERMINAL_VERSION"
            | "COLORTERM"
            | "OMPCODE"
            | "TMUX"
            | "STY"
            | "WINDOWID"
            | "PWD"
            | "OLDPWD"
            | "SHLVL"
            | "_"
    ) || PREFIXES.iter().any(|prefix| key.starts_with(prefix))
}

/// The flag that starts `shell` as a login shell, for shells that take one.
fn login_flag(shell: &str) -> Option<&'static str> {
    let name = Path::new(shell)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(shell);
    match name {
        "zsh" | "bash" | "sh" | "dash" | "ksh" | "mksh" | "fish" | "tcsh" | "csh" | "nu"
        | "xonsh" => Some("-l"),
        "pwsh" | "pwsh-preview" => Some("-Login"),
        _ => None,
    }
}

fn is_login_arg(arg: &str) -> bool {
    matches!(arg, "-l" | "--login" | "-Login" | "-login")
}

#[cfg(test)]
mod live;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pty_injects_proxy_and_ca_env_when_configured() {
        let mut cfg = PtyConfig::for_workspace(
            PathBuf::from("/tmp/lab"),
            Some("http://127.0.0.1:8788".to_string()),
        );
        cfg.ca_cert_path = Some(PathBuf::from("/tmp/lab/ca.pem"));
        let env = cfg.injected_env();
        assert!(
            env.iter()
                .any(|(k, v)| k == "HTTP_PROXY" && v == "http://127.0.0.1:8788")
        );
        assert!(
            env.iter()
                .any(|(k, v)| k == "SSL_CERT_FILE" && v == "/tmp/lab/ca.pem")
        );
        assert!(
            env.iter()
                .any(|(k, v)| k == "TERM" && v == "xterm-256color")
        );
    }

    fn strip_ansi(input: &str) -> String {
        let mut out = String::with_capacity(input.len());
        let mut chars = input.chars().peekable();
        while let Some(c) = chars.next() {
            if c == '\x1b' {
                match chars.peek() {
                    Some('[') => {
                        chars.next();
                        for next in chars.by_ref() {
                            if ('@'..='~').contains(&next) {
                                break;
                            }
                        }
                    }
                    Some(']') => {
                        chars.next();
                        while let Some(next) = chars.next() {
                            if next == '\x07' || (next == '\x1b' && chars.peek() == Some(&'\\')) {
                                if next == '\x1b' {
                                    chars.next();
                                }
                                break;
                            }
                        }
                    }
                    _ => {}
                }
            } else {
                out.push(c);
            }
        }
        out
    }

    #[test]
    fn drops_the_launching_terminals_identity_but_keeps_user_env() {
        for foreign in [
            "TERM_PROGRAM",
            "TERN_PANE_SOCKET",
            "OMPCODE",
            "ITERM_SESSION_ID",
            "TERMINFO",
            "PWD",
            "PENTA_NATIVE_PROMPT",
            "PENTA_USER_ZDOTDIR",
        ] {
            assert!(is_foreign_terminal_env(foreign), "{foreign}");
        }
        for kept in [
            "PATH",
            "HOME",
            "LANG",
            "SSH_AUTH_SOCK",
            "TERMINAL_THEME",
            "OMPX",
        ] {
            assert!(!is_foreign_terminal_env(kept), "{kept}");
        }
    }

    #[cfg(not(windows))]
    #[test]
    fn shell_falls_back_to_the_account_shell_without_shell_env() {
        let zsh = Some(PathBuf::from("/bin/zsh"));
        assert_eq!(resolve_shell(None, zsh.clone()), "/bin/zsh");
        assert_eq!(resolve_shell(Some("".into()), zsh.clone()), "/bin/zsh");
        assert_eq!(
            resolve_shell(Some("/opt/homebrew/bin/fish".into()), zsh),
            "/opt/homebrew/bin/fish"
        );
        assert_eq!(resolve_shell(None, None), "/bin/sh");
        assert!(login_flag("/bin/zsh").is_some() && login_flag("/usr/bin/elvish").is_none());
    }

    #[tokio::test]
    async fn unread_output_stops_the_writer_at_the_bound() -> Result<(), Box<dyn std::error::Error>>
    {
        use std::sync::atomic::{AtomicUsize, Ordering};
        const CAP: usize = 64 * 1024;
        const PIECE: usize = 3;
        const TOTAL: usize = 3 * 1024 * 1024;
        let (tx, mut rx) = output_pipe(CAP);
        let pushed = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&pushed);
        let writer = std::thread::spawn(move || {
            for _ in 0..TOTAL / PIECE {
                if !tx.push(b"y\r\n") {
                    return;
                }
                counted.fetch_add(PIECE, Ordering::Relaxed);
            }
        });
        // The writer gets to the bound however long the machine takes, and goes no further.
        let waiting = std::time::Instant::now();
        while pushed.load(Ordering::Relaxed) < CAP {
            assert!(
                waiting.elapsed() < std::time::Duration::from_secs(60),
                "the writer never reached the bound"
            );
            tokio::task::yield_now().await;
        }
        for _ in 0..100 {
            let held = pushed.load(Ordering::Relaxed);
            assert!(held <= CAP + PIECE, "{held} bytes pushed with nothing read");
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }

        let mut read = 0;
        while let Some(bytes) = rx.recv().await {
            assert!(bytes.len() <= CAP + PIECE);
            read += bytes.len();
        }
        writer.join().map_err(|_| "writer panicked")?;
        assert_eq!(read, TOTAL);
        Ok(())
    }

    #[tokio::test]
    async fn a_dropped_output_releases_a_blocked_writer() -> Result<(), Box<dyn std::error::Error>>
    {
        let (tx, rx) = output_pipe(4);
        let writer = std::thread::spawn(move || (tx.push(b"full"), tx.push(b"more")));
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        drop(rx);
        let pushed = writer.join().map_err(|_| "writer panicked")?;
        assert_eq!(pushed, (true, false));
        Ok(())
    }

    #[tokio::test]
    async fn pty_spawns_shell_and_echoes_output() -> Result<(), Box<dyn std::error::Error>> {
        let bus = EventBus::new();
        let cfg = PtyConfig::for_workspace(std::env::temp_dir(), None);
        let (session, mut rx) = PtySession::spawn(&cfg, bus)?;

        #[cfg(not(windows))]
        let mut command_sent = {
            session.io().write_input(b"echo PENTA_PTY_OK\nexit\n")?;
            true
        };
        #[cfg(windows)]
        let mut command_sent = false;

        let mut captured = String::new();
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(15);
        while tokio::time::Instant::now() < deadline {
            match tokio::time::timeout(std::time::Duration::from_millis(500), rx.recv()).await {
                Ok(Some(chunk)) => {
                    let text = String::from_utf8_lossy(&chunk);
                    // Windows ConPTY queries cursor position (DSR `\x1b[6n`) on startup and
                    // waits for a CPR reply (`\x1b[1;1R`) before forwarding shell I/O.
                    if text.contains("\x1b[6n") {
                        session.io().write_input(b"\x1b[1;1R")?;
                        if !command_sent {
                            session.io().write_input(b"echo PENTA_PTY_OK\r\nexit\r\n")?;
                            command_sent = true;
                        }
                    }
                    captured.push_str(&text);
                    if strip_ansi(&captured).contains("PENTA_PTY_OK") {
                        break;
                    }
                }
                Ok(None) => break,
                Err(_) => {
                    if !command_sent {
                        session.io().write_input(b"echo PENTA_PTY_OK\r\nexit\r\n")?;
                        command_sent = true;
                    }
                }
            }
        }
        let plain = strip_ansi(&captured);
        assert!(
            plain.contains("PENTA_PTY_OK"),
            "expected PENTA_PTY_OK in PTY output, got raw={captured:?} plain={plain:?}"
        );
        Ok(())
    }

    /// A shell on an empty home, so it reads and writes nothing of the developer's.
    #[cfg(unix)]
    fn on_scratch_home(label: &str) -> std::io::Result<PtyConfig> {
        let home = std::env::temp_dir().join(format!("penta-pty-{label}-{}", std::process::id()));
        std::fs::create_dir_all(&home)?;
        Ok(PtyConfig {
            scratch_home: Some(home),
            ..PtyConfig::for_workspace(std::env::temp_dir(), None)
        })
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn foreground_moves_to_a_job_and_back_to_the_shell()
    -> Result<(), Box<dyn std::error::Error>> {
        let cfg = on_scratch_home("job")?;
        let (session, mut rx) = PtySession::spawn(&cfg, EventBus::new())?;
        // Drains output (so the shell never blocks on a full pty) until the foreground matches.
        let mut wait_for = async |want: bool| {
            let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(15);
            while tokio::time::Instant::now() < deadline {
                if session.io().shell_in_foreground() == Some(want) {
                    return true;
                }
                let _ =
                    tokio::time::timeout(std::time::Duration::from_millis(100), rx.recv()).await;
            }
            false
        };
        assert!(wait_for(true).await, "an idle shell holds the foreground");
        session.io().write_input(b"sleep 30\n")?;
        assert!(wait_for(false).await, "a running job takes the foreground");
        // The job's process is `bash` until it execs `sleep`.
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        while session.io().foreground_process().as_deref() != Some("sleep")
            && tokio::time::Instant::now() < deadline
        {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        assert_eq!(session.io().foreground_process().as_deref(), Some("sleep"));
        session.io().write_input(b"\x03")?;
        assert!(
            wait_for(true).await,
            "the shell gets the foreground back after the job"
        );
        assert_eq!(session.io().foreground_process(), None);
        Ok(())
    }

    #[test]
    fn the_shells_character_set_is_utf8_whatever_the_user_set() {
        let env = |pairs: &'static [(&'static str, &'static str)]| {
            utf8_locale_env(move |k| {
                pairs
                    .iter()
                    .find(|(key, _)| *key == k)
                    .map(|(_, v)| (*v).to_string())
            })
        };
        assert_eq!(env(&[]), [("LANG", "en_US.UTF-8")]);
        assert_eq!(env(&[("LANG", "de_DE.UTF-8")]), []);
        assert_eq!(env(&[("LANG", "C")]), [("LC_CTYPE", "en_US.UTF-8")]);
        assert_eq!(env(&[("LANG", "POSIX")]), [("LC_CTYPE", "en_US.UTF-8")]);
        assert_eq!(
            env(&[("LC_CTYPE", "en_US.ISO8859-1"), ("LANG", "en_US.UTF-8")]),
            [("LC_CTYPE", "en_US.UTF-8")]
        );
        assert_eq!(
            env(&[("LC_ALL", "C"), ("LANG", "en_US.UTF-8")]),
            [("LC_ALL", "en_US.UTF-8"), ("LC_CTYPE", "en_US.UTF-8")]
        );
        assert_eq!(env(&[("LC_ALL", "C.UTF-8")]), []);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn interrupting_the_foreground_job_returns_the_prompt()
    -> Result<(), Box<dyn std::error::Error>> {
        let cfg = on_scratch_home("interrupt")?;
        let mut sh = cfg.clone();
        sh.shell = Some(ShellLaunch {
            program: PathBuf::from("/bin/sh"),
            args: Vec::new(),
        });
        let (session, mut rx) = PtySession::spawn(&sh, EventBus::new())?;
        let io = session.io().clone();
        assert!(!io.interrupt_foreground(), "no job: nothing to interrupt");
        io.write_input(b"sleep 30\n")?;
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
        // By name: in front but not yet `sleep`, the shell's child loses an interrupt.
        while io.foreground_process().as_deref() != Some("sleep") {
            assert!(
                tokio::time::Instant::now() < deadline,
                "sleep never started"
            );
            let _ = tokio::time::timeout(std::time::Duration::from_millis(50), rx.recv()).await;
        }
        assert!(io.interrupt_foreground());
        while io.shell_in_foreground() != Some(true) {
            assert!(
                tokio::time::Instant::now() < deadline,
                "the job was not interrupted"
            );
            let _ = tokio::time::timeout(std::time::Duration::from_millis(50), rx.recv()).await;
        }
        Ok(())
    }

    /// A background job started by the startup files keeps the probe's output pipe open after
    /// the shell exits; the probe still answers, well before the job ends.
    #[cfg(unix)]
    #[test]
    fn login_path_probe_survives_a_background_job_holding_its_output()
    -> Result<(), Box<dyn std::error::Error>> {
        if !Path::new("/bin/zsh").exists() {
            return Ok(());
        }
        let home = std::env::temp_dir().join(format!("penta-pty-probe-{}", std::process::id()));
        std::fs::create_dir_all(&home)?;
        std::fs::write(
            home.join(".zprofile"),
            "export PATH=/penta/probe:$PATH\nsleep 20 &\n",
        )?;
        let started = std::time::Instant::now();
        let path = ask_login_path("/bin/zsh", Some(&home), std::time::Duration::from_secs(3));
        let _ = std::fs::remove_dir_all(&home);
        assert!(started.elapsed() < std::time::Duration::from_secs(4));
        let path = path.ok_or("no PATH from the login shell")?;
        assert!(
            path.to_string_lossy().starts_with("/penta/probe:"),
            "{path:?}"
        );
        Ok(())
    }

    #[test]
    fn validate_command_for_review_rejects_embedded_newlines_and_control_chars()
    -> Result<(), Box<dyn std::error::Error>> {
        assert_eq!(validate_command_for_review("echo hello")?, "echo hello");
        assert_eq!(
            validate_command_for_review("curl -i http://127.0.0.1:3000\r\n")?,
            "curl -i http://127.0.0.1:3000"
        );
        assert!(matches!(
            validate_command_for_review("echo ok\nrm -rf /"),
            Err(PtyError::UnsafeCommand(_))
        ));
        assert!(matches!(
            validate_command_for_review("echo ok\rwhoami"),
            Err(PtyError::UnsafeCommand(_))
        ));
        assert!(matches!(
            validate_command_for_review("echo ok\x1b[31m"),
            Err(PtyError::UnsafeCommand(_))
        ));
        assert!(matches!(
            validate_command_for_review("echo ok\u{2028}id"),
            Err(PtyError::UnsafeCommand(_))
        ));
        Ok(())
    }

    #[test]
    fn a_pasted_command_shows_what_the_shell_receives() {
        let refused = [
            ("tab", "ls\t-l", 3, '\t'),
            ("bidi override", "echo \u{202E}evil", 6, '\u{202E}'),
            ("bidi isolate", "echo \u{2066}x", 6, '\u{2066}'),
            ("zero width space", "ec\u{200B}ho", 3, '\u{200B}'),
            ("zero width joiner", "a\u{200D}b", 2, '\u{200D}'),
            ("word joiner", "a\u{2060}b", 2, '\u{2060}'),
            ("soft hyphen", "a\u{00AD}b", 2, '\u{00AD}'),
            ("tag character", "ls \u{E0041}", 4, '\u{E0041}'),
            ("tag cancel", "ls\u{E007F}", 3, '\u{E007F}'),
            ("variation selector", "x\u{FE0F}", 2, '\u{FE0F}'),
            (
                "variation selector supplement",
                "x\u{E0100}",
                2,
                '\u{E0100}',
            ),
            ("grapheme joiner", "a\u{034F}b", 2, '\u{034F}'),
            ("hangul filler", "a\u{3164}b", 2, '\u{3164}'),
            ("halfwidth hangul filler", "a\u{FFA0}", 2, '\u{FFA0}'),
            ("hangul choseong filler", "a\u{115F}", 2, '\u{115F}'),
            ("blank braille", "a\u{2800}", 2, '\u{2800}'),
            ("no-break space", "a\u{00A0}b", 2, '\u{00A0}'),
            ("ideographic space", "a\u{3000}b", 2, '\u{3000}'),
            ("byte order mark", "\u{FEFF}ls", 1, '\u{FEFF}'),
            ("private use", "a\u{E000}", 2, '\u{E000}'),
            ("noncharacter", "a\u{FFFF}", 2, '\u{FFFF}'),
            ("delete", "a\u{7F}", 2, '\u{7F}'),
            ("c1 control", "a\u{9B}", 2, '\u{9B}'),
            ("line separator", "a\u{2028}", 2, '\u{2028}'),
        ];
        for (what, text, at, c) in refused {
            assert_eq!(first_unreviewable_char(text), Some((at, c)), "{what}");
            let Err(PtyError::UnsafeCommand(message)) = validate_command_for_review(text) else {
                panic!("{what}: not refused");
            };
            assert!(
                message.contains(&format!("U+{:04X} at position {at}", u32::from(c))),
                "{what}: {message}"
            );
        }
        for text in [
            "echo hello && ls -la | grep 'x y' > /tmp/out",
            "echo caf\u{e9} na\u{ef}ve \u{fc}ber",
            "echo e\u{301}",
            "echo \u{4f60}\u{597d}\u{3001}\u{4e16}\u{754c}",
            "echo \u{1F600} \u{1F680}",
            "echo \u{2192} \u{20AC} \u{2022} \u{FFFD}",
        ] {
            assert_eq!(first_unreviewable_char(text), None, "{text}");
            assert_eq!(validate_command_for_review(text).ok(), Some(text));
        }
        // An emoji with its variation selector or joiner is refused: the selector is invisible.
        assert_eq!(
            first_unreviewable_char("\u{2764}\u{FE0F}"),
            Some((2, '\u{FE0F}'))
        );
        assert_eq!(
            first_unreviewable_char("\u{1F468}\u{200D}\u{1F469}"),
            Some((2, '\u{200D}'))
        );
    }

    #[test]
    fn an_identifier_loses_everything_invisible_and_is_cut() {
        assert_eq!(sanitize_identifier("✔️", 9), "✔\u{fffd}");
        assert_eq!(sanitize_identifier("👩\u{200d}💻", 9), "👩\u{fffd}💻");
        assert_eq!(sanitize_identifier("a\u{200c}b", 9), "a\u{fffd}b");
        assert_eq!(sanitize_identifier("a\nb", 10), "a\u{fffd}b");
        assert_eq!(sanitize_identifier("abcdef", 3), "abc…");
        assert_eq!(sanitize_identifier("abc", 3), "abc");
    }

    #[tokio::test]
    async fn pty_resize_rejects_zero_and_drop_kills_child() -> Result<(), Box<dyn std::error::Error>>
    {
        let bus = EventBus::new();
        let mut events = bus.subscribe();
        let cfg = PtyConfig::for_workspace(std::env::temp_dir(), None);
        let (session, mut rx) = PtySession::spawn(&cfg, bus)?;

        // Reject zero dimensions cleanly
        assert!(matches!(
            session.io().resize(0, 0),
            Err(PtyError::InvalidSize { cols: 0, rows: 0 })
        ));
        assert!(matches!(
            session.io().resize(80, 0),
            Err(PtyError::InvalidSize { cols: 80, rows: 0 })
        ));
        assert!(matches!(
            session.io().resize(0, 24),
            Err(PtyError::InvalidSize { cols: 0, rows: 24 })
        ));
        session.io().resize(100, 30)?;

        // Dropping session without calling exit must kill the child shell cleanly
        drop(session);

        // Drain rx until closed (EOF from killed child) within bounded timeout
        let closed = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while rx.recv().await.is_some() {}
        })
        .await;
        assert!(closed.is_ok(), "PTY output stream should close after Drop");

        // Confirm TerminalCommandFinished event is published
        let finished = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while let Ok(ev) = events.recv().await {
                if ev.kind == EventKind::TerminalCommandFinished {
                    return true;
                }
            }
            false
        })
        .await
        .unwrap_or(false);
        assert!(finished, "expected TerminalCommandFinished event on Drop");
        Ok(())
    }
}

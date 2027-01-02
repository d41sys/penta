//! A shell session's plumbing: opening the PTY, the writer thread that sends what the operator
//! types, the reader that hands the screen its output and marks, and the gate that checks each
//! command line the shell's hook asks about.
//!
//! Each session has a writer thread fed by a bounded queue, so a program that does not read its
//! input blocks only that thread, and an output reader that hands the screen one bounded batch
//! per UI turn and waits until the UI took it, so a flood holds the program back rather than
//! piling up in memory.
//!
//! The check itself is inside the shell (see `pty`): Enter at a prompt makes the hook ask
//! this pane's [`PaneGate`], which decides with the scope's lock and the saved rules, may ask
//! the operator, and answers; a refused line is never run. A shell without the hook is
//! unchecked, and the pane says so (`Checking`).

use std::sync::atomic::AtomicU64;
use std::sync::{Arc, mpsc as std_mpsc};
use std::time::{Duration, Instant};

use domain::WorkspaceStore;
use policy::{PolicyDecision, ScopePolicy};
use pty::{
    Checking, CommandGate, GateHandle, Integration, Mark as PtyMark, PasteRefused, PtyConfig,
    PtyIo, PtyOutput, PtySession, Unchecked, Verdict,
};
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::{Mutex, mpsc, oneshot};
use weft::Proxy;
use weft::kit::Tone;

use super::blocks::{self, Git, Prompt};
use super::{
    Life, MIN_PTY_GRID, decide_command, scope_decision, validate_session_capacity,
    validate_write_size,
};
use crate::App;
use crate::backend::approval_gate;
use crate::host::Host;

/// Writes waiting for a session's writer thread. A program that leaves this many unread is
/// not reading its input: further keys are refused, further answers and pointer reports dropped.
pub(super) const INPUT_QUEUE: usize = 64;
/// While output flows, the reader asks the OS for the foreground program's name at most this
/// often (whether the shell holds the foreground it asks with every batch: that is one call).
const NAME_EVERY: Duration = Duration::from_millis(250);
/// Output quiet for this long: the reader asks who holds the terminal once more, so the
/// prompt's state is fresh even when nothing more is printed.
const QUIET: Duration = Duration::from_millis(100);
/// How often the reader asks while nothing is printed (a program that took the terminal
/// without a word).
const IDLE_LOOK: Duration = Duration::from_millis(500);
/// Why input for a shell that lost the foreground is dropped, as the writer thread says it.
const FOREGROUND_CHANGED: &str = "the foreground changed before the input could be sent";
/// How long a command waiting for the operator's answer is kept, a little under the engine's
/// own wait so the banner goes away before the engine has given up.
const APPROVAL_WAIT: Duration = Duration::from_secs(15);
/// Session ids are unique across workspaces, so a reader of a closed workspace's shell cannot
/// reach a session of the next one.
pub(super) static NEXT_SESSION: AtomicU64 = AtomicU64::new(1);

/// A running session's terminal: the queue its writer thread writes from, in order, and the
/// handle it is resized with.
pub(super) struct Pty {
    pub io: PtyIo,
    pub input: mpsc::Sender<Outgoing>,
}

/// What goes to a session's input, which decides what happens when its program does not read.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Input {
    /// The operator's keys at the shell's prompt: refused with a word to the operator.
    Keys,
    /// Keystrokes and pastes intended for the foreground job, never for the shell.
    Raw,
    /// The terminal's own answers and pointer reports: dropped without a word.
    Reports,
}

/// One item of a session's input queue.
pub(super) enum Outgoing {
    Bytes(Input, Vec<u8>),
    Paste {
        kind: Input,
        text: String,
        bracketed: bool,
    },
    /// Type a line and press Enter (rerun): the shell checks it like any typed line.
    Line {
        text: String,
        bracketed: bool,
    },
}

impl Outgoing {
    fn is_interrupt(&self) -> bool {
        matches!(self, Self::Bytes(_, bytes) if bytes == &[3])
    }
}

/// A session that opened: the proxy its shell was given, and its terminal.
pub(super) struct Started {
    pub proxy_url: Option<String>,
    pub pty: Pty,
}

/// A command waiting for the operator's answer: the shell's hook asked, and the engine waits.
#[derive(Clone, Debug)]
pub(super) struct Approval {
    pub session_id: String,
    pub command: String,
    pub reason: String,
    pub answer: std_mpsc::Sender<bool>,
}

/// One batch of a session's output and who holds its terminal, as the reader saw it after
/// reading the batch.
#[derive(Debug, Default)]
pub(super) struct Output {
    pub bytes: Vec<u8>,
    /// The marks the shell's hooks made, at byte offsets in `bytes`.
    pub marks: Vec<(usize, Event)>,
    pub shell_in_foreground: Option<bool>,
    /// The foreground program's name, when the reader asked for it with this batch.
    pub program: Option<Option<String>>,
    /// Whether the next Enter is checked, when the reader asked.
    pub checking: Option<Checking>,
}

/// What a mark of the shell's hooks means to the pane.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Event {
    /// For the command blocks.
    Block(blocks::Mark),
    /// The shell's hooks said whether they run.
    Integration(Integration),
}

/// The mark as the pane uses it; `None` for marks the pane does not use.
pub(super) fn event_of(mark: PtyMark) -> Option<Event> {
    use blocks::Mark as B;
    Some(match mark {
        PtyMark::Integration(i) => Event::Integration(i),
        PtyMark::PromptStart => Event::Block(B::PromptStart),
        PtyMark::PromptEnd => Event::Block(B::PromptEnd),
        PtyMark::CommandStart { line, .. } => Event::Block(B::CommandStart { line }),
        PtyMark::CommandRefused { line, reason, .. } => {
            Event::Block(B::CommandRefused { line, reason })
        }
        PtyMark::CommandUnchecked { line } => Event::Block(B::CommandStart { line }),
        PtyMark::OutputStart => Event::Block(B::OutputStart),
        PtyMark::CommandEnd { exit, duration_ms } => Event::Block(B::CommandEnd {
            status: exit,
            duration_ms,
        }),
        PtyMark::Directory(path) => Event::Block(B::Directory(path)),
        PtyMark::Prompt(p) => Event::Block(B::Prompt(Box::new(Prompt {
            cwd: p.cwd,
            status: p.status,
            duration_ms: p.duration_ms,
            jobs: p.jobs,
            venv: p.venv,
            user: p.user,
            host: p.host,
            git: p.branch.map(|branch| Git {
                branch,
                dirty: p.dirty,
            }),
            home: None,
            node: None,
        }))),
        PtyMark::NativePrompt { home, node } => Event::Block(B::Native { home, node }),
        // The engine's own verdict reads back through `checking`, which every mark polls.
        PtyMark::HookChanged { .. } | PtyMark::Complete(_) => return None,
    })
}

/// Who holds a session's terminal, as its output reader asks.
pub(super) trait Foreground: Send + 'static {
    fn shell_in_foreground(&self) -> Option<bool>;
    fn program(&self) -> Option<String>;
    fn checking(&self) -> Option<Checking>;
    /// Throws away input no process has read yet.
    fn discard_pending_input(&self);
}

impl Foreground for PtyIo {
    fn shell_in_foreground(&self) -> Option<bool> {
        PtyIo::shell_in_foreground(self)
    }

    fn program(&self) -> Option<String> {
        self.foreground_process()
    }

    fn checking(&self) -> Option<Checking> {
        Some(PtyIo::checking(self))
    }

    fn discard_pending_input(&self) {
        PtyIo::discard_pending_input(self);
    }
}

/// The check the shell's hook asks for: the scope's lock and the saved rules decide; a command
/// that needs approval waits for the operator in the pane, and is then held to the scope as it
/// is when they answer.
struct PaneGate {
    store: WorkspaceStore,
    scope: Arc<Mutex<ScopePolicy>>,
    ui: Proxy<App>,
    sid: String,
}

impl PaneGate {
    /// A copy of the scope. The lock is held only for moments, so a few short waits are
    /// enough; this runs on the engine's reader thread and must not need the async runtime.
    fn scope(&self) -> Option<ScopePolicy> {
        for _ in 0..200 {
            if let Ok(guard) = self.scope.try_lock() {
                return Some(guard.clone());
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        None
    }
}

impl CommandGate for PaneGate {
    fn decide(&self, command: &str) -> Verdict {
        let Some(scope) = self.scope() else {
            return Verdict::Refuse("the scope could not be read".into());
        };
        match decide_command(&self.store, &scope, command, "operator") {
            PolicyDecision::Allow => Verdict::Allow,
            PolicyDecision::Deny { reason } => {
                Verdict::Refuse(format!("Blocked by policy: {reason}"))
            }
            PolicyDecision::RequireApproval { reason } => {
                let (answer, wait) = std_mpsc::channel();
                let ask = Approval {
                    session_id: self.sid.clone(),
                    command: command.to_string(),
                    reason,
                    answer,
                };
                let sid = self.sid.clone();
                self.ui.send(move |app: &mut App, _| {
                    if app.terminal.tab_by_id(&sid).is_some() {
                        app.terminal.pending_approval = Some(ask);
                    }
                });
                let approved = wait.recv_timeout(APPROVAL_WAIT) == Ok(true);
                let sid = self.sid.clone();
                self.ui.send(move |app: &mut App, _| {
                    if app
                        .terminal
                        .pending_approval
                        .as_ref()
                        .is_some_and(|p| p.session_id == sid)
                    {
                        app.terminal.pending_approval = None;
                    }
                });
                if !approved {
                    return Verdict::Refuse("You did not approve it.".into());
                }
                let Some(scope) = self.scope() else {
                    return Verdict::Refuse("the scope could not be read".into());
                };
                let now = scope_decision(&scope, command);
                if let PolicyDecision::Deny { reason } = &now {
                    approval_gate::audit(&self.store, command.to_string(), Some(&now), "operator");
                    return Verdict::Refuse(format!("Blocked by policy: {reason}"));
                }
                approval_gate::audit(
                    &self.store,
                    command.to_string(),
                    Some(&PolicyDecision::Allow),
                    "operator_approved",
                );
                Verdict::Allow
            }
        }
    }
}

/// Where the shell's hook scripts are installed: Penta's folder in the user's home, never a
/// workspace (a shell runs these files, and a workspace can hold whatever a cloned repository put
/// there). Tests use a folder of their own under the system's temporary folder.
fn integration_root() -> Result<std::path::PathBuf, String> {
    if cfg!(test) {
        return Ok(std::env::temp_dir().join("penta-terminal-tests"));
    }
    std::env::var_os("HOME")
        .map(std::path::PathBuf::from)
        .filter(|home| home.is_absolute())
        .map(|home| home.join(".penta"))
        .ok_or_else(|| "Could not find your home folder for the shell's hooks.".to_string())
}

/// Opens the PTY for `sid`, starts its writer thread and its output reader.
pub(super) async fn spawn_pty_session_on_host(
    host: Arc<Host>,
    sid: String,
    cols: u16,
    rows: u16,
    prefs: settings::terminal::TerminalPrefs,
    ui: Proxy<App>,
) -> Result<Started, String> {
    let proxy_url = host
        .proxy
        .lock()
        .await
        .as_ref()
        .map(|p| format!("http://{}", p.addr));
    validate_session_capacity(host.pty_sessions.lock().await.len())?;

    let mut cfg = PtyConfig::for_workspace(host.folder.clone(), proxy_url.clone());
    // Tests run the shell on scratch startup files and history, never the developer's own.
    #[cfg(test)]
    {
        cfg.scratch_home = Some(host.folder.join(".scratch-home"));
    }
    cfg.cols = cols.max(MIN_PTY_GRID.0);
    cfg.rows = rows.max(MIN_PTY_GRID.1);
    // Settings › Terminal › Shell and the native prompt.
    crate::panes::settings::terminal_launch(&prefs, &mut cfg)?;
    // The shell's hooks (zsh and bash) check each command line before the shell runs it and
    // throw away input typed while a program ran. A shell that cannot get them does not start.
    cfg.integration_dir = Some(
        pty::install_shell_integration(&integration_root()?)
            .map_err(|e| format!("Could not set up the shell's hooks: {e}"))?,
    );
    cfg.gate = Some(GateHandle::new(PaneGate {
        store: host.store.clone(),
        scope: Arc::clone(&host.scope),
        ui: ui.clone(),
        sid: sid.clone(),
    }));

    let (session, rx) = PtySession::spawn(&cfg, host.bus.clone()).map_err(|e| e.to_string())?;
    // A program run here reads the workspace as it likes, whatever the switch says.
    if host.store.local_only().on {
        ui.send(|app: &mut App, _| {
            app.toast(Tone::Warning, app.text("settings.local.terminal_warning"));
        });
    }
    let io = session.io().clone();
    {
        let mut sessions = host.pty_sessions.lock().await;
        validate_session_capacity(sessions.len())?;
        sessions.insert(sid.clone(), session);
    }

    // Writes go through one thread per session, in order. A program that does not read blocks
    // this thread alone; the thread ends with the shell (a write fails) or its tab (the queue
    // closes).
    let (input, mut queue) = mpsc::channel::<Outgoing>(INPUT_QUEUE);
    let writer = io.clone();
    let writer_ui = ui.clone();
    let writer_sid = sid.clone();
    std::thread::spawn(move || {
        // One word per run of refused input, not one per queued write.
        let mut told = false;
        let mut told_held = false;
        let mut next = None;
        while let Some(item) = next.take().or_else(|| queue.blocking_recv()) {
            // Ctrl-C held down while one waits for bash is one more, not a prompt for each.
            while next.is_none()
                && item.is_interrupt()
                && writer.shell_in_foreground() == Some(true)
            {
                match queue.try_recv() {
                    Ok(after) if after.is_interrupt() => {}
                    Ok(after) => next = Some(after),
                    Err(_) => break,
                }
            }
            let kind = match &item {
                Outgoing::Bytes(k, _) | Outgoing::Paste { kind: k, .. } => *k,
                Outgoing::Line { .. } => Input::Keys,
            };
            // A shell without the prompt hook cannot drop what a line-mode program leaves
            // unread, so keys for such a program are held back: they would run as commands.
            if matches!(kind, Input::Raw | Input::Reports)
                && !writer.has_prompt_hook()
                && writer.foreground_in_line_mode() == Some(true)
            {
                // The interrupt key still works: the job gets the signal the terminal would
                // have raised. (Ctrl+Z and Ctrl+\ are held back with the rest.)
                if let Outgoing::Bytes(Input::Raw, bytes) = &item
                    && bytes.contains(&3)
                {
                    writer.interrupt_foreground();
                }
                if kind == Input::Raw && !std::mem::replace(&mut told_held, true) {
                    let sid = writer_sid.clone();
                    writer_ui.send(move |app: &mut App, _| {
                        if app.terminal.tab_by_id(&sid).is_some() {
                            // Said once per shell without the prompt hook that holds back input
                            // for a line-mode program.
                            app.toast(Tone::Warning, app.text("terminal.held_back"));
                        }
                    });
                }
                continue;
            }
            let intended_recipient = match kind {
                Input::Keys => true,
                Input::Raw | Input::Reports => writer.shell_in_foreground() == Some(false),
            };
            let (problem, failed) = if intended_recipient {
                let sent = match item {
                    Outgoing::Bytes(_, bytes) => writer
                        .write_input(&bytes)
                        .map_err(|e| (e.to_string(), true)),
                    Outgoing::Paste {
                        text, bracketed, ..
                    } => writer.paste(&text, bracketed).map_err(refused),
                    Outgoing::Line { text, bracketed } => {
                        writer.type_command(&text, bracketed).map_err(refused)
                    }
                };
                match sent {
                    Ok(()) => {
                        told = false;
                        continue;
                    }
                    Err(err) => err,
                }
            } else {
                (FOREGROUND_CHANGED.into(), false)
            };
            if kind != Input::Reports && !std::mem::replace(&mut told, true) {
                let sid = writer_sid.clone();
                writer_ui.send(move |app: &mut App, _| {
                    if app.terminal.tab_by_id(&sid).is_some() {
                        let problem = if problem == FOREGROUND_CHANGED {
                            app.text("terminal.foreground_changed")
                        } else {
                            problem
                        };
                        app.toast(
                            Tone::Danger,
                            app.format("terminal.write_failed", &[("problem", &problem)]),
                        );
                    }
                });
            }
            if failed {
                break;
            }
        }
    });

    // The reader runs detached so the headless spawn can complete inline.
    host.runtime().spawn(read_output(rx, io.clone(), ui, sid));

    Ok(Started {
        proxy_url,
        pty: Pty { io, input },
    })
}

/// A paste or typed line the engine refused is not a broken terminal: the writer goes on.
fn refused(why: PasteRefused) -> (String, bool) {
    (why.to_string(), false)
}

/// Whether a command the user started holds the terminal: the engine says one is running or a
/// program that reads keys (or a nested shell) is, and for a shell without the hook, whether
/// something other than the shell is in the foreground.
fn holds_terminal(checking: Option<&Checking>, shell_in_foreground: Option<bool>) -> bool {
    match checking {
        Some(Checking::Running { .. }) => true,
        Some(Checking::Unchecked(Unchecked::NoHook)) | None => shell_in_foreground == Some(false),
        Some(Checking::Unchecked(
            Unchecked::FullScreen(_)
            | Unchecked::Repl(_)
            | Unchecked::Remote(_)
            | Unchecked::NestedShell(_),
        )) => true,
        Some(Checking::Checked | Checking::Starting | Checking::Unchecked(_)) => false,
    }
}

/// Hands session `sid`'s output to the UI: everything since the last batch (the PTY holds at most
/// `MAX_PENDING_OUTPUT` unread), with who holds the terminal after it, and waits until the UI took
/// the batch before reading on. So while the UI is busy the program waits on its writes instead
/// of the output piling up. Once the output goes quiet it asks who
/// holds the terminal again, and every `IDLE_LOOK` after, telling the UI when that changed.
pub(super) async fn read_output(
    mut rx: PtyOutput,
    fg: impl Foreground,
    ui: Proxy<App>,
    sid: String,
) {
    let mut told: Option<Option<bool>> = None;
    let mut named: Option<Instant> = None;
    let mut printed = false;
    let mut told_checking: Option<Checking> = None;
    let mut busy = false;
    loop {
        let wait = if printed { QUIET } else { IDLE_LOOK };
        let (bytes, marks) = match tokio::time::timeout(wait, rx.recv_marked()).await {
            Ok(Some(m)) => (
                m.screen,
                m.marks
                    .into_iter()
                    .filter_map(|p| event_of(p.mark).map(|e| (p.at, e)))
                    .collect(),
            ),
            Ok(None) => break,
            Err(_) => (Vec::new(), Vec::new()),
        };
        let shell_in_foreground = fg.shell_in_foreground();
        // The engine's verdict can change with nothing printed (the prompt came back a moment
        // after the last byte), so an idle look also reports a change of it.
        let checking_now = fg.checking();
        // What was typed or pasted for a command the user started and not read (typeahead)
        // must not become the shell's next command once the prompt is back. Decided from the
        // engine's phase, never from time: keys typed at a checked prompt while the hook's own
        // helpers run are the user's.
        let busy_now = holds_terminal(checking_now.as_ref(), shell_in_foreground);
        if busy && !busy_now && shell_in_foreground == Some(true) {
            fg.discard_pending_input();
        }
        busy = busy_now;
        let quiet = bytes.is_empty() && marks.is_empty();
        if quiet && !printed && told == Some(shell_in_foreground) && told_checking == checking_now {
            continue;
        }
        printed = !quiet;
        let ask = quiet || !marks.is_empty() || named.is_none_or(|at| at.elapsed() >= NAME_EVERY);
        let (program, checking) = if ask {
            named = Some(Instant::now());
            told_checking.clone_from(&checking_now);
            (Some(fg.program()), checking_now)
        } else {
            (None, None)
        };
        told = Some(shell_in_foreground);
        let out = Output {
            bytes,
            marks,
            shell_in_foreground,
            program,
            checking,
        };
        let (took, taken) = oneshot::channel();
        let sid_ui = sid.clone();
        ui.send(move |app: &mut App, act| {
            let clipboard = app.shell.terminal_security_prefs.clipboard_write;
            let Some(tab) = app.terminal.tab_by_id_mut(&sid_ui) else {
                return;
            };
            let (replies, events) = tab.take_program_output(out, clipboard);
            let pasted = tab.take_pending_paste();
            for event in events {
                super::osc::apply(app, act, &sid_ui, event);
            }
            if let Some(cmd) = pasted {
                paste_to_pty(app, &sid_ui, cmd, Input::Keys);
            }
            if !replies.is_empty() {
                write_bytes_to_pty(app, &sid_ui, replies, Input::Reports);
            }
            let _ = took.send(());
        });
        // A closed tab or window drops the acknowledgement.
        if taken.await.is_err() {
            return;
        }
    }
    ui.send(move |app: &mut App, _| {
        if let Some(tab) = app.terminal.tab_by_id_mut(&sid) {
            tab.life = Life::Exited;
            tab.pty = None;
            tab.foreground_process = None;
            tab.shell_in_foreground = None;
            tab.checking = None;
        }
    });
}

/// Queues `bytes` for session `sid`'s writer thread, after what was queued before. When the
/// program leaves `INPUT_QUEUE` writes unread, keys are refused with a word and reports dropped.
pub(super) fn write_bytes_to_pty(app: &mut App, sid: &str, bytes: Vec<u8>, kind: Input) {
    if let Err(err) = validate_write_size(bytes.len()) {
        app.toast(Tone::Danger, err);
        return;
    }
    let interrupts = bytes.contains(&3);
    send(app, sid, Outgoing::Bytes(kind, bytes), kind, interrupts);
}

/// Queues a paste for `sid`: the engine decides how it goes in (bracketed or not) and refuses
/// what a terminal never takes as text.
pub(super) fn paste_to_pty(app: &mut App, sid: &str, text: String, kind: Input) {
    if let Err(err) = validate_write_size(text.len()) {
        app.toast(Tone::Danger, err);
        return;
    }
    let bracketed = app
        .terminal
        .tab_by_id(sid)
        .is_some_and(|t| t.screen.bracketed_paste());
    send(
        app,
        sid,
        Outgoing::Paste {
            kind,
            text,
            bracketed,
        },
        kind,
        false,
    );
}

/// Types `line` and presses Enter in `sid`: the shell's hook checks it as any typed line.
pub(super) fn rerun_in_pty(app: &mut App, sid: &str, line: String) {
    if let Err(err) = validate_write_size(line.len() + 1) {
        app.toast(Tone::Danger, err);
        return;
    }
    let bracketed = app
        .terminal
        .tab_by_id(sid)
        .is_some_and(|t| t.screen.bracketed_paste());
    send(
        app,
        sid,
        Outgoing::Line {
            text: line,
            bracketed,
        },
        Input::Keys,
        false,
    );
}

fn send(app: &mut App, sid: &str, item: Outgoing, kind: Input, interrupts: bool) {
    let Some(tab) = app.terminal.tab_by_id(sid) else {
        return;
    };
    let sent = match &tab.pty {
        Some(pty) => pty.input.try_send(item),
        None => Err(TrySendError::Closed(item)),
    };
    let msg = match sent {
        Ok(()) => return,
        Err(_) if kind == Input::Reports => return,
        // Ctrl+C would wait behind the unread keys: signal the foreground job directly.
        Err(TrySendError::Full(_))
            if interrupts
                && tab
                    .pty
                    .as_ref()
                    .is_some_and(|p| p.io.interrupt_foreground()) =>
        {
            crate::i18n::format("terminal.interrupted", &[("title", &tab.title)])
        }
        Err(TrySendError::Full(_)) => {
            crate::i18n::format("terminal.not_reading", &[("title", &tab.title)])
        }
        Err(TrySendError::Closed(_)) => {
            crate::i18n::format("terminal.not_running", &[("title", &tab.title)])
        }
    };
    app.toast(Tone::Danger, msg);
}

/// Give the screen behind `sid` the grid its view now shows, and tell its PTY, when it changed.
/// The PTY is told first: the screen takes the grid only once the PTY has it.
pub(super) fn resize_pty(app: &mut App, sid: &str, grid: (u16, u16)) {
    let Some(tab) = app.terminal.tab_by_id_mut(sid) else {
        return;
    };
    if tab.life != Life::Running || tab.pty_grid == grid {
        return;
    }
    let Some(pty) = &tab.pty else {
        // A replayed session has no PTY to tell.
        tab.request_resize(grid);
        return;
    };
    match pty.io.resize(grid.0, grid.1) {
        Ok(()) => {
            tab.request_resize(grid);
        }
        Err(err) => {
            let title = tab.title.clone();
            app.toast(
                Tone::Danger,
                format!("{title}: terminal resize failed: {err}"),
            );
        }
    }
}
